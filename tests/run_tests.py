"""Checks for dmarc_read_v4_6 (v3.1 to v4.6 checks) with made-up reports (placeholders only).
Run: python3 tests/run_tests.py  (from the folder holding dmarc_read_v4_6.py)
Reverse DNS is replaced by a fake table so the tests work offline."""
import contextlib, io, sys, tempfile, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import dmarc_read_v4_6 as d

DAY = 86400
BASE = 1790899200  # 2026-10-02 00:00 UTC


def report(day, rid, p="none", pct=100, rows=(("192.0.2.10", 2, "pass", "pass"),), dom="example.com"):
    begin = BASE + day * DAY
    recs = "".join(
        f"<record><row><source_ip>{ip}</source_ip><count>{n}</count><policy_evaluated>"
        f"<disposition>none</disposition><dkim>{dk}</dkim><spf>{sp}</spf></policy_evaluated></row>"
        f"<identifiers><header_from>{dom}</header_from></identifiers>"
        f"<auth_results>{''.join(auth)}</auth_results></record>"
        for ip, n, dk, sp, *auth in rows)
    return (f"<feedback><report_metadata><org_name>mail.example.net</org_name><report_id>{rid}</report_id>"
            f"<date_range><begin>{begin}</begin><end>{begin + DAY - 1}</end></date_range></report_metadata>"
            f"<policy_published><domain>{dom}</domain><p>{p}</p><pct>{pct}</pct></policy_published>"
            f"{recs}</feedback>")


OTHER_SIG = "<dkim><domain>mailer.example.biz</domain><result>pass</result><selector>s1</selector></dkim>"
SOFTFAIL = "<spf><domain>example.com</domain><result>softfail</result></spf>"


def files(tmp, specs, as_zip=True):
    out = []
    for i, xml in enumerate(specs):
        path = Path(tmp) / f"r{i:02d}.{'zip' if as_zip else 'xml'}"
        if as_zip:
            with zipfile.ZipFile(path, "w") as z:
                z.writestr(f"r{i:02d}.xml", xml)
        else:
            path.write_text(xml)
        out.append(str(path))
    return out


FAKE = {"192.0.2.10": ("mail.example.net", True), "192.0.2.20": ("fwd.example.org", True),
        "198.51.100.9": ("unknown.example.biz", True)}
KNOWN = ["example.net", "example.org"]


def run(paths, not_ours=None):
    reps = [d.parse_report(p) for p in paths]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        reps = d.drop_duplicates(reps)
        lookups = {ip: FAKE.get(ip, ("no PTR record", False))
                   for r in reps for ip in (rec["ip"] for rec in r["records"])}
        issues = (d.summarize(reps, lookups, KNOWN) if not_ours is None
                  else d.summarize(reps, lookups, KNOWN, not_ours))
    return buf.getvalue(), issues


def check(name, cond, out):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        print(out)
    return cond


ok = True
with tempfile.TemporaryDirectory() as tmp:
    # 1. duplicates are skipped and not counted twice
    a = report(0, "A1"); b = report(20, "B1")
    paths = files(tmp, [a, b])
    dup = Path(tmp) / "dup.xml"; dup.write_text(a)
    out, issues = run(paths + [str(dup)])
    ok &= check("duplicate skipped", "Skipped duplicate" in out and "Messages: 4," in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 2. coverage and gaps
    out, _ = run(files(tmp, [report(0, "a"), report(1, "b"), report(4, "c")]))
    ok &= check("coverage counts days with a report", "3 day(s) with a report" in out, out)
    ok &= check("gaps listed", "No report for: 10-04, 10-05" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 3. p=none, 21 clean days -> READY for quarantine
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b")]))
    ok &= check("none -> ready for quarantine", "READY to move to p=quarantine" in out and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 4. policy changed 5 days ago -> NOT READY YET for removing pct
    specs = [report(0, "a"), report(15, "b"), report(16, "c", "quarantine", 25), report(20, "d", "quarantine", 25)]
    out, issues = run(files(tmp, specs))
    ok &= check("quarantine 25% young -> wait", "NOT READY YET for the next step" in out
                and "remove pct" in out and "at p=quarantine pct=25" in out, out)
    ok &= check("policy breakdown shows both", "p=none pct=100: 2 report(s)" in out
                and "p=quarantine pct=25: 2 report(s)" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 5. same day, two reports (before and after a change): latest picks the stricter one
    specs = [report(0, "a"), report(19, "b"), report(19, "c", "quarantine", 25)]
    out, _ = run(files(tmp, specs))
    ok &= check("same-day split -> stricter is now", "Policy now: p=quarantine pct=25" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 6. (4.6) quarantine 100%: reject is optional, and only after 30 clean days
    out, _ = run(files(tmp, [report(0, "a", "quarantine", 100), report(14, "b", "quarantine", 100)]))
    ok &= check("quarantine 100, 15 days -> wait for 30", "NOT READY YET" in out
                and "wait for at least 30, then consider p=reject (optional" in out
                and "move to p=reject" not in out, out)
    sub = Path(tmp) / "long"; sub.mkdir()
    out, _ = run(files(sub, [report(0, "a2", "quarantine", 100), report(30, "b2", "quarantine", 100)]))
    ok &= check("quarantine 100, 31 days -> reject optional", "READY to consider p=reject (optional" in out
                and "sound end state" in out, out)
    out, _ = run(files(tmp, [report(0, "c", "reject", 100)]))
    ok &= check("reject -> full enforcement", "AT FULL ENFORCEMENT" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 7. failures and unknown senders still win over everything
    # (4.3: this unknown sender's mail carries another domain's passing DKIM
    # signature, so it looks like a real service that is not set up yet)
    rows = (("192.0.2.10", 2, "pass", "pass"), ("198.51.100.9", 1, "fail", "fail", OTHER_SIG))
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]))
    ok &= check("failure and unknown -> NOT READY", "Verdict: NOT READY." in out and issues == 2, out)

with tempfile.TemporaryDirectory() as tmp:
    # 8. forwarder (SPF fail, DKIM pass) still passes DMARC
    rows = (("192.0.2.20", 1, "pass", "fail"),)
    out, issues = run(files(tmp, [report(0, "a", rows=rows), report(20, "b")]))
    ok &= check("forwarded mail passes on DKIM", "failed: 0" in out and issues == 0, out)

# ---------------------------------------------------------------- v4.0 checks
def gname(day, n=""):
    begin = BASE + day * DAY
    return f"mail.example.net!example.com!{begin}!{begin + DAY - 1}{n}.zip"


def setup(tmp, filed, incoming):
    """filed / incoming: lists of (day, report_id, policy)."""
    src, dest = Path(tmp) / "Downloads", Path(tmp) / "Records"
    (dest / "Reports").mkdir(parents=True); src.mkdir()
    (dest / "domain.txt").write_text("example.com\n")
    for i, (day, rid, p) in enumerate(filed):
        with zipfile.ZipFile(dest / "Reports" / f"old{i}.zip", "w") as z:
            z.writestr("r.xml", report(day, rid, p))
    for i, (day, rid, p) in enumerate(incoming):
        n = f" ({i})" if any(x[0] == day for x in incoming[:i]) else ""
        with zipfile.ZipFile(src / gname(day, n), "w") as z:
            z.writestr("r.xml", report(day, rid, p))
    (src / "holiday-photos.zip").write_bytes(b"not a report")
    return src, dest


def file_run(src, dest, act):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        problems, done = d.file_reports(src, dest, "Evidence — Test", act)
    return buf.getvalue(), problems, done


with tempfile.TemporaryDirectory() as tmp:
    # 9. dry run moves nothing; duplicate is planned for _Archive; other zips ignored
    src, dest = setup(tmp, [(0, "A", "none")], [(0, "A", "none"), (5, "B", "none")])
    out, problems, _ = file_run(src, dest, False)
    ok &= check("dry run plans, moves nothing", "Dry run" in out and "No files were moved" in out
                and len(list(src.iterdir())) == 3 and problems == 0, out)
    ok &= check("duplicate planned for _Archive", "-> _Archive/" in out, out)
    ok &= check("non-report zip ignored", "holiday-photos" not in out, out)
    # 10. --yes files the new one with the right name, archives the duplicate
    out, problems, done = file_run(src, dest, True)
    names = sorted(p.name for p in (dest / "Reports").iterdir())
    ok &= check("new report filed with dated name",
                any(n.startswith("Evidence — Test — Example — 2026-10-07 — v01 — ") for n in names), out)
    ok &= check("duplicate moved to _Archive", len(list((dest / "_Archive").iterdir())) == 1, out)
    ok &= check("only the non-report file left", [p.name for p in src.iterdir()] == ["holiday-photos.zip"], out)
    # 11. running again finds nothing
    out, problems, _ = file_run(src, dest, True)
    ok &= check("second run: nothing to file", "Nothing to file" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 12. two reports for one day get policy labels
    src, dest = setup(tmp, [], [(19, "N", "none"), (19, "Q", "quarantine")])
    out, _, _ = file_run(src, dest, True)
    names = " | ".join(p.name for p in (dest / "Reports").iterdir())
    ok &= check("same-day reports labelled by policy", "— policy none —" in names
                and "— policy quarantine —" in names, out)

with tempfile.TemporaryDirectory() as tmp:
    # 13. a hostile reporter name can't escape the folder
    src, dest = setup(tmp, [], [])
    xml = report(3, "X").replace("mail.example.net", "../../evil/..")
    with zipfile.ZipFile(src / gname(3), "w") as z:
        z.writestr("r.xml", xml)
    out, _, done = file_run(src, dest, True)
    ok &= check("hostile org name stays inside Reports",
                done and Path(done[0][1]).parent == dest / "Reports" and "/" not in Path(done[0][1]).name, out)

with tempfile.TemporaryDirectory() as tmp:
    # 14. never overwrites: same target name already there -> skipped, exit flag set
    src, dest = setup(tmp, [], [(2, "S", "none")])
    out, _, _ = file_run(src, dest, False)
    target = out.split("-> Reports/")[1].splitlines()[0]
    (dest / "Reports" / target).write_text("keep me")
    out, problems, _ = file_run(src, dest, True)
    ok &= check("existing file never overwritten", "SKIPPED" in out and problems == 1
                and (dest / "Reports" / target).read_text() == "keep me", out)

with tempfile.TemporaryDirectory() as tmp:
    # 15. history: first run records, second run flags only the new sender
    hist_path = Path(tmp) / "history.json"
    r1 = [d.parse_report(p) for p in files(tmp, [report(0, "h1")])]
    h = d.load_history(hist_path); new = d.remember(h, r1); d.save_history(hist_path, h)
    rows = (("192.0.2.10", 1, "pass", "pass"), ("192.0.2.99", 1, "pass", "fail"))
    sub = Path(tmp) / "b"; sub.mkdir()
    r2 = [d.parse_report(p) for p in files(sub, [report(1, "h2", rows=rows)])]
    h = d.load_history(hist_path); new2 = d.remember(h, r2); d.save_history(hist_path, h)
    ok &= check("history: first run records senders", list(new) == ["192.0.2.10"], str(new))
    ok &= check("history: only the new sender flagged", list(new2) == ["192.0.2.99"], str(new2))
    ok &= check("history file holds both reports", len(d.load_history(hist_path)["reports"]) == 2, "")

with tempfile.TemporaryDirectory() as tmp:
    # 16. a damaged zip gives "Could not read", not a crash (bug in v3 and v3.1, fixed in 4.0)
    import subprocess
    bad = Path(tmp) / "bad.zip"; bad.write_bytes(b"PK not really a zip")
    good = files(tmp, [report(0, "g")])[0]
    script = Path(__file__).resolve().parent.parent / "dmarc_read_v4_6.py"
    import os
    clean_env = {k: v for k, v in os.environ.items() if k != "DMARC_RECORDS"}
    run_ = subprocess.run([sys.executable, str(script), str(bad), good],
                          capture_output=True, text=True, env=clean_env)
    ok &= check("damaged zip reported, not a crash", "Could not read" in run_.stdout
                and run_.returncode == 1 and "Traceback" not in run_.stderr,
                run_.stdout + run_.stderr)

# ---------------------------------------------------------------- v4.1 checks
with tempfile.TemporaryDirectory() as tmp:
    # 17. an old failure followed by clean reports: shown as history, streak counted after it
    bad = (("192.0.2.10", 1, "fail", "fail"),)
    out, issues = run(files(tmp, [report(0, "a", rows=bad), report(5, "b"), report(20, "c")]))
    ok &= check("old failure shown as history", "Earlier failures: 1 message(s), last on 2026-10-02" in out, out)
    ok &= check("clean streak counted after the failure",
                "READY to move to p=quarantine" in out and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 18. a young streak after a failure waits for 14 clean days
    bad = (("192.0.2.10", 1, "fail", "fail"),)
    out, issues = run(files(tmp, [report(0, "a"), report(10, "b", rows=bad), report(15, "c")]))
    ok &= check("young clean streak -> wait", "NOT READY YET" in out and "5 day(s) of clean reports" in out, out)

# 19-20. failure reasons in plain words
rec = {"header_from": "example.com", "results": [
    ("dkim", "example-com.20260101.provider.example", "pass", "x"),
    ("spf", "relay.example.org", "softfail", None)]}
why = d.why_failed(rec)
ok &= check("reason: provider-only DKIM", "not your domain" in why, why)
ok &= check("reason: SPF on a relay", "forwarder or relay" in why, why)


def raw_name(org, day, ext):
    begin = BASE + day * DAY
    return f"{org}!example.com!{begin}!{begin + DAY - 1}{ext}"


def plain_setup(tmp, domain_file=True):
    src, dest = Path(tmp) / "Downloads", Path(tmp) / "Records"
    (dest / "Reports").mkdir(parents=True); src.mkdir()
    if domain_file:
        (dest / "domain.txt").write_text("example.com  # this folder's domain\n")
    return src, dest


with tempfile.TemporaryDirectory() as tmp:
    # 21. the same report as .zip and .xml: the .zip is filed, the .xml archived
    src, dest = plain_setup(tmp)
    xml = report(4, "Z")
    (src / raw_name("mail.example.net", 4, ".xml")).write_text(xml)
    with zipfile.ZipFile(src / raw_name("mail.example.net", 4, ".zip"), "w") as z:
        z.writestr("r.xml", xml)
    out, problems, _ = file_run(src, dest, True)
    names = [p.name for p in (dest / "Reports").iterdir()]
    ok &= check("zip filed, xml archived", names and names[0].endswith(".zip")
                and [p.suffix for p in (dest / "_Archive").iterdir()] == [".xml"], out)

with tempfile.TemporaryDirectory() as tmp:
    # 22-23. reporter from the file name; two same-day reports never collide
    src, dest = plain_setup(tmp)
    for org, rid in (("aol.example", "A1"), ("yahoo.example", "Y1")):
        xml = report(6, rid).replace("mail.example.net", "Yahoo")
        (src / raw_name(org, 6, ".xml")).write_text(xml)
    (src / raw_name("yahoo.example", 6, " (1).xml")).write_text(report(6, "Y2"))
    out, problems, _ = file_run(src, dest, True)
    names = " | ".join(sorted(p.name for p in (dest / "Reports").iterdir()))
    ok &= check("reporter named from the file", "— Aol —" in names and "— Yahoo —" in names, out)
    ok &= check("same-day reports get distinct names", problems == 0
                and len(list((dest / "Reports").iterdir())) == 3, out)

with tempfile.TemporaryDirectory() as tmp:
    # 24. an unreadable report file in Downloads counts as a problem (exit 1)
    src, dest = plain_setup(tmp)
    (src / raw_name("mail.example.net", 2, ".zip")).write_bytes(b"PK not really a zip")
    out, problems, _ = file_run(src, dest, True)
    ok &= check("unreadable file -> problem", problems == 1 and "Could not read" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 25. DMARC_RECORDS supplies --to and --history; filing prints NEW SENDER
    import os
    src, dest = plain_setup(tmp)
    with zipfile.ZipFile(src / raw_name("mail.example.net", 3, ".zip"), "w") as z:
        z.writestr("r.xml", report(3, "E"))
    script = Path(__file__).resolve().parent.parent / "dmarc_read_v4_6.py"
    env = dict(os.environ, DMARC_RECORDS=str(dest))
    run_ = subprocess.run([sys.executable, str(script), "--file", str(src), "--yes"],
                          capture_output=True, text=True, env=env)
    ok &= check("DMARC_RECORDS used for --to", run_.returncode == 0
                and len(list((dest / "Reports").iterdir())) == 1, run_.stdout + run_.stderr)
    ok &= check("filing prints NEW SENDER", "NEW SENDER  192.0.2.10" in run_.stdout
                and (dest / "dmarc_history.json").exists(), run_.stdout + run_.stderr)

# ---------------------------------------------------------------- v4.2 checks
with tempfile.TemporaryDirectory() as tmp:
    # 26. --file leaves another domain's report where it is
    src, dest = plain_setup(tmp)
    with zipfile.ZipFile(src / raw_name("mail.example.net", 3, ".zip"), "w") as z:
        z.writestr("r.xml", report(3, "OWN"))
    with zipfile.ZipFile(src / raw_name("mail.example.net", 4, ".zip").replace("example.com", "client.example"), "w") as z:
        z.writestr("r.xml", report(4, "CLI", dom="client.example"))
    out, problems, _ = file_run(src, dest, True)
    ok &= check("other domain not filed", "Not filed:" in out and "client.example" in out and problems == 0
                and len(list((dest / "Reports").iterdir())) == 1
                and any("client.example" in p.name for p in src.iterdir()), out)

with tempfile.TemporaryDirectory() as tmp:
    # 27. a new records folder with no domain.txt and nothing filed refuses to guess
    src, dest = plain_setup(tmp, domain_file=False)
    with zipfile.ZipFile(src / raw_name("mail.example.net", 3, ".zip"), "w") as z:
        z.writestr("r.xml", report(3, "N"))
    out, problems, _ = file_run(src, dest, True)
    ok &= check("no domain set -> nothing filed", "Not filing" in out and problems == 1
                and not list((dest / "Reports").iterdir()), out)

# 28. the records domain is taken from domain.txt, else from what is already filed
with tempfile.TemporaryDirectory() as tmp:
    reps = [d.parse_report(p) for p in files(tmp, [report(0, "a"), report(1, "b")])]
    ok &= check("domain inferred from filed reports", d.records_domain(tmp, reps) == "example.com", "")
    (Path(tmp) / "domain.txt").write_text("# comment\nClient.Example.\n")
    ok &= check("domain.txt wins", d.records_domain(tmp, reps) == "client.example", "")

with tempfile.TemporaryDirectory() as tmp:
    # 29-30. two domains: one summary each; --domain keeps one
    paths = files(tmp, [report(0, "a"), report(20, "b"), report(5, "c", dom="client.example")])
    script = Path(__file__).resolve().parent.parent / "dmarc_read_v4_6.py"
    clean_env = {k: v for k, v in os.environ.items() if k != "DMARC_RECORDS"}
    run_ = subprocess.run([sys.executable, str(script), "--summary", *paths],
                          capture_output=True, text=True, env=clean_env)
    ok &= check("two domains -> two summaries", "one summary each" in run_.stdout
                and run_.stdout.count("Domain:") == 2, run_.stdout + run_.stderr)
    run_ = subprocess.run([sys.executable, str(script), "--summary", "--domain", "example.com", *paths],
                          capture_output=True, text=True, env=clean_env)
    ok &= check("--domain keeps one domain", "Left out reports for other domains: client.example" in run_.stdout
                and run_.stdout.count("Domain:") == 1, run_.stdout + run_.stderr)

with tempfile.TemporaryDirectory() as tmp:
    # 31. DMARC_RECORDS summary uses the folder's own domain, history and Reports
    src, dest = plain_setup(tmp)
    for i, (dom, rid) in enumerate((("example.com", "x1"), ("client.example", "x2"))):
        with zipfile.ZipFile(dest / "Reports" / f"r{i}.zip", "w") as z:
            z.writestr("r.xml", report(i, rid, dom=dom))
    env = dict(os.environ, DMARC_RECORDS=str(dest))
    run_ = subprocess.run([sys.executable, str(script), "--summary"],
                          capture_output=True, text=True, env=env)
    ok &= check("records summary: own domain only", "Left out reports for other domains: client.example" in run_.stdout
                and "History started: 1 report(s)" in run_.stdout
                and (dest / "dmarc_history.json").exists(), run_.stdout + run_.stderr)

# ---------------------------------------------------------------- v4.3 checks
OUTSIDER = ("203.0.113.50", 1, "fail", "fail", SOFTFAIL)   # no PTR, nothing signed

with tempfile.TemporaryDirectory() as tmp:
    # 44-47. an outsider's unsigned failing mail is listed but does not block
    rows = (("192.0.2.10", 2, "pass", "pass"), OUTSIDER)
    out, issues = run(files(tmp, [report(0, "a"), report(3, "b", rows=rows), report(20, "c")]))
    ok &= check("outsider listed as UNAUTH", "UNAUTH   203.0.113.50" in out
                and "Unknown senders: 0" in out and "Unauthorized senders: 1" in out, out)
    ok &= check("outsider does not block", "READY to move to p=quarantine" in out and issues == 0, out)
    ok &= check("check-first line shown", "Check first: 1 unauthorized sender(s)" in out, out)
    ok &= check("reason: likely someone else", "likely someone else using your domain (a spoof)" in out
                and "forwarder or relay" not in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 48. an outsider in the newest report does not block or restart the count
    rows = (("192.0.2.10", 2, "pass", "pass"), OUTSIDER)
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]))
    ok &= check("outsider in the newest report", "READY to move to p=quarantine" in out and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 49. an unknown sender whose mail passes still blocks
    rows = (("192.0.2.10", 2, "pass", "pass"), ("198.51.100.9", 1, "pass", "pass"))
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]))
    ok &= check("unknown passing sender still blocks", "Verdict: NOT READY." in out
                and "Unknown senders: 1" in out and "UNAUTH" not in out and issues == 1, out)

with tempfile.TemporaryDirectory() as tmp:
    # 50. a known sender that fails unsigned is still your problem, not an outsider
    rows = (("192.0.2.10", 1, "fail", "fail", SOFTFAIL),)
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]))
    ok &= check("known sender failing still blocks", "Verdict: NOT READY." in out
                and "UNAUTH" not in out and issues == 1, out)

with tempfile.TemporaryDirectory() as tmp:
    # 51. an unknown sender with some passing mail is never UNAUTH
    rows = (("198.51.100.9", 1, "pass", "pass"), ("198.51.100.9", 1, "fail", "fail", SOFTFAIL))
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]))
    ok &= check("mixed unknown sender stays UNKNOWN", "UNKNOWN  198.51.100.9" in out
                and "UNAUTH" not in out and issues == 2, out)

with tempfile.TemporaryDirectory() as tmp:
    # 52-53. percentages never round up to 100 when something failed
    big = (("192.0.2.10", 228, "pass", "pass"), OUTSIDER)
    out, _ = run(files(tmp, [report(0, "a", rows=big), report(20, "b")]))
    ok &= check("percent shows 99.x", "passed DMARC: 230 (99.6%), failed: 1" in out, out)
    out, _ = run(files(tmp, [report(0, "a"), report(20, "b")]))
    ok &= check("percent 100 only when all passed", "(100%), failed: 0" in out, out)

# ---------------------------------------------------------------- v4.4 checks
SIGNED_SPOOF = ("198.51.100.9", 1, "fail", "fail", OTHER_SIG, SOFTFAIL)   # signs with its own domain

with tempfile.TemporaryDirectory() as tmp:
    # 54-56. a signed outsider blocks until it is on the not-ours list
    rows = (("192.0.2.10", 2, "pass", "pass"), SIGNED_SPOOF)
    paths = files(tmp, [report(0, "a"), report(3, "b", rows=rows), report(20, "c")])
    out, issues = run(paths)
    ok &= check("signed outsider blocks without the list", "UNKNOWN  198.51.100.9" in out and issues == 1, out)
    out, issues = run(paths, ["198.51.100.9"])
    ok &= check("not-ours by address does not block", "NOTOURS  198.51.100.9" in out
                and "Not-ours senders: 1" in out and "Unknown senders: 0" in out
                and "READY to move to p=quarantine" in out and issues == 0, out)
    ok &= check("reason notes the not-ours list", "on your not-ours list" in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 57. the list also takes a reverse-DNS domain
    rows = (("192.0.2.10", 2, "pass", "pass"), SIGNED_SPOOF)
    out, issues = run(files(tmp, [report(0, "a"), report(3, "b", rows=rows), report(20, "c")]), ["example.biz"])
    ok &= check("not-ours by domain", "NOTOURS  198.51.100.9" in out and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 58. a not-ours sender whose mail PASSED is the worst case: it blocks loudly
    rows = (("192.0.2.10", 2, "pass", "pass"), ("198.51.100.9", 1, "pass", "pass"))
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b", rows=rows)]), ["198.51.100.9"])
    ok &= check("not-ours sender that passes blocks", "Verdict: NOT READY." in out
                and "sent mail that PASSED" in out and issues == 1, out)

with tempfile.TemporaryDirectory() as tmp:
    # 59. a known sender stays known even if it is also on the not-ours list
    out, issues = run(files(tmp, [report(0, "a"), report(20, "b")]), ["192.0.2.10"])
    ok &= check("known wins over not-ours", "NOTOURS" not in out and "known    192.0.2.10" in out
                and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 60. an empty list changes nothing (same as 4.3)
    rows = (("192.0.2.10", 2, "pass", "pass"), OUTSIDER)
    out, issues = run(files(tmp, [report(0, "a"), report(3, "b", rows=rows), report(20, "c")]), [])
    ok &= check("empty not-ours list changes nothing", "UNAUTH   203.0.113.50" in out
                and "Not-ours" not in out and issues == 0, out)

with tempfile.TemporaryDirectory() as tmp:
    # 61. not_ours.txt in the records folder is picked up by --to
    src, dest = plain_setup(tmp)
    with zipfile.ZipFile(dest / "Reports" / "r0.zip", "w") as z:
        z.writestr("r.xml", report(0, "n1", rows=(SIGNED_SPOOF,)))
    (dest / "not_ours.txt").write_text("# checked: not ours\n198.51.100.9\n")
    run_ = subprocess.run([sys.executable, str(script), "--summary", "--to", str(dest)],
                          capture_output=True, text=True, env=clean_env)
    ok &= check("not_ours.txt read from the records folder", "NOTOURS  198.51.100.9" in run_.stdout
                and "Not-ours senders: 1" in run_.stdout, run_.stdout + run_.stderr)

# ---------------------------------------------------------------- v4.5 checks
with tempfile.TemporaryDirectory() as tmp:
    # 62. moving to quarantine: pct is optional and the RFC 9989 caveat is stated with it
    out, _ = run(files(tmp, [report(0, "a"), report(20, "b")]))
    ok &= check("pct offered as optional, with the caveat", "optional: add pct=25" in out
                and "RFC 9989 removed the tag" in out and "start with pct=25" not in out, out)

with tempfile.TemporaryDirectory() as tmp:
    # 63. removing pct: the same fact, worded the same way
    out, _ = run(files(tmp, [report(0, "a", "quarantine", 25), report(20, "b", "quarantine", 25)]))
    ok &= check("remove-pct advice agrees", "READY to remove pct for full p=quarantine" in out
                and "RFC 9989 removed the pct tag" in out and "already ignore it" in out, out)

# ---------------------------------------------------------------- v4.6 checks
from datetime import date
FWD_SPF = "<spf><domain>fwd.example.org</domain><result>pass</result></spf>"
OWN_SIG = "<dkim><domain>example.com</domain><result>pass</result><selector>s1</selector></dkim>"

with tempfile.TemporaryDirectory() as tmp:
    # 64-66. forwarded mail is counted; domains only with --forwarded
    rows = (("192.0.2.10", 5, "pass", "pass"), ("192.0.2.20", 3, "pass", "fail", OWN_SIG, FWD_SPF))
    paths = files(tmp, [report(0, "a", rows=rows), report(20, "b")])
    out, issues = run(paths)
    ok &= check("forwarded mail counted", "Forwarded: 3 message(s) passed on your DKIM" in out
                and issues == 0, out)
    ok &= check("domains hidden by default", "fwd.example.org" not in out.split("Forwarded:")[-1]
                and "--forwarded names the domains" in out, out)
    reps = d.drop_duplicates([d.parse_report(p) for p in paths])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        d.summarize(reps, {ip: FAKE[ip] for ip in ("192.0.2.10", "192.0.2.20")}, KNOWN,
                    show_forwarded=True)
    ok &= check("--forwarded names the domain", "3 message(s): SPF checked fwd.example.org"
                in buf.getvalue(), buf.getvalue())

with tempfile.TemporaryDirectory() as tmp:
    # 67. no forwarded mail -> no line
    out, _ = run(files(tmp, [report(0, "a"), report(20, "b")]))
    ok &= check("no forwarded line when none", "Forwarded:" not in out, out)

# 68-73. a confirmed sender is remembered when a later lookup fails
hist = {"reports": {}, "senders": {}}
day1, day2 = date(2026, 11, 11), date(2026, 11, 12)
looks = {"192.0.2.20": ("fwd.example.org", True)}
ok &= check("confirmed lookup is recorded", d.recall(hist, looks, day1) == {}
            and hist["senders"]["192.0.2.20"] == {"name": "fwd.example.org", "confirmed": "2026-11-11"}, str(hist))
looks = {"192.0.2.20": ("fwd.example.org", False)}
used = d.recall(hist, looks, day2)
ok &= check("failed forward lookup uses the remembered name", used == {"192.0.2.20": "2026-11-11"}
            and looks["192.0.2.20"] == ("fwd.example.org", True), str(looks))
looks = {"192.0.2.20": ("lookup timed out", False)}
ok &= check("timed-out lookup uses the remembered name", bool(d.recall(hist, looks, day2))
            and looks["192.0.2.20"] == ("fwd.example.org", True), str(looks))
looks = {"192.0.2.20": ("mail.elsewhere.example", False)}
ok &= check("a different name today is not remembered away", d.recall(hist, looks, day2) == {}
            and looks["192.0.2.20"] == ("mail.elsewhere.example", False), str(looks))
looks = {"192.0.2.20": ("fwd.example.org", False)}
ok &= check("memory expires", d.recall(hist, looks, date(2026, 12, 20)) == {}
            and looks["192.0.2.20"][1] is False, str(looks))
looks = {"203.0.113.50": ("no PTR record", False)}
ok &= check("never-confirmed sender stays unconfirmed", d.recall(hist, looks, day2) == {}
            and looks["203.0.113.50"][1] is False, str(looks))

with tempfile.TemporaryDirectory() as tmp:
    # 74-75. the summary says so, and the verdict does not flip
    rows = (("192.0.2.10", 2, "pass", "pass"), ("192.0.2.20", 1, "pass", "fail", OWN_SIG, FWD_SPF))
    reps = [d.parse_report(p) for p in files(tmp, [report(0, "a", rows=rows), report(20, "b")])]
    looks = {"192.0.2.10": FAKE["192.0.2.10"], "192.0.2.20": ("fwd.example.org", False)}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        bad = d.summarize(reps, dict(looks), KNOWN)
    ok &= check("without memory a failed lookup blocks", bad == 1 and "UNKNOWN  192.0.2.20" in buf.getvalue(), buf.getvalue())
    hist = {"reports": {}, "senders": {"192.0.2.20": {"name": "fwd.example.org",
                                                      "confirmed": str(d.datetime.now(d.timezone.utc).date())}}}
    used = d.recall(hist, looks)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        good = d.summarize(reps, looks, KNOWN, remembered=used)
    out = buf.getvalue()
    ok &= check("with memory the verdict holds", good == 0 and "known    192.0.2.20" in out
                and "lookup failed today; last confirmed" in out
                and "Lookups that failed today: 1" in out, out)

# 4.6: a DMARC record that does not start exactly with v=DMARC1
def dns_run(dmarc_txt):
    table = {"example.com": ["v=spf1 include:_spf.example.net ~all"],
             "s1._domainkey.example.com": ["v=DKIM1; k=rsa; p=QUJD"],
             "_dmarc.example.com": dmarc_txt}
    real = d.dig_txt
    d.dig_txt = lambda name, server=None: table.get(name, [])
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            n = d.check_dns("example.com", "s1")
    finally:
        d.dig_txt = real
    return buf.getvalue(), n

out, n = dns_run([" v=DMARC1; p=none; rua=mailto:reports@example.com"])
ok &= check("leading space in the DMARC record is named", n == 1
            and "does not start exactly with v=DMARC1" in out and "As published: p=none" in out
            and "0 DMARC records" not in out, out)
out, n = dns_run(["v=DMARC1; p=none; rua=mailto:reports@example.com"])
ok &= check("a correct DMARC record still passes", n == 0 and "DMARC OK: p=none" in out, out)
out, n = dns_run([])
ok &= check("no DMARC record still says 0 records", n == 1 and "0 DMARC records" in out, out)

print("ALL PASSED" if ok else "SOME TESTS FAILED")
sys.exit(0 if ok else 1)
