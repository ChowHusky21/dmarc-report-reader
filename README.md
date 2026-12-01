# dmarc-report-reader

A small command-line tool, written in Python, that turns DMARC aggregate reports into a plain-language summary, says whether a domain looks ready for a stricter policy, and checks the domain's SPF, DKIM and DMARC records. Written and tested on macOS. Versions 3 through 4.6 need one third-party package, `defusedxml` (see Setup).

## Why
Mail providers send DMARC aggregate reports every day. They are XML, built for machines, and easy to ignore. This tool makes them readable so the early warning they carry is not wasted.

## What it does
**Version 1: read reports.** Accepts .xml, .zip or .gz files and prints the reporting period in UTC and Pacific time, each sending server with its DKIM and SPF results (using the receiver's own DMARC evaluation), an optional forward-confirmed reverse-DNS check (`--rdns`), and a pass/fail total.

**Version 2: check records.** `--dns DOMAIN[:SELECTOR]` checks for exactly one SPF record ending in `~all` or `-all`, a published DKIM key at the selector (with a rough key size), and exactly one DMARC record. The selector defaults to `google`.

**Version 3: readiness verdict.**
- `--summary` rolls every report into one view: each sending server once, with message counts, how many passed, and whether it is on your known-senders list.
- The verdict is NOT READY if any message failed DMARC or any sender is unknown. If everything passes but there are fewer than 14 days of reports, it says NOT READY YET. Only after 14 clean days does it say the domain is ready to move to `p=quarantine`, starting at `pct=25`.
- `--dns DOMAIN --authoritative` asks the domain's own name servers instead of a resolver, so you see what the authoritative servers publish.
- Proper command-line handling (`argparse`, `--help`, `--version`) and exit codes: 0 everything passed, 1 something needs attention, 2 usage error.
- Reports are parsed with `defusedxml`, a hardened XML parser, because report files come from outside.
- Reverse-DNS lookups run in parallel with an overall 8-second limit.

**Version 3.1: next-step verdict.**

- Skips duplicate reports (same reporter and report ID), so a file saved twice counts once, and says which file it skipped.
- Shows which days have a report and lists the days without one. A gap is usually a day with no mail, but the list makes a missing file easy to spot.
- Reads the policy each report shows, breaks the totals down by policy, and recommends the next step after the one now in effect: quarantine at `pct=25`, then full quarantine (remove `pct`), then `reject`. It waits until the reports cover 14 days at the current policy, with every message passing.
- First automated checks, in `tests/run_tests.py`.

**Version 4: files reports and remembers senders.**

- `--file FOLDER --to RECORDS` files new reports into `RECORDS/Reports` with dated names and moves copies of reports already filed into `RECORDS/_Archive`. It shows a dry run first and only moves files when you add `--yes`. It never deletes or overwrites.
- `--prefix TEXT` sets the start of each filed name.
- `--history FILE` records every report and sending server. Each run says what is new since the last run and flags any server it has never seen. The history file holds real IP addresses, so keep it with your records, not in the repo.
- A damaged or unreadable report file is reported and skipped instead of stopping the run.
- 25 automated checks in `tests/run_tests.py`.

**Version 4.1: clean streak and failure reasons.**

- The readiness verdict counts the clean reports since the last failure. An older failure is shown as history instead of blocking the verdict for good, and the 14-day count starts after it.
- Each failure gets a plain-words reason, for example that DKIM passed only for the provider's default domain and not for yours (is DKIM signing turned on?), or that SPF was checked against a forwarder or relay.
- `--file` files the .zip copy first when a report arrives twice, names each report by the reporter in the file name so reports from different receivers never share a name, prints `NEW SENDER` lines for servers it has not seen while filing, and exits 1 if a file cannot be read.
- Optional `DMARC_RECORDS` setting: when it is set (in your shell settings, never in the repo), `--to`, `--history` and `--known` default to files in your records folder, and `--summary` with no file names reads your `Reports` folder.
- 36 automated checks in `tests/run_tests.py`.

**Version 4.2: one domain at a time.** For anyone who watches more than one domain. `--file` only files reports for the records folder's own domain (from `domain.txt`, or the domain already filed there), `--summary` gives one summary and verdict per domain, and the history and known senders come from the same records folder as the reports. `--domain` limits a run to one domain.

**Version 4.3: outsiders are not blockers.** An unknown server whose mail was unsigned and failed is listed as `UNAUTH` (someone else using your domain) and no longer holds up the verdict. Failure reasons say so, and percentages never round up to 100.

**Version 4.4: a not-ours list.** `not_ours.txt` in the records folder lists senders you have checked and know are not yours (an address or a domain). They show as `NOTOURS` and do not hold up the verdict, unless any of their mail passed.

**Version 4.5: advice that agrees with itself.** The advice about `pct` is now consistent. `pct=25` is offered as optional when moving to quarantine, with the caveat that RFC 9989 removed the tag, so receivers that follow it ignore `pct` and apply the full policy.

**Version 4.6: forwarded mail, remembered senders, optional reject.**
- A Forwarded line counts mail that passed on your DKIM signature while SPF checked another domain (typical of forwarding). `--forwarded` names those domains.
- A sender the tool has confirmed is remembered for 30 days, so one failed lookup today does not turn a known sender into an unknown one.
- `--dns` says when a DMARC record is published but does not start exactly with `v=DMARC1`.
- At full quarantine, the tool waits 30 clean days and then treats `p=reject` as optional, as RFC 9989 section 7.4 advises for domains whose people send everyday mail.
- 79 automated checks in `tests/run_tests.py`.

## Setup
```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
Keep your known senders in `known_senders.txt` beside the script (one domain per line). Check each sender before adding it.

## Usage
```
python3 dmarc_read_v4_6.py --summary FILE [FILE ...]
python3 dmarc_read_v4_6.py [--rdns] FILE [FILE ...]
python3 dmarc_read_v4_6.py --dns DOMAIN[:SELECTOR] [--authoritative]
```
A three-step routine for new reports (placeholder paths; keep the `export` line in your shell settings, not in the repo):
```
export DMARC_RECORDS=/path/to/your/records
python3 dmarc_read_v4_6.py --file /path/to/downloads          # dry run
python3 dmarc_read_v4_6.py --file /path/to/downloads --yes    # file the reports
python3 dmarc_read_v4_6.py --summary                          # read the filed reports
```
`dmarc_read_v1.py` is the original version 1 and `dmarc_read_v2.py` is version 2 (standard library only), both kept for reference. `dmarc_read_v3.py` is version 3 and `dmarc_read_v3_1.py` is version 3.1. `dmarc_read_v4.py` is version 4 and `dmarc_read_v4_1.py` is version 4.1. `dmarc_read_v4_6.py` is the current version (versions 4.2 to 4.5 are described above but not kept as separate files).

## Tests

    python3 tests/run_tests.py

79 checks on made-up data with placeholder domains and documentation IP ranges. No network needed, but `defusedxml` must be installed. The tests import `dmarc_read_v4_6.py`.

## Sample output
Made-up report, placeholder values only (`sample_report.xml`). Output shown is from version 3:
```
$ python3 dmarc_read_v3.py sample_report.xml
============================================================
File:     sample_report.xml
Reporter: receiver.example.net  ID [redacted]
From:     2026-10-13 00:00 UTC (2026-10-12 17:00 PT)
To:       2026-10-13 23:59 UTC (2026-10-13 16:59 PT)
Policy:   example.com  p=none  pct=100

  Source 192.0.2.10  messages=2  DMARC=PASS  (dkim=pass, spf=pass, action=none)
    Header From: example.com
    DKIM example.com: pass  selector=[redacted]
    SPF  example.com: pass

  Source 192.0.2.77  messages=1  DMARC=PASS  (dkim=pass, spf=fail, action=none)
    Header From: example.com
    DKIM example.com: pass  selector=[redacted]
    SPF  example.com: fail

Total: 3 message(s), 3 passed DMARC, 0 failed
```
The second source shows the common case that looks alarming but is not: SPF fails after a forwarding service re-sends a message, while DKIM survives and DMARC still passes.

## Security design
- Files over 10 MB are refused (zip-bomb guard); a bad file gives a one-line error, not a crash.
- Report XML is parsed with `defusedxml` 0.7.1 so crafted XML (entity expansion and similar) is rejected.
- Domain and selector must match a strict pattern, and name servers are checked against it before use, so something like `evil.com;rm` is refused before anything runs.
- `dig` is called with separate arguments, never through a shell, and its output is only parsed, never executed.

## How it was tested
- Run on three real daily reports (identifying details not published); output checked field by field against the raw XML, and timestamps checked with macOS `date`.
- Version 3 adds six tested parts (parsing, reverse DNS, known senders, summary and verdict, DNS check, command-line handling).
- On my real domain's first 25 days of reports (2026-10-02 to 2026-10-26): 44 messages, 100% passed DMARC, every sender known and forward-confirmed.
- Version 4.6 has 79 checks, all passing, and was run on my real domain's reports.
- On 2026-11-11, with all 61 automated checks of version 4.4 passing, the tool still gave two pieces of advice about the `pct` tag that could not both be right (the flaw was in versions 3.1 to 4.1). I found it by reading two outputs side by side, and version 4.5 fixed it.
- Two real bugs were caught during the version 2 build: a top-level line pasted with an indent (Python accepted it; it would only have failed when `--dns` ran, so a clean syntax check is not proof of correct logic), and two lines joined by a paste followed by an auto-indent slip that Python reported as an IndentationError naming the exact line.

## Limits
- `--dns` needs macOS's built-in `dig`; `--rdns` and `--summary` need network access for reverse DNS.
- The SPF check looks for exactly one record ending in `~all` or `-all`; it does not follow `include:` or `redirect=` or count DNS lookups.
- The DKIM key size is an estimate from the key's length.
- Only the first .xml file inside a zip is read.
- The readiness verdict is a guide, not a guarantee: check each unknown sender yourself before changing policy.

## AI-use disclosure
I built this with help from an AI assistant, which drafted the code. I set up the environment, typed and ran the script, tested it, and checked its output against my own reading of the raw XML.

## License
MIT. See [LICENSE](LICENSE).
