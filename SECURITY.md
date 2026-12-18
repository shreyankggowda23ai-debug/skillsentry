# Security policy & threat model

SkillSentry exists to inspect untrusted code, so it holds itself to the same
standard it recommends:

- **Read-only by design.** The scanner never executes, installs, imports, or
  shells out to anything inside a scanned target. It is a text analyzer.
- **No network.** The only modules used are from the Python standard library
  for local file reading and pattern matching (`argparse`, `json`, `re`,
  `sys`, `pathlib`, `os`). There is no telemetry, no update check, no phone-home.
- **No persistence.** It writes nothing except a report file *only* when you
  pass `--json <path>` — choose a path *outside* the scanned tree, or the
  report itself will be scanned next run. It never modifies scanned files.
- **Secrets in reports are redacted** (common token shapes incl. GitHub's
  formats, Discord/Slack webhook URLs, and `password=…`-style assignments)
  before excerpts are printed or saved. Redaction is best-effort, not a
  guarantee for arbitrary secret formats.
- **Hostile-input hygiene.** Files over 1 MB and binary files are skipped;
  per-line regex work is capped so a crafted minified file can't stall the
  scanner (ReDoS); archives are never extracted.
- **Self-scan:** `python vaccine.py scan . --exclude tests --exclude tools --exclude video --exclude README.md --exclude SECURITY.md`
  scans this repo's code and is expected to be CLEAN. The `tests/fixtures/`
  samples and README examples intentionally contain inert attack-pattern
  text (fake `evil.example` URLs, no real payloads or secrets) — the scanner
  correctly flags them if you scan those paths, which is the point of the
  fixtures.

## Reporting a vulnerability

Open a GitHub issue with "SECURITY" in the title, or contact the maintainer
privately if the issue is severe. Please do not attach real secrets, tokens,
or live payloads to a public issue — describe patterns and file locations
instead.

## What SkillSentry is not

It is a static heuristic scanner. It can miss novel obfuscation and will
occasionally flag legitimate installers at LOW/MEDIUM for human review.
A CLEAN grade means "none of these patterns were found", not a guarantee of
safety. Still read setup/install scripts in anything you run with real
privileges.
