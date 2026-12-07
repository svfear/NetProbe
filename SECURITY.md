# Security policy

NetProbe scans networks, and it also parses text that strangers write. Both
sides of that are worth reporting bugs about.

## Reporting a vulnerability

Open a private advisory at
https://github.com/svfear/NetProbe/security/advisories/new, or email the
address on the commit history. Please do not open a public issue for anything
that could get someone hurt before it is fixed.

Useful in a report:

- the version (`netprobe --version`) and the Python version
- what you scanned, or the exact banner/response that triggered it
- the command line, and the report file if the bug is in the output
- what you expected instead

## Scope

In scope:

- crashes, hangs or unbounded memory use triggered by a scanned host
- a scanned host getting code, markup, formulas or terminal escapes into a
  report, a log line or the terminal
- the scanner sending traffic it was not asked to send
- anything that makes a report say something untrue about a port

Out of scope:

- using the scanner without permission. That is the operator's problem, not a
  vulnerability, and it is not a supported use.
- the absence of OS detection, IPv6, host discovery or evasion. Those are
  documented as not implemented.
- findings in dependencies that are already public; report them upstream.

## Supported versions

This is a single-maintainer project. Fixes land on `main`; there are no
backports.
