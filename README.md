# NetProbe

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Licence: MIT](https://img.shields.io/badge/licence-MIT-green) ![Last commit](https://img.shields.io/github/last-commit/svfear/NetProbe) ![tests](https://github.com/svfear/NetProbe/actions/workflows/ci.yml/badge.svg) ![PyPI](https://img.shields.io/pypi/v/netprobe-scanner)

![NetProbe](https://raw.githubusercontent.com/svfear/NetProbe/main/netprobe-banner.png)

An async Python port scanner and service fingerprinter for authorised testing.

`async` · Python 3.10+ · TCP connect, TCP SYN (root), UDP · service fingerprinting · table / JSON / CSV / HTML output

## Install

```bash
pip install netprobe-scanner
```

![Install NetProbe](https://raw.githubusercontent.com/svfear/NetProbe/main/netprobe-install-demo.gif)

A real install and a real scan: `pip install netprobe-scanner`, `netprobe --version`, then two ports on scanme.nmap.org.

```bash
netprobe scanme.nmap.org -p 22,80
```

The distribution is `netprobe-scanner`; the command you type is `netprobe`, and the import package is `scanner`.

![NetProbe demo](https://raw.githubusercontent.com/svfear/NetProbe/main/netprobe-demo.gif)

A real run on a local test host: a SYN scan reporting an open port, a UDP scan without root, nmap refusing the same UDP scan, and one -sV run writing all four report formats.

An async port scanner and service fingerprinter written in Python, built as a study in scan engineering: how a scanner paces itself, how it reads a banner, how it decides a port is open, closed or filtered, and how it reports what it found.

It is not a replacement for nmap, and the benchmark below says so with numbers.

> **Authorised use only.** Scan systems you own or have written permission to test. Unauthorised scanning is illegal in most jurisdictions and a breach of most acceptable-use policies. You are responsible for where you point it.

---

## What it does

- **TCP connect scan** (`-sT`, the default). Plain sockets, no root needed.
- **TCP SYN scan** (`-sS`). Half-open via scapy, needs `CAP_NET_RAW` or root. Replies are matched to the probe by port before they count, and the half-open connection is torn down with the right sequence number. Without privileges the scanner falls back to connect scan, warns on stderr, and the report says which technique actually ran.
- **UDP scan** (`-sU`). Unprivileged, `connect()`-style. Protocol-aware payloads for DNS (53), NTP (123) and SNMP (161), a 4-byte payload everywhere else. Open / closed / open|filtered from the response, the ICMP unreachable, or the timeout.
- **Service and version detection** (`-sV`). Four stages: null probe, protocol probes, TLS inspection, then a port-number heuristic. Signatures live in `scanner/data/fingerprints.yaml` (7 probes, 39 match rules, 27 port hints) so a new signature does not mean touching Python.
- **TLS inspection** (`--tls-info`, which implies `-sV`). Subject, issuer, SANs, negotiated version and cipher, read from the peer certificate even though the scanner does not trust it.
- **Rate limiting** (`--rate-limit`). Token bucket, connections per second.
- **Adaptive timeouts** (`-T0`–`-T5`). Timeout follows observed RTT with a Jacobson/Karels style estimate, clamped per timing profile, or a fixed `--timeout`.
- **Four output formats from one run**: table on stdout, plus `-oN` text, `-oJ` JSON, `-oC` CSV, `-oH` HTML.

### What it deliberately does not do

No OS fingerprinting. No host discovery (it scans every address you give it, like `-Pn`). No IPv6. No script engine. No decoys, fragmentation or evasion. No XML output. No resume.

---

**From source**, if you would rather build it yourself:

```bash
git clone https://github.com/svfear/NetProbe.git
cd NetProbe
python3 -m venv .venv && . .venv/bin/activate
pip install .
```

Or from the checkout, editable, if you plan to change it:

```bash
pip install -e .
```

Requires Python 3.10 or newer. Dependencies: `scapy`, `pyyaml`, `rich`.

The signature database is package data, so it travels with an installed copy; `python -c "import scanner, pathlib; print(pathlib.Path(scanner.__file__).parent / 'data' / 'fingerprints.yaml')"` prints the path it loaded.

SYN scan (`-sS`) additionally needs raw socket access: root on Linux/macOS, Npcap plus an elevated shell on Windows. Everything else runs unprivileged.

---

## Quick start

```bash
# default: TCP connect scan of the top 100 ports
netprobe 192.168.1.10

# or without the console script
python3 -m scanner 192.168.1.10
```

Sample output from a local test host:

```
╭─────────────────────────────────────────────── Scan Summary ───────────────────────────────────────────────╮
│ NetProbe Scan Report                                                                                       │
│ Technique: TCP Connect                                                                                     │
│ Start: 2026-12-07T09:36:11.970343+00:00                                                                    │
│ End:   2026-12-07T09:36:12.110316+00:00                                                                    │
│ Duration: 0.14s                                                                                            │
│ Hosts: 1                                                                                                   │
╰────────────────────────────────────────────────────────────────────────────────────────────────────────────╯

Host: 127.0.0.1
PORT      STATE     SERVICE           PRODUCT                 VERSION         CONF  REASON
2270      open      ssh               OpenSSH                 9.6              95%  connection established
8445      open      ssl/tls           TLS (TLSv1.3)                            55%  connection established
                                      TLS: TLSv1.3 |
                                      TLS_AES_256_GCM_SHA384
                                      | CN=probe.local
```

---

## Usage

**Targets**: address, hostname, CIDR, or a file (one per line, `#` comments allowed).

```bash
netprobe 10.0.0.5
netprobe example.com
netprobe 10.0.0.0/24
netprobe -iL targets.txt
```

A line in a target file that is not a usable target is an error, not a silent skip: the scan stops and tells you which line. CIDRs are capped at 65,536 addresses, so a mistyped range is refused instead of eating the machine. The target x port product is not capped: probes are fed to a fixed pool of workers, so a very large run is slow rather than fatal, and the CLI says so before it starts.

**Ports**: list, range, or the most frequent ports.

```bash
netprobe 10.0.0.5 -p 22,80,443
netprobe 10.0.0.5 -p 1-1024
netprobe 10.0.0.5 --top-ports 50
```

`--top-ports` takes 1 to 100 and slices one ranking (the 100 most frequently open TCP ports, from nmap-services 7.95), so asking for more ports never drops one that a smaller number scanned. The ranking is by frequency, not by usefulness: `--top-ports 20` stops at port 135, so it does not include 443. For a targeted scan, write the ports out with `-p`.

**Technique**: one at a time.

```bash
netprobe 10.0.0.5 -sT      # connect scan (default)
netprobe 10.0.0.5 -sS      # SYN scan, needs root/CAP_NET_RAW
netprobe 10.0.0.5 -sU      # UDP
```

**Service detection and TLS**:

```bash
netprobe 10.0.0.5 -p 22,80,443 -sV
netprobe 10.0.0.5 -p 443 -sV --tls-info
netprobe 10.0.0.5 -p 443 --tls-info     # same thing: --tls-info implies -sV
```

**Timing** (default `-T3`):

| Flag | Profile | Parallel probes | Initial timeout | Max timeout | Host delay |
|---|---|---|---|---|---|
| `-T0` | paranoid | 1 | 15 s | 15 s | 300 s |
| `-T1` | sneaky | 5 | 10 s | 10 s | 15 s |
| `-T2` | polite | 25 | 5 s | 5 s | 0.4 s |
| `-T3` | normal | 100 | 1.5 s | 3 s | none |
| `-T4` | aggressive | 500 | 0.5 s | 1.2 s | none |
| `-T5` | insane | 1500 | 0.3 s | 0.5 s | none |

The host delay is paid once per host, before its first probe, which is what `-T0` and `-T1` are for; a `-T0` run against three hosts sits for fifteen minutes before it sends anything. Use `--timeout` when you want one fixed timeout for every probe instead of the adaptive estimate.

**Rate limit and retries**:

```bash
netprobe 10.0.0.5 -p 1-1024 --rate-limit 50 --retries 2
```

**All four reports from one scan**:

```bash
netprobe 10.0.0.5 -p 1-1024 -sV -oN report.txt -oJ report.json -oC report.csv -oH report.html
```

The HTML report is one self-contained file: summary cards, one card per host, a row per open port, and a TLS panel where TLS was inspected. It makes no network requests when you open it, including no web fonts.

**Verbosity**: `-v` info, `-vv` or `--debug` debug. Progress bars and logging go to stderr, the report table to stdout, so `netprobe host -p 1-1024 > out.txt` keeps the report clean.

`netprobe --version` prints the version.

---

## Reports and hostile services

Everything a scanned host sends is data, not markup. Banners, `Server:` headers and certificate fields are flattened to one printable line, control characters and terminal escapes are removed, and each report escapes what it writes: HTML entities in the HTML report, plain text cells in the terminal, and a leading apostrophe on any CSV cell that a spreadsheet would otherwise treat as a formula.

That matters because the scanner reads strings a stranger wrote. A service that answers `SSH-2.0-<img src=x onerror=...>` puts that text in your report as text, and a banner containing a stray `[/bold]` no longer aborts the run.

---

## Threat model

What this scanner trusts, and what it does not.

- **It trusts you.** Targets, ports, timing, output paths and the signature file
  are yours to set. `scanner/data/fingerprints.yaml` is data, but its regexes
  run inside the scanner, so treat it like configuration: it comes from the
  repository, not from the internet.
- **It does not trust the target.** Everything a scanned host sends is data:
  banners, `Server:` headers, TLS certificate fields, ICMP messages, DNS
  answers. None of it is executed, and none of it is interpreted as markup.
  That is why the escaping in the previous section exists: a scanned service
  chooses text that lands in your terminal, your HTML report and your CSV, and
  the scanner's job is to make sure that text stays text.
- **It does not authenticate anything.** A report records what a host claimed,
  not what is true. A service can lie in its banner, and a firewall can lie
  about a port being closed. Treat findings as evidence to check, not as
  proof.
- **It talks to nothing else.** No telemetry, no update check, no network
  access beyond the scan you asked for. The HTML report makes no requests when
  you open it.
- **It is not a sandbox.** Reports are plain files on disk, and what your
  browser does with an HTML file is your browser's business. The scanner's
  part is to hand it nothing but escaped text.

---

## Tests

```bash
pip install -e ".[dev]"
pytest -q
pytest -q --cov=scanner --cov-report=term-missing
```

142 tests, 84% line coverage: the port, target and text sanitisers, the fingerprint matcher (including a malformed regex and the confidence ordering), the timing profiles, the connect scanner against a mocked `asyncio.open_connection` (open, refused, timeout with retries, the loopback self-connection case), the SYN response classifier and its capture filter, all four report formatters against hostile input, the CLI argument handling, and the orchestrator (fixed timeout, host delay once per host, effective technique, worker pool concurrency, duplicate targets, concurrent detection).

The paths that need a live peer run against one: `tests/test_live_paths.py` starts a UDP responder, an SSH banner server, an HTTP server and a TLS server on the loopback interface, and asserts what the scanner reports for each. That covers UDP open, closed and silent, service detection through both the null probe and a protocol probe, TLS certificate decoding including a subject alternative name that contains markup, and the detector's TLS fallback. The certificate pair in `tests/data` is a throwaway generated for those tests.

Everything runs in CI on every push and pull request, on Python 3.10, 3.11 and 3.12, and the workflow also builds the wheel and fails if the signature database is missing from it.

---

## Benchmark: NetProbe against nmap

Both tools doing the same thing: TCP connect scan, same target, same port range, same `-T4`, same machine, same network. Three runs each, median, wall clock measured around the whole process (interpreter start-up included). Every command is written out below so you can repeat it.

A separate four-port discovery and service-detection comparison, with raw results and limitations, is documented in [docs/BENCHMARK.md](docs/BENCHMARK.md).

| Target | Ports | NetProbe `-sT -T4` | nmap 7.95 `-sT -Pn -n -T4` | Ratio |
|---|---|---|---|---|
| `127.0.0.1` (local test host, 3 services) | 1–32767 | **6.73 s** | **0.34 s** | nmap 20× faster |
| `scanme.nmap.org` (19 ms RTT) | 1–65535 | **18.1 s** | **8.3 s** | nmap 2.2× faster |

```bash
# NetProbe
netprobe 127.0.0.1 -p 1-32767 -T4
netprobe scanme.nmap.org -p 1-65535 -T4

# nmap
nmap -sT -Pn -n -p 1-32767 -T4 127.0.0.1
nmap -sT -Pn -n -p 1-65535 -T4 scanme.nmap.org
```

Both tools found the same open ports on both targets (localhost: 8080, 12222, 18080; scanme: 22, 80, 9929, 31337).

**nmap is faster, and on loopback it is much faster.** That is the honest result. nmap is C, it has twenty-five years of pacing work behind it, and its connect scan runs at roughly 98,000 connections per second on loopback against NetProbe's 4,900. On a real network the gap narrows to 2.2× because the network, not the tool, sets the pace: 65,535 ports at 19 ms RTT is mostly waiting.

### Notes on method

- **Why 1–32767 for the local test.** The kernel hands out ephemeral source ports from 32768–60999. A connect scan across that range can meet one of its own outbound sockets in a TCP simultaneous open. The scanner now detects and reports those as closed, but the benchmark numbers were taken with the range that avoids the race entirely, so they are not flattered by the fix.
- **Both tools unprivileged.** Without root, nmap can only do `-sT`, which is why the comparison is connect against connect. `-sS` was not compared: it needs `CAP_NET_RAW` on both sides, which this machine did not have.
- **No host discovery on either side.** nmap gets `-Pn` because NetProbe does no discovery; without it nmap would ping first and the two would be measuring different things.
- **`-n` on nmap.** No reverse DNS, matching NetProbe, which does not do it either.
- **Timing template matched at `-T4`.** Both tools' `-T4`, not nmap's default `-T3`.
- **`scanme.nmap.org`** is Nmap's public test host, published for exactly this purpose. It was scanned a handful of times, at `-T4`, with no service detection.
- **One vCPU.** The numbers above were taken on a single-core sandbox with nothing else running, so the ratios are stable but the absolute seconds are not a promise.
- **Start-up is included.** A NetProbe run pays ~0.4 s of Python interpreter start-up before the first socket opens; that is part of what a user waits for, so it is in the number.

### One measurement artefact worth knowing

A full 65,535-port connect sweep leaves tens of thousands of sockets in `TIME_WAIT`. If nmap runs immediately after such a sweep, it spends about a second waiting for source ports and reports ~1.2 s instead of its usual ~0.2 s. NetProbe closes its sockets gracefully and leaves them behind; nmap aborts them and does not. The table above uses steady-state numbers.

### Where nmap still wins, and by how much

- **Version detection.** On `scanme.nmap.org`, nmap's `-sV` identified all four open ports including OS hints and CPEs, in 19 s. NetProbe's `-sV` returned in 0.5 s and got two of the four (OpenSSH 6.6.1p1, Apache 2.4.7) and no OS guess. Fewer probes, faster, less thorough.
- **OS fingerprinting.** nmap does it with root. NetProbe has the field in its data model and never fills it.
- **Script engine.** No equivalent.
- **IPv6, host discovery, evasion, XML.** None of these exist here.
- **Raw-socket scanning without root.** nmap's `-sS` and `-sU` refuse to start; NetProbe's UDP scan runs anyway, which is the one place it does something unprivileged nmap cannot.

---

## Where NetProbe is actually useful

- **UDP without root.** `nmap -sU` requires privileges. `netprobe -sU` does not, because it uses connected UDP sockets rather than raw ones. It is less capable than nmap's UDP scan (no ICMP rate limiting awareness, no service version detection over UDP), but it runs as an ordinary user.
- **One command, four report formats.** JSON, CSV, HTML and a table, from the same run, without a second pass or a conversion step, and safe to open afterwards.
- **Fingerprints as data.** 39 match rules in one YAML file, each with a confidence score and a regex; adding a service is a text edit.
- **It is a library.** `ScanOrchestrator` takes targets, ports and a technique and returns a `ScanReport` of dataclasses. Nothing in the scan path is CLI-specific.

---

## Known limitations

- **Service detection stops at 16 ports at a time.** `-sV` fingerprints open ports concurrently, but the ceiling is 16, and `-T0` runs it one port at a time on purpose.
- **Protocol probes are port-gated.** The HTTP probe is only sent to ports 80, 8080, 8000, 8008, 8443, 8888, 3000, 5000 and 9000. A web server on an unusual port stays `unknown` even with `-sV`.
- **UDP has three protocol-specific payloads.** Everything else gets 4 zero bytes, which many UDP services ignore, so expect `open|filtered` on most of them.
- **Fingerprint depth.** A single null probe plus one protocol probe per port will not identify a service that needs a multi-step handshake.
- **A very large run is slow, not fast.** There is no probe ceiling any more: probes are pulled from a bounded queue by a pool the size of the timing profile, so memory stays flat however many probes you ask for. 65,536 targets x 65,535 ports will still take days, and the CLI tells you the number before it starts.
- **The scan is not stealthy.** Ports are probed in ascending order, the HTTP probe sends `User-Agent: NetProbe/1.0`, and there is no jitter or randomisation, so an IDS will see it and a person reading the log will recognise it. `-T0` and `-T1` slow it down; they do not disguise it.
- **The SYN scan needs libpcap for its capture filter.** It filters in the kernel (`tcp port N or icmp`), so a busy link does not flood userspace. Where the filter cannot be compiled the scanner drops it and keeps scanning unfiltered rather than failing the port.
- **The SYN scan is slower than the connect scan.** On the same host, the same 1,024 ports and the same root shell: 2.10 s batched, 3.98 s with `--no-syn-batch`, against 0.13 s for the connect scan. Batching roughly halves it, and it is still about sixteen times slower than connect. The 1.48 s this line used to quote was measured while the source-port bug was making the scan discard every reply, so it was not doing the work and the number was not comparable. It buys a half-open connection and a smaller footprint on the target, not speed: the probe never completes the handshake, so the service on the other end never accepts a connection and has nothing to log. Probes go out a chunk of ports at a time and are matched in one pass; `--no-syn-batch` sends them one at a time, and `-T0` and `-T1` keep batching off.
- **No IPv6, no host discovery, no OS detection, no script engine, no XML output.** See above.

---

## Fixed before the first release

Found while writing the benchmark, the tests and this review, then fixed:

**Scanning**

- **Phantom open ports on loopback.** A connect scan across the kernel's ephemeral range could meet one of its own outbound sockets in a TCP simultaneous open and report a port that nothing was listening on. Self-connections are now detected and reported as closed.
- **`--timeout` did nothing.** It is now a fixed per-probe timeout that overrides the timing profile.
- **`-T0`, `-T1` and `-T2` applied the host delay per port**, so `-T2` on 1,000 ports took over 400 s. The delay is now applied once per host.
- **A SYN scan could not report an open port.** The probe chose its source port with `RandShort()`, a field that re-randomises every time it is read, so each reply was compared against a number that had never been on the wire, discarded, and the port reported `filtered`. The half-open connections were never torn down either. The probe now uses one concrete source port, and a test builds the reply to the port that actually went out.
- **A SYN scan that fell back to connect still reported "Technique: TCP SYN".** The report now shows the technique that actually ran.
- **The SYN scan counted any packet that arrived as an answer.** Replies are now matched to the probe by source and destination port, and the teardown RST carries the acknowledgement number instead of sequence zero.
- **`-sT`, `-sS` and `-sU` could be combined** with the last one silently winning. They are now mutually exclusive.
- **A hostname and its own address as two targets scanned the host twice**, and the second run of results overwrote the first, so a report could pair one host's ports with another's name. Targets are resolved first and each address is scanned once.
- **One run was capped at 250,000 probes.** The cap refused big scans instead of running them; probes now stream to a bounded pool, so the cap is gone and memory stays flat.
- **`-sV` fingerprinted open ports one at a time.** Detection now runs several ports at once, at most 16, and one port failing cannot take the rest of the results with it.
- **`-sV` reused the port probe's timeout.** That timeout is measured from how fast a host completes a handshake, so it lands near 0.1 s at `-T4`, and a service that took 400 ms to say anything was reported `unknown`. Detection now gets the timing profile's maximum per attempt, or `--timeout` if you set one.
- **The SYN sniffer accepted every packet on the interface.** It now filters in the kernel to the probe's reply and to ICMP.

**Input handling**

- **`.gitignore` excluded `tests/`**, which is why the repository had no tests at all while `pyproject.toml` pointed pytest at them.
- **`--top-ports 100` returned 99 ports**, and asking for 21 ports scanned a different set from 20, losing 443, 445, 3306, 3389 and 8080. There is now one ranking and `--top-ports` slices it; out-of-range counts are an error.
- **A dotted quad that is not a valid address** (`10.0.0.256`) was accepted as a hostname and failed later at resolve time. It is now rejected at parse time.
- **A bad line in a target file was skipped silently**, so the report showed nothing for a host the user believed was scanned. It is now an error that names the line.
- **`10.0.0.0/8` expanded to 16.7 million hosts** and took the machine down. CIDRs are capped, probes per run are capped, and IPv6 is refused with a message instead of failing at resolve time.

**Reports**

- **The HTML report ran whatever a scanned service sent.** Product, version, hostname and certificate fields were interpolated unescaped, so a banner could inject script into a report opened in a browser. Every field is escaped now, and the report no longer loads web fonts.
- **A banner containing rich markup crashed the run** with `MarkupError` after the scan had finished, which also skipped every requested report file. Table cells are plain text now.
- **Terminal escape sequences from a banner reached the terminal**, including the ones that retitle a window or write the clipboard. Control characters are stripped where remote text enters the model.
- **CSV cells could be spreadsheet formulas.** A `Server:` header beginning `=` was written as a live formula. Cells that start with `=`, `+`, `-` or `@` are prefixed.
- **The HTML report was missing the TLS subject, issuer and SANs** because verification is disabled, so `getpeercert()` returned an empty dict and the panel showed a placeholder. The certificate is now decoded separately.
- **Reports listed ports in completion order**, which made two runs of the same scan diff badly. Ports are sorted in every format now.

**Project hygiene**

- **No CI.** The suite now runs on every push and pull request on three Python
  versions, and the workflow fails if the built wheel is missing the
  signature database.

**Packaging and identity**

- **The wheel did not include `scanner/data/fingerprints.yaml`**, so `pip install .` produced a scanner that reported `unknown` for every service. The data file is declared as package data and the built wheel is checked.
- **`--acknowledge-disclaimer` was parsed and never read.** A flag that looks like a consent gate and enforces nothing is worse than no flag; it was removed, and the disclaimer is printed on every run.
- **`--tls-info` did nothing on its own**, because all detection was gated on `-sV`. It now implies `-sV`.
- **Version, author and Python version disagreed** between `pyproject.toml`, `scanner/__init__.py`, `models.py`, the CLI banner, the README and the demo. There is one version string, one author, and Python 3.10+ everywhere, which is what the demo was recorded on.

## Roadmap

1. Per-probe port lists for HTTP and friends, so an unusual port still gets probed.
2. IPv6 and host discovery.
3. XML output, for people who already have parsers.
4. Coverage for the error paths that still need a hostile peer: a certificate that fails mid-handshake, a service that closes the connection between probes.

## Contributing

Issues and pull requests are welcome. The suite is the gate: `pip install -e ".[dev]"`, then `pytest -q`. CI runs the same suite on Python 3.10, 3.11 and 3.12, on every push and pull request.

Adding a signature does not mean touching Python. Add a match rule to `scanner/data/fingerprints.yaml`: a pattern, a product and a confidence, plus a version group when the banner carries one. A service that needs its own request gets a new probe. Either way, add a test in the style of the existing ones that feeds it a realistic response.

A pull request should change behaviour only with a test that fails before it and passes after, and should leave the four report formats and their escaping alone unless that is what it is about. Small commits are easier to review than one large one. Contributions are accepted under the MIT licence.

For anything that could get someone hurt before it is fixed, do not open a public issue. Use the private advisory form described in [SECURITY.md](SECURITY.md), which also says what is in scope.

## Licence

MIT. See [LICENSE](https://github.com/svfear/NetProbe/blob/main/LICENSE).

## Credits

Built by Ahmed Mahmoud ([@svfear](https://github.com/svfear)). Signature structure inspired by nmap's `nmap-service-probes`, simplified.
