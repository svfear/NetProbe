# NetProbe

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![Licence: MIT](https://img.shields.io/badge/licence-MIT-green) ![Last commit](https://img.shields.io/github/last-commit/svfear/NetProbe)

![NetProbe](netprobe-banner.png)

`async` · Python 3.11+ · TCP connect, TCP SYN (root), UDP · service fingerprinting · table / JSON / CSV / HTML output

![NetProbe demo](netprobe-demo.gif)

*A real run in a terminal: UDP without root, four reports from one scan, and a signature read straight out of the YAML file.*

An async port scanner and service fingerprinter written in Python, built as a study in scan engineering: how a scanner paces itself, how it reads a banner, how it decides a port is open, closed or filtered, and how it reports what it found.

It is not a replacement for nmap, and the benchmark below says so with numbers.

> **Authorised use only.** Scan systems you own or have written permission to test. Unauthorised scanning is illegal in most jurisdictions and a breach of most acceptable-use policies. You are responsible for where you point it.

---

## What it does

- **TCP connect scan** (`-sT`, the default). Plain sockets, no root needed.
- **TCP SYN scan** (`-sS`). Half-open via scapy, needs `CAP_NET_RAW` or root. Without it, the scanner falls back to connect scan and warns on stderr.
- **UDP scan** (`-sU`). Unprivileged, `connect()`-style. Protocol-aware payloads for DNS (53), NTP (123) and SNMP (161), a 4-byte payload everywhere else. Open / closed / open|filtered from the response, the ICMP unreachable, or the timeout.
- **Service and version detection** (`-sV`). Four stages: null probe, protocol probes, TLS inspection, then a port-number heuristic. Signatures live in `scanner/data/fingerprints.yaml` (7 probes, 39 match rules, 27 port hints) so a new signature does not mean touching Python.
- **TLS inspection** (`--tls-info`). Subject, issuer, SANs, negotiated version and cipher.
- **Rate limiting** (`--rate-limit`). Token bucket, connections per second.
- **Adaptive timeouts** (`-T0`–`-T5`). Timeout follows observed RTT with a Jacobson/Karels style estimate, clamped per timing profile.
- **Four output formats from one run**: table on stdout, plus `-oN` text, `-oJ` JSON, `-oC` CSV, `-oH` HTML.

### What it deliberately does not do

No OS fingerprinting. No host discovery (it scans every address you give it, like `-Pn`). No IPv6. No script engine. No decoys, fragmentation or evasion. No XML output. No resume.

---

## Install

```bash
git clone https://github.com/svfear/NetProbe.git
cd NetProbe
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

Or with uv:

```bash
uv pip install -e .
```

Requires Python 3.11 or newer. Dependencies: `scapy`, `pyyaml`, `rich`.

SYN scan (`-sS`) additionally needs raw socket access: root on Linux/macOS, Npcap plus an elevated shell on Windows. Everything else runs unprivileged.

---

## Quick start

```bash
# default: TCP connect scan of the top 100 ports
netprobe 192.168.1.10

# or without the console script
python3 -m scanner 192.168.1.10
```

```
╭────────────────────────────── Scan Summary ──────────────────────────────╮
│ NetProbe Scan Report                                                     │
│ Technique: TCP Connect                                                   │
│ Start: 2026-12-07T09:10:32.305377+00:00                                  │
│ End:   2026-12-07T09:10:32.526592+00:00                                  │
│ Duration: 0.22s                                                          │
│ Hosts: 1                                                                 │
╰──────────────────────────────────────────────────────────────────────────╯

Host: 127.0.0.1
PORT      STATE    SERVICE           PRODUCT                VERSION        CONF
8080      open     http              HTTP Server                            50%
12222     open     ssh               OpenSSH                9.6            95%
18080     open     unknown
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

**Ports**: list, range, or the built-in top-N list (top 20 or top 100).

```bash
netprobe 10.0.0.5 -p 22,80,443
netprobe 10.0.0.5 -p 1-1024
netprobe 10.0.0.5 --top-ports 50
```

**Technique**:

```bash
netprobe 10.0.0.5 -sT      # connect scan (default)
netprobe 10.0.0.5 -sS      # SYN scan, needs root/CAP_NET_RAW
netprobe 10.0.0.5 -sU      # UDP
```

**Service detection and TLS**:

```bash
netprobe 10.0.0.5 -p 22,80,443 -sV
netprobe 10.0.0.5 -p 443 -sV --tls-info
```

**Timing** (default `-T3`):

| Flag | Profile | Parallel probes | Initial timeout | Max timeout |
|---|---|---|---|---|
| `-T0` | paranoid | 1 | 15 s | 15 s |
| `-T1` | sneaky | 5 | 10 s | 10 s |
| `-T2` | polite | 25 | 5 s | 5 s |
| `-T3` | normal | 100 | 1.5 s | 3 s |
| `-T4` | aggressive | 500 | 0.5 s | 1.2 s |
| `-T5` | insane | 1500 | 0.3 s | 0.5 s |

**Rate limit and retries**:

```bash
netprobe 10.0.0.5 -p 1-1024 --rate-limit 50 --retries 2
```

**All four reports from one scan**:

```bash
netprobe 10.0.0.5 -p 1-1024 -sV -oN report.txt -oJ report.json -oC report.csv -oH report.html
```

The HTML report is self-contained apart from a Google Fonts link: summary cards, one card per host, a row per open port, and a TLS panel where TLS was inspected.

**Verbosity**: `-v` info, `-vv` or `--debug` debug. Progress bars and logging go to stderr, the report table to stdout, so `netprobe host -p 1-1024 > out.txt` keeps the report clean.

---

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

53 tests, no live traffic: the port and target parsers, the fingerprint matcher (including a malformed regex and the confidence ordering), the timing profiles, the connect scanner against a mocked `asyncio.open_connection` (open, refused, timeout with retries, and the loopback self-connection case), and the orchestrator (fixed timeout, host delay once per host, effective technique). CI is not set up yet.

## Benchmark: NetProbe against nmap

Both tools doing the same thing: TCP connect scan, same target, same port range, same `-T4`, same machine, same network. Three runs each, median, wall clock measured around the whole process (interpreter start-up included). Every command is written out below so you can repeat it.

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

- **Why 1–32767 for the local test.** The kernel hands out ephemeral source ports from 32768–60999. A scanner connecting to `127.0.0.1` can meet its own outbound socket in a TCP simultaneous open and report a port that nothing is listening on. Stopping at 32767 removes that class of false positive. See limitations.
- **Both tools unprivileged.** Without root, nmap can only do `-sT`, which is why the comparison is connect against connect. `-sS` was not compared: it needs `CAP_NET_RAW` on both sides, which this machine did not have.
- **No host discovery on either side.** nmap gets `-Pn` because NetProbe does no discovery; without it nmap would ping first and the two would be measuring different things.
- **`-n` on nmap.** No reverse DNS, matching NetProbe, which does not do it either.
- **Timing template matched at `-T4`.** Both tools' `-T4`, not nmap's default `-T3`.
- **`scanme.nmap.org`** is Nmap's public test host, published for exactly this purpose. It was scanned a handful of times, at `-T4`, with no service detection.
- **One vCPU.** The numbers above were taken on a single-core sandbox with nothing else running, so the ratios are stable but the absolute seconds are not a promise.
- **Start-up is included.** A NetProbe run pays ~0.4 s of Python interpreter start-up before the first socket opens; that is part of what a user waits for, so it is in the number.

### One measurement artefact worth knowing

A full 65,535-port connect sweep leaves tens of thousands of sockets in `TIME_WAIT`. If nmap runs immediately after such a sweep, it spends about a second waiting for source ports and reports ~1.2 s instead of its usual ~0.2 s. NetProbe closes its sockets gracefully and leaves them behind; nmap aborts them and does not. The table above uses steady-state numbers; the demo clip shows the 1.2 s case because nmap runs straight after a sweep in it.

### Where nmap still wins, and by how much

- **Version detection.** On `scanme.nmap.org`, nmap's `-sV` identified all four open ports including OS hints and CPEs, in 19 s. NetProbe's `-sV` returned in 0.5 s and got two of the four (OpenSSH 6.6.1p1, Apache 2.4.7) and no OS guess. Fewer probes, faster, less thorough.
- **OS fingerprinting.** nmap does it with root. NetProbe has the field in its data model and never fills it.
- **Script engine.** No equivalent.
- **IPv6, host discovery, evasion, XML.** None of these exist here.
- **Raw-socket scanning without root.** nmap's `-sS` and `-sU` refuse to start; NetProbe's UDP scan runs anyway, which is the one place it does something unprivileged nmap cannot.

---

## Where NetProbe is actually useful

- **UDP without root.** `nmap -sU` requires privileges. `netprobe -sU` does not, because it uses connected UDP sockets rather than raw ones. It is less capable than nmap's UDP scan (no ICMP rate limiting awareness, no service version detection over UDP), but it runs as an ordinary user.
- **One command, four report formats.** JSON, CSV, HTML and a table, from the same run, without a second pass or a conversion step.
- **Fingerprints as data.** 39 match rules in one YAML file, each with a confidence score and a regex; adding a service is a text edit.
- **It is a library.** `ScanOrchestrator` takes targets, ports and a technique and returns a `ScanReport` of dataclasses. Nothing in the scan path is CLI-specific.

---

## Known limitations

- **No CI.** The test suite runs locally; nothing runs it on push yet.
- **Service detection runs sequentially.** Open ports are fingerprinted one after another, so `-sV` on a host with many open ports is slower than it needs to be.
- **Protocol probes are port-gated.** The HTTP probe is only sent to ports 80, 8080, 8000, 8008, 8443, 8888, 3000, 5000 and 9000. A web server on an unusual port stays `unknown` even with `-sV`.
- **UDP has three protocol-specific payloads.** Everything else gets 4 zero bytes, which many UDP services ignore, so expect `open|filtered` on most of them.
- **Fingerprint depth.** A single null probe plus one protocol probe per port will not identify a service that needs a multi-step handshake.
- **No IPv6, no host discovery, no OS detection, no script engine, no XML output.** See above.

### Fixed in this revision

Found while writing the benchmark and the test suite, then fixed:

- **Phantom open ports on loopback.** A connect scan across the kernel's ephemeral range could meet one of its own outbound sockets in a TCP simultaneous open and report a port that nothing was listening on. Self-connections are now detected and reported as closed.
- **`--timeout` did nothing.** It is now a fixed per-probe timeout that overrides the timing profile.
- **`-T0`, `-T1` and `-T2` applied the host delay per port**, so `-T2` on 1,000 ports took over 400 s. The delay is now applied once per host.
- **A SYN scan that fell back to connect still reported "Technique: TCP SYN".** The report now shows the technique that actually ran.
- **`-sT`, `-sS` and `-sU` could be combined** with the last one silently winning. They are now mutually exclusive.
- **`.gitignore` excluded `tests/`**, which is why the repository had no tests at all while `pyproject.toml` pointed pytest at them.
- **`--top-ports 100` returned 99 ports.** The list is now the actual top 100 by frequency, taken from nmap-services 7.95.
- **A dotted quad that is not a valid address** (`10.0.0.256`) was accepted as a hostname and failed later at resolve time. It is now rejected at parse time.

## Roadmap

1. CI: run the test suite on push.
2. Run service detection concurrently with a bounded semaphore.
3. Per-probe port lists for HTTP and friends, so an unusual port still gets probed.
4. IPv6 and host discovery.
5. XML output, for people who already have parsers.

## Licence

MIT. See [LICENSE](LICENSE).

## Credits

Built by Ahmed Mahmoud ([@svfear](https://github.com/svfear)). Signature structure inspired by nmap's `nmap-service-probes`, simplified.
