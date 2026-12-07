# Benchmark: discovery and service detection against scanme.nmap.org

A small, honest measurement of what NetProbe and nmap each return, and what each one costs in time, on one
authorized public host. It is not a speed claim. The two tools send different probes with different retry
strategies, so a time difference and an identification difference are usually the same fact seen twice.

Measured 7 December 2026 against NetProbe 1.1.4 and nmap 7.80.

## What is being compared

| | NetProbe | nmap |
|---|---|---|
| Version | 1.1.4 (`netprobe-scanner` from PyPI) | 7.80 (Ubuntu 22.04 package `nmap`) |
| Privileges | unprivileged user | unprivileged user |
| Discovery | `-sT` (TCP connect) | `-sT -Pn -n` (TCP connect, no host discovery, no reverse DNS) |
| Detection | `-sV` | `-sV` |

`-Pn -n` on the nmap side matches NetProbe, which does no host discovery and no reverse DNS. Without them nmap
would be measuring different work.

## Environment

| | |
|---|---|
| OS | Ubuntu 22.04.5 LTS, kernel 7.3.4 |
| CPU | 1 vCPU, AMD EPYC 9655, shared with the container's other work |
| Memory | 2.0 GB |
| Python | 3.10.12 |
| Path to target | one network path, about 19 to 20 ms TCP RTT to the host |

One vCPU shared with other work means the absolute seconds here are not a promise. The ratios are the point, and
even those carry the caveats in Limitations.

## Target

`scanme.nmap.org` (45.33.32.156), the host the Nmap project publishes for testing. Its own page states that you
are authorized to scan it with Nmap or other port scanners, and asks for no more than a few scans a day; the
Nmap book puts the ceiling at about a dozen scans a day and excludes exploits and denial of service.

| Port | Service as reported by nmap | Notes |
|---|---|---|
| 22 | OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13 | banner withheld for a period after repeated connections |
| 80 | Apache httpd 2.4.7 (Ubuntu) | stable across every run |
| 9929 | nping-echo | no signature in NetProbe's database |
| 31337 | Ncat chat (users: nobody) | no signature in NetProbe's database |

Ports 443 and 8443 on the same host are closed (connection refused), so there is no TLS listener to inspect there.

## Scope

Four ports: `22,80,9929,31337`. All four are open. Nothing else was scanned, on either tool.

## Commands

```bash
# discovery
nmap -sT -Pn -n -p 22,80,9929,31337 scanme.nmap.org
netprobe scanme.nmap.org -p 22,80,9929,31337 -sT

# detection
nmap -sT -Pn -n -sV -p 22,80,9929,31337 scanme.nmap.org
netprobe scanme.nmap.org -p 22,80,9929,31337 -sT -sV

# start-up floor, no network traffic
netprobe --version
nmap --version
```

Wall clock was measured around the whole process, interpreter and dynamic-loader start-up included, because that
is what a user waits for. Timing resolution for the discovery rounds is 10 ms, which is coarse next to nmap's
30 to 40 ms result; see Limitations.

## Results

### Discovery, TCP connect, three rounds each, order alternated

| Round | Order | Tool | Elapsed | Open ports reported |
|---|---|---|---|---|
| 1 | 1 | nmap | 0.04 s | 22, 80, 9929, 31337 |
| 1 | 2 | NetProbe | 0.51 s | 22, 80, 9929, 31337 |
| 2 | 1 | NetProbe | 0.50 s | 22, 80, 9929, 31337 |
| 2 | 2 | nmap | 0.03 s | 22, 80, 9929, 31337 |
| 3 | 1 | nmap | 0.04 s | 22, 80, 9929, 31337 |
| 3 | 2 | NetProbe | 0.48 s | 22, 80, 9929, 31337 |

| Tool | Median | Minimum | Maximum |
|---|---|---|---|
| nmap | 0.04 s | 0.03 s | 0.04 s |
| NetProbe | 0.50 s | 0.48 s | 0.51 s |

Both tools reported exactly the same four open ports in all six runs. No disagreement, no false positives.

### Start-up floor, five runs each, no network traffic

| Tool | Median | Minimum | Maximum |
|---|---|---|---|
| nmap `--version` | 0.002 s | 0.002 s | 0.004 s |
| NetProbe `--version` | 0.500 s | 0.446 s | 0.518 s |

This is the number that explains the discovery table. NetProbe's median discovery time (0.50 s) is the same as
its own start-up time (0.50 s) on this host, because `netprobe` imports scapy, rich and pyyaml before it parses
its arguments. On four ports at 20 ms RTT the scan itself is one round trip for both tools. The 12x difference in
the discovery table is a Python import cost, not a scanning cost, and it does not grow with the number of ports.

For a measurement of the scan engine rather than the interpreter, use a large port range. The README's benchmark
does that (65,535 ports, 18.1 s against nmap's 8.3 s, nmap 2.2x faster on a real network and about 20x faster on
loopback) and remains the right number for that question.

### Detection, `-sV`, one round each way

| Tool | Elapsed | Ports identified | Ports unknown |
|---|---|---|---|
| nmap | 19.35 s | 4 of 4 | 0 |
| NetProbe | 3.67 s | 1 of 4 (2 of 4 achievable, see Limitations) | 2 |

nmap, port by port:

| Port | Service | Detail |
|---|---|---|
| 22 | ssh | OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13 (Ubuntu Linux; protocol 2.0) |
| 80 | http | Apache httpd 2.4.7 ((Ubuntu)) |
| 9929 | nping-echo | Nping echo |
| 31337 | ssl/ncat-chat | Ncat chat (users: nobody) |

NetProbe, port by port:

| Port | Service | Product | Version | Confidence |
|---|---|---|---|---|
| 22 | ssh | none | none | 30% (port hint, no fingerprint) |
| 80 | http | Apache httpd | 2.4.7 | 95% |
| 9929 | unknown | none | none | 0% |
| 31337 | unknown | none | none | 0% |

The confidence figure is the score attached to the signature that matched, not a measured probability.

## Accuracy observations

- Open-port agreement was 4 of 4 in every discovery round. Both tools found the same ports, in the same states,
  six times out of six.
- Neither tool produced a false positive in this scope. That is weak evidence, because all four ports in scope
  were open: neither tool had to classify a closed or filtered port, so neither tool's negative classification
  was exercised at all.
- NetProbe's two `unknown` rows are correct behaviour, not a failure. It has no signature for nping-echo or
  Ncat chat, and it reports what it does not know as unknown instead of guessing from the port number.
- NetProbe named the product and version for Apache exactly as nmap did, from a single HTTP probe.

## Limitations

1. **One host, one network path, one day.** Everything here is a single observation set against a shared public
   host about 20 ms away. Nothing about other networks, other hosts or other days is implied.
2. **Discovery resolution is 10 ms.** The discovery times were recorded to two decimals, which is coarse next to
   nmap's 30 to 40 ms result. The direction and the rough size are reliable; the exact figures are not.
3. **The scope held only open ports.** Four ports, all open. This measures connect latency and process start-up.
   It says nothing about how either tool classifies closed or filtered ports, or how it paces a large sweep.
4. **Start-up dominates at this size.** See the start-up floor table. A four-port comparison on a fast path is
   mostly a comparison of process start-up, and NetProbe's Python imports cost about half a second on this host.
5. **Different probe strategies.** nmap's `-sV` runs a much deeper probe set than NetProbe's: dozens of probes per
   port, service tunnel handling, and CPE output, against NetProbe's null probe plus at most one protocol probe
   per port. The time difference and the identification difference are the same fact. Neither number is a verdict
   on the other tool.
6. **Port 22 is skewed by the target, not by either tool.** scanme.nmap.org withholds the SSH banner for a while
   after repeated connections: measured separately, the first connection returned
   `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13` in 46 ms, the next two returned nothing, and the banner came back
   after about 12 s of quiet. In the detection round nmap held its connection first and got the banner; NetProbe
   connected seconds later and got an empty reply, so its row fell back to the 30% port hint. NetProbe does report
   OpenSSH 6.6.1p1 at 95% when it reaches an unthrottled banner, verified twice on this host on the same day. Its
   honest ceiling on this host is therefore 2 of 4, and the real depth gap is the two services it has no
   signature for.
7. **One detection round each way, in a fixed order** (nmap first). A single round cannot separate a tool's
   capability from the target's state at that moment.
8. **nmap 7.80, not 7.95.** The Ubuntu 22.04 package is 7.80. The README's benchmark used 7.95. Versions are not
   interchangeable across this file and that table.
9. **Unprivileged on both sides.** No SYN scanning, no root, no OS detection. That is the only fair comparison
   available without `CAP_NET_RAW`, but it means neither tool's raw-socket path was measured.

## What would need re-running before quoting this as more than an observation

- Discovery with closed and filtered ports in scope, and a wider port range, with full-precision timing.
- Detection repeated with the order reversed, at least three rounds each way, to separate the target's throttling
  from either tool's capability.
- The same comparison on a second host and a second network path.
- Ideally the detection comparison on a host that is not shared with other people, so a rate limiter does not
  decide the result.

## Raw results

- `2026-12-07-scanme-timings.csv`: every timed run, including the start-up floor.
- `2026-12-07-scanme-identification.json`: per-port identification for both tools, medians, environment and
  limitations in machine-readable form.

## Reproducing

The commands above are the whole method. Two cautions: the target asks for no more than about a dozen scans a
day, so run this once rather than in a loop, and use `--datadir` if nmap runs from an extracted package rather
than an installed one.
