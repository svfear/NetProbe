# NetProbe: second review pass, what changed and why

This is the follow-up to `netprobe-package`. It applies on top of that patch.
It fixes what the second review found: three ways a scanned host could get its
own text into your report, one packaging bug that broke service detection for
anyone who installed normally, a handful of dead flags and silent wrong
answers, and the inconsistencies a reviewer quotes.

Apply it with `bash netprobe-apply-2.sh` from the repository root, after the
first package has been applied and committed.

---

## The two decisions I made for you

**`--acknowledge-disclaimer` is gone, not enforced.** It was parsed and never
read, so it looked like a consent gate and did nothing. Making it a real gate
means every command in the README, the demo and your shell history fails until
it is added, and it stops nobody: anyone willing to scan without permission
will type one more flag. A flag that pretends to enforce consent is worse than
no flag. The disclaimer is still printed on every run, and the README still
opens with the authorised-use block. If you would rather have the gate, say so
and I will add it properly.

**`--top-ports` is one ordered list, not two.** There were two lists: a
hand-picked 20 and a frequency-ranked 100, and the code switched between them
at 20. Asking for 21 ports therefore scanned a *different* set from 20, and
lost 443, 445, 3306, 3389, 5900 and 8080 on the way. There is now one ranking
(the 100 most frequent TCP ports, from nmap-services 7.95) and `--top-ports N`
takes its first N. That is monotonic, it is what the flag says, and asking for
more than 100 is now an error instead of a silent 99. The cost: `--top-ports
20` is the 20 most frequent ports, and 443 is number 27, so it is not in
there. That matches nmap's own data, and the README says so in one line.

---

## What changed

### Reports: remote text is data, never markup

| Finding | Fix | Covered by |
|---|---|---|
| HTML report interpolated product, version, hostname and certificate fields unescaped, so a banner could run script in the browser of whoever opened the report | every field is escaped; the report also stopped loading Google Fonts | `test_output.py::test_html_never_emits_remote_markup` |
| A banner containing rich markup (`[/bold]`) raised `MarkupError` after the scan finished, which the CLI reported as a critical error and which skipped every requested report file | table cells are `Text` objects, never parsed as markup | `test_output.py::test_table_survives_markup_in_a_banner` |
| Terminal escape sequences from a banner reached the terminal (title changes, screen clears, clipboard writes on some terminals) | control characters stripped where remote text enters the model, and again at each sink | `test_text.py`, `test_output.py::test_table_strips_terminal_escapes` |
| CSV cells could be spreadsheet formulas (`Server: =cmd|...`) | cells starting `=`, `+`, `-`, `@` get an apostrophe prefix | `test_output.py::test_csv_neutralises_spreadsheet_formulas` |
| HTML TLS panel showed a placeholder instead of subject, issuer and SANs, because verification is disabled so `getpeercert()` returns `{}` | the DER certificate is decoded separately with CPython's own decoder, with the old placeholder kept as a fallback | `test_tls.py` |

The sanitiser lives in `scanner/utils/text.py` and is applied in three places:
where a fingerprint match enters the model (`ServiceDetector._apply_match`),
where the TLS fields are built, and in each formatter.

### Packaging

- `pyproject.toml` now declares `scanner/data/fingerprints.yaml` as package
  data. Before this, `pip wheel .` produced a wheel with no signature
  database: `pip install .` gave you a scanner that reported `unknown` for
  every open port and only said so in a log line. The README only documented
  `pip install -e .`, which hid it.
- Metadata: author, licence, URLs, keywords and classifiers are set, the
  version comes from `scanner/__init__.py` instead of being copied in four
  places, and `requires-python` is `>=3.10`, which is what the demo actually
  ran on. Nothing in the code needs 3.11.
- `SECURITY.md` added, because a tool that parses hostile input should say how
  to report a bug in it.

### Input handling and limits

- A bad line in a target file is now an error that names the line, instead of
  being skipped silently while the report showed nothing for that host.
- CIDRs above 65,536 addresses are refused, one run is capped at 250,000
  probes, and IPv6 is refused with a message instead of failing at resolve
  time. `10.0.0.0/8` used to allocate 16.7M hosts and take the machine down.
- `--top-ports` out of range is an error; `-p` together with `--top-ports`
  says which one won.

### Scanning

- The SYN scanner matches replies to the probe by source and destination port
  before believing them, so an unrelated SYN+ACK can no longer mark a port
  open.
- The teardown RST carries the acknowledgement number instead of sequence
  zero, so the half-open connection is actually closed on the target.
- `--tls-info` implies `-sV` instead of doing nothing on its own.

### Documentation

The README, `--help`, `pyproject.toml`, `LICENSE` and the demo now agree:
Ahmed Mahmoud as the author, Python 3.10+, no "production-quality" claim in
the help text, the timing table includes the host delay (300 s at `-T0`, which
the old table hid), `-sV` and `--tls-info` behave as described, the
limitations list includes the scan-order fingerprint and the probe ceiling,
and "Fixed before the first release" lists both passes.

---

## Tests

108 tests, 68% line coverage, no live traffic. Coverage was 43% with 0% on
`cli.py` and all four formatters, which is exactly where the three report bugs
lived. `scanner/utils/text.py`, `ports.py` and `timing.py` are at 100%;
`cli.py` 69%, the formatters 89-100%, `targets.py` 94%.

The paths that need a live peer (UDP probing, service detection against real
services, TLS against a real certificate) are still exercised by hand. CI is
the first roadmap item for a reason: without it, this number only goes down.

---

## What I did not fix

- **No CI.** Still the first roadmap item.
- **Service detection is sequential**, and UDP/TLS/detector network paths are
  the least covered code in the tree.
- **The probe ceiling is a cap, not a fix.** The real fix is a bounded worker
  pool instead of materialising every (host, port) pair; that changes the
  orchestrator's shape and belongs in its own change.
- **The SYN scanner's sniffer has no capture filter.** Replies are matched by
  port now, so it is correct, but every packet still reaches userspace.
- **A hostname and its IP as two targets scan the host twice**, and the second
  result overwrites the first.
- **No `--version` in reports** beyond the string that is already there, no
  IPv6, no host discovery, no OS detection.

---

## Verify it yourself before you push

```bash
pytest -q --cov=scanner --cov-report=term-missing

# 1. a hostile banner must come out as text, not markup
python3 - <<'EOF'
import socket, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 2222)); srv.listen(5)
def serve():
    while True:
        c, _ = srv.accept()
        c.sendall(b'SSH-2.0-<img src=x onerror=alert(1)>'); c.close()
threading.Thread(target=serve, daemon=True).start()
import time; time.sleep(30)
EOF
netprobe 127.0.0.1 -p 2222 -sV -oH report.html -oC report.csv
# open report.html: the payload should be visible as text, not executed

# 2. the wheel must carry the signature database
pip wheel . --no-deps -w /tmp/whl && unzip -l /tmp/whl/*.whl | grep fingerprints
pip install /tmp/whl/*.whl --force-reinstall
netprobe <a host with ssh open> -p 22 -sV     # must not say "unknown"
```

Nothing in this patch touches the benchmark numbers, the demo clip or the
figures in the post. If you have already tagged a release, bump the version in
`scanner/__init__.py`; that is now the only place it lives.
