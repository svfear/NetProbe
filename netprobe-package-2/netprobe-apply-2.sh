#!/usr/bin/env bash
# NetProbe review pass 2.
#
# Applies on top of the first package (netprobe-package), which must already be
# applied and committed. Unzip this folder next to it and run from the repo root:
#
#     bash netprobe-package-2/netprobe-apply-2.sh
#
# It applies the patch and commits locally. Nothing is pushed.

set -euo pipefail

pkg="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$pkg/.." && pwd)"
cd "$repo"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "This is not a git repository. Unzip the folder inside your NetProbe clone and run it from the repo root."
    exit 1
fi

if ! git diff --quiet; then
    echo "You have uncommitted changes to tracked files. Commit or stash them first:"
    git diff --stat
    exit 1
fi

if ! grep -q _is_self_connection scanner/scanners/tcp.py 2>/dev/null; then
    echo "This patch builds on the first package. Apply netprobe-package first, commit it, then run this."
    exit 1
fi

echo "==> Checking netprobe-fixes-2.patch applies"
git apply --check "$pkg/netprobe-fixes-2.patch"

echo "==> Applying netprobe-fixes-2.patch"
git apply "$pkg/netprobe-fixes-2.patch"

echo "==> Committing"
git add -A
git commit -q -F - <<'MSG'
Harden the reports, ship the fingerprint database, stop failing silently

- escape every remote-controlled field in the HTML report; no web fonts
- plain-text table cells, so a banner cannot raise MarkupError or inject
  terminal escapes
- neutralise CSV cells a spreadsheet would evaluate as a formula
- decode the peer certificate so --tls-info reports subject, issuer and SANs
- declare scanner/data/fingerprints.yaml as package data: the wheel was
  shipping without it, so an installed copy reported "unknown" for everything
- match SYN replies to the probe by port; send the teardown RST with the
  acknowledgement number instead of sequence zero
- --tls-info implies -sV; remove --acknowledge-disclaimer, which was parsed
  and never read
- one ordered top-ports ranking; out-of-range counts are an error
- refuse CIDRs above 65,536 addresses, cap a run at 250,000 probes, refuse
  IPv6 with a message
- a bad line in a target file is an error naming the line, not a silent skip
- sort JSON ports; one version string; author, licence, URLs and the Python
  version agree across the repo and the docs
- 108 tests, including the output formatters and the CLI
- add SECURITY.md
MSG

echo
echo "Done. Nothing has been pushed."
echo "Review it with:  git show --stat HEAD"
echo "Push it with:    git push origin main"
echo
echo "Before you push, the two checks worth repeating:"
echo "  pytest -q --cov=scanner"
echo "  pip wheel . --no-deps -w /tmp/whl && unzip -l /tmp/whl/*.whl | grep fingerprints"
