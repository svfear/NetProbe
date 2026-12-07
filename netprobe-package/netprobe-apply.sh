#!/usr/bin/env bash
# NetProbe publishing package.
#
# 1. Unzip this folder into your NetProbe clone.
# 2. From the repository root, run:
#        bash netprobe-package/netprobe-apply.sh
#
# It applies the patch, adds the README images and the licence, and commits
# locally. Nothing is pushed: you review, then push.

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

echo "==> Applying netprobe-fixes.patch"
git apply "$pkg/netprobe-fixes.patch"

echo "==> Adding README images and licence"
cp "$pkg/README.md" README.md
cp "$pkg/netprobe-banner.png" netprobe-banner.png
cp "$pkg/netprobe-demo.gif" netprobe-demo.gif
cp "$pkg/LICENSE" LICENSE

echo "==> Committing"
git add README.md LICENSE netprobe-banner.png netprobe-demo.gif
git add -A scanner tests pyproject.toml .gitignore
git commit -q -F - <<'MSG'
Fix loopback false positives, wire --timeout, add tests, licence and README

- detect TCP simultaneous opens so a connect scan no longer reports its own
  outbound sockets as open ports (loopback, ephemeral range)
- wire --timeout through to every probe as a fixed timeout
- apply the host delay once per host instead of once per port
- report the technique that actually ran after a SYN scan falls back
- make -sT, -sS and -sU mutually exclusive
- replace the top-100 list with the real top 100 by frequency (nmap-services 7.95)
- reject dotted quads that are not valid addresses instead of failing at resolve time
- stop ignoring tests/ and add 53 tests
- add MIT licence, rewritten README, banner and demo clip
MSG

echo
echo "Done. Nothing has been pushed."
echo "Review the commit with:  git show --stat HEAD"
echo "Push it with:            git push origin main"
