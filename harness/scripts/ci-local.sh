#!/usr/bin/env bash
# ci-local.sh — run the CI gates locally on a PRIVATE WORKING INSTANCE.
#
# The publish scrub in .github/workflows/ci.yml targets the publishable
# harness tree: on a live instance it flags legitimate consumer state
# (absolute paths in repro READMEs, canary strings, provider names in
# notes/). This script runs the same FUNCTIONAL smoke as CI, plus the
# scrubs in "instance mode": internal-id/path classifiers only on tracked
# harness sources, secrets patterns only on tracked non-consumer files
# (data/, notes/, private-reports/, public-reports/, archive/ excluded).
#
# Usage: harness/scripts/ci-local.sh        (from the repo root)
set -eu
cd "$(dirname "$0")/../.."
ROOT=$(pwd)

echo "== functional smoke =="
python3 -m py_compile harness/scripts/*.py
for h in .githooks/*; do bash -n "$h"; done
for t in harness/tests/test_*.py; do python3 "$t"; done
python3 harness/scripts/check-links.py
python3 harness/scripts/migrate.py --dry-run >/dev/null
python3 harness/scripts/queue.py add ci-smoke --titre t --prompt "echo ok" --lane r1 >/dev/null
python3 harness/scripts/queue.py list | grep -q ci-smoke
python3 harness/scripts/queue.py rm ci-smoke >/dev/null
python3 harness/scripts/kanban.py >/dev/null && test -s data/export/kanban.html
for s in watch-ghsa watch-k8s-cve watch-chains reaudit task-stats usage-stats live-verdict-sync programs; do
  python3 "harness/scripts/$s.py" --help >/dev/null
done
python3 harness/scripts/programs.py validate
echo "smoke OK"

echo "== scrub (instance mode) =="
# secrets: tracked files only, consumer state excluded
secrets=$(sh harness/scripts/scrub-patterns.sh secrets)
excl=(':(exclude)data/' ':(exclude)notes/' ':(exclude)archive/' ':(exclude)private-reports/' ':(exclude)public-reports/' ':(exclude).scratchpad/' ':(exclude)harness.yaml' ':(exclude)AGENTS.md' ':(exclude)*.html' ':(exclude)harness/scripts/scrub-patterns.sh' ':(exclude)harness/scripts/report-lint.py' ':(exclude)docs/EXTENDING.md' ':(exclude)harness/local/' ':(exclude)harness/scripts/local/' ':(exclude)harness/methods/local/')
if git grep -InE "$secrets" -- . "${excl[@]}"; then
  echo "FAIL: secret pattern in tracked harness sources" >&2; exit 1
fi
# internal ids: same scope, private patterns from .scrub-patterns (gitignored)
# or $SCRUB_PATTERNS, never from a tracked file
pats=$(sh harness/scripts/scrub-patterns.sh private)
if [ -z "$pats" ]; then
  echo "WARN: no private patterns (.scrub-patterns or \$SCRUB_PATTERNS): internal-id scrub skipped" >&2
elif git grep -IinE "$pats" -- . "${excl[@]}" ':(exclude)README.md' ':(exclude)FAQ.md'; then
  echo "FAIL: internal id in tracked harness sources" >&2; exit 1
fi
echo "scrub (instance mode) OK"
echo "ALL LOCAL CHECKS PASSED (instance mode)"
