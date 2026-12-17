#!/bin/sh
# scrub-patterns.sh - print one extended regex for the publish scrubs.
#
#   scrub-patterns.sh secrets   generic secret shapes (public, self-avoiding:
#                               the bracketed forms do not match this file)
#   scrub-patterns.sh private   the operator's private patterns (program
#                               names, target ids, internal paths), one ERE
#                               per line, '# ' comments (hash + space), joined with '|'.
#                               Read from $SCRUB_PATTERNS, else from the file
#                               $GALINETTE_SCRUB_FILE (default: .scrub-patterns
#                               at the repo root, gitignored). Empty output if
#                               none is configured.
#
# The private list must never be committed: listing what to hide in a public
# file discloses exactly that (which programs and targets are being audited).
set -eu
case "${1:-}" in
  secrets)
    printf '%s\n' '/roo[t]/|glpat-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{12,}|xox[bap]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY'
    ;;
  private)
    if [ -n "${SCRUB_PATTERNS:-}" ]; then
      src=$(printf '%s\n' "$SCRUB_PATTERNS")
    else
      root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
      f=${GALINETTE_SCRUB_FILE:-$root/.scrub-patterns}
      [ -f "$f" ] || exit 0
      src=$(cat "$f")
    fi
    printf '%s\n' "$src" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
      | grep -v -e '^#[[:space:]]' -e '^#$' -e '^$' | paste -sd '|' -
    ;;
  *)
    echo "usage: $0 secrets|private" >&2
    exit 2
    ;;
esac
