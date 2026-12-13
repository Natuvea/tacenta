#!/usr/bin/env bash
# Refuse build output in the tracked tree.
#
#   check-tree-clean.sh
#
# The invariant: the tracked tree contains source, prose and configuration --
# never build output, and never a non-text artifact carrying AGPL/GPL symbols.
# Two things are checked: no tracked file lives in a build directory, and no
# tracked non-text file contains strong-copyleft symbols. Source and prose may
# name any library freely; only compiled artifacts are inspected for symbols.
#
# This checks the working tree's index, not history.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

status=0

# --- Build directories -----------------------------------------------------
# Cargo's, and the ones a JS or Lean toolchain leaves behind. A tracked file
# under any of these is build output by construction.
artefacts=$(git ls-files | grep -E '(^|/)(target|node_modules|\.lake|dist|\.astro)/' || true)
if [ -n "$artefacts" ]; then
  count=$(printf '%s\n' "$artefacts" | wc -l | tr -d ' ')
  echo "" >&2
  echo "REFUSING: ${count} tracked file(s) live in a build directory:" >&2
  printf '%s\n' "$artefacts" | head -10 | sed 's/^/  /' >&2
  [ "$count" -gt 10 ] && echo "  ... and $((count - 10)) more" >&2
  echo "" >&2
  echo "Build output does not belong in the tree. Widen .gitignore and" >&2
  echo "'git rm -r --cached' the paths." >&2
  status=1
fi

# --- Object code carrying strong-copyleft symbols --------------------------
# Does any tracked non-text file *contain* AGPL/GPL symbols? A tracked .rlib or
# executable is the case that matters; source and prose mention libraries
# constantly and legitimately, so only non-text files are examined.
suspect=""
while IFS= read -r f; do
  [ -f "$f" ] || continue
  # Text files are prose and code; they are allowed to name any library.
  #
  # Counted, not `grep -q`. This script sets `pipefail`, and `grep -q` exits the
  # moment it matches, handing the upstream command a SIGPIPE and making the
  # pipeline report failure *because the match succeeded* -- a guard that is
  # silent when it should shout. Counting avoids that.
  mime=$(file -b --mime-type "$f" 2>/dev/null || echo unknown)
  case "$mime" in text/*) continue ;; esac
  hits=$(strings -a "$f" 2>/dev/null | grep -ciE 'libsignal|signal_crypto' || true)
  if [ "${hits:-0}" -ne 0 ]; then
    suspect="${suspect}${f} (${hits} references)
"
  fi
done < <(git ls-files)

if [ -n "$suspect" ]; then
  echo "" >&2
  echo "REFUSING: tracked non-text file(s) carry strong-copyleft symbols:" >&2
  printf '%s' "$suspect" | sed 's/^/  /' >&2
  echo "" >&2
  echo "The product depends on nothing under the AGPL or GPL. A non-text file" >&2
  echo "carrying such symbols does not belong in this tree -- find out how it" >&2
  echo "got here before proceeding." >&2
  status=1
fi

if [ "$status" -ne 0 ]; then
  exit 1
fi

echo "check-tree-clean: no build output tracked, no AGPL object code tracked"
