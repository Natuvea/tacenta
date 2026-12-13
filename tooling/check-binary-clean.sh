#!/usr/bin/env bash
# Refuse a binary that carries AGPL-licensed code.
#
#   check-binary-clean.sh dist/tacenta-linux-x86_64 [more...]
#
# The one control standing between a build and a user. `tooling/check-no-agpl.sh`
# asks whether the *source* graph pulls in AGPL crates; this asks the same of a
# *compiled artifact*, which is the thing actually handed to someone and
# therefore the thing the licence cares about.
#
# `strings` is coarse on purpose. It errs toward refusing, and the asymmetry is
# the point: a false refusal costs a conversation, a false acceptance costs a
# licence position and cannot be taken back once someone has the bytes.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: check-binary-clean.sh <binary> [binary...]" >&2
  exit 2
fi

status=0
checked=0

for path in "$@"; do
  # Skip anything that is not a file, so callers can pass a glob that also
  # matches a checksum file or a directory.
  [ -f "$path" ] || continue
  case "$path" in
    *SHA256SUMS|*.txt|*.sh|*.ps1) continue ;;
  esac
  checked=$((checked + 1))

  hits=$(strings -a "$path" 2>/dev/null | grep -ciE "libsignal|signal_crypto" || true)
  if [ "${hits:-0}" -ne 0 ]; then
    echo "" >&2
    echo "REFUSING: $path carries ${hits} libsignal reference(s)." >&2
    status=1
  else
    echo "  clean: $(basename "$path")"
  fi
done

if [ "$checked" -eq 0 ]; then
  echo "check-binary-clean: no binaries matched -- refusing to report success" >&2
  exit 2
fi

if [ "$status" -ne 0 ]; then
  echo "" >&2
  echo "libsignal is AGPL-3.0-only. Handing a binary containing it to anyone is" >&2
  echo "the licence's ordinary trigger. The product depends on nothing under the" >&2
  echo "AGPL, so if such a symbol is in a build, find out why before this goes" >&2
  echo "anywhere." >&2
  echo "" >&2
  exit 1
fi

echo "check-binary-clean: ${checked} binary(ies) carry no AGPL code"
