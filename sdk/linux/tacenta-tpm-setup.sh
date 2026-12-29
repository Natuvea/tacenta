#!/usr/bin/env bash
# One-time setup so a person's Linux computer can keep Tacenta's key in its
# TPM security chip (decision 0162, increment 8). Run once, as an admin:
#
#   sudo ./tacenta-tpm-setup.sh [username]
#
# It does two things, and nothing else:
#
# 1. Lets the user use the chip, by adding them to the `tss` group (it takes
#    effect at their next sign-in).
# 2. If the chip has no lockout password, sets one: a long random value that
#    is never written down or shown. Without it, anyone who can run programs
#    on this computer, a thief who starts their own system included, can
#    reset the chip's count of wrong PINs and guess for ever. Before setting
#    it, if the chip allows too many guesses, it sets the limit to 32 wrong
#    PINs, then one more every two hours.
#
# The cost of step 2: the chip's wrong-PIN lockout can then only be undone by
# clearing the chip in the computer's firmware settings, which also deletes
# every key in it. A chip that already has a lockout password (for example
# one Windows set up) is left as it is.
#
# TPM2TOOLS_TCTI, if set, chooses the chip; tests use a software one, with
# TACENTA_TPM_SETUP_TEST=1, as a software chip is otherwise left alone.

set -euo pipefail

say() { printf '%s\n' "$*"; }
fail() { printf 'tacenta-tpm-setup: %s\n' "$*" >&2; exit 1; }

user="${1:-${SUDO_USER:-}}"
[ -n "$user" ] || fail "say which user: sudo $0 <username>"
id "$user" >/dev/null 2>&1 || fail "there is no user called $user"
[ "$(id -u)" -eq 0 ] || fail "run this as an admin: sudo $0 $user"

for tool in tpm2_getcap tpm2_changeauth tpm2_dictionarylockout; do
  command -v "$tool" >/dev/null || fail "install the tpm2-tools package first"
done
if [ -z "${TPM2TOOLS_TCTI:-}" ]; then
  [ -e /dev/tpmrm0 ] || fail "this computer has no TPM security chip that Linux can use (no /dev/tpmrm0)"
  export TPM2TOOLS_TCTI="device:/dev/tpmrm0"
fi

# A software chip (swtpm, IBM's simulator) is not used; change nothing.
maker="$(tpm2_getcap properties-fixed | sed -n '/TPM2_PT_MANUFACTURER:/{n;s/^ *raw: *//p;}' | head -n 1)"
# TACENTA_TPM_SETUP_TEST=1 lets the tests run the steps on swtpm.
case "${TACENTA_TPM_SETUP_TEST:-0}:$maker" in
  0:0x49424D00|0:0x49424D20) say "Note: this is a software chip (as in a virtual machine), so Tacenta will not use it and nothing is changed."; exit 0;;
esac

# Step 1: the tss group.
getent group tss >/dev/null || fail "there is no tss group; install the tpm2-tss package"
if id -nG "$user" | tr ' ' '\n' | grep -qx tss; then
  say "$user can already use the chip."
else
  usermod -aG tss "$user"
  say "$user can use the chip from their next sign-in."
fi

# Step 2: the lockout password and the guess limit.
report="$(tpm2_getcap properties-variable)"
value() { printf '%s\n' "$report" | sed -n "s/^ *$1: *//p" | head -n 1; }
lockout_set="$(value lockoutAuthSet)"
owner_set="$(value ownerAuthSet)"
case "$lockout_set" in 0|1) ;; *) fail "the chip did not report lockoutAuthSet";; esac
[ "$owner_set" = 0 ] || say "Note: the chip's storage has an owner password, so Tacenta cannot use it."

if [ "$lockout_set" = 1 ]; then
  say "The chip's wrong-PIN limit is already protected; nothing to change."
  exit 0
fi

max_fail=$(( $(value TPM2_PT_MAX_AUTH_FAIL) ))
interval=$(( $(value TPM2_PT_LOCKOUT_INTERVAL) ))
a_year=0
[ "$interval" -gt 0 ] && a_year=$(( 31536000 / interval ))
if [ "$max_fail" -eq 0 ] || [ "$interval" -eq 0 ] || [ $(( max_fail + a_year )) -gt 50000 ]; then
  tpm2_dictionarylockout -s -n 32 -t 7200 -l 86400 >/dev/null
  say "Set the chip to allow 32 wrong PINs, then one more every two hours."
fi

# 32 random bytes, the most the chip takes. The tool reads a new password only from a file it
# can seek in, so it goes in a root-only folder under /run (kept in memory,
# never on disk) and is removed at once; it is never on a command line.
work="$(mktemp -d /run/tacenta-tpm-setup.XXXXXXXX)"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"
head -c 32 /dev/urandom > "$work/new"
[ "$(wc -c < "$work/new")" -eq 32 ] || fail "could not read the system random source"
tpm2_changeauth -c lockout "file:$work/new" >/dev/null \
  || fail "the chip refused the lockout password"
rm -rf "$work"

[ "$(tpm2_getcap properties-variable | sed -n 's/^ *lockoutAuthSet: *//p')" = 1 ] \
  || fail "the chip did not keep the lockout password"
say "The chip's wrong-PIN limit is now protected. It can only be undone by clearing the chip in the firmware settings."
