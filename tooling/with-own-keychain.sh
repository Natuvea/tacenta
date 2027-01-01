#!/usr/bin/env bash
# Run one command with a login keychain of its own, on a Mac.
#
#   bash tooling/with-own-keychain.sh <program> <arguments...>
#
# For tests that write to the login keychain. A CI runner that macOS starts as
# a service has a session of its own, in which the person's login keychain is
# locked; and a test has no business in it anyway. The command gets a home
# folder, and in it a new, unlocked keychain that is its default. Both are
# deleted after. macOS keeps the choice of keychain in the home folder, so the
# person's own stays as it was.
#
# The file is not called login.keychain-db: on macOS 27.3.1 a new keychain of
# that name refuses the password it was made with, here in a temporary folder.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "with-own-keychain: only on a Mac" >&2; exit 1; }
[ $# -ge 1 ] || { echo "usage: with-own-keychain.sh <program> <arguments...>" >&2; exit 1; }

# The compilers stay where they are.
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
home=$(mktemp -d)
export HOME="$home"
keychain="$home/Library/Keychains/test.keychain-db"
trap 'security delete-keychain "$keychain" >/dev/null 2>&1 || true; rm -rf "$home"' EXIT
mkdir -p "$home/Library/Keychains" "$home/Library/Preferences"
security create-keychain -p test "$keychain"
security list-keychains -d user -s "$keychain"
security default-keychain -d user -s "$keychain"
security set-keychain-settings "$keychain" # no lock after a while
security unlock-keychain -p test "$keychain"
[[ "$(security default-keychain)" == *"$home/"* ]] \
  || { echo "with-own-keychain: the new keychain is not the default one" >&2; exit 1; }
# Stopped, it stops the command, and deletes nothing until that has ended. What
# the command itself started may go on, without a keychain.
"$@" &
child=$!
trap 'kill "$child" 2>/dev/null || true' INT TERM HUP
status=0
wait "$child" || status=$?
while kill -0 "$child" 2>/dev/null; do wait "$child" || status=$?; done
exit "$status"
