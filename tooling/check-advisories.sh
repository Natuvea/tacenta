#!/usr/bin/env bash
# Fail on a known-vulnerable dependency, and keep every exception honest.
#
# Nothing checked dependency advisories until 2026-08-04. The July internal
# review ran `cargo audit` by hand, reported what it found, and that was the
# only time it ran. A check nobody runs is a check that reports whatever the
# last person to look happened to see.
#
# **The exception this file exists to hold, and the trap in it.** `cargo audit`
# reports RUSTSEC-2023-0071 against `rsa 0.9.10` -- the Marvin attack, a timing
# side channel that can recover a key, medium severity, *no fixed upgrade
# available*. In a cryptography product that is the first line an auditor greps
# for, so the reasoning had better be written down rather than remembered:
#
#   `rsa` is a dependency of `sqlx-mysql`. This workspace takes `sqlx` with
#   `default-features = false` and only the `postgres` driver, so `sqlx-mysql`
#   is never compiled and `rsa` is a Cargo.lock entry rather than shipped code.
#   `cargo audit` reads the lockfile, which lists everything that *could* be
#   enabled, so it sees the crate and cannot see that nothing selects it.
#
# That reasoning is true today and is one feature flag away from being false.
# So it is not left as a comment: the check below proves the premise before
# honouring the exception. If anything ever pulls `sqlx-mysql` into the real
# build graph, the ignore stops being justified and this fails -- rather than
# quietly continuing to suppress a live timing side channel in a crypto
# product, which is the exact shape of accident worth spending a script on.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if ! command -v cargo-audit >/dev/null 2>&1; then
  echo "advisories: cargo-audit not installed, skipping"
  echo "advisories: install with 'cargo install cargo-audit' -- this check did NOT run"
  exit 0
fi

# --- The premise behind the RUSTSEC-2023-0071 ignore ------------------------
# `cargo tree` resolves what actually builds, unlike the lockfile.
#
# **`--all-features` is load-bearing, and the first draft of this check was
# vacuous without it.** `sqlx` is optional, behind tacenta-accounts' `postgres`
# feature, so a plain `cargo tree -e normal` contains no `sqlx` at all -- the
# grep could never match, and the check passed by looking at a tree the crate
# was never in. Under `--all-features` the tree carries `sqlx-core` and still
# no `sqlx-mysql`, which is the statement worth making: not "nothing selects
# the MySQL driver today" but "nothing here can select it".
echo "advisories: checking that sqlx-mysql is not in the build graph"
if cargo tree -e normal --all-features 2>/dev/null | grep -q "sqlx-mysql"; then
  echo "" >&2
  echo "ERROR: sqlx-mysql is now in the build graph." >&2
  echo "" >&2
  echo "The ignore of RUSTSEC-2023-0071 in .cargo/audit.toml rests on this" >&2
  echo "crate never being compiled: it is what pulls in \`rsa\`, which carries" >&2
  echo "a key-recovery timing side channel with no fixed upgrade." >&2
  echo "" >&2
  echo "Either drop the MySQL driver again, or remove the ignore and deal with" >&2
  echo "the advisory on its merits. Do not do neither." >&2
  echo "" >&2
  exit 1
fi

# --- The premises behind the RUSTSEC-2026-0459 and RUSTSEC-2026-0538 ignores --
# Both crates are in Cargo.lock and in no build graph. The ignore is a
# disposition of the finding, not a fix: the packages stay in the lockfile.
# The check below fails closed (see its header for scopes and exit codes) and
# also refuses any ignore in .cargo/audit.toml that it does not list.
echo "advisories: checking lock-only exceptions against the build graph"
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required for tooling/check-lock-only-exceptions.py." >&2
  exit 1
fi
# The same script proves the premise of the RUSTSEC-2026-0620 ignore
# (curve25519-dalek's AVX-512 backend): no release artifact is built with
# nightly or with dalek's cfg(nightly), checked in the release workflows here
# and in the build records by the binder on each release.
python3 tooling/check-lock-only-exceptions.py

echo "advisories: cargo audit"
cargo audit
