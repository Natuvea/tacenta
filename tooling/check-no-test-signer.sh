#!/usr/bin/env bash
# Fail if a shipped build can sign device lists with a software account key.
#
# Decision 0162: the account key lives in the phone's security chip, used
# only after the owner's face or finger. `tacenta-devicelist` also has a
# software key, behind its `test-signer` feature, for tests and the
# cross-language harness. A shipped build that turned it on would let code
# sign lists with no chip and no prompt. The TypeScript head checks its own
# shipped module (`npm run test:shipped`); this asks the Rust build graph the
# same of every shipped crate, with the features each release build uses.
#
# It checks that it can fail: the FFI's harness build turns the feature on,
# and the check must see it there, or it is refused as blind.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# crate | features the release build passes | target
shipped=(
  "tacenta-ffi||"
  "tacenta-cli||"
  "tacenta-server|postgres|"
  "tacenta-gateway|postgres|"
  "tacenta-wasm||wasm32-unknown-unknown"
)

enabled() { # crate features target -> prints the test-signer lines, if any
  local args=(tree -q -e features,normal -p "$1" -i tacenta-devicelist)
  [ -n "$2" ] && args+=(--features "$2")
  [ -n "$3" ] && args+=(--target "$3")
  # A crate that does not reach tacenta-devicelist at all prints nothing,
  # and cannot turn the feature on. Any other failure is not a pass.
  local out
  if ! out="$(cargo "${args[@]}" 2>&1)"; then
    case "$out" in
      *"did not match any packages"*) return 0 ;;
      *) echo "check-no-test-signer: cargo tree failed for $1:" >&2; echo "$out" >&2; exit 2 ;;
    esac
  fi
  printf '%s\n' "$out" | grep 'feature "test-signer"' || true
}

if [ -z "$(enabled tacenta-ffi harness '')" ]; then
  echo "check-no-test-signer: blind: the FFI harness build turns test-signer on, and this did not see it" >&2
  exit 2
fi

status=0
for row in "${shipped[@]}"; do
  IFS='|' read -r crate features target <<<"$row"
  hits="$(enabled "$crate" "$features" "$target")"
  if [ -n "$hits" ]; then
    echo "ERROR: $crate (features: ${features:-none}) turns on test-signer:" >&2
    echo "$hits" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "no-test-signer: ${#shipped[@]} shipped builds clean"
exit "$status"
