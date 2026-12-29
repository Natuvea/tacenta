#!/usr/bin/env bash
# Use the Rust crate the way a project outside this repository does: a new
# project depends on tacenta-client by git address and commit, and builds
# examples/chat.rs, copied as it is. The test-only account key
# (`test-signer`) must not come along.
#
#   tooling/outside/rust.sh [git-address]
#
# Without an address it reads this repository's own commit from the disk;
# changes that are not committed are not in it.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
address=${1:-file://$root}
commit=$(git -C "$root" rev-parse HEAD)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src"
git -C "$root" show "HEAD:crates/tacenta-client/examples/chat.rs" > "$work/src/main.rs"
cat > "$work/Cargo.toml" <<TOML
[package]
name = "chat"
version = "0.1.0"
edition = "2024"

[dependencies]
tacenta-client = { git = "$address", rev = "$commit" }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time"] }

[profile.release]
overflow-checks = true

[profile.dev.package.libcrux-ml-kem]
opt-level = 1
TOML
# No CARGO_TARGET_DIR of the caller's, so nothing already built here is used.
export CARGO_TARGET_DIR="$work/target"
cd "$work"
cargo build --quiet
if cargo tree -e features -i tacenta-devicelist | grep -q test-signer; then
  echo "outside rust: the test-only account key is in the build" >&2; exit 1
fi
status=0
out=$(TACENTA_API_KEY="tct_$(printf '0%.0s' {1..64})" TACENTA_PASSWORD=none TACENTA_SERVER=127.0.0.1:1 \
  "$work/target/debug/chat" alice bob 2>&1) || status=$?
[ "$status" = 1 ] && grep -qi "refused" <<<"$out" \
  || { echo "outside rust: the program did not report the missing server: $out" >&2; exit 1; }
echo "outside rust: examples/chat.rs builds and runs from $address at ${commit:0:7}"
