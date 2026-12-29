#!/usr/bin/env bash
# Fail if `cargo publish` would send any crate of this workspace to a registry.
#
# No crate is uploaded (docs/publishing.md). Each takes `publish = false` from
# the workspace, and a crate that leaves the line out is open to upload
# without a word. This asks cargo what it makes of each manifest.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

cargo metadata --no-deps --format-version 1 | python3 -c '
import json, sys
crates = json.load(sys.stdin)["packages"]
# cargo gives [] for `publish = false`, and null for no line at all.
loose = sorted(c["name"] for c in crates if c["publish"] != [])
if not crates or loose:
    sys.exit("check-crates-private: add `publish.workspace = true` to: %s" % (", ".join(loose) or "no crate was found"))
print("check-crates-private: none of the %d crates can be uploaded" % len(crates))
'
