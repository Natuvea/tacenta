# 0075 — libsignal removed; tacenta-core is the sole crypto provider

## Decision

On 4 August 2026 the `libsignal-protocol` dependency was removed from every
distributable build of the product, along with the provider that wrapped it.
The tacenta-core implementation is the sole cryptographic provider.

## The dependency graph

The product's dependency graph contains no libsignal crate and no GPL, AGPL, or
other strong-copyleft dependency. Permissive and file-level licences (MIT,
Apache-2.0, and MPL-2.0, the last via UniFFI) are present and permitted. `tooling/check-no-agpl.sh` resolves the build
graph on every run and fails if a strong-copyleft crate reaches it;
`tooling/check-tree-clean.sh` refuses tracked object code carrying such symbols.

## Distribution

The libsignal-era builds were used locally during development and were not
published to any registry. The SDK packages are published to registries only
after the signed clean-room evidence packet has been verified against the exact
commits used for the launch artifacts, and only from a graph the checks above
certify free of GPL, AGPL, or strong-copyleft dependencies.

## The clean-room method

tacenta-core is developed and maintained in its own repository under the
Apache-2.0 licence. The public statement of how it was built — the boundary
between published protocol specifications and any third-party implementation —
lives in that repository's method documentation, and a short provenance note is
kept alongside this record at `docs/clean-room-provenance.md`.
