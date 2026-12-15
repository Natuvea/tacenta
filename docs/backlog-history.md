# Backlog history

Entries moved out of `docs/backlog.md` once what they described had shipped
or been superseded, kept as written for their reasoning. What is current is
in the backlog and `CHANGELOG.md`.

## Moved 14 Dec 2026

Done locally by decision 0165 (the directory keeps the pool for an unchanged
bundle and each deposit replaces it):

- **One-time keys after a sign-in from saved state.** Enrollment now stocks
  the pool (0161, amended), but each later sign-in registers again, which
  empties it until the next republish, so first contacts in between use the
  last-resort key. Depositing at every sign-in loses queued first messages
  (0161 says why). Needs: provisioning that keeps the pool when the device's
  keys are unchanged, or a trim that keeps keys by age rather than by count.

Done locally by decision 0166 (an id per send and a delivered notice; a full
outbox refuses instead of dropping; no "failed" outcome, since the relay
keeps a message until the recipient's device takes it):

- **A per-send outcome.** `send` gives no stable id or outcome an app can
  show: retries stop after ten attempts per run and the outbox evicts at
  4,096 (`delivery.rs`). Needs: an id per send, pending / delivered / failed,
  and backpressure before eviction.

## Moved 13 Dec 2026

Superseded since: session state, `set_recovery` and `recover`, the Android
`.aar`, async bindings and the CLI release workflow (`publish-cli.yml`) all
shipped; the browser binding was dropped (the TypeScript head is Node only).

### Client and SDK

- **Client SDK — beyond the first facade.** The `Client` facade exists
  (`connect` / `send` / `receive`, decision record 0028), and now carries the
  trust/status operations **`rotate`** (re-key the bound identity, authorized
  by the current key; adopts the new identity and drops peer sessions) and
  **`delivered_watermark`** (the delivered-to-all query, decision record
  0026), plus **persistent identity** — `export_identity` /
  `connect_with_identity` keep the bound key across restarts so a returning
  client refreshes rather than being locked out by trust-on-first-use
  (decision record 0031). **Reconnection and backlog drain are done**:
  `receive` polls before waiting (offline backlog drains immediately), both
  `send` and `receive` reconnect with bounded backoff when the connection is
  found dead (a send retries the same ciphertext once, so the ratchet never
  double-advances), and an undecryptable message is acknowledged past rather
  than allowed to wedge the queue (`tests/resilience.rs` pins all three).
  **Session persistence is done** (decision record 0051): `export_state` /
  `connect_with_state` / `sign_in_with_state` (and `_tls`) persist the
  identity *and* the live ratchet sessions, so a restarted process resumes
  conversations mid-ratchet — a message a peer sent while it was down still
  decrypts, where identity-only persistence dropped it silently
  (`tests/resilience.rs`, `crypto.rs::sessions_survive_export_import`).
  What remains to make it production-grade: the **rest of the trust
  operations** — `set_recovery` /
  `recover` — for which the keypair export/import added in 0031 is the first
  half, leaving the recovery-secret representation and the recover
  choreography on `Client`; and **at-rest encryption of the state blob** (a
  device keystore / secure-enclave integration — the blob carries session
  secrets and the identity key; the app owns this today, a platform-bindings
  concern later). Naming rule for all of it: no stuttering (no
  `client.chat.chat`); verb methods on the handle.
- **SDK bindings — beyond the first.** The first binding exists
  (`tacenta-ffi`, UniFFI Swift/Kotlin, decision record 0029), and the
  **Swift SDK is now packaged** (decision record 0052): `bindings/swift/`
  builds a three-slice xcframework (macOS + iOS device + simulator), a
  Swift Package wrapping it, and a runnable `quickstart` example that
  reaches hosted Tacenta over TLS (the FFI gained `signUpTls` /
  `Client.signInTls`, since folded under the `Tenant` handle by 0090); the
  `swift-package` CI job builds and compiles all
  of it on every push. What remains: the **Android `.aar`** and its example
  (the Kotlin equivalent); a **signed, hosted xcframework release**
  (`binaryTarget` `url:` + `checksum:`, versioned release workflow);
  **session-state on the FFI** (export `export_state` / `sign_in_with_state`
  from 0051 so mobile apps get durable sessions); **async export** (UniFFI
  async, so Swift sees `async` methods rather than blocking ones); and the
  **web (wasm) binding**, built as `crates/tacenta-wasm` + `sdk/typescript`
  over the WebSocket carriage (decision 0090), unpublished
  pending the licensing gate.
- **CLI release builds are manual.** The prebuilt binaries (macOS arm64,
  Linux x86_64 static musl, Linux arm64 via `cross` + the repo `Cross.toml`,
  Windows x64) ship from `https://tacenta.com/install.sh` / `install.ps1` and
  live under `/dl/` — but they are built by hand on the per-OS machines and
  uploaded over SSH. A release workflow (CI jobs building all four on the
  self-hosted runners, uploading to the server) would make a CLI release one
  action instead of a checklist.

### Onboarding and developer experience

From an onboarding usability review. The finding: the gaps
are conceptual, not frictional — the developer is never handed the object model
(tenant → users → devices; API key vs tenant password), so every later confusion
starts at that gap. Five approved actions, cheap-and-clarifying first.

- **S1/S5 — the model and the map (website). Done.** A small, skippable
  section on `/quickstart`: the model (tenant → users → devices, and API key vs
  tenant password, each labelled with what it unlocks) and a progress map *Get a
  key → Install → Try → Chat → Build*. The map's stages are the funnel's
  measurable points (server-side signals only) when instrumentation lands.
- **S2 — make the two credentials structurally distinct. Done.** The API key
  now carries its job on `/signup` ("your app uses this…") and in the quickstart
  model, distinct from the tenant password's job; names stay honest, the design
  carries the distinction.
- **S3 — defuse the one-time-key trap. Affordance done; reset deferred.** The
  `/signup` result card now has a one-click Download (client-side only) and gates
  the one navigating action behind an "I've saved it" checkbox. **Guardrail
  (0083, load-bearing) held: the key is never persisted server-side or the "only
  a hash" property weakened to simplify saving.** The email-gated password *reset* is
  the separate, still-deferred half (see the tenant password-recovery item under
  Accounts and tenancy).
- **S4 — bridge the SDK gulf.** Near-term: a signposted "smallest real
  integration + honest expectations" right after chat. Programme: the published
  package (see the release-workflow item under Client and SDK), promoted so the
  next step stops being "build from source". The published artifact must be the
  verified one and must not outrun the audit status.

