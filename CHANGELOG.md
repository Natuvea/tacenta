# Changelog

One section per release tag, newest first; the section for the next tag
sits at the top under its version before the tag exists, and
`tooling/check-versions.sh` refuses a tag without one (`docs/releasing.md` has
the order of a release). Dates are the day the tag was pushed. Earlier tags (v1.0.0 to v1.1.2) predate this file; the
commits carry their story.

## v1.15.0 (2026-12-14)

- `tacenta-client`: a send whose save failed is no longer delivered later; a
  first sign-in whose save failed can be retried on the same device; a
  replaced Swift or Kotlin message stream no longer loses a message
  (decision 0164).
- `tacenta-accounts`: sign-in is throttled on the PostgreSQL store, as on the
  built-in one.
- `tacenta-server`: a tenant creates at most 200 users an hour; past that a
  signup is refused as rate limited until the hour has passed.
  `TACENTA_USER_SIGNUPS_PER_TENANT_HOUR` sets another cap (decision 0168).
- Every head: `Client.changePassword(current, new)` (`change_password` in
  Rust) changes a signed-in user's password. It needs the current one, and
  every other session ends (decision 0169).
- `tacenta-client`: an account's first sign-in stocks the one-time key pool,
  as `connect` does (decision 0161, amended).
- `tacenta-directory`: registering the same bundle again keeps the one-time
  key pool, so first contacts after a relaunch get one-time keys; a deposit
  replaces the pool instead of adding to it (decision 0165). Server only.
- Every head: the sealed state is encrypted as well as authenticated, keys
  included, under the store's key (decision 0167). Nothing changes for apps;
  older states are read and replaced at the next save. A client from before
  this release refuses to sign in with a state saved by this one.
- Every head: `send` returns the message's id, and a new item,
  `Delivered { to, id }` (`{ kind: "delivered", to, id }` in TypeScript),
  says when the recipient's device has it. A full outbox refuses a send with
  `RateLimited` instead of dropping a message still being resent (decision
  0166). Apps that match every item kind need one more case. A saved state
  with notices not yet released does not read in older clients.
- `tacenta init` keeps the API key in an owner-only, git-ignored file, not in
  source.
- TypeScript: the declarations typecheck in a Node-only project.
- `tacenta init`: the Rust app's README copies the repository's `Cargo.lock`
  before the first build, so the app builds with the versions the repository
  is tested with.
- **Deploy order:** the server first. The PostgreSQL store adds an index on
  users (migration 0005), applied at start. The directory's snapshot and
  journal formats are unchanged, and older clients keep working against the
  new server. A client from this release needs this server for
  `changePassword`; a saved state written by it does not read in older
  clients, so an app cannot roll back to an older SDK and keep its state.

## v1.14.0 (2026-12-13)

- `tacenta-client`: a device replaces its last-resort prekey while at least 256
  of the key's handshakes remain, and publishes a bundle naming the new one; the
  retired key keeps the rest of its budget for contacts already in flight
  (decision 0160).
- `tacenta-directory`: bundle lookups are limited to 600 an hour per signed-in
  caller and per source address for anonymous lookups; past that a lookup is
  refused with `RateLimited`, whether the handle exists or not (decision 0160).
- `tacenta-client`: each one-time prekey is offered to the directory once
  (decision 0161).
- `tacenta-client`, `tacenta-directory`: each device signs a record of its
  state generation, and the directory keeps the highest one and returns it
  with its answer on restore (decision 0163). New directory request
  `WitnessRecord`.
- **Deploy order:** the server first. The directory now writes snapshot format
  v4 and a new journal record; an older server cannot read them, so keep a copy
  of the data directory from before the upgrade if you may need to roll back.
  Older clients keep working against the new server.

## v1.13.2 (2026-12-13)

- `tacenta-client`: a send wakes a receive that is already waiting, so it
  decides again whether a message awaits its receipt. Before, a message sent
  while the app's receive loop was idle could wait for other traffic before
  it was resent.
- `tacenta-server`: a new journal segment's directory entry is flushed through
  the shared helper, so the server starts with a data directory on Windows.
- Documentation built with rustdoc warnings as errors in CI; the CI step that
  checks the specification for `sorry` now fails when it finds one; the threat
  model states that a tenant's users are not protected from the tenant.

## v1.13.1 (2026-12-13)

- `tacenta-transport`: a `Connection` queues at most two response frames that
  no request has taken. The next one ends the connection: the request that is
  waiting, and every later one, fails with an `InvalidData` error carrying the
  new `UnmatchedResponses` type, and the caller reconnects as it does after any
  other I/O error. A relay that answers each request once never has more than
  one response on its way to a connection whose requests run to completion,
  so traffic that worked before is unaffected. The relay server's request loop
  reads each frame through a reader that keeps a partly read frame when the
  loop stops to write a push notification, so a push that arrives in the
  middle of a client's request frame no longer loses the part already read.
  Nothing on the wire changes.
- `tacenta-transport`: a `Connection::request` that is cancelled after its
  frame was written no longer leaves its response behind: the next request
  takes and discards it before it writes, so it gets its own answer, and the
  discarded response does not count toward the two-frame bound. A request
  cancelled while its frame was being written ends the connection, and every
  later request fails with `BrokenPipe` so the caller reconnects.
- Files the Rust crates write are now created owner-only: the server's
  snapshot files (`state.snapshot` and the others) and journal segments
  (`0600`, in a data directory it creates as `0700`), `FileStateSink`'s state
  file, the durable store's files, the echo bot's identity file and the CLI's
  config file. Files made by earlier versions keep their mode until they are
  written again, and an existing directory is not changed, so run `chmod 700`
  on the server's data directory. The temporary file of an atomic write now
  has a fresh name each time; one left by an interrupted write is safe to
  delete. The echo bot no longer writes its identity through a file or link
  already at that path, and the CLI reports a failure to restrict its config
  file instead of ignoring it.
- The TypeScript, Swift and Kotlin file savers (`fileStateSink`) create
  their files owner-only and never follow a link at the temporary name. The
  TypeScript one now stages each save in a new file under a random name,
  created exclusively with mode 0600 and removed if the save fails; the Swift
  and Kotlin ones are the Rust `FileStateSink` through the FFI and share its
  writer.

## v1.13.0 (2026-12-12)

This release changes the SDK surface in every head; apps written against
v1.12 need updating. Clients and CLIs from v1.12 cannot look up a tenant's
users against this server.

**A small app surface (decision 0157).** An app uses eight calls:
`Tenant.connect(apiKey, server)`, `signUp`, `signIn(user, password, keep)`,
and on the client `address`, `find`, `send`, `messages()` and `shutdown()`.
- `keep` is a sink for the state and a secure store for its key. The client
  resumes from the sink, saves whenever it must (at sign-in, before each
  send goes out, before a receipt goes out, and before a delivered batch is
  released on the server), and recovers by itself from an older copy put
  back. Each head ships an atomic file sink (`FileStateSink`,
  `fileStateSink`) that creates the file readable by its owner only. A
  state saved by this release cannot be read by an earlier one.
- `messages()` yields each message, in order, with an `id` that stays the
  same if the message is handed over again after a crash, so an app that
  stores by `id` stores it once. It also yields a notice when a message from
  someone arrived and could not be read, once per sender until one of their
  messages reads again.
- When signing in discards this device's conversations, because its saved
  state was found older than one already seen (by the secure store's
  counter or by the server), `messages()` first yields `sessionsReset`
  (`Incoming::SessionsReset`, `.sessionsReset`, `Incoming.SessionsReset`).
  Tell the user: contacts' earlier messages are lost and their next ones
  start new conversations.
- The earlier calls (`receive`, `inbound`, `exportState`,
  `signInWithState`, `attachSecureStore`, `setStateSink`, `undecryptable`,
  `unconfirmedSends` and the rest) are gone from the bindings and hidden in
  Rust. In Rust, `Tacenta` is now `Tenant`.
- A `send` refused because the recipient's published identity key is not
  one the client accepts for that address fails with `identityMismatch`.

**Typed content (decision 0159).** `send` takes text, a location, a payment
request or an app's own named data (`custom`), and `Message.content` holds
what arrived, or `unsupported` for content this version cannot read. The
kind travels inside the encryption. Content that breaks a rule is refused
with `invalidArgument`. A payment request is data only; the SDK moves no
money. A string passed to `send` is text in TypeScript and Rust.

**Delivery (decisions 0155, 0156 and 0158).**
- Every message carries an id inside the encryption and is kept until the
  recipient's device confirms it, resent until then, including after a
  restore, and stored once by the recipient. Once `send` succeeds, do not
  send again, even after a network failure.
- The relay stores a message resent after a lost reply once.
- When two people message each other for the first time at the same
  moment, every message now reads; before, one could be lost and later
  messages in one direction stopped arriving.

**Ready-made secure stores.** `KeychainSecureStore` (Swift, the Keychain),
`com.tacenta.sdk.KeystoreSecureStore` (Android, the Android Keystore),
`OsKeychainStore` (Rust, macOS and Linux) and `osKeychainStore` (TypeScript,
macOS and Linux, through the tools the system ships). A machine with no
keychain running reports `storeUnavailable`.

**Server.**
- Every change to the relay and the directory is journalled and fsynced
  before the client is told it succeeded, and replayed on startup, so a
  server stopped without warning loses nothing it acknowledged. A poll
  delivers a message only once it is on disk. The directory and relay
  snapshot is one file, `state.snapshot`.
- Directory lookups of a tenant's users are authenticated, and answered
  only within the tenant. `TACENTA_DIRECTORY_TENANT_LOOKUP=open` restores
  the anonymous lookup for clients from v1.12.
- The gateway closes a directory connection over its hourly limit with code
  4429, and every head reports `rateLimited`
  (`GATEWAY_DIRECTORY_UPGRADES_PER_HOUR`, 120 by default).

**Operations.** Encrypted backups of the server's state and accounts
database every fifteen minutes, a restore script, and a drill that destroys
a server and restores it from its backup (decision 0154; the deploy README
has the setup). The CLI and the echo bot create their key files readable by
their owner only.

## v1.12.7 (2026-12-12)

- Server: the relay checks the recipient of every message more strictly
  before accepting it. Clients and the CLI need no update.

## v1.12.6 (2026-12-12)

- Carries everything listed under v1.12.5, which was tagged but not deployed
  or published: the deploy's build-record check refused the gateway binary.
- Release tooling: the build-record check accepts a binary that does not link
  curve25519-dalek (the gateway) and records it as not linking it. Such a
  binary is refused if the artifact names the crate anyway, or if the build
  shows any other trace of the crate without its library.

## v1.12.5 (2026-12-12)

- A sealed restore checks the state's freshness with the secure store's
  counter and with the directory. When a restore is detected as older than the
  last save, the client keeps its identity and starts new sessions; a later
  older verdict from `checkpoint` does the same (decision 0078, 3b). Save a new state after a
  `SessionsDiscarded` outcome (`sessionsDiscarded` in the Swift and TypeScript
  heads), and after every send and receive.
- `reconnect` and `checkpoint` report a failed republish after a later older
  verdict as their error.
- After a relay error, `receive` and `drain` return a batch's messages,
  oldest first, from the next call that succeeds, and a caller waiting on
  `mail` is woken for them.
- With a secure store attached, `receive` returns its messages even if the
  counter commit fails; `send` still fails if its commit fails. Seal the
  state again after each receive: a state from before the last receive
  restores as older.
- CLI and echo bot: improved handling of delivered batches.
- tacenta-core is pinned to `f9225cd8`, which hardens session setup. State
  and queued messages carry over in both directions between this pin and
  the previous one.
- Dependencies: `url` 2.5.9 and `serde_json` 1.0.157. `cargo audit` keeps
  three exceptions with checked premises: two packages that are in
  `Cargo.lock` but in no build graph (RUSTSEC-2026-0459, RUSTSEC-2026-0538),
  and `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), whose affected backend is
  compiled only by a nightly compiler; every release artifact is built with a
  stable one, and the release workflows refuse a build that is not.
- TypeScript: the SDK runs on Node only (22 or later) and refuses in a
  browser, a Chrome extension included (`Tacenta.connect` throws
  `unsupportedPlatform`); decision 0150. Sealed state is now on this head too:
  `Client.attachSecureStore`, `Client.exportStateSealed` and
  `Tacenta.signInWithStateSealed`, with a `SecureStore` the app supplies (a
  32-byte key and a counter kept in the operating system's keychain).
- `Client.shutdown()` (TypeScript, Swift, Kotlin): a receive waiting for
  mail ends without taking anything, a receive already taking a batch
  returns it, and later calls are refused. Call it before letting a client
  go while a receive may be pending, for example when replacing it with one
  restored from a saved state. A Rust client is shut down by dropping it.
- Release builds record their provenance, and the publish and deploy
  workflows bind each artifact to its build record. macOS builds use Rust
  1.98.1, with a separate build folder for each target.

API changes. Code that implements or matches on these types needs a change:

- `CryptoProvider` gains a required method, `discard_prekeys`, with no default.
  An external implementor must add it; the implementation in this repository
  (`OpenParty`) does.
- The conformance run's conversation, the same in TypeScript, Swift and
  Kotlin, gains a sealed-state step: a store is attached, an older sealed
  export restores as `sessionsDiscarded` and the latest as `resumed`.
- Every head gains an error kind, `unsupportedPlatform`
  (`ErrorKind::UnsupportedPlatform`, `ClientError.UnsupportedPlatform`,
  `ClientException.UnsupportedPlatform`): the TypeScript head raises it in a
  browser; no native head does. A Swift `switch` over `ClientError` without a
  `default` needs a new case.
- `DirRequest` gains a variant, `WitnessAnchor`, and `DirResponse` gains a
  variant, `Witnessed`. An exhaustive `match` on either needs a new arm. Neither
  enum is marked `non_exhaustive`, and this release does not change that.
- The directory answers `WitnessAnchor` with the verdict and its highest
  generation; a client falls back to `Witness` against a directory without it.
  Upgrade the directory server before the clients.

What this change does not do:

- Detection covers restores that the secure store's counter or the directory
  identifies as older.
- The directory's answer is authenticated only over TLS; use the TLS
  constructors (`connect_with_state_sealed_tls`, `sign_in_with_state_sealed_tls`,
  or a `Tenant` whose service document names TLS). The counter check does not
  depend on the connection.
- While a republish after a later older verdict is pending, each `send` and
  each `drain` (and so each wake-up of `receive`) runs it, which makes up to two
  additional directory round trips (register, then deposit), under the existing
  transport error policy. A call that also reconnects runs it again, for up to
  four additional round trips. There is no retry loop beyond that, no latency
  guarantee, and a failure does not stop traffic.
- That pending state has no public accessor or outcome value. `send`, `drain`
  and `receive` do not report a failed republish; `reconnect` and `checkpoint`
  do. An account-path client in this state returns the existing
  `Error::Directory(DirResponse::RolledBack)` from `send`, `drain` and
  `receive` until it signs in again; no separate error identifies the
  state.

## v1.12.4 (2026-10-22)

- Updates rustls, rustls-webpki and webpki-roots for published advisories.
- Hardens session handling.

## v1.12.3 (2026-09-30)

- tacenta-core moves to `e06f8f41cd26e33bf34436a99d4b8f2669150371`.

## v1.12.2 (2026-09-27)

- tacenta-core moves to the signed, green `tacenta-assurance-v0.4.2` commit
  `d072ef2e85628ed8a9916d42aae1222c8f24c9a0`. This carries the published
  torsion replay fix and the current attestation set.
- Release packaging keeps the Android and Swift build outputs available for
  seven days so the exact release artifacts can be inspected before promotion.

## v1.12.1 (2026-09-11)

- tacenta-core moves to `fb89b15`.
  - An initial message whose `identity` or `ephemeral` key is not its canonical
    encoding is refused when it is decoded.
  - A repeated initial message must carry the session's peer identity as well
    as its ephemeral key; one carrying a different identity is refused
    (`NotARepeatedInitial`) where it used to be decrypted.
  - A saved session whose post-quantum key pair fails the FIPS 203 hash or
    modulus check is refused as malformed when it is loaded, where it used to
    load and then derive the wrong secrets.

## v1.12.0 (2026-09-11)

- The SDK is licensed Apache-2.0. Each package carries the licence, a
  `NOTICE` naming the copyright holder, and `THIRD_PARTY_NOTICES` for the code
  it bundles: the npm package, the Android `.aar`, the Swift xcframework and
  the CLI download.
- tacenta-core moves to `e1537e6`, which carries its September review. v1.11.6
  carried only the fix for GHSA-cgvw-9r5f-xrxp, on the older `970af90`.
  - Decoding refuses a curve key without its type byte, a KEM prekey of the
    wrong length, and any curve public key that is not its canonical
    encoding.
  - The classical ratchet refuses a stale message from its current receiving
    chain as out of order, instead of failing later.
  - The last-resort replay record fails closed per key once a key's budget is
    spent, instead of evicting older entries.
  - `create_prekeys` stops at the end of the identifier space.
  - A saved session or prekey store is validated when it is loaded, and one
    that breaks the format's rules is refused.
- Prekey stores are now saved in format `0x04`. Stores saved by earlier
  releases still load; a store saved by this release cannot be loaded by
  1.11.x.

## v1.11.6 (2026-09-11)

- Takes a tacenta-core hotfix to session-establishment decoding: the core
  pin moves from `970af90` to `5d2af97`, which is `970af90` with that one
  change. No API change.

## v1.11.5 (2026-09-05)

- The Swift DocC reference finally publishes. DocC names operator pages with
  colons (`!=(_:_:).json`), which `upload-artifact` rejects, so the
  reference-swift artifact was never created; it now travels between the
  build and publish jobs as a tarball, which the server's filesystem accepts.
  No SDK change.

## v1.11.4 (2026-09-05)

- The Swift DocC reference is now uploaded and published: v1.11.3 rendered
  it under `bindings/swift/`, but the release step looks for it at the repo
  root, so it uploaded nothing. `build-reference.sh` resolves its output
  path against the caller's directory before it descends into the package.
  No SDK change.

## v1.11.3 (2026-09-05)

- The Swift DocC reference now renders on the release runner: docc writes
  into a staging directory it creates itself, since the runner's docc
  refused an `--output-path` whose parent did not yet exist (v1.11.2's
  reference 404'd for that reason). No SDK change.

## v1.11.2 (2026-09-05)

- The Swift head's generated reference (DocC) now publishes. It is built
  from the module's symbol graph with `docc` directly, rather than
  `xcodebuild docbuild -scheme`, which failed on the release runner
  ("Supported platforms ... empty"); the reference is at
  `tacenta.com/dl/reference/swift/`. No SDK change.

## v1.11.1 (2026-09-05)

- Release plumbing only, no SDK change: the generated Swift DocC and Kotlin
  Dokka references are best-effort, so a documentation-tool failure on a
  runner no longer blocks publishing the binaries or running the
  conformance suite. v1.11.0 deployed the server but its binaries and
  surface manifest did not publish because the DocC step failed the job;
  v1.11.1 carries the same SDK and publishes it.

## v1.11.0 (2026-09-05)

- `inbound` on every head: a client's messages one at a time as they
  arrive, `receive` flattened. Rust gets a `Stream` (`Client::inbound`),
  TypeScript an async iterator (`for await (const m of client.inbound())`),
  Swift an `AsyncSequence` (`for try await message in client.inbound()`),
  Kotlin a `Flow` (`client.inbound().asFlow()`); on Swift and Kotlin the
  `Inbound` object's `next()` is the call underneath. `receive` is
  unchanged. The conformance transcript shows a message taken through the
  stream on all three SDK heads.
- `tacenta init <typescript|swift|kotlin|rust> [directory]` scaffolds an
  app with your API key in place and a README that says how to build the
  SDK from a checkout and run it.
- The release places DocC of the Swift package and Dokka of the Kotlin
  bindings under `tacenta.com/dl/reference/{swift,kotlin}/`, beside rustdoc
  and TypeDoc.
- The packages are built to ship (`docs/artifacts.md`): one release profile
  with LTO, and the xcframework's slices without their bitcode and symbols,
  9.8 MB each against 49 (the xcframework 28 MB against 140, its zip 10 MB); the bindgen tool is no longer compiled into the
  library; the xcframework zip, its SwiftPM checksum, and `SHA256SUMS` for
  it and the `.aar` are produced on every build, with a GPG signature when
  the key is configured. The bindgen entrypoint is
  `cargo run -p tacenta-uniffi-bindgen`.
- Every crate is `publish = false` through the workspace, and the
  workspace's own dependencies carry version requirements, ready for the
  day one is published.
- Four of the boundary review's open findings, on every head:
  `restoreOutcome` after a sign-in says whether restored sessions are in
  use or were discarded as a rollback; a sealed state is bound to
  the address it was sealed for and refused, as `identityMismatch`, for
  another (the format is v6, v5 still opens); a secure store that
  cannot be reached yet is its own kind, `storeUnavailable`, so a locked
  Keychain or Keystore is not mistaken for tampering; and the
  store's counter must advance on every send, with one store per client. The Rust `attach_secure_store` returns a `Result`.
- The four TCP services serve every connection under a cap
  (`TACENTA_MAX_CONNECTIONS`), a handshake bound (relay) or idle bound
  (directory, accounts, provisioning), and OS TCP keepalive, so a flood or
  a stalled peer is bounded.

## v1.10.0 (2026-09-05)

- The SDK boundary review and its
  fixes: a message over the relay's limit is refused before any ratchet
  step as `InvalidArgument`, as is a device number the protocol cannot
  carry; a rewritten state blob can no longer make the process abort on
  its own count; the account config and the account service's replies
  redact their secrets when printed; discovery errors no longer echo
  credentials or unbounded document text; the document fetch follows no
  redirect and sends no cookie; a vouched-for document with a plaintext
  carriage off loopback is refused unless the caller allows it; the
  TypeScript head validates the device number and the message type; the
  test harness cannot ship; a cancelled or released receive no longer
  lives on, and a blocking secure-store callback no longer stalls the
  process. The READMEs say where state lives, that it is exported after
  every send and receive, what to do on `State`, and what the Android
  sample's counter does and does not defend against.

## v1.9.0 (2026-09-05)

- A pending `receive` no longer holds the client: on every head it waits
  for the relay's push outside the client's turn and polls only when mail
  may be waiting, so a `send` on the same client from another task goes
  through meanwhile. The conformance conversation sends while a receive is
  pending on all three SDK heads. The Rust client exposes the signal as
  `Client::mail()`.
- `docs/releasing.md` records the release procedure.

## v1.8.0 (2026-09-04)

- The Swift and Kotlin heads are asynchronous: every call is `async throws`
  in Swift and a `suspend fun` in Kotlin, and `receive` awaits the next
  message rather than parking a thread. Each call runs on the SDK's own
  threads and completes even if the app cancels it, and a `receive` a
  caller abandons keeps its batch for the next call. A pending `receive`
  still holds the client, so a `send` on the same client from another task
  waits for it; the surface grid's `receive` row says so.
- One version for every package, carried by the tree and checked against
  the tag: the workspace, the npm package and the Android library all say
  the release they belong to, and this changelog.

## v1.7.0 (2026-09-04)

- Typed errors, the same fifteen kinds on every head: Rust `Error::kind()`,
  TypeScript's `TacentaError.kind`, Swift's `ClientError` cases, Kotlin's
  `ClientException` subclasses. The kinds are a section of the surface
  manifest and of the grid on tacenta.com/sdk/.
- The accounts protocol gains a `RateLimited` reply, so a throttled sign-in
  is no longer reported as a refused password; the relay's refusals reach
  the app as `NotFound`, `RateLimited` and `InvalidArgument`.
- The conformance conversation provokes three kinds against the live
  service and names the kind it got.

## v1.6.0 (2026-09-04)

- The release conformance run drives the Swift Package and the generated
  Kotlin as well as the CLI and the TypeScript head, each over TCP and the
  WebSocket carriage; the transcript is assembled from the heads in a fixed
  order.
- The CLI publish places the SDK surface manifest, stamped with the tag, at
  tacenta.com/dl/sdk/, and the generated reference (rustdoc, TypeDoc) at
  tacenta.com/dl/reference/, for the site's /sdk/ pages to render and link.

## v1.5.0 (2026-09-04)

- The Swift and Kotlin heads gain the tenant handle: `Tenant.connect` with
  the API key, then `signUp` and `signIn`, with no host or port in the app;
  the server and device arguments default.
- The transport ends a dropped client's reader and socket; the conformance
  transcripts are listed at tacenta.com/dl/conformance/.

## v1.4.0 (2026-09-04)

- The SDK surface is a manifest every head is tested against, rendered as
  `sdk/SURFACE.md`.
- Every release tag runs the published CLI over TCP and the WebSocket
  carriage and the TypeScript head against hosted Tacenta, keeping the
  transcript at tacenta.com/dl/conformance/.
- The CLI's next-step signposts point at the site's SDK section.

## v1.3.0 (2026-09-04)

- The gateway carries the four services over WebSockets at
  `/v1/ws/{directory,relay,accounts,provisioning}`, and the service document
  names the carriage.
- The client compiled to WebAssembly with the TypeScript head on it,
  `sdk/typescript`, reaches the services from browsers and Node.

## v1.2.0 (2026-09-04)

- The server publishes a service document at `/.well-known/tacenta` and the
  client's `Tacenta` handle discovers the four services from it; the CLI's
  `try` and `chat` go through the handle.
- Scanner noise is cut at Caddy, the funnel's top-of-funnel count is made
  honest, and the deploy validates the Caddyfile and recreates Caddy when
  it changed.
