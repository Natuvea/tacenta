# 0157: A small app surface

Status: accepted, 2026-12-12. Owner's decisions, 12 Dec 2026:
- "Make sure the API facade remains simple and easy to understand and reads
  as logical and self explanatory";
- "Abstract as much of the api away as possible and only present what the
  users will need";
- receiving is a stream only; the count of messages awaiting a receipt is
  hidden for now;
- a message that cannot be read is reported in the same stream, in arrival
  order;
- there is no compatibility with released clients to keep.

## Context

Each head exposed about twenty calls: `receive` and `inbound`,
`exportState` and `exportStateSealed`, `signInWithState` and
`signInWithStateSealed`, `attachSecureStore`, `setStateSink`,
`restoreOutcome`, `undecryptable`, `unconfirmedSends`, `websocket`,
`reconnect`. To not lose a message an app had to call them in the right
order: store, save, then ask again; attach a store before the first send;
read the outcome after a restore and save again at once; poll for losses.
Each of those steps was a way to get it wrong, and each was the same in
every app.

## Decision

1. **The surface.** On every head, the same eight calls:
   - `Tenant.connect(apiKey, server)`: the server is hosted Tacenta unless
     named. A loopback server (`127.0.0.1:4780`) is reached over plain
     HTTP for development; any other name only over HTTPS. Rust has no
     default arguments, so it has `connect` and `connect_to`.
   - `signUp(user, password)`.
   - `signIn(user, password, keep?)`, where `keep` is a sink for the state
     and a secure store for its key, together or not at all.
   - On the client: `address`, `find`, `send`, `messages()`, `shutdown()`.
     Swift and Kotlin also shut a client down when the app lets it go.
   - `messages()` yields each message (`from`, `content`, a stable `id`)
     and, in arrival order, a notice that a message from someone could not
     be read; and, before anything else, a notice that signing in discarded
     this device's sessions (`sessionsReset`, point 4). Since 0166, `send`
     returns the message's id, and the stream also gives a notice when a
     sent message reaches the recipient's device (`delivered`).
     Since 26 December (decision 0162) people are named, not devices:
     `send` takes `bob` or `acme/bob`, `from` and `to` are `acme/bob`, and a
     device's address and the person's own name are refused. The stream has
     one more item, `sent`: what this person wrote on their other device. In
     short: `message`, someone wrote to you; `sent`, you wrote it on your
     other device; `delivered`, it arrived.
   Everything else is internal: hidden from the Rust documentation, absent
   from the bindings, or (`awaitingReceipt`) built only with the `harness`
   feature, which no release enables.
2. **The store is never defaulted.** Rust cannot reach the Keychain or the
   Keystore, so a default store would differ per platform, a weaker variant
   on some. The app names one: `KeychainSecureStore` on Apple platforms,
   `KeystoreSecureStore` on Android; on a person's Linux or Windows
   computer, `TpmStore` / `tpmStore`, and on a Mac `TouchIdStore` (decision
   0162, increment 8). The plain keychain store (`OsKeychainStore`,
   `osKeychainStore`) is removed (21 Dec): it was only usable for a
   computer, where 0162 offers no weaker store.
3. **Sign-in with `keep`.** The sink is read first.
   - If it holds a state, the client resumes from it, sealed under the
     store.
   - If it holds nothing, a new device is made and attached to the store.
   - Either way the state is saved at once, before `signIn` returns.
   - A sink that cannot be read stops the sign-in and saves nothing, so an
     unreadable state is never overwritten by a new identity.
   - Amended by 0164: a new device's identity is saved first, as a pending
     identity, before it is bound, so a sign-in whose first full save fails
     can be retried under the same key.
4. **Recovery happens inside, and the app is told.** An older copy of the
   state put back is caught by the store's counter or by the directory
   (0078). The client keeps the identity, drops the sessions, and saves at
   once. The stream then gives `sessionsReset` before anything else, and
   what the client can no longer read arrives as the unreadable notice.
   (Since 26 December that notice, from the person's own account, means that
   something they sent from their other device may be missing here.) The reset
   is always surfaced and never only logged. (Amended by 0163: this
   record first said the directory's verdict alone discarded the sessions,
   so a server could cause a reset. The directory must now show a record
   this device signed, which the server cannot forge.) A directory that refuses
   the state as rolled back after sign-in makes the client sign in again
   with the credentials it was given, and a reset that sign-in makes is
   surfaced the same way; that path has no test of its own yet (below).
5. **At least once to the app, with ids.** A message counts as handled
   when the app asks for the next item. The last item handed over before
   `shutdown` (or a crash) comes again to the next sign-in, with the same
   id. Apps store by id; the conformance conversation and the harness do.
6. **A waiting receive wakes every two seconds while a sent message awaits
   its receipt.** Resends are paced in polls (0156). An app that only waits
   made no polls, so a lost receipt was never followed by a resend. The
   timer only makes polls happen; pacing is unchanged.
7. **The Node module saves before a receipt goes out.** The engine's poll
   sent receipts before the TypeScript head's asynchronous save. The head
   now leaves receipts to itself (`host_saves`) and sends them after its
   save, as the native heads do.
8. **FFI shape.** The message's fields sit on the `Incoming.Message` case
   itself. UniFFI's Kotlin nests each case as a class, and a case named
   `Message` holding a record named `Message` does not compile.

This replaces 0156's "every head exposes `unconfirmedSends`": the count is
in the harness build only.

## Evidence

- Rust (`tacenta-client` `tests/facade.rs`), over a real server:
  - two users find each other and talk in order;
  - a send goes through while a receive waits;
  - kept state resumes the same device and its sessions;
  - an older copy is recovered from, the reset reported first, and the
    loss reported once;
  - an older copy that only the directory can tell (the store's counter
    put back with it) is reported as a reset first;
  - a sign-in that resumes reports no reset;
  - a sink that cannot be read stops the sign-in and overwrites nothing;
  - shutdown ends a waiting receive and refuses later calls;
  - a sender left waiting resends when the receipt is lost.
- FFI (`tacenta-ffi` `tests/binding.rs`): the same calls through the
  exported objects and a foreign store; a stopped or released client takes
  nothing more, and the item it held comes again with the same id.
- TypeScript (`test/e2e.test.mjs`): the conversation, kept state, the
  receipt saved before it goes out, recovery, sink and store failures, and
  the Node-only refusals.
- The conformance conversation is the same 16 steps in TypeScript, Swift
  and Kotlin (`check-conformance-lines.sh`).
- The cross-language harness drives every ordered pair of the four heads
  through only these calls. It covers resume, offline delivery, a killed
  receiver, the app-crash cases, an older copy put back, faults on every
  relay stream, load, tenants, refusals, and every pair at once.
- The surface manifest has three objects (`Tenant`, `Client`,
  `Messages`). Each head's check reads it both ways.

Controls, each failing its test:
- no save at sign-in;
- a load error read as "nothing saved";
- notices dropped;
- the reset notice never given (both reset tests fail);
- shutdown not waking the wait;
- the wait holding the engine lock;
- no resend timer;
- receipts sent before the Node module's save;
- a harness driver that drops notices;
- an unrecorded public call on the facade.

## Not yet

- **The re-sign-in path is untested.** No test makes the directory refuse
  a state as rolled back after sign-in, so the reset that sign-in would
  surface is untested too. A refusal at sign-in is tested.
- **Letting a client go cannot be told apart from keeping it.** In Swift
  and Kotlin, a released client is shut down when it is let go. A test
  without that shutdown still passes: an orphaned wait takes at most one
  item, and never confirms or saves it, so nothing is lost either way. The
  shutdown is there so an orphaned wait does not linger.
- **The restore drill is not yet run on this surface.** Its traffic script
  is rewritten, but the drill needs Docker and PostgreSQL.
