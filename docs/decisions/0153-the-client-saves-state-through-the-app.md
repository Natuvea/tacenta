# 0153: The client saves its state through the app, at the moments that matter

Status: accepted, 2026-12-12, opt-in. Builds on 0077, 0151 and 0152.

## Context

Since 0151 the client loses nothing across a crash, but only if the app
follows the right order: store the messages, save the state, then ask
again. It must also save after every send. That rule is written in four
READMEs and enforced nowhere. An app that saves too late loses messages; an
app that saves too early (state before messages) loses them too, silently,
because the saved state is past ciphertexts the app never stored. Since 0152
the loss is reported, but it cannot be undone.

The exactly-once work that follows (an outbox of sent messages not yet
confirmed by the relay) makes the timing stricter still. The outbox must be
saved at the same moment as the ratchet advance that produced it, and the
app never sees that moment.

## Options

- **A. Documentation and reports only (before this record).** No API
  change, but every integrator must get the order right on every head, and
  the outbox cannot be done right this way.
- **B. The client calls an app-supplied save at the moments that matter.**
  The app still decides where the bytes live, as 0077 requires.
- **C. The library owns a state file.** Rejected: it reverses 0077, and
  storage and encryption at rest differ by platform.
- **D. Store interfaces with transactions, as libsignal has.** Deferred: it
  widens the provider seam (0053). It becomes the question only if measured
  state sizes show that saving the whole state is too costly.

Owner's decision, 12 Dec 2026: B, opt-in first.

## Decision

1. **A state sink.** An app may give a client a sink, an object with one
   operation: save these bytes durably, or fail. The bytes are what
   `exportStateSealed` returns when a secure store is attached, and
   `exportState` otherwise. Every head ships a file sink that writes
   atomically: temp file, fsync, rename, fsync of the directory
   (`write_atomically`, 0077).
2. **When the client calls it.**
   - **When the sink is set.** That is the first save, so an app that sets a
     sink right after signing in (or after `SessionsDiscarded`) has a
     current state at once. A fresh sign-in through the facade saves a
     pending identity before that, before the device is bound (0164).
   - **At the start of the next `receive` or `drain` after a batch was handed
     over, before that batch is acknowledged.** Asking again is the app's
     statement that it has stored the batch (0151). So the save comes after
     the messages are stored and before the server lets them go:
     - if the app dies before asking again, nothing was saved and the batch
       is handed over again;
     - if it dies after the save, it had stored the batch, and the
       redelivered copies are recognised (0152).
   - **In every `send`, after the message is encrypted and before it is
     transmitted.** A state that has advanced past a message is durable
     before anyone can see the message.
   - **After `rotate`.**
3. **A failed save refuses the operation.** It fails with kind `state`:
   - in `receive` or `drain`: the batch is not acknowledged and nothing new
     is fetched, and the next call saves again first;
   - in `send`: the message is not transmitted, then or later (it leaves the
     outbox, 0164), and was never visible;
   - in `setStateSink`: the sink is not set.
4. **The state carries what the app may not have stored.** A save in a
   `send` can fall between handing a batch over and the app asking again,
   so the client cannot know whether the app has stored that batch. The
   state therefore carries an inbox (state v7 and v8):
   - **A sink's save** carries the batch handed over and not yet confirmed,
     plus anything decrypted and not yet handed over. A client restored from
     it hands these over again.
   - **The app's own `exportState`/`exportStateSealed`** carries only what
     decrypted and was not yet handed over. Calling it says the app has
     stored what it was handed, which is the order the READMEs give, so an
     app that follows them is not handed its last batch again after each
     restart.
5. **Every message has a stable id**: 32 hex digits of HMAC-SHA-256 over
   the sender and the ciphertext, under a key derived from this device's
   identity. A message handed over again carries the same id, so an app
   that stores messages by id stores each once. The key keeps the id this
   device's alone. An unkeyed hash of the ciphertext would let the relay
   operator, who holds every ciphertext, match an app's stored ids (in a
   backup or a sync service, say) to the traffic it carried.
6. **Opt-in.** Without a sink, saving works as it did before this
   decision, apart from the inbox and ids in point 4 and point 5. Saving the whole
   state on every send and every batch costs time in proportion to the
   number of sessions. That will be measured (state size and save time
   against the number of conversations) before the sink is made the default.

## Shape on each head

| Head | Set | The sink | Built-in file sink |
|---|---|---|---|
| Rust | `Client::set_state_sink(Arc<dyn StateSink>)` | `trait StateSink { fn save(&self, state: &[u8]) -> Result<(), String> }` | `FileStateSink::new(path)` |
| Swift | `client.setStateSink(_:)` | `protocol StateSink { func save(state: Data) throws }` | `FileStateSink(path:)` |
| Kotlin | `client.setStateSink(sink)` | `interface StateSink { fun save(state: ByteArray) }` | `FileStateSink(path)` |
| TypeScript | `client.setStateSink(sink)` | `{ save(state: Uint8Array): Promise<void> }` | `fileStateSink(path)` |

The Rust trait is synchronous, as `SecureStore` is: the native heads call it
from the client's runtime thread, never the app's main thread. The
TypeScript head awaits its sink's promise in the same places.

## Privacy of what the state now holds

- **The state now holds message plaintext as well as keys.** It holds the
  messages handed over and not yet confirmed (in a sink's save), and those
  decrypted and not yet handed over. Before this decision the state held
  keys that cannot read past messages. Now a copy of the state taken in that
  window reads those few messages. That is the same exposure as the app's
  own message store, and they leave the state at the next save after the
  app asks again. But the file that holds the state must be treated as
  message content:
  - **The sealed state encrypts them** (owner's decision, 12 Dec 2026:
    "yes, encrypt the inbox"). A sealed state is otherwise authenticated,
    not encrypted (`tacenta_core::persist::seal`). Its inbox section is
    encrypted with open-tacenta's own AES-256-CBC + HMAC-SHA-256
    (`tacenta_boundary::aead`), under keys HKDF-derived from the secure
    store's wrapping key under their own label, with a fresh IV each save.
    So a copy of a sealed state alone holds keys, which cannot read a
    message already decrypted, and no message text. This is the
    recommended configuration. (Decision 0167, 14 Dec 2026, encrypts the
    rest of the sealed state too, keys included.)
  - **The unsealed state does not.** It carries the inbox in the clear,
    which is why it must be kept in the app's private, encrypted-at-rest
    storage (iOS Data Protection, Android app storage, an encrypted volume),
    as decision 0077 already required. A test pins this, so changing it is
    a decision.
  - **The file sinks create the file owner-only** (Unix mode 0600 from the
    moment it exists, and a stale temporary file is restricted too), so
    other local users cannot read it.
- **Nothing here reaches the server.** The sink, the inbox and the ids stay
  on the device.

## What this does not do

- It does not store the app's messages. Store a batch before asking again:
  the inbox exists only so that a batch the app had not yet stored is
  handed over again.
  An app with a database can keep messages and state in one transaction by
  writing the state from its own sink.
- It does not make saving cheap. Each save writes the whole state, and
  option D is the answer if that proves too costly.
- It does not change what an older SDK can read: state v7 and v8 (since
  decision 0152) are read only by this release and later.
- It does not yet carry an outbox. That comes with the exactly-once send
  work, which this sink is the foundation for.
