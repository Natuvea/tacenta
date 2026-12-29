# 0166: A send has an id, and its receipt is a delivered notice

Status: accepted, 2026-12-14.

## The gap

`send` returned nothing an app could keep. The client already kept each
message until the recipient's device confirmed it (decision 0156), but an app
could not show which messages had arrived, and the outbox dropped messages in
two ways it never reported. When it was full it dropped the oldest message
that had used up its resends. If none had, it dropped the oldest message of
all, one still being resent. The 13 Dec product review asked for an id per
send, an outcome an app can show, and backpressure before anything is
dropped.

## Decision

1. **`send` returns the message's id**: 32 lowercase hex digits, the id the
   message carries inside its encryption (0156). It is the sender's own; the
   recipient's id for the same message is its own (0153).
2. **A receipt becomes a notice.** When the recipient's device confirms a
   message, the next item is `Delivered { to, id }`, once. Like a message
   (0153), it stays in the saved state after it is handed over until the app
   asks for the next item, so a crash in between gives it again; an app marks
   a message delivered by id, which is idempotent.
3. **Nothing still being resent is dropped.** When the outbox is full and
   every message in it is still being resent, `send` is refused with
   `RateLimited` before anything advances, so nothing is sent and the app
   retries later. When one has used up its resends, the oldest such message
   stops being kept, as before, but its id is remembered (up to 1,024) so a
   receipt that comes later still gives its notice. **One recipient may
   hold at most a quarter of the outbox** (1,024), so a contact who never
   comes online refuses sends to itself, not to everyone else; at its share,
   only its own exhausted messages make way.
4. **There is no failed outcome after `send` returns.** The relay keeps a
   message until the recipient's device takes it, with no expiry, so a
   message the client has stopped resending can still arrive. An app shows a
   sent message as sent until its notice, then as delivered. A failure is
   what `send` itself returns.

Every head has it: the Rust facade, Swift and Kotlin through the shared
binding, and TypeScript. Each harness driver reports the id and the notice,
the harness checks every first-step send comes back as a notice, and each
conformance conversation checks the first message's.

**Amended 26 December 2026** (decision 0162):

- `to` is the person, `acme/bob`. The notice comes once for each device the
  friend has, with the same `to` and `id`; an app that marks by id needs no
  change.
- The id has a second use. What a person sends from their other device comes as
  a `Sent` item with the id `send` returned there, so both devices know the
  message by one id. The two are not mixed up with a received message's id,
  which is the recipient's own.
- Only the device that sent a message gets its notice. A `Sent` item does not
  say that the friend has the message.

## Why not more

- **A failed outcome.** Nothing a client can observe says a message will not
  arrive: the relay keeps it. A "failed" a later delivery contradicts would
  invite a resend the recipient then sees twice.
- **A status call by id.** It would need every id kept for ever, or answers
  that change from "delivered" to "unknown". A notice needs nothing kept
  after the app has had it.
- **Read receipts.** A notice says the recipient's device has the message, not
  that a person read it. Receipts already go with the recipient's next poll
  so their timing does not mark when each message was read (0156); a read
  receipt would need its own decision about what it reveals.

## Compatibility

- `Incoming` gains a case. Swift, Kotlin and Rust apps that match on it
  exhaustively must add one; it stays exhaustive, so each head's own mapping
  is checked by its compiler. TypeScript apps get a new `kind`.
- The saved state gains an optional section, written only while there are
  notices not yet released or ids no longer kept. A state without it reads in
  older clients; one with it does not, as with 0163.

**Notices are kept for every message the outbox holds or remembers**
(5,120), so a poll that confirms all of them at once loses none. An app's
own export leaves out the notices already handed over, as it leaves out the
messages (0153). A head that saves for itself is owed a save while a handed
notice is unreleased. The echo bot takes its notices and drops them.

## Residuals

- A message the outbox stopped keeping is not resent again, after a restore
  either. Its copy at the relay still arrives when the recipient's device
  comes back, unless the relay lost it.
- After a restore, every message in the outbox gets its resends again, so a
  full outbox refuses sends until receipts arrive or resends run out. An app
  that restarts often may never run a silent contact's resends out: sends to
  that contact stay refused (others are not) until it comes online.
- A caller of the engine that never takes its notices (not the facade or any
  head) keeps the newest 5,120 and loses the oldest.
- The notice tells the sender's device when the recipient's device polled,
  to within a poll. The sender already learned this from the receipt (0156);
  the notice only shows it to the app.

## Evidence

- `delivery.rs` unit tests: the outbox refuses when full of messages still
  being resent, drops only one that has used up its resends, and still
  reports a late receipt for it; one recipient cannot fill it; a whole
  outbox confirmed at once loses no notice; an app's export leaves out the
  handed notices; notices are given once, kept until
  released, handed over again after a restore, and add no section when
  there are none.
- `tests/facade.rs`, over a real server:
  `a_send_returns_an_id_and_its_receipt_names_it_once`,
  `a_delivered_notice_survives_a_restart_until_the_next_ask`,
  `a_full_outbox_refuses_a_send_instead_of_dropping_one`, and the two
  resend tests, whose waiting receive now ends with exactly the resent
  message's notice.
- TypeScript: `a send resolves to its id, and its receipt comes back as a
  delivered item naming it`, and the shared conversation.

## Review, 14 Dec 2026

An independent read found five defects in the first version, each fixed
with a test that fails without the fix: notices dropped past 1,024 in one
poll; one silent contact filling the outbox and blocking every send; the
wasm head writing its store's counter ahead before a refused send (it now
checks for room first, by reading, not yet by a test); handed notices in an
app's own export and a wasm save that did not stay owed for them; and the
order of items stated wrongly in the docs (unreadable first, then
messages, then delivered).
