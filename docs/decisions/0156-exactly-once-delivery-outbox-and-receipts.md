# 0156: Exactly-once delivery: framed messages, receipts and an outbox

Status: accepted, 2026-12-12. Decided:
- a sent message is kept until the recipient confirms it;
- the message id travels inside the encryption, added in the client (not
  the core);
- this release does not interoperate with earlier clients, so every client
  frames every message.

## Context

Since 0151 to 0155 nothing is lost on the device, a server keeps what it
acknowledged, a whole-server loss costs what came after the last backup,
and a resend still waiting is stored once. Three gaps remain:
- the relay's `Ok` is not delivery, so a message accepted and then lost
  with the server is gone, while the sender was told it went;
- a send that fails ambiguously leaves the app to guess, and a guess of
  "resend" is a visible duplicate;
- a resend after the first copy was acknowledged reaches the recipient as a
  message that will not decrypt (0155, "Not yet").

## Decision

1. **Every message is framed** inside the encryption: a 16-byte marker
   (a zero byte first, a version byte last), a type (message 1, receipt 2),
   then a random 16-byte id and the body, or a count and up to 256 ids.
   - A framed plaintext of an unknown type, or malformed, is never shown as
     text.
   - A plaintext without the marker is handed over as is. No client sends
     one; the tests' raw peers do.
   - The wire format (the verified `tacenta-wire`) is unchanged: frames
     travel as ordinary `Dm` envelopes, so the relay cannot tell a receipt
     from a message.
2. **Receipts.** The recipient confirms the ids of the batch it handed to
   the app at its next poll, which is when the app has said the batch is
   stored, grouped per peer. Sent then, not on delivery, so their timing
   does not mark when each message was read. Not saved: a receipt that
   does not arrive is owed again when the sender resends.
3. **The outbox.**
   - The sender keeps each message's ciphertext before the state is saved
     or the message sent.
   - A network failure after that returns `Ok`: the message is kept and
     resent, and the app must not send it again. A refusal (too large,
     unknown recipient) removes it and returns the error.
   - A resend sends the same ciphertext, so the ratchet advances once and
     the relay stores a copy still waiting once (0155). Resends come with
     later polls: first after 4, doubling to every 512, 10 times, and again
     from the start after a restore. The poll is the clock, since there is
     no clock here that every head (Rust, Swift, Kotlin, the Node module)
     shares. (Since 2.1.0 this is how a message waits that the relay has.
     One the relay never answered for goes first, before anything newer to
     that device: the recipient keeps the keys of a few steps back only.
     After 3 failed resends it waits as above and lets newer ones pass. An
     outage counts as one failure at most, and none if no connection could be
     made. One over 64 KiB waits for the poll, and no send waits for it: a
     slow network may never carry it.)
   - Saved after the inbox, in the same section (encrypted in a sealed
     state). State v7 and v8 are unreleased, so their version is unchanged.
4. **The recipient's record.** The recipient records each ciphertext it
   decrypted or failed to (by the per-device id of 0153; the last 8192)
   and drops a copy without a report. If the copy was a framed message, its
   receipt is owed again. A message that never decrypts is never
   confirmed, so its sender resends it; the loss is still reported once.
   - **A sender is reported unreadable once until one of theirs decrypts
     again.** A receipt cannot be told from a message before decryption
     (that is the point of the frame), so after a rollback discards
     sessions the peer's receipts arrive as unreadable too. Counting them
     would report losses that are not losses. The report already carries
     no count; it now means "messages from this sender cannot be read
     until the conversation heals". Kept in memory only, like the reports.
5. **Every head** exposes `unconfirmedSends`.

### Rejected: telling the directory what each client understands

The first build of this record had devices set feature bits in the
directory (`SetFeatures`, cleared on rotation, in the journal and a v4
snapshot). `LookupAs` answered with them, and a features-only query took no
one-time bundle. Frames went only to peers that had said they understood
them, because a released client decrypts every envelope and shows the
result as text. With no released clients to protect, that was two more
directory requests and one more query that findability would have to gate,
for nothing. It was removed before release.

### Added since

- **Two more frame types**, for a person's own two devices (decision 0162):
  the phone's records (3), and a copy of a sent message (4). Both go only
  between those two devices.
- **A copy is not in the outbox.** It waits in its own queue, leaves when the
  server takes it, and gives no delivered notice. The device that gets it
  still sends a receipt, so the session's keys keep turning. That receipt
  confirms nothing.
- **A receipt may carry the id of all zeros**, which answers no message. It
  opens a new session with a person's own other device when the old one is
  broken.

## Evidence

Tests over a real server:
- Two clients confirm, and the sender's outbox empties.
- A resend after delivery and acknowledgement is dropped, unreported, and
  confirmed again.
- An unreadable message resent is reported once, and a receipt into a
  discarded session is not a second report.
- The outbox survives an export and restore and is resent once.
- The ledger run: five seeds of 200 random steps (sends, sends cut on the
  way to the relay so only the outbox holds them, polls, restarts of either
  side from its latest save). Afterwards every message is stored exactly
  once, nothing is reported lost, and the outbox is empty.

Controls, each failing its test: without framing; without the decrypted
record; without recording failures; without the once-per-sender rule;
without receipts; without resends; with the outbox unsaved.

The cross-language harness checks, for every ordered pair of heads, that
both sides' outboxes empty after the first exchange. Before the
report-once rules it failed every pair: the step that discards sessions saw
two losses where there was one.

## Not yet

- A message whose resends ran out stays counted in `unconfirmedSends`, but
  is not reported per message. Ids for apps (and a `delivered(id)` event)
  come with the head work.
- A message that never decrypts stays unconfirmed. Telling the sender (a
  "could not read" receipt over a new session) is a follow-on.
