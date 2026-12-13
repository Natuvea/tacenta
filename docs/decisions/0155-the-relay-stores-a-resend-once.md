# 0155: The relay stores a resend once

Status: accepted, 2026-12-12. The first step of exactly-once delivery
(robustness item 5).

## Context

A client whose connection dies before the relay's reply sends the same
ciphertext again (`send` retries once, without re-encrypting, so the ratchet
advances once). If the first attempt had landed, the relay stored the
message twice. The recipient decrypted the first copy, and the second would
not decrypt. Since 0152 a message that will not decrypt, outside the range
last handed over, is reported to the app as lost: a resend became a false
report of loss. A test shows the report:
`a_resent_ciphertext_is_delivered_once_and_not_reported`, with the check
removed.

## Decision

The relay accepts a `Send` whose sender and envelope are identical to a
message still waiting for that device (delivered or not, not yet
acknowledged), replies `Ok`, and does not store it again. The check comes
before the budgets, so a resend is accepted even if the queue filled since.

- **Why identity is enough.** Every encryption produces a new ciphertext,
  so the same bytes from the same sender are only ever a resend. The SDK
  sends nothing else.
- **What it changes in the protocol.** A client written against the raw
  relay protocol that sends the same payload twice to a device, while the
  first is unacknowledged, has it stored once. Once acknowledged, the same
  payload is a new message.
- **Journal and replay.** The journal records the request; replay applies
  the same rule, so a restarted server holds the same queues.
- **Cost.** One comparison against the device's waiting messages, bounded
  by the queue's count cap.
- **No core change.** The core reports a duplicate as any other message
  that will not decrypt, and need not do more.

## Evidence

- Relay: `a_resend_still_waiting_is_stored_once` (once; another sender,
  another device, after the acknowledgement: new; the byte budgets count it
  once).
- End to end: a real ciphertext sent twice through the server arrives once,
  with nothing reported as undecryptable.
- Controls: with the check removed, both fail; the end-to-end test shows
  the false `Undecryptable` report.
- Relay tests that used one fixed envelope as a stand-in now use distinct
  ones, as real ciphertexts are. With the stand-ins one of them never ended,
  because its queue could no longer fill.

## Not yet

A resend after the first copy was acknowledged is a new message to the
relay. The recipient's client still drops it, and still reports it as
undecryptable. That needs the connection to die, the reconnect to take
longer than the recipient's fetch and acknowledgement, and the resend to
arrive after. The sender-side outbox with end-to-end receipts (next) gives
every message an id the recipient can recognise and closes it.
