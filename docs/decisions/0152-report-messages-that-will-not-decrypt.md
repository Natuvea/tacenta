# 0152: Report messages that will not decrypt

Status: accepted, 2026-12-12. Builds on 0151.

## Context

A message the client cannot decrypt has to be acknowledged past, or it
would be handed over forever. Some such messages are harmless: a copy of a
ciphertext this state already decrypted, which the relay hands over again
when an acknowledgement was owed when the process ended (0151). Others are
messages the user should hear about:

- a message sent into a session that a restore caught as older discarded
  (0078, `SessionsDiscarded`);
- a first contact against prekeys this device no longer holds;
- a corrupt or forged message.

The default provider cannot tell these apart. A copy and a forgery both fail
as `Failure::Undecryptable`, and the decrypt error carries no more than that.

## Where the distinction belongs

Not in the core. Every copy comes from the relay handing a batch over again,
so the question is "has this relay position already been handed to the
app?". That is a delivery question, and the client has the relay positions.
A core "already decrypted" error would answer a different question, about
message keys. It would also class a forged message carrying an old header as
a duplicate and hide it, and it would change the verified ratchet for
nothing the client cannot do.

## Decision

1. **The state records the relay range `[from, to)` of the last batch
   handed over.** The unsealed export is v7 (v4 plus two `u64`s after the
   generation). The sealed export is v8 (v6 plus the range under the
   authenticator, before the counter). v2 to v6 are still read, with no range
   known.
2. **A failure inside that range is a copy and is not reported.** Any other
   failure is reported, with the sender and a reason. The reason is
   `noSession` (the sender should start again with this device),
   `undecryptable`, or `other`. With no range known, every failure is
   reported.
3. **Every head takes reports with `undecryptable()`.** Call it after each
   receive. A report from a batch that held no message waits there too.
4. **One message from the device starts a new session.** After a loss to a
   discarded session, the device's next message to the sender opens a new
   session, and the sender's later messages arrive. This was already the
   behaviour; the harness now checks it.

## Limits

- **Reports are kept in memory only.** A report not taken before the process
  ends is not given again: its batch was acknowledged, and the content was
  unreadable either way.
- **Losses before arrival are out of reach.** A message that never reached
  this device, because the server lost or withheld it, is not seen here.
  Detecting that needs the ratchet's view of skipped messages, and is
  considered with the formal model of delivery.
- **After a server loses its queues, a copy and a loss can be confused.** The
  relay's positions start again, so a real failure that lands inside the
  recorded range is taken for a copy.
- **An older client cannot read the new formats.** A client from before this
  change reading a v7 or v8 state fails closed with "unknown state blob
  version", as every earlier format step did.

## Evidence

- `resilience.rs`:
  - `a_message_to_a_discarded_session_is_reported`: reported as
    `NoSession`, taken once, and the conversation heals;
  - `a_redelivered_copy_is_not_reported_lost`: unsealed;
  - the sealed raise test now also checks that nothing is reported.
- Harness, every head:
  - lost to discarded sessions: reported, then the conversation heals;
  - every restore after saving checks that nothing is reported lost.
- Controls, each failing:
  - the range not saved: three tests fail, because copies are reported;
  - nothing reported: the discarded-session test fails.
