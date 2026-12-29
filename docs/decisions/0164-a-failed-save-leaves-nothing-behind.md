# 0164: A failed save leaves nothing behind

Status: accepted, 2026-12-13.

## The faults

Decision 0153 says that a failed save refuses the operation. Three paths kept
part of the operation anyway. An outside product review on 13 Dec reproduced
all three against v1.14.0.

1. **A send that failed to save was delivered later.** `send` puts the
   message in the outbox before saving, so that the save holds it (0156). When
   the save, or the secure store's commit, failed, `send` returned kind
   `state` but left the message in the outbox. The next receive loop resent it
   and the recipient got it. 0153 says such a message "is not transmitted,
   and was never visible".
2. **A first sign-in whose save failed locked the device out.** A fresh
   sign-in created the identity, bound it at the server, and only then saved.
   If that save failed, the identity was lost but stayed bound. The retry
   created a new identity, which trust on first use refused
   (`identityMismatch`), so the user could not sign in on that device.
3. **A replaced message stream lost a message (Swift and Kotlin).** Each
   stream in the shared binding kept its own receive in flight, as a spawned
   task. When a wait was cancelled and the app made a new stream, the old
   stream's task still took the next message, and the result went with the
   old stream. 0153's account of cancellation assumes nothing is lost.

## Decision

1. **A send that cannot be made durable leaves the outbox.** If the secure
   store's commit or the sink's save fails, the message is taken back out of
   the outbox before `send` returns its error, so no resend delivers it.
   The ratchet has still advanced, and the next save records that. The
   recipient sees a skipped message key, which the protocol allows.
2. **A new identity is saved before it is bound.** With a sink and a store,
   a fresh sign-in first saves a **pending identity**: a sealed record of
   the username, device number, identity key and the store's counter, under
   the store's key, with its own marker (`0xff 0x40`, outside the version
   sequence). Only then is the identity bound. A sign-in that loads a
   pending identity binds that same key again, which the directory accepts
   as a refresh, and then saves the full state over it. A pending identity:
   - names the username and device it was made for, like a v6 state, so it
     is never bound under another user;
   - holds no sessions or prekeys, so putting it back cannot reuse a key;
   - is refused once the store's counter has moved past it, so a copy put
     back after the device has sent or received is caught.

   Both heads with a sink (the native facade and the WebAssembly head) take
   this path through one function, `TenantHandle::sign_in_kept`. A fresh
   sign-in now saves twice: the pending identity, then the full state.
3. **A client's streams share one receive in flight.** The binding keeps
   the wait on the client, not the stream. Whichever stream asks next gets
   a result a cancelled wait left behind. Each result goes to one caller:
   the caller that finds it still in the slot takes it, and any other waits
   for the next. Shutdown is given to every caller.

Extended on 25 Dec 2026 to two more sends that report an error:

- **A send the server refused** left the outbox in memory, but the state saved
  just before the request still held it, so a restart sent it. The state is now
  saved again before `send` returns the refusal. If that save fails, the next
  poll makes it, and until then a restart can still send the message.
- **A message for a held contact** whose save failed stayed among those waiting
  for the next check, and was sent after it. It is now taken out.

## Evidence

- Rust (`tacenta-client/tests/facade.rs`):
  `a_send_that_failed_to_save_is_never_delivered`,
  `a_sign_in_whose_first_save_failed_can_be_retried`, and
  `a_sign_in_that_failed_after_binding_is_retried_under_the_same_key`, which
  also checks the other-user and put-back refusals.
- For the extension: `a_refused_send_is_not_sent_after_a_restart`
  (`tests/facade.rs`) and
  `a_message_for_a_held_friend_that_was_not_saved_is_not_sent`
  (`tests/lost_phone.rs`). Each fails on the client from before it.
- The binding (`tacenta-ffi/tests/binding.rs`):
  `a_stream_replaced_after_a_cancelled_wait_loses_nothing`, its reused
  control, and `two_streams_waiting_at_once_share_the_messages_without_copies`.
- Node (`sdk/typescript/test/e2e.test.mjs`): the send case and both
  sign-in cases.
- Five mutants each make a test fail, each run beside an unmutated control
  that passes: the send leaving the outbox; the pending identity's user check
  and its counter check; the binding's stream-held wait; and a result handed
  to every caller.

## Not changed

- Without a sink, nothing is saved by the client, and a failed first save
  is the app's to handle, as before.
- A crash between binding and the first full save now recovers through the
  pending identity. A crash before the pending identity is saved binds
  nothing, so the next sign-in starts afresh.
- A newly provisioned device still starts with no one-time prekeys
  (decision 0161). The review raised it as a readiness item, and it is
  tracked there.
