# 0151: Acknowledge a batch only after the caller has had it

Status: accepted, 2026-12-12. Amends 0028 (what `receive` acknowledges) and
0078 (when a receive commits the secure-storage counter).

## Context

The library never writes the state file: the application saves it, after
it has stored the messages. A batch the relay has been told about should
therefore stay on the relay until the application has had it, so that an
application restarted from its last save is handed the same messages again.
This also keeps the secure store's counter in step with what the
application saved (0078).

A harness scenario (`--app-crash`) drives this on every head: handed one
message, the app is killed before saving and restored from its last save,
and must be handed the message again.

## Decision

1. **The acknowledgement waits for the next poll.** `drain` and `receive`
   return a batch without acknowledging it. The acknowledgement is sent at
   the start of the next poll: the caller asking again is what says it has
   had the batch. A caller that dies first leaves the ciphertexts on the
   relay. Restored from the state saved before them, it decrypts them again.
   Restored from a state saved after them, they do not decrypt and are
   acknowledged past, so nothing is handed over twice.
2. **A batch with nothing to hand over is acknowledged at once.** This covers
   duplicates and ciphertexts that do not decrypt. No later poll may come
   to acknowledge them.
3. **A refused acknowledgement is dropped, not retried.** The relay may
   already have applied it before a lost response, or lost the queue. The
   poll that follows redelivers whatever the relay still holds.
4. **The receive's counter bump waits too** (amending 0078). The bump is made
   with the next poll or send, best-effort as before. A sealed export taken
   in between binds the value the bump will reach. A sealed restore whose
   state binds more than the store holds raises the store to it, by at most
   64 bumps. So that state still ages: the next send makes it older, and a
   later restore of it is caught.

## What the application must do

Store the messages of a batch, then save the state, then call `drain` or
`receive` again. A state saved part-way through handling a batch is past
the whole batch: if the app dies then, the rest of the batch is not handed
over again. `shutdown` does not acknowledge, so a batch the app was handed
just before it shut down is handed over again only if the app restores a
state from before it.

## Cost

- Receive-side replay is open for longer. Restoring the state saved before a
  batch decrypts that batch again until the next poll or send. Before this
  decision that was caught at once, unless the counter commit failed. This
  is the window that makes recovery from a crash possible. It is bounded by
  the next poll or send, after which the earlier save is caught as before.
- The relay holds each batch for one poll longer.
- The sender's delivered watermark moves one poll later.

## Evidence

- Client tests in `crates/tacenta-client/tests/resilience.rs`:
  - `a_batch_handed_over_but_not_saved_is_handed_over_again`;
  - `a_seal_taken_before_the_receive_bump_raises_the_store_on_restore`.
- Harness `--app-crash`, on every head:
  - died before saving: handed over again;
  - saved and then died: not handed over again;
  - sealed, died before saving: resumes, not rolled back;
  - sealed, saved, then a later send: that save is caught.
- Each test was run against the code with one part withdrawn, and failed:
  - acknowledging at once: the message is not handed over again;
  - bumping at once: the save is caught as rolled back;
  - no raise: the store is not brought up to the restored state.
