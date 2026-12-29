# 0161: Each one-time prekey is offered to the directory once

Status: accepted, 2026-12-13.

## The fault

The directory dispenses one-time bundles from a pool, each to one peer
(decision 0074). The device keeps a one-time key until a first message naming
it arrives, and deletes it only then. Registering a bundle empties the pool,
and every connect, every restore and every republish registered and then
deposited one bundle for each one-time key the store held.

So a key the directory had handed to Alice, whose first message was still
queued, went back into the pool and could be handed to a second peer. Whichever
first message arrived second named a key that was no longer there: open-tacenta
refused it with `UnknownPrekeyId` before any key agreement, and the message was
lost. The receiver reported it once as undecryptable (decision 0152); the
sender saw no per-message error, and its session stayed unusable until it was
established again. No key was used twice and nothing was decrypted. The
triggers were `connect_with_state` and its siblings, a sealed restore of the
latest state, and a republish retried after a deposit the directory applied but
reported as failed. This broke 0074's "handed out once" and the loss reporting
of decisions 0152 and 0156.

## Decision

1. **A deposit names only keys no earlier deposit named.** `OpenParty` keeps a
   watermark: one-time identifiers below it may already have been deposited.
   `publish_one_time_batch` returns only bundles whose curve and KEM one-time
   identifiers are both at or above it, then raises it to the store's
   `next_id`. It is raised before the batch leaves, so a deposit the directory
   applied but reported as failed is not offered again on the retry.
2. **The batch is a full pool.** When fewer than 32 bundles qualify, the store
   makes enough new keys (`replenish`, which continues the identifier sequence)
   to fill it.
3. **Earlier keys are kept, up to one pool.** A key from an earlier deposit is
   kept so that a first message made from it, still queued, opens. The store
   keeps the newest 32 of each kind and deletes the rest. One pool covers every
   bundle the replaced pool held, even if the directory handed out all of them,
   and the client reads the relay right after each deposit (connect is followed
   by the first poll, and a republish runs at the start of `drain`, before its
   poll). The saved store is at most two pools, about 315 KB against 160 KB for
   one. Without a cap it would grow by a pool on every connect.
4. **The client saves after a deposit.** Connect and republish mark the state
   as due for saving, so the new keys and identifiers reach the next save.

## State format

The persisted state does not change. The watermark is not stored: on restore
it is the restored store's `next_id`, which the prekey store already persists.
That treats every key a restored store holds as possibly deposited. For a store
saved after its last deposit this is exact, and for one saved between making
keys and depositing them it only retires those keys early. A stored watermark
would add a field without changing either case. Every earlier state loads as
before.

## The five questions

1. Trusted core: unchanged in the translated crates. The cap in decision 3
   calls open-tacenta's `retire_one_time_prekeys` (key-deletion.md, Prekeys
   at rest), which deletes all but the newest `keep` one-time prekeys of each
   kind below a bound, keeps the rest in order, and adopts the result only if
   `PrekeyStore::from_bytes` accepts it in full (identifiers, canonical form,
   every signature). It lies in open-tacenta's `sessions` module, outside the
   translated crates, and is tested there, not proved. On an error it changes
   nothing, and the batch fails with `OpenError::PrekeyRetirement`: the store
   is kept unchanged, no batch is offered, and the deposit reports that the
   pool does not hold it (`a_refused_retirement_fails_the_batch`, which runs
   the batch's own body with a refusing call). The cap still holds, since no
   new keys are made while retirement is refused. What a refusal costs is
   availability: no new one-time keys reach the directory, so first contacts
   use the last-resort key. At `connect` and sign-in that failure is not
   reported to the app, like any failed deposit, and is tried again at the
   next connect; a republish reports it as "the one-time prekeys were not
   deposited".
2. Specification: one-time keys handed out once is 0074's contract. The
   watermark, the full pool and the cap are product policy.
3. Reproduction: the tests below drive the real triggers and fail with the
   watermark removed.
4. Wire: no change. The directory and its protocol are as they were.
5. Product coupling: none enters the core. The policy is in `OpenParty` and
   the client.

## Considered

- **A stored watermark** in a new state version. It stores what `next_id`
  already gives, and it would make a state written by this release unreadable
  to older clients.
- **The directory refuses a bundle it already handed out.** The directory holds
  bundles as opaque bytes and does not read identifiers (decision 0018), and a
  directory that does not follow the protocol could serve one bundle twice
  anyway.
- **Keep the pool across a registration.** The client cannot tell what is
  left in the pool, and every directory in service empties it. (Decision 0165
  later keeps it for a byte-identical bundle, and makes each deposit replace
  the pool, so the client never needs to know.)
- **Deposit nothing on a reconnect.** Every peer would get the multi-use
  bundle until the next rotation, which loses one-time forward secrecy and
  spends the last-resort budget (decision 0160).
- **A larger cap.** Two pools would cover a second deposit before the message
  is read, at about 470 KB of saved store. One pool covers the normal case,
  in which the relay is read right after each deposit.

## Cost and what is left

- Each connect makes 32 new one-time key pairs (a KEM key pair and a signature
  each) and deposits them.
- A first message made from a key more than one pool old when it arrives is
  refused and reported as before. This needs the device to deposit twice
  without reading the relay in between.
- A directory that does not follow the protocol can still hand one bundle to
  two peers. The second contact fails the same way; the device cannot see which
  bundle went to whom.
- A device that deposits and fails before saving comes back with the earlier
  store and deposits new keys under the identifiers it used before. A first
  message made from the lost keys fails, as it did before this decision.
- The deletion is open-tacenta's call, which works on the store's encoding
  rather than inside the translated crate. A change to that encoding fails
  open-tacenta's own tests, and here `retired_keys_are_capped`, which needs
  the batch to succeed.
- An account device's pool. Amended 13 Dec 2026: a first sign-in (enrollment)
  now deposits a pool, as `connect` does
  (`an_account_sign_in_stocks_the_one_time_pool`). A sign-in from saved state
  does not deposit; since decision 0165 its registration keeps the pool, so
  first contacts after a relaunch still get one-time keys. Depositing at every sign-in was tried
  and refused: each deposit keeps only the newest `RETIRED_KEPT` keys already
  offered, so a key whose first message was still queued after two launches
  was deleted before it was read (the binding test
  `a_stopped_or_released_client_takes_nothing_more` caught it). The same trim
  applies to a directory-mode client that reconnects twice before reading;
  no shipped head connects that way.

## Evidence

- `a_reconnect_does_not_deposit_a_one_time_key_already_handed_out`
  (`tacenta-client/tests/one_time_redeposit.rs`, over a real server): Bob
  connects, saves and goes away; Alice makes first contact from the bundle the
  directory hands her; Bob reconnects from his state. His new pool names none
  of Alice's keys, and when Carol and enough others to empty the pool make
  first contact, every message opens and nothing is reported undecryptable.
- `a_key_used_before_the_save_is_not_deposited_again_either` (same file): the
  same with Bob reading Alice's message before he saves. It passes with and
  without this decision, so the test above fails only because of the
  re-deposit.
- `a_republish_retried_after_an_applied_deposit_offers_new_keys_only`
  (`tacenta-client/src/lib.rs`): a proxy in front of the real directory
  forwards a republish's deposit and drops the answer; the directory hands one
  of the deposited bundles out; the retried republish deposits a full pool
  naming none of its keys.
- `a_deposited_one_time_key_is_not_offered_again`, `retired_keys_are_capped`
  and `within_the_cap_nothing_is_deleted` (`tacenta-core/src/crypto/open.rs`).
- Negative controls, each run on 13 Dec. With the watermark filter removed,
  the reconnect test fails (Carol's first message is reported undecryptable),
  the retry test fails (the retry deposits Alice's keys again), and both
  provider tests fail. The variant where Bob reads before saving passes with
  the filter removed and on the unmodified base. The unmodified base fails the
  reconnect test the same way. With the watermark not set on restore, the
  reconnect test fails and the retry test passes. With the deletion disabled,
  the cap tests fail and the end-to-end tests pass (run against the product's
  own deletion, since replaced by open-tacenta's call). On 14 Dec, with the
  refusal dropped at the call site, either ignored or replaced by success,
  `a_refused_retirement_fails_the_batch` fails.
