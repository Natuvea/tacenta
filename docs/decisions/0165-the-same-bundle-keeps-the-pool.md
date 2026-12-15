# 0165: The same bundle keeps the one-time pool, and a deposit replaces it

Status: accepted, 2026-12-14.

## The fault

An account device signs in again from its saved state at every app launch,
and each sign-in registers its bundle at the directory again. A registration
emptied the device's pool of one-time bundles (decision 0074's rotation rule),
and nothing stocked it again until a republish (decision 0160), which is rare.
So after the first relaunch, every first contact used the last-resort key
instead of a one-time key, which loses the extra forward secrecy a one-time
key adds. An outside product review on 13 Dec found the empty pool at
enrollment, fixed by 0161's amendment; this is the same gap after a relaunch.

Depositing a new pool at every sign-in was tried on 13 Dec and refused: each
deposit keeps only the newest `RETIRED_KEPT` keys already offered, so a key
handed to a contact two launches earlier was deleted before that contact's
first message was read (0161 records it).

## Decision

1. The directory keeps a device's pool when the device registers a bundle
   byte-identical to the one it holds. It still empties the pool for any
   other bundle, and on a rotation.
2. A deposit replaces the pool instead of adding to it.

The second rule is what makes the first safe. A connect and a sealed restore
register the same bundle and then deposit, and so does a republish retried
after its deposit's answer was lost. The device keeps the keys it offered
before only up to `RETIRED_KEPT` (0161), on the understanding that the
deposit retired the pool before it. With the first rule alone, the directory
would keep serving keys the device had deleted, and a first message made from
one would be refused and lost. Replacing on deposit makes the understanding
true by the deposit itself. Every shipped client deposits only straight after
registering, which emptied the pool, so for them nothing changes; the
top-up the append allowed (0074) was never used.

The rotation rule exists because a new bundle carries a new signed prekey,
and the pooled bundles were built against the old one. A byte-identical
bundle carries the same signed prekey and last-resort key, signed the same
way: the device's prekey store has not changed, so every pooled bundle is
still one it can open. `OpenParty::publish_bundle` republishes the stored
keys and signatures, so a device restored from its saved state sends the same
bytes.

Only the directory changes; no client needs to. The journal replays a
registration and a deposit through the same code, so a restart agrees.

## Considered

- **Deposit at every sign-in from saved state.** Refused, for the reason
  above.
- **Keep retired keys by age instead of by count.** Each launch would add a
  full batch of keys to the saved state, and a KEM key pair is large; the
  state would grow with every launch until the age limit, and every save
  writes all of it.
- **Keep the append.** Unsafe with rule 1, as above; found by reading the
  client's deposit paths before this was committed, and now a test.
- **A flag in the registration asking to keep the pool.** A client could
  then keep a pool its store no longer opens. Comparing the bundles needs no
  new message, and cannot keep a pool for a changed store.

## Residuals

- A device restored from a state saved before its last deposit, with the same
  signed prekey, presents the same bundle, so the directory keeps bundles the
  restored store does not hold. A first message made from one fails, as 0161
  states for the same window. A rollback that the directory or the store's
  counter detects drops the prekeys, so the bundle changes and the pool goes.
- The pool is not restocked as it drains; a republish (0160) restocks it.

## Evidence

- `registering_the_same_bundle_again_keeps_the_pool`
  (`tacenta-directory/src/lib.rs`): the pool stays, less what was handed out;
  `republishing_and_rotating_clear_the_pool` still passes for a new bundle.
- `each_restore_deposit_replaces_the_pool`
  (`tacenta-client/tests/restore_prekeys.rs`): after two sealed restores,
  each registering the same bundle and depositing, the directory serves only
  the latest batch and the multi-use bundle, and each opens a session. With
  the append back it serves the earlier batches too.
- `replaying_the_changes_gives_back_the_same_directory` (`journal.rs`) now
  includes a same-bundle registration.
- `a_sign_in_from_saved_state_keeps_the_one_time_pool`
  (`tacenta-client/tests/last_resort_rotation.rs`, over a real server): the
  pool after a sign-in from saved state is the enrollment pool less the one
  bundle handed out. Without this decision it is empty.
- Negative controls, each with the unmutated tests passing: a refresh that
  always empties the pool fails the sign-in test; one that keeps any pool
  fails `republishing_and_rotating_clear_the_pool`; a deposit that appends
  fails the restore test.
