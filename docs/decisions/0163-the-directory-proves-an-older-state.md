# 0163: The directory must prove that a state is older

Status: accepted, 2026-12-13.

## The fault

On a sealed sign-in, a sealed connect and `checkpoint`, the client presented
its state generation to the directory and took the answer as given. The
answer was a bare flag and a number (`Witnessed { rolled_back, highest }`,
decision 0078, 3b rule 4), nothing in it was signed by the device, and the
possession proof covered only the connection's challenge. An answer of
"older" made the client discard every session and its prekeys, and the app
reported `sessionsReset`. Against a directory that lacked `WitnessAnchor`, the
client fell back to `Witness` and probed doubling generations, also on the
directory's word.

So a dishonest or compromised server, or anyone able to alter an unencrypted
directory connection, could make a device drop its conversations at every
sign-in. Messages contacts had sent under the old sessions were lost, and
the user was told their conversations had been reset.

The directory's verdict cannot simply be dropped. The secure store's counter
catches an old state file put back on the same install, but not a copy of
the whole device, state and keychain or keystore together (a full-device
backup restored, or a disk or VM snapshot). Such a copy would resume an old
ratchet and reuse message keys. Only the directory sees both copies.

## Decision

1. **Each device signs its own generation.** On every witness the device signs
   a generation record with its existing identity key, through tacenta-core's
   application signature:

   ```
   "Tacenta:directory:generation-record:v1" || 0xff
     || len(user) u32 || user || device u32 || generation u64
   ```

   `user` and `device` are the directory address the record is for. The
   identity key is the one already bound to that address; no key and no
   party are added.
2. **The directory keeps the highest record and must show it.** A new
   request, `WitnessRecord`, carries the generation, the possession proof and
   the record. The directory checks the record against the bound identity and
   refuses one that does not verify (defence in depth; the client does not
   rely on it). It keeps the record of the highest generation presented. A
   lower generation is answered `Older { generation, record }` with the record
   it holds; anything else is `Fresh`.
3. **The client resets only on proof.** `Older` counts only if the record
   verifies under the device's **own** identity key, over the record for its
   own address, at a generation strictly above the one it presented. Only a
   copy of this device can have signed it. The client then discards sessions
   and prekeys as before (decision 0078, 3b) and adopts the record's
   generation plus one (since decision 0176, much further), so the two copies are told apart from then on.
4. **An unproven "older" changes nothing.** An `Older` with no record or one
   that fails any check, and an old-style `RolledBack` or `Witnessed`, are
   ignored: sessions and prekeys are kept, the account client is not asked to
   sign in again, and nothing reaches the app. The client counts it in memory
   (`unproven_older_verdicts`, not on the app surface). `checkpoint`, which
   the app surface does not expose, returns an error for it.
5. **No unsigned fallback.** A directory that closes the connection on
   `WitnessRecord` gives no verdict. The client dials again and goes on; it
   sends neither `WitnessAnchor` nor `Witness`, and the doubling probe is
   removed.
6. **Challenge signing refuses the record's prefix.** `sign_challenge`, the
   one path every directory and relay challenge takes, returns an empty
   signature (which every verifier rejects) for a challenge beginning with
   `Tacenta:`. A server therefore cannot obtain a record by choosing the
   challenge. Statements built as `challenge || ...` begin with the
   challenge and are covered too. An honest challenge is 32 random bytes and
   begins with that prefix with probability 2^-64. The record is signed
   through its own call, `CryptoProvider::sign_generation_record`.
7. **`sessionsReset` means a proved reset**: the local counter, or a record
   that passed rule 3.

The design note (13 Dec) placed a 32-byte deployment identifier in the
record. The client has no such identifier, so the record binds the address
and, through the signature, the identity key only. A record is a statement
about this device's state lineage, which is the same whichever server sees
it, so a record shown by another deployment that binds the same key to the
same address proves the same thing.

## What the user sees

- **Unproven "older"**: nothing. Chats carry on.
- **Proved reset**: `sessionsReset`, as before. The app shows one quiet line in
  the chats it affects: "Some earlier messages can't be shown on this phone."
  There is nothing for the user to do, and each conversation recovers with
  the next message.

The SDK surface (`sdk/surface.json`) does not change: no call, type or error
kind is added. What changes is when `sessionsReset` is given, and the wording
of its documentation in the four heads.

## Compatibility and deploy order

- **Wire.** Request tag 10 (`WitnessRecord`) and response tag 20 (`Older`)
  are added. The directory still answers `Witness` and `WitnessAnchor` from
  clients released before this decision, from the unsigned anchor it keeps
  for them, and those clients still trust that answer. A signed anchor and
  the unsigned one are kept apart, so an unsigned anchor never stands behind
  a signed verdict.
- **Client state.** The persisted state does not change. Every earlier state
  loads as before; its generation is presented with a newly signed record.
- **Directory state.** The snapshot moves to v4 (a records section) and the
  journal gains a record kind (7). v2 and v3 snapshots load, with no records:
  each device's signed anchor starts at its next witness. A server older than
  this decision refuses a v4 snapshot and stops on the new journal record, so
  going back to an older server binary after records are written needs the
  data directory from before the upgrade.
- **Order: server first.** With an older server the new client gets no
  verdict from the directory, only the local counter, until the server is
  updated; it never accepts an unsigned verdict. A new server serves older
  clients as before.

## The five questions

1. Trusted core: unchanged. The record is signed with
   `Identity::sign_message` (core's application-signature label) and checked
   with `verify_under_identity`, both existing. The record's label lives
   inside that message space, so core's `LABELS.md` is not touched.
2. Specification: the generation record and the directory's witness are
   product protocol, as decision 0078's anchor was.
3. Reproduction: the tests below drive the real triggers against the
   in-process server, and each fails with its check removed.
4. Wire: two tags added, two kept; see above.
5. Product coupling: none enters the core. The label, the record format and
   the refusal are in the product crate `tacenta-core` (`crypto::provider`,
   `crypto::open`), the directory, the transport and the client.

## Considered

- **Trust the secure store's counter alone, and drop the directory's
  verdict.** The smallest change, but a copy of the whole device would then
  resume an old ratchet silently. That trades a forced reset for key reuse.
- **Fold the generation into the multi-device list.** The list is signed by
  the phone's account key once per change, while the generation moves on
  every new session, and the computer signs nothing. It would need a
  signature per new conversation and still leave a device without a record.
  The two compose instead: each listed identity key signs its own records.
- **Keep the unsigned fallback for older servers.** It is exactly the path a
  server would use to force a reset.

## Cost and what is left

- One signature and one verification per witness, and one stored record (a
  64-byte signature and its generation) per device.
- **A server can still hide a real copy**, by answering `Fresh` or by
  withholding the record. A whole-device copy then resumes an old ratchet.
  Contacts' repeated message keys are refused as unreadable, so it is noisy,
  but it is not reported as what it is. This decision does not close it.
- **Copies at the same generation are not seen by the directory.** The
  generation moves per new session, not per message (decision 0078's trade);
  the counter covers the same install only.
- **A real copy of the device can cause resets at will**, since it holds the
  identity key and its records are genuine. That is correct: a copy exists.
  Telling the user so, and offering a new identity, waits for the
  multi-device work.
- **A file-rewriter on an unsealed state** can raise its unauthenticated
  generation and have the device sign a record for it (decision 0078).
  Rotation clears the records with the binding, as it clears the unsigned
  anchor.
- The server can still refuse sign-in, provisioning or delivery. That is
  visible as errors, not a silent reset.
- Clients released before this decision keep trusting the unsigned verdict.

## Evidence

All in `crates/tacenta-client/tests/restore_prekeys.rs` unless named, against
the in-process server, with a proxy in front of its directory that can
answer for it and replace the challenge:

- `an_older_verdict_without_a_record_changes_nothing`: Bob signs in again
  from his sealed state on the account path; the directory answers `Older`
  with no record, then (at `checkpoint`) `Older`, `RolledBack` and
  `Witnessed { rolled_back: true }`. Bob keeps his sessions, reads Alice's
  next message under the old one, nothing is unreadable, and the lies are
  counted.
- `an_older_verdict_with_a_forged_record_changes_nothing`: records signed by
  another identity, for another device, for another user, at the same
  generation, at a lower one, for a generation other than the one shown,
  under another label, and truncated. None resets Bob. Then Bob's own record
  for a higher generation does, which shows the lie itself is well formed.
- `a_genuine_copy_is_proved_older_unless_the_record_is_withheld`: a copy of
  Bob's state and store opens a new session and witnesses; the original then
  signs in. With the record withheld it resumes (the residual above); with
  the honest directory it is reset.
  `a_v5_account_state_found_older_after_provisioning_provisions_a_new_store`
  (`tacenta-client/src/lib.rs`) checks that the adopted generation is the
  record's plus one.
- `a_challenge_shaped_like_a_record_is_not_signed`: the directory hands Bob a
  record for a high generation as its challenge. What Bob signs does not
  verify as that record, and answering a later witness with it changes
  nothing. Also `a_challenge_shaped_like_a_record_is_not_signed` in
  `tacenta-core/src/crypto/open.rs`.
- `a_directory_without_the_record_request_gives_no_verdict`: a directory that
  closes the connection on `WitnessRecord`. The restore resumes, no
  `WitnessAnchor` or `Witness` is sent, and the client works.
- `a_counter_older_state_is_caught_whatever_the_directory_says`: a state
  older than the store's counter is reset while the directory answers
  `Fresh`.
- `the_directory_keeps_the_highest_verified_record_and_shows_it`
  (`tacenta-server/tests/generation_records.rs`): the server's own verifier
  refuses records that do not verify and shows the kept one with `Older`.
  Directory unit tests cover the store, the journal record and snapshot v4
  with v3 and v2 still loading.
- Negative controls, each run on 13 Dec against the tests above, one change
  at a time: accepting an `Older` with an empty record fails the no-record,
  withheld-record and challenge tests; dropping the generation check fails
  the forged-record test (same and lower generation); accepting a record that
  passes either check alone fails the no-record, forged, withheld and
  challenge tests; removing the challenge refusal fails both challenge tests;
  accepting an old-style `RolledBack` or `Witnessed` as proof fails the
  no-record test; restoring the unsigned `WitnessAnchor` fallback fails the
  old-directory test; rejecting every record fails the genuine-copy test, the
  forged-record test's control, the lib test and eight earlier rollback tests.
