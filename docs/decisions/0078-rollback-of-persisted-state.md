# 0078 — the directory witnesses state freshness, and an old state resumes neither its ratchets nor its prekeys

## The finding

External review, 2026-08-05: there is no state MAC, no generation
counter, and no monotonic anchor on persisted state. An attacker who can write
`state.bin` can replace it with an earlier state and reopen everything forward
secrecy was supposed to close — old chain keys become live again, consumed
one-time prekeys become unconsumed, and the last-resort replay window reopens.

## The thing that makes this harder than it looks

**A MAC gives integrity, not freshness.** An attacker who can write the file can
write an *earlier, validly authenticated* file. Every byte checks out; the state
is genuine; it is simply old. Rollback is a freshness problem, and freshness
needs an anchor the attacker cannot rewind.

So the design reduces to one question: **where does the anchor live?** Inside
the blob is circular. Beside the blob, writable by the same attacker, is
worthless. Everything below follows from that.

## Anchors considered

**A. The directory holds the highest generation it has seen per device.**
Adopted. Each device record already binds an identity key, that binding is
already sticky — a later registration must present the same identity key — and
updates already carry a possession proof. A monotonically increasing
`state_generation` extends a record that exists, on a path that is already
authenticated, rather than inventing a mechanism.

It is also *metadata*, which the threat model already concedes the server sees.
The relay keeps no path to plaintext, so the blind-relay property of decision
0012 survives. **That argument is made here rather than assumed**, because
"the server learns one more number" is exactly the kind of change that is
harmless individually and corrosive if nobody writes it down.

And it works on every platform we ship to, which the strongest option does not.

**B. A wrapping key in platform secure storage.** Adopted as reinforcement, not
as the anchor. The blob's authenticator needs a key, and if that key lives
beside the blob then an attacker who rewrites one rewrites the other. Keychain,
Android Keystore or equivalent holds the wrap key; ordinary storage holds the
blob. Without this, A detects rollback at the server while the local file stays
freely forgeable.

**C. A hardware monotonic counter** (TPM NV index, StrongBox rollback
resistance). Rejected as primary, and it is the strongest anchor available.
iOS offers no general-purpose monotonic counter, and StrongBox rollback
resistance is device-dependent. Choosing C as primary would be choosing which
customers get the protection. It remains the right answer for a deployment that
can guarantee the hardware, and this record should be revisited by anyone who
can.

**D. Detection without prevention.** Rejected as an end state, though A degrades
to it gracefully: a client that never contacts the server is never checked.

## Decisions

**1. The directory witnesses freshness.** A device record carries
`state_generation`. A client presents its generation on the authenticated paths
it already uses; a generation below the highest seen is a rollback and is
refused. The counter never decreases, and only the identity that owns the
binding can advance it, because the possession proof already governs that path.

**2. The generation advances on session-affecting events, not on every
message.** New session, prekey consumption, identity rotation. Not every
ratchet step.

This is a real trade and it is recorded as one. Per-message would mean a server
round trip *and* a full state write per message, and the backlog already measures
that write at 14,188 bytes per session — about 40% of send cost at one peer, and
linear in peers after that. Within a generation, the MAC covers integrity and
the counter covers freshness. **What this concedes**: an attacker who rolls back
*within* a generation rewinds ratchet progress without tripping the witness. The
window is one session-affecting event, not unbounded, and it is the price of a
protocol that stays usable.

**3. An old state may be loaded. It may not resume an existing ratchet.**

This is the decision that matters most and the one least likely to be guessed
right. **Rollback and legitimate backup restore are indistinguishable from
outside**: a user restoring last week's backup performs precisely the attacker's
action, with precisely the same bytes. So "reject older states" breaks restore,
and "accept older states" is the vulnerability.

Neither. An older state loads, and every session in it is discarded rather than
resumed; the client establishes fresh sessions with each peer. A new session is
an ordinary event that the protocol handles every day, so the user gets working
software, and the attacker gets a client that has forgotten the chain keys they
wanted to replay.

The identity survives. The sessions do not. The prekeys the state carried do not
either: decision 3b says what replaces them.

**3a. At startup, before the witness has been reached, the client resumes
optimistically and discards sessions if the witness later reports a
regression.**

*Amended 2026-11-17 for the sealed paths:* a sealed restore now reaches the
directory before it uses anything it restored (decision 3b, rule 1), except
where rule 1 says otherwise: an account-path state that names no address, and a
restore whose first witness has no verdict, publish the restored bundle before
the directory's answer. Both sealed
paths already needed the directory to connect, so this adds no new offline
failure; what changes is that a directory that cannot be reached during a sealed
restore fails the restore instead of letting it resume. The text below still
describes the unsealed paths, where the witness is opt-in.

This was missing from the first version of this record, and its absence covered
every launch rather than an edge case. Decision 3 says what happens to a state
known to be old; it did not say what happens to a state whose age is not yet
known, which is the state of every client between process start and first
contact with the directory.

The alternative default is to assume stale until the witness confirms
freshness. It is safe and unusable: every offline start would discard every
session, so a client on a train would come back with nothing. A protection that
costs the user their conversations whenever the network is absent is one they
will find a way to turn off.

So the client resumes, and if the directory later reports a generation lower
than the highest it has seen, sessions are discarded at that point. **The window
this opens is stated rather than left to be discovered**: a rolled-back client
is live from launch until first contact. It is the same limit this design
already accepts overall, for the same reason — a client with no server contact
cannot receive messages, so the window buys an attacker very little — and it is
recorded here because "what happens before the check runs" is the question a
reviewer asks second.

**3b. A state that is older than one already seen does not bring back its
prekeys.** *Added 2026-11-17.*

Terms used in this decision:

- *Restored prekeys*: every private prekey a state blob carries, and the record
  that goes with them. That is the one-time curve and KEM prekeys, the current
  and previous signed prekey, the current and previous last-resort KEM key, and
  the last-resort record.
- *Detected as older*: a restore, or a later witness, where either (a) the
  counter sealed in the blob is below the secure store's counter, or (b) the
  directory answers that the presented generation is below the highest it has
  seen. Nothing else counts. An unsealed restore has no verdict (a), and has
  verdict (b) only when the application calls `checkpoint`.

Rules:

1. **Order.** A sealed restore decides before it registers, provisions, or
   deposits anything, and before it decrypts anything.
   - Connect path: open the seal (verdict (a)), dial the directory, witness the
     sealed generation as the first request on that connection (verdict (b)),
     then publish.
   - Account path: open the seal (verdict (a)), sign in for a token, dial the
     directory, and witness the address the state was sealed for (verdict (b)),
     then provision. A state that does not name its address (the older v5 seal)
     is witnessed after provisioning; if that answer is the older verdict, rule 2
     applies at once and the device is provisioned again with the same token.
     Nothing is decrypted in that window.
   - If the witness has no verdict (the device is not registered yet, or the
     possession check fails), the restore continues and witnesses again once it
     has registered; an older verdict then is handled as in rule 3.
2. **On a restore detected as older**, before anything is published or
   decrypted, the client keeps its identity, takes neither the sessions nor the
   prekey store from the blob, makes a new prekey store, publishes its bundle,
   and replaces its one-time pool at the directory with bundles from the new
   store only. It then adopts a generation no lower than the directory's highest
   for this device, so that a state saved after this restore is not reported as
   older again. The outcome is `SessionsDiscarded`.
3. **An older verdict that arrives later** (`checkpoint`): the client discards
   every session, including sessions opened since the restore, and drops its
   prekey store, in that order and before any network step; only then adopts
   the directory's highest generation. Then it republishes.
   - Connect path: register a bundle from a new store (which empties the pool),
     then deposit one-time bundles from that store. If either step fails, the
     prekeys stay dropped and the client repeats both (registering again
     empties the pool) on `send`, `drain` and `receive`, where a failure does
     not stop the traffic, and on `reconnect` and the next `checkpoint`, which
     return the failure as their error.
   - Account path: the directory does not accept a registration of an account
     handle outside provisioning, and that guard stays as it is. The client
     drops the prekeys, marks that it must sign in again, and refuses `send`,
     `drain` and `receive` with `Error::Directory(DirResponse::RolledBack)`
     until the application saves its state and signs in again with it (which
     provisions a new store). The one exception: messages decrypted before the
     verdict and still held after a failed acknowledgement are returned by the
     next `drain` (or `receive`) first, once. Until then the directory keeps serving the bundle
     it had, and a first contact made against it fails.
   - Anything decrypted before the verdict stays delivered.
4. **The generation.** The directory answers a new request, `WitnessAnchor`,
   with the verdict and its highest generation for the device, so the client can
   adopt it in one round trip. Possession is checked exactly as for `Witness`,
   and `Unregistered` and `PossessionFailed` are answered as before. Against a
   directory that does not know the new request: the request is sent as the
   first one on a new connection; if that connection ends before any response,
   the client dials again and sends `Witness`. If that answers `RolledBack`, the
   client finds a generation the directory accepts by presenting doubling
   values from its own (at least 1), at most 64 requests. Any other failure, or
   a connection that ends after `Witness`, fails the operation. That a directory
   lacks the new request is remembered for the client's life only and never
   saved. Every witness is sent on a connection dialed for it, so the only
   other way the connection can end before the answer is a server or network
   failure in that moment (for example a server whose idle limit is shorter
   than the time between dialing and sending); that is taken as a directory
   without the new request too, and costs only the extra requests and a
   higher recorded generation.
5. **Failures during recovery.** The library never writes the state file;
   the witness only ever raises the directory's highest generation; registering
   then depositing replaces the pool, and a failure between them leaves it
   empty (the multi-use bundle is served). So repeating the whole restore from
   the same blob reaches the same result each time. Bundles handed out by an
   attempt that did not finish name prekeys no running client holds, and a first
   contact made against one fails. Until the application saves the new state,
   every start from the old blob is detected again and recovers again.
6. **The prekey identifiers of the new store start again from the beginning.**
   A message that names an identifier from the old store meets a different key
   in the new one and fails to authenticate; the store is left unchanged. There
   is no way in this decision to continue the old numbering.

**What the application must do.** After `SessionsDiscarded`, save a new state
at once and replace the old one; keeping the old blob makes every later start
recover again. Save the state after every send and every receive: a restart from
a state saved before the last send is detected as older (the counter has moved),
and then the prekeys are replaced as well as the sessions, so a first contact a
new peer had already sent against the old ones fails, and that peer has to start
again. A restart from a state saved after the last send and receive is an
ordinary restore and resumes as before, unless the directory reports its generation
as older (for example because another copy of the same state moved it on).

**What 3b does not do.**

- **Rollback detection covers only restores the secure store's counter or the
  directory identifies as older.** A restore that neither identifies is not
  changed by this decision. That includes an unsealed restore without a
  `checkpoint`, and a sealed restore whose counter and generation do not show
  it as older.
- **Fresh-only publication on ordinary restores is not implemented.** How
  prekeys are published after an ordinary restore is recorded as further work.
- **Verdict (b) is only as trustworthy as the connection it arrives on.** The
  directory's answer is not signed. On a connection without TLS, which is what
  `connect_with_state_sealed` and `sign_in_with_state_sealed` use (the `_tls`
  forms use TLS, and the tenant handle uses what its service document names),
  anyone able to alter traffic on the way
  can hide a restore that only the directory would have reported as older, and
  can make a current state be treated as older: its sessions and prekeys are
  then replaced, and an account-path client must sign in again. Verdict (a),
  the secure store's counter, is local and does not depend on the connection.

- **A pending republish costs requests and is only partly visible.** After a
  later older verdict on a connect-path client, each `send` and each `drain`
  (and so each wake-up of `receive`) runs the republish, which makes up to two
  additional directory round trips (register, then deposit) until both
  succeed, under the existing transport error policy. A call that also
  reconnects runs it again, for up to four additional round trips. There is no
  retry loop beyond that, no latency guarantee, and a failure does not stop
  traffic. The pending state has no public accessor or outcome
  value, and `send`, `drain` and `receive` do not report a failed republish;
  `reconnect` and `checkpoint` do. Whether to expose it is left to a later
  change to the public surface.

## Consequences

- Restore is a **supported operation with a stated consequence**, not a footgun.
  The FFI's `exportState` documentation already warns that the blob is not a
  backup; under this decision that warning becomes precise rather than
  cautionary — restoring an older copy costs you your live sessions and its
  prekeys (decision 3b), and the next start needs a newly saved state.
- The server learns one number per device that it did not learn before. It is
  monotonic, it is not a plaintext, and it is bounded by information the
  directory already holds.
- A client that never reaches the server is never checked. Stated plainly: this
  design does not defeat an attacker who rolls a device back and keeps it
  offline. Such a device also cannot receive messages, which limits what the
  attack buys, and that limitation is the reason A is acceptable rather than an
  excuse for it. Decision 3a extends the same reasoning to the launch window,
  where the check has not run yet rather than never running.
- **Restore costs the user their undelivered messages, and since decision 3b
  the first contacts made against the prekeys it replaced.**
  Anything queued under a session that is discarded cannot be decrypted by the
  fresh session that replaces it. *Since decision 3b* that includes a first
  contact a new peer made against a prekey the older state carried. Peers see a new session rather than a changed
  identity, so there is no safety-number event and nothing alarming on the other
  side. This is a support note to write before a customer meets it, not a
  redesign.

## Prerequisite

**Decision 0077 must land first.** The anchor attaches to the durable-write
utility that 0077 specifies, so that it protects every caller rather than one
provider on no shipping path. Building this before that would repeat the mistake
0077 exists to correct.

## What would reopen this

- **A deployment that can guarantee hardware rollback resistance.** Option C is
  strictly stronger and this record is what should be revisited, not worked
  around.
- **Within-generation rollback — now a confirmed finding, not a hypothetical
  (external review, 2026-08-14), and the reason the rollback finding is open.** Decision 2 made
  the generation coarse for performance; the reviewer showed that coarseness lets
  a same-generation sealed state resume an old ratchet. Closing it means a *finer*
  freshness anchor, and the options each cost something:
  - *Advance the generation per message (or per send).* Restores the freshness
    granularity, but decision 2 rejected it because the directory is the anchor,
    so catching every rollback needs a witness round-trip per message (the backlog
    measures the state write at 14,188 bytes/session; a per-message server trip
    on top is the cost). Bounded variants (checkpoint every N messages, or only
    before an outbound send) narrow the window without closing it.
  - *A local rollback-resistant counter in secure storage* (not just a key — a
    monotonic counter), checked on restore without a server trip. This is the
    honest closure that does not tax every message, and it is why `SecureStore`
    may need to grow from "hold a key" to "hold a counter."
  - *A hardware monotonic counter* (option C below) — strictly strongest, device
    dependent.
  This bullet is the live one: it is a trade made against a measurement, and the
  reviewer's finding is new evidence the trade should be remade.
- **The reviewers disagreeing with decision 3.** It is the least conventional
  choice here and the one we would most like attacked.

## Status

*Amended 2026-12-13 (decision 0163):* verdict (b) must be proved. The
directory keeps each device's signed record of its highest generation and
shows it with an older answer; the client acts only on its own record for a
higher generation, and ignores an older answer without one. Rule 4's
`WitnessAnchor`, the fallback to `Witness` and the doubling probe are no
longer used by the client (the directory still answers them for older
clients), and after a proved verdict the client adopts the record's
generation plus one. The bullet in "What 3b does not do" on verdict (b) now
reads: the directory, or anyone on a connection without TLS, can hide a
restore only it would have reported as older, but can no longer make a
current state be treated as older.

*Amended 2026-09-04:* the Android sample store in
`bindings/android/README.md` keeps the counter in
`EncryptedSharedPreferences`, app-private storage in the same class as the
state file, so it holds against a rewrite of the state file alone and not
against an attacker who can also restore the preferences file; the README
says so. Hardware rollback resistance (StrongBox) is the answer where the
device has it.

Decided 2026-08-06 in response to the rollback finding. **Against a file-rewriter, the rollback finding is
closed for a deployment whose `SecureStore` provides a rollback-resistant key and
counter.** The layers, in order of what each shut:

- **Anchor A** (directory witness) detects a restore of an unmodified old state
  but does not defend a file-rewriter.
- **Anchor B** (the sealed export/restore path) closes the generation forgery: the
  generation is authenticated, so a file-rewriter can no longer forge it.
- **The secure-storage rollback counter, committed per send** (built 2026-08-14,
  external review). A monotonic counter lives in `SecureStore`, where a
  file-rewriter cannot reach it. Every `send` commits it, failing closed, and
  every ratchet-advancing `receive` commits it best-effort
  (`Client::commit_ratchet_advance`), and a sealed export
  binds its *current* value. On restore, a blob whose counter is below the store's
  high-water mark is caught and its sessions discarded — locally, without the
  server, so this holds offline too. Since 26 December 2026 a client with a
  sink saves the state first and moves the counter after, still before the
  message goes: a send whose save fails no longer leaves the counter ahead of
  the saved state, which cost every session at the next start. This holds for
  every message, also one kept for a held friend and sent later. Because the
  counter advances with the ratchet rather than only at export, a restore of
  any state older than the latest send is caught: the per-send window the external review named is closed
  (`resilience.rs::a_send_after_the_latest_seal_is_caught_by_the_per_send_counter`,
  and `a_same_generation_older_seal_is_caught_by_the_counter`).

**What this closure rests on, stated plainly — it is conditional, not absolute.**

- **The `SecureStore` must actually be rollback-resistant.** A file-rewriter
  cannot touch Keychain / Keystore, so the counter defeats *it*. But a software
  counter in secure storage can be rolled back *with the store* — a device
  backup/restore, or a compromised secure store, rewinds the counter too. Only a
  hardware monotonic counter (option C) resists that. So this closes the rollback gap
  against the file-rewriter the rollback finding is about, not against an attacker who can roll
  the secure store itself back; that stronger attacker is the reason option C
  remains the strictly-stronger answer.
- **The mobile `SecureStore` implementation is unverified.** `bindings/swift`
  and `bindings/android` carry illustrative Keychain/Keystore code (now with the
  counter), none device-tested. A mobile deployment inherits the closure only
  with a correct, hardened implementation.
- **Per-send cost.** The send path fails closed if the counter cannot be
  committed (no send without recording freshness); receive commits best-effort to
  avoid losing already-decrypted messages, so a secure-storage failure during
  receive leaves a narrow receive-side replay window. Both are stated in the
  code.
- **Anchor poisoning is unchanged** (an identity-key holder poisons the directory anchor
  directly — its own fix).

The mechanism, first:

- The directory records the highest generation seen per device
  (`tacenta-directory`, `Directory::witness`), in its own map so a registration
  refresh does not reset it, resetting on rotation, and persists it in
  the snapshot (v3).
- The transport carries it: `DirRequest::Witness` proves possession against the
  bound identity; the directory answers `Fresh` or `RolledBack`.
- The client advances a `state_generation` on session-affecting events (decision
  2). On `RolledBack`, `Client::checkpoint` discards its sessions and keeps its
  identity (decisions 3/3a) through `CryptoProvider::clear_sessions`, and drops
  its prekey store through `CryptoProvider::discard_prekeys` (decision 3b).
- **Anchor B: the sealed path (`state_generation` authenticated).**
  `Client::export_state_sealed` seals a v3 body under a 32-byte key from a
  `SecureStore` (the new seam), binding the generation *inside*
  `tacenta_core::persist::seal` rather than appending it in plaintext. The blob
  is tagged v5. `connect_with_state_sealed` / `sign_in_with_state_sealed`
  `unseal` it — **a state a file-rewriter forged has no matching authenticator
  and is refused, not resumed** — and then witness it automatically (before
  publishing, since decision 3b), because a generation that survived the seal is
  one the witness can trust. This is where
  `persist.rs`'s `seal`/`unseal` finally have a call site: **the remaining half
  of the persistence finding is answered on this path.**
- **The secure-storage rollback counter (the finer anchor).** `SecureStore`
  holds a monotonic counter as well as the key. The client commits the counter on
  **every send and every ratchet-advancing receive** (not on export; a
  receive's with the next poll or send since 0151, and a sealed restore raises
  the store to the counter it binds);
  `export_state_sealed` binds the *current* value into the sealed body. The sealed
  restore reads the store's high-water mark and, if the blob's counter is lower,
  discards sessions
  (`Client::discard_sessions`, the same action a directory `RolledBack` triggers).
  Because the counter lives in secure storage — unreachable to a file-rewriter —
  and only increases, this catches a same-generation rollback the coarse
  generation cannot: restoring an *older saved state*.
- **The unsealed path (`export_state` / `connect_with_state`, v4) is unchanged
  and still opt-in.** Its generation is a plaintext `u64` tail a file-rewriter
  forges, so it makes no rollback claim and does not auto-checkpoint
  (Option 1, 2026-08-14). It remains for deployments with no secure storage, and
  as the detection-only tool `checkpoint` still exposes.
- Tests: `resilience.rs::a_forged_sealed_generation_is_refused` (the forged-generation attack,
  now refused by the seal), `a_rolled_back_sealed_state_is_caught_on_restore`
  (a genuine old sealed state caught by the witness on restore, sessions
  discarded), `a_current_sealed_state_restores_fresh_and_keeps_its_sessions`, and
  the crate-level `sealed_and_unsealed_formats_do_not_cross_parse` /
  `a_forged_generation_in_a_sealed_blob_is_refused`. The `#[ignore]`d
  `a_forged_generation_defeats_rollback_detection` stays as documentation of the
  *unsealed* path's by-design limit.

**What B closes, precisely.** With the generation authenticated:

- **The forged-generation gap is closed on the sealed path.** A file-rewriter who sets the generation
  to `u64::MAX` cannot produce a matching authenticator (the key is not in the
  file), so `unseal` refuses and the restore fails closed. The forgery that
  defeated A is caught.
- **A genuine older sealed state from a *lower* generation is caught** by the
  witness — a legitimate backup restore (decision 3's target) or an attacker
  replaying an untouched old sealed file *from before a session-affecting event*
  presents a low generation, so checkpoint reports `RolledBack` and the sessions
  are discarded (`a_rolled_back_sealed_state_is_caught_on_restore`).
- **A same-generation older *saved* state is caught by the counter.** Two seals at
  the same generation carry different counters; restoring the older one presents a
  counter below the store's high-water mark and its sessions are discarded
  (`a_same_generation_older_seal_is_caught_by_the_counter`). This shuts the
  practical rollback attack — keep an old state file, restore it later — that the
  generation alone could not.

**What B does NOT close, stated plainly.**

- **A restore that is not detected as older resumes as it is** (decision 3b,
  "What 3b does not do"). Rollback protection on these paths is partial: it
  covers restores that one of the two verdicts reports, and not others.

- **The per-send window is now closed (per-send counter commit).** It once was
  the residual: the counter advanced only at export, so restoring the latest seal
  after unsaved sends rewound the ratchet. `send` and ratchet-advancing `receive`
  now commit the counter on every call, so a restore of any state older than the
  latest send presents a lower counter and is caught
  (`a_send_after_the_latest_seal_is_caught_by_the_per_send_counter`). What the
  closure now rests on is the *strength* of the secure-storage counter, covered
  in the Status section: a software counter falls to a rollback of the store
  itself; only a hardware counter (option C) resists that.
- **The FFI seam is wired; a hardened platform key source is the remaining gap.**
  `tacenta-ffi` now exposes the sealed pair (`exportStateSealed`,
  `connectWithStateSealed`, `signInWithStateSealed`) and a `SecureStore` callback
  interface the foreign side implements — verified by the Swift binding
  typecheck and Kotlin generation. What does **not** ship is a first-party,
  device-verified Keychain / Keystore implementation of that callback:
  `bindings/swift` and `bindings/android` carry *illustrative* implementations an
  app must review and harden, and none has been exercised on a real device. So
  mobile *can* close the rollback gap today by implementing the callback correctly, but the
  project makes no claim that a hardened implementation is provided or tested.
  The Rust mechanism itself is tested through a mock key (no Keychain exists in
  CI). A desktop OS-keyring implementation is a separate follow-up, deliberately
  **not** taken here: it needs a new dependency, which gets the same
  supply-chain / cargo-audit review any dependency does in this repo.
- **Anchor poisoning is not closed by B.** Sealing the *blob* stops a file-rewriter forging
  the generation; it does nothing about an attacker who holds the identity key
  and sends `Witness(u64::MAX)` to the directory *directly*, poisoning the anchor
  so later legitimate connections report `RolledBack` — a DoS. That is a
  directory-endpoint bound, not a blob-authentication one, and it needs its own
  fix (bounding or binding the witnessed generation). It stays bounded for now:
  it needs the identity key (a deeper compromise than file rewrite), and rotation
  resets the anchor, which is the recovery path.
- **A device rolled back and kept offline is never checked** (it also cannot
  receive — the limit this whole design already accepts). And an attacker who
  defeats platform secure storage itself (a jailbroken/rooted device) recovers
  the key and can forge again — that is the trust anchor B rests on, named in the
  "Anchors considered" B/C discussion, not a regression.

The witness rule is also **tested, not yet Lean-refined** — it lives in the glue
crate so it does not perturb the refined `tacenta-directory-core`.

The `persist.rs` authenticator is HMAC-SHA256 under
`tacenta:persisted-state:v1\xff`, following the scheme tacenta-core's `LABELS.md`
sets for new labels. Its payload is authenticated and **not** encrypted;
at-rest confidentiality is a boundary `key-deletion.md` states as the caller's
job, to be taken as its own decision.

**On the whole-frame question.** A's witness travels on the authenticated directory path, the same
path that question is about. The generation rides *inside* the already-possession-proven
`Witness` request, so if that review concludes the proof must cover the whole frame
rather than the challenge, the generation is inside whatever ends up covered —
building it now is consistent with that outcome rather than pre-empting it.
