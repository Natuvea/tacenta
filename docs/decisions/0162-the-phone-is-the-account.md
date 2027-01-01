# 0162: The phone is the account

Status: accepted and built, 2026-12-13. Decided on 13 Dec
2026: favour simple solutions; "Phone is the account": the phone's hardware
key is the account root and the only signer of the device list; a computer is
linked by the phone scanning its QR code and lapses unless the phone renews it
within 14 days; a lost phone means the recovery words make a new account key
and contacts check again; a person who forces the phone open can add their own
computer, and only the recovery words undo that (accepted). One phone and one
computer per user (12 Dec). The command line, desktop and Node or Rust
apps never create an account: each asks the user to get the phone app and
scan its code, so it is a linked computer (13 Dec). Bots and
server-side accounts are out of scope.

## Context

A user has a phone and may want a computer. Contacts must be able to tell
which identity keys speak for that user without trusting the server: the
server chooses what each contact sees, in what order and when. tacenta-core
already allows several current keys per contact (a record is a set of current
and a set of retired keys) and leaves how keys enter and leave a record to the
application (tacenta-core threat-model exclusions, assumption
ASM-14). So all of this is product trust policy: no change to tacenta-spec or
to the pinned public tacenta-core is needed. This repository's own crypto
layer (`crates/tacenta-core`: `CryptoProvider` and `OpenParty`) does change: establishing a session must take the
expected listed key, which `establish_session` cannot pass today
(`open.rs`).

Today the product builds one record per transport address, holding the single
identity key of the session it has (`crates/tacenta-core/src/crypto/open.rs`).

## Decision

1. **The account key signs the list.** Each account has one account key
   (P-256, made in the phone's secure hardware, used only with the owner's
   face or finger). It alone signs the account's device list: deployment,
   account id, user, version, issued time, account key, recovery key, exactly
   one phone and at most one computer, each by identity key.
2. **The computer is linked by QR.** The phone scans the computer's code, the
   user types the six digits it shows, and the phone signs a list naming it.
   A contact talks to the computer only while its own clock is before the
   recorded issued time of the newest list naming it plus 14 days; the
   recorded time is the list's issued time clamped to the contact's clock at
   receipt, so a future date buys nothing. Renewing is signing a new list.
3. **Contacts' records are built from the held list.** Per checked account,
   current keys are the listed devices still live at that contact (the phone;
   the computer before its lapse); retired keys are those earlier lists named.
4. **Known expectations per target device key.** A session to a listed device
   is opened with a one-key `Known` record holding that device's listed key,
   so core's own check refuses a substituted bundle.
5. **Strangers create no state.** The product checks an initial message's
   sender key against the held lists before calling core, and does not decrypt
   on a session whose peer key is not current. Core consumes a prekey once an
   authenticated initial message arrives, so this is a product filter, not a
   core property.
6. **Handover.** Moving to a new phone while the old one works needs the old
   phone's account key and the recovery key (from the secret words) to sign
   the same handover, and the new list keeps the held recovery key. Contacts
   accept it without a new check.
7. **Recovery.** With the words alone, the recovery key signs a `Recover`
   naming the held account key; the new key's list starts at version 1.
   Contacts hold that account (send nothing, show nothing new) until the
   person is checked again.
8. **Versions count per account key.** Under the held key only a higher
   version is accepted; a check or a valid handover adopts the new key's list
   at its own version.
9. **Holds only for a valid Recover.** A new key puts a contact on hold only
   with a `Recover` signed by the held recovery key and naming the held account
   key. Any other new key is ignored and changes nothing.
10. **Shape check.** Every list a contact holds or keeps pending has exactly
    one phone and at most one computer and keeps the held recovery key.
11. **A check trusts what the person shows.** A check, in person or on a video
    call, adopts the list shown, at any version and under any key.

## Considered

- Two devices of equal power, each able to change the list: it needed
  chains, conflict evidence, co-signatures and holds to settle disputes
  between the devices, and the simpler root was chosen.
- Trusting the server's device list, or trust on first use: rejected, since
  no security property may rest on the server's honesty.
- Modelling the design in tacenta-model: that model is the specification's
  formal twin, so a product design there would become protocol. The model
  lives in this repository's `spec/` instead.

## The five questions

1. Trusted core: unchanged; P-256, lists and words stay in the product.
2. Specification: the behaviour is product policy the specification leaves
   to the application (ASM-14); this record and the model own it.
3. Reproducible: `lake build` in `spec/` checks the model and its axiom pins.
4. Wire compatibility: core's messages and refusals are unchanged; the list
   and link messages are product data.
5. Product coupling stays out of core: core receives only records and
   expectations, which it already accepts.

## What this departs from

- tacenta-core's ADR-0009 advises, as non-normative policy, treating the
  addition of a device's key with the scrutiny of a replacement. Here a
  computer is admitted on the account key's signature alone, with a line in
  the chat ("Sam added a computer. Not Sam? Tell Sam."). R1 below is the
  accepted cost.
- The six-digit link and call codes are not the specification's verification
  number and must never be called that.

## Residuals

- **R1 Forced phone.** Someone who forces the phone open and knows the
  password can add their own computer, which replaces the user's; it is shown
  to the user (a line the phone always shows) and to every contact. Only the
  recovery words undo it if the phone is not recovered. A list signed at the
  highest version freezes that key until a recovery and new checks.
- **R15 A code not in front of you.** Someone who also holds the password
  and gets the user to scan the attacker's computer code (from a web page or
  a message) has that computer added. The scan screen says "Scan only the
  code on your own computer's screen." Someone who photographs the user's
  computer code and types its numbers on their own phone can give that
  computer a false account only if they also run the server.
- **R2 Card holder.** Anyone with the words can move the account; existing
  contacts must check the new key.
- **R3 Recovery under any server.** Contacts that have not seen the `Recover`
  keep sending to the lost phone until they check again.
- **R4 Removed computer.** Under a server that hides the removal, a contact
  stops sending to it at most 14 days, by its own clock, after it received the
  last list naming it. A stolen computer whose PIN is known speaks as the
  user until it is removed or lapses.
- **R5 Signed-out computer.** What contacts send while a computer has lapsed
  at them never reaches it, even after the phone signs it in again.
- **R14 Old phone and card together** can hand the account over without a
  new check; a contact that missed a recovery-key change cannot check a
  handover made with the new key and stays as it was.
- **R12 Prompt text.** The face or finger prompt shown when the account key
  signs is drawn by the app's code. Nothing binds the words on it to the
  bytes signed.
- **R13 Metadata.** The server sees each list a phone publishes, and when,
  and each lookup and who made it; its records keep no lookup's asker
  (narrowed by decision 0173). Anyone who once checked a user, or saw their code, can follow that user's
  list changes while the account exists.
- **R17 How a code arrived.** A check is only as good as the way the code
  came: a user who checks on a video call relies on the video being real,
  and the software accepts a code sent by chat just the same.
- Others (R6 to R11: lost things, a changed face or finger, refused phones,
  the tenant) are product limits, not protocol ones. The threat model lists
  all of them, R1 to R17, under "Non-goals" (`docs/threat-model.md`); R16
  was dropped while building (increment 7).

## Evidence: the model

`spec/Tacenta/MultiDevice.lean` models lists, contacts, handover, recovery,
rotation of the recovery key, the lapse and the device records;
`spec/Tacenta/MultiDeviceProperties.lean` proves, over arbitrary events and
traces chosen by the server:

- P1 keys change only by a check, a valid handover or (recovery key) a
  rotation, and every accepted list is signed by the held key;
- P2 under one key versions only rise, stale lists are refused and replays
  change nothing;
- P3 a computer is talked to only within 14 days of the clamped issued time;
- P4 a hold ends only by a check or a valid handover, so an unchecked new key
  is never adopted;
- P5 a handover without both signatures is refused;
- P6 a computer's records come only from the phone;
- P7 a handover the contact cannot check is refused and changes nothing;
- P8 nothing the server sends without a valid held-key signature changes a
  contact;
- P9 every held and pending list has the right shape;
- P10 during a hold only the held list and either the pending list or the
  recovery key may change.

Signatures are abstract and assumed unforgeable; encodings, timing other than
the lapse, linking, push and the user interface are not modelled.
`spec/Tacenta/Assurance.lean` pins one theorem per property to Lean's standard
axioms. Breaking the account-key half of the handover check fails P5.

## Built so far, and not yet built

Each increment below names its calls as they were built. Increment 17 gave
them their final names (`sign_up_phone` is `sign_up`, `resume_phone` is
`resume_sign_up`, `sign_in_phone` is `sign_in`) and merged the Devices reads
into `profile`; see "Decided while building (16 Dec, increment 17)".

Built (increment 1, `crates/tacenta-devicelist`, used by nothing yet): the
list, handover and recovery encodings, their signatures, the contact rules
and the 13 words with the recovery key. Its tests replay every trace of
`contracts/vectors/contact-v1.json`, which the model prints. Fixed there:

- Each signed message is a label, `0xff`, then the body:
  `tacenta:device-list:{list,handover,recover,rotate}:v1`. A signature is
  64-byte low-`s` `r||s`; a key is a 33-byte compressed point.
- Each body starts with format byte `1` and decodes strictly (exact lengths,
  no trailing bytes). A handover or recovery names its list by the SHA-256 of
  the list body's encoding.
- The words and the recovery key are derived as section 6 of the design says,
  from the BIP-39 English list.

Built (increment 2, the server): the directory keeps each account's signed
list and a log of its key changes, checks a publication with the same contact
rules before storing it, answers fetches within the tenant, refuses the older
key rotation and recovery requests for an account with a list, and records
the highest device number each handle has had, so none is reused.

Built (increment 3, the engine, off by default): a client with the checked
contact rules on keeps each checked account's record in its sealed state
(format v10: inside the encrypted part of decision 0167's v9, under its own
associated data so it cannot be read as v9 without them), and from then on:

- sends only to a checked account that is not held after a recovery
  (`NotChecked` otherwise), and opens a session only under a key the held list
  names, through core's *known* expectation, so a bundle under any other key
  is refused and changes nothing;
- decrypts a message only under a listed key: the key a first message names,
  or the held session's. Any other is dropped before a key is touched (not
  shown, not reported), so the prekey store is unchanged;
- after a check that no longer names a session's key, stops sending over that
  session and drops what waited for its receipt.

Until the switch-over release only harness builds of a head can turn the
rules on, and a state written without them stays v9 (with them, v10).
Turning them on is the client's own act, never the server's, so a server
cannot pick the weaker path by hiding a list. A send to someone not checked
fails with its own error kind, `notChecked` (from increment 4; before it,
the identity-mismatch kind), so an app can say "scan their code first".

Built (increment 4, the engine part, off by default): sign-up and the scan
check (path A).

- A phone gets new words and an account id (16 random bytes) without keeping
  either (since increment 14b it keeps the words until they are backed up,
  below). Once the user has typed the words back, it signs its first list
  with the account key: version 1, itself as the phone, the words' recovery
  key. It then publishes the list. On success the checked-contact rules are
  on and the list is kept in the sealed state as the device's own (inside
  v10). A second first list is refused by the device. The directory also
  refuses one under a new account id for a handle that has an account.
- A list's deployment id is the SHA-256 of `tacenta:deployment:v1`, `0xff`
  and the server name in the service document, TLS or not, so two devices
  reaching one server by different addresses agree on it. A handle built
  from addresses alone, with no document, uses the certificate's name, or
  for a plaintext server its directory's address. No server change is
  needed: contacts compare it, and the directory does not.
- The phone shows its own list as the check code. Scanning a friend's code
  takes it only if it is a check code, is signed by the account key it
  names, is for this server, and is for the person being checked. A scan of
  the device's own code is refused, and so is any scan before sign-up. A
  refused code changes nothing and says why ("this code is for acme/bob",
  "this code is for someone on another server").
  Both people must scan before they can talk: a phone sends only to people
  it has checked, and holds off, unread, a message from anyone it has not.
  Such a message is not remembered, so the sender's resend is read once
  the person checks them back (within the sender's ten resends).
  A user with no phone has no code, so cannot be checked, and a phone user
  never reads them; until the switch-over, which wipes every account, that
  is everyone on the server today.
- Device numbers (G1): a sign-in for device 0 asks the server for a number.
  The server picks one above any number the account has bound and binds it
  under one lock; an identity already bound under the account gets its own
  number back, so a request whose answer was lost, made again under the same
  key (a kept state saves the key first), binds no second device. Numbers
  stop at 255 per account; past that the server refuses. A number unbound
  before a server upgraded from a v4 snapshot can be issued again, since the
  snapshot rebuilds the highest number from live entries. The request
  carries one more byte, which an older server refuses as malformed: it
  binds nothing and closes the connection. The client cannot tell that from
  a lost answer, so it reports a network failure naming both, and never
  picks a number itself. A sign-in that names a number works as before. A
  saved state goes on under the number it is bound to, also when the
  sign-in names device 1, as a plain sign-in does.
- The Rust facade, hidden and listed under `unlisted` in `sdk/surface.json`:
  `Tenant::sign_up_phone` returns the pending words. `confirm(typed)` takes
  each word or its first four letters, signs and publishes the first list,
  and returns the client. `Client::contacts()` gives `check(username)`,
  which shows this phone's code. `scan(text)` reads the friend's code
  without keeping it, so the app can say who it is. `confirm()` keeps it,
  and `list()` names everyone checked. The account key is an
  `AccountSigner`: the chip's public key and a DER signature over the
  labelled message. If the chip declines (the person cancels), the call
  fails as `storeUnavailable` and can be tried again. The software key is
  behind a `test-signer` feature that only test and harness builds turn
  on; no shipped crate's normal dependencies enable it. The TypeScript
  head checks its shipped module lacks it, and `tooling/check-no-test-signer.sh`
  asks the same of every shipped Rust build (the FFI, CLI, server, gateway
  and wasm) in CI.
- The first list is saved before it is published, marked as not yet
  stored, and saved again once the directory holds it; each confirmed check
  is saved before the call returns. A phone that stopped part way calls
  `Tenant::resume_phone`: a saved list is published, or the directory's copy
  of that very list (fetched by the account id it names) is taken up; if
  the words were never typed back, new ones are made. Until then the phone
  shows no code. Confirming again after an error, or twice, is safe, and so
  is starting again; under another account key than the saved list names,
  both are refused. If the directory refuses the list (another account
  holds the handle, or the server refuses it, which it always can), the
  list is dropped, and the rules too if nobody was checked. The wasm
  harness head keeps state through its own sink, so it saves between
  signing and publishing itself; every head signs through one engine call.
- The FFI (Swift and Kotlin) carries the same calls, with `AccountSigner` a
  foreign trait so the chip stays on the app's side. A Node app is never a
  phone, so the TypeScript head has the calls only in harness builds; its
  shipped module is checked to have none of them.
- The cross-language harness has four phone ops (`signUpPhone`,
  `confirmWords`, `verifyCode`, `check`) in all four drivers, and a scenario
  run for every ordered pair of heads: words out of order refused; a code
  for someone else, and checking oneself, refused; a send to someone not
  yet checked refused; a message to someone who has not checked back held
  off, then read from the resend once they do; both then talk; and a kept
  phone signs in again with its list and check intact.

Open in increment 4: saying how a check was made (in person or by video)
on `confirm`; telling either person when a held-off message was lost because
the check came after the sender's ten resends; running the existing delivery scenarios between checked
phones rather than beside them; and a distinct refusal when an account's device
numbers run out. The plan had `signUp` return the words; the harness keeps
`signUp` for users without a phone and adds `signUpPhone` instead.

Built (increment 5, the account key on phones):

- `SecureEnclaveAccountSigner` (Swift) makes a P-256 key in the Secure
  Enclave that signs only after a face or finger, with no passcode fallback,
  and ends when the enrolled faces or fingers change (`.biometryCurrentSet`).
  It records the enrolment's fingerprint (`domainState`) beside the key. On
  a later launch only a missing key is refused; whether the key still signs
  is the chip's to say. A failed signature that was not a cancel, under a
  different fingerprint or with none enrolled, is a changed lock; a sensor
  locked after wrong tries, or an app that may not use Face ID, is not; a
  cancel is always a cancel, since sending someone to their recovery words by
  mistake is the worse error.
- `KeystoreAccountSigner` (Kotlin, Android 11 or later) makes the key in
  StrongBox where the phone has it, otherwise the trusted environment, signing
  after each strong face or finger (`AUTH_BIOMETRIC_STRONG`, time-out 0) and
  ended by a new enrolment. A key the Keystore reports as software, or whose
  face or finger check is not enforced by the hardware, is deleted and
  refused. `SystemAccountKeyPrompt` shows the system's prompt for each
  signature. The library declares `USE_BIOMETRIC`, a permission granted at
  install.
- Two error kinds in every head. `deviceNotSecureEnough`, whose reason on a
  phone is `no-secure-hardware` or `no-strong-biometrics`: there is something
  to turn on, or another phone to use. `deviceLockChanged`: the key ended, and
  the way back is the recovery words (increment 13). A signer throws them and
  the call that asked passes them through. (One kind, `noPlatformKey`, until
  27 Dec 2026.) A cancelled prompt stays `storeUnavailable` (try again),
  and an answer that is not a DER signature is now `internal`, not
  `storeUnavailable`.
- Tests without a chip: the refusal rules in Swift (`swift test`) and Kotlin
  (`testReleaseUnitTest`), both now in CI, and the FFI tests for each way a
  foreign signer can refuse. Mutants: four in the Rust mapping and four in
  the Kotlin rules and five in the Swift rules, each caught, with passing
  controls before and after.

Tried since then: a Pixel 4a and an iPhone 14 Pro Max have each signed up,
added friends and added a computer with a key made in their own chip. Still
open: moving to another phone and recovery on an iPhone; a changed face or
finger, or a phone with a passcode only, on any real phone; a Mac's Touch ID
since this work was merged; phones of other makers; and measurements 5 and 7.

Built (increment 6, lists travel with messages; in harness builds only):

- With the rules on, each message goes in a frame outside the encryption:
  `MD1`, the version of the sender's own list, the version of the
  recipient's list the sender holds, flags, then the sender's list if the
  recipient may be behind, then the ciphertext. No handover travels yet:
  after the account key moves, the attached list is under a key the
  recipient does not hold, so it is ignored, and the change arrives through
  the directory fetch the version claim causes. The frame is made once and kept in the outbox, so a resend is
  the same bytes (decision 0155). Nothing in it is new to the server, which
  holds every list already.
- The recipient takes an attached list before it checks the sender, so the
  first message from a device a newer list adds is read. The list is taken
  only through the contact rules: signed by the held account key at a higher
  version, or under a new key with a handover both held keys signed. An
  older list (a replay) or one under another key is ignored, with nothing
  said and the message still read.
- A frame that says the sender's list is newer than the one held, with no
  list that brings it there, makes the recipient fetch the list from the
  directory after the poll, at most once an hour per contact. If it is still
  behind afterwards, it raises one alert, `listUpdateMissed` ("We couldn't
  get Sam's latest update."), until the app acknowledges it. Alerts are new
  calls on the client in every head, `alerts` and `acknowledgeAlert`, unlisted
  until the multi-device release.
- A sender attaches its list until the recipient's frames say they hold it.
  A payload that is not a frame is read as the ciphertext with nothing
  claimed (a core message starts with 0x01, a frame with `M`), so a device
  with the rules off still talks with one that has them.
- The versions are not signed. A relay that changes them, or strips the
  frame, can cause a fetch, an extra attachment or a false alert. By
  stripping the list and lowering the claimed version on every message, it
  can hide that a list changed for as long as it keeps doing so: no fetch
  happens without a claim, and messages from a device only the newer list
  names are dropped unread (counted in memory, not shown). That is no more
  than withholding a list already allows (R4). It cannot make a list be
  taken. The frames also show the server which version of each contact's
  list a person holds.
- Tests against the in-process server, with a test-only hook that changes
  frames as a relay could: a newer list travels with the next message; a
  stripped one is fetched; a claim the directory cannot back is one alert,
  no second fetch within the hour and no second alert after it; a replayed
  older list and a list under another key are ignored; a message from a key
  only the attached list names is read; a list is attached only while the
  contact is behind; and the largest message a send accepts still goes with
  a list attached, as a first message and later. In the four-head harness,
  for every pair, a phone publishes a newer list nobody is told about and
  its next message brings it, read with no alert; `alerts` and
  `acknowledgeAlert` are called in every head. The harness makes the newer
  list with `publishNextList`, a harness-only call, until linking does. Mutants: nine of ten caught, with passing controls
  before and after; the tenth (taking frames from senders nobody checked)
  changes nothing observable, since such a list is ignored anyway.

Open in increment 6: fetching before a send when a computer's list lapses,
or when a send to a device the held list does not name is refused
(increment 10). The first is built in increment 11; a send to a device the
held list does not name is still refused without a fetch.

Built (increment 7, part 1, the call check's protocol, in
`tacenta-devicelist` and used by nothing yet):

- `CallCheck`: the two phones' side is fixed by their names (the one whose
  `tenant/username` sorts first commits). The initiator sends its list and
  `SHA-256("verify-commit" || r_a)`; the responder answers with its list and
  `r_b`; the initiator reveals `r_a`, which must open the commitment. Each
  list must be signed by the key it names, for this server and for the
  person being checked. Both then show six digits: the first 8 bytes,
  big-endian, of `SHA-256("verify-sas" || deployment || both account ids ||
  both usernames || both list digests || r_a || r_b)`, modulo 10^6,
  initiator first. Typed digits may contain spaces and hyphens; anything else
  but six ASCII digits is refused.
- **Not sealed** (a change from the plan, which sealed these messages to the
  other phone's identity key). Sealing protects nothing here: a server in the
  middle serves its own keys and so could read what is sealed to them, and
  that is what the six digits catch; what bounds its guess to one in 10^6 is
  the order of commit and reveal, which holds whoever reads the messages.
  The contents are lists the server holds and random values that are
  revealed anyway. Dropping it removes the planned residual R16 (sealing
  that a quantum computer could open) and needs no change to the core,
  which holds the identity key.
- Tests: the honest run, refusals for another user, another server or a
  changed list, out-of-order messages, every input changing the digits, and
  a server that tries to choose `r_a` after seeing `r_b` (it finds one that
  would match, and the commitment refuses it). Mutants: eleven of eleven
  caught (with the ready below), with passing controls before and after.

Built (increment 7, part 2, in the engine, not yet in the heads):

- The check's messages go in an ordinary envelope behind their own prefix,
  `CK1` (a core message starts 0x01, a list frame `MD1`), so the relay and
  the wire format are unchanged; the plan had a new envelope kind. They are
  never decrypted or shown, and are taken only from the person this phone's
  person started checking, within 10 minutes of starting.
- The responder's phone sends `Ready` when its person starts; an initiator
  that opened earlier, before the other phone was listening, sends the same
  open again (the commitment does not change). A repeated message is
  ignored.
- `start_call_check`, `call_check_code` and `confirm_call_check`: a match
  checks the other person as a scan does; a first mismatch may be typed
  again; a second, or a reveal that breaks its commitment, ends the check
  and leaves only scanning for that person. That is kept in the saved
  state (at most 4,096 people; past that the first by name is let go,
  which only allows a call check with them again), and a scan lifts it.
- Tests against the in-process server: matching numbers check both people,
  who can then talk; either may start first; two mismatches leave only
  scanning (which still works); a check nobody started is ignored and does
  not touch another one; nothing is taken after 10 minutes; a phone cannot
  check itself; "only scanning" survives a restore, and a scan lifts it.
  Mutants: ten of eleven caught, with passing controls; the
  seventh (taking a message from anyone) is caught by the list check
  inside the protocol before it can change anything.
- A server can make a call check fail (by dropping or forging its
  messages), which leaves scanning: denial only, as it could by refusing to
  carry them.

Built (increment 7, part 4, in every head, unlisted): `checkByCall` on the
contacts gives a call check with `numbers` and `confirm` (`checked`,
`tryAgain` or `noMatch`). The harness runs it for all 16 pairs: a name
nobody has is not found; both phones show the same six numbers while
receiving nothing else; one mistyped entry may be typed again; then both
are checked and talk.

The plan's G8 (the directory answering for a missing name with a key
nobody holds) is not needed: it was there for the lookup that sealing
required, and without sealing the check makes no lookup. A check with a
name nobody has is refused as not found, by the relay: the answer sending
to that name already gives, so it tells nothing new.

Journey 4, adding a friend on a video call ("You read each other six
numbers on the call"), as built: each person types the friend's name, taps
"Check on a call", types the six numbers the friend reads out, and taps
done. Four steps each and no face or finger prompt: the account key signs
nothing, since a check changes only what this phone holds. The extra
over a plain friend request is the call and the numbers, which were chosen
(meet or call).

Built (increment 7, part 5): each checked person keeps a note of how
(scan or call), where (in person or on video, as the person said when
confirming a scan; a call check is always video) and the day, saved with
the contacts and shown by `contacts.list`. Nothing trusts the note: it is
for the person reading their list. A check kept before notes shows none.
Tests in every head and the harness check the note after scanning, after
a call check and after signing in again; five mutants caught, with
controls.

Increment 7 is complete as planned, with the changes above: no sealing,
no new envelope kind, and no G8.

Changed after an adversarial read of increments 5 to 7 (15 Dec), which
found three faults in the call check, each reproduced:

- **An honest restart locked a friend out.** If the initiator started again
  after the responder answered, its new reveal was tested against the old
  commitment, failed, and left only scanning. If the responder started
  again, the two phones showed different numbers. Now the answer carries
  the commitment it answers, and the reveal the `r_b` it was made for;
  either one for another run is ignored, never taken as a broken
  commitment. A responder answers each new open (the initiator started
  again) as a new run with its own `r_b`, derived from its random value and
  the run's number, and answers a repeat of the current open the same way
  again; an open it answered before starts nothing. An initiator takes one
  answer only: once it has revealed, whoever saw `r_a` could choose an
  `r_b`. A responder that starts again shows no numbers rather than other
  ones, and the initiator starting again then gives both the same.
- **A server in the middle could try as often as people would restart.**
  It learns both phones' numbers before either is shown, so it never had to
  let a losing run reach the lock: it dropped the reveal, and the people
  started again with a fresh one-in-a-million chance. Now every run counts,
  on both phones and finished or not: the initiator's when its open is
  sent, the responder's for each new open it answers. After three runs
  without a match only scanning works for that person; two mismatches or a
  broken commitment still lead there at once. The counts are kept in the
  saved state in place of the "only scanning" list (at most 4,096 people,
  each 1 to 3 runs), and a scan or a match clears them. A server in the
  middle so gets at most three chances in a million per pair of people
  until one of them scans. The cost: a pair whose checks fail three times
  for honest reasons (a dropped connection) must scan.
- **The text overstated what the server learns and can hide.** The check's
  messages carry a visible marker, so the server learns who checks whom and
  when; frames show which version of each contact's list a person holds;
  and stripping lists can hide a list change for as long as the server
  keeps doing it. Frames carry no handover yet. The sections above and the
  threat model now say so.
- Tests: the protocol's restart, stale-message and replay cases, and a
  server that learns `r_b` in one run and chooses `r_a` for the next (a new
  `r_b` defeats it); in the engine, both restarts, three unfinished runs
  (kept across a restore, cleared by a scan), the responder's own limit,
  and a broken commitment driven end to end through a test-only relay hook.
  Mutants: twelve of twelve caught, with passing controls before and after;
  the first run left one surviving (the same `r_b` every run), which the
  `r_b` test was added for.

Built (increment 8, part 1, Linux computers, used by no app yet): the
computer's store key in its TPM 2.0 security chip, opened with a PIN of six
or more digits (part 2 below ties the length to the chip), as `TpmStore` in Rust and `tpmStore` on Node, through the
`tpm2-tools` programs. The two heads make and read the same files.

- The chip makes an HMAC key it never releases, bound to itself, usable only
  with the PIN and counted by its guess limit. The wrapping key is the
  chip's HMAC of a fixed label. The plan said a P-256 key and ECDH; an HMAC
  key does the same job with fewer steps, and the chip's secret never
  exists outside it, even when the key is made.
- Before any PIN is sent the store checks the chip: reachable, its guess
  limit on, not clearable without the lockout password, no storage owner
  password, and at most 50,000 guesses a year, so a six-digit PIN lasts ten
  years on average. The chip measured on 15 Dec allows 32 guesses and then
  one every two hours, about 4,400 a year. A chip that fails is
  `deviceNotSecureEnough` with the reason `noTpm`, `tpmNotAllowed`, `addonMissing`,
  `tpmChecksFailed` or `unsupportedSystem`, and nothing is made. A wrong
  PIN is `storeUnavailable` `wrongPin`; a chip taking no guesses for now is
  `pinLocked`. The TypeScript error now carries the `reason`, as the Swift
  and Kotlin ones do.
- The counter stays in the Secret Service, under its own item, and a
  missing counter is refused once the key exists. A first run that stopped
  between the two starts again; a counter past zero without the key is
  refused.
  A keyring that is locked or not running is `storeUnavailable`
  `keyringLocked`, and `secret-tool` not installed is `addonMissing` too
  (27 Dec; before, sentences and `state`).
- Tests: the refusal paths, a wrong PIN, a lockout, a restart, a lost
  counter or key, and malformed files, with a fake chip in both heads. On
  the real chip (Intel firmware TPM): the same key after a restart, a wrong
  PIN refused and counted by the chip, the PIN not in the key file, a key
  file made by Rust opening to the same key on Node, and `tpmNotAllowed`
  and `addonMissing` from a user outside `tss` and a machine without the
  tools. Mutants: nine of nine caught, with passing controls before and
  after (a tenth, an equivalent rewrite of the bound, was replaced by one
  that moves it).

Open in increment 8:
- **Most Linux machines need a one-time admin step** (owner's go, 15 Dec):
  a normal user is not in the `tss` group, and a TPM whose lockout
  password was never set (common where Windows never ran) is
  `tpmChecksFailed`, since anyone on the machine, or a thief who starts
  their own system, could clear its guess count.
  `sdk/linux/tacenta-tpm-setup.sh`, run once with `sudo`, adds the user to
  `tss` and, where no lockout password is set, sets 32 random bytes that
  are never kept, after setting the limit to 32 wrong PINs and one every
  two hours if the chip allowed more. A chip that has one is left alone.
  The cost, to be said at install: the wrong-PIN lockout can then only be
  undone by clearing the chip in the firmware settings, which deletes its
  keys. Tested on a software TPM (before, after, a second run, weak
  limits, a reset refused afterwards) and on the box's chip (no change).
  The installer that runs it and its copy come with increment 9.
- **A software chip is caught only by a tripwire.** A chip that reports
  IBM as its maker (swtpm, which virtual machines use, and IBM's
  simulator; IBM makes no TPM for personal computers) is refused as
  `softwareTpm`, since a copy of its files escapes its guess limit.
  Checked on the box against swtpm and the Intel chip; a mutant removing
  it is caught in both heads. Not caught: a virtual chip that names
  another maker (Hyper-V's says Microsoft, as Pluton, a real chip, does),
  or one made to lie. The maker's endorsement certificate is not checked:
  it would need each maker's chain (Intel's is fetched from the network)
  and a proof that the key sits in that chip, and refusing honest machines
  whenever a chain is missing; it would stop only a chip faked on purpose,
  by someone who already controls the computer at setup. The PIN and the
  wrapping key cross the bus to the chip unencrypted, which matters for a
  chip on its own board and an attacker with the running machine open.
- **Mac:** a Mac app password is not limited by the chip (measured 15
  Dec), so a Mac uses a finger instead (decided 18 Dec,
  after a test at the Mac on 21 Dec): see the Mac store below. The PIN
  prompt at computer start and the journey copy come with the linking flow
  (increment 9).

Built (increment 8, part 3, Mac computers, Rust head; 21 Dec):
`TouchIdStore`, the same store with the Secure Enclave in place of the
TPM, and the CLI uses it on a Mac.

- The Secure Enclave makes a P-256 key outside the keychain, usable only
  after a match with a finger enrolled when it was made
  (`biometryCurrentSet`); adding or removing a finger kills it, and the
  computer is linked again by starting it afresh (`--fresh` in the CLI). Its blob, useless on any other Mac, is kept in the
  folder with its public half and a peer's public key whose private half
  was thrown away. The wrapping key is the HMAC of the label under their
  shared secret, so it exists only after a finger, on this Mac. No Swift,
  no entitlement: Security framework is called from Rust.
- The blob is read back through an attribute Apple's CryptoKit uses but
  does not document (`toid`). Given the blob the wrong way, the system
  silently makes a new key; so every open checks the key's public half
  against the one saved and refuses a new key. (The blob carries its
  public half, so a blob damaged elsewhere passes that check and is
  refused at the key exchange.) If Apple changed the attribute, the store
  refuses, and the computer is started afresh and linked again; nothing
  leaks. Tested with a key that needs no finger (tests only): the real
  calls reopen the same key, refuse a changed public half, and refuse a
  blob damaged at any of five places, without a crash.
- The first finger is asked before the key is kept, so a Mac where no
  finger can be used keeps no key. The counter is a login keychain item,
  as for the TPM store on Linux.
- Measured at the Mac (21 Dec): every use asks for a finger; wrong fingers
  lock Touch ID within two prompts, and the right finger is refused while
  locked; with no way to show the prompt, use is refused; two later
  processes reopened the same key and got the same secret after a finger.
- **Residuals.** Someone who knows the Mac's password can turn Touch ID
  back on after a lockout and try more fingers; a finger can be forced.
  Touch ID gives no code of its own for a changed finger, so the store keeps
  the enrolment's fingerprint (`evaluatedPolicyDomainState`) with the key and
  calls a refused key under another one, or with none enrolled,
  `deviceLockChanged`. Not yet tried by changing a finger on a real Mac, and
  Apple warns that a system update may change the value; a key that still
  opens is never refused for it. The CLI treats any refusal on the first run
  as keeping nothing, and on a later run says the saved
  sign-in can't be opened and keeps it. Restoring a backup of the home
  folder, login keychain included, rolls the state and its counter back
  together, as for the TPM store's counter on Linux. `--fresh` leaves the
  old counter item in the keychain, unused. A Mac with
  no Secure Enclave, or no Touch ID, keeps nothing. Node on a Mac uses
  the same store (`touchIdStore`, the same files and counter item),
  reaching the Secure Enclave through macOS's own `osascript`, as Node
  reaches the Windows TPM through PowerShell. The shared secret passes
  through that script's output; Node wipes its own copies. The Swift head gets the same store
  from the binding (`touchIdStore`), so a Swift computer on a Mac keeps
  its state under Touch ID too; `KeychainSecureStore` stays a phone's
  store. The Kotlin head gets the call too, and on a phone it is refused
  as `deviceNotSecureEnough` `unsupportedSystem`.

Built (increment 8, part 2, Windows computers, used by no app yet): the
same store on Windows, through its TPM Base Services, in both heads.

- The key is made under the storage key Windows keeps in every chip it
  sets up (it has no password), with the same template as on Linux; the
  TPM commands are built byte for byte in each head
  (`crates/tacenta-client/src/tpm_store/tbs.rs`, `sdk/typescript/src/tbs.ts`),
  and tests pin the bytes. Node cannot call TPM Base Services,
  so the TypeScript head sends the same bytes through one PowerShell
  process that loads a few lines of C#; the PIN travels inside a command
  on its standard input, never on a command line. Each call starts that
  process, about a second.
- The counter is a generic credential in the user's Credential Manager,
  `tacenta/<service>/tpm-state-rollback-counter.v1`, kept on this machine
  only. Over ssh with a
  key, Windows offers no Credential Manager (error 1312), so its tests run
  in a logged-in session.
- **The PIN's length now follows the chip.** Windows sets every chip it
  manages to 31 wrong PINs, then one forgiven every ten minutes: 52,591
  guesses a year, over the 50,000 that keep a six-digit PIN for ten years.
  Rather than loosen that, the rule is now the property itself: a PIN of n
  digits needs a chip that allows at most 10^n / 20 guesses a year (50,000
  for six, 500,000 for seven, 5,000,000 for eight; a chip that needs more
  than eight is `tpmChecksFailed`). `tpm_shortest_pin` / `tpmShortestPin`
  reads the chip, spending no guess, so the app can ask for enough digits:
  six on a Linux chip after the setup step, seven on Windows. A PIN too
  short for its chip is `storeUnavailable` `pinTooShort` when the key is
  first made; a key made earlier still opens. PINs are now six to
  thirty-two digits, since a chip takes at most 32 bytes as a key's
  password (longer ones failed on a software chip).
- Windows keeps no password that resets the guess count:
  `Unblock-Tpm` asks for one, and the chip reports a lockout password set
  and no owner password. Nothing stops a future Windows from keeping one,
  and the store cannot see it, so that is a stated residual.
- Tests on the Windows laptop's chip (Infineon, firmware 7.85): the same key
  after a restart, a wrong PIN refused and counted by the chip (it answers
  `0x8E`, not the `0x98E` Linux tools report; both are read as `wrongPin`),
  the store from a token without administrator rights, the whole store with
  its counter in Credential Manager from a logged-in session, and a key file
  made by Rust opening to the same key on Node. Linux re-run on the box's
  chip in both heads, across heads too. Mutants: seven of seven caught in
  each head, with passing controls before and after (the length check
  removed, the bound doubled, the wrong-PIN code read loosely, `noDA` set,
  sixty-four-digit PINs, a ninth digit allowed, the session's attribute
  byte changed; in TypeScript, the lockout-password bit misread in place
  of the ninth digit).

Built (increment 9, part 1, the server's rule for a device not yet
listed): `crates/tacenta-server/src/link.rs`. When an account has a list, a
device bound to it that the list does not name may send only link messages
(an envelope whose payload starts `LK1`), only to its own account's phone,
and only for ten minutes after it was bound; only that phone may send to
it, and only link messages. Anything else is answered as an unknown
recipient, the same answer as for a device nobody bound. The relay asks
this of the server through a new authenticator call, `may_send`, after its
existing tenant and recipient checks. Fail-closed choices:
- the ten minutes are kept in memory, so after a server restart an unlisted
  device's window is closed and it signs in again;
- a stored list that does not read makes every device of that account
  unlisted;
- two unlisted devices of one account cannot reach each other, so a second
  computer cannot be linked through the first.

An account with no list, which is every account until the switch-over, is
not affected. The rule is defence in depth: the phone links a device only
through the code it scans and the digits typed on it, so a server that
lifted it gains nothing from the link. What it stops is a device holding
only the password from being reachable by, or sending as, the account.
Tests: the unit rule (six tests) and the whole path over sockets, with a
computer bound through real sign-in and provisioning. Mutants: seven of
seven caught, with passing controls before and after (no prefix check, no
same-account check, any device taken as the phone, no window, an unreadable
list taken as naming everyone, the provisioner not opening the window, the
relay not asking).

Built (increment 9, part 2, the link protocol, in
`crates/tacenta-devicelist/src/link.rs`, used by nothing yet): the code
`TACENTA-LINK:` and its reader, the phone's hello under an HMAC keyed from
the code's secret, the reveal checked against the code's commitment, the
six digits with one retype, the phone's next list with the computer in
place of any other, and the new device's check that the list it fetches
shows its own phone adding it under the account key the hello named.
Three choices differ from the plan's text:
- The code does not carry the account id. The new device cannot know it
  (the phone makes it at random at sign-up), so the phone sends it in the
  hello, under the HMAC, and the new device fetches its list with it.
- The code carries the new device's number, so the phone knows where to
  send; the phone takes the device's identity from the server, and the
  HMAC over both identities is what makes a wrong one fail.
- The link messages are not sealed, as with the call check: with the
  secret only on the screen, nothing in them helps the server, and the
  HMAC and the order are what hold. This removes a step from the plan.

A hello that fails its HMAC leaves the code usable, so a forged hello
cannot spend it. Tests: thirteen, including known answers for the
commitment, the HMAC and the digits from an independent reference
(`crates/tacenta-devicelist/tests/reference/link.py`, hashlib and hmac only).
Mutants: fourteen of fourteen caught, with passing controls before and
after.

Built (increment 9, part 3, in the engine, not yet in the facade or the
heads): on the phone, `start_link` (reads the scanned code, takes the
computer's identity from the server, sends the hello), `link_ready` and
`confirm_link` (a match signs and publishes the next list with the account
key; a second miss sends the stop); on the computer, `begin_link` (the code
to show), `link_digits` and `finish_link` (fetches the account's list by
the account id the hello named and holds it as its own only if it shows
its phone adding it). Link messages ride in ordinary envelopes behind
`LK1`, are never decrypted or shown, and are taken only from the device
being linked (on the phone) or from the account's own devices (on the
computer). A link lives in memory only. Tests over the in-process server:
a phone links a computer, which before that could send to nobody else and
after it holds the phone's list; one retype, then the link stops on both;
a friend's code, another account's computer code and a non-code are
refused on the phone. Mutants: four of four caught (the list not checked
on the computer, no stop sent, a listed device making a new code, no
replies sent), with passing controls before and after. The engine's
sender filters are defence in depth behind the server's rule and are not
reached by these tests.

Built (increment 9, part 4, P6 in the engine): the phone and its computer
talk under the checked-contact rules by their own account's stored list
(the computer lapsing 14 days after it, as at any contact). The phone
keeps the linked computer's number in its saved records and, whenever its
records change, sends the computer all of them (everyone checked, the
call-check runs, the notes and its own list) in a new frame type inside
their session. The computer takes them only from the device its own list
names as the phone, and only for its own account; it takes the phone's
list as its own only at a higher version under the held account key,
still naming it as the computer. The records replace its own, so a
computer that took a newer list from a contact's message may step back to
the phone's copy until the next message brings it again; the rules accept
both. On the computer, checking someone, a call check and linking are
refused with a new error kind, `needsPhone`, in every head's list. Tests:
the records reach the computer and follow a later check; the computer's
writes are refused; a contact posing as the phone, with the account's own
list copied in, changes nothing; four unit tests (the saved number, the
list the computer takes, the own account under its own list and its lapse).
Mutants: nine of nine caught, with passing controls before and after; a
tenth showed a check that the decoding already makes, which was removed.

Built (increment 9, part 5, every head, hidden until the switch-over
release): on the phone, `devices().add(code)` gives a pending link whose
`ready` and `confirm(typed, account key)` finish it, and
`devices().computer()` names the computer for the line the phone always
shows; on a computer, `signInComputer` gives the code to show, `newCode`,
`numbers` and `finish`, or a ready client once added. After the phone stops
a link, a new code is refused for one to two minutes on that sign-in. (Signing
in again gives a code with no wait. What limits guessing is that every try
needs the phone's person to scan another code and type the numbers.) A stop
can be lost, so the new device also ends its wait by its own clock: with the
code if nobody scanned it, and ten minutes later if somebody did. The phone
adds nothing once its own ten minutes are over, unless its list was already
published and only the answer or the save failed. A phone takes up any newer
list the directory holds that its own account key signed and that names it:
when a change is refused, when it reads messages, and when the Devices screen
opens. So a computer on the account's list is always one the phone shows and
can remove, unless the server keeps the list back.
Rust, Swift, Kotlin and TypeScript (harness build)
expose the same calls, and the cross-language harness runs "a phone adds a
computer" for every phone head and computer head: a friend's code refused,
one wrong entry then the right one with a space, the computer added, the
phone's checks on the computer, a message from the computer to a friend,
checking and adding refused on the computer as `needsPhone`, and the
computer ready again from its kept state. The journey copy is in the calls'
documentation.

Built (increment 10, sending to both devices and the lapse): with checked
contacts, an app's message goes to every device the person's list names
and that is signed in at the sender's clock, under one id, each copy kept
and confirmed on its own. Device numbers come from a new directory request
that answers only for devices the stored list names, fetched once per list
version; each copy's session is checked against the list, so the
directory's answer is not trusted. A contact stops sending to a computer,
and drops what it sends, 14 days after the list it took, counted from the
earlier of the list's date and the moment it took it. A computer tells the
person at 12 days ("Open the app on your phone to stay signed in here.")
and at 13 refuses to send ("This computer is signed out. Open the app on
your phone to sign it back in."), as `needsPhone`. A contact whose new list
names a computer its last one did not gets the `computerAdded` alert ("Sam
added a computer. Not Sam? Tell Sam."); a renewal raises none. Tests over
the in-process server: both devices receive and both receipts return; the
lapse to the minute, with the phone unaffected; a list dated 100 days ahead
lapses 14 days after it was taken; the computer's 12 and 13 days. A
removal the server hides is the same case as a list no newer one replaces,
which is what the lapse test runs. Mutants: six of six caught with a
passing control, among them `<` made `<=` at the lapse and the clamp to
the moment of taking removed. Every head exposes the computer's state, and
the cross-language harness runs "a message reaches the phone and the
computer" for every phone head and computer head: the friend told of the
computer, both devices receiving, the friend's lapse at 14 days with the
phone unaffected, and the computer's 12 and 13 days, its send then refused
as `needsPhone`; the clocks move with `advanceClock`, a harness-only call.
Built (increment 11, renewal and removal, engine and server): a week
after its list's date the phone asks "Stay signed in on [name]? Last used
[day]."; keeping the computer signs the same list again at the next
version, dated now (to the day, decision 0172), and removing it signs the next list without it. A
contact counts a renewal from the moment it takes the list, from the
phone's or the computer's next message, or by fetching the list when a
computer it holds has lapsed (at most once an hour, with no alert). A
contact stops talking with a removed computer as soon as it takes the
list. A computer asks the directory at most once a minute whether a newer
list under its account key still names it; if not, it signs out ("This
computer was signed out by your phone."). Signing out, there or by the
person on the computer, replaces the saved state with an empty marker
that a later sign-in reads as nothing saved, so the computer starts as a
new device. The relay counts a computer as listed only for 14 days after
its list's date by its own clock, and a removed computer is unlisted at
once, under the increment 9 rule; this is defence in depth, and a server
that stops relaying for a computer changes nothing a contact holds (P8).
Tests over the in-process server cover each of these, the card to the
minute, and a removed computer's fresh start through the facade. Mutants:
nine of nine caught with passing controls; one (signing out on any newer
list) was caught only after a check that a renewal leaves the computer
signed in was added. Every head exposes the calls (hidden until the
switch-over release), and the cross-language harness runs "the phone keeps
its computer signed in, then removes it" for every phone head and computer
head: the card after a week, the friend reaching the computer 20 days
after the link, removal refused twice and renewal refused with no
computer, the friend reaching only the phone after the removal, the
computer reporting `removed` and its send refused as `needsPhone`, and
sign-out refused on a phone. "Last used [day]" is not built: the
phone has no record of when its computer was last used.
Built (increment 12, moving to a new phone with the old phone and the
words): on the new phone the person types the username and the 13 words.
The words alone name the account (decided below), and the server binds
the new phone, with no password, only to a signature by the card the
stored list holds, over the tenant, the account, a challenge and the new
identity; anything else binds nothing and answers as a bad session. The
new phone shows a phone code. The old phone takes it only at "Move to a
new phone", and "Add a computer" refuses it, as "Move to a new phone"
refuses a computer's. The link between the phones gives both one key, and
the old phone holds it only once its person has typed the six numbers;
everything that moves between them is sealed under it, so the server can
neither read nor change it. The new phone signs the next list under a new
account key (one face or finger), with itself as the only phone and the
computer kept, and has the card sign the handover. The old phone checks
that list against its own (one version on, a new key, the same card, the
same computer, the new phone named), checks the card's signature, then
signs the handover with the old account key (one face or finger) and
sends its records. The new phone publishes the handover, which the server
stores only with both signatures, and takes the records. It saves the new
list and the records before it publishes: an app that stops in between
signs in again as the account, or is refused and starts the move again.
Starting again replaces what was saved, so an app tries the saved phone
first, and `move_to_this_phone` does too: it replaces nothing while the
server cannot be reached, or when the saved phone signs in. An app ends the
earlier try before it starts another (`PhoneMove.stop`), so a publication
that hung on a dead network cannot go through later. A refusal is
only the server's word. One that comes once costs a delay; a server that
goes on refusing until the person starts again can still cost the friends
saved here, as it can by any other refusal to serve the account. The saved
records of a move that was never done stay on the new phone, sealed under
its own store, until that phone starts again or the app is removed. Friends
take the
handover from the new phone's messages and the computer follows it, each
only if the keys it holds signed it. The old phone wipes itself once it
sees, from the stored list and by its own keys, that the account has
moved; a server that delays publication delays the wipe, never the other
way round. A phone the list names signs in again with no password, as
the device it is bound as.
Tests over the in-process server cover the whole move with a friend and
a computer, words that are wrong or another account's, a proposal the
card did not sign or that drops the computer (refused, nothing moved), a
forged handover the computer ignores, and the move and restart through
the app surface. Mutants: fifteen of fifteen caught with passing controls
across the device list, server and client, three of them only after a
case was added (a listed computer coming back as a phone, an account id
not taken from the stored list, and the old phone shutting down). The
cross-language harness runs "the old phone and the words move the account
to a new phone" for every pair of heads.
Built (increment 13, moving to a new phone with the words alone, the old
phone lost): on the new phone the person types the username and the 13
words; the phone is bound by the card as in increment 12, signs a first
list (version 1, itself the only phone, the same card) under a new account
key (one face or finger), and has the card sign the `Recover` naming the
account key the server holds. The server stores it only if the stored
card signed it, and from then on lists only the new phone. Nothing is
copied, so the new phone starts with nobody checked ("Your friends will
scan your code again next time you meet."). A friend whose send the relay
refuses at every device fetches the list, at most once a minute, and
replays it: a recovery its held card signed holds the person, with the
`newPhone` alert ("Sam has a new phone. Scan codes with Sam next time
you're together, or on a video call.") and `held` on that person in the
contact list. While held, what the app sends is kept under the id it was
given, in the sealed state and on that device only, up to 32 per person,
and goes in order once a person checks them again. The old phone finds the
recovery in the stored record by its own keys and wipes itself, as after a
handover ("This phone isn't your account any more."); the computer finds
it the same way and signs out ("This computer was signed out by your
phone."). A check drops the device numbers kept for the person, since a
recovered list can be at the same version under a new key.
Tests over the in-process server cover the whole recovery with a friend
and a computer, a recovery the card did not sign (refused, nothing held,
the old phone kept), what waits surviving a restart, a friend who checks
the new phone before writing, the card taking the account back after
someone else used it, the saved form of what waits, and the recovery
through the app surface. Mutants: fifteen of fifteen caught with passing
controls, in the client, two of them only after a case was added (a
friend who checks the new phone before writing again, and an empty list
of kept messages in the saved form). The
cross-language harness runs "the words alone move the account to a new
phone; the friend holds until they check again" for every pair of heads.

Built (increment 14, a new words card): on the phone, in Settings, "Make
a new secret words card". The person types the old words; only the card
the list names is taken ("You can make a new secret words card only with
the old one." when it is lost). The phone shows 13 new words, which are
typed back; it then signs the next list, with the new card's
key and nothing else changed, by the account key (one face or finger), and
the old card signs that list under `rotate`. The server stores it only
with the old card's signature, and a friend or the computer takes it only
then, by the card it holds. A list a friend's message carries has no
rotation signature, so the friend fetches the record, which holds the
rotation in its log; a friend that missed it, and then sees the account
recovered or moved with the new card, replays both steps from the record.
The computer takes a new card only from the record, never from its
phone's records. A new card makes a new seed, so the words no longer make
the account id: the new phone is bound by the card's key (the server
checks it against the list the username's account holds), fetches its
own list by that key, which the server answers only to a device bound
under that user, and takes the account id from it. A computer, another
account key, other words and the same card again are refused, and nothing
changes. Tests over the in-process server cover the new card reaching the
server, a friend and the computer; the old words then binding nothing and
the new ones recovering; refusals (other words, another account key, the
computer, a change the old card did not sign); a friend who missed the
change following a recovery made with the new card; records that try to
change the computer's card; the fetch by the card's key only for the
user's own devices; and the new card through the app surface. Mutants:
fifteen with passing controls before and after across client,
transport and server; twelve caught, one survivor removed as a redundant
check (a lost answer's list needing a newer version, which its new card
already implies), and two not reachable here because they need a server
that lies: the computer taking a new card through the contact rules
rather than as the record shows it, and the new phone checking that the
list it fetched names its card. Both checks stay. The cross-language harness runs "a new words card needs the old
one; afterwards only the new words move the account" for every pair of
heads.

Built (increment 14b, the words backup after sign-up; owner decision, 16
Dec): sign-up shows no words. The phone makes the card as before and its
first list names the card's key, so the server and every friend see a
card from the start; the card's 16-byte seed stays in the phone's saved
state, inside the encrypted part, and never in the records the computer
gets. The app offers "Back up now" from the first screen, and from the
first checked friend shows "Back up your account" until it is done.
Backing up shows the 13 words only after the account key signs a fresh
challenge (one face or finger; the `show-words` label, checked on the
phone and thrown away), has them typed back, and then the phone forgets
the seed and saves. Until then adding a computer, moving to a new phone
and a new card are refused: each needs the words written down. Resuming
a sign-up the app left part way now always finishes it (a list never
signed is signed then, with a new card), so the separate step of new
words on resume is gone. Tests over the in-process server cover the
states (ready, due from the first friend, backed up), refusals (another
key, wrong or short words, a computer or a new card before the backup,
showing the words again), the seed's round trip in the saved form and
its absence from the computer's records, a sign-up stopped at each save
and a cancelled face or finger, each finished by resuming. Mutants:
fifteen with passing controls before and after; twelve caught at once,
one more (the engine's own refusal of a new card before the backup)
after an engine-level test was added, one survivor removed as redundant
(a refused sign-up dropping the words, which go with the rules anyway),
and one not reachable without a damaged saved state (the kept words
checked against the card the list names), which stays. The cross-language harness runs "sign-up shows no words; from
the first friend the backup is due, and nothing waits on it after" for
every pair of heads.

Built (increment 15, the password from the phone): the password guards
a computer's sign-in and nothing else, and for an account with a list
only its phone sets it. To change it the phone sends the current password
and the account key's signature (one face or finger); for a forgotten one
it sends the 13 words' card signature with the account key's, and no
password. Both sign, under the `password` label, the list's deployment,
account and user, the server's challenge for that connection and SHA-256
of the challenge then the new password, so a signature is good for one
password on one connection. The request goes over the provisioning
service, which already gives each connection a challenge and holds the
lists: the server sets the password only for the phone the stored list
names, bound under its own number, proving its identity key, with both
signatures checked against the keys that list names. A wrong current
password counts against the sign-in throttle; a reset needs no current
one. Either ends every session the user holds, and signs the computer out
(amended 26 Dec, below). The account service's
password-only change (0169) stays for accounts with no list; for one
with a list it answers "needs the phone" once the password is checked,
so the answer tells nobody without the password that there is a list.
A reset waits for the words backup (14b). No gateway route sets a
password: a test fixes the gateway's six routes, so a new one is read
against this rule before the list moves; it is a tripwire on the source,
not a proof. In the app: change is Settings, "Change password", the
current and new password, one face or finger (3 steps, 1 glance);
forgotten is "Forgot password?", the 13 words and the new password, one
face or finger (3 steps and 13 words, 1 glance). Tests over real sockets
cover the server's refusals (another account key, the card in its place,
a signature for another password, user or challenge, the computer the
list names, the phone under another number, a user with no list, another
tenant, a reset by one key alone or another card, a wrong possession
proof), a wrong current password, a weak new one, the throttle shared
with sign-in, sessions ended by a change and by a reset, and the
account service's answer; through the app surface, refusals before the
backup, by another key, with another account's or 12 words, and on the
computer. Mutants: twenty-one with passing controls before and after, across the
device lists, transport, accounts, server and client; seventeen caught at
once, two more after tests were added (a password-only change for a list
not counting wrong passwords against the throttle, and the phone not
checking that its chip signed as the list's key says), and two kept
though no test sees them: hashing the challenge with the new password,
which salts the hash so a signed message that leaks cannot be looked up
in a table made in advance, and the phone keeping the new password for
signing itself in again, the same untested path as 0169's change. The cross-language harness runs "only the phone
sets the password, with its key and the current one or the words" for
every pair of heads.

Built (increment 16, the wake push; amends decision 0017): when a message
is queued for the phone and it has no connection, the server asks Apple's
or Google's push service to wake the app, which then connects and polls as
before. The wake carries nothing: every one is the same bytes apart from
the token (and, for Apple, the expiry time and the provider token in the
headers), with no sender, count, conversation or time; Apple's is a
background push, Google's a data message with one constant key, both with
a constant collapse id and a 24-hour expiry. At most one wake is
outstanding per phone: cleared when it connects, with one more after 15
minutes. One that Apple or Google did not take is tried once more after 30
seconds, unless the phone connected meanwhile, and if that fails too the
next message tries again. The phone gives its token over its own relay
connection (`set_push`, "me.setPush"), again on each reconnect and at each start; the
server takes it only from the device the account's list names as the
phone, only in the form its platform gives, and only if it has a push
service for that platform. It drops the token when the phone turns push
off, when another device gives the same token, when the list no longer
names the device as the phone, when Apple or Google say it is no longer
valid, and after 60 days unrefreshed. Tokens are kept in the server's
snapshot, so a phone is still woken after a deploy. A client's shutdown
now closes its relay connection, in every head: before, a stopped client
whose object stayed alive still counted as connected, so it would never
have been woken. The server signs
Apple's provider token (ES256) and Google's OAuth assertion (RS256) with
`ring`, and sends over HTTP/2. Its operator sets the services by
environment (`TACENTA_APNS_*`, `TACENTA_FCM_SERVICE_ACCOUNT`); with none,
tokens are refused and nothing is woken. What Apple and Google learn is in
the threat model: when the phone is woken, and that the app is on a device
tied to a platform account. In the app, as designed: on by default; Settings has one line, "Apple [or Google] can tell when you get
messages, but not who from or what they say", and a switch to turn it off
with a screen that says messages then arrive only while the app is open.
Tests over real sockets cover the token's refusals (the computer, a user
with no list, a token not of the platform's form, a platform with no
service), one wake per phone until it connects or 15 minutes pass, the
same bytes for every wake with no name or text in it, no wake while
the phone is connected or for a message the relay refuses, off, a token taken
by another phone, the list naming the device as a computer, 60 days, a
token Apple or Google call gone, and tokens kept across a restart, with
a corrupt token snapshot stopping startup; the
APNs and FCM senders against a local HTTP/2 service that checks each
signature with the public key and answers gone, refused or busy; and,
through the app surface, the token given again after the server lost it.
Mutants: thirty-one with passing controls before and after, across the
relay, transport, server, push senders and client; twenty-nine caught at
once, and two more after tests were added (a refused message still waking
the phone, and a corrupt token snapshot not stopping startup).
Not built: waking a sender whose held messages a freshness answer
releases (design section 16), and the fallback alert push if iOS throttles
background pushes too much. Not measured: how iOS and Android deliver and
throttle these wakes on real phones (measurement 6). The cross-language harness runs "a closed phone is woken, and the
wake says nothing" for every pair of heads.

Built (increment 17, every head): the final surface of 26 calls, listed;
accounts with no phone built only for tests; the Node package a computer
only; conformance on the heads' test builds. Not yet built: the CLI's
"scan with your phone" journeys and the reference phone app, which the
release waits for. Nothing reaches users until the switch-over release,
which also wipes existing accounts.

## Decided while planning (13 Dec)

- Device numbers stay for addressing, assigned by the server and never
  reused. They carry no authority: the listed identity key does.
- The signed list travels outside the encrypted message, so a contact can
  accept a new computer's first message.
- Delivery and receipts (0156) are exactly once to each device.
- A user's sent messages appear on their other device, sent only over the
  user's own phone-computer session. Found missing on a real phone on 26
  Dec, and built then ("copies of sent messages", below).
- The directory's key rotation and recovery (0024, 0025) are refused for an
  account with a list; a phone's identity key changes only by a new list.
- A computer links only once its saved state is sealed under a key in its
  security chip; there is no weaker computer.
- Older server binaries cannot read the new directory data, and older
  clients the new saved state; each deploy keeps a backup first.

## Decided while building (16 Dec)

- **The words name their account.** A new account's id is made from the
  words' seed, so the 13 words alone are enough on a new phone. A server
  that answers "which account is this username?" was the other way; it
  would let anyone in a tenant fetch anyone's device list, which the high-
  risk threat model rules out. No released account is affected: multi-
  device has not shipped.
- **A phone needs no password to come back.** The password guards signing
  in on a computer. A phone the stored list names signs in again
  by its own device key, only as the device it is bound as. It cannot take
  a new number, and a listed computer cannot come back this way.

## Decided while building (16 Dec, increment 13)

- **A friend learns of a recovery when its send is refused.** An honest
  server lists only the new phone, so the relay refuses a send to every
  old device; the friend then fetches the list. No polling: the design's
  R3 already accepts that a server can delay the hold.
- **What is typed during a hold waits on the sender's device.** It is
  kept in the sealed state, never on the server, and goes after the
  check under the id the app already has. Messages that went to the lost
  phone before the hold are not sent again: they may have been read there.
- **The old phone wipes on a recovery as on a handover.** Only the card
  the phone holds can sign one, and the server already relays nothing to
  that phone.

## Decided while building (16 Dec, increment 14)

- **The words name the card, not the account.** Increment 12 made the
  first card's account id from its seed; a new card has a new seed, and
  the id cannot change, as every friend holds it. So binding by the words
  signs over the card's own key, which the server finds in the list the
  username's account holds, and the new phone learns the account id from
  that list. The 13 words alone are still all a new phone needs. A server
  that tells anyone the account id of a username was the other way; the
  fetch by the card's key is answered only to a device bound under that
  user, which only the card or the password could have bound.
- **The computer takes a new card only from the record.** The phone's
  records carry its list, but the computer cannot check a card change
  there; the record's log has the old card's signature.

## Decided while building (16 Dec, increment 14b)

- **No words at sign-up** (owner, 16 Dec): typing 13 words is too much
  for an account with nothing to lose. The card is still made at sign-up
  and named in the first list, rather than left out until the backup:
  leaving it out would change the list, the model and every friend's rules
  for nothing.
- **Showing the words takes the account key.** The seed is sealed like the
  rest of the saved state, so a copy of the file alone gives nothing;
  someone holding the unlocked phone still needs the face or finger to
  read the words in the app.
- **The backup is due from the first checked friend**, the first moment
  the account has something to lose.

## Decided while building (16 Dec, increment 15)

- **The phone's request goes to the provisioning service**, not the
  account service: it already issues a challenge per connection and can
  see the stored lists, so the account service stays free of signatures.
- **A new password signs the computer out, with one signature** (26 Dec).
  An added computer works with its own key on the phone's signed list, so a
  new password alone left it signed in; the apps said that it signed out, and
  a phone test showed that it did not. Now, where the list names a computer,
  the request carries the next list without it, and the server refuses a
  request that does not. The account key signs that list and nothing else, so
  there is one face or finger. The phone's identity key signs the password
  message in its place, under its own label, which it never signs as a
  challenge, so nobody can obtain that signature by choosing one. The server
  checks everything, stores the password, then the list. A refusal changes
  nothing. A failure between the two leaves the password new and the computer
  listed; the phone sees that and says that it could not finish. Friends learn
  of the removal from the signed list, not from the server.

  Given up, only where there is a computer: the account key no longer signs
  the password's hash. Someone who holds the phone's identity key and the
  current password, or the card, and takes a request the person approved
  could put another password in it. Also, what the person approved is a
  signed list, so after a refused request (a mistyped password) it stays good
  until a newer list is stored, and a dishonest server could still store it:
  the computer is then signed out, as the person asked. None of this adds a
  device, and a password alone never does.
- **A change still asks for the current password.** The account key
  alone would let someone holding the unlocked phone, who passes its face
  or finger, lock the owner out of their computers. Setting it without
  the current one needs the written card as well.
- **A reset waits for the backup.** Before it the phone holds the card's
  seed, so the phone alone would set the password, which the rule "the
  words alone or the phone alone cannot" forbids.

## Decided while building (16 Dec, increment 16)

- **One request, `SetPush`, carries the token or none**, in place of the
  design's separate register and delete requests: the same effect with one
  tag in the relay protocol. The relay core refuses it; the transport
  answers it, so the relay holds no tokens and stays blind.
  It takes one only over the device's newest connection: one that the
  network held back on an older connection, and that arrives after alerts
  were turned off over the newer, ends the older connection instead.
- **The list is checked again at each wake**, not only when the token is
  given: a phone the list no longer names as the phone loses its token at
  the next message, so removal, a move and a reset need no hook of their
  own.
- **A token wakes one device.** If another phone gives a token the server
  holds, the first loses it, so a phone handed on or an app installed again
  under another account is not woken for the old one.
- **Tokens persist in the snapshot**, not the journal: a crash loses those
  given since the last snapshot, and the phone gives its token again on
  each reconnect, so a phone that reconnects after the crash is covered.
  One that stays offline through it is not woken until the app is opened.
- **`ring`, not the `rsa` crate**, signs Google's RS256 assertion, so the
  server takes on no RSA code with a known timing advisory; the HTTP/2
  client is `reqwest`, which adds `h2` to the server's dependencies.

## Decided while building (16 Dec, increment 17: the final surface)

- **26 calls, listed in `sdk/surface.json` on every head** (with
  `Messages.next`, the stream's own call, 27 rows). Tenant:
  `connect`, `sign_up`, `resume_sign_up`, `sign_in`, `sign_in_computer`,
  `move_to_this_phone`, `recover_on_this_phone`. Client: `address`, `send`,
  `messages`, `shutdown`, `alerts`, `acknowledge_alert`, `set_push`.
  Contacts: `check`, `check_by_call`, `list`. Devices: `profile`, `add`,
  `move_to`, `keep_signed_in`, `remove`, `sign_out`, `back_up`,
  `change_password`, `new_words`. The phone's calls were renamed to the
  plain names (`sign_up_phone` to `sign_up`, `resume_phone` to
  `resume_sign_up`, `sign_in_phone` to `sign_in`), which needed the
  password calls gone first.
- **Two merges, where they are pure composition.** `devices.profile()` is
  one read of what the Devices screen shows (the computer, its state,
  whether renewal is due, the backup, push, and whether the account moved
  away). `devices.change_password(key, with, new)` takes the current
  password or the 13 words. Calls whose merge would weaken a check stay
  apart: `add` and `move_to` each refuse the other's code, so a person who
  means to add a computer cannot hand the account to a stranger's phone.
- **Accounts with no phone leave the app surface of every head, by gating,
  not deletion.** `Tenant.sign_up` and `sign_in` with a password,
  `Client.find` and `Client.change_password` with a password are built
  only for tests (`test-signer` in Rust, `harness` in the FFI and wasm), as
  `sign_up_without_phone`, `sign_in_without_phone`, `find` and
  `change_password`. They stay because the server and session tests, the
  backup drill and the conformance conversation need two users without
  phones.
- **The Node package is a computer only.** It has `sign_in_computer` and
  the link, `alerts`, `contacts().list()` and `devices().profile()` and
  `sign_out()`. It has no phone call and no `set_push`: a Node app has no
  security chip, and an account key held in memory would be a weaker
  per-platform variant. `test/shipped.test.mjs` checks the published module
  lacks each phone call and each call without a phone, and has the
  computer's.
- **Conformance runs the heads' test builds.** The conversation's two users
  have no phone, so the TypeScript, Swift and Kotlin heads run it on the
  harness build from the tag; the published TypeScript module is still
  built and checked first. The Rust head still runs the published CLI's
  `try`.

**Threat model.** Removing accounts with no phone from the app surface is a
product change, not a security fix. What protects a person is their own
checks, not the other side's hardware: a phone account sends only to people
it checked (a send to anyone else is refused with `notChecked`) and drops
unread a message from a key no checked list names. So any account reaches a
phone account only once that account's person has checked it, by scanning
its code or by numbers read aloud, whatever the server does. A peer cannot
tell a security chip from a key held in software: `AccountSigner` is a
public trait, and the engine-level `TenantHandle` still signs up with a
password in the default Rust build (the CLI and the echo bot use it). The
server still accepts a sign-up with a password alone. Nothing in the
journeys changed; no prompt was added or removed.

**Found by the increment's adversarial read, and fixed.** A device waiting
to be linked (a computer, or a new phone taking the account over) read any
message the server delivered, because the checking rules came on only once
the link finished; the server's rule that only the phone may reach it was
the only guard. The rules now come on when the link starts, so the device
reads nothing but link messages, which are taken before any decryption.
`link_computer.rs` has the test: the server's rule does not cover an
account with no list, so another user's message reaches the waiting
computer there, and is dropped unread. It failed before the fix.

**Not yet done in this increment.** "A computer links only once its saved state is sealed" (above) is not
enforced: `sign_in_computer` takes no `keep` too, as the tests do. The
surface checks read source text, so removing a feature gate from a call
listed under `unlisted` passes them; the generated-bindings check looks
one way only; the shipped-module test runs at a release tag, not on every
push. The CLI's `try` and `chat` and the echo
bot still sign up with a password through the engine-level handle
(`TenantHandle`, kept and hidden); the CLI moves to "scan with your phone"
with the reference app (step A3), and bots end under G6. Conformance does
not yet run the computer's sign-in against the deployed server, which needs
a phone side in the run. `send` took a device address until 26 December;
now it takes the person ("copies of sent messages", below).

## Decided while building (25 Dec: the app in the background)

- **An app in the background pauses its client; it does not end it.** The
  reference apps shut the client down so that the server saw the phone as
  gone and woke it by push, and signed in again on return. But a check, a
  backup, a new words card and a link belong to the client that began them,
  and a link's keys are only in its memory. On a real phone the screen went
  dark between scanning a friend's code and "We're together", and the step
  could not be finished. `Client.pause()` closes the connection to the
  server and keeps the client: `messages` waits quietly, a message for
  which `send` returned is kept, and nothing connects until `resume()`. The first
  message to a friend after the app starts, or to a device they just added,
  may need the server: that send may fail, and then nothing is kept. Two rows more on the surface
  (28 calls, 29 rows with `Messages.next`); none on Node, which no push
  wakes.
- **Not chosen: staying connected while a step is open, up to a time
  limit.** An idle connection keeps the phone present for the server: it has
  no ping of its own, only the system's keepalive, which starts after a
  minute and which the system of a frozen app still answers. So the phone
  would get no push meanwhile, and both apps would have to track which
  screens have a step open. (Since 2.1.0 a reader that waits asks the relay
  every 30 seconds, so that a connection the network forgot is noticed. A
  frozen app asks nothing, so this reason stands.)
- **Not chosen: making the steps again on a new client.** It does not cover
  a link, whose state is only in memory.
- **A pause does not wait for a dead network.** Whether the client is on
  the network is a switch outside the lock its calls take turns under, and
  every connection it makes is behind it. Paused, nothing connects and tries
  to connect stop at once; a request under way, or made while paused on a
  connection still open, has 5 seconds, and then its connection is dropped.
  Otherwise a phone in a lift would hold the pause
  for minutes, and iOS closes an app that is not done after about 30
  seconds, and the step with it. One connection may take 10 seconds to
  make, and the wait between tries (about 1, 2, 4 and 8 seconds) holds up
  no other call.
- **The Android app has one activity, made once** (`singleTask`, and it
  handles every change of the phone's settings itself), since a step is in
  its screens: a tapped notification or a turned phone would otherwise make
  another without it.
- **What still ends a step**: the system or the person closing the app,
  after which it opens at its first screen and the step is begun again
  (nothing was changed), a link's own ten minutes, and the account moving
  away, which shows the start screen.
- **Residual.** The client's keys stay in the app's memory in the
  background, where before they were dropped unless a step was open. The
  phone can already open the saved state without the person, for a push wake.
  Screens with the secret words are blank in the list of open apps.
- **Residual.** A message that reaches the server in the moment before the
  connection closes gets no push: it waits for the next one, or for the app
  to be opened. Stopping the client had the same gap. A request on a network
  that swallows packets still holds up the client's other calls while the
  app is on screen, but no longer until the system gives the connection up:
  after 20 seconds in which nothing moved, and longer for a long message, the
  client takes the connection to the relay for dropped and makes a new one
  (`SILENCE_LIMIT` in `crates/tacenta-client/src/dial.rs`).

## Decided while building (26 Dec: copies of sent messages)

What a person sends from one of their two devices appears on the other, in
the same chat, under the id `send` returned.

- **The engine makes the copy, and no app does.** It is a fourth frame inside
  the encryption (decision 0156): a number, the message's id, the friend's
  account name and the content. It goes only over the session between the
  two devices, to the key this device's own stored list names. The server
  has no say in which key that is.
- **One save holds all of it.** The message is encrypted for every device of
  the friend, and the copy for the person's own, before any of them goes.
  They are kept at one point and saved once, so an app that stops in the
  middle sends to all of them or to none. A message that waited for a held
  friend leaves the waiting ones at the same point. If the server refuses
  every device of the friend, the copy is taken back.
- **It never holds up a message.** Copies wait in their own queue (256
  copies, 4 MiB), apart from the outbox. A poll sends at most 16, after what
  arrived is handed over and after the friends' records, since the computer
  must know who the friends are. Closing the connection sends what waits
  first, for at most two seconds. A copy that cannot be made is skipped, and
  the send still works.
- **A copy leaves the queue when the server takes it.** Waiting for a
  receipt would fill the queue for a computer that is only switched off,
  whose messages the server holds. While the server has no room the same
  bytes wait, in order.
- **A copy with no session waits for one.** The next poll opens a session,
  encrypts what waits, saves it, and the poll after sends it.
- **A missing copy is noticed.** Copies are numbered from 1, a skipped one
  too, in a run with a random id. A new run starts when a computer is linked
  and when this device drops its sessions, so copies lost with the sessions
  show: the first number of a run is above 1. Each gap is told as
  `Unreadable` from the person's own account, and the apps say "Some
  messages you sent from your computer may be missing here." They say "may",
  because the phone's records and receipts come over the same session: when
  one of those does not open, no message is missing. The highest number
  is kept by the other device's key, not by its device number, because the
  server gives the numbers.
- **What the receiver takes.** Only a copy from the other device on its own
  list, and only for a friend checked on this device. So a friend cannot put
  words in a person's mouth, and a stolen computer cannot make up a chat with
  a stranger.
- **A broken session is opened again**, at most once an hour, when what the
  other device sends does not open, and when this device had to drop its
  sessions. The new session is owed: it stands in the queue of copies, is
  saved with it, and stays until the server takes it. It goes after the
  copies already encrypted on the old session and before the others. A
  device answers on the session it last read, so a copy from the old one
  that came later would bring the old one back. No copy is made on the old
  session once a new one is owed. The old session is kept, and saved, until
  the new one is open: one broken message does not prove it broken, and what
  the other device already sent on it must still open after a restart. The
  hour starts when the server takes the
  new session. So a lost poll, connection or process does not lose it. Only
  a message from the address of the other device on the list counts, so
  junk from another number does not use up the hour. The phone then sends
  its records again.
  Without this a computer started from an old state would show nothing the
  phone sends.
- **A computer looks at its list in every poll**, at most once a minute, so
  one that was removed stops also when its app never asks for the profile.
- **The directory is asked in one place** (`directory.rs`), with one limit:
  ten seconds for each question, with making the connection. A connection is
  kept only while every question on it was answered. After a question with no
  answer, or a call the app dropped, the next question makes a new one, so a
  late answer is never taken for another question's. A connection with
  nothing asked for 90 seconds (30 up to 2.0.1) is not used again: the server ends one after
  five minutes, and the next question would fail for nothing. No other code
  limits
  the time or connects again to the directory by itself.
- **Messages that were read are handed over first.** Only the look at this
  device's own list comes before it, with its ten seconds. All else that
  needs the network (keys to publish, friends' newer lists, messages kept
  for a friend, records, copies) waits for the next poll that reads nothing,
  which the client asks for at once. So while messages come without a pause,
  that work waits.
- **"Could not ask" is not "somebody else".** When the directory does not
  say where a friend's devices are, a send goes by the sessions held with the
  keys on their list. If those do not cover every device it fails as a network
  error, and gives no warning about who the friend is. A friend who moved to
  a new phone is sent to there, once their list says so.
- **A copy that waits goes soon after the other device is heard from.** The
  wait grows while nothing can be sent, and starts again from the beginning
  with anything that comes from that device.
- **Nobody writes to themselves.** `send` refuses the person's own name: the
  other device would show it as something a friend wrote. An older version on
  the computer may still send one. The apps open no chat for it and show the
  line above instead.
- **An app reads from the start.** The friends the phone checked reach the
  computer while `messages` is read. A program that sends first, and stops
  when `send` says `notChecked`, never gets them. The examples read first.
- **The computer's copies do not wake the phone.** They would show no
  alert, would use up the wakes that friends' messages need, and would tell
  Apple or Google when the person types.
- **The surface names people** (decided 26 Dec). `send` takes `bob` or `acme/bob`, and refuses a device's
  address. The people in every item are named the same way. The new item is
  `Sent { to, content, id }`. A device is named only by `address` and in the
  profile.
- **Not chosen: holding copies back after a removal that failed.** The person
  is already told that it failed, and until friends take a new list their
  messages reach that computer too. Holding back only the person's own
  copies protects little for a second mechanism.
- **Not chosen: copies in the outbox.** They would take room from messages,
  and a computer's receipt would look like a friend's.

**Residuals.**

- *A removal that failed, or whose answer was lost.* The computer still gets
  copies, as it gets friends' messages. The same holds for a phone put back
  to a state from before a removal, while the server hides the newer list.
- *A lost phone, and a server that hides the recovery.* The computer goes on
  copying to it for up to 13 days after the date of the list it holds. Sign
  the computer out as well. An old saved state on a computer can name an old
  phone within the same 13 days.
- *Withheld copies.* A gap shows only when a later copy arrives. A server
  that drops every copy, or the last ones, or the last ones before a new
  run, is not noticed.
- *A stolen computer* reads what the phone sends, and can put false "sent by
  me" lines in chats with checked friends, until it is removed or lapses.
- *Nothing old is copied.* Not what was sent before linking or during a
  lapse; and a removed computer's last copies are lost. Past 256 messages
  or 4 MiB waiting, and for the very largest messages, no copy is made. The
  other device says that some may be missing.
- *About 1,000 refused sends in a row.* Each send makes its copy first, and a
  copy taken back has used up a key. The other device can skip about 1,000
  of them. Past that it cannot read the next copy, says that some may be
  missing, and a new session puts it right. The session with the friend has
  the same limit.
- *The first message from a new friend.* A friend who has not yet taken the
  list with the computer sends to the phone alone, so it shows only there.
- *A closed phone* shows what was typed on the computer when it is next
  opened, or when a friend's message wakes it.
- *Forced new sessions.* A server can make the two devices open one an hour,
  and one more at each start of the app. The core keeps four older sessions,
  so copies from before those cannot be read.
- *A directory that does not answer slows a poll.* A poll with nothing to
  hand over asks its questions one after another, each with ten seconds, and
  holds the client meanwhile. So a message that comes just then, or a send,
  can wait several times ten seconds, and a message kept for a friend makes
  each such poll ask again. Nothing is lost.
- *A lost copy may be told twice*: when it does not open, and when the next
  number shows the gap.
- *A copy shows when it arrived*, and never "delivered".
- *An older build* refuses a saved state that holds the new section.

What the server learns is in the threat model.

**Tests.** `tests/sent_copies.rs` runs 52 tests against the real server
through a relay in the middle that refuses, drops, cuts, stays silent and
makes up messages. `tests/dropped_calls.rs` drops sign-up, linking, a send,
a poll and a move at every step and makes each call again, and has a
directory that stops at each question in turn. `delivery.rs`,
`contact_rules.rs` and `directory.rs` have unit tests, and `tests/push.rs`
the wake. 44 mutants were run beside passing controls and
all were caught, 29 more after the first review, and 14 after the last. The
cross-language harness has every ordered pair of heads as one person's phone and computer: what
each sends shows on the other once, in order and under the same id, and the
friend has it once. It passed for all sixteen pairs over the WebSocket, and
over TCP for the nine without TypeScript, also with the server restarted and
killed. Encryption that fails is not tested, because no test can make it
fail; it takes the same path as a full queue. The apps' models are tested;
the new lines have not been seen on a real phone.

## What would reopen this

A second implementation that needs interoperable lists (then a specification
page first); a choice of devices of equal power; or measurements
showing the 14-day renewal or the phone bar fails real users.
