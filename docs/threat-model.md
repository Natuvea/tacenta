# Threat model

What Tacenta defends, against whom, and, as important, what it does **not**
defend. Written to be falsifiable: each guarantee names the mechanism behind it
and the assumption it rests on, so a reviewer can check the claim rather than
take it on faith. Paired with [the verification TCB](verification-tcb.md) (what
the proofs assume) and [claims.md](claims.md) (proven vs tested vs assumed).

## System in one paragraph

Clients encrypt end to end with an owned, clean-room implementation of the
Signal protocol designs (X3DH/PQXDH key agreement, Double Ratchet, ML-KEM-1024
post-quantum), provided by the pinned tacenta-core dependency; libsignal was
removed from the product entirely on 2026-08-04 (decision 0075). The server
never holds a decryption
key. The server is five cryptographically-blind services: a **directory**
(public identity keys + prekey bundles), a **relay** (routes opaque ciphertext,
store-and-forward), an **account** service (user signup and sign-in),
**provisioning** (binds a signed-in user's device identity into the directory
under its handle), and a **gateway** (the public control plane the website
talks to: tenant signup and API-key management, `tacenta-gateway`). Message *content* is protected by the E2EE regardless of the
server. The server's honesty matters for *metadata*, *availability* and
*first-contact key authenticity*: between users who have not checked each
other, a different key the server serves at a first contact goes unnoticed.
Checked contacts (§2, decision 0162) close this for phone users who have
checked each other. It
cannot make a device drop its existing conversations: a device starts new
ones on restore only on a record it signed itself (decision 0163, §2). A
dishonest server can withhold that record, and a restored older copy of a
device then goes undetected.

## Adversaries and what each gets

### 1. Network attacker (passive or active on the wire)

- **Content:** protected. Messages are end-to-end encrypted; the wire also runs
  over TLS (decision record 0023) as defence in depth. A passive attacker sees
  ciphertext and its metadata; an active attacker cannot forge a message (relay
  and directory operations are authenticated by an identity-key signature over a
  fresh per-connection challenge).
- **Metadata:** exposed; see "What the server sees". TLS hides it from a
  network observer but not from the server itself.
- **Availability:** an active attacker can drop or delay. Not defended (no
  anonymity/availability network is in scope). The relay's byte budgets bound
  the *memory held in queues* (`MAX_ENVELOPE_BYTES`, `MAX_QUEUE_BYTES`,
  `MAX_USER_BYTES`, and the whole-node `MAX_TOTAL_BYTES`), and nothing else. But
  they are **memory-bounding, not fairness-guaranteeing**: at the node ceiling
  refusal is global backpressure, so on an *open* self-service deployment a party
  who can register many recipient handles cheaply can still degrade availability
  for others up to that ceiling. Bounding *that* needs admission control (a
  registration cost) or per-principal relay fairness, neither of which the relay
  provides today; a public open-registration deployment must add one (tracked,
  backlog RA-1).

### 2. Honest-but-curious or malicious server

- **Cannot read message content.** The relay routes ciphertext it has no key
  for; forward secrecy (Double Ratchet) means compromising the server today does
  not decrypt yesterday's messages. **One exception, and it is not a small
  one:** if a peer's one-time prekeys are exhausted when a bundle is fetched,
  the resulting session's *initial* message has no forward secrecy against a
  later compromise of that peer's long-lived signed prekey. The one-time key
  is what makes the first message unrecoverable, and there is none. Decision
  record 0050 states this and declines to hide it behind an unqualified claim.
  Every message after the first ratchet step is unaffected.
- **Cannot recover passwords, API keys, or session tokens.** Passwords are
  argon2id hashes; API keys and session tokens are stored only as their SHA-256. The
  signup gateway throttles by the **rightmost** `x-forwarded-for` element, the
  one the nearest proxy appended; reading the leftmost let a caller choose its
  own throttle bucket per request, because Caddy appends rather than replaces. A
  sign-in flood against one tenant (200 failures a minute) is refused before the
  credential check runs, which **suspends the anti-enumeration dummy verify for
  the duration**: two correct defences otherwise compose into a memory lever,
  because every attempt costs 19 MiB and a caller cycling identifiers never
  trips the per-identifier ceiling. Enumeration resistance is traded for
  availability, and only while the flood lasts.
- **Can see metadata** and **can deny service** (see below).
- **First-contact key authenticity is the real limit.** The directory serves
  identity keys and prekey bundles. A malicious directory could serve an
  attacker's key on a peer's *first* contact (a classic trust-on-first-use MITM).
  Tacenta mitigates but does not eliminate this: the binding is trust-on-first-
  use, a message under a different identity key does not replace a session the
  client already holds, and an authorized key change goes through key-continuity
  rotation (0024). Closing the first-contact gap entirely requires
  **out-of-band verification** of keys between peers (the Signal-family safety
  number). Releases up to v1.15.1 do not offer it, so in them nothing lets a user
  detect a key the directory substituted.
- **Checked contacts (decision 0162).** The releases after v1.15.1 have them, for
  every account, since each one signs up on a phone. Contacts check each other's
  account key by scanning codes, or on a video call by six numbers both
  phones show, one person reading them aloud and the other typing them. After that a
  contact accepts only device lists signed by that key, or changed by the
  handover and recovery steps decision 0162 sets out. The server cannot
  substitute a key a checked contact accepts, though by withholding lists it
  can keep a contact on an older one (0162, R4). A message from a key no
  held list names is dropped before decryption touches any session key; it
  is not remembered, so the sender's resend is read once the person checks
  them back. Both must scan: each side sends only to people it has checked,
  and reads only from them. A code names its user and its server: a code
  for someone else is refused, naming whose it is, and so is one for
  another server. A check is only as good as the way the code arrived: a
  code photographed from someone's screen gives the real owner's list, and
  that owner must still scan back.
  A person can also block or forget someone they checked (decision 0176):
  then the same rule drops what they send, on the phone at once and on its
  computer when the phone's new list of friends reaches it. A server that
  keeps that list back can keep the computer talking to them until a later
  list arrives; it can't undo a block by giving the computer an older one.
  The server takes no part in a block, so it still sees that they send, and
  they may guess from the missing receipts.
  In a call check the phone whose name sorts first commits to a random
  number before seeing the other's, so a server in the middle, which must
  pick its own numbers for both sides, matches the six digits with a chance
  of one in a million per run, and a reveal that breaks its commitment ends
  the check. A server can see both phones' numbers before either is shown
  and quietly stop a run it would lose, so every run counts, finished or
  not, on both phones: after three runs without a match, or two mismatches,
  or a broken commitment, only scanning works for that person (kept across
  a restart; a scan lifts it). A server in the middle so gets at most three
  chances in a million per pair of people. If only one phone shows numbers,
  start again or scan. The check's messages are not encrypted and carry a
  visible marker: the server already holds both lists, and learns who is
  checking whom and when, and random numbers that mean nothing without the
  call. They are taken only from the person being
  checked, within 10 minutes of starting, and are never shown or decrypted.
  A server can make a call check fail, by dropping or changing its
  messages; that leaves scanning. Its limits, R1 to R17, are listed
  under "Non-goals" below.
  The account key is made inside the phone's security chip and is used only
  after the owner's face or finger. Phones without strong biometrics or a
  hardware keystore are refused, and a key whose lock changed stops signing
  for good; only the recovery words move the account to a new one.

- **Replay is bounded, not eliminated.** The relay can re-deliver a captured
  ciphertext. An established session rejects it: the ratchet consumes a message
  key exactly once, so a duplicate decrypts to nothing. An *initial* message is
  the harder case, and decision record 0071 states the rule and its limit: a
  one-time prekey is consumed exactly once, which stops the replay, but only for
  as long as one-time prekeys last. Past exhaustion the bundle falls back to a
  reusable last-resort key, and the pinned tacenta-core guards that key with a
  replay record that **fails closed**. It identifies a handshake by the shared
  secret the handshake derives, so two spellings of one ephemeral key are one
  entry. A handshake it has already accepted is refused (`ReplayedLastResort`).
  Each last-resort key also has a budget of 1,024 distinct accepted handshakes
  over its lifetime; when that is spent, further last-resort handshakes naming
  the key are refused (`LastResortRecordFull`) and nothing is evicted. No
  content leaks, and a replay of an accepted handshake is refused rather than
  opening a second session.
  The refusal depends on the persisted record being written in order and not
  rolled back (decision 0078).

- **That bound is not a lever for refusing new contacts** (decision 0160).
  Anyone who can send to a device can make last-resort handshakes from one
  fetched bundle, so the bound alone would let them use up a key's budget and
  have every later first contact refused. The client replaces the key once at
  most 256 handshakes remain and publishes a bundle naming the new one; the
  retired key keeps what remained of its budget for contacts already in
  flight. The directory limits bundle lookups (§3), which bounds how fast one
  caller can empty a device's one-time prekeys and how often it can fetch the
  new bundle. **What is left**: a sustained flood forces repeated rotations,
  and a contact whose bundle names a key two rotations old is refused. The
  bound costs availability only, never confidentiality.

- **A one-time prekey is offered to the directory once** (decision 0161).
  The device keeps a one-time key until a first message naming it arrives, and
  each connect emptied the directory's pool, so a device that deposited
  its whole store on every connect put back keys the directory had already
  handed out. A second peer could then be given the same key, and whichever
  first message arrived second was refused (`UnknownPrekeyId`) and lost: the
  receiver reports it as undecryptable, and the sender gets no per-message
  error. No key was used twice and nothing was decrypted. Each deposit now
  names only keys no earlier deposit named, and the device keeps the newest
  pool's worth of earlier keys for first messages still queued. **What is
  left**: a directory that does not follow the protocol can still hand one
  bundle to two peers, with the same result for the second, since the device
  cannot see which bundle went to whom. A first message made from a key more
  than one pool old when it arrives is refused the same way, and a device that
  deposits and then fails before saving deposits under the same identifiers
  again from its saved store.

- **Cannot make a device drop its conversations** (decision 0163). A device
  discards its sessions when its saved state is older than one already seen.
  The directory used to say so with an unsigned answer, so a dishonest server
  could force that reset at every sign-in. Each device now signs a record of
  its own state generation with its identity key; the directory keeps the
  highest record and must show it to say "older", and the device acts only on
  its own record for a higher generation. An "older" without one changes
  nothing and is not shown to the user. A challenge that could be read as a
  record is not signed. **What is left**: the server can still hide a real
  copy of a device (a full-device backup restored, or a disk snapshot) by
  withholding the record, and the copy then resumes an old ratchet; contacts
  see its repeated messages as unreadable. An honest server can miss such a
  copy too: the record is given at a sign-in, and rises with a new session or
  a changed list, not with each message. The device's own counter is what
  catches the rest, so a copy that takes the counter back as well can go
  unnoticed. Clients released before this decision still trust the unsigned
  answer.

### 3. Malicious tenant, or cross-tenant access

- Tenants are isolated: a tenant's API key scopes every account operation to
  that tenant, user uniqueness is per-tenant, and a user's messaging handle is
  tenant-namespaced (`acme/alice`). One tenant cannot enumerate, authenticate,
  or provision another tenant's users. The uniqueness boundary is enforced in
  the store (in Postgres, by database constraints).
- Tenants are closed for messaging too, on the server. The relay refuses a
  send to another tenant's device as it refuses one to a device nobody
  registered. The directory's authenticated lookup (`LookupAs`) answers a
  tenant handle only to a caller who proves, with the identity bound to its
  own device, that it is in that tenant. The anonymous `Lookup` of a tenant
  handle is refused, with an answer that is the same whether the handle
  exists or not, unless the operator sets
  `TACENTA_DIRECTORY_TENANT_LOOKUP=open`, under which it answers anyone.
  Tested in `tacenta-server/tests/tenant_isolation.rs`, in
  `tacenta-client/tests/tenant_isolation.rs`, and in the harness's tenants
  stage on all four heads.
- **A member of the tenant is not trusted with other members' prekeys**
  (decision 0160). Each lookup hands out one of the target's one-time prekeys,
  so lookups are limited: `LookupAs` to 600 an hour per proven caller handle,
  checked before the tenant check and the lookup, so the refusal
  (`RateLimited`) is the same whether the target exists or not; the anonymous
  `Lookup` to 600 an hour per source address. Many accounts or addresses
  multiply the limit. `find` makes a dispensing lookup too, so it is limited
  in the same way. Tested in `tacenta-client/tests/last_resort_rotation.rs`.
- **Nothing here protects a user from their own tenant.** The tenant builds
  and ships the app its users run, with its API key in it, and every check
  this document describes on the client runs inside that app. A tenant can
  ship an app that copies messages, skips checks or reports who talks to whom,
  and it holds the API key its users' accounts are made under. Its users can
  message only other users of the same tenant. Someone whose adversary is
  their own organisation, such as a whistleblower, is not protected by an app
  that organisation provides.

### 4. Account attacker (signup / sign-in)

- Passwords are hashed with **argon2id at m=19 MiB, t=2, p=1**, pinned in
  `crates/tacenta-accounts/src/lib.rs` and held there by a test. Until
  2026-08-06 the cost was whatever `Argon2::default()` shipped and was written
  down nowhere, so a dependency bump could have moved it silently. Raising it
  later needs re-hashing on sign-in first: the dummy hash that equalises failed
  sign-ins is built at the current cost, so an old hash verifying faster than
  the dummy reopens the enumeration channel the dummy closes.
- The store never sees a stored password
  in the clear.
- **No user enumeration by signing in:** authentication errors are coarse (they never
  distinguish "no such account" from "wrong password"), and a missing account is
  still run through a dummy argon2 verify so response time does not leak account
  existence either.
- Provisioning is gated three ways: a valid **session token** (proving sign-in),
  **proof of possession** of the device identity key, and the directory's
  **trust-on-first-use** (a device cannot claim a handle already bound to a
  different key). On *this* path a client never chooses its own handle: the
  server derives it from the authenticated session.
- **Provisioning is not the only path to a directory binding, and the account
  namespace is reserved so that the other path cannot reach it** (fixed
  2026-08-06). The directory service (`DirRequest::Register`, port 4720) takes
  the `DeviceAddr` from the request, so its handle *is* client-supplied. It now
  refuses any handle containing `/`, and `tacenta_accounts::handle` builds every
  account handle as `"<tenant>/<user>"`, which makes the two namespaces disjoint
  by construction rather than by convention. The check sits on the transport
  path, not in `Directory::register`, because `AccountProvisioner` must keep
  binding `tenant/user` from a validated session. One registration of an
  account handle is accepted (decision 0160): a refresh by the device already
  bound there, which names the bound identity and proves possession of it. It
  binds nothing new, since the bound key can replace the binding through
  `Rotate` anyway, and every other case gets the same `ReservedHandle`, whether
  the handle is bound or not.

  **What it was before**: an unauthenticated caller could bind any unclaimed
  handle, including an account-shaped one. `lookup` then returned their key to
  senders, and relay auth reads the same directory, so they could also collect
  that address's queued messages: impersonation, not just denial. Trust-on-
  first-use then refused the rightful owner permanently, provisioning included,
  since it ends in the same `Directory::register`. Both client entry points are
  deliberate (`Client::connect` for a raw handle, `Client::sign_in` for an
  account); the defect was a deployment exposing both. Regression tests in
  `crates/tacenta-server/tests/audit_handle_claim.rs`.

  This replaces a paragraph asserting handles are "never client-supplied", which
  was true of provisioning and false of the service beside it. **Raw handles are
  still client-chosen and still first-come**; that is what `Client::connect` is
  for. The guarantee is now scoped to the account namespace, which is the only
  place it was ever true.
- **Sign-in is rate-limited** against online password guessing: too many recent
  failed attempts for an identifier are refused (`AuthError::RateLimited`) before
  the credential check runs, on a sliding window (`tacenta-accounts`,
  `ratelimit`). It is keyed by `(tenant, identifier)`, so it applies whether or
  not the account exists (no existence oracle), and one account's failures
  cannot lock out another. Both account stores apply the same checks
  (`RateLimiter::admit` and `settle`), the in-memory one and the Postgres one
  that production runs; the counts are kept in the server's memory, so a
  restart clears them. See decision record 0042.
- **A password can be changed** from a signed-in client, with the current
  password (decision 0169). The current one is checked under the sign-in
  throttle and its key, so a change is not a second way to guess, and every
  session the user holds ends. A leaked password then stops binding devices;
  a device already bound with it stays bound, except as said next.
  For an account with a phone (decision 0162, increment 15) only the phone
  changes it, with the account key's signature
  as well as the current password, and a forgotten one is set with the
  account key and the 13 words together. If the account has a computer, the
  same request signs it out: the account key signs the device list without
  it, and the phone's identity key signs the password. A server that fails
  between the two leaves the computer listed, and the phone says that it
  could not finish; decision 0162 (26 Dec) has what this gives up. A
  dishonest server that hides the new list from friends delays the removal by
  at most 14 days, as with any removal. A password alone, the phone
  alone or the words alone set nothing, and the account service answers
  a right password for such an account with "needs the phone" only once
  it is checked, so the answer says nothing to someone without it. A
  server made to set a password can do so; nothing a contact checks rests
  on it, since a device joins only by the phone's signed list.
- **An account can be deleted, by its phone or after 30 quiet days**
  (decision 0177). It is in 2.1.0, switched off by default on the server and on
  the gateway. The phone the account's list names deletes
  it at once, if it also proves the account key (a face or a finger), the
  recovery key (the 13 words) or the password; the server checks its identity
  key and the proof over that connection's challenge, and gives every refusal
  the same answer but too many tries. **A password alone deletes nothing at
  once.** On the web page it stores a request that is carried out 31 days
  later, unless a person opens the app on the account's phone before that day;
  an app that does not say when it is opened stops it by connecting. Guesses
  there have a limit of their own, the same as sign-in's and beside it (five
  wrong tries a minute for a name), and each address may ask five times an
  hour. The page tells someone who has the right password whether an
  earlier request was stopped, and tells nobody else whether an account
  exists. An account with no list has no phone to ask: only the web way
  deletes it, and any of its devices connecting stops it. That does not hold
  off someone who has its password: they can add their own device, make it the
  account's phone with a first list, and delete at once. Such an account is
  already theirs to take.
  **What is left**: someone who knows the password can delete the account of a
  person who does not open the app for 30 days and misses the daily alert.
  Someone who can unlock the lost phone can stop its owner's request each
  time. Someone who holds the unlocked phone and the password deletes at once.
  The server and the gateway are trusted to keep to the 30 days, as a server
  that wants to destroy an account can do so anyway. A deleted name stays
  taken, so nobody can sign up with it and be mistaken for the person who had
  it; a dishonest server can give it away, and a friend's check of the new
  person's key is what shows that. A server can also say that an account is
  deleted when it is not: a device passes that on and wipes nothing, unless its
  own person had asked it to delete the account and no answer had come.
- **Tenant signup is rate-limited too, one layer up.** `tacenta-accounts` has no
  source address to key on, so the throttle sits where the address exists: the
  gateway checks a per-IP sliding window before every `/v1/tenants` signup and
  every key-management call, keyed by the rightmost `X-Forwarded-For` entry,
  the one the trusted front proxy added (`tacenta-gateway`, `throttled`). With no proxy in front,
  every request shares one bucket: blunt, and deliberately the safe direction.
  The account service itself refuses to create tenants, unless the server is
  started with `TACENTA_TENANT_SIGNUP=open` for development (decision 0175).
- **User signup inside a tenant is capped per tenant** (decision 0168). The
  tenant's API key ships in its app, so it is no bar; instead a tenant creates
  at most 200 users an hour (`TACENTA_USER_SIGNUPS_PER_TENANT_HOUR` changes it
  for the server), counted from the database on PostgreSQL. Only created
  accounts count. A script can still create up to the cap, and can use it up
  as it frees, so the tenant's real new users are refused for as long as the
  script runs; existing users are unaffected.

### 5. Compromised client or lost device

- **Forward secrecy** (Double Ratchet) bounds what a device compromise exposes
  of *past* messages.
- **A copy of the saved state alone reads nothing** (decision 0167). The
  sealed state, keys included, is encrypted under the key in the device's
  keychain or keystore, so a backup, a sync service or a disk image that
  takes the file without that key gets no key, contact or message. **What is
  left**: whoever can use that store (the unlocked device, or code running as
  the app) can read it; the unsealed state is not encrypted and relies on the
  app's storage; behaviour across lock, reinstall and backup restore is not
  yet tested on real devices.
- **On a Linux or Windows computer the key can sit in its TPM security chip**
  (`TpmStore`, `tpmStore`; decision 0162). The key is usable only on that
  chip and only with the person's PIN, and the chip limits guesses: the
  PIN must be long enough that guessing it takes ten years on average at
  the chip's limit (six digits at 50,000 guesses a year, seven on
  Windows' usual 52,591), and the store refuses a chip whose limit anyone
  on the machine could clear (`sdk/linux/tacenta-tpm-setup.sh` protects
  such a Linux chip once, with an admin's help). So a stolen disk reads nothing, and
  the whole computer without the PIN gets only the guesses the chip
  allows. **What is left**: code running
  as the user while the store is open can read the state; a software chip
  is refused only when it reports the maker swtpm uses, and the chip's
  maker certificate is not checked; the PIN and the key
  cross the bus to a chip on its own board unencrypted; on Windows the
  guess limit is Windows' own, and the store cannot see whether a Windows
  keeps a password that resets it (measured: this one does not);
  restoring a backup that holds both the keychain (where the counter is)
  and the state rolls them back together. The
  `tacenta` CLI and the TypeScript example that keeps state use it; a
  computer whose chip can't hold the key keeps nothing, and no weaker store
  is used instead.
- **On a Mac the key sits in its Secure Enclave, used after a finger**
  (`TouchIdStore`; decision 0162). The key works only on that Mac, only
  after a match with a finger enrolled when it was made, and dies if the
  fingers change; Touch ID locks after a few wrong fingers. So a stolen
  disk reads nothing, and the whole Mac without the finger opens nothing.
  **What is left**: someone who knows the Mac's password can turn Touch
  ID back on after a lockout and try more fingers (measured); a finger can be
  forced; code running as the user while the store is open can read the
  state; the key is read back through an attribute Apple does not document,
  and if that changed the Mac must be started afresh and linked again;
  restoring a backup of the home folder, keychain included, rolls the state
  and its counter back together. The `tacenta` CLI and the Swift head
  (`touchIdStore`) use it, and so does Node (`touchIdStore`, through
  macOS's own `osascript`); a Mac with no Touch ID keeps nothing.
- **A lost phone that is the account** (decision 0162) comes back only with
  its 13 secret words, on a new phone. The
  words make a new account key, the server is told the old phone is gone,
  and each friend checks the user again before trusting the new key; until
  then a friend may keep sending to the lost phone (R3). A computer the
  phone added is signed out on the phone, or lapses 14 days after its last
  renewal (R4, R5). Losing the phone and the words together loses the
  account (R7). The limits are listed under "Non-goals" below.
- **Device loss** for an account without a phone (every account in releases up
  to v1.15.1) is recoverable via a pre-provisioned **offline recovery key**
  (0025); proactive **re-keying** is available via rotation (0024). Those
  releases have no checked contacts (section 2), so a peer is not shown that
  the key changed and has nothing to re-verify against.

### 6. The TypeScript head: Node only

The TypeScript head runs on Node and refuses in a browser, a Chrome
extension included (decision record 0150). A browser makes every script on
the page, and some extensions, the app: they can read the WebAssembly
module's memory (the API key, passwords, identity and session keys,
plaintexts), replace the `WebSocket` and `fetch` the SDK uses, and read what
the app stores; and no browser storage resists a rewrite of the site's
data, so a sealed state's counter could be rolled back with it. The head
does not offer that weaker protection. On Node, the process is the trust
boundary as for the native heads, sealed state is available on a computer
whose TPM can hold the key (`tpmStore`), and the process's TLS settings are
the design's foundation; `NODE_TLS_REJECT_UNAUTHORIZED=0` removes it. The
service document is still checked against the origin it came from, and a
plaintext carriage is refused off loopback.

## What the server sees, and does not

| Data | Server sees | Why |
|---|---|---|
| Message content | **No** | End-to-end encrypted (tacenta-core) |
| Passwords | **No** | argon2id hashes only |
| API keys / session tokens | **No** | SHA-256 digests only |
| Routing handles (`acme/alice` → `acme/bob`) | **Yes**, live; not kept for a device with a records key | The relay must route. What it stores for such a device names only the recipient (decision 0171) |
| Message timing | **Yes**, live; the records keep the hour or the day | Store-and-forward observes it. Push tokens, sessions, users and device lists are kept to the hour or the day (decision 0172) |
| Message size | **Yes**, to the nearest power of two between checked contacts (at least 256 bytes before encryption); otherwise to within 16 bytes | Padding inside the encryption (decision 0170; ships with decision 0162). The handshake, an attached device list and link or call-check messages still show by size |
| Delivery / presence | **Yes** | The relay tracks delivery watermarks |
| Account identifiers (user usernames; tenant username + email) | **Yes** | The account service holds them; users have no email |
| Tenant membership | **Yes** | The account model is tenant-scoped |
| Signup source IP | **Yes** | The gateway keys its throttle on it (`X-Forwarded-For`) |
| Lookups (who asks for whose keys, devices or list) | **Yes**, live; not kept | Each request names the asker, so the directory can keep answers inside a tenant and limit lookups per person (decision 0160). Nothing stored names the asker (decision 0173) |
| Device lists (which phone and computer an account has, and when they changed) | **Yes** | The directory stores each account's signed list for contacts in its tenant to fetch (decision 0162; releases after v1.15.1 publish one) |

**What the server keeps, and for how long.** Seeing is not keeping; a
demand for the server's records, or a breach, gets only what is kept.

- **Client network addresses: not kept.** The four services do not record
  the address of a connection, and print only start-up lines. Caddy's
  access log deletes the address, the forwarded-for header and every other
  header; a check in the private deployment tests that for the deployed
  Caddyfile and Caddy image, with a control that must find the address
  when the deletions are removed. The gateway keeps addresses in memory,
  for its throttle only.
- **Who sent a message: not kept, for a device with a records key.** A
  device gives its key before its first poll; from then on the server seals
  each message for it, sender and all, before the relay, the journal or a
  snapshot holds it, and keeps only the recipient (decision 0171). What
  stays: a message sent before the recipient's first poll is stored with
  its sender until that poll, and is in the journal until the next snapshot
  (every five minutes as deployed); messages to a device on an older client
  are stored with their sender while they wait. Backups hold snapshots only
  (journals in backups taken before this change age out after 14 days,
  `BACKUP_KEEP_DAYS`). A live server still sees who connects and when.
- **Who looked up whom: not kept.** A lookup of someone's keys, devices
  or list names the asker to the live server, and nothing it stores does:
  taking one of a person's one-time keys is journaled with that person's
  device only, and the lookup limit is kept in memory (decision 0173).
- **Times: to the hour or the day.** A phone's push token is kept with the
  day it was last given, a session with its expiry rounded up to the hour,
  a user (in PostgreSQL) with the hour it was made, and a device list with
  the day it was signed (decision 0172). For the hourly sign-up cap
  PostgreSQL keeps the last hour's exact sign-up times, with no name
  column but linkable to the user's row in the live database, and leaves
  them out of backups. The
  journal keeps requests in order until the next snapshot, so for those
  minutes a message and its reply can be linked. Someone holding the live
  database can place rows in time more finely from PostgreSQL's own
  bookkeeping (transaction numbers, old row versions), and backups taken
  before this change hold exact times for 14 days.
- **A deleted account: its name, and a hash of each device's key**
  (decision 0177; in 2.1.0, switched off by default). The name is kept so
  that nobody can take it, with no time, and the hashes so that those devices
  alone can be told that the account is gone. The key is random, so its hash
  names no one who does not hold it. Everything else of the account goes with
  it: its row, sessions, keys, lists, waiting messages and push tokens.
  Messages it sent that wait for others stay, and backups made before hold it
  until they age out (`BACKUP_KEEP_DAYS`, 14: the job deletes them on the
  15th day). A deletion asked for on
  the web page is kept with the day it is due and whether it was stopped,
  until it is carried out or the app has shown the notice; the page itself logs
  nothing. While accounts can be deleted, a user's row also says whether their
  app has ever told the server that it was opened, not when.
- **Not covered:** logs outside these services on the same machine (the
  host, its firewall, the hosting provider), which this repository does
  not configure.

Connection exhaustion: every accepted connection on the four TCP
services is served under a cap on how many run at once (a connection past
it is closed at once, `TACENTA_MAX_CONNECTIONS`), a bound on the TLS
handshake of all four, a handshake bound on the relay, an idle bound on the
three request/response services, a bound on all four on how long a reply may
wait with the client taking none of it, and OS TCP keepalive so a vanished peer
is reaped even on a silent long-lived relay connection. The gateway's WebSocket
carriage holds its clients to the same bound on what they leave unread.

The directory checks a device list before storing it: signed by the
account's current key (or a valid handover or recovery), a higher version,
one phone and at most one computer, published by the listed phone, and
naming only devices bound to the handle. A device bound to an account
whose list does not name it reaches only that account's phone, only with
link messages, and only for ten minutes after it signed in (decision 0162,
increment 9). Adding that device does not rest on
the server either. The computer's code, read by the phone's camera,
carries a one-use secret and a commitment to the computer's random number;
the phone's hello is authenticated under the secret, and both devices show
six numbers derived from both random numbers, the account, the account key
and both devices' identity keys, which the person types on the phone. A
server that relays the messages, or swaps the computer's identity key,
makes the numbers differ; the phone allows one retype, then the link
stops, and every further try needs the person to scan another code. The
phone signs the new list with the account key only on a match, and the
computer takes the account key only from its account's list naming it.
What this relies on is the code reaching the phone unchanged: a user who
scans a code someone else shows them, from an attacker who also has the
password, adds that person's computer (residual R15 in decision 0162). The
directory's checks are defence in depth only: contacts check every list
themselves, and nothing a contact accepts depends on the server's checks.
A dishonest server can withhold a list or its key log, which leaves a
contact on the last list it accepted. Lists also travel with messages, in
a frame outside the encryption that holds only what the server has
already: a contact who missed a change takes it from the next message, and
one whose message says a newer list exists fetches it and, failing that,
tells the person ("We couldn't get Sam's latest update."). The versions in
that frame are not signed, so the server can cause a needless fetch or a
false alert, or strip the list and its claim, which is the withholding
above and no more.

A message to a person goes to each device their list names, by the
numbers the directory gives for them; each copy goes in a session whose
identity the list names, so a wrong number fails that copy and reaches no
one else (decision 0162, increment 10). The
withholding has a limit for a computer: a contact stops sending to it,
and drops what it sends, 14 days by the contact's own clock after it took
the last list naming it, counting from the list's date or the moment it
took it, whichever is earlier, so a list dated ahead buys nothing. A
server that hides a removal therefore keeps a removed computer in a
contact's conversations for at most 14 days (residual R4 in decision
0162). The computer stops sending at 13 days by its own clock, and tells
the person at 12 to open the app on the phone. When a contact takes a
list that names a computer its last one did not, it shows "Sam added a
computer. Not Sam? Tell Sam."

The phone keeps its computer by signing the list again each week or two,
and removes it by signing a list without it; a contact stops talking with
a removed computer as soon as it takes that list, and fetches the list
when a computer lapses so that a renewal counts. A computer that finds a
newer list under its account key no longer naming it signs itself out,
leaving only an empty marker where its state was. The relay also stops
carrying a removed computer's messages at once and a lapsed one's after
14 days by the server's clock. That is defence in depth only: what a
contact does rests on the lists it holds, and a server that stops
relaying for a computer, or keeps relaying for it, changes nothing there
(decision 0162, increment 11).

Moving to a new phone takes the old phone and the secret words together
(decision 0162, increment 12). The words bind
the new phone, with no password: the server binds it only to a signature
by the card the stored list holds, so someone with the username alone
binds nothing, and the words are never sent. The old phone approves only
after its person types the six numbers the new phone shows; everything
that passes between the phones is sealed under a key both get from the
link, the old phone only once the numbers match, so the server cannot
read the records or change the proposal. The old phone checks the new
list against its own and checks the card's signature before it signs the
handover with the old account key. Contacts and the computer take the
handover only if the keys they hold signed it; one that missed a change
of card cannot check it and stays as it was (R14). The old phone wipes
itself only once it sees, by its own keys, that the account has moved,
so a server that delays publication delays the wipe, never the other way
round. Someone with the old phone unlocked and the card can move the
account without a new check by contacts (R14); someone with only the
card needs the recovery steps below. A phone its list
names signs in again by its device key alone, only as the device it is
bound as; the password guards only a computer's sign-in.

With the old phone lost, the secret words alone move the account
(decision 0162, increment 13). The new phone
signs a first list naming only itself, and the card signs a `Recover`
naming the old account key; the server then lists only the new phone, so
it stops relaying for the old phone and the computer. Nothing is copied:
the new phone starts with nobody checked. A contact takes a `Recover` only
if the card it holds signed it, and then holds: it sends nothing to the
account and reads nothing new from it until a person checks again, by
scanning or on a call, so someone with only the card cannot speak to
existing friends as the account (R2). What the person types to a held
friend is kept on their own device, in the sealed state, and goes only
after that check. A contact learns of the recovery when the relay refuses
its send to every device of the account, and fetches the list then; a
server that keeps relaying to the lost phone, compelled or not, delays the
hold, and until it comes contacts keep sending to the lost phone, where
whoever holds it unlocked reads what arrives (R3). Messages sent to the
lost phone before the hold are not sent again to the new one. The old
phone and the computer stop once they see the recovery by their own keys;
an owner whose card was taken loses their phone the same way, and can
take the account back with the same card, their friends checking again.
A lost phone with a lost card cannot be recovered (R7). A lock change
that kills the account key leads here too (R9).

Since increment 14b (decision 0162) sign-up
shows no words: the phone keeps the card's seed in its encrypted saved
state until the person backs it up, and asks them to from the first
checked friend. Until then a lost phone is a lost account (R7), and
someone holding the unlocked phone who passes its face or finger also
holds the card: they can read the words in the app and move the account
to their own phone, and friends notice nothing (R14), without needing a
written card. A copy of the saved file alone gives neither. A computer,
a move to a new phone and a new card wait for the backup. After it the
phone forgets the seed, and the card is only on paper again.

A new secret words card needs the old card and the phone together
(decision 0162, increment 14). The phone signs
the list with the new card's key by the account key, and the old card
signs the change; the server, each friend and the computer take it only
with the old card's signature. So someone with the phone open but not the
card cannot take the card's power away, and someone with only the card
cannot make a new one without the phone; once they have moved the account
to their own phone, though, they can, and the owner is then locked out
for good while every friend holds (R2). With the card lost and the phone
in hand there is no new card; the account works, and a later lost phone
cannot be recovered (R8). After a new card the old words bind nothing and
recover nothing. The words no longer make the account id, so a new phone
bound by them learns it from its own list, which the server gives by the
card's key only to a device bound under that user. A friend that missed a
card change follows it, and a recovery or move made with the new card,
from the record's log; one more than 32 key changes behind checks again.

**Copies of sent messages (decision 0162).** What a
person sends from their phone or their computer is also sent, encrypted, to
the other one, so that both show the whole chat. A copy goes only over the
session between the two, to the key the sending device's own stored list names,
and that is checked again before each one goes. The receiving device takes
it only from the other device on its own list, and only for a friend checked
there. So the server cannot read one, send one to a device of its choosing,
or make one up, and a friend cannot either. Copies are numbered inside the
encryption, from 1 in each run (a new run starts when a computer is linked or
the sessions are dropped), so a dropped one is noticed when a later one of
that run arrives. The last ones of a run, or all of them, can be withheld
without a sign. Nobody can send to their own name, so nothing a person wrote
shows as a friend's. The server sees one
more message from the account to itself just after each message to a friend.
Padding makes the two the same size, but the pattern tells a real message
from a receipt. The computer's copies do not wake the phone, so Apple and
Google do not learn when the person types there. The limits are listed under
"Copies of sent messages" below.

**Wake push (decision 0162, increment 16).** A
phone may give the server its push token so that, when a message is queued
for it and it has no connection, the server asks Apple's or Google's push
service to wake the app. The wake is the same bytes for every phone and
every message apart from the token (and Apple's expiry time and provider
token): no sender, count, conversation or time. The app then connects and
polls as before, so nothing about delivery or its checks rests on the
push. Apple or Google learn that the app is on a device tied to a platform
account, and when it is woken, which is about when someone wrote to it; a
party that also sees when people send can match the two and guess who
talks to whom. At most one wake is outstanding per phone until it connects
or 15 minutes pass, which blurs that and does not stop it. One that Apple or
Google did not take is tried once more after 30 seconds, and if that fails
too the next message tries again. Turning push off stops it. The server
keeps each phone's token in clear, as it must to use it, so whoever reads its store learns them; with a compelled Apple or
Google that ties a Tacenta account to a platform account. A token is taken
only from the phone the account's list names, and dropped when the phone
turns push off, when the list no longer names it as the phone, when Apple
or Google say it is no longer valid, and after 60 days unrefreshed. A push
that is dropped or delayed delays delivery and nothing more; the server
and the platform could do that anyway.

The social graph and timing are the server's to see live. What it keeps is
less: no sender for a device with a records key (decision 0171), no record of
who looked up whom (decision 0173), and times to the hour or the day (decision
0172). Hiding who talks to whom from the live
server, or from someone watching the network, needs a network like Tor, which
is not part of Tacenta.

## Non-goals and known limitations (stated, not hidden)

- **Metadata privacy.** A live server sees who talks to whom, when, and
  roughly how much, and can match a send to a receive by time; so can someone
  watching the network. Its records keep no sender for a device with a
  records key (0171) and no record of who looked up whom (0173), sizes are
  padded between checked contacts (0170), and stored times are kept to the hour or the day (0172). A different network
  for sensitive contacts helps a little, a network like Tor more; neither is
  part of Tacenta.
- **The cryptography is tacenta-core's**, used as a pinned dependency and assumed
  correct, and deliberately not re-proven (see claims.md). Our risk is *using it
  correctly*, which is tested, not proven.
- **The authorization logic is proven of the specification and, apart from one
  core, tested rather than proven on the Rust.** The directory's
  trust-on-first-use decision is machine-checked on the shipped Rust
  (`register_core` and `rotate_core`; `docs/claims.md`). The authorized rotation
  and recovery, the relay's per-device authorization, and the
  account/provisioning authorization are the other security-critical decisions.
  They are proven of the specification, and their Rust is written to match and
  is covered by tests and the decoder fuzzing, but is not refined to it. The
  directory and account rules are also differential-tested against a reference
  taken from the specification. This is the open verification frontier
  (backlog), and the ceiling on the assurance story.
- **Sign-in is rate-limited** (sliding window, keyed by identifier) and tenant
  signup is rate-limited per source IP at the gateway; *user* signup inside a
  tenant is capped per tenant per hour (decision 0168), which bounds a script
  holding the app's key but does not stop it.
  The sign-in throttle counts in one server's memory, so with several replicas
  its ceiling multiplies by their number.
- **Sessions expire** 24 to 25 hours after sign-in (24h rounded up to the
  hour, decision records 0043 and 0172) and
  can be **revoked** before their TTL: one token, or every token for a user
  ("sign out everywhere" / compromise response, decision record 0044).
  Refresh/sliding sessions remain a follow-up. Expiry and revocation are enforced
  on **both** the in-memory and the Postgres store paths, and so is the sign-in
  rate limit (above), counted per server. TLS certificates are managed manually (0023).
- **Availability / anonymity** (DoS resistance, network-level anonymity) are out
  of scope.
- **The phone is the account: its limits (decision 0162).** Each is a cost
  accepted on purpose, numbered as in the
  decision and its design note.
  - **R1 Forced phone.** Someone who forces the phone open (a face, a
    finger, a coerced glance) and knows the password can add their own
    computer, which takes the user's computer's place. It gets the friend
    list and new messages. The phone always shows which computer is added,
    and every friend is told "Sam added a computer". Removing it on the
    phone undoes this; without the phone, only the secret words do. A list
    signed at the highest version freezes that key until a recovery and new
    checks.
  - **R2 Whoever has the words** can move the account to their own phone
    and then make a new words card, locking the user out for good. Friends
    must check the new key in person or on a call, so they are not fooled.
    Malware on the phone while the words are shown or typed can copy them.
  - **R3 Recovery, under any server.** After a lost phone is recovered with
    the words, a friend who has not yet seen the recovery keeps sending to
    the lost phone until they check again, and whoever opens that phone
    reads what arrives. A compelled server can delay that for as long as it
    likes.
  - **R4 A removed computer, up to 14 days.** A server that hides the
    removal can keep a friend sending to it for at most 14 days, by the
    friend's own clock, after the last list that named it. A stolen
    computer whose store is open speaks as the user until it is removed or
    lapses.
  - **R5 A lapsed computer** never gets what friends sent while it had
    lapsed, even after the phone signs it in again.
  - **R6 to R8 Lost things.** A friend's lost phone means checking that
    friend again; after the user's own recovery, every friend checks again
    (one meeting or call each). A lost phone and a lost words card together
    lose the account: a new one is made and every friend checks again. A
    lost card with the phone in hand: the account works, but no new card can
    be made without the old one.
  - **R9 A changed face or finger** on the phone ends the account key (the
    key is tied to the faces and fingers enrolled when it was made), and the
    words are needed to carry on. The user is told only when it happens.
  - **R10 Phones that are refused.** A phone older than Android 11, or
    whose face or finger check is not in Android's top class, or with no
    key store in its hardware, cannot hold the account. That may exclude many children's phones; not yet
    measured.
  - **R11 The tenant.** The tenant ships the app, sees every password and
    secret word typed into it, and can ship an app that copies messages.
    Nothing here protects a user from their own tenant: a whistleblower is
    not protected by their employer's app (section 3). A shared, school or
    work computer holds whatever the app shows on it.
  - **R12 Prompt text.** The face or finger prompt shown when the account
    key signs is drawn by the app's code. Nothing binds the words on it to
    the bytes signed.
  - **R13 Metadata.** The live server sees each lookup and who made it,
    each list a phone publishes and when, and from a call check who checks
    whom. Its records keep no lookup's asker (decision 0173), and no call
    check's sender for a device with a records key (decision 0171); the list
    is stored, dated to the day (decision 0172). Anyone who once checked a
    user, or saw their code, can follow that user's list changes while the
    account exists.
  - **R14 The old phone and the card together.** Someone holding both the
    unlocked old phone and the words card (a grown-up who keeps a child's
    card, say) can move the account quietly: friends accept it without a new
    check and see only "Sam moved to a new phone". A friend who missed a
    change of card cannot check a move made with the new card, and stays as
    before until they check again.
  - **R15 A code not in front of you.** Someone who also holds the password
    and gets the user to scan the attacker's computer code (from a web page
    or a message) has that computer added. The scan screen says "Scan only
    the code on your own computer's screen." Someone who photographs the
    user's computer code and types its numbers on their own phone can give
    that computer a false account only if they also run the server.
  - **R16 (dropped while building).** The plan sealed the link and call
    check messages to the other phone, which a quantum computer could open.
    They are not sealed: their contents are lists the server already holds
    and random numbers that are revealed anyway, and the six digits are what
    catch a server in the middle (decision 0162, increment 7).
  - **R17 How a code arrived.** A check is only as good as the way the code
    came. A user who checks on a video call relies on the video being real,
    and the software accepts a code, or six numbers, sent by chat just the
    same. A faked video or voice defeats either.
  - **Wake push metadata (increment 16).** Apple or Google learn when a
    phone with push on is woken; matched against when people send, that can
    suggest who talks to whom. The server holds each phone's push token.
    Turning push off stops both.
  - **Copies of sent messages.**
    - After a removal that failed or whose answer was lost, and on a phone put
      back to a state from before a removal while the server hides the newer
      list, the computer still gets copies, as it gets friends' messages.
    - While a server hides a recovery, the computer goes on copying new
      messages to the lost phone, for up to 13 days after the date of the
      list it holds. A computer put back to an old state can do the same to
      an old phone. Signing the computer out stops it.
    - A stolen computer reads what the phone sends, and can put false "sent
      by me" lines in chats with friends checked on the phone, until it is
      removed or lapses. It cannot make up other chats.
    - A server that drops every copy, or the last ones, or the last ones
      before the sessions were dropped or a computer was linked, is not
      noticed.
    - After about 1,000 sends in a row that the server refused, the other
      device cannot read the next copy. The person is told that some may be
      missing, and the two devices open a new session. The friend's session
      has the same limit.
    - A server that spoils messages between the two devices can make them
      open a new session, at most once an hour and once more at each start
      of the app. Copies from more than four sessions back cannot be read,
      and the person is told that some may be missing.
    - The server sees which sends are real messages, by the message to
      oneself that follows. Copies use the account's own space at the relay.
  - **A computer that keeps nothing.** A computer whose chip can't hold
    the key (a Mac with no Touch ID, one with no TPM 2.0, a virtual
    machine) and the `tacenta init` samples other than TypeScript's `chat`
    keep no state: a weaker store is not offered. Each run is a new
    computer that takes the last one's place. The phone lists the last one
    until it is replaced or
    signed out; what friends send to it waits at the relay, encrypted to
    keys nobody kept, until it lapses. A sample passes its one-time link
    code to `tacenta qr` on the command line, where other users of the same
    machine can see it while it is drawn; the code is on the screen anyway,
    works once, and needs the six numbers and the phone's approval.
  - **What has been tried on real phones.** Signing up, checking a friend,
    messages, adding a computer, signing it out, and Apple's alerts were tried
    on one iPhone (26 Dec) and, without Apple's alerts, on one Android phone.
    That iPhone also scanned a computer's code drawn in a terminal, and showed
    messages sent from the computer (28 Dec); an Android phone has not.
    Moving to another phone and recovery with the 13 words were tried only on
    the Android phone.

## How to falsify a claim here

Every row above is checkable. "The relay cannot read content" → read
`tacenta-relay`: it moves an opaque `Envelope.payload` and never calls a decrypt
path. "No user enumeration by signing in" → read `Accounts::authenticate_*`: one coarse error,
a dummy verify on the miss. "Handles are tenant-namespaced" → the provisioning
handle is `"<tenant>/<user>"`, derived from the session, never client-supplied.
If any of these reads contradicts the claim, the claim is the bug.
