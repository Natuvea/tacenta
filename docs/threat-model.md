# Threat model

What Tacenta defends, against whom, and — as important — what it does **not**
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
store-and-forward), an **account** service (tenant/user signup and sign-in),
**provisioning** (binds a signed-in user's device identity into the directory
under its handle), and a **gateway** (the public control plane the website
talks to: tenant signup and API-key management, `tacenta-gateway`). Message *content* is protected by the E2EE regardless of the
server. The server's honesty matters for *metadata*, *availability* and
*first-contact key authenticity*: the SDK gives users no way to compare keys,
so a different key the server serves at a first contact goes unnoticed. It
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
- **Metadata:** exposed — see "What the server sees". TLS hides it from a
  network observer but not from the server itself.
- **Availability:** an active attacker can drop or delay. Not defended (no
  anonymity/availability network is in scope). The relay's byte budgets bound
  *memory* — a node cannot be driven to OOM (`MAX_ENVELOPE_BYTES`,
  `MAX_QUEUE_BYTES`, `MAX_USER_BYTES`, and the whole-node `MAX_TOTAL_BYTES`) — but
  they are **memory-bounding, not fairness-guaranteeing**: at the node ceiling
  refusal is global backpressure, so on an *open* self-service deployment a party
  who can register many recipient handles cheaply can still degrade availability
  for others up to that ceiling. Bounding *that* needs admission control (a
  registration cost) or per-principal relay fairness, neither of which the relay
  provides today; a public open-registration deployment must add one (tracked,
  backlog RA-1). A tenant-limited or invite-gated deployment, where the count of
  registerable handles is externally bounded, is not exposed to this.

### 2. Honest-but-curious or malicious server

- **Cannot read message content** — the relay routes ciphertext it has no key
  for; forward secrecy (Double Ratchet) means compromising the server today does
  not decrypt yesterday's messages. **One exception, and it is not a small
  one:** if a peer's one-time prekeys are exhausted when a bundle is fetched,
  the resulting session's *initial* message has no forward secrecy against a
  later compromise of that peer's long-lived signed prekey — the one-time key
  is what makes the first message unrecoverable, and there is none. Decision
  record 0050 states this and declines to hide it behind an unqualified claim.
  Every message after the first ratchet step is unaffected.
- **Cannot recover passwords, API keys, or session tokens** — passwords are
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
  number). The SDK does not offer it yet, so today nothing lets a user detect a
  key the directory substituted.

- **Replay is bounded, not eliminated.** The relay can re-deliver a captured
  ciphertext. An established session rejects it: the ratchet consumes a message
  key exactly once, so a duplicate decrypts to nothing. An *initial* message is
  the harder case, and decision record 0071 states the rule and its limit — a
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
  see its repeated messages as unreadable. Clients released before this
  decision still trust the unsigned answer.

### 3. Malicious tenant, or cross-tenant access

- Tenants are isolated: a tenant's API key scopes every account operation to
  that tenant, user uniqueness is per-tenant, and a user's messaging handle is
  tenant-namespaced (`acme/alice`). One tenant cannot enumerate, authenticate,
  or provision another tenant's users. The uniqueness boundary is enforced in
  the store — in Postgres, by database constraints.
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
- **No user enumeration:** authentication errors are coarse (they never
  distinguish "no such account" from "wrong password"), and a missing account is
  still run through a dummy argon2 verify so response time does not leak account
  existence either.
- Provisioning is gated three ways: a valid **session token** (proving sign-in),
  **proof of possession** of the device identity key, and the directory's
  **trust-on-first-use** (a device cannot claim a handle already bound to a
  different key). On *this* path a client never chooses its own handle — the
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
  that address's queued messages — impersonation, not just denial. Trust-on-
  first-use then refused the rightful owner permanently, provisioning included,
  since it ends in the same `Directory::register`. Both client entry points are
  deliberate (`Client::connect` for a raw handle, `Client::sign_in` for an
  account); the defect was a deployment exposing both. Regression tests in
  `crates/tacenta-server/tests/audit_handle_claim.rs`.

  This replaces a paragraph asserting handles are "never client-supplied", which
  was true of provisioning and false of the service beside it. **Raw handles are
  still client-chosen and still first-come** — that is what `Client::connect` is
  for. The guarantee is now scoped to the account namespace, which is the only
  place it was ever true.
- **Sign-in is rate-limited** against online password guessing: too many recent
  failed attempts for an identifier are refused (`AuthError::RateLimited`) before
  the credential check runs, on a sliding window (`tacenta-accounts`,
  `ratelimit`). It is keyed by `(tenant, identifier)`, so it applies whether or
  not the account exists — no existence oracle — and one account's failures
  cannot lock out another. Both account stores apply the same checks
  (`RateLimiter::admit` and `settle`), the in-memory one and the Postgres one
  that production runs; the counts are kept in the server's memory, so a
  restart clears them. See decision record 0042.
- **A password can be changed** from a signed-in client, with the current
  password (decision 0169). The current one is checked under the sign-in
  throttle and its key, so a change is not a second way to guess, and every
  session the user holds ends. A leaked password then stops binding devices;
  a device already bound with it stays bound until device removal exists.
- **Tenant signup is rate-limited too, one layer up.** `tacenta-accounts` has no
  source address to key on, so the throttle sits where the address exists: the
  gateway checks a per-IP sliding window before every `/v1/tenants` signup and
  every key-management call, keyed by the rightmost `X-Forwarded-For` entry,
  the one the trusted front proxy added (`tacenta-gateway`, `throttled`). With no proxy in front,
  every request shares one bucket — blunt, and deliberately the safe direction.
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
- **Device loss** is recoverable via a pre-provisioned **offline recovery key**
  (0025); proactive **re-keying** is available via rotation (0024). The SDK
  offers no key verification yet (section 2), so a peer is not shown that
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
boundary as for the native heads, sealed state is available with a
keychain-backed store the app supplies, and the process's TLS settings are
the design's foundation; `NODE_TLS_REJECT_UNAUTHORIZED=0` removes it. The
service document is still checked against the origin it came from, and a
plaintext carriage is refused off loopback.

## What the server sees, and does not

| Data | Server sees | Why |
|---|---|---|
| Message content | **No** | End-to-end encrypted (tacenta-core) |
| Passwords | **No** | argon2id hashes only |
| API keys / session tokens | **No** | SHA-256 digests only |
| Routing handles (`acme/alice` → `acme/bob`) | **Yes** | The relay must route |
| Message timing and size | **Yes** | Store-and-forward observes them |
| Delivery / presence | **Yes** | The relay tracks delivery watermarks |
| Account identifiers (user usernames; tenant username + email) | **Yes** | The account service holds them; users have no email |
| Tenant membership | **Yes** | The account model is tenant-scoped |
| Signup source IP | **Yes** | The gateway keys its throttle on it (`X-Forwarded-For`) |

Connection exhaustion: every accepted connection on the four TCP
services is served under a cap on how many run at once (a connection past
it is closed at once, `TACENTA_MAX_CONNECTIONS`), a handshake bound on the
relay and an idle bound on the three request/response services, and OS TCP
keepalive so a vanished peer is reaped even on a silent long-lived relay
connection.

The social graph and routing metadata are the server's to see today. **Sealed
sender** (hiding the sender from the relay) and broader metadata minimisation
are explicit backlog items, not shipped.

## Non-goals and known limitations (stated, not hidden)

- **Metadata privacy.** The server sees who talks to whom, when, and how much.
  Sealed sender and traffic-shape hiding are future work.
- **The cryptography is tacenta-core's**, used as a pinned dependency and assumed
  correct — deliberately not re-proven (see claims.md). Our risk is *using it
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
- **Sessions expire** a fixed time after sign-in (24h, decision record 0043) and
  can be **revoked** before their TTL — one token, or every token for a user
  ("sign out everywhere" / compromise response, decision record 0044).
  Refresh/sliding sessions remain a follow-up. Expiry and revocation are enforced
  on **both** the in-memory and the Postgres store paths, and so is the sign-in
  rate limit (above), counted per server. TLS certificates are managed manually (0023).
- **Availability / anonymity** (DoS resistance, network-level anonymity) are out
  of scope.

## How to falsify a claim here

Every row above is checkable. "The relay cannot read content" → read
`tacenta-relay`: it moves an opaque `Envelope.payload` and never calls a decrypt
path. "No user enumeration" → read `Accounts::authenticate_*`: one coarse error,
a dummy verify on the miss. "Handles are tenant-namespaced" → the provisioning
handle is `"<tenant>/<user>"`, derived from the session, never client-supplied.
If any of these reads contradicts the claim, the claim is the bug.
