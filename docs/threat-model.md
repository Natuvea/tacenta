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
server. The server's honesty matters for *metadata*, *availability*,
*first-contact key authenticity*, and the *continuity of existing
conversations*: a server that reports a device's saved state as older than it
is makes the client discard that device's conversations when it signs in with
kept state. The client tells the app (`sessionsReset`) but cannot tell an
honest report from a false one, so a dishonest server can force contacts into
new conversations at each sign-in, and the SDK gives users no way to compare
keys, so a different key it serves for those conversations goes unnoticed.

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
  **The cost of failing closed is availability.** Anyone who holds the published
  bundle can complete last-resort handshakes under fresh identities cheaply, so
  anyone can spend a key's budget. After that, a legitimate first contact that
  arrives by the last-resort path is refused until the key is rotated. Rotation
  gives a fresh budget, and an attacker who keeps fetching the bundle can spend
  that as well. tacenta-core names keeping one-time prekeys stocked and limiting
  how fast bundles can be fetched as the defences that hold (LIM-19 in its
  `tacenta-spec/security-properties/limitations.md`). In this repository the
  directory dispenses one-time prekeys (decision 0074), and the client tops its
  store back up when it publishes its bundle, which makes the last-resort path
  rarer. The directory's throttle covers new handle registrations and not bundle
  lookups. Nothing in the SDK calls tacenta-core's last-resort key rotation
  (`rotate_kem`), so the SDK does not reset a spent budget. The refusal also
  depends on the persisted record being written in order and not rolled back
  (decision 0078).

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
  binding `tenant/user` from a validated session.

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
  cannot lock out another. It lives on the in-memory store path (the live
  server path); the Postgres store path is a follow-up. See decision record
  0042.
- **Tenant signup is rate-limited too, one layer up.** `tacenta-accounts` has no
  source address to key on, so the throttle sits where the address exists: the
  gateway checks a per-IP sliding window before every `/v1/tenants` signup and
  every key-management call, keyed by the left-most `X-Forwarded-For` entry a
  trusted proxy set (`tacenta-gateway`, `throttled`). With no proxy in front,
  every request shares one bucket — blunt, and deliberately the safe direction.
  **Remaining gap:** *user* signup inside a tenant is not separately throttled;
  it already requires a valid tenant API key, so the ceiling on it is the
  tenant's own.

### 5. Compromised client or lost device

- **Forward secrecy** (Double Ratchet) bounds what a device compromise exposes
  of *past* messages.
- **Device loss** is recoverable via a pre-provisioned **offline recovery key**
  (0025); proactive **re-keying** is available via rotation (0024). A peer who
  verified the old key sees a safety-number change and should re-verify.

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
  signup is rate-limited per source IP at the gateway; neither covers *user*
  signup inside a tenant, which is bounded only by the tenant's own API key. The
  sign-in throttle is on the in-memory store path, not yet the Postgres one.
- **Sessions expire** a fixed time after sign-in (24h, decision record 0043) and
  can be **revoked** before their TTL — one token, or every token for a user
  ("sign out everywhere" / compromise response, decision record 0044).
  Refresh/sliding sessions remain a follow-up. Expiry and revocation are enforced
  on **both** the in-memory and the Postgres store paths; the sign-in rate limit
  (above) is in-memory only, since a cross-replica throttle needs a shared
  counter store. TLS certificates are managed manually (0023).
- **Availability / anonymity** (DoS resistance, network-level anonymity) are out
  of scope.

## How to falsify a claim here

Every row above is checkable. "The relay cannot read content" → read
`tacenta-relay`: it moves an opaque `Envelope.payload` and never calls a decrypt
path. "No user enumeration" → read `Accounts::authenticate_*`: one coarse error,
a dummy verify on the miss. "Handles are tenant-namespaced" → the provisioning
handle is `"<tenant>/<user>"`, derived from the session, never client-supplied.
If any of these reads contradicts the claim, the claim is the bug.
