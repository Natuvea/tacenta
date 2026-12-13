# 0160: The client rotates its last-resort key, and the directory limits lookups

Status: accepted, 2026-12-13.

## The fault

open-tacenta records each last-resort handshake it accepts, so that a
replayed initial message is refused, and accepts at most 1024 per last-resort
KEM key. Past that it refuses new handshakes under the key instead of
forgetting old ones (fail-closed). Its documentation names the two remedies:
rotate the key (`rotate_kem`, which gives the new key a budget of its own) and
rate-limit bundle fetches at the directory.

The product did neither. `OpenParty` created one last-resort key with its
prekey store and kept it for the life of the store, and the directory answered
any number of lookups. A lookup hands out one of the target's one-time
prekeys, so 32 lookups empty a device's pool, and a client restocked it only
when it connected. After that, one fetched bundle is enough to make 1024
last-resort handshakes. From then on every first contact that reached the
last-resort path was refused, without end. Anyone able to send to the device
could cause this; inside a tenant, that is any member.

## Decision

1. **The client rotates.** After each poll's decryption the client asks its
   provider to replace the last-resort key if at most 256 handshakes remain in
   its budget (`CryptoProvider::rotate_spent_last_resort`, which defaults to
   `false`; `OpenParty` calls `rotate_kem`). On a rotation the client marks its
   state for saving and republishes: it registers a bundle naming the new key
   and deposits a new one-time batch, through the path a rollback verdict
   already uses (decision 0078), retried on send, drain, reconnect and
   checkpoint until it succeeds. The retired key still decrypts for one more
   rotation, with what remained of its budget, so contacts made from bundles
   fetched before the rotation still open. The app calls nothing new.
2. **An account device may refresh its own bundle.** The directory's public
   `Register` refused every account (`tenant/user`) handle, so an account client
   could not publish a new bundle. It now accepts one case: a registration that
   names the identity already bound to the handle and proves possession of it.
   That is a refresh and binds nothing new; the same key could already replace
   the binding through `Rotate`. Every other registration of an account handle
   gets the same `ReservedHandle` as before, whether the handle is bound or
   not.
3. **The directory limits lookups.** `LookupAs` is limited per proven caller
   handle and the anonymous `Lookup` per source address: 600 an hour, reusing
   the registration throttle's sliding window (decision 0079). `LookupAs` checks
   the limit after the caller's proof and before the tenant check and the
   lookup, so the refusal, `RateLimited`, is the same whether the target exists,
   does not, or is in another tenant. The handle names the tenant, so one
   tenant's callers never use up another's lookups. The client reports the
   refusal as `ErrorKind::RateLimited`; before this, a first `send` would have
   reported it as an unknown recipient.

## The five questions

1. Trusted core: unchanged. The rotation is a product call to a public
   open-tacenta function, and nothing in the pinned tacenta-core changes.
2. Specification: the bound and its two remedies are open-tacenta's own
   documented behaviour. The threshold, the republish and the lookup limit are
   product policy.
3. Reproduction: the tests below drive the real trigger and fail with each
   part switched off.
4. Wire: no new message. `Register` and `RateLimited` exist; only when the
   directory sends them changes.
5. Product coupling: none enters the core. The policy lives in `OpenParty`,
   the client and the directory.

## Considered

- **Rotate when the budget is spent**, on the first refusal. The handshake that
  found the budget spent is lost, and so is every contact made from bundles
  already fetched. A quarter of the budget held back avoids both.
- **Rotate on a timer.** It does not follow the attack. A flood spends a budget
  in seconds, and an idle device would rotate for nothing.
- **A larger budget in the core.** That is a core change, and it only moves the
  point of refusal.
- **Limit per lookup target.** It tracks pool draining more closely, but a
  caller's limit also caps what one account can do across the whole tenant,
  and it matches what the throttle already keys on.
- **A new directory request for bundle refresh.** That adds wire surface where
  narrowing an existing refusal is enough.

## Cost and what is left

- Rotation is relief, not a wall. Someone filling the budget on purpose
  fetches the new bundle too. Each rotation costs them 768 handshakes sent
  through the relay and at least one lookup, and it costs the device one key
  generation and a republish. A contact whose bundle names a key two rotations
  old is refused (`UnknownPrekeyId`), so a sustained flood can still refuse
  contacts that were in flight.
- A client that rotates and fails before saving comes back with the earlier
  store. Every connect and sign-in registers the bundle from the restored
  store, so the directory follows it. Only contacts made from the unsaved
  key's bundle in that window are lost.
- The limit is per caller and per source. Many accounts or addresses
  multiply it, and one source address can be shared by many people behind
  NAT, which only matters for the anonymous `Lookup` that clients from v1.12
  and earlier use. There is no operator setting for the limit yet.
- `find` performs a dispensing lookup, so each call uses up one of the
  target's one-time prekeys. The limit bounds this but does not remove it.
- A republish deposited every one-time prekey the store still held, including
  ones the directory already handed out whose first message had not arrived.
  Such a prekey could be handed out twice, and the second contact failed. This
  was older than this decision (`connect` did the same) and is addressed by
  decision 0161: a deposit names only keys no earlier deposit named.
- An account client running against a directory older than this release
  cannot republish. The rotation still happens on the device, and the
  republish stays pending. `reconnect` and `checkpoint` report the refusal.

## Evidence

- `first_contacts_still_open_after_a_last_resort_budget_is_spent`
  (`tacenta-client/tests/last_resort_rotation.rs`, over a real server): a
  member of the tenant empties an account client's one-time pool and makes
  1024 last-resort handshakes from one bundle. All are accepted, and then a
  new contact through the SDK and a new last-resort handshake from the bundle
  the directory now serves are both accepted.
- `a_lookup_flood_is_rate_limited` (same file): 600 `find` calls are
  answered, then `find` of an existing and of an unknown user and a first
  `send` are all `RateLimited`, while another caller in the tenant is still
  answered. The anonymous `Lookup` stops at 600 per source the same way.
- `only_the_bound_device_refreshes_an_account_bundle`
  (`tacenta-server/tests/audit_handle_claim.rs`): another key, and the bound
  public key signed by another key, are refused `ReservedHandle` and leave
  the bundle as it was. The bound device refreshes it.
- Negative controls, each run on 13 Dec. With the client's rotation call
  disabled, the first test fails because Alice's first contact is refused.
  With the account refresh disabled, the first test fails the same way, and
  so does the refresh test. With the lookup limiter disabled, the flood test
  fails because the 601st lookup is answered. With either half of the
  refresh condition removed (possession, or the bound-identity match), the
  refresh test or the squatting tests fail.
