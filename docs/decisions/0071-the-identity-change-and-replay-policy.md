# 0071 — the identity-change and replay policy

> Note (2026-12-13): two gaps this record names as absent, last-resort replay
> marking and one-time prekey replenishment, are no longer absent. See "Note
> (2026-12-13)" at the end; the text between is left as written.

## Why this exists

Gate 4 of the verified-core gates is one line: *"Identity-change and replay policy."* The
enforcement was built without it. `AUTHENTICATION-BOUNDARY.md` and
`check_authentication_boundary.py` fail the build on a receive path that commits
state before authenticating, and the authenticate-then-delete ordering was fixed
on 2026-07-27 — but **nothing wrote down what the enforcement is supposed to
guarantee**, so there was no statement for the registry and the tests to be
checked against.

This is that statement. It describes what the code does today, not what would be
desirable, and it separates three things the absence of a policy had let blur
together: what is **enforced in code**, what is **documented but unenforced**,
and what is **absent**.

## Replay of an initial (prekey) message

**A repeated initial message is expected, not an attack.** An initiator repeats
its initial message on every message until the peer answers, which the Double
Ratchet specification recommends so a lost or reordered first message does not
strand the conversation. Any policy that treated repetition as hostile would
break the recommended behaviour.

So the rules are:

1. **On an established session, an initial message is accepted only if it is the
   one that established that session.** The responder stores the initiator
   ephemeral it established from and compares; anything else is
   `NotARepeatedInitial`. This is a *session-routing* check, not an anti-replay
   check, and calling it one would be an overclaim: it decides which session a
   message belongs to, and then the ratchet decides whether the message is fresh.
2. **A prekey named by an initial message is read, never consumed, until the
   ciphertext authenticates.** Consuming on the way in let anyone holding a
   published bundle burn one-time prekeys with a message they could not have
   written. Deletion happens once, at the end, after the tag verifies.
3. **A one-time prekey is consumed exactly once.** A later initial message
   naming a consumed identifier is refused with `UnknownPrekeyId`.

### The gap this policy has to state rather than hide

**Rule 3 protects only while one-time prekeys last, and they are finite and
never replenished.** `OpenParty` publishes with thirty-two; replenishment is not
implemented. Once they are exhausted, a bundle carries no one-time curve prekey
and falls back to the reusable last-resort KEM key — and on that path
`establish_responder` performs no lookup and no consumption at all. A replayed
initial message then derives the same shared secret and opens a fresh duplicate
session, every time, with nothing marking the last-resort key as used.

This is sound in the narrow sense — the attacker learns nothing and cannot
decrypt anything they could not already — but it is unbounded session creation
from one captured message, and it is a real difference between the first
thirty-two first-contacts and every one after.

It was already named (*"last-resort replay marking … undefined"*) and
`key-deletion.md` already names the replenishment half. **This policy does not
close either. It states them as the known boundary of rule 3**, so that a reader
of the enforcement is not left inferring a guarantee that stops after
thirty-two peers.

## Replay of an ordinary ratchet message

**A replayed ratchet message is refused, and it is refused by the authenticator
rather than by a replay rule.** The message key was spent and removed when it was
first used; a replay finds nothing stored, derives the wrong key at the current
counter, and fails the AEAD tag. Every state change the attempt made is
discarded, because the whole receive runs against a candidate that is adopted
only on success.

Stated plainly, because the mechanism matters to anyone reading for a replay
check and not finding one:

- **Skipped message keys are one-use.** Taking one removes it.
- **The store is bounded twice** — per chain (`MAX_SKIP`) and in total
  (`MAX_SKIPPED_STORE`) — and in the classical ratchet also **expired by age**
  (`MAX_SKIPPED_AGE`, counted in received messages, since nothing here can read
  a clock). The sparse post-quantum ratchet bounds but does not age.
- **There is no error that says "replay."** The observable outcome is an
  authentication failure. This is deliberate: a distinct replay error would tell
  an attacker that a particular ciphertext was previously delivered, which is
  more than a refusal should reveal.

## Identity change

**Identity is bound at establishment and never revisited within a session.** The
associated data fixes both identity keys when the session is created, so a peer
whose identity key changes mid-conversation does not produce a session that
silently continues under a new key — it produces messages that fail to
authenticate. That is the enforcement, and it is a consequence of the binding
rather than a check.

**Change is handled at the directory, not the session.** Registration is trust on
first use: a new name binds, a matching key refreshes, and a mismatched key is
rejected while the existing binding stands. Rotation is permitted but must be
authorized by the **currently bound** key and demonstrate possession of the new
one — never by a past binding (decisions 0019, 0024, 0041).

**`PublicState::peer_identity` reports; it does not decide.** Its doc comment
says it is "used to detect a changed peer identity", and nothing in the library
consumes it. Whether a changed key is "the same contact with a new device" or an
impostor is an application judgement, and the library declines to make it. The
comment overstates what the field does and should be read as naming its
*purpose for a caller*, not a behaviour of the library.

## The three-column summary

| | |
|---|---|
| **Enforced in code** | authenticate-then-delete ordering; candidate-and-commit on every receive path, checked by the boundary registry; `NotARepeatedInitial` for a different initial on an established session; `UnknownPrekeyId` for a consumed one-time prekey; one-use skipped keys with per-chain and total bounds; age expiry in the classical ratchet; directory trust-on-first-use; rotation authorized only by the current binding |
| **Documented, not enforced** | prekey-identifier uniqueness (a `Vec` does not enforce it; `next_id` exists so replenishment can continue correctly, and nothing checks it); `PublicState::peer_identity`'s stated detection purpose |
| **Absent** | last-resort-key replay marking; one-time prekey replenishment; any cross-session replay tracking; any mid-session identity-change detection or warning; age expiry in the sparse post-quantum ratchet |

## What this policy does not claim

It does not claim replay is impossible. It claims replay of a *ratchet* message
fails authentication, and replay of an *initial* message is bounded by one-time
prekey supply and unbounded past it.

It does not claim the library detects identity change. It claims a changed
identity cannot continue an existing session undetected, and that deciding what a
change *means* is the application's.

It does not extend to group messaging or multi-device, neither of which exists.

## What would reopen this

- **Last-resort replay marking, or prekey replenishment.** Either narrows the gap
  above; both together close it. This policy should be edited, not appended to,
  when they land.
- **Safety-number-change UX** (already an open backlog item). The moment the
  product warns a user that a peer's key changed, "the library declines to judge"
  stops being the whole story and the division of responsibility needs restating.
- **Age expiry reaching the sparse ratchet.** The asymmetry with the classical
  ratchet is currently unexplained rather than justified.

## Note (2026-12-13)

This record was written on 2026-08-04 and describes the code of that date. The
sections above are left as they were written. Where they disagree with this
note, this note is what the tree and its pinned tacenta-core (`f9225cd8`, the
`open-tacenta` entry in the root `Cargo.toml`) do. The record asked to be
edited, not appended to, when these gaps closed. A dated note is used instead,
so that the earlier reasoning stays readable.

**One-time prekeys are replenished.** When `OpenParty` publishes its bundle and
fewer than eight one-time prekeys of either kind remain, it tops the store back
up to thirty-two (`REPLENISH_BELOW` and `ONE_TIME_PREKEYS` in
`crates/tacenta-core/src/crypto/open.rs`). The client publishes on connecting
and on republishing, and offers the directory a batch of one-time bundles,
which the directory dispenses one per lookup (decision 0074). The last-resort
path is therefore rarer than "every first contact after thirty-two", but it is
still reached when a device is asked for more first contacts than it has
deposited between publishes.

**Last-resort handshakes are marked, and the record fails closed.** The pinned
tacenta-core keeps a replay record for each last-resort key. It identifies a
handshake by the shared secret the handshake derives, not by the bytes of the
initiator's ephemeral key, so two spellings of one ephemeral key are one entry.
A handshake it has already accepted is refused with `ReplayedLastResort`. Each
key has a budget of 1,024 distinct accepted handshakes over its lifetime. A new
handshake that names a key whose budget is spent is refused with
`LastResortRecordFull`, before anything is decrypted or changed, and nothing is
evicted. A replayed initial message on this path therefore opens no second
session. The sentences above about a "fresh duplicate session, every time" and
"unbounded session creation from one captured message" no longer describe the
tree.

**What it costs.** Failing closed trades a replay path for an availability one.
Anyone who holds the published bundle can complete last-resort handshakes under
fresh identities cheaply, so anyone can spend a key's budget. After that,
legitimate first contacts that arrive by the last-resort path are refused until
the key is rotated, and an attacker who keeps fetching the bundle can spend the
fresh budget as well (tacenta-core, LIM-19). The relief that holds is keeping
one-time prekeys stocked and limiting how fast bundles are fetched. This tree
does the first. It does not do the second: the directory's throttle covers new
handle registrations, not lookups. Nothing in the SDK calls `rotate_kem`, so
nothing in it resets a spent budget. The refusal also depends on the persisted
record being written in order and not rolled back (decision 0078).

**Read the rest of this record accordingly.** In "The three-column summary",
last-resort replay marking and one-time prekey replenishment belong in the
"Enforced in code" row, not the "Absent" row. In "What this policy does not
claim", replay of an initial message past the one-time prekeys is refused, not
unbounded, within the budget and ordering limits above. In "What would reopen
this", both items have landed; the record still does not claim that replay is
impossible.
