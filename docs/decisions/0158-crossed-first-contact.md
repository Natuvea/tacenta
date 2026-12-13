# 0158: A crossed first contact converges

Status: accepted, 2026-12-12.

## The fault

Two people open a session with each other at once: each fetches the
other's bundle and sends before hearing from the other. Each first message
reaches a party that already holds a session it opened itself, and the
responder path replaces it. So Alice now holds the session Bob opened, and
Bob the one Alice opened, while each goes on sending under the one it holds.
Neither can read the other: the first message one way is lost (reported
unreadable since decision 0156), and every later message in that direction
fails the same way. The released client (v1.12.7) has the fault; it drops
such a message without a report.

Found by the harness's parallel stage (every pair sends a burst both ways at
once) and reproduced in one test on every run.

## Decision

`OpenParty` keeps, per peer, the sessions a newer one replaced: newest
first, at most `PREVIOUS_SESSIONS` (4), all under the peer's same identity
key. A message the current session cannot read is tried under each kept
one, and the one that reads becomes current, the session it replaced kept
in turn. Both sides then send and read under one session. Signal keeps
previous session states for the same reason.

Trying a kept session is safe: the core decrypts against a copy and
commits nothing unless the message authenticates (`Session::decrypt`), so a
session that cannot read is left as it was.

## Cost

A replaced session's keys stay on the device until four newer
replacements push it out or the client is cleared. Forward secrecy for
those keys is that much weaker: a device seized while a session is kept
gives up the messages that session could still read. Four bounds how long
that lasts; one would cover a single crossing.

## Stored state

The kept sessions are saved after the current ones, as a count and, per
peer, the name, the device and the sessions, so a crossing still heals after
a restart. The section is written only when a session is kept: otherwise the
blob is byte for byte the earlier format, which released clients read, so a
rollback keeps every state but one caught mid-crossing. On import a kept
session must sit beside a current session for the same peer, under the same
identity key, and there may be no more than four; anything else is refused.

## Evidence

- `a_crossed_first_contact_converges` (tacenta-core, `crypto::open`): both
  open at once; each first message, the next one each way, and three more
  rounds after an export and import all read. Its control, the same crossing
  with the kept sessions dropped, does not read.
- `first_contact_from_both_sides_at_once_loses_nothing_and_reports_nothing`
  (client facade, over a real server): 50 messages each way sent at once,
  then three rounds; nothing lost, nothing reported unreadable.
- `kept_sessions_are_checked_on_import`: a kept session under another
  identity, and five kept sessions, are refused.
- `an_export_without_kept_sessions_is_the_earlier_format`.
- Negative control: with kept sessions never tried, both of the first two
  tests fail.
- The four-head harness: 16 pairs, tenants, refusals and the parallel stage
  pass on the rebuilt heads.

## Not yet

- A crossing repeated more than four times before either side reads is not
  covered.
- A client rolled back to v1.12.7 while it holds a kept session cannot load
  its state.
