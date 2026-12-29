# 0169: A signed-in user changes their password

Status: accepted, 2026-12-14.

## The gap

A user could not change their password. Someone who learnt it kept it for
good.

## Decision

1. `Client.changePassword(current, new)` on every head (`change_password` in
   Rust). It is a call on a signed-in client, so a person changes their
   password from inside the app.
2. It needs the current password, even though the client holds it, so
   someone holding an unlocked phone cannot change it.
3. The current password is checked as sign-in checks it, under the same
   throttle and the same key: guesses through a change count against sign-in,
   and the other way round. A wrong one is `signInRefused`, too many are
   `rateLimited`. A new password is checked as at signup (`weakPassword`).
4. On success, every session the user holds ends, and the client keeps the
   new password for when it signs in again by itself. The device carries on
   as it was: its identity and its sessions with contacts do not change.
5. The account protocol gains one request (tag 4, `ChangePassword`) and one
   answer (tag 9, `PasswordChanged`). Every refusal is an answer every head
   already maps, so no error kind is new.

## How it looks to a person

Settings, "Change password": one screen with two fields (the current
password and the new one) and one button. Nothing else asks for anything.
What each answer can say:

| Answer | Words for the person |
|---|---|
| done | "Your password is changed." |
| `signInRefused` | "That isn't your current password." |
| `weakPassword` | "Pick a longer password." |
| `rateLimited` | "Too many tries. Wait a minute and try again." |
| `network` | "No connection. Try again." |

## Threat model

What a password protects today: binding a device to the account (the
account service hands out a session only for the right password, and a
device is bound only with a session), and the client's own sign-in step.
Messages do not rest on it: the relay authenticates a device by its identity
key, and messages are end to end encrypted.

- **A leaked password stops working.** Someone who learnt it can no longer
  bind a device to the account after the change, and a session they took
  with it ends, including one whose sign-in was under way as the change
  landed (on PostgreSQL a session is written only while the password it was
  checked against is still the stored one).
- **A device they already bound stays bound.** Changing the password does
  not remove it. Removing a device is the multi-device work (decision 0162),
  in which an account with a phone signs its computer out with the change.
- **Guessing gains nothing.** The check shares sign-in's throttle and gives
  sign-in's coarse answer, so it is not a second way to guess, and it does
  not tell a caller whether an account exists any more than sign-in does.
- **No property rests on the server's honesty.** A dishonest server could
  accept any password already; what protects messages is the identity keys,
  which this does not touch.
- **A forgotten password cannot be reset.** Users have no email, and a reset
  needs a way to prove it is the same person. That is its own decision.
  Decision 0162 (increment 15) makes it for an account
  with a phone: the phone's account key and the 13 secret words together
  set it, and the change described here is then the phone's alone, with
  its account key as well as the current password.

## When the answer is lost

If the network fails after the change is asked for, the client cannot tell
whether the server made it. It then keeps the new password as unconfirmed:
when it next signs itself in and the old password is refused, it tries the
new one, and keeps it if it works. A refusal (`signInRefused`,
`weakPassword`, `rateLimited`, `invalidArgument`) means nothing changed and
leaves nothing unconfirmed. The app shows the failure; trying again is
refused as `signInRefused` if the first one went through, and the person
then knows the new password is the one.

## Review

A fresh read of the first version found three things, fixed:

- On PostgreSQL a sign-in with the old password already under way when the
  change committed could still write a session the change never ended, and
  two changes made with the same current password could both succeed. Now a
  sign-in writes its session only while the hash it checked is still the
  user's, under a share lock on the row, and a change replaces only the hash
  it checked.
- A lost answer left the client with the old password (above).
- The conformance conversation did not refuse a weak new password; it does
  now, in every language.

## What is left

- The plain path, a client signing itself in again after a change that was
  answered, is not driven mid-session by a test; it reads the same field
  the change sets, and the lost-answer path through it is tested.
- On the in-memory store a crash between the change and the next snapshot
  brings the old password back, as for any account change there.
- On PostgreSQL the throttle counts in the server's memory, as sign-in's
  does (decision 0042).
- An older server does not know the request and refuses it as a malformed
  one. A release deploys the server before the SDK is published.

## Evidence

- `tacenta-accounts/tests/password_change.rs`: the new password signs in and
  the old one does not; the user's sessions end and another user's do not;
  a wrong current password, a weak new one and an unknown user change
  nothing; guesses through a change and through sign-in throttle each other.
- `tacenta-accounts/tests/pg.rs`, `a_password_change_works_on_postgres`: the
  same on PostgreSQL 16, sessions deleted;
  `a_password_change_wins_over_a_sign_in_already_in_flight_on_postgres`
  holds a change open while a sign-in and a second change with the old
  password run, and both are refused with no session left.
- `tacenta-client/src/facade.rs`, unit tests: after a change whose answer
  was lost, the client signs itself in again with the new password and
  keeps it; a refused change leaves nothing unconfirmed.
- `tacenta-client/tests/facade.rs`,
  `a_password_change_needs_the_current_one_and_ends_the_old_one`: through
  the client over a real server, the error kinds, the old password refused,
  the client carrying on.
- The conformance conversation, in TypeScript, Swift and Kotlin, which runs
  against hosted Tacenta at every release: a wrong current password refused
  as `signInRefused`, a weak new one as `weakPassword`, the old password then
  refused at sign-in, a message
  after the change.
- The surface manifest names the call on every head, checked against each
  head and against the generated Swift and Kotlin.
- Eleven negative controls (the current password not checked, sessions kept,
  a failure not counted, the throttle not asked, a weak password taken, on
  PostgreSQL sessions kept, the hash not stored and a failure not counted,
  a wrong password answered as a server error, the request's fields swapped,
  the answer's tag reused) were each caught, with the unmutated tests passing.
