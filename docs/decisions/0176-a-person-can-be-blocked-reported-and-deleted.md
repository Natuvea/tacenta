# 0176: A person can be blocked, reported and deleted

Status: accepted, 2026-12-30. In 2.1.0.

## Decision

**Blocking and deleting are the SDK's**, in the shared Rust client, so every
app and the linked computer behave alike: `ContactChecks.block`, `unblock` and
`remove`, on the phone only.

- A blocked person is treated as nobody checked (decision 0162): what they
  send is dropped before it is decrypted, with no receipt; a send to them is
  refused; what was on its way to them is let go. The check itself is kept,
  so unblocking needs no new scan.
- A removed person is forgotten. To talk again, both check each other again.
  Their call-check runs stay counted, or removing them would give a server in
  the middle new guesses.
- Neither is told. To them the phone looks as if it were off.
- Whom the person blocked is kept in the encrypted state on the phone only.
  The records for the computer, or for a new phone, leave these people out.
  So a computer of any version stops too, and a new phone does not hear them.
- The records carry a number that only goes up, and a computer refuses ones
  older than it took last. Otherwise a server could keep some back and bring
  the person back with them after the block. The number is in a place that
  earlier computers read and skip, so those are not protected from this.
  A phone started from an older copy of its state jumps ahead by the clock, or
  the computer would refuse what it sends next. After a move the computer
  starts the count again, and takes only what the new phone's key sent.

**The terms, the age, the report and the words for all of it are our apps'**,
not the SDK's: `apps/policy.json`, which the iPhone and Android apps both read,
with one set of expected reports (`apps/policy-cases.json`). A report is an
email that the person sees whole and sends themself. The app and the server
send nothing. A higher `version` asks everyone to agree again.

## Considered

- **Blocking in each app**, by hiding messages. The sender would still get
  "delivered", the computer would go on showing them, and each app would have
  its own rules.
- **Blocking at the server.** It would learn who blocked whom (decision 0081:
  the server is no policy engine).
- **Telling the computer whom the phone blocked**, to show them there. A
  computer with an earlier SDK would refuse the longer records, and go on
  talking to them.
- **Reports through the server, with proof that a message was sent**
  (franking, decision 0081). Much more to build. A report today proves
  nothing: whoever reads one must know that its text could be made up.
- **Terms and report calls in the SDK.** Other developers' terms and reports
  are theirs, not ours.

## Why

Google asks for blocking, reports and terms in an app where people write to
each other. In Tacenta only people who checked each other can write at all, so
a block needs no list of strangers and no server.

## What it does not do

- The server still sees that a blocked person sends, and holds those messages
  until the phone drops them.
- A blocked person sees no "delivered", and may guess.
- A computer that is off, or from which the server keeps the news, goes on
  with its old list. The phone sends the list again when it changes and when
  the app starts, not until it is received.
- A block made on the old phone while the account is moving to a new one may
  come too late for the new phone, which then shows the person as checked.
- An SDK before this one can't open a state with somebody blocked in it.

## What would reopen this

Groups (a blocked person in a shared group), reports that need proof, or a
phone that must bring its blocked people along when it moves.

## Evidence

`tacenta-client/tests/blocked.rs`, the last two tests in its `facade_phone.rs`,
`the_blocked_round_trip_and_stay_on_the_phone`
in `contact_rules.rs`, `apps/ios/test.sh`, and the Android app's `PolicyTest`
and `AppModelTest`.
