# 0177: A person can delete their account

Status: accepted, 2026-12-30, with 30 quiet days for the web page. In 2.1.0: the
server and the gateway, switched off by default (`TACENTA_ACCOUNT_DELETION`,
`GATEWAY_ACCOUNT_DELETION`), the SDKs' part and the example apps'. The web page
is not part of this repository.

## Decision

**In the app, on the phone, at once.** `Devices.delete_account` asks the
server's provisioning service to delete the account. The request names the
account by its handle, as a returning phone does, and needs no API key: a
revoked one must not keep a person from deleting. The server deletes only when
both are true:

1. the phone the account's list names proves its identity key over the
   connection's challenge; and
2. one of these is right: a signature by the account key (the fingerprint or
   face), a signature by the recovery key (the 13 words), or the password,
   under the sign-in throttle. The last two are for a phone whose fingers or
   faces have changed, which loses the account key.

An account with no list has no phone to ask, and goes the web way below, since
its password alone adds a device to it. The signature covers the challenge, the
handle and its own purpose, so it is good once, for that account, and nothing
else. Every refusal reads the same, except too many tries.

**On the web, by someone whose phone is gone: the organisation's name (Tacenta
filled in), the username and the password, then 30 quiet days.** A right
password alone deletes nothing. It stores a request with the day it falls due.
**If a person opens the app on the account's phone before that day, the
request stops**, and the app says that someone who knows the password asked.
Otherwise the account is deleted. Asking again while a
request is waiting keeps its first day. After one was stopped, the page says
so, and asking again starts 30 new days.

- Opening the app counts for both accounts it holds, not only the one in use:
  the app tells the server so for each.
- The app connecting by itself, woken by an alert, does not count. A lost
  phone that is still on would otherwise stop its owner's request each time a
  friend writes. The server keeps, beside the
  user, that the account's app says when it is opened; until it has said so
  once, any connection by the phone counts. A move to a new phone clears it.
- Once a day, from noon UTC on, the server wakes such an app's phone if its account has a request, with the
  same empty wake as for a message, and the app shows an alert: someone asked
  to delete this account; open the app to stop it. **So the web page opens
  only once alerts work, and with an app that does all of this.**
- For an account with no list, any of its devices connecting stops it.
- The page never asks for the 13 words, and says so.

**The name is retired.** A deleted username is kept so that nobody can take it
and be mistaken for the person who had it. To sign-up it is a taken name.

**What is deleted at the server:** the user row, password hash and sessions;
every device's identity key, prekeys, recovery key, generation and record; the
signed device list and its key log; messages waiting for the account; its
records keys; its push tokens; any web request.

**What stays:** the retired name, with a hash of each of its devices' public
keys; messages already sent, waiting for or held by other people; backups,
until they age out (up to 15 days); a report somebody emailed.

**People are told the same thing in three places**, the confirm screen, the
web page and the privacy policy: what is deleted, that the name is kept, how
long backups last, that friends keep the messages they have, and that the web
way takes 30 days. The name is kept with a fingerprint of each of its devices'
keys, so that they can be told the account is gone. A copy of the backups kept elsewhere must age out in the
same time, or these words change first.

## How it holds together

- The accounts store is the truth. In one transaction it deletes the user and
  writes `retired_names`, with no time. Sign-up looks there after its insert,
  in the same transaction, so a sign-up at that moment loses.
- **Then one clean-up** removes whatever belongs to a retired name from the
  accounts store (a restore brings the user row back), directory, relay, push tokens and link windows. It runs with the deletion
  before the answer, at every start after the journal is replayed and before
  listening, and once an hour. So a crash, a send that slips in, or a lost
  answer from the database is put right without a new kind of journal record.
- The directory holds the set of retired handles in memory. Under its own lock
  it refuses to bind a device, or store a list, for one of them. This check
  stands in front of the modelled rule and leaves the core alone.
- A device's connection is checked against its binding at each request and
  before each notification, not only when it opens. So a phone that changes
  its key connects again.
- With accounts kept in memory, the accounts snapshot is written before
  anything else is removed, and so before the answer: a crash after that finds
  the retired name and finishes the work.
- **Switched off**, the server refuses a phone's deletion as it refuses any
  other, before it looks at a password, and carries out no web request. All
  the rest works.
- **A web request** is a row beside the user, written by the gateway, which
  shares the accounts database. Opening the app marks it stopped; it goes when
  the app has shown the notice. The app repeats "opened" until the server
  answers that it is stored. For an older app the server keeps the handle and
  tries again.
- **Requests that are due** are carried out in the hourly round, never in the
  first day after a start. Each transaction begins by deleting its own request
  while it is still due and not stopped, and does nothing if there is none. If
  any "opened" is still to be stored, that round deletes nobody.
- **A restore** takes the retired names from the live database if it can be
  read, otherwise from the newest backup, whichever backup is restored, and
  gives every web request 30 new days.
- **One release ships first, before anything can delete:** the tables, the
  clean-up, the refusals, and storing that a person opened the app. An older
  server knows none of these, and does not start on the new tables. Going back
  further than that release brings deleted accounts back.

## What each device does

- **The phone** notes that it is deleting once the proof is in hand, just
  before it sends, and clears the note on any refusal. It never sends the
  deletion twice by itself.
- **"Is my account deleted?"** is a separate question. The server answers yes
  only to a device that proves a key whose hash is kept with the retired name;
  to anyone else it says what it says for an unknown name. A phone with the
  note signs in at the next start. If that works the account is there, and the
  note goes. If the server refuses it, the phone asks: yes, it wipes itself; no
  answer, it says so and asks at the next start; no, it gives the ordinary
  refusal and keeps the note, for it is not signed in, and a server that
  refuses for a while must not make it forget. A server too old for the question
  closes the connection, which counts as a no. A phone left running asks when
  the server refuses its connection.
- The note is one bit in the encrypted part of the saved state, and only while
  it is set. A state without it reads as before in an earlier SDK, which
  refuses one with it. A copy of the state from before the person asked has no
  note, so that copy is told and not wiped.
- A phone or computer without the note, refused at sign-in, asks it too. Told
  yes, it says so and offers to clear itself. It never wipes on the server's
  word alone, or a server could wipe anyone.
- **The app** keeps its own note in that account's settings, written before it
  asks and removed last. After the SDK has wiped itself, it clears that
  account's chats, pictures and settings, and opens the other account if there
  is one. At a start with the note there, it clears them only if the SDK's
  state is already wiped (`KeepState::is_wiped`). Otherwise the question above
  decides: a sign-in that succeeds clears this note too, and a refused or
  unanswered one keeps it, as the SDK does. A refusal of the deletion itself
  clears it.
- **A linked computer** stops working with the account. The phone says only
  what holds for old versions too: chats on the computer stay until deleted
  there.
- **Friends** are not told. A new message fails and says the account can't be
  reached. One sent shortly before stays without a delivered mark, and one
  to a person waiting for a new check stays waiting. The friend,
  the check and the chat stay until they delete them.

## Considered

- **A web page that deletes on the password alone.** Anyone who learns or
  guesses it could destroy the account. For an account with a phone, a
  password alone sets nothing (threat model, section 4).
- **The 13 words on the web page.** Real proof, but it teaches people to type
  them into a web page, and anyone who gets them can take the account. A
  person who has them can move the account to a new phone and delete it there.
- **Email us.** Google allows it. We hold no email address for a user, so an
  email proves nothing, and whoever reads it would have to guess.
- **Any connection stops a web request.** Simpler, but it fails a lost phone
  that is still on, the very case the page is for.
- **An undo period in the app.** The person is there and has shown their face
  or finger. It would keep data they asked us to delete.
- **Freeing the name.** Friends know a person by name and by key. A newcomer
  with the name would inherit their chats and blocks on friends' phones.
- **Keeping only a hash of the name.** Names are short enough to guess, so it
  would hide little and sound like more than it is. A device's key is random,
  so its hash does hide it.
- **A signed "deleted" notice for friends and the computer.** It would let
  them believe it without trusting the server. It is a new signed message,
  outside the model in decision 0162.

## What it does not do

- Someone with the password can delete the account of a person who does not
  open the app for 30 days and gets no daily alert or misses it. None comes
  when the phone is off or offline, alerts are off, the app has not connected
  for 60 days, an iPhone's app was swiped away, or the account is the one on
  the phone that is not in use. An older app stops a request but shows no
  notice.
- Someone who has the lost phone and can unlock it can stop the owner's web
  request. With an older app, a lost phone that is still on stops it when a
  friend writes.
  The page says to erase the phone first.
- An account with no list belongs to whoever has its password: they can make
  their own device its phone, and delete at once.
- Someone who holds the unlocked phone and the password, or whose finger the
  phone knows, can delete the account at once.
- A person who has the phone, but whose fingers or faces changed and who has
  neither the words nor the password, cannot delete. Neither can one who has
  lost the phone, the password and the words. Nothing shows the account is
  theirs, and it stays.
- A server that wants to destroy or keep an account can. This is no new power.
- If the server is lost, an account deleted since the newest surviving backup
  comes back.
- A request that the server carries out late, after its phone gave up and signed
  in again, still deletes. The phone took the sign-in to mean that nothing was
  deleted, so it does not wipe itself, and its person clears it.
- PostgreSQL keeps deleted rows until it reuses the space, and the disk may
  keep deleted files. The phone's secure store keeps the account's leftover
  keys, which open nothing.

## What would reopen this

Groups, an email address on an account, or phones lost often enough that 30
days is wrong.
