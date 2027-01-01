# The cross-language delivery harness: driver protocol

Each SDK head has a driver: a long-lived program that reads one JSON command
per line on standard input and writes one JSON reply per line on standard
output, in order. The orchestrator (`harness/run.mjs`) starts a local server,
runs one driver per head, and drives every ordered pair of heads through the
same scenarios, so a message sent by any head must arrive, exactly once and in
order, at every other head. One exception: a message held off unread by a
phone that had not yet checked its sender (decision 0162) arrives from the
sender's resend once it does, after any sent later.

A driver uses its head's listed calls (decision 0157, `sdk/SURFACE.md`)
and, where the head has them only in its harness build, the test-only ones:
`awaitingReceipt`, `publishNextList`, `advanceClock`, the accounts with no
phone (`signUp`, `signIn`, `find`, `changePassword`: built only for tests
since increment 17), and an account key held in memory for the phone ops.
The op names predate increment 17's renames and stay as they are:
`signUpPhone` drives `Tenant.signUp`, `resumePhone` drives
`Tenant.resumeSignUp`, `signInPhone` drives `Tenant.signIn`, and `signUp`,
`signIn` drive the calls with no phone. The TypeScript head has no phone
calls in its published module, so its driver runs on the harness build.

Every reply is `{"ok": true, ...}` or `{"ok": false, "kind": "<error kind>",
"message": "..."}`, where the kind is the manifest's TypeScript spelling
(`notFound`, `state`, ...). A person is a `tenant/user` string: what `find`
gives, what `send` takes, and what `from` and `to` are in an item. An
`address` is one device, a `tenant/user/device` string.
Diagnostics go to standard error, never standard output.

| op | fields | reply |
| --- | --- | --- |
| `connect` | `apiKey`, `server` (`127.0.0.1:PORT`) | |
| `signUp` | `user`, `password` | |
| `signIn` | `id`, `user`, `password`, optional `keep`: `{path, store}` | `address` |
| `find` | `id`, `user` | `person` or `null` |
| `send` | `id`, `to`, and `text` or `content` | `sent`: the message's id. `to` is a person, passed on unchecked: a device's address is refused by the SDK as `invalidArgument` |
| `next` | `id`, `timeoutMs` | `item`: `null` on timeout, `{kind: "message", from, id, content, text}` (someone wrote to you), `{kind: "sent", to, id, content, text}` (you wrote it on your other device; `id` is what `send` gave there), `{kind: "delivered", to, id}` (it arrived), `{kind: "unreadable", from}`, or `{kind: "sessionsReset"}` |
| `awaitingReceipt` | `id` | `count`: messages sent and not yet confirmed by the recipient's receipt (decision 0156) |
| `shutdown` | `id` | the client is shut down and forgotten |
| `signUpPhone` | `id`, `user`, `password`, `scalar` (64 hex digits), optional `keep` | `address`. Creates the user, signs this device in as its phone (decision 0162) under an account key held in memory from `scalar`, and publishes its first list. No words are shown: the phone keeps them until `backUp` (increment 14b) |
| `resumePhone` | `id`, `user`, `password`, `scalar`, optional `keep` | `address`. Finishes a phone's sign-up after a stop: a saved list is published, one never signed is signed now; after that, a plain sign-in |
| `backupState` | `id` | `state`: `backedUp`, `ready` (the words are only on the phone) or `due` (and a friend is checked). Until `backedUp`, `addComputer`, `moveToPhone` and `newWords` are refused as `invalidArgument` |
| `backUp` | `id`, `scalar` | `words`: the 13 kept words, once the key of `scalar` has signed. Another key, or words backed up already, are refused as `invalidArgument`; on a computer as `needsPhone` |
| `confirmBackup` | `id`, `words` | the words typed back, each in full or its first four letters; then the phone forgets them. Wrong words are refused as `invalidArgument` and change nothing |
| `setPush` | `id`, `platform`, `token` | on the phone: wake it through `platform`'s (`apple` or `google`) push service when a message waits and it has no connection (increment 16); with neither, stop. A token that is not one, a computer, or a platform the server has no push service for are `invalidArgument` |
| `changePassword` | `id`, `current`, `new` | the client's own call, with the password alone. An account with a phone list answers `needsPhone` once `current` is right (increment 15) |
| `changePasswordByPhone` | `id`, `scalar`, `current`, `new` | on the phone: the account key of `scalar` signs a new password a computer signs in with, given the current one; every session ends, and the computer, if there is one, is signed out by the same request. Another key is `invalidArgument`, a wrong `current` `signInRefused`, a weak `new` `weakPassword`, and a computer `needsPhone` |
| `resetPassword` | `id`, `scalar`, `words`, `new` | on the phone, for a forgotten password: the key of `scalar` and the card of `words` (typed, in full or four letters each) sign it; every session ends, and the computer, if there is one, is signed out by the same request. Words not this account's card, or before the backup, are `invalidArgument` |
| `verifyCode` | `id`, `user` | `code`: this phone's own code (the same whoever `user` is), for `user` to scan. Begins a check of `user`, which `check` finishes |
| `check` | `id`, `user`, `code`, `met` | `user`'s code as scanned, kept once it is theirs, noting `met` (`inPerson` or `video`, as the person said) |
| `alerts` | `id` | `alerts`: `[{id, kind, user}]`, oldest first, until acknowledged; `kind` is `listUpdateMissed` (a message said `user`'s devices changed and the change could not be fetched) or `computerAdded` (`user`'s list now names a computer it did not) |
| `acknowledgeAlert` | `id`, `alert` | the alert with that id is not returned again |
| `checked` | `id` | `checked`: each checked person, `{user, by, met, on}`: `by` is `scan` or `call`, `met` `inPerson` or `video` (as the person said), `on` the day `YYYY-MM-DD`; each null for a check kept before notes; and `held`, true while they are held after moving to a new phone with their words alone (decision 0162, increment 13) |
| `checkByCall` | `id`, `user` | start checking `user` on a video call; refused as `notFound` for a name nobody has, and as `invalidArgument` for someone a call check with did not match |
| `callNumbers` | `id`, `user` | `numbers`: the six numbers to read aloud, or null before both phones have swapped what they need (they do while receiving) |
| `confirmCall` | `id`, `user`, `numbers` | `outcome`: `checked` (kept, as a scan would), `tryAgain` (one more try), or `noMatch` (only scanning works for `user` now) |
| `signInComputer` | `id`, `user`, `password`, optional `keep` | `code`: the code to show, for the phone's `addComputer` (decision 0162, increment 9); or `address` if the phone added this computer before (a kept state), and `id` names the signed-in client |
| `moveToThisPhone` | `id`, `user`, `words`, `scalar`, optional `keep` | `code`: the code a new phone shows for the old phone's `moveToPhone` (decision 0162, increment 12). Binds this device by `user` and the 13 words typed, with no password, under an account key held in memory from `scalar`; words that are not 13, not on the list, or fail their check are refused as `invalidArgument` and nothing is sent. `newLinkCode`, `linkNumbers` and `finishLink` then work as for a computer: `finishLink` returns `address` once the old phone approved and the move is published |
| `moveToPhone` | `id`, `code` | on the old phone, at "Move to a new phone", take the new phone's code; then `linkReady` and `confirmLink`, whose `linked` approves the move with the key of `scalar`. A computer's code is refused here as `invalidArgument`, as a phone's is at `addComputer` |
| `movedAway` | `id` | `moved`: on the old phone, whether the account has moved to a new phone; once true, it wiped itself and the client shut down |
| `signInPhone` | `id`, `user`, `keep` | `address`: signs a phone in again from what it kept, with no password, as the phone its account's list names |
| `recoverOnThisPhone` | `id`, `user`, `words`, `scalar`, optional `keep` | `address`: the old phone lost (decision 0162, increment 13), binds this device by `user` and the 13 words typed, signs a first list naming only it under an account key held in memory from `scalar`, and moves the account here with the words; it starts with nobody checked. Refused as for `moveToThisPhone` |
| `deleteAccount` | `id`, and one of `scalar`, `password`, `words` | on the phone (decision 0177): delete the account, by the key of `scalar`, the password, or the 13 words typed. What the phone kept is wiped and its client stops. A wrong password is `signInRefused`; another key, or words that are not this account's card, `invalidArgument`; a computer `needsPhone`. The TypeScript head's phone, which is only for tests, takes `password` alone and is not wiped |
| `appOpened` | `id`, and for an account with no client here `user`, `keep` | `notice`: on the phone, a person opened the app, which stops a request to delete the account made on the web page; true if they must be told, until `deletionNoticeShown` |
| `deletionNoticeShown` | as `appOpened` | they were told |
| `deletionState` | `id` | `state`: `none`, `waiting` with `due` (`YYYY-MM-DD`), or `stopped`; asking does not count as opening the app |
| `isWiped` | `id`, `keep` | `wiped`: whether the SDK wiped what is kept there |
| `newWords` | `id`, `words` | `words`: on the phone, "Make a new secret words card" (decision 0162, increment 14): `words` are the old card's 13 words as typed; the 13 new words to write down. Words that are not this account's card are refused as `invalidArgument`, and on a computer as `needsPhone`; nothing changes until `confirmNewWords` |
| `confirmNewWords` | `id`, `words`, `scalar` | `{}`: the new words as typed back; a match signs the next list with the new card in it under the account key from `scalar`, and the old card signs the change. Words that do not match are refused as `invalidArgument`, and nothing changes. From then on only the new words move the account |
| `newLinkCode` | `id` | `code`: a new code for a computer, or a new phone, waiting; refused as `invalidArgument` for a minute or two after a link stopped |
| `linkNumbers` | `id` | `numbers`: the six numbers the computer, or the new phone, shows once the phone has scanned its code (while both receive), or null before |
| `finishLink` | `id` | `address`: null until the phone added this computer, or approved this new phone's move; refused as `invalidArgument` once the phone stopped the link, or its time is over; then `id` names the signed-in client |
| `addComputer` | `id`, `code` | on the phone, add the computer whose code was scanned; refused as `invalidArgument` for another kind of code or another account's, and as `needsPhone` on a computer |
| `linkedComputer` | `id` | `address`: on the phone, the computer its list names, for the line it always shows; null if none, and on a computer |
| `computerState` | `id` | `state`: on a computer the phone added, `signedIn`, `endingSoon` (12 days since the phone last signed its list, by the computer's clock), `signedOut` (13 days; sends are refused as `needsPhone`), `removed` (the phone's list no longer names it, asked of the directory at most once a minute; it has signed out) or `signedOutHere`; null on a phone |
| `renewalDue` | `id` | `due`: on the phone, whether to ask "Stay signed in on [name]?" (a week since its list was dated, with a computer listed) |
| `keepSignedIn` | `id`, `scalar` | on the phone, signs the same list again at the next version, dated now, with the account key of `scalar`; `invalidArgument` with no computer, `needsPhone` on a computer |
| `removeComputer` | `id`, `scalar` | on the phone, signs the next list without the computer; `invalidArgument` with no computer, `needsPhone` on a computer |
| `signOutComputer` | `id` | on a computer, signs out here: only an empty marker stays in its sink and the client shuts down; `invalidArgument` on a phone |
| `advanceClock` | `id`, `minutes` | the client's clock for the contact rules (lapses, list dates) moves on by `minutes`, then stands still; harness builds only |
| `linkReady` | `id` | `ready`: whether the numbers can be typed: the computer has answered, or the link's time is over and `confirmLink` says so |
| `confirmLink` | `id`, `numbers`, `scalar` | `outcome`: `linked` (the phone signed, with the key of `scalar`, and published a list naming the computer), `tryAgain` (one more try), or `stopped` (a second miss, which stops the link on both, or typed after the phone's ten minutes, when the new device may instead end by its own clock) |
| `publishNextList` | `id`, `scalar` | this phone publishes its list again at the next version, signed by the key of `scalar`, so a contact's copy is behind until a message brings the new one |

`id` names a client inside one driver. With `keep`, the client keeps its
state through the head's own file sink at `path`, sealed under a test store
whose key and counter live in the file `store`. The store is the driver's own
implementation of the head's `SecureStore`, so it survives the driver being
killed, as a keychain survives an app:

- the file holds the 32-byte key followed by the counter, 8 bytes big-endian;
- a missing file is a new store: a random key, counter 0, written at once;
- every counter change is written to a temporary file and renamed over it
  before the call returns.

`content` is what a message carries (decision 0159), one of:

- `{kind: "text", text}`
- `{kind: "location", latitude, longitude, accuracyMeters, label}`
- `{kind: "paymentRequest", amount, currency, memo, reference}`
- `{kind: "custom", name, data}`, with `data` in lowercase hex
- `{kind: "unsupported"}`

An optional field that is absent is `null`, both ways. `text` on `send` is
`{kind: "text", text}`; on `next`, `text` is the text of a text message and
`null` otherwise. A driver passes content on unchecked, so every refusal is
the SDK's own `invalidArgument`. A command the driver cannot read at all is
`badCommand`, which the harness never expects.

A `next` that times out must not lose what it was waiting for: the driver
keeps the call it started and hands its result to the next `next`.
