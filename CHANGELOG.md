# Changelog

One section per release tag, newest first; the section for the next tag
sits at the top under its version before the tag exists, and
`tooling/check-versions.sh` refuses a tag without one (`docs/releasing.md` has
the order of a release). Dates are the day the tag was pushed. Earlier tags
(v1.0.0 to v1.1.2) predate this file; the commits carry their story.

## v2.1.1 (2027-01-01)

- **The server wakes Android phones.** Google refused each wake, because the
  server wrote `bearer` where Google reads only `Bearer`. Messages still came
  when the app was opened. iPhones were woken. Do: if you run your own server
  with Firebase, update it. The SDK is the same as 2.1.0.

## v2.1.0 (2027-01-01)

- **Block or delete someone checked.** `ContactChecks` has `block`, `unblock`
  and `remove` in Swift and Kotlin, and `Checked` has `blocked`. Nothing a
  blocked person sends is shown, nothing goes to them, and they are not told.
  The phone's computer stops too, also one with an earlier SDK. Phone only.
  Once somebody is blocked, an earlier SDK on the phone can't open the saved
  state. Don't go back to one, on the computer either. Do: if you make a
  `Checked` yourself, in a test say, give it `blocked`.
- **An open app keeps its connection to the directory.** It made a new one
  each minute, so two phones on one network could reach the server's hourly
  limit, and signing in then said `rateLimited`.
- **The example apps** ask people to agree to the terms before they start,
  link to the terms and the privacy page, and show a profile for each friend,
  with Block, Report and Delete friend. The words, the links and the address
  for reports are in `apps/policy.json`.
- **The example apps**, built with an API key, let a person join another
  organisation with its code, on the first screen or later in Me. They keep
  both accounts on the phone and can switch between them.
- **The iPhone example app** draws only the messages on the screen, so a chat
  with thousands of messages, or with very long ones, opens and scrolls without
  a stop or a blank screen. It shows the beginning of a very long message, with
  Read all for the rest. Searching with such a message on the phone works on
  both example apps. Do: if your app puts a long chat in a SwiftUI `LazyVStack`,
  use a `UITableView` as `MessageList.swift` does, and limit how much of each
  message it shows. A new message no longer takes a reader who scrolled back to
  the end: a button there shows how many are new, or a down arrow from more
  than two screens back.
- **The Android example app** draws only the messages on the screen, so a chat
  with thousands of messages, or with very long ones, opens and scrolls without
  a stop. It shows the beginning of a very long message, with Read all for the
  rest. Do: if your app draws every message of a chat, use a `ListView` or a
  `RecyclerView`, and limit how much of each message it shows. A new message
  no longer takes a reader who scrolled back to the end: a button there shows
  how many are new, or a down arrow from more than two screens back.
- **The Android example app** now shows alerts on Android 11 and 12 too, from a
  server that sends them. Hosted Tacenta sends them only to our own Tacenta app.
- **The server is ready to delete an account, and it is switched off**
  (decision 0177). On hosted Tacenta nobody can delete one yet. Once it is on, a
  person's phone deletes their account at once, and a web request with the
  password alone does after 30 days in which they did not open the app. A
  deleted username is never free again.
- **Do, if you run your own server:** back up the database and the data folder
  first. 2.1.0 changes the database when it starts, and an older server does not
  start on it afterwards. Deleting accounts stays off until you set
  `TACENTA_ACCOUNT_DELETION` and `GATEWAY_ACCOUNT_DELETION` (`README.md`).
- **A person can delete their account from the app**, where the server lets
  them. On the phone, `Devices` has `deleteAccount`, with a face or finger, the
  password or the 13 words, and what the phone kept is wiped. `appOpened` tells
  the server that a person opened the app, which stops a request made on the
  web page; `deletionNoticeShown` says that they were told, and
  `deletionState` is for an app woken in the background. `Tenant` has
  `appOpened` and `deletionNoticeShown` for the other account an app keeps on
  the phone, and `KeepState.isWiped` tells an app, when it starts, whether the
  SDK wiped what is kept there. Every SDK has a new
  error, `accountDeleted`, when the server says that the account is gone. Do:
  where your app handles each error by itself, handle this one, and never clear
  an account because of it alone: only the person may, unless this phone asked
  for the deletion. After a deletion that got no answer, an earlier SDK can't
  open the saved state until this one has signed in again. Both example apps
  have Delete account in Settings, which fails where the server has it off.
- **A relay connection ends when its device is no longer the one bound**, after
  a move to a new key say. The SDK connects again by itself.
- **A network that goes silent no longer holds the app up for minutes.** When
  nothing moves for 20 seconds while the server owes an answer, the SDK
  connects again and repeats what it asked. A message is shown once. Below about
  64 kbit/s one of more than about 150 KB may be sent twice or not arrive.
  Signing in or up fails as `network` after 15 seconds without an answer. An
  app that only waits for messages asks the server every 30 seconds, so it
  notices too: before, new messages stayed away until it was opened again.
- **Messages waiting to be sent again no longer hold each other up.** One that
  failed made all the others wait longer, and on a bad network they could
  arrive too late to be read.
- **Messages that never reached the server go before newer ones.** After
  a pause a new message went before them, and in a busy chat the older ones
  could then arrive too late to be read. One over 64 KB, or one that failed
  several times, still lets newer ones pass.
- **Alerts turned off stay off** if the connection drops just then, or if a
  request to turn them on, held up by the network, arrives later. The server
  forgets a phone's push token 60 days after the app last gave it. A wake that
  Apple or Google did not take is tried once more after 30 seconds, and if that
  fails too the next message tries again. The server's log says why, the same
  line at most once an hour.
- **Updates the pinned core**, which fixes GHSA-6f9j-rf77-5qww: in a very
  one-sided conversation, the renewal of a session's post-quantum keys could
  stop for good. Messages kept arriving, and no key or message was exposed.
  Do: update the apps on both sides of a conversation.

## v2.0.1 (2026-12-29)

- **Android: an app no longer crashes as it starts on a phone with 16 KB memory
  pages.** The SDK now brings JNA 5.17.0. With 2.0.0, which brings JNA 5.14.0,
  such a phone closes the app at the SDK's first call. Do: move to 2.0.1.
- **The README on npm is short**, with an example near the top. The details of
  the secure stores and of building it yourself have their own pages.
- The Swift package installs from its address,
  `https://github.com/Natuvea/tacenta-swift`.
- The example apps build the way the App Store and Google Play take them
  (`apps/store-build.sh`), with an icon and their licences in Settings. The
  Android one targets Android 16.

No call changed, and nothing changed on the server or in what is sent or saved.

## v2.0.0 (2026-12-29)

### What breaks, and what to do

- **Every user account on the hosted server is deleted at the switch-over to
  this release, with its waiting messages.** People sign up again, on a phone.
  Organisations, their logins and their API keys are kept. Do: tell your users,
  and update every app that day. An app on 1.15 or earlier finds its account
  gone, and people with the new app can't check or write to anyone on it.
- **An account belongs to a phone** (decision 0162). `signUp` is in Swift,
  Kotlin and Rust, for phones; TypeScript no longer has it. A computer signs in
  with `signInComputer` and shows a code, and the phone adds it. The phone needs
  iOS 15 or Android 11, or later, with a face or fingerprint set up. Do: make
  sign-up a step of your phone app, and give it a new `KeepState`, not the one
  an older version of the app saved.
- **An organisation signs up at most 200 users an hour**, as before, and now
  everyone signs up again. Past that, `signUp` answers `rateLimited`. Do: have
  people try again later. On your own server,
  `TACENTA_USER_SIGNUPS_PER_TENANT_HOUR` raises it.
- **People write only to people they checked**, on the phone, by scanning a code
  or on a call. `send` to anyone else is `notChecked`. Do: add a screen for it.
- **`send` takes a person, not a device**, `messages()` gives a new item, `Sent`,
  and `from` and `to` are text. Do: pass `bob` or `acme/bob`, answer with
  `send(message.from, ...)`, and handle `Sent`.
- **`noPlatformKey` is now `deviceNotSecureEnough` and `deviceLockChanged`**, and
  several other errors have another kind. Do: look for the kinds you handle in
  "Changes" below, which gives the old and the new. `sdk/SURFACE.md` says what
  each kind means now.
- **The plain keychain store is gone** from TypeScript and Rust. Do: use
  `touchIdStore` on a Mac and `tpmStore` on Linux and Windows.
- **Saved state does not go back.** A state this release saved does not read in
  an older one, and an older server does not start on a database this one has
  migrated.
- **If you run your own server, its users must sign up again too.** The update
  keeps their old accounts, but those have no phone, so nobody with the new app
  can check or write to them, and their names stay taken. Do: tell your users
  first, and update every app that day. Then, with the server stopped: back up
  the database and the data directory together; delete every row of `sessions`
  and `users`, which keeps tenants and API keys; empty the data directory; and
  start this release. This also deletes the messages still waiting. If accounts
  are not in PostgreSQL, the data directory holds the tenants too, and emptying
  it deletes them.
- **If you run your own server, creating a tenant needs PostgreSQL.** The
  account service refuses it now, and the gateway's `POST /v1/tenants` does it
  (decision 0175). Do: build the server and the gateway with the `postgres`
  feature, and name the same database in the server's `TACENTA_DATABASE_URL`
  and the gateway's `DATABASE_URL`. A gateway with no `DATABASE_URL` refuses,
  with `503` and `no_shared_accounts`. If you kept accounts without PostgreSQL
  until now, they are not moved into it: the server starts with none of its old
  tenants, users or API keys, so create the tenants again and give each app its
  new key.

### Changes

- A phone's `signIn` answers `signInRefused` for a saved state from before its
  sign-up was finished (`resumeSignUp` finishes it) or from 1.15 or earlier. If
  an app stopped during a recovery, call `signIn`: it works if the recovery
  reached the server. If it is refused, the 13 words are typed again.
- The CLI installers check the download against the published `SHA256SUMS`
  and install nothing if it does not match.
- The server copes better with very many open connections.
- Tenants are created through the gateway (`POST /v1/tenants`). The account
  service takes that request only when the server is started with
  `TACENTA_TENANT_SIGNUP=open`, for local development (decision 0175). A
  gateway without PostgreSQL refuses tenants and API keys (`503`,
  `no_shared_accounts`). Before, it answered with a key that the server did not
  know. It can't tell whether the server uses the same database: name the same
  one in both.
- Android: the package now carries the rules an app's shrinker (R8) needs, and
  brings the coroutines library its `Flow` comes from, so an app adds neither.
- What a person sends from their phone now shows on their computer, and the
  other way round (decision 0162). Before, each device showed only what was
  sent from it. `messages()` gives it as a new item, `Sent { to, content,
  id }` (`{ kind: "sent", ... }` in TypeScript), with the id `send` returned
  on the other device. An app that matches every item needs one more case.
- **`send` takes a person, not a device** (every head): `bob`, or `acme/bob`.
  A device's address (`acme/bob/1`) is refused as `InvalidArgument`. `from`
  and `to` in every item are the person's name as text, `acme/bob`, so
  `send(message.from, ...)` answers. `Delivered` still comes once for each of
  the friend's devices, now with the same `to` and `id`. Apps written
  against v1.15 need changing.
- The error kind `noPlatformKey` is now two (every language; there is no
  alias). `deviceNotSecureEnough`: this device can't keep the key safe the way
  it is now, and its `reason` says what to turn on or install.
  `deviceLockChanged`: the faces or fingers changed, or the screen lock was
  turned off, and the key no longer works; the 13 words bring a phone's
  account back, and a computer is added again from the phone. The phones' old
  reason `lock-changed` is gone. A Mac's Touch ID store says it too, where
  before it said `touchIdFailed`; that is not yet tried by changing a finger
  on a real Mac.
- On an iPhone, a face or finger check locked after wrong tries, or an app
  that may no longer use Face ID, is no longer reported as a changed lock.
- Every error kind is described again, in the same plain words in
  `sdk/SURFACE.md` and in each language.
- An error's message says in words what is wrong, before the server's own
  answer, and names people, not their devices.
- An old phone still running after its account moved gets `signInRefused`, with
  "the account may be on a new phone now", from every call the server then
  refuses: sending, checking a friend by call, adding, keeping, removing or
  moving to a device, new words, a new password and turning push on. Before, some said
  that the friend or the account does not exist (`notFound`), and others said
  `internal` or `invalidArgument`. A computer the phone just removed gets `needsPhone` from them.
  If the server cannot be asked which it is, the call says `network` or
  `rateLimited`, to try again.
- `resumeSignUp` on a phone that is not the account's is `invalidArgument` and
  names the calls to use. Before, it was `internal`.
- TypeScript: `Tenant.connect` without an API key, or with a server that is
  not text, is `invalidArgument`. Before, it was `internal` or a `TypeError`.
- TypeScript, on Windows: when the helper program that keeps the counter does
  not start or fails, the error is `state`. Before, it was `storeUnavailable`,
  as if the keyring were locked.
- TypeScript: the stores and `fileStateSink` throw `TacentaError` like
  everything else. Before, they threw classes of their own.
- A PIN or a service name that a store can't take is `invalidArgument` (every
  language). Before, it was `state`, or on Android an
  `IllegalArgumentException`.
- The TPM and Touch ID stores say `storeUnavailable` with the reason
  starting `keyringLocked` when the keyring that holds the counter is locked or not
  running. On Linux, `secret-tool` not installed is `deviceNotSecureEnough`
  with the reason `addonMissing`, as for `tpm2-tools`; before, it was `state`.
- On an iPhone, looking for the account key while the phone is locked is
  `StoreUnavailable`. Before, it was `State`.
- The Tacenta apps: a phone whose account the server refuses to open says that
  the account may be on a new phone, and offers to start again there. Names
  have at least three letters.
- `send` refuses the person's own name as `InvalidArgument`. Before, it came
  back on their other device as a message somebody wrote to them.
- `Unreadable` from the person's own account means that something they sent
  from their other device may be missing here. The reference apps say so in one
  line. They no longer open a chat with oneself, for that or for a message.
- A send whose save fails no longer costs the device its sessions at the next
  start (`sessionsReset`). Nor does a secure store that counted and then said it
  failed. If the phone or computer has no room even to take the message out
  again, it is sent at the next start.
- A send refused because the secure store locked just then is not sent at the
  next start (Rust, Swift, Kotlin and the CLI). Before, it could arrive after
  the person had sent it again. Many sends refused in a row no longer weaken
  the check that finds an old copy of the state (every language).
- TypeScript: nor does a `send` that is refused or has no network. A secure
  store that fails during a `send` is reported as `storeUnavailable`.
- TypeScript: a program with nothing else to do ends by itself after
  `shutdown()`, within about ten seconds also when the network has gone
  silent in the middle of a call, and after a call on a
  computer's link failed, such as when the phone stopped it. Before, a
  connection left open kept it running.
- TypeScript: a `messages()` loop ends quietly after `shutdown()`, whatever it
  was doing. Before, it could throw.
- A message to a friend with two devices goes to both or to neither when the
  app stops, or the secure store refuses, in the middle of a send.
- A directory question is no longer asked on a connection that was idle for
  more than 30 seconds, which the server may have closed. Before, removing a
  computer could fail the first time after a few quiet minutes.
- The Swift and Rust programs that `tacenta init` writes, and the Swift
  quickstart, say why and end when they can no longer read messages. Before,
  they waited for a reply for ever.
- A directory that does not answer holds messages back for ten seconds at
  most each time it is asked.
- A computer that the phone removed, or whose account moved, signs itself out
  while it reads messages, within about a minute. Before, it did so only when
  the app asked for the profile.
- A computer and its phone open a new session with each other when the old one is
  broken, at most once an hour. Before, a computer started from an old state
  could miss what its phone sent, without a word.
- `tacenta-server`: a message from an account's own other device does not wake
  its phone.
- A saved state with copies in it does not read in older clients.
- `Client.pause()` and `Client.resume()` (Rust, Swift and Kotlin; decision
  0162): a phone app calls them as it goes to the background and comes back,
  in place of `shutdown` and a new `signIn`. Paused, the connection closes,
  so the server counts the phone as gone and wakes it by push; the client
  stays, and with it a check, a backup, a new words card, or a computer or
  new phone being added.
- `Devices.changePassword` signs the computer out, with the same one face or
  finger, and answers whether there was one. Before, a computer already added stayed
  signed in, though the reference apps said that it signed out. The server and
  the phone must both have this version when there is a computer.
- A new phone saves the account and its friends before the move to it is
  published. Before, an app that stopped at that moment left both phones
  signed out, and the words then brought the account back with no friends.
  The reference apps take such a move up again when they next open, and
  before they start another.
- `PhoneMove.finish()` connects again after the network was away as the move
  was published, and is refused as `InvalidArgument` when the server refuses
  the move (the old phone made new words since): start again.
- `PhoneMove.stop()` (Rust, Swift and Kotlin) ends a move the person leaves:
  a publication that hangs on a dead network does not go through later.
- `PendingLink.confirm` right after the app comes back no longer fails on the
  connection that `pause` closed: it connects again first.
- `signIn` with a kept phone that was never bound is refused on the phone.
  Before, it reached the server as a wrong password, and a few of them made
  the account wait.
- `moveToThisPhone` does not replace a kept account the server signs in, or
  any kept account while the server cannot be reached.
- A phone's `signIn` takes the name as the server does, whatever its capitals.
- The Android reference app keeps its text boxes, the secret words among them,
  out of password apps.
- The reference apps pause in the background. Before, they shut the client
  down, so when the screen went dark after a friend's code was scanned, "We're
  together" answered "Something went wrong." for ever; the other four steps
  ended the same way. A code or a link that can't be used any more now takes
  the person back to scanning, and the apps read messages again by themselves
  after the network was away.
- `Client.pause()` and `shutdown()` do not wait for a dead network: tries to
  connect stop at once, and a request under way fails after 5 seconds. A
  connection that cannot be made within 10 seconds counts as failed, and
  between tries to connect the client's other calls go on.
- A request made while the client is paused fails after 5 seconds without an
  answer. Before, a message typed as the screen went dark could wait for ever
  on a dead network and hold up every other call, after `resume()` too.
- The documentation of `pause()` says which messages are kept while paused:
  those for which `send` returned. The first message to a friend after the
  app starts, or to a device they just added, may need the server: that send
  may fail as `Network`, and then nothing is kept.
- With no network, a send no longer says "sent" when only the friend's phone
  would get the message. Before, a computer the friend had just added could
  be left out without a word, and so could any computer when the network
  went during the first message. The send now fails as `Network`, or as
  `RateLimited` after too many lookups in an hour, and nothing is sent.
- `setPush` connects by itself, so the reference apps no longer say that
  alerts don't work when only the network was away. `devices().profile()`
  answers `moved` again if the first answer was lost.
- The Android reference app keeps one activity: tapping a new-message
  notification, turning the phone or a new theme no longer loses the step on
  screen. A second tap on "Add this computer" or "Move my account" no longer
  says that a link that worked had failed; nor on iOS.
- In both reference apps, screens with the secret words are blank in the list
  of open apps.
- The iOS reference app keeps a message that a push brings while the phone is
  locked even if the app was already open, tells of a message when the push
  started the app, and disconnects afterwards.
- The reference phone apps keep a message before they send it. It is in the
  chat at once, marked "Sending…", and then it is sent or says "Not sent. Tap
  to try again." Before, a message was lost without a word if the app was
  closed just after the tap or had no connection. If the app was closed
  before the SDK answered, the message says that nobody knows if it was sent,
  and the app asks before it sends it again, since the SDK may still send
  the first one. The reason a message was not sent is under the message, and
  goes once it is sent. Messages go in the order they were typed, and one
  that a full phone can't keep is not sent, and says so. Chats kept by
  earlier builds still load.
- When an account leaves a phone, the reference apps forget all they held in
  memory for it. Before, a message that came to the iOS app while the phone
  was locked could show up in the chats of the next account on that phone. A
  late answer for the old account could also sign the new one out. On
  Android, a chats file that was cut short is deleted too.
- On a full phone, the Android reference app no longer closes when a chat is
  opened or an alert about a friend comes.
- On a full phone, both reference apps say under a friend's message that it
  isn't saved, and take nothing more until there is room, a computer's or a
  new phone's answer included. A line above every screen says so. Before, the
  friend saw "delivered", and the message was lost if the app was closed
  before a later save worked. Now it comes again when the app next starts.
- The reference apps disconnect in time after a push on a slow network. On
  Android, the app did not when its time ran out, so the server went on
  counting the phone as connected, and did not wake it for the next messages.
  If the sign-in is still under way when the time runs out, the app
  disconnects once that ends.
- In the reference apps, a notice about a friend ("Sam added a computer") no
  longer comes twice if two looks for news run at once or, on Android, the
  app goes to the background at that moment.
- A send that fails is not sent later. A message the server refused (its
  friend's queue was full, say) stayed in the saved state, so an app closed
  soon after sent it at its next start. A message for a friend with a new
  phone, whose save failed, was sent after the next check.
- A computer waiting to be added asks the directory less often after the
  first minute, and goes on waiting if the directory says it asked too often.
  Before, ten minutes of waiting could use up the account's lookups for the
  hour, the phone's too, and the computer stopped with `rateLimited`.
- Scanning the code of a computer or a new phone a second time goes on with
  the link under way, with the tries and the time it had. Before, the phone
  waited for an answer that never came, for up to ten minutes. A code that
  differs in anything, such as one for a new phone where the first was for a
  computer, starts a new link. If the first scan failed because the network
  went, scanning again works too.
- A computer can be added after a new secret words card was made part way.
  Before, the right numbers were refused each time, until the computer showed
  a new code.
- The example chats end by themselves when the network goes silent in the
  middle of a send, and say what was not sent: the TypeScript README's first
  chat, both `chat` examples, and `index.mjs` from `tacenta init typescript`.
  Before, they could wait for ever.
- A reference app built with no API key first asks for the organisation's
  code, scanned or pasted. The code is the API key alone, so it cannot choose
  the server. The app keeps it private and out of backups, says when a code no
  longer works, and names the organisation in Settings. Until there is an
  account, the person can use another code. An app built with a key is as
  before.
- The `tacenta` CLI keeps a computer signed in (decision 0162, increment
  8): its state is sealed under a key in the computer's security chip. On
  Linux and Windows that is the TPM, opened with a PIN the chip limits
  guesses on; on a Mac, the Secure Enclave, opened with a finger
  (`TouchIdStore`, new in `tacenta-client`). Next time it is the name,
  password and PIN or finger, and no code. A computer whose chip can't hold
  the key keeps nothing, as before. `--fresh` forgets what was kept. The
  TypeScript `chat` example keeps state under the TPM the same way, and
  no longer under the plain keychain.
- A friend checked after a computer was added reaches it at once. A check
  by scanning sends no message, so an idle phone kept the news to itself
  until something else arrived. "Keep signed in" reaches the computer at
  once in the same way.
- News for a computer that the server refused (its queue was full, say) is
  tried again by an idle phone, with longer and longer waits. Before, it
  waited until something else woke the phone.
- A computer is told when the numbers did not match: once the phone stops
  the link, `finish()` is refused as `invalidArgument` (a new phone's
  `finish()` too). Before, it answered "not yet" for ever, and the CLI, the
  examples and the apps `tacenta init` writes waited with numbers nobody
  would take. The same refusal comes once the time for the link is over, by
  the new device's own clock, if the stop never arrives; and numbers typed
  on the phone after its ten minutes stop the link.
- Ctrl-d at the CLI's questions leaves it.
- The CLI on a computer with a TPM but no keyring (Linux over ssh) signs in
  for that run only, as on a Mac whose sensor can't be used. It used to ask
  for a new PIN and then stop, saying a saved sign-in couldn't be opened,
  when nothing was saved.
- Node on a Mac: `touchIdStore(dir, service)` keeps a computer's state
  under Touch ID, the same store, file for file, as the Rust head's and the
  CLI's, reached through macOS's own `osascript`. The TypeScript `chat`
  example uses it on a Mac; before, Node on a Mac kept nothing.
- Swift on a Mac: `touchIdStore(dir:service:)` keeps a computer's state
  under Touch ID, the same store the CLI uses. The Swift quickstart uses it
  in place of the Keychain store, which is a phone's store. Kotlin gets the
  call too; on a phone it is refused as `deviceNotSecureEnough`.
- The Rust `chat` example signs in as a computer the phone adds, as the
  TypeScript one does, and keeps its state under the chip (Touch ID on a
  Mac, the TPM elsewhere). Both examples now read what arrives while they
  wait for the friend to write to: on a newly added computer the phone's
  checked friends arrive that way, and the first run used to stop with
  "check them on your phone first". Each is tested with a phone adding it.
- Removed: the plain keychain store, `OsKeychainStore` (Rust) and
  `osKeychainStore` (TypeScript). It kept the key where any program running
  as the user could read it, and was usable only for a computer, where
  decision 0162 offers no weaker store. Use `TpmStore` / `tpmStore`, or
  `TouchIdStore` on a Mac.
- A phone takes up a device list it signed and published but did not keep,
  because the answer was lost, the save failed or the app closed. It looks
  when it reads messages and when the Devices screen opens. Before, a
  computer added that way could be neither seen nor removed on the phone
  until it lapsed after 14 days, and every later change was refused.
- A new phone's `finish()` gives the client again when asked again after the
  move is done, and saves again if the save failed. Before, a save that
  failed once at the end made a finished move look like one never begun.
- The account key's documentation says to give each move or recovery a new
  key name. The phone's chip makes no second key under one name, so a second
  try under the same name was refused.
- `tacenta-accounts`: a session now lasts 24 hours rounded up to the hour
  (under 25 hours), and the stores keep times coarsely (decision 0172): the
  PostgreSQL store keeps a user's creation to the hour, no session creation
  time, and the last hour's exact sign-up times for the hourly cap, with
  no name column (in the live database they can still be joined to the
  user they belong to) and left out of backups.
  Migration 0006 rounds what is stored; a server of an earlier release does
  not start on a database it has migrated.
- `tacenta-server`: the push store keeps the day a token was last given.
- The deployment's backups now hold the push tokens'
  snapshot too. A failed prune of sign-up times is logged, by the accounts
  store and by the server's sweep.
- The echo bot (`tacenta-echo`) is retired (decision 0174): no phone account
  could reach it. The image no longer carries it and the compose file has no
  `echo` service; a box that runs it removes the container.
- `tacenta-server`: a test checks that the journal and the snapshots do
  not keep who looked up whom (decision 0173); nothing in the server
  changes.
- `tacenta-client`: a message at the send size limit is delivered as a
  first message too. The limit now leaves room for the first message's
  handshake, so a message the client accepts is no longer refused by the
  relay after it was encrypted, which spent one of the recipient's one-time
  keys. The limit is 1 MiB less 4096 bytes (it was 1 MiB less 1024).

## v1.15.1 (2026-12-15)

- `tacenta-client`: unused one-time prekeys are retired through tacenta-core's
  own call (`retire_one_time_prekeys`, key-deletion.md). A refused retirement
  is no longer ignored: the batch fails, the stored keys are left as they
  were, and the deposit reports that the pool does not hold the batch.
- Pins tacenta-core at 2e8a1c0f, which adds that call and updates serde_json.

## v1.15.0 (2026-12-14)

- `tacenta-client`: a send whose save failed is no longer delivered later; a
  first sign-in whose save failed can be retried on the same device; a
  replaced Swift or Kotlin message stream no longer loses a message
  (decision 0164).
- `tacenta-accounts`: sign-in is throttled on the PostgreSQL store, as on the
  built-in one.
- `tacenta-server`: a tenant creates at most 200 users an hour; past that a
  signup is refused as rate limited until the hour has passed.
  `TACENTA_USER_SIGNUPS_PER_TENANT_HOUR` sets another cap (decision 0168).
- Every head: `Client.changePassword(current, new)` (`change_password` in
  Rust) changes a signed-in user's password. It needs the current one, and
  every other session ends (decision 0169).
- `tacenta-client`: an account's first sign-in stocks the one-time key pool,
  as `connect` does (decision 0161, amended).
- `tacenta-directory`: registering the same bundle again keeps the one-time
  key pool, so first contacts after a relaunch get one-time keys; a deposit
  replaces the pool instead of adding to it (decision 0165). Server only.
- Every head: the sealed state is encrypted as well as authenticated, keys
  included, under the store's key (decision 0167). Nothing changes for apps;
  older states are read and replaced at the next save. A client from before
  this release refuses to sign in with a state saved by this one.
- Every head: `send` returns the message's id, and a new item,
  `Delivered { to, id }` (`{ kind: "delivered", to, id }` in TypeScript),
  says when the recipient's device has it. A full outbox refuses a send with
  `RateLimited` instead of dropping a message still being resent (decision
  0166). Apps that match every item kind need one more case. A saved state
  with notices not yet released does not read in older clients.
- `tacenta init` keeps the API key in an owner-only, git-ignored file, not in
  source.
- TypeScript: the declarations typecheck in a Node-only project.
- `tacenta init`: the Rust app's README copies the repository's `Cargo.lock`
  before the first build, so the app builds with the versions the repository
  is tested with.
- **Deploy order:** the server first. The PostgreSQL store adds an index on
  users (migration 0005), applied at start. The directory's snapshot and
  journal formats are unchanged, and older clients keep working against the
  new server. A client from this release needs this server for
  `changePassword`; a saved state written by it does not read in older
  clients, so an app cannot roll back to an older SDK and keep its state.

## v1.14.0 (2026-12-13)

- `tacenta-client`: a device replaces its last-resort prekey while at least 256
  of the key's handshakes remain, and publishes a bundle naming the new one; the
  retired key keeps the rest of its budget for contacts already in flight
  (decision 0160).
- `tacenta-directory`: bundle lookups are limited to 600 an hour per signed-in
  caller and per source address for anonymous lookups; past that a lookup is
  refused with `RateLimited`, whether the handle exists or not (decision 0160).
- `tacenta-client`: each one-time prekey is offered to the directory once
  (decision 0161).
- `tacenta-client`, `tacenta-directory`: each device signs a record of its
  state generation, and the directory keeps the highest one and returns it
  with its answer on restore (decision 0163). New directory request
  `WitnessRecord`.
- **Deploy order:** the server first. The directory now writes snapshot format
  v4 and a new journal record; an older server cannot read them, so keep a copy
  of the data directory from before the upgrade if you may need to roll back.
  Older clients keep working against the new server.

## v1.13.2 (2026-12-13)

- `tacenta-client`: a send wakes a receive that is already waiting, so it
  decides again whether a message awaits its receipt. Before, a message sent
  while the app's receive loop was idle could wait for other traffic before
  it was resent.
- `tacenta-server`: a new journal segment's directory entry is flushed through
  the shared helper, so the server starts with a data directory on Windows.
- Documentation built with rustdoc warnings as errors in CI; the CI step that
  checks the specification for `sorry` now fails when it finds one; the threat
  model states that a tenant's users are not protected from the tenant.

## v1.13.1 (2026-12-13)

- `tacenta-transport`: a `Connection` queues at most two response frames that
  no request has taken. The next one ends the connection: the request that is
  waiting, and every later one, fails with an `InvalidData` error carrying the
  new `UnmatchedResponses` type, and the caller reconnects as it does after any
  other I/O error. A relay that answers each request once never has more than
  one response on its way to a connection whose requests run to completion,
  so traffic that worked before is unaffected. The relay server's request loop
  reads each frame through a reader that keeps a partly read frame when the
  loop stops to write a push notification, so a push that arrives in the
  middle of a client's request frame no longer loses the part already read.
  Nothing on the wire changes.
- `tacenta-transport`: a `Connection::request` that is cancelled after its
  frame was written no longer leaves its response behind: the next request
  takes and discards it before it writes, so it gets its own answer, and the
  discarded response does not count toward the two-frame bound. A request
  cancelled while its frame was being written ends the connection, and every
  later request fails with `BrokenPipe` so the caller reconnects.
- Files the Rust crates write are now created owner-only: the server's
  snapshot files (`state.snapshot` and the others) and journal segments
  (`0600`, in a data directory it creates as `0700`), `FileStateSink`'s state
  file, the durable store's files, the echo bot's identity file and the CLI's
  config file. Files made by earlier versions keep their mode until they are
  written again, and an existing directory is not changed, so run `chmod 700`
  on the server's data directory. The temporary file of an atomic write now
  has a fresh name each time; one left by an interrupted write is safe to
  delete. The echo bot no longer writes its identity through a file or link
  already at that path, and the CLI reports a failure to restrict its config
  file instead of ignoring it.
- The TypeScript, Swift and Kotlin file savers (`fileStateSink`) create
  their files owner-only and never follow a link at the temporary name. The
  TypeScript one now stages each save in a new file under a random name,
  created exclusively with mode 0600 and removed if the save fails; the Swift
  and Kotlin ones are the Rust `FileStateSink` through the FFI and share its
  writer.

## v1.13.0 (2026-12-12)

This release changes the SDK surface in every head; apps written against
v1.12 need updating. Clients and CLIs from v1.12 cannot look up a tenant's
users against this server.

**A small app surface (decision 0157).** An app uses eight calls:
`Tenant.connect(apiKey, server)`, `signUp`, `signIn(user, password, keep)`,
and on the client `address`, `find`, `send`, `messages()` and `shutdown()`.
- `keep` is a sink for the state and a secure store for its key. The client
  resumes from the sink, saves whenever it must (at sign-in, before each
  send goes out, before a receipt goes out, and before a delivered batch is
  released on the server), and recovers by itself from an older copy put
  back. Each head ships an atomic file sink (`FileStateSink`,
  `fileStateSink`) that creates the file readable by its owner only. A
  state saved by this release cannot be read by an earlier one.
- `messages()` yields each message, in order, with an `id` that stays the
  same if the message is handed over again after a crash, so an app that
  stores by `id` stores it once. It also yields a notice when a message from
  someone arrived and could not be read, once per sender until one of their
  messages reads again.
- When signing in discards this device's conversations, because its saved
  state was found older than one already seen (by the secure store's
  counter or by the server), `messages()` first yields `sessionsReset`
  (`Incoming::SessionsReset`, `.sessionsReset`, `Incoming.SessionsReset`).
  Tell the user: contacts' earlier messages are lost and their next ones
  start new conversations.
- The earlier calls (`receive`, `inbound`, `exportState`,
  `signInWithState`, `attachSecureStore`, `setStateSink`, `undecryptable`,
  `unconfirmedSends` and the rest) are gone from the bindings and hidden in
  Rust. In Rust, `Tacenta` is now `Tenant`.
- A `send` refused because the recipient's published identity key is not
  one the client accepts for that address fails with `identityMismatch`.

**Typed content (decision 0159).** `send` takes text, a location, a payment
request or an app's own named data (`custom`), and `Message.content` holds
what arrived, or `unsupported` for content this version cannot read. The
kind travels inside the encryption. Content that breaks a rule is refused
with `invalidArgument`. A payment request is data only; the SDK moves no
money. A string passed to `send` is text in TypeScript and Rust.

**Delivery (decisions 0155, 0156 and 0158).**
- Every message carries an id inside the encryption and is kept until the
  recipient's device confirms it, resent until then, including after a
  restore, and stored once by the recipient. Once `send` succeeds, do not
  send again, even after a network failure.
- The relay stores a message resent after a lost reply once.
- When two people message each other for the first time at the same
  moment, every message now reads; before, one could be lost and later
  messages in one direction stopped arriving.

**Ready-made secure stores.** `KeychainSecureStore` (Swift, the Keychain),
`com.tacenta.sdk.KeystoreSecureStore` (Android, the Android Keystore),
`OsKeychainStore` (Rust, macOS and Linux) and `osKeychainStore` (TypeScript,
macOS and Linux, through the tools the system ships). A machine with no
keychain running reports `storeUnavailable`.

**Server.**
- Every change to the relay and the directory is journalled and fsynced
  before the client is told it succeeded, and replayed on startup, so a
  server stopped without warning loses nothing it acknowledged. A poll
  delivers a message only once it is on disk. The directory and relay
  snapshot is one file, `state.snapshot`.
- Directory lookups of a tenant's users are authenticated, and answered
  only within the tenant. `TACENTA_DIRECTORY_TENANT_LOOKUP=open` restores
  the anonymous lookup for clients from v1.12.
- The gateway closes a directory connection over its hourly limit with code
  4429, and every head reports `rateLimited`
  (`GATEWAY_DIRECTORY_UPGRADES_PER_HOUR`, 120 by default).

**Operations.** Encrypted backups of the server's state and accounts
database every fifteen minutes, a restore script, and a drill that destroys
a server and restores it from its backup (decision 0154; the deploy README
has the setup). The CLI and the echo bot create their key files readable by
their owner only.

## v1.12.7 (2026-12-12)

- Server: the relay checks the recipient of every message more strictly
  before accepting it. Clients and the CLI need no update.

## v1.12.6 (2026-12-12)

- Carries everything listed under v1.12.5, which was tagged but not deployed
  or published: the deploy's build-record check refused the gateway binary.
- Release tooling: the build-record check accepts a binary that does not link
  curve25519-dalek (the gateway) and records it as not linking it. Such a
  binary is refused if the artifact names the crate anyway, or if the build
  shows any other trace of the crate without its library.

## v1.12.5 (2026-12-12)

- A sealed restore checks the state's freshness with the secure store's
  counter and with the directory. When a restore is detected as older than the
  last save, the client keeps its identity and starts new sessions; a later
  older verdict from `checkpoint` does the same (decision 0078, 3b). Save a new state after a
  `SessionsDiscarded` outcome (`sessionsDiscarded` in the Swift and TypeScript
  heads), and after every send and receive.
- `reconnect` and `checkpoint` report a failed republish after a later older
  verdict as their error.
- After a relay error, `receive` and `drain` return a batch's messages,
  oldest first, from the next call that succeeds, and a caller waiting on
  `mail` is woken for them.
- With a secure store attached, `receive` returns its messages even if the
  counter commit fails; `send` still fails if its commit fails. Seal the
  state again after each receive: a state from before the last receive
  restores as older.
- CLI and echo bot: improved handling of delivered batches.
- tacenta-core is pinned to `f9225cd8`, which hardens session setup. State
  and queued messages carry over in both directions between this pin and
  the previous one.
- Dependencies: `url` 2.5.9 and `serde_json` 1.0.157. `cargo audit` keeps
  three exceptions with checked premises: two packages that are in
  `Cargo.lock` but in no build graph (RUSTSEC-2026-0459, RUSTSEC-2026-0538),
  and `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), whose affected backend is
  compiled only by a nightly compiler; every release artifact is built with a
  stable one, and the release workflows refuse a build that is not.
- TypeScript: the SDK runs on Node only (22 or later) and refuses in a
  browser, a Chrome extension included (`Tacenta.connect` throws
  `unsupportedPlatform`); decision 0150. Sealed state is now on this head too:
  `Client.attachSecureStore`, `Client.exportStateSealed` and
  `Tacenta.signInWithStateSealed`, with a `SecureStore` the app supplies (a
  32-byte key and a counter kept in the operating system's keychain).
- `Client.shutdown()` (TypeScript, Swift, Kotlin): a receive waiting for
  mail ends without taking anything, a receive already taking a batch
  returns it, and later calls are refused. Call it before letting a client
  go while a receive may be pending, for example when replacing it with one
  restored from a saved state. A Rust client is shut down by dropping it.
- Release builds record their provenance, and the publish and deploy
  workflows bind each artifact to its build record. macOS builds use Rust
  1.98.1, with a separate build folder for each target.

API changes. Code that implements or matches on these types needs a change:

- `CryptoProvider` gains a required method, `discard_prekeys`, with no default.
  An external implementor must add it; the implementation in this repository
  (`OpenParty`) does.
- The conformance run's conversation, the same in TypeScript, Swift and
  Kotlin, gains a sealed-state step: a store is attached, an older sealed
  export restores as `sessionsDiscarded` and the latest as `resumed`.
- Every head gains an error kind, `unsupportedPlatform`
  (`ErrorKind::UnsupportedPlatform`, `ClientError.UnsupportedPlatform`,
  `ClientException.UnsupportedPlatform`): the TypeScript head raises it in a
  browser; no native head does. A Swift `switch` over `ClientError` without a
  `default` needs a new case.
- `DirRequest` gains a variant, `WitnessAnchor`, and `DirResponse` gains a
  variant, `Witnessed`. An exhaustive `match` on either needs a new arm. Neither
  enum is marked `non_exhaustive`, and this release does not change that.
- The directory answers `WitnessAnchor` with the verdict and its highest
  generation; a client falls back to `Witness` against a directory without it.
  Upgrade the directory server before the clients.

What this change does not do:

- Detection covers restores that the secure store's counter or the directory
  identifies as older.
- The directory's answer is authenticated only over TLS; use the TLS
  constructors (`connect_with_state_sealed_tls`, `sign_in_with_state_sealed_tls`,
  or a `Tenant` whose service document names TLS). The counter check does not
  depend on the connection.
- While a republish after a later older verdict is pending, each `send` and
  each `drain` (and so each wake-up of `receive`) runs it, which makes up to two
  additional directory round trips (register, then deposit), under the existing
  transport error policy. A call that also reconnects runs it again, for up to
  four additional round trips. There is no retry loop beyond that, no latency
  guarantee, and a failure does not stop traffic.
- That pending state has no public accessor or outcome value. `send`, `drain`
  and `receive` do not report a failed republish; `reconnect` and `checkpoint`
  do. An account-path client in this state returns the existing
  `Error::Directory(DirResponse::RolledBack)` from `send`, `drain` and
  `receive` until it signs in again; no separate error identifies the
  state.

## v1.12.4 (2026-10-22)

- Updates rustls, rustls-webpki and webpki-roots for published advisories.
- Hardens session handling.

## v1.12.3 (2026-09-30)

- tacenta-core moves to `e06f8f41cd26e33bf34436a99d4b8f2669150371`.

## v1.12.2 (2026-09-27)

- tacenta-core moves to the signed, green `tacenta-assurance-v0.4.2` commit
  `d072ef2e85628ed8a9916d42aae1222c8f24c9a0`. This carries the published
  torsion replay fix and the current attestation set.
- Release packaging keeps the Android and Swift build outputs available for
  seven days so the exact release artifacts can be inspected before promotion.

## v1.12.1 (2026-09-11)

- tacenta-core moves to `fb89b15`.
  - An initial message whose `identity` or `ephemeral` key is not its canonical
    encoding is refused when it is decoded.
  - A repeated initial message must carry the session's peer identity as well
    as its ephemeral key; one carrying a different identity is refused
    (`NotARepeatedInitial`) where it used to be decrypted.
  - A saved session whose post-quantum key pair fails the FIPS 203 hash or
    modulus check is refused as malformed when it is loaded, where it used to
    load and then derive the wrong secrets.

## v1.12.0 (2026-09-11)

- The SDK is licensed Apache-2.0. Each package carries the licence, a
  `NOTICE` naming the copyright holder, and `THIRD_PARTY_NOTICES` for the code
  it bundles: the npm package, the Android `.aar`, the Swift xcframework and
  the CLI download.
- tacenta-core moves to `e1537e6`, which carries its September review. v1.11.6
  carried only the fix for GHSA-cgvw-9r5f-xrxp, on the older `970af90`.
  - Decoding refuses a curve key without its type byte, a KEM prekey of the
    wrong length, and any curve public key that is not its canonical
    encoding.
  - The classical ratchet refuses a stale message from its current receiving
    chain as out of order, instead of failing later.
  - The last-resort replay record fails closed per key once a key's budget is
    spent, instead of evicting older entries.
  - `create_prekeys` stops at the end of the identifier space.
  - A saved session or prekey store is validated when it is loaded, and one
    that breaks the format's rules is refused.
- Prekey stores are now saved in format `0x04`. Stores saved by earlier
  releases still load; a store saved by this release cannot be loaded by
  1.11.x.

## v1.11.6 (2026-09-11)

- Takes a tacenta-core hotfix to session-establishment decoding: the core
  pin moves from `970af90` to `5d2af97`, which is `970af90` with that one
  change. No API change.

## v1.11.5 (2026-09-05)

- The Swift DocC reference finally publishes. DocC names operator pages with
  colons (`!=(_:_:).json`), which `upload-artifact` rejects, so the
  reference-swift artifact was never created; it now travels between the
  build and publish jobs as a tarball, which the server's filesystem accepts.
  No SDK change.

## v1.11.4 (2026-09-05)

- The Swift DocC reference is now uploaded and published: v1.11.3 rendered
  it under `bindings/swift/`, but the release step looks for it at the repo
  root, so it uploaded nothing. `build-reference.sh` resolves its output
  path against the caller's directory before it descends into the package.
  No SDK change.

## v1.11.3 (2026-09-05)

- The Swift DocC reference now renders on the release runner: docc writes
  into a staging directory it creates itself, since the runner's docc
  refused an `--output-path` whose parent did not yet exist (v1.11.2's
  reference 404'd for that reason). No SDK change.

## v1.11.2 (2026-09-05)

- The Swift head's generated reference (DocC) now publishes. It is built
  from the module's symbol graph with `docc` directly, rather than
  `xcodebuild docbuild -scheme`, which failed on the release runner
  ("Supported platforms ... empty"); the reference is at
  `tacenta.com/dl/reference/swift/`. No SDK change.

## v1.11.1 (2026-09-05)

- Release plumbing only, no SDK change: the generated Swift DocC and Kotlin
  Dokka references are best-effort, so a documentation-tool failure on a
  runner no longer blocks publishing the binaries or running the
  conformance suite. v1.11.0 deployed the server but its binaries and
  surface manifest did not publish because the DocC step failed the job;
  v1.11.1 carries the same SDK and publishes it.

## v1.11.0 (2026-09-05)

- `inbound` on every head: a client's messages one at a time as they
  arrive, `receive` flattened. Rust gets a `Stream` (`Client::inbound`),
  TypeScript an async iterator (`for await (const m of client.inbound())`),
  Swift an `AsyncSequence` (`for try await message in client.inbound()`),
  Kotlin a `Flow` (`client.inbound().asFlow()`); on Swift and Kotlin the
  `Inbound` object's `next()` is the call underneath. `receive` is
  unchanged. The conformance transcript shows a message taken through the
  stream on all three SDK heads.
- `tacenta init <typescript|swift|kotlin|rust> [directory]` scaffolds an
  app with your API key in place and a README that says how to build the
  SDK from a checkout and run it.
- The release places DocC of the Swift package and Dokka of the Kotlin
  bindings under `tacenta.com/dl/reference/{swift,kotlin}/`, beside rustdoc
  and TypeDoc.
- The packages are built to ship (`docs/artifacts.md`): one release profile
  with LTO, and the xcframework's slices without their bitcode and symbols,
  9.8 MB each against 49 (the xcframework 28 MB against 140, its zip 10 MB); the bindgen tool is no longer compiled into the
  library; the xcframework zip, its SwiftPM checksum, and `SHA256SUMS` for
  it and the `.aar` are produced on every build, with a GPG signature when
  the key is configured. The bindgen entrypoint is
  `cargo run -p tacenta-uniffi-bindgen`.
- Every crate is `publish = false` through the workspace, and the
  workspace's own dependencies carry version requirements, ready for the
  day one is published.
- Four of the boundary review's open findings, on every head:
  `restoreOutcome` after a sign-in says whether restored sessions are in
  use or were discarded as a rollback; a sealed state is bound to
  the address it was sealed for and refused, as `identityMismatch`, for
  another (the format is v6, v5 still opens); a secure store that
  cannot be reached yet is its own kind, `storeUnavailable`, so a locked
  Keychain or Keystore is not mistaken for tampering; and the
  store's counter must advance on every send, with one store per client. The Rust `attach_secure_store` returns a `Result`.
- The four TCP services serve every connection under a cap
  (`TACENTA_MAX_CONNECTIONS`), a handshake bound (relay) or idle bound
  (directory, accounts, provisioning), and OS TCP keepalive, so a flood or
  a stalled peer is bounded.

## v1.10.0 (2026-09-05)

- The SDK boundary review and its
  fixes: a message over the relay's limit is refused before any ratchet
  step as `InvalidArgument`, as is a device number the protocol cannot
  carry; a rewritten state blob can no longer make the process abort on
  its own count; the account config and the account service's replies
  redact their secrets when printed; discovery errors no longer echo
  credentials or unbounded document text; the document fetch follows no
  redirect and sends no cookie; a vouched-for document with a plaintext
  carriage off loopback is refused unless the caller allows it; the
  TypeScript head validates the device number and the message type; the
  test harness cannot ship; a cancelled or released receive no longer
  lives on, and a blocking secure-store callback no longer stalls the
  process. The READMEs say where state lives, that it is exported after
  every send and receive, what to do on `State`, and what the Android
  sample's counter does and does not defend against.

## v1.9.0 (2026-09-05)

- A pending `receive` no longer holds the client: on every head it waits
  for the relay's push outside the client's turn and polls only when mail
  may be waiting, so a `send` on the same client from another task goes
  through meanwhile. The conformance conversation sends while a receive is
  pending on all three SDK heads. The Rust client exposes the signal as
  `Client::mail()`.
- `docs/releasing.md` records the release procedure.

## v1.8.0 (2026-09-04)

- The Swift and Kotlin heads are asynchronous: every call is `async throws`
  in Swift and a `suspend fun` in Kotlin, and `receive` awaits the next
  message rather than parking a thread. Each call runs on the SDK's own
  threads and completes even if the app cancels it, and a `receive` a
  caller abandons keeps its batch for the next call. A pending `receive`
  still holds the client, so a `send` on the same client from another task
  waits for it; the surface grid's `receive` row says so.
- One version for every package, carried by the tree and checked against
  the tag: the workspace, the npm package and the Android library all say
  the release they belong to, and this changelog.

## v1.7.0 (2026-09-04)

- Typed errors, the same fifteen kinds on every head: Rust `Error::kind()`,
  TypeScript's `TacentaError.kind`, Swift's `ClientError` cases, Kotlin's
  `ClientException` subclasses. The kinds are a section of the surface
  manifest and of the grid on tacenta.com/sdk/.
- The accounts protocol gains a `RateLimited` reply, so a throttled sign-in
  is no longer reported as a refused password; the relay's refusals reach
  the app as `NotFound`, `RateLimited` and `InvalidArgument`.
- The conformance conversation provokes three kinds against the live
  service and names the kind it got.

## v1.6.0 (2026-09-04)

- The release conformance run drives the Swift Package and the generated
  Kotlin as well as the CLI and the TypeScript head, each over TCP and the
  WebSocket carriage; the transcript is assembled from the heads in a fixed
  order.
- The CLI publish places the SDK surface manifest, stamped with the tag, at
  tacenta.com/dl/sdk/, and the generated reference (rustdoc, TypeDoc) at
  tacenta.com/dl/reference/, for the site's /sdk/ pages to render and link.

## v1.5.0 (2026-09-04)

- The Swift and Kotlin heads gain the tenant handle: `Tenant.connect` with
  the API key, then `signUp` and `signIn`, with no host or port in the app;
  the server and device arguments default.
- The transport ends a dropped client's reader and socket; the conformance
  transcripts are listed at tacenta.com/dl/conformance/.

## v1.4.0 (2026-09-04)

- The SDK surface is a manifest every head is tested against, rendered as
  `sdk/SURFACE.md`.
- Every release tag runs the published CLI over TCP and the WebSocket
  carriage and the TypeScript head against hosted Tacenta, keeping the
  transcript at tacenta.com/dl/conformance/.
- The CLI's next-step signposts point at the site's SDK section.

## v1.3.0 (2026-09-04)

- The gateway carries the four services over WebSockets at
  `/v1/ws/{directory,relay,accounts,provisioning}`, and the service document
  names the carriage.
- The client compiled to WebAssembly with the TypeScript head on it,
  `sdk/typescript`, reaches the services from browsers and Node.

## v1.2.0 (2026-09-04)

- The server publishes a service document at `/.well-known/tacenta` and the
  client's `Tacenta` handle discovers the four services from it; the CLI's
  `try` and `chat` go through the handle.
- Scanner noise is cut at Caddy, the funnel's top-of-funnel count is made
  honest, and the deploy validates the Caddyfile and recreates Caddy when
  it changed.
