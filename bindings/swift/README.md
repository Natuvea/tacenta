# Tacenta Swift SDK

The Tacenta client, packaged as a Swift Package for macOS and iOS. It wraps
[`tacenta-ffi`](../../crates/tacenta-ffi) (UniFFI) as an xcframework, so an
app depends on end-to-end-encrypted messaging with one package reference.

## Build the framework

```bash
./build-xcframework.sh
```

This builds the static library for macOS, iOS device, and the iOS
simulator, generates the Swift bindings, and assembles
`dist/TacentaFFI.xcframework` plus `dist/Sources/Tacenta/Tacenta.swift`.
Requires the Xcode command-line tools and `protoc` on `PATH`. The `dist/`
output is git-ignored: it is built, not source.

## Use it

`Package.swift` exposes the `Tacenta` library. Add the package to an app,
then reach hosted Tacenta over TLS:

**To try it, you need an account in your own organisation.** Your own iPhone
app makes one with `signUp`, as below. A Mac app cannot: it needs a phone that
has one already. The quickest way is to build the example app with your API key
([apps/README.md](../../apps/README.md)) and make the account there. An app
built with another key makes accounts in another organisation.

Every account is a phone's. On the phone, the account key
lives in the Secure Enclave and signs after the owner's face or finger:

```swift
import Tacenta

let tenant = try await Tenant.connect(apiKey: apiKey)
let keep = KeepState(sink: fileStateSink(path: statePath),
                     store: KeychainSecureStore(service: "com.example.chat.alice"))
let key = try SecureEnclaveAccountSigner.create(tag: "com.example.chat.account",
                                                prompt: "Sign in to your account")
// The password is the one the person picks for their computer.
let client = try await tenant.signUp(username: "alice", password: computerPassword,
                                     keep: keep, accountKey: key)
// At the next start: try await tenant.signIn(username: "alice", keep: keep)

// Read what arrives from the start, before you send.
Task {
    do {
        for try await item in client.messages() {
            switch item {
            // Someone wrote to you.
            case let .message(from, content, id): store(id, from, content)
            // You wrote it on your other device.
            case let .sent(to, content, id): storeMine(id, to, content)
            // It arrived.
            case let .delivered(_, id): showDelivered(id)
            // From yourself, so not a friend's: no chat to open.
            case let .unreadable(from) where from == client.address().user:
                showQuietLine("Some messages you sent from your computer may be missing here.")
            case let .unreadable(from): tellUser("a message from \(from) could not be read")
            case .sessionsReset: showQuietLine("Some earlier messages can't be shown on this phone.")
            }
        }
    } catch {
        // The network was away for long, say. Start this loop again to go on.
        showQuietLine("Messages can't come in now: \(error)")
    }
}

// A message goes only to someone checked: show your code, scan theirs.
let check = try await client.contacts().check(username: "bob")
showQrCode(check.code())
try await check.scan(text: try await scanQrCode())
try await check.confirm(met: .inPerson)
let sent = try await client.send(to: check.user(), content: .text(text: "hello"))
showSent(sent)
```

The calls are listed in `sdk/SURFACE.md`: on the tenant `signUp`,
`resumeSignUp`, `signIn`, `signInComputer`, `moveToThisPhone`,
`recoverOnThisPhone`, `appOpened` and `deletionNoticeShown`; on the client `address()`, `send`, `messages()`,
`alerts`, `acknowledgeAlert`, `setPush`, `pause()`, `resume()` and
`shutdown()`; under `client.contacts()` `check`, `checkByCall`, `list`,
`block`, `unblock` and `remove`;
under `client.devices()` `profile`, `add`, `moveTo`, `keepSignedIn`, `remove`,
`signOut`, `backUp`, `changePassword`, `newWords`, `deleteAccount`,
`appOpened`, `deletionNoticeShown` and `deletionState`. A Mac app signs in with
`signInComputer`, for the phone to add by scanning its code. The friends the
phone checked arrive there while `messages()` is read, so start reading before
you send: until then `send` is refused with `NotChecked`. Delivery, resends,
reconnecting, saving the state and recovering from an older copy of it happen
inside. Every call is `async`, and the work runs on the SDK's own threads, so
awaiting from the main actor is fine. A local development gateway is
`Tenant.connect(apiKey: key, server: "127.0.0.1:4780")`.

`examples/quickstart` signs a Mac in for the person's phone to add, then
messages someone the phone checked:

```bash
./build-xcframework.sh
swift run quickstart tct_your_key_here alice 'her computer password'
```

`conformance` is the package's third target: the conversation the release
conformance run makes through this SDK against hosted Tacenta on every tag,
with `TACENTA_API_KEY` in the environment and `TACENTA_SERVER` to point it at
another server. Its two users have no phone, which only the test build allows:

```bash
./build-xcframework.sh harness
TACENTA_API_KEY=tct_your_key_here swift run -Xswiftc -DTACENTA_HARNESS conformance
```

## Keeping state

Give `signIn` a `KeepState` and the device is kept: its identity, its
sessions, and what it has received but not yet confirmed. The state is saved
at sign-in, before every send goes out, and before what you were handed is
released on the server; a later `signIn` with the same pair resumes it. A
save that fails refuses that call. Without a `KeepState`, the device lasts as
long as the client. A sink of your own (the generated `StateSink` protocol)
can write the state in the same transaction as your messages.

The saved state is sealed: encrypted and authenticated under the store's
key and bound to its counter, so the file alone cannot be read and an older
copy put back is caught and recovered from. Keep the file app-private all the
same, with data protection (`.completeUntilFirstUserAuthentication`), and out
of backups that leave the device: a restored copy is an older state.

The package ships `KeychainSecureStore`, a `SecureStore` on the Keychain: a
32-byte wrapping key and a counter that only goes up, as generic-password items
under one service name, readable after first unlock and never synced or restored
to another device (`...AfterFirstUnlockThisDeviceOnly`). A Keychain that is
locked reports `ClientError.StoreUnavailable`: retry after the device unlocks.
Any other failure, or an item that is the wrong size, is `ClientError.State`;
do not delete the state file then. Use one service per account on the device
and one process at a time (the Keychain has no compare-and-swap). On macOS,
pass `dataProtection: true` from a signed app with a keychain-access-groups
entitlement; `accessGroup` shares the items with an app extension.
`swift run keychain-check` drives it against the Keychain of the machine it
runs on. You can still implement the generated `SecureStore` protocol
yourself.

`KeychainSecureStore` is a phone's store. A Mac that signs in as a computer for
the phone to add (`signInComputer`) keeps its state only under its chip:
`touchIdStore(dir:service:)` keeps the key in the Mac's Secure Enclave, used
only with a finger on Touch ID, and the counter in the login keychain. Nothing
touches the Secure Enclave until the key is first asked for. A Mac with no
Touch ID throws `ClientError.DeviceNotSecureEnough` then: with nothing kept
yet, sign in without a `KeepState`, and the Mac is added again at each run.
`examples/quickstart` does this. If the fingers on the Mac changed since, it
throws `ClientError.DeviceLockChanged`: the kept state can't be opened again,
so start with a new `dir`, `service` and state file, and the phone adds the Mac
again.

## Deleting an account

On the phone, a person can delete their account for good, where the server
lets them. Where it does not, `deleteAccount` throws `SignInRefused`, as for a
wrong password. Ask them to confirm first. They prove it is them with a face or
finger, or with their password or the 13 words if those changed:

```swift
do {
    try await client.devices().deleteAccount(with: .accountKey(key: key))
    // The SDK has wiped what it kept, and the client has stopped.
    clearChats()
} catch ClientError.DeviceLockChanged {
    // Ask for .current(password:) or .words(words:) instead.
    askForPasswordOrWords()
} catch {
    showError(error)
}
```

After `Network`, `ServerFailure` or `State` the account may be deleted
already. The next `signIn` settles it: it signs in, or it wipes what was kept
and throws `AccountDeleted`. Keep a note in your app before you ask. If the
note is there when the app starts, `keep.isWiped()` says whether to clear the
chats.

**`AccountDeleted` on a phone that did not ask, or on a Mac, is only the
server's word**, and the SDK has changed nothing. Say that the account was
deleted, and let the person clear it. Do not start the message loop again. A
message to a friend who deleted their account is `NotFound`.

A server may also let somebody who knows the password ask on a web page. The
account is then deleted after 30 days, unless the person opens the app. So each
time they open it (not when a push wakes it), call `appOpened` for every account
the app keeps. For the account that is not open, `Tenant` has the same call:

```swift
if try await client.devices().appOpened() {
    await showNotice("Someone who knows your password asked to delete this account. Opening the app stopped it.")
    try await client.devices().deletionNoticeShown()
}
// The other account on this phone:
let owed = try await otherTenant.appOpened(username: "alice", keep: otherKeep)
```

If `owed` is true, show the notice and call `deletionNoticeShown` on that
`Tenant`.

If a call fails, make it again, at the latest when the app is next opened. An
app woken in the background asks `deletionState()`, which stops nothing. If it
is `.waiting(due:)`, show an alert that asks the person to open the app.

## What a message carries

A message carries one kind of content, and the server cannot
see which: it travels inside the encryption.

| Kind | Fields | Rules |
|---|---|---|
| text | the text | the size limit |
| location | latitude, longitude (degrees), accuracy in metres, a label | latitude -90 to 90, longitude -180 to 180; carried to 1e-7 degree (about 1 cm); label at most 256 bytes |
| payment request | amount in minor units (cents), currency, memo, reference | amount 1 to 2^53 - 1; currency three letters A to Z, such as EUR; memo at most 1024 bytes, reference 256 |
| custom | a name and bytes | the name is 1 to 64 bytes of a to z, 0 to 9, `.`, `-` and `_`, such as `com.example.poll` |
| unsupported | none | arrives for content this version cannot read; show it as a message this version cannot display |

Content that breaks a rule is refused at `send` with `invalidArgument`, and
nothing is sent. The SDK draws no map and moves no money: a location is for
the app to show, and a payment request is data the app acts on itself. The
accuracy, label, memo and reference may be left out.

```swift
_ = try await client.send(to: "bob", content: .location(latitude: 51.5007, longitude: -0.1246,
                                                    accuracyMeters: nil, label: "Westminster"))
_ = try await client.send(to: "bob", content: .paymentRequest(amount: 1250, currency: "EUR",
                                                          memo: "dinner", reference: nil))

switch content {
case let .text(text): showText(text)
case let .location(latitude, longitude, _, label): showMap(latitude, longitude, label)
case let .paymentRequest(amount, currency, memo, _): showRequest(amount, currency, memo)
case let .custom(name, data): showCustom(name, data)
case .unsupported: showText("a message this version cannot display")
}
```

## What arrives

`messages()` gives you what happens, in order:

- `.message(from:content:id:)`: someone wrote to you.
- `.sent(to:content:id:)`: you wrote it on your other device.
- `.delivered(to:id:)`: it arrived.

`from` and `to` are people, `tenant/name`. `send` takes a person too, so
`send(to: from, ...)` answers a message, and `"bob"` alone is someone in your
own tenant. You never name a device: a message reaches the person's phone,
and their computer if they have one. Your own name is refused with
`InvalidArgument`.

Show a `.sent` item in `to`'s chat as your own message, with no alert. Its
`id` is what `send` returned on the other device, and it can come again after
a restart, so store it by `id`. It does not say that the friend has the
message: only the device that sent it is told that.

`.unreadable(from:)` is a notice that comes when a message from someone
reached this device but cannot be read here, for example after an older copy
of the state was put back. It comes once for each device of the sender, until
a message from that device reads again; tell the user, and the conversation
goes on with the next message either way. If `from` is this user
(`client.address().user`), some messages they sent from their other device may
be missing here, and it comes again when more may be. Say so in one line, and
open no chat with themselves.

`.delivered(to:id:)` says a message this device sent has arrived on one of
the friend's devices: `id` is what `send` returned. It comes once for each
device they have, with the same `id`. Until it comes, the message is on its
way; the server keeps it until the recipient's device takes it, so there is no "failed" after `send` returns. Like a message, it
comes again after a restart if the app stopped before asking for the next
item, so mark the message delivered by `id`. While too many sent messages
are still waiting for theirs, `send` is refused with `RateLimited` and
nothing is sent; try again later.

`.sessionsReset` comes first, before anything else, when signing in
discarded this device's conversations: its saved state was found older than
one already seen, by the secure store's counter or by the server.
Messages contacts sent before it are lost, and their next ones start new
conversations. The server cannot cause it by itself: it must show a record
this device signed. Show one quiet line, such as "Some earlier messages
can't be shown on this phone.", in the chats it affects; there is nothing
for the user to do.

A message counts as handled when the loop asks for the next one. Store it
before then: the last message handed over before the app stopped comes again
after the next `signIn`, with the same `id`, so store messages by `id`.

Run one loop per client. A waiting loop does not hold the client: a `send`
goes through meanwhile. `shutdown()` ends the loop and refuses later calls;
a client the app lets go of is shut down too.

On a phone, call `pause()` when the app goes to the background (inside
`beginBackgroundTask`, so it finishes; it takes about 5 seconds at most on a
dead network, and give the task an expiration handler that ends it, or iOS may
close the app) and `resume()` when it comes back or a push wakes it. Paused, the
phone counts as gone, so a server that sends push wakes it (hosted Tacenta does
not yet); the loop waits quietly, a message for which `send` returned is kept until
`resume()`, and a step the person has not finished (a check, a backup, a link)
goes on afterwards. The first message to a friend after the app starts, or
to a device they just added, may need the server: that send may fail as
`Network`, and then nothing is kept. Do not use
`shutdown()` for this: it ends those steps.

Once `send` returns, the message is kept and resent until the recipient's
device confirms it: do not send it again, even after a network error. A
`send` the app cancels has an unknown outcome: the SDK finishes it, but the
result is not delivered, and sending again may deliver it twice.

## Errors

Every call throws `ClientError`, an enum with one case per kind and the
detail in `reason`. `sdk/SURFACE.md` says what each kind means and what to do.
A case may be added, so switch with a default.

On a phone, `DeviceNotSecureEnough` means there is something to turn on (its
`reason` is one of `DeviceNotSecureEnoughReason`). `DeviceLockChanged` means
that the faces, fingers or passcode changed and the account key no longer
works: the person's 13 words bring the account back.

```swift
func signIn() async {
    do {
        client = try await tenant.signIn(username: "alice", keep: keep)
    } catch ClientError.SignInRefused {
        showMovedAway()
    } catch {
        showError(error)
    }
}
```

## Install the package

In Xcode, choose File, then Add Package Dependencies, and paste
`https://github.com/Natuvea/tacenta-swift`. Or in a `Package.swift`:

```swift
.package(url: "https://github.com/Natuvea/tacenta-swift", from: "2.1.0")
```

It has iPhone, and Apple silicon Mac and simulator: no Intel. `make-package.sh`
writes it (`docs/artifacts.md`). To use one you built, name this folder as a
local package, after `build-xcframework.sh`.
