# Tacenta Swift SDK

The Tacenta client, packaged as a Swift Package for macOS and iOS. It wraps
[`tacenta-ffi`](../../crates/tacenta-ffi) (UniFFI) as an xcframework, so an
app depends on end-to-end-encrypted messaging with one package reference
(decision record 0052).

## Build the framework

```bash
./build-xcframework.sh
```

This builds the static library for macOS, iOS device, and the iOS
simulator, generates the Swift bindings, and assembles
`dist/TacentaFFI.xcframework` plus `dist/Sources/Tacenta/Tacenta.swift`.
Requires the Xcode command-line tools and `protoc` on `PATH`. The `dist/`
output is git-ignored — it is a ~140 MB build artifact, not source.

## Use it

`Package.swift` exposes the `Tacenta` library. Add the package to an app,
then reach hosted Tacenta over TLS:

```swift
import Tacenta

let tenant = try await Tenant.connect(apiKey: apiKey)
try await tenant.signUp(username: "alice", password: password)
let keep = KeepState(sink: fileStateSink(path: statePath),
                     store: KeychainSecureStore(service: "com.example.chat.alice"))
let client = try await tenant.signIn(username: "alice", password: password, keep: keep)

if let bob = try await client.find(username: "bob") {
    let sent = try await client.send(to: bob, content: .text(text: "hello"))
    showSent(sent)
}

Task {
    for try await item in client.messages() {
        switch item {
        case let .message(from, content, id): store(id, from, content)
        case let .unreadable(from): tellUser("a message from \(from.user) could not be read")
        case let .delivered(_, id): showDelivered(id)
        case .sessionsReset: showQuietLine("Some earlier messages can't be shown on this phone.")
        }
    }
}
```

That is the whole surface an app uses (decision 0157): `Tenant.connect`,
`signUp`, `signIn`, and on the client `address()`, `find`, `send`,
`messages()`, `changePassword` and `shutdown()`. Delivery, resends, reconnecting, saving the
state and recovering from an older copy of it happen inside. Every call is
`async`, and the work runs on the SDK's own threads, so awaiting from the
main actor is fine. A local development gateway is
`Tenant.connect(apiKey: key, server: "127.0.0.1:4780")`.

`examples/quickstart` is the full runnable version (the Swift analogue of
`tacenta try`):

```bash
./build-xcframework.sh
swift run quickstart tct_your_key_here
```

`conformance` is the package's third target: the conversation the release
conformance run makes through this SDK against hosted Tacenta on every tag
(decision 0090), with `TACENTA_API_KEY` in the environment and
`TACENTA_SERVER` to point it at another server:

```bash
TACENTA_API_KEY=tct_your_key_here swift run conformance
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

## What a message carries

A message carries one kind of content (decision 0159), and the server cannot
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
_ = try await client.send(to: bob, content: .location(latitude: 51.5007, longitude: -0.1246,
                                                  accuracyMeters: nil, label: "Westminster"))
_ = try await client.send(to: bob, content: .paymentRequest(amount: 1250, currency: "EUR",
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

`messages()` yields, in order, each message (`.message(from:content:id:)`) and a
notice (`.unreadable(from:)`) when a message from someone reached this device
but cannot be read here, for example after an older copy of the state was put
back. The notice comes once per sender until one of their messages reads
again; tell the user, and the conversation goes on with the next message
either way.

`.delivered(to:id:)` says a message this device sent has arrived on the
recipient's device: `id` is what `send` returned. Until it comes, the
message is on its way; the server keeps it until the recipient's device
takes it, so there is no "failed" after `send` returns. Like a message, it
comes again after a restart if the app stopped before asking for the next
item, so mark the message delivered by `id`. While too many sent messages
are still waiting for theirs, `send` is refused with `RateLimited` and
nothing is sent; try again later (decision 0166).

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

Once `send` returns, the message is kept and resent until the recipient's
device confirms it: do not send it again, even after a network error. A
`send` the app cancels has an unknown outcome: the SDK finishes it, but the
result is not delivered, and sending again may deliver it twice.

## Errors

Every call throws `ClientError`, an enum with one case per kind and the
detail in `reason`. The kinds are the same on every head and described in
`sdk/SURFACE.md`; a case may be added, so switch with a default.

```swift
func signIn() async {
    do {
        client = try await tenant.signIn(username: "alice", password: password, keep: keep)
    } catch ClientError.SignInRefused {
        showPasswordPrompt()
    } catch {
        showError(error)
    }
}
```

## Releasing

For distribution, zip `dist/TacentaFFI.xcframework`, host it, and switch
`Package.swift`'s `binaryTarget` from `path:` to `url:` + `checksum:` (from
`swift package compute-checksum`). A versioned release workflow is future
work.
