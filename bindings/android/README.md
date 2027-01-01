# Tacenta Android SDK

The Tacenta client, packaged as an Android library (`.aar`). It wraps
[`tacenta-ffi`](../../crates/tacenta-ffi) (UniFFI) so an app depends on
end-to-end-encrypted messaging with one artifact, the Kotlin counterpart of the
[Swift SDK](../swift).

## Build

```bash
./build-aar.sh
```

This cross-compiles the FFI for the four Android ABIs (arm64-v8a, armeabi-v7a,
x86_64, x86), generates the Kotlin bindings, and assembles
`dist/tacenta.aar`. It needs the Android SDK and NDK (`ANDROID_HOME` /
`ANDROID_NDK_HOME`, or the standard macOS location), the Rust Android targets,
`protoc` on `PATH`, and a JDK (the Gradle wrapper here fetches Gradle itself).

## State

Built and checked. `build-aar.sh` produces a `dist/tacenta.aar` of about 10 MB
containing the compiled Kotlin (`classes.jar`) and `libtacenta_ffi.so` for all
four ABIs. The `android-package` job in the project's private CI builds it on
every push and asserts each
ABI and the compiled bindings are present, so the packaging cannot rot.

Two things had to be fixed to get there, both worth knowing:

- The FFI error field was called `message`. UniFFI maps an error enum to a
  Kotlin exception, where that name collides with `Throwable.message` and the
  generated bindings do not compile. It is `reason` now, on both bindings.
- The Kotlin bindings are generated with `--no-format`, since ktlint is only
  cosmetic and is not always installed. The recipe is `generate-kotlin.sh`,
  shared with the conformance run.

`conformance/` is the Kotlin part of the check run on each release: a JVM
program over the same generated Kotlin, bound through JNA to the FFI library
built for the host, so it needs no emulator. Its two users have no phone, which
only the test build allows. From this directory, after `generate-kotlin.sh
debug target/kotlin harness` at the repository root:

```bash
TACENTA_HARNESS=1 TACENTA_API_KEY=tct_your_key_here ./gradlew -p conformance -q run
```

`TACENTA_SERVER` points it at another server. The `android-package` job in
the project's private CI compiles it against the `.aar`'s Kotlin on every push.

## Use it

The package is on Maven Central. With `google()` and `mavenCentral()` in
`settings.gradle.kts`, name it in `app/build.gradle.kts`:

```kotlin
implementation("com.tacenta:tacenta-android:2.1.0")
```

To use one you built, put it in a folder an app can read, `lib/build/maven`
here:

```bash
./build-aar.sh
./gradlew :lib:publishReleasePublicationToFolderRepository
```

In your app, name the folder in `settings.gradle.kts`, before
`mavenCentral()`:

```kotlin
maven { url = uri("/path/to/tacenta/bindings/android/lib/build/maven") }
```

The package brings the other libraries it needs, and the rules for an app that
shrinks its code (R8), so you add none.

Your app makes an account in your own organisation with `signUp`, as below. To
try things out with a friend's phone, or to have a phone for a computer to
join, build the example app with your API key
([apps/README.md](../../apps/README.md)). An app built with another key makes
accounts in another organisation.

An app uses the same surface the other
languages have (`sdk/SURFACE.md`). Every account is a phone's: the account key
lives in the Android Keystore, StrongBox where the phone has it, and signs
after the owner's face or finger. A `Tenant` per tenant signs the phone up
(`signUp`, then `signIn` at later starts); `client.contacts()` checks friends,
and a message goes only to someone checked; `client.devices()` adds the
person's computer, backs the secret words up, moves the account to a new
phone and deletes it. Delivery, resends, reconnecting, saving the state and recovering from an
older copy of it happen inside. No host or port appears in an app: the tenant
discovers the services from the server's document.

```kotlin
// Every call that touches the network is a suspend fun.
val tenant = Tenant.connect(apiKey)
val keep = KeepState(fileStateSink(File(context.filesDir, "alice.state").path),
                     KeystoreSecureStore(context, "alice"))
val key = KeystoreAccountSigner.create(context, "alice", prompt)
// The password is the one the person picks for their computer.
val client = tenant.signUp("alice", computerPassword, keep, key)
// At the next start: tenant.signIn("alice", keep)

// Read what arrives from the start, before you send.
scope.launch {
    try {
        client.messages().asFlow().collect { item ->
            when (item) {
                // Someone wrote to you.
                is Incoming.Message -> store(item.id, item.from, item.content)
                // You wrote it on your other device.
                is Incoming.Sent -> storeMine(item.id, item.to, item.content)
                // It arrived.
                is Incoming.Delivered -> showDelivered(item.id)
                is Incoming.Unreadable ->
                    // From yourself, so not a friend's: no chat to open.
                    if (item.from == client.address().user)
                        showQuietLine("Some messages you sent from your computer may be missing here.")
                    else tellUser("a message from ${item.from} could not be read")
                is Incoming.SessionsReset -> showQuietLine("Some earlier messages can't be shown on this phone.")
            }
        }
    } catch (e: ClientException) {
        // The network was away for long, say. Start this loop again to go on.
        showQuietLine("Messages can't come in now: ${e.message}")
    }
}

// Show your code, scan theirs.
val check = client.contacts().check("bob")
showQrCode(check.code())
check.scan(scanQrCode())
check.confirm(Met.IN_PERSON)
val sent = client.send(check.user(), Content.Text("hello"))
showSent(sent)
```

A self-hosted server is `Tenant.connect(apiKey, "chat.example.org")`. A
local development server is reached from an emulator by forwarding the
gateway's port and the four service ports to the host, so that from the
emulator they are loopback, which is the only place a plaintext document is
accepted from:

```bash
for p in 4780 4720 4721 4722 4723; do adb reverse tcp:$p tcp:$p; done
```

then `Tenant.connect(apiKey, "127.0.0.1:4780")`. Every call is a
`suspend fun`, and the work runs on the SDK's own threads, so any dispatcher
will do.

## Keeping state

Give `signIn` a `KeepState` and the device is kept: its identity, its
sessions, and what it has received but not yet confirmed. The state is saved
at sign-in, before every send goes out, and before what you were handed is
released on the server; a later `signIn` with the same pair resumes it. A
save that fails refuses that call. Without a `KeepState`, the device lasts as
long as the client. A sink of your own (the generated `StateSink` interface)
can write the state in the same transaction as your messages.

The saved state is sealed: encrypted and authenticated under the store's
key and bound to its counter, so the file alone cannot be read and an older
copy put back is caught and recovered from. Keep it in `filesDir` all the
same, excluded from backup (a restored copy is an older state); never
external storage.

The library ships `com.tacenta.sdk.KeystoreSecureStore(context, name)`, a
`SecureStore` on the Android Keystore with no other dependency: an AES-256-GCM
key that never leaves the Keystore (StrongBox where the device has it) seals a
32-byte wrapping key and the rollback counter, each in its own file under
`noBackupFilesDir`, so neither is backed up. Once the key exists a missing or
altered counter file is refused (`ClientException.State`), never read as zero;
a Keystore that needs the user is `ClientException.StoreUnavailable`: retry
after unlock. On `State`, do not delete the state file. Use one `name` per
account on the device and one process at a time. Its on-device tests run with
`./gradlew -p lib connectedAndroidTest` against an emulator or a device. You
can still implement the generated `SecureStore` interface yourself.

What this store does and does not defend against, stated plainly: the sealed
files live in app-private storage, in the same class as the state file they
guard. It defeats a rewrite or rollback of the state file alone, which is the
common case (a backup restored, a sync tool, a copied directory). An attacker
with full write access to the app's private storage can put back older copies
of these files together with an older state; Android gives apps no hardware
rollback-resistant counter to close that.

## Deleting an account

On the phone, a person can delete their account for good, where the server
lets them. Where it does not, `deleteAccount` throws `SignInRefused`, as for a
wrong password. Ask them to confirm first. They prove it is them with a face or
finger, or with their password or the 13 words if those changed:

```kotlin
try {
    client.devices().deleteAccount(DeleteWith.AccountKey(key))
    // The SDK has wiped what it kept, and the client has stopped.
    clearChats()
} catch (e: ClientException.DeviceLockChanged) {
    // Ask for DeleteWith.Current(password) or DeleteWith.Words(words) instead.
    askForPasswordOrWords()
} catch (e: ClientException) {
    showError(e)
}
```

After `Network`, `ServerFailure` or `State` the account may be deleted
already. The next `signIn` settles it: it signs in, or it wipes what was kept
and throws `AccountDeleted`. Keep a note in your app before you ask. If the
note is there when the app starts, `keep.isWiped()` says whether to clear the
chats.

**`AccountDeleted` on a phone that did not ask is only the server's word**,
and the SDK has changed nothing. Say that the account was deleted, and let the
person clear it. Do not start the message loop again. A message to a friend
who deleted their account is `NotFound`.

A server may also let somebody who knows the password ask on a web page. The
account is then deleted after 30 days, unless the person opens the app. So each
time they open it (not when a push wakes it), call `appOpened` for every account
the app keeps. For the account that is not open, `Tenant` has the same call:

```kotlin
if (client.devices().appOpened()) {
    showNotice("Someone who knows your password asked to delete this account. Opening the app stopped it.")
    client.devices().deletionNoticeShown()
}
// The other account on this phone:
val owed = otherTenant.appOpened("alice", otherKeep)
```

If `owed` is true, show the notice and call `deletionNoticeShown` on that
`Tenant`.

If a call fails, make it again, at the latest when the app is next opened. An
app woken in the background asks `deletionState()`, which stops nothing. If it
is `DeletionState.Waiting`, show an alert that asks the person to open the app.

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

```kotlin
client.send("bob", Content.Location(51.5007, -0.1246, null, "Westminster"))
client.send("bob", Content.PaymentRequest(1250uL, "EUR", "dinner", null))

when (val content = message.content) {
    is Content.Text -> showText(content.text)
    is Content.Location -> showMap(content.latitude, content.longitude, content.label)
    is Content.PaymentRequest -> showRequest(content.amount, content.currency, content.memo)
    is Content.Custom -> showCustom(content.name, content.data)
    is Content.Unsupported -> showText("a message this version cannot display")
}
```

## What arrives

`messages()` gives you what happens, in order:

- `Incoming.Message`, with `from`, `content` and `id`: someone wrote to you.
- `Incoming.Sent`, with `to`, `content` and `id`: you wrote it on your other
  device.
- `Incoming.Delivered`, with `to` and `id`: it arrived.

`from` and `to` are people, `tenant/name`. `send` takes a person too, so
`send(item.from, ...)` answers a message, and `"bob"` alone is someone in your
own tenant. You never name a device: a message reaches the person's phone,
and their computer if they have one. Your own name is refused with
`InvalidArgument`.

Show an `Incoming.Sent` item in `to`'s chat as your own message, with no
alert. Its `id` is what `send` returned on the other device, and it can come
again after a restart, so store it by `id`. It does not say that the friend
has the message: only the device that sent it is told that.

`Incoming.Unreadable`, with `from`, is a notice that comes when a message
from someone reached this device but cannot be read here, for example after an
older copy of the state was put back. It comes once for each device of the
sender, until a message from that device reads again; tell the user, and the
conversation goes on with the next message either way. If `from` is this user
(`client.address().user`), some messages they sent from their other device may
be missing here, and it comes again when more may be. Say so in one line, and
open no chat with themselves.

`Incoming.Delivered` says a message this device sent has arrived on one of
the friend's devices: `id` is what `send` returned. It comes once for each
device they have, with the same `id`. Until it comes, the message is on its
way; the server keeps it until the recipient's device takes it, so there is no "failed" after `send` returns.
Like a message, it comes again after a restart if the app stopped before
asking for the next item, so mark the message delivered by `id`. While too
many sent messages are still waiting for theirs, `send` is refused with
`RateLimited` and nothing is sent; try again later.

`Incoming.SessionsReset` comes first, before anything else, when signing in
discarded this device's conversations: its saved state was found older than
one already seen, by the secure store's counter or by the server.
Messages contacts sent before it are lost, and their next ones start new
conversations. The server cannot cause it by itself: it must show a record
this device signed. Show one quiet line, such as "Some earlier messages
can't be shown on this phone.", in the chats it affects; there is nothing
for the user to do.

A message counts as handled when the collector returns and the flow asks for
the next one. Store it in the collector: the last message handed over before
the app stopped comes again after the next `signIn`, with the same `id`, so
store messages by `id`.

Run one collector per client. A waiting collector does not hold the client:
a `send` goes through meanwhile. `shutdown()` ends the flow and refuses later
calls.

On a phone, call `pause()` when the app goes to the background and `resume()`
when it comes back or a push wakes it. Paused, the phone counts as gone, so
a server that sends push wakes it (hosted Tacenta wakes only our own app); the
flow waits quietly, a message for which
`send` returned is kept until `resume()`, and a step the person has not finished
(a check, a backup, a link) goes on afterwards. The first message to a friend
after the app starts, or to a device they just added, may need the server: that
send may fail as `Network`, and then nothing is kept.
Do not use `shutdown()` for this: it ends those steps. The step's object must outlive a turned phone and a tapped
notification too: the reference app has one activity that is never made
again (`launchMode`, `configChanges` in its manifest).

Once `send` returns, the message is kept and resent until the recipient's
device confirms it: do not send it again, even after a network error. A
`send` the app cancels has an unknown outcome: the SDK finishes it, but the
result is not delivered, and sending again may deliver it twice.

## Errors

Every call throws `ClientException`, a sealed class with one subclass per
kind and the detail in `reason`. `sdk/SURFACE.md` says what each kind means
and what to do. A subclass may be added, so `when` with an `else`.

`DeviceNotSecureEnough` means there is something to turn on (its `reason` is
one of `DeviceNotSecureEnoughReason`). `DeviceLockChanged` means that the
faces, fingers or screen lock changed and the account key no longer works: the
person's 13 words bring the account back.

A `SecureStore` implementation should throw
`ClientException.State`, or `ClientException.StoreUnavailable` when the
Keystore cannot be reached yet. `DeviceNotSecureEnough` and
`DeviceLockChanged` reach the app as they are; anything else it throws is
reported as `State`, with the reason.

```kotlin
try {
    tenant.signIn("alice", keep)
} catch (e: ClientException.SignInRefused) {
    showMovedAway()
}
```
