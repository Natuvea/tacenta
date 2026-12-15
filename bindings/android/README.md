# Tacenta Android SDK

The Tacenta client, packaged as an Android library (`.aar`). It wraps
[`tacenta-ffi`](../../crates/tacenta-ffi) (UniFFI) so an app depends on
end-to-end-encrypted messaging with one artifact, the Kotlin counterpart of the
[Swift SDK](../swift) (decision record 0052).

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

Built and checked. `build-aar.sh` produces a `dist/tacenta.aar` of about 7.8 MB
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

`conformance/` is the release conformance run's Kotlin head (decision 0090): a JVM program over the same generated Kotlin, bound through JNA to
the FFI library built for the host, so it needs no emulator. From this
directory, after `generate-kotlin.sh debug target/kotlin` at the repository
root:

```bash
TACENTA_API_KEY=tct_your_key_here ./gradlew -p conformance -q run
```

`TACENTA_SERVER` points it at another server. The `android-package` job in
the project's private CI compiles it against the `.aar`'s Kotlin on every push.

## Use it

Once built, an app declares the `.aar` and uses the same surface the other
heads expose (decision 0157): a `Tenant` per tenant (`connect`, `signUp`,
`signIn`), and the `Client` it hands out (`address`, `find`, `send`,
`messages`, `changePassword`, `shutdown`). Delivery, resends, reconnecting, saving the state
and recovering from an older copy of it happen inside. No host or port
appears in an app: the tenant discovers the services from the server's
document (decision 0090).

```kotlin
// Every call that touches the network is a suspend fun.
val tenant = Tenant.connect(apiKey)
tenant.signUp("alice", password)
val keep = KeepState(fileStateSink(File(context.filesDir, "alice.state").path),
                     KeystoreSecureStore(context, "alice"))
val client = tenant.signIn("alice", password, keep)

client.find("bob")?.let { bob ->
    val sent = client.send(bob, Content.Text("hello"))
    showSent(sent)
}

scope.launch {
    client.messages().asFlow().collect { item ->
        when (item) {
            is Incoming.Message -> store(item.id, item.from, item.content)
            is Incoming.Unreadable -> tellUser("a message from ${item.from.user} could not be read")
            is Incoming.Delivered -> showDelivered(item.id)
            is Incoming.SessionsReset -> showQuietLine("Some earlier messages can't be shown on this phone.")
        }
    }
}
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

What this store does and does not defend against, stated plainly: the
sealed files live in app-private storage, in the same class as the state file
they guard. It defeats a rewrite or rollback of the state file alone, which
is the common case (a backup restored, a sync tool, a copied directory). An
attacker with full write access to the app's private storage can put back
older copies of these files together with an older state; Android gives apps
no hardware rollback-resistant counter to close that. Decision 0078's status
records the same limit.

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

```kotlin
client.send(bob, Content.Location(51.5007, -0.1246, null, "Westminster"))
client.send(bob, Content.PaymentRequest(1250uL, "EUR", "dinner", null))

when (val content = message.content) {
    is Content.Text -> showText(content.text)
    is Content.Location -> showMap(content.latitude, content.longitude, content.label)
    is Content.PaymentRequest -> showRequest(content.amount, content.currency, content.memo)
    is Content.Custom -> showCustom(content.name, content.data)
    is Content.Unsupported -> showText("a message this version cannot display")
}
```

## What arrives

`messages()` yields, in order, each message (`Incoming.Message`, with `from`,
`content` and `id`) and a notice (`Incoming.Unreadable`, with `from`) when a
message from someone reached this device but cannot be read here, for
example after an older copy of the state was put back. The notice comes
once per sender until one of their messages reads again; tell the user, and
the conversation goes on with the next message either way.

`Incoming.Delivered`, with `to` and `id`, says a message this device sent
has arrived on the recipient's device: `id` is what `send` returned. Until
it comes, the message is on its way; the server keeps it until the
recipient's device takes it, so there is no "failed" after `send` returns.
Like a message, it comes again after a restart if the app stopped before
asking for the next item, so mark the message delivered by `id`. While too
many sent messages are still waiting for theirs, `send` is refused with
`RateLimited` and nothing is sent; try again later (decision 0166).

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

Once `send` returns, the message is kept and resent until the recipient's
device confirms it: do not send it again, even after a network error. A
`send` the app cancels has an unknown outcome: the SDK finishes it, but the
result is not delivered, and sending again may deliver it twice.

## Errors

Every call throws `ClientException`, a sealed class with one subclass per
kind and the detail in `reason`. The kinds are the same on every head and
described in `sdk/SURFACE.md`; a subclass may be added, so `when` with an
`else`. A `SecureStore` implementation should throw
`ClientException.State`, or `ClientException.StoreUnavailable` when the
Keystore cannot be reached yet; anything else it throws is reported as
`State`, with the reason.

```kotlin
try {
    tenant.signIn("alice", password, keep)
} catch (e: ClientException.SignInRefused) {
    showPasswordPrompt()
}
```
