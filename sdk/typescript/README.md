# @tacenta/sdk

End-to-end encrypted messaging for your app, on Node (22 or later). The
protocol, the sessions and the persisted state are the same Rust the native
clients run, compiled to WebAssembly; this package is the TypeScript head
on it (decision 0090).

```ts
import { Tenant, fileStateSink, osKeychainStore } from "@tacenta/sdk";

const tenant = await Tenant.connect("tct_your_api_key");
await tenant.signUp("alice", "correct-horse-battery-staple");
const alice = await tenant.signIn("alice", "correct-horse-battery-staple", {
  sink: fileStateSink("alice.state"),
  store: osKeychainStore("com.example.alice"),
});

const bob = await alice.find("bob");
if (bob) showSent(await alice.send(bob, "hello"));

for await (const item of alice.messages()) {
  if (item.kind === "message") show(item.message.from, item.message.content);
  else if (item.kind === "unreadable") console.log(`a message from ${item.from} could not be read`);
  else if (item.kind === "delivered") showDelivered(item.id);
  else console.log("this device's conversations were reset");
}
```

That is the whole surface an app uses (decision 0157): `Tenant.connect`,
`signUp`, `signIn`, and on the client `address`, `find`, `send`,
`messages()`, `changePassword` and `shutdown()`. Delivery, resends, reconnecting, saving the
state and recovering from an older copy of it happen inside.

`Tenant.connect` fetches the server's service document
(`/.well-known/tacenta`) and reaches the four services over the WebSocket
carriage it names: one `wss://` socket per service, terminated at the
server's edge. The server is hosted Tacenta unless you name one; a local
development gateway is `Tenant.connect(key, "127.0.0.1:4780")`.

## Keeping state

Give `signIn` a sink and a secure store and the device is kept: its
identity, its sessions, and what it has received but not yet confirmed. The
state is saved at sign-in, before every send goes out, and before what you
were handed is released on the server; a later `signIn` with the same pair
resumes it. A save that fails refuses that call. Without the pair, the
device lasts as long as the client.

The saved state is sealed: encrypted and authenticated under the store's
key and bound to its counter, so the file alone cannot be read and an older
copy put back is caught. Keep it app-private all the same.

The store holds a 32-byte key and a counter that only goes up, both in the
operating system's keychain, never beside the state. `osKeychainStore`
is a ready-made one: the login Keychain on macOS (through `security`) and
the Secret Service on Linux (through `secret-tool`, as GNOME Keyring and
KWallet provide it), with secrets passed on standard input, never on a
command line. A headless server usually runs no Secret Service; there it
reports `storeUnavailable`, and the app must decide where the key and
counter live. `TACENTA_KEYCHAIN_TEST=1 npm test` runs its tests against the
real keychain. A sink of your own can write the state in the same
transaction as your messages.

`examples/chat.mjs` is a small chat that keeps its device between runs. It
saves the state with `fileStateSink` under `osKeychainStore`, and keeps each
message by its id before asking for the next one, so a message handed over
twice is shown once. When a notice arrives, it marks the sent message
delivered. Run it from this folder once the SDK is built:

```bash
TACENTA_API_KEY=tct_... TACENTA_PASSWORD='a long password' node examples/chat.mjs bob alice
```

The test suite runs it against a local server, and `tacenta init typescript`
puts the same file in a new project as `chat.mjs`.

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

```ts
await alice.send(bob, { kind: "location", latitude: 51.5007, longitude: -0.1246, label: "Westminster" });
await alice.send(bob, { kind: "paymentRequest", amount: 1250, currency: "EUR", memo: "dinner" });

function show(from: string, content: Content) {
  switch (content.kind) {
    case "text": return showText(from, content.text);
    case "location": return showMap(from, content.latitude, content.longitude, content.label);
    case "paymentRequest": return showRequest(from, content.amount, content.currency, content.memo);
    case "custom": return showCustom(from, content.name, content.data);
    case "unsupported": return showText(from, "a message this version cannot display");
  }
}
```

A string passed to `send` is text.

## What arrives

`messages()` yields, in order, each message (`{ kind: "message", message }`)
and a notice (`{ kind: "unreadable", from }`) when a message from someone
reached this device but cannot be read here, for example after an older copy
of the state was put back. The notice comes once per sender until one of
their messages reads again; tell the user, and the conversation goes on with
the next message either way.

`{ kind: "delivered", to, id }` says a message this device sent has
arrived on the recipient's device: `id` is what `send` resolved to. Until it
comes, the message is on its way; the server keeps it until the recipient's
device takes it, so there is no "failed" after `send` resolves. Like a
message, it comes again after a restart if the app stopped before asking
for the next item, so mark the message delivered by `id`. While too many
sent messages are still waiting for theirs, `send` is refused with
`rateLimited` and nothing is sent; try again later (decision 0166).

`{ kind: "sessionsReset" }` comes first, before anything else, when signing
in discarded this device's conversations: its saved state was found older
than one already seen, by the secure store's counter or by the server.
Messages contacts sent before it are lost, and their next ones start new
conversations. The server cannot cause it by itself: it must show a record
this device signed. Show one quiet line, such as "Some earlier messages
can't be shown on this phone.", in the chats it affects; there is nothing
for the user to do.

A message counts as handled when you ask for the next one. Store it before
you do: the last message handed over before the app stopped comes again
after the next `signIn`, with the same `id`, so store messages by `id`.

Run one loop per client. A waiting loop does not hold the client: a `send`
goes through meanwhile. `shutdown()` ends the loop and refuses later calls.

## Where it runs: Node only

This head runs on Node and refuses in a browser, a Chrome extension
included (`Tenant.connect` throws `unsupportedPlatform`). A browser gives every
script on the page, and some extensions, the module's memory and whatever the
app stores, and has no storage that resists a rewrite of the site's data. The
other heads keep keys out of such reach and can detect a restore of an older
state; a browser head could do neither, so there is none.

On Node the process's TLS settings are the design's foundation:
`NODE_TLS_REJECT_UNAUTHORIZED=0` disables the certificate check it rests on.

## Errors

Everything this package throws is a `TacentaError` with a `kind` to branch
on and the detail in `message`. The kinds are the same on every head and
described in `sdk/SURFACE.md`; a kind may be added, so handle the ones you
branch on and let the rest fall through.

```ts
import { Tenant, TacentaError } from "@tacenta/sdk";

try {
  await tenant.signIn("alice", password);
} catch (e) {
  if (e instanceof TacentaError && e.kind === "signInRefused") showPasswordPrompt();
  else throw e;
}
```

## Building

```bash
npm run build:wasm   # compiles crates/tacenta-wasm with wasm-pack into wasm/
npm run build        # compiles src/ into dist/
```

`wasm/` and `dist/` are build output and not tracked. The end-to-end test
needs a harness build of the module, which adds tenant creation for the
test's own use and is not what the package ships (`npm pack` rebuilds the
module without it first):

```bash
npm run build:wasm:harness && npm run build && npm test
```

It builds and starts a local `tacenta-server` and `tacenta-gateway` from
the workspace, then signs two users up and in, messages both ways, resumes
from kept state and recovers from an older copy of it, entirely through the
carriage. The same run
also checks the package against the SDK surface manifest,
`sdk/surface.json`, in both directions: every call the manifest says this
head has must exist, and every public method must be in the manifest.

`conformance/run.mjs` is the same conversation against a real server, for
the conformance run every release tag makes against hosted Tacenta
(a private conformance workflow); it prints a transcript and needs a
tenant's API key:

```bash
TACENTA_API_KEY=tct_... node conformance/run.mjs
```

## What the module build fetches

`build:wasm`, `build:wasm:harness` and `prepack` run `wasm-pack`. It is not a
dependency of this package, so the version that builds is the one on `PATH`.
To compile and post-process the module, wasm-pack uses two more tools and
downloads each when it does not find a suitable one already installed:

- the `wasm-bindgen` command-line tool, at the version of the `wasm-bindgen`
  crate in `Cargo.lock` (0.2.126 at the time of writing);
- `wasm-opt` from Binaryen, which `crates/tacenta-wasm/Cargo.toml`
  (`[package.metadata.wasm-pack.profile.release]`) configures to optimise the
  module with `-Os` and two feature flags.

This repository pins no checksum for any of the three, and no version of
`wasm-opt`. Nothing here checks what those downloads served at build time, so
the bytes of `wasm/tacenta_bg.wasm` and `wasm/tacenta.js` depend on them as
well as on the source. A build that must be checkable installs all three
beforehand, at versions and from sources you have chosen and verified (for
example `cargo install --locked wasm-bindgen-cli --version =0.2.126`), so that
wasm-pack finds them and fetches nothing. `npm pack --ignore-scripts` skips the
rebuild and packs whatever `wasm/` holds.

## Not yet

The package is `private` pending the licensing gate every crate is behind
(decision 0090); nothing publishes to a registry before that is
settled.

The protocol has not yet had an independent audit. What is proven and what
is assumed is on the assurance page, and a package's claims may not outrun
it (decision 0090).
