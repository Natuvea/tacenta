# @tacenta/sdk

End-to-end encrypted messaging for your app, on Node (22 or later). The
protocol, the sessions and the persisted state are the same Rust the native
clients run, compiled to WebAssembly; this package is the TypeScript part.

A person's account lives on their phone, in the Tacenta app: the phone
signs up, holds the account key in its security chip, and checks friends by
scanning their codes. This package signs a computer in for that phone to
add, and chats from it with the people the phone checked.

## Your first chat

Before you start:

1. **Your API key**, from [tacenta.com/signup](https://tacenta.com/signup/).
   It starts `tct_`. Keep it secret. It belongs to your organisation, and
   signs in only accounts made with the same key.
2. **On your phone**, an account in your own organisation. You make it in the
   example app, which you build yourself with that key
   ([apps/README.md](https://github.com/Natuvea/tacenta/blob/main/apps/README.md) has
   every step): an app built with another key makes accounts in another
   organisation, and this computer can't sign in to them. Get the code first,
   and run these from its top folder:
   `git clone https://github.com/Natuvea/tacenta`.
   - iPhone: run `bindings/swift/build-xcframework.sh`, then follow the iPhone
     steps in apps/README.md: you sign it with your own Apple team and app id.
   - Android: run `bindings/android/build-aar.sh`, then
     `./gradlew installDebug -Ptacenta.apiKey=tct_...` in `apps/android`.

   Then, in the app:
   - Make your account, say `alice`, and choose the password for your
     computer.
   - Save your 13 secret words: Me, then Back up your account. You can add a
     computer only after that.
   - Check one friend, say `bob`, by scanning his code. He needs an app built
     with your key too.
3. **This package.** Build it from the source ("Building" below), then add it
   in a new folder beside the checkout:

   ```bash
   npm init -y && npm install ../tacenta/sdk/typescript
   ```

This is a whole chat with bob. Save it as `chat.mts`:

```ts
import { createInterface } from "node:readline";
import { Tenant, fileStateSink, touchIdStore, tpmStore, type Client, type ComputerLink } from "@tacenta/sdk";

// 1. Connect with your API key, and sign alice in on this computer. The
// password is the one she chose on her phone for her computer.
const tenant = await Tenant.connect(process.env.TACENTA_API_KEY!);
const signIn = await tenant.signInComputer("alice", process.env.TACENTA_PASSWORD!, {
  sink: fileStateSink("alice.state"),
  // Locked by this computer's security chip: a finger on a Mac, a PIN elsewhere.
  store: process.platform === "darwin"
    ? touchIdStore("alice-chip", "com.example.alice")
    : tpmStore("alice-chip", "com.example.alice", process.env.TACENTA_PIN!),
});
const alice = "client" in signIn ? signIn.client : await addedByPhone(signIn.link);

// 2. Show what arrives. Start this before you send: the friends alice
// checked on her phone come this way too. It keeps running from here on.
void showWhatArrives(alice);

// 3. Send each line you type to bob. Ctrl-D ends the chat.
console.log("Write to bob:");
let sending = Promise.resolve();
for await (const line of createInterface({ input: process.stdin })) {
  // One after another, but without waiting here: Ctrl-D must work also when
  // the network is silent and a send gets no answer.
  sending = sending.then(() => sendToBob(line));
}
// Your last lines may still be on their way: they have ten seconds.
await Promise.race([sending, new Promise((late) => setTimeout(late, 10_000).unref())]);
await alice.shutdown();

async function sendToBob(line: string) {
  try {
    await alice.send("bob", line);
  } catch (e) {
    console.log("Not sent:", (e as Error).message);
  }
}

async function showWhatArrives(client: Client) {
  try {
    for await (const item of client.messages()) {
      if (item.kind === "message") {
        // Someone wrote to you.
        console.log(item.message.from, "wrote:", item.message.content);
      } else if (item.kind === "sent") {
        // You wrote it on your phone.
        console.log("you wrote to", item.to, "on your phone:", item.content);
      } else if (item.kind === "delivered") {
        // It arrived.
        console.log("message", item.id, "arrived");
      } else if (item.kind === "unreadable") {
        // From you, or from a friend? Your address starts with your name.
        if (client.address.startsWith(item.from + "/")) {
          console.log("Some messages you sent from your phone may be missing here.");
        } else {
          console.log("A message from", item.from, "could not be read.");
        }
      }
    }
  } catch (e) {
    // The network was away for long, say. Wait a moment, then go on.
    console.log("Messages can't come in now:", (e as Error).message);
    setTimeout(() => void showWhatArrives(client), 5000);
  }
}

// Only the first time: the phone adds this computer.
async function addedByPhone(link: ComputerLink): Promise<Client> {
  console.log("Scan this code with the phone:", link.code);
  let numbers: string | null = null;
  for (;;) {
    if (!numbers) {
      numbers = await link.numbers();
      if (numbers) console.log(`Type ${numbers} on the phone.`);
    }
    const client = await link.finish();
    if (client) return client;
    await new Promise((wait) => setTimeout(wait, 1000));
  }
}
```

Run it with your key and the computer password in the environment (Node
22.18 or later runs TypeScript as it is):

```bash
export TACENTA_API_KEY=tct_... TACENTA_PASSWORD='your computer password'
node chat.mts
```

On a Mac, touch the sensor when it asks: the box may say "osascript", which is
part of your Mac. On Linux and Windows, also choose a PIN of eight digits and
set `TACENTA_PIN` to it, the same one each time. If the program stops with
`deviceNotSecureEnough`, this computer's chip can't hold the key: see
[Keeping state](#keeping-state), or leave out the `{ sink, store }` part, and
each run is a new computer for the phone to add.

The first time, it prints a code for the phone to scan. `tacenta qr '<the
code>'`, from the Tacenta command line, draws it as a QR code. On the phone,
choose Me, then Computer, then Add a computer. Scan the code, and type the six
numbers your program shows. The next run is the same computer and needs no
code.

Three things to know:

- **You send to a person, not to a device.** `"bob"` is enough. Everywhere a
  person is named for you, it is with your tenant's name in front, such as
  `acme/bob`, and `send` takes that too. So to answer a message, send to its
  `from`. A person's message reaches every device they have.
- **You can write only to friends checked on the phone.** Anyone else is
  refused with `notChecked`, and your own name with `invalidArgument`. The
  friends come from the phone while you read `messages()`, so start reading
  first. The first time, that takes a moment: if a friend is refused, wait a
  few seconds and try again.
- **`send` gives you the message's id.** Keep it: `delivered` names the same
  id later.

That is almost the whole surface an app uses (`sdk/SURFACE.md`):
`Tenant.connect` and `signInComputer`, and on the client `address`, `send`,
`messages()`, `alerts`, `acknowledgeAlert`, `contacts().list()`,
`devices().profile()`, `devices().signOut()` and `shutdown()`. Delivery,
resends, reconnecting, saving the state and recovering from an older copy of it
happen inside.

Keep the state: with it the next start is the same computer and needs no
scan. Until the phone adds the computer, the server lets it talk only to its
own phone, for ten minutes; a code is good for one use and five minutes.

`Tenant.connect` fetches the server's service document
(`/.well-known/tacenta`) and reaches the four services over the WebSocket
carriage it names: one `wss://` socket per service, terminated at the
server's edge. The server is hosted Tacenta unless you name one; a local
development gateway is `Tenant.connect(key, "127.0.0.1:4780")`.

## Keeping state

Give `signInComputer` a sink and a secure store and the device is kept: its
identity, its sessions, and what it has received but not yet confirmed. The
state is saved at sign-in, before every send goes out, and before what you
were handed is released on the server; a later `signInComputer` with the same pair
resumes it. A save that fails refuses that call, and the state saved before
it stays good. Without the pair, the
device lasts as long as the client.

The saved state is sealed: encrypted and authenticated under the store's
key and bound to its counter, so the file alone cannot be read and an older
copy put back is caught. Keep it app-private all the same.

The store holds a 32-byte key and a counter that only goes up, never beside the
state. A computer whose chip can't hold the key keeps nothing: no weaker store
is offered. A sink of your own can write the state in the same transaction as
your messages.

`tpmStore(dir, service, pin)` keeps the key in the computer's TPM security
chip, opened with a PIN of six to
thirty-two digits that the chip limits guesses on. On Windows it needs nothing
installed (a PowerShell helper; the counter is in Credential Manager). On Linux
it needs `tpm2-tools`, `secret-tool` (package `libsecret-tools` on Debian and
Ubuntu, `libsecret` elsewhere) and a running keyring, GNOME Keyring or KWallet,
for the counter: a desktop has one, a server or a plain ssh session does not.
`await tpmShortestPin()` says how many digits this chip needs so that
guessing the PIN takes ten years on average: six on a Linux chip after
the setup step below, seven on Windows. It checks the chip before the PIN is
ever sent and refuses a chip whose guess limit is off, weak, or can be
cleared, as `deviceNotSecureEnough` with a `reason`: `noTpm`, `tpmNotAllowed` (on
most Linux systems the user must be in the `tss` group), `addonMissing` (install
`tpm2-tools` and `secret-tool`), `tpmChecksFailed`, `softwareTpm` (a software chip, as in most virtual
machines) or `unsupportedSystem`. A wrong PIN is
`storeUnavailable` with reason `wrongPin`, a chip that has stopped taking
guesses for now `pinLocked`, a PIN shorter than the chip needs
`pinTooShort`, and a keyring that is locked or not running `keyringLocked`. A
PIN or service name the store can't take is `invalidArgument`. `validPin` says whether a PIN will be taken.
`TACENTA_REAL_TPM=1 npm test` also runs its tests on the real chip, spending
one guess.

`touchIdStore(dir, service)` is the Mac's: the key is made by the Mac's Secure
Enclave, never leaves it, and is used only with a finger on Touch ID (adding or
removing a finger kills it); the counter is in the login keychain. Node reaches
the Secure Enclave through macOS's own `osascript`, so nothing needs
installing. It is the same store, file for file, as the Rust crate's
`TouchIdStore` and the CLI's. Nothing touches the Secure Enclave until the key
is first asked for, and the first finger comes before the key is kept. A Mac
that can't make the key (no Secure Enclave, no Touch ID, no finger enrolled) is
`deviceNotSecureEnough`: with nothing kept yet, sign in without a store. A
cancelled prompt is `storeUnavailable` `cancelled`, a lockout after wrong
fingers `fingerLocked`; both keep the state. If the fingers on this Mac changed
since, it is `deviceLockChanged`: the kept state can't be opened again, so
start with a new `dir`, `service` and state file, and the phone adds this
computer again. Anywhere but a Mac it is `deviceNotSecureEnough`
`unsupportedSystem`. The Touch ID box names macOS's helper, "osascript", and
its own words; macOS does not show a reason given for this kind of key (tried
21 Dec), so say what the finger is for just before asking, as the `chat`
example does.

On Windows each call to the store starts a helper process (about a
second), and Credential Manager needs a logged-in session.

Most Linux computers need a one-time admin step first, from the top folder of
the same code:
`sudo sdk/linux/tacenta-tpm-setup.sh <username>` adds the user to `tss`
and, if the chip has no lockout password, sets a random one that is never
kept (first setting the limit to 32 wrong PINs, then one every two hours,
if the chip allowed more). Without that password anyone who can run
programs on the computer can reset the chip's count of wrong PINs. The
cost: the chip's wrong-PIN lockout can then only be undone by clearing
the chip in the firmware settings. A chip that already has one is left
alone.

`examples/chat.mjs` is the same chat, one message a run, that also keeps its
messages between runs. The first run shows a code for the phone to scan. It saves the
state with `fileStateSink` under `touchIdStore` on a Mac and `tpmStore`
elsewhere, or keeps nothing if the chip can't hold the key. It keeps each
message by its id before asking for the next one, so a message handed over
twice is shown once. It shows what you sent from your phone too, and marks a
message delivered when it arrives. Run it from this folder once the SDK is built:

```bash
TACENTA_API_KEY=tct_... TACENTA_PASSWORD='your computer password' node examples/chat.mjs alice bob hello
```

The test suite runs it against a local server, and `tacenta init typescript`
puts the same file in a new project as `chat.mjs`.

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

```ts
await alice.send("bob", { kind: "location", latitude: 51.5007, longitude: -0.1246, label: "Westminster" });
await alice.send("bob", { kind: "paymentRequest", amount: 1250, currency: "EUR", memo: "dinner" });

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

`messages()` gives you one item at a time, in order. Look at its `kind`:

- `message`: someone wrote to you.
- `sent`: you wrote it on your other device.
- `delivered`: it arrived.

| `kind` | Fields | What to do with it |
|---|---|---|
| `message` | `message.from`, `message.content`, `message.id` | Show it in `from`'s chat. |
| `sent` | `to`, `content`, `id` | Show it in `to`'s chat as your own message, with no alert. |
| `delivered` | `to`, `id` | Mark your message with this `id` as arrived. |
| `unreadable` | `from` | Say that a message from `from` could not be read. If that is you, see below. |
| `sessionsReset` | none | Show one quiet line, such as "Some earlier messages can't be shown on this computer." |

`from` and `to` are people, such as `acme/bob`.

**Store each item by its `id`, before you ask for the next one.** Asking for
the next one says that you have kept this one. If the app stops before that,
you are given it again at the next start, with the same `id`: if you have that
`id` already, skip it.

**`sent`.** A person can use a phone and a computer. What they send from the
phone comes to the computer as a `sent` item, and the other way round, so
both show the whole chat. Its `id` is the one `send` gave on the other device.
It does not say that the friend has the message: only the device that sent it
gets the `delivered` item.

**`delivered`.** Until it comes, the message is on its way: the server keeps
it until the friend's device takes it, so there is no "failed" after `send`
resolves. It comes once for each device the friend has, with the same `id`.
While too many sent messages are still on their way, `send` is refused with
`rateLimited` and nothing is sent; try again later.

**`unreadable`.** A message reached this device but cannot be read here, for
example after an older copy of the state was put back. It is not given for
every lost message, only once for each device the messages came from, until
one from there reads again. The chat goes on with the next message.

If `from` is the person signed in here, it is not a chat with themselves:
some messages they sent from their phone may be missing here. Show one line
that says so. It is "may be" because it can also be something the two devices
tell each other, and it is given again when more may be missing. To tell
whether it is them, look at `client.address`, which is their name and then
the device, such as `acme/alice/2`:

```ts
const mine = client.address.startsWith(item.from + "/");
```

**`sessionsReset`.** This comes first, before anything else, when signing in
found this device's saved state older than one already seen, by the secure
store's counter or by the server. Messages friends sent before it are lost,
and their next ones start new conversations. The server cannot cause it by
itself: it must show a record this device signed. There is nothing for the
person to do.

Run one loop per client. A waiting loop does not hold the client: a `send`
goes through meanwhile. When the network is away for more than some seconds,
the loop throws an error of kind `network`. Nothing is lost: wait a moment and
start the loop again, as the first example does. `shutdown()` ends the loop,
refuses later calls and closes every connection, so a program with nothing
else to do ends by itself, within about ten seconds even when the network has
gone silent.

## Where it runs: Node only

This package runs on Node and refuses in a browser, a Chrome extension included
(`Tenant.connect` throws `unsupportedPlatform`). A browser gives every script
on the page, and some extensions, the module's memory and whatever the app
stores, and has no storage that resists a rewrite of the site's data. The SDKs
for other platforms keep keys out of such reach and can detect a restore of an
older state; one in a browser could do neither, so there is none.

On Node the process's TLS settings are the design's foundation:
`NODE_TLS_REJECT_UNAUTHORIZED=0` disables the certificate check it rests on.

## Errors

Everything this package throws is a `TacentaError`. Your app looks at its
`kind`. The detail in `message` is for a log line. For `deviceNotSecureEnough`
and `storeUnavailable` there is also a short `reason`, such as `tpmNotAllowed`
or `wrongPin`. `sdk/SURFACE.md` says what each kind means and what to do. A kind
may be added, so handle the ones you need and let the rest fall through.

```ts
import { Tenant, TacentaError } from "@tacenta/sdk";

try {
  await tenant.signInComputer("alice", password, keep);
} catch (e) {
  if (e instanceof TacentaError && e.kind === "signInRefused") showPasswordPrompt();
  else throw e;
}
```

## Building

You need Node, [Rust](https://rustup.rs),
[wasm-pack](https://github.com/rustwasm/wasm-pack) and
[protoc](https://protobuf.dev/installation/). In this folder,
`sdk/typescript`:

```bash
npm install          # the TypeScript compiler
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

It builds and starts a local `tacenta-server` and `tacenta-gateway` from the
workspace, then signs two users up and in, messages both ways, resumes from
kept state and recovers from an older copy of it, entirely through the
carriage. The same run also checks the package against the SDK surface
manifest, `sdk/surface.json`, in both directions: every call the manifest says
this package has must exist, and every public method must be in the manifest.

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

The protocol has not yet had an independent audit. What is proven and what
is assumed is on the assurance page, and a package's claims may not outrun
it.
