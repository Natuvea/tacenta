# @tacenta/sdk

[![npm version](https://img.shields.io/npm/v/@tacenta/sdk)](https://www.npmjs.com/package/@tacenta/sdk)
[![licence: Apache-2.0](https://img.shields.io/npm/l/@tacenta/sdk)](https://github.com/Natuvea/tacenta/blob/main/LICENSE)
[![Node 22 or later](https://img.shields.io/node/v/@tacenta/sdk)](https://nodejs.org)

End-to-end encrypted messaging for desktop apps and command-line tools, on Node.
Messages are encrypted on one person's device and decrypted on the other's. The
server between them never has the keys.

## The phone comes first

**Your users sign up in your mobile app, not here.** This package cannot make an
account. It adds a computer to an account that is already on a phone:

1. **On the phone,** a person signs up in your iPhone or Android app, and saves
   their 13 secret words.
2. **On the computer,** they sign in to your Node app with the same name and
   password. Your app shows a QR code.
3. **On the phone again,** they scan the QR code, then type the six numbers the
   computer shows. The computer can now send and read messages as that person.

So you need a mobile app too. You build it with the
[Swift](https://tacenta.com/sdk/swift/) or
[Kotlin](https://tacenta.com/sdk/kotlin/) package. To try things out, build our
[example app](https://github.com/Natuvea/tacenta/blob/main/apps/README.md)
instead. Then follow [Get started](#get-started).

## Install

```bash
npm install @tacenta/sdk
```

Run this short program only after the phone has added your computer. It shows
what arrives, and answers a hello. Save it as `hello.mts` and run
`node hello.mts`, with Node 22.18 or later:

```ts
import { Tenant, fileStateSink, touchIdStore } from "@tacenta/sdk";

const tenant = await Tenant.connect(process.env.TACENTA_API_KEY!);
const signIn = await tenant.signInComputer("alice", process.env.TACENTA_PASSWORD!, {
  sink: fileStateSink("alice.state"),
  // On Linux and Windows: tpmStore("alice-chip", "com.example.alice", pin)
  store: touchIdStore("alice-chip", "com.example.alice"),
});
if (!("client" in signIn)) throw new Error("Add this computer first: see Get started, step 4.");
const alice = signIn.client;

for await (const item of alice.messages()) {
  if (item.kind !== "message" || item.message.content.kind !== "text") continue;
  const { from, content } = item.message;
  console.log(`${from} wrote: ${content.text}`);
  if (content.text === "hello") await alice.send(from, "hi there");
}
```

## Get started

You need your own phone, and a second phone to be your friend's. To try it out,
an iPhone simulator or an Android emulator can stand in for either one: paste
the codes there instead of scanning them.

1. **Get your developer API key** at
   [tacenta.com/signup](https://tacenta.com/signup/). Keep it secret. The phones
   and the computer all use the same one.
2. **Sign up on both phones.** Build our example app for
   [iPhone or Android](https://github.com/Natuvea/tacenta/blob/main/apps/README.md)
   with your API key in it. It is not in the app stores yet. Sign up as `alice`
   on your phone and as `bob` on the other, each with a password. Then scan each
   other's codes, so each phone knows the other is real. The
   [quickstart](https://tacenta.com/quickstart/) walks through it.
3. **Save alice's 13 secret words.** On alice's phone, choose Me, then Back up
   your account. The words bring the account back if the phone is lost. A
   computer can't be added before they are saved.
4. **Add this computer.** Copy the whole program from the
   [TypeScript page](https://tacenta.com/sdk/typescript/) and run it. The page
   says how to give it your API key and alice's password. The first time, it prints
   a code as text, and `tacenta qr` from the
   [command-line tool](https://tacenta.com/sdk/#keys) draws it as a QR code. On
   alice's phone, choose Me, then Computer, then Add a computer. Scan the code
   and type the six numbers.

That program then writes to bob. The next run needs no code, and the short
program above works too, from the same folder. When the phone asks, tap **Keep
it signed in**: a computer is signed out after 14 days without it.

## Good to know

- **You send to a person, not to a device.** `"bob"` is enough, and the message
  reaches every device bob has.
- **Only to friends checked on the phone.** Anyone else is refused with
  `notChecked`. The list of friends arrives while you read `messages()`, so
  start reading before you send.
- **Store each item by its `id` before you ask for the next one.** If your app
  stops first, it gets the item again.
- **The saved state is encrypted**, under a key kept with the computer's
  security chip: Touch ID on a Mac, a TPM with a PIN on Linux and Windows. Most
  Linux computers need
  [one setup step](https://github.com/Natuvea/tacenta/blob/main/sdk/typescript/SECURE-STORES.md#the-setup-step-on-linux)
  first.
- **Errors have a `kind`.** Everything thrown is a `TacentaError`: look at its
  `kind`, and keep the `message` for a log.
- **Where the server allows it, an account can be deleted on its phone.** Then `messages()` and the next
  sign-in throw `accountDeleted`. Say so, stop reading, and let the person clear
  what your app kept. Don't clear it by yourself: this is only the server's word.
- **Node only.** It refuses to run in a browser, where other scripts could reach
  the keys. Never set `NODE_TLS_REJECT_UNAUTHORIZED=0`.

## What it does not do yet

Groups, bots and accounts without a phone are not supported. The protocol has
not had an independent audit. What is proven, what is tested and what is
assumed is on the [assurance page](https://tacenta.com/assurance/).

## Documentation

- [Guide for TypeScript](https://tacenta.com/sdk/typescript/): a first program,
  what arrives, and what a message can carry
- [Keeping state in production](https://tacenta.com/docs/production-state/)
- [Every call and error](https://tacenta.com/sdk/calls/), and the
  [generated reference](https://tacenta.com/dl/reference/typescript/)
- [The secure stores in detail](https://github.com/Natuvea/tacenta/blob/main/sdk/typescript/SECURE-STORES.md)
- [Building it yourself](https://github.com/Natuvea/tacenta/blob/main/sdk/typescript/BUILDING.md)
- [Reporting a vulnerability](https://tacenta.com/security/)

Apache-2.0
