# @tacenta/sdk

[![npm version](https://img.shields.io/npm/v/@tacenta/sdk)](https://www.npmjs.com/package/@tacenta/sdk)
[![licence: Apache-2.0](https://img.shields.io/npm/l/@tacenta/sdk)](https://github.com/Natuvea/tacenta/blob/main/LICENSE)
[![Node 22 or later](https://img.shields.io/node/v/@tacenta/sdk)](https://nodejs.org)

End-to-end encrypted messaging for your app, on Node. Messages are encrypted on
one person's device and decrypted on the other's. The server between them never
has the keys.

```bash
npm install @tacenta/sdk
```

Once your phone has added this computer ([Get started](#get-started)), this shows
what arrives and answers a hello:

```ts
import { Tenant, fileStateSink, touchIdStore } from "@tacenta/sdk";

const tenant = await Tenant.connect(process.env.TACENTA_API_KEY!);
const signIn = await tenant.signInComputer("alice", process.env.TACENTA_PASSWORD!, {
  sink: fileStateSink("alice.state"),
  // On Linux and Windows: tpmStore("alice-chip", "com.example.alice", pin)
  store: touchIdStore("alice-chip", "com.example.alice"),
});
if (!("client" in signIn)) throw new Error("Add this computer first: see Get started, step 3.");
const alice = signIn.client;

for await (const item of alice.messages()) {
  if (item.kind !== "message" || item.message.content.kind !== "text") continue;
  const { from, content } = item.message;
  console.log(`${from} wrote: ${content.text}`);
  if (content.text === "hello") await alice.send(from, "hi there");
}
```

## Get started

An account lives on a person's phone, and the phone adds their computer. So the
first message takes a phone as well as this package:

1. **Get an API key** at [tacenta.com/signup](https://tacenta.com/signup/). Keep
   it secret.
2. **Make an account on a phone.** For now you build the example app yourself,
   for [iPhone or Android](https://github.com/Natuvea/tacenta/blob/main/apps/README.md).
   Use the same API key in the app. Choose a name and a password for your
   computer, save the 13 secret words, and check a friend. The friend needs the
   app on their own phone, with the same key. The
   [quickstart](https://tacenta.com/quickstart/) walks through it.
3. **Add this computer.** The
   [TypeScript page](https://tacenta.com/sdk/typescript/) has a whole program to
   copy. It signs in with that name and password, and the first time it shows a
   code for the phone to scan.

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
