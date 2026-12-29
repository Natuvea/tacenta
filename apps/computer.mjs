// A stand-in computer for trying the phone apps' "Add a computer" against
// the local server (apps/dev-server.mjs). It signs in with the name and
// password, writes the code to show as a QR code to
// apps/.dev-server/computer-code.txt (a simulator pastes it; a phone
// scans the QR code it prints as a link), prints the six numbers once the
// phone has scanned, then waits for the phone to add it. Once added, it
// prints what arrives and sends one line to every checked friend.
//
//   node apps/computer.mjs alice 'her password'
//
// Nothing is kept: each run is a new computer, which replaces the last on
// the phone's list.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Tenant } from "../sdk/typescript/dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const [username, password] = process.argv.slice(2);
if (!username || !password) {
  console.error("usage: node apps/computer.mjs <name> <password>");
  process.exit(2);
}
const apiKey = readFileSync(join(here, ".dev-server", "api-key"), "utf8").trim();
const tenant = await Tenant.connect(apiKey, process.env.TACENTA_SERVER ?? "localhost:4780");
const signIn = await tenant.signInComputer(username, password);

const pause = (ms) => new Promise((r) => setTimeout(r, ms));
let client;
if ("client" in signIn) {
  client = signIn.client;
} else {
  const link = signIn.link;
  const codeFile = join(here, ".dev-server", "computer-code.txt");
  writeFileSync(codeFile, link.code, { mode: 0o600 });
  console.log(`code written to ${codeFile}; scan it with the phone`);
  let shown = null;
  for (;;) {
    const numbers = await link.numbers();
    if (numbers && numbers !== shown) {
      shown = numbers;
      console.log(`numbers: ${numbers}`);
    }
    client = await link.finish();
    if (client) break;
    await pause(1000);
  }
}
console.log(`added: this computer is ${client.address}`);

const stamp = () => new Date().toISOString().slice(11, 19);

// The phone sends its records (the checked friends) as messages: read them
// as they come, and wait for the friends to arrive.
// An item may be given again: each id is shown once.
const shown = new Set();
const isNew = (id) => !shown.has(id) && shown.add(id);
const reading = (async () => {
  for await (const item of client.messages()) {
    if (item.kind === "message") {
      const { from, content, id } = item.message;
      if (isNew(id)) console.log(`${stamp()} from ${from}: ${JSON.stringify(content)}`);
    } else if (item.kind === "sent") {
      if (isNew(item.id)) console.log(`${stamp()} to ${item.to} (from your phone): ${JSON.stringify(item.content)}`);
    } else if (item.kind === "delivered") {
      if (isNew(item.id)) console.log(`${stamp()} delivered ${item.id} to ${item.to}`);
    } else if (item.kind === "unreadable" && client.address.startsWith(`${item.from}/`)) {
      console.log(`${stamp()} some messages you sent from your phone may be missing here`);
    } else if (item.kind === "unreadable") {
      console.log(`${stamp()} a message from ${item.from} could not be read`);
    } else {
      console.log(`${stamp()} ${item.kind}`);
    }
  }
})();
let friends = [];
for (let i = 0; i < 60 && friends.length === 0; i++) {
  friends = await client.contacts().list();
  if (friends.length === 0) await pause(1000);
}
console.log(`${stamp()} checked friends: ${friends.map((f) => f.user).join(", ") || "none yet"}`);
for (const friend of friends) {
  await client.send(friend.user, `Hello from ${username}'s computer`);
  console.log(`${stamp()} sent to ${friend.user}`);
}
await reading;
