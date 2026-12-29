// A chat on this computer that keeps its device, and its messages, between
// runs. The account is your phone's, made in the Tacenta app; this computer
// signs in for the phone to add, with the password you set there for your
// computer (decision 0162). Chat with someone you checked on the phone.
//
//   export TACENTA_API_KEY=tct_...  TACENTA_PASSWORD='your computer password'
//   export TACENTA_PIN=...             # Linux and Windows: chosen on the first run; it says how many digits (six on Linux, usually seven on Windows)
//   node chat.mjs alice bob "hello"    # first run: your phone scans the code
//   node chat.mjs alice bob            # again: the same device, no scan
//
// The device lives in a folder, tacenta-data/<user>: its saved state, sealed
// under a key in this computer's security chip (decision 0162), and the
// messages it has kept, by id. On Linux and Windows the key is in the TPM
// and opened with the PIN, which the chip limits guesses on; on a Mac it is
// in the Secure Enclave and used only with your finger on Touch ID. Run it
// again and it is the same device. On Linux it needs tpm2-tools, secret-tool (in
// libsecret-tools or libsecret) and a running keyring, as a desktop has. A message it already showed does not
// come back, and a message it sent is marked delivered when the other
// person's device has it. A computer whose chip can't hold the key (a Mac
// without Touch ID, say) keeps nothing: each run is a new device that the
// phone adds again.
//
// It is examples/chat.mjs in the SDK, and chat.mjs in a project made by
// `tacenta init typescript`. Build the SDK first (see the README).

import { spawnSync } from "node:child_process";
import { mkdir, open, readFile, rename } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { existsSync } from "node:fs";
import { Tenant, fileStateSink, touchIdStore, tpmShortestPin, tpmStore } from "@tacenta/sdk";

/**
 * Sign in with `signIn(keep)`, show what arrives, and send `say` to `them`
 * if given. Ends `listenMs` after that, or once `until(seen)` is true. A
 * send that takes longer than `sendMs` is stopped, and fails.
 * Returns what this run saw. `them` is a person, such as `bob`.
 */
export async function chat({
  signIn,
  them,
  say,
  folder,
  store,
  listenMs = 5_000,
  checkMs = 15_000,
  sendMs = 10_000,
  until = () => false,
  show = console.log,
}) {
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const book = await openBook(path.join(folder, "messages.json"));
  // With no store, nothing is kept: the sign-in is for this run only.
  const client = await signIn(store && { sink: fileStateSink(path.join(folder, "state")), store });
  const seen = { sent: undefined, received: [], sentElsewhere: [], delivered: [] };
  // Shutting down ends the loop that reads what arrives.
  let stopped, timer;
  const stop = () => (stopped ??= client.shutdown());
  const stopIn = (ms) => {
    clearTimeout(timer);
    if (!stopped) timer = setTimeout(stop, ms);
  };

  /** Send `say` and keep it by its id; false if `them` is not checked. */
  async function send() {
    // On a network that went silent, only shutting down ends a send.
    stopIn(sendMs);
    try {
      seen.sent = await client.send(them, say);
    } catch (e) {
      if (e.kind === "notChecked") return false;
      show(`not sent to ${them}: ${say}`);
      throw e;
    }
    // Kept under the full name, as every item names people.
    const to = (them.includes("/") ? them : `${client.address.split("/")[0]}/${them}`).toLowerCase();
    await book.put(seen.sent, { to, text: say, delivered: false });
    show(`you to ${them}: ${say}`);
    return true;
  }

  let sending = Promise.resolve(true);
  let written = false;
  async function write() {
    // The friends you checked on your phone reach this computer while it
    // reads its messages, so the first tries may come too soon.
    const giveUp = Date.now() + checkMs;
    while (say !== undefined && !(await (sending = send()))) {
      if (Date.now() >= giveUp) {
        throw new Error(`check ${them} on your phone first: Friends, then New friends`);
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    written = true;
    if (until(seen)) await stop();
    else stopIn(listenMs);
  }

  async function read() {
    for await (const item of client.messages()) {
      if (item.kind === "message") {
        // Someone wrote to you. Keep it before asking for the next item:
        // the client lets go of a message only then, so a crash in between
        // gives it again, and the id says it is one already kept.
        const { id, from, content } = item.message;
        if (!book.has(id)) {
          const text = textOf(content);
          await book.put(id, { from, text });
          seen.received.push({ id, from, text });
          show(`${from}: ${text}`);
        }
      } else if (item.kind === "sent") {
        // You wrote it on your other device. Kept by id too. That device
        // is the one told when it arrives.
        const { id, to, content } = item;
        if (!book.has(id)) {
          const text = textOf(content);
          await book.put(id, { to, text });
          seen.sentElsewhere.push(id);
          show(`you to ${to}, from your other device: ${text}`);
        }
      } else if (item.kind === "delivered") {
        // It arrived, maybe before it was written in the book: wait for
        // that. Once for each device the friend has; marking it again
        // changes nothing.
        await sending;
        if (await book.markDelivered(item.id)) {
          seen.delivered.push(item.id);
          show(`delivered: ${book.get(item.id).text}`);
        }
      } else if (item.kind === "unreadable" && client.address.startsWith(`${item.from}/`)) {
        // From you: your address is your name, then the device.
        show("some messages you sent from your other device may be missing here");
      } else if (item.kind === "unreadable") {
        show(`a message from ${item.from} could not be read`);
      } else {
        show("some earlier messages can't be shown on this device");
      }
      if (stopped || (written && until(seen))) break;
    }
  }

  // Read from the start, also while the message goes.
  try {
    await Promise.all([read(), write()]);
  } finally {
    await stop();
    // A message on its way when reading failed may have gone: it belongs in
    // the book, or you would think it did not and send it twice.
    await sending.catch(() => {});
    clearTimeout(timer);
  }
  return seen;
}

/** The words to show for a message. */
function textOf(content) {
  return content.kind === "text" ? content.text : `(${content.kind})`;
}

/**
 * Sign `me` in on this computer: the kept device if the phone added it
 * before, or else a code for the phone to scan (`draw`, or `show` as text)
 * and numbers to compare (`typeOn`).
 */
export async function signInComputer(
  tenant, me, password, keep, show, draw = () => false,
  typeOn = (numbers) => show(`Type ${numbers} on your phone.`),
) {
  const signIn = await tenant.signInComputer(me, password, keep);
  if ("client" in signIn) return signIn.client;
  const { link } = signIn;
  show("On your phone: Me, then Computer, then Add a computer. Scan this:");
  if (!draw(link.code)) show(`\n  ${link.code}\n`);
  let shown = false;
  for (;;) {
    const numbers = shown ? null : await link.numbers();
    if (numbers) {
      typeOn(numbers);
      shown = true;
    }
    const client = await link.finish();
    if (client) return client;
    await new Promise((r) => setTimeout(r, 2_000));
  }
}

/**
 * The messages this device has kept, by id, in one JSON file. Each change
 * is written to a temporary file, synced, then renamed over the old one, so
 * a crash leaves the old book or the new one, never half of one.
 */
async function openBook(file) {
  let entries = {};
  try {
    entries = JSON.parse(await readFile(file, "utf8"));
  } catch (e) {
    if (e.code !== "ENOENT") throw e;
  }
  let saved = Promise.resolve();
  // One after another: two at once would write the same temporary file.
  const save = () => (saved = saved.then(write));
  async function write() {
    const tmp = `${file}.tmp`;
    const handle = await open(tmp, "w", 0o600);
    try {
      await handle.writeFile(JSON.stringify(entries, null, 2));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, file);
  }
  return {
    has: (id) => Object.hasOwn(entries, id),
    get: (id) => entries[id],
    async put(id, entry) {
      entries[id] = entry;
      await save();
    },
    /** Mark a sent message delivered; false if it is not ours or was already. */
    async markDelivered(id) {
      const entry = entries[id];
      if (!entry || entry.delivered !== false) return false;
      entry.delivered = true;
      await save();
      return true;
    },
  };
}

// Run from the command line: node chat.mjs <me> <them> [message]
if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [me, them, say] = process.argv.slice(2);
  const apiKey = process.env.TACENTA_API_KEY;
  const password = process.env.TACENTA_PASSWORD;
  if (!me || !them || !apiKey || !password) {
    console.error("usage: TACENTA_API_KEY=... TACENTA_PASSWORD=... node chat.mjs <me> <them> [message]");
    process.exit(2);
  }
  const tenant = await Tenant.connect(apiKey, process.env.TACENTA_SERVER);
  const folder = path.join("tacenta-data", me);
  await chat({
    // `tacenta qr` draws the code for the phone to scan; without it, the
    // code is printed as text.
    signIn: (keep) =>
      signInComputer(tenant, me, password, keep, console.log, (code) =>
        spawnSync("tacenta", ["qr", code], { stdio: "inherit" }).status === 0),
    them,
    say,
    folder,
    store: await chipStore(folder, me, process.env.TACENTA_PIN),
  });
}

/**
 * The store this device's state is sealed under: a key in this computer's
 * chip, under Touch ID on a Mac and opened with `pin` elsewhere. Undefined,
 * so nothing is kept, if the chip can't hold the key and nothing is kept
 * yet; no weaker store is used instead.
 */
async function chipStore(folder, me, pin) {
  const service = `com.example.tacenta-chat.${me}`;
  // With nothing kept yet, a computer that can't keep the key runs this
  // once; a kept device is never given up (the phone would have to add a new
  // one), so then the refusal stops the run.
  const kept = existsSync(path.join(folder, "state"));
  if (process.platform === "darwin") {
    // Asks for the finger now.
    const store = touchIdStore(path.join(folder, "chip"), service);
    console.log(kept
      ? "Touch the sensor to open your saved sign-in."
      : "Touch the sensor: this Mac keeps you signed in, and asks for your finger each time it opens.");
    // The box that asks names macOS's own helper, osascript, not this app.
    console.log('(The box may say "osascript": that is part of your Mac.)');
    try {
      await store.wrapKey();
      return store;
    } catch (e) {
      if (e.kind !== "deviceNotSecureEnough" || kept) throw e;
      console.log(`This computer can't keep you signed in (${e.reason ?? e.message}): this run only.`);
      return undefined;
    }
  }
  let shortest;
  try {
    shortest = await tpmShortestPin();
  } catch (e) {
    if (e.kind !== "deviceNotSecureEnough" || kept) throw e;
    console.log(`This computer can't keep you signed in (${e.reason ?? e.message}): this run only.`);
    return undefined;
  }
  if (!pin || !/^[0-9]+$/.test(pin) || pin.length < shortest || pin.length > 32) {
    console.error(`set TACENTA_PIN to ${shortest} to 32 digits: the PIN that opens what this computer keeps`);
    process.exit(2);
  }
  return tpmStore(path.join(folder, "chip"), service, pin);
}
