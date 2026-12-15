// A chat that keeps its device, and its messages, between runs.
//
//   export TACENTA_API_KEY=tct_...  TACENTA_PASSWORD='a long password'
//   node chat.mjs bob alice            # bob signs in and listens
//   node chat.mjs alice bob "hello"    # alice sends, and listens
//   node chat.mjs bob alice            # bob again: the same device
//   node chat.mjs alice bob            # alice sees it was delivered
//
// Each user's device lives in a folder, tacenta-data/<user>: its saved
// state, sealed under a key in the operating system's keychain, and the
// messages it has kept, by id. Run it again and it is the same device. A
// message it already showed does not come back, and a message it sent is
// marked delivered when the other device has it.
//
// It is examples/chat.mjs in the SDK, and chat.mjs in a project made by
// `tacenta init typescript`. Build the SDK first (see the README).

import { mkdir, open, readFile, rename } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Tenant, fileStateSink, osKeychainStore } from "@tacenta/sdk";

/**
 * Sign in as `me`, send `say` to `them` if given, then show what arrives
 * for `listenMs`, or until `until(seen)` is true. Returns what this run saw.
 */
export async function chat({
  tenant,
  me,
  password,
  them,
  say,
  folder,
  store,
  listenMs = 5_000,
  until = () => false,
  show = console.log,
}) {
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const book = await openBook(path.join(folder, "messages.json"));
  const client = await tenant.signIn(me, password, {
    sink: fileStateSink(path.join(folder, "state")),
    store,
  });
  const seen = { sent: undefined, received: [], delivered: [] };
  // Past `listenMs`, shut down: a loop waiting for the next item then ends.
  let stopped;
  const timer = setTimeout(() => {
    stopped = client.shutdown();
  }, listenMs);
  try {
    if (say !== undefined) {
      const to = await client.find(them);
      if (!to) throw new Error(`${them} has not signed in on any device yet`);
      seen.sent = await client.send(to, say);
      await book.put(seen.sent, { to, text: say, delivered: false });
      show(`you to ${them}: ${say}`);
    }
    for await (const item of client.messages()) {
      if (item.kind === "message") {
        // Keep it before asking for the next item: the client lets go of
        // a message only then, so a crash in between gives it again, and
        // the id says it is one already kept.
        const { id, from, content } = item.message;
        if (!book.has(id)) {
          const text = content.kind === "text" ? content.text : `(${content.kind})`;
          await book.put(id, { from, text });
          seen.received.push({ id, from, text });
          show(`${from}: ${text}`);
        }
      } else if (item.kind === "delivered") {
        // Once per message; marking it again changes nothing.
        if (await book.markDelivered(item.id)) {
          seen.delivered.push(item.id);
          show(`delivered: ${book.get(item.id).text}`);
        }
      } else if (item.kind === "unreadable") {
        show(`a message from ${item.from} could not be read`);
      } else {
        show("some earlier messages can't be shown on this device");
      }
      if (stopped || until(seen)) break;
    }
  } finally {
    clearTimeout(timer);
    await (stopped ?? client.shutdown());
  }
  return seen;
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
  async function save() {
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
  // The first run makes the account; later runs find it taken and sign in.
  await tenant.signUp(me, password).catch((e) => {
    if (e.kind !== "usernameTaken") throw e;
  });
  await chat({
    tenant,
    me,
    password,
    them,
    say,
    folder: path.join("tacenta-data", me),
    store: osKeychainStore(`com.example.tacenta-chat.${me}`),
  });
}
