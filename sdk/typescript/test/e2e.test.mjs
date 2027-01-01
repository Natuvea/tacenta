// The head end to end: a local server and gateway, and users who sign up,
// sign in, message each other and keep their state, all through the
// WebSocket carriage. Needs a harness build of the module
// (`npm run build:wasm:harness`) so the test can create its tenant.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createServer, connect as tcpConnect } from "node:net";
import { fileURLToPath } from "node:url";
import path from "node:path";

const h = await import("../dist/harness.js");
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const processes = [];

async function freePort() {
  return await new Promise((resolve) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForPort(port, attempts = 100) {
  for (let i = 0; i < attempts; i++) {
    const up = await new Promise((resolve) => {
      const sock = tcpConnect({ host: "127.0.0.1", port }, () => {
        sock.destroy();
        resolve(true);
      });
      sock.on("error", () => resolve(false));
    });
    if (up) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`port ${port} did not come up`);
}

async function waitFor(url, attempts = 100) {
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url);
      if (res.ok) return await res.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${url} did not come up`);
}

let documentUrl;
let server;

before(async () => {
  execFileSync("cargo", ["build", "-q", "-p", "tacenta-server", "-p", "tacenta-gateway"], {
    cwd: repo,
    stdio: "inherit",
  });
  const ports = {
    TACENTA_DIRECTORY_PORT: String(await freePort()),
    TACENTA_RELAY_PORT: String(await freePort()),
    TACENTA_ACCOUNTS_PORT: String(await freePort()),
    TACENTA_PROVISIONING_PORT: String(await freePort()),
  };
  const gatewayPort = await freePort();
  const bin = (name) => path.resolve(repo, process.env.CARGO_TARGET_DIR ?? "target", "debug", name);
  const serverProcess = spawn(bin("tacenta-server"), [], {
    // Every test signs up from this one address, together more than a real
    // address may in an hour. No test here is about those limits.
    env: {
      ...process.env, ...ports, TACENTA_BIND: "127.0.0.1", TACENTA_TENANT_SIGNUP: "open",
      TACENTA_REGISTRATION_MAX_PER_HOUR: "10000", TACENTA_ACCOUNT_DELETION: "on",
    },
    stdio: ["ignore", "ignore", "inherit"],
  });
  const gateway = spawn(bin("tacenta-gateway"), [], {
    env: { ...process.env, ...ports, GATEWAY_BIND: `127.0.0.1:${gatewayPort}`, GATEWAY_DIRECTORY_UPGRADES_PER_HOUR: "10000" },
    stdio: ["ignore", "ignore", "inherit"],
  });
  processes.push(serverProcess, gateway);
  server = `127.0.0.1:${gatewayPort}`;
  documentUrl = `http://${server}/.well-known/tacenta`;
  const doc = await waitFor(documentUrl);
  assert.equal(doc.ws, `ws://127.0.0.1:${gatewayPort}/v1/ws`);
  // The gateway answers before the server has bound its ports; wait for
  // those too, or the first upgrade is a 502 the socket reports as a close.
  for (const p of Object.values(ports)) await waitForPort(Number(p));
}, { timeout: 600_000 });

after(() => {
  for (const p of processes) p.kill();
});

test("the shared conversation passes against a local server", { timeout: 180_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant } = await import("../dist/harness.js");
  const { conversation } = await import("../conformance/conversation.mjs");
  const apiKey = await signUpTenant(server, "acme", "admin@acme.example", "correct horse");
  assert.match(apiKey, /^tct_/);
  const tenant = await Tenant.connect(apiKey, server);
  // The same conversation the conformance run makes against hosted Tacenta.
  const { alice, bob } = await conversation(tenant);
  assert.match(alice, /^acme\/conform-a-[0-9a-f]+\/1$/);
  assert.match(bob, /^acme\/conform-b-[0-9a-f]+\/1$/);
});

/** A store for the test: the key and counter in memory, as a keychain would hold them. */
function memoryStore({ failCommit = false, forget = false, refuse = undefined } = {}) {
  const key = new Uint8Array(32).map((_, i) => i + 1);
  const store = {
    counter: 0n,
    commits: 0,
    async wrapKey() {
      if (refuse) throw Object.assign(new Error("refused"), refuse);
      return key;
    },
    async rollbackCounter() {
      return store.counter;
    },
    async commitRollbackCounter(value) {
      if (failCommit) throw new Error("keychain write failed");
      store.commits += 1;
      if (!forget && value > store.counter) store.counter = value;
    },
  };
  return store;
}

/** A sink in memory that counts its saves, and can be made to fail. */
function memorySink() {
  const sink = {
    state: null,
    saves: 0,
    failSaves: false,
    /** Saves past this many fail. */
    allow: Infinity,
    failLoad: false,
    async save(state) {
      if (sink.failSaves || sink.saves >= sink.allow) throw new Error("disk full");
      sink.saves += 1;
      sink.state = new Uint8Array(state);
    },
    async load() {
      if (sink.failLoad) throw new Error("disk error");
      return sink.state;
    },
  };
  return sink;
}

async function pair(tag) {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant } = await import("../dist/harness.js");
  const apiKey = await signUpTenant(server, tag, `admin@${tag}.example`, "correct horse");
  const tenant = await Tenant.connect(apiKey, server);
  const pw = "correct horse battery";
  await h.signUpWithoutPhone(tenant, `${tag}-alice`, pw);
  await h.signUpWithoutPhone(tenant, `${tag}-bob`, pw);
  return { tenant, pw, alice: `${tag}-alice`, bob: `${tag}-bob` };
}

/** Who is signed in on `client`, `tenant/name`: its address without the device. */
const personOf = (client) => client.address.slice(0, client.address.lastIndexOf("/"));

/** The next item, or a rejection after `ms`. */
async function next(client, ms = 15_000) {
  const step = client.messages().next();
  const timer = new Promise((_, reject) => setTimeout(() => reject(new Error("nothing arrived")), ms).unref());
  const got = await Promise.race([step, timer]);
  assert.ok(!got.done, "the client was shut down");
  return got.value;
}

test("a send resolves to its id, and its receipt comes back as a delivered item naming it", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("delivered");
  const a = await h.signInWithoutPhone(tenant, alice, pw);
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const id = await a.send(personOf(b), "one");
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.notEqual(await a.send(personOf(b), "two"), id);
  const { message } = await next(b);
  assert.equal(message.content.text, "one");
  assert.equal(message.from, "delivered/delivered-alice");
  assert.equal((await next(b)).message.content.text, "two");
  // Bob asks again, as an app's loop does: his receipts go out.
  const waiting = b.messages().next();
  assert.deepEqual(await next(a), { kind: "delivered", to: "delivered/delivered-bob", id });
  assert.equal((await next(a)).kind, "delivered");
  await b.shutdown();
  assert.ok((await waiting).done);
  await a.shutdown();
});

test("the example that keeps state: the same device across runs, each message once, a send marked delivered", { timeout: 180_000 }, async () => {
  const { chat } = await import("../examples/chat.mjs");
  const { mkdtemp, readFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { tenant, pw, alice, bob } = await pair("example");
  const dir = await mkdtemp(path.join(tmpdir(), "tacenta-chat-"));
  try {
    const stores = { [alice]: memoryStore(), [bob]: memoryStore() };
    const run = (me, them, options) =>
      chat({
        // Accounts with no phone, as the rest of this file: the example's
        // own sign-in is the computer's, which needs a phone to add it.
        signIn: (keep) => h.signInWithoutPhone(tenant, me, pw, keep),
        them, folder: path.join(dir, me), store: stores[me], show: () => {}, ...options,
      });

    // Bob signs in once, so Alice can find him.
    await run(bob, alice, { listenMs: 200 });
    const first = await run(alice, bob, { say: "hello", listenMs: 200 });
    assert.match(first.sent, /^[0-9a-f]{32}$/);
    // Bob stops as soon as he has it, before asking again: the client has
    // not let go of it, so his next run is handed it again.
    const got = await run(bob, alice, { listenMs: 30_000, until: (s) => s.received.length === 1 });
    assert.deepEqual(got.received.map((m) => m.text), ["hello"]);
    // The same device: it is handed again, and the book already has it.
    const again = await run(bob, alice, { listenMs: 2_000 });
    assert.deepEqual(again.received, [], "a message kept by id was shown twice");
    // Alice's next run is the device that sent it, so the notice names it.
    const later = await run(alice, bob, { listenMs: 30_000, until: (s) => s.delivered.length === 1 });
    assert.deepEqual(later.delivered, [first.sent]);
    const book = JSON.parse(await readFile(path.join(dir, alice, "messages.json"), "utf8"));
    const kept = book[first.sent];
    assert.equal(kept.text, "hello");
    assert.equal(kept.delivered, true);
    assert.equal(kept.to, `example/${bob}`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("kept state: saved at once, each send's counter stored before it goes out", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("kept");
  const sink = memorySink();
  const store = memoryStore();
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  // The new identity before it is bound, then the full state.
  assert.equal(sink.saves, 2, "saved at sign-in");
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  await a.send(await h.find(a, bob), "one");
  assert.equal(store.counter, 1n);
  assert.ok(sink.saves >= 3, "saved before the send");
  assert.equal((await next(b)).message.content.text, "one");
});

test("kept state: a receipt is saved before it goes out", { timeout: 120_000 }, async () => {
  const { awaitingReceipt } = await import("../dist/harness.js");
  const { tenant, pw, alice, bob } = await pair("receipt");
  const a = await h.signInWithoutPhone(tenant, alice, pw);
  const sink = memorySink();
  const b = await h.signInWithoutPhone(tenant, bob, pw, { sink, store: memoryStore() });
  await a.send(personOf(b), "one");
  assert.equal((await next(b)).message.content.text, "one");
  // The next receive first saves past the message bob has had, then owes
  // the receipt: that save is allowed, the receipt's is not, so the
  // receipt must not go.
  sink.allow = sink.saves + 1;
  await assert.rejects(next(b, 3000), (e) => e.kind === "state" || /nothing arrived/.test(e.message));
  // Let alice poll for a receipt that must not have come.
  await assert.rejects(next(a, 1500), /nothing arrived/);
  assert.equal(await awaitingReceipt(a), 1, "the receipt went out unsaved");
  sink.allow = Infinity;
  // The receipt was taken when its save failed; alice's resend of the same
  // ciphertext makes it owed again, and it goes after a save.
  for (let i = 0; i < 60 && (await awaitingReceipt(a)) > 0; i++) {
    await next(b, 300).catch(() => {});
    await next(a, 300).catch(() => {});
  }
  assert.equal(await awaitingReceipt(a), 0, "the receipt never went once the save worked");
});

test("kept state: an older copy is recovered from and reported once", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("older");
  const sink = memorySink();
  const store = memoryStore();
  let a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  await a.send(personOf(b), "one");
  assert.equal((await next(b)).message.content.text, "one");
  const older = sink.state;
  await b.send(personOf(a), "two");
  assert.equal((await next(a)).message.content.text, "two");
  await a.send(personOf(b), "three");
  assert.equal((await next(b)).message.content.text, "three");
  await a.shutdown();
  sink.state = older;
  a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  assert.notDeepEqual(sink.state, older, "the older copy was kept");
  await b.send(personOf(a), "lost-1");
  await b.send(personOf(a), "lost-2");
  assert.deepEqual(await next(a), { kind: "sessionsReset" });
  assert.deepEqual(await next(a), { kind: "unreadable", from: personOf(b) });
  await a.send(personOf(b), "again");
  let got;
  do got = await next(b); while (got.kind !== "message");
  assert.equal(got.message.content.text, "again");
  await b.send(personOf(a), "healed");
  const healed = await next(a);
  assert.equal(healed.kind, "message", "reported twice");
  assert.equal(healed.message.content.text, "healed");
});

test("kept state: a sink that cannot load stops the sign-in and saves nothing", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice } = await pair("noload");
  const sink = memorySink();
  sink.failLoad = true;
  await assert.rejects(h.signInWithoutPhone(tenant, alice, pw, { sink, store: memoryStore() }), (e) => e.kind === "state");
  assert.equal(sink.saves, 0);
});

test("kept state: a store that cannot commit fails the send before it goes out", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("failing");
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink: memorySink(), store: memoryStore({ failCommit: true }) });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  await assert.rejects(a.send(personOf(b), "never"), (e) => e.kind === "state");
  await assert.rejects(next(b, 1500), /nothing arrived/);
});

test("kept state: a store that does not keep the counter fails the send", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("forget");
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink: memorySink(), store: memoryStore({ forget: true }) });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  await assert.rejects(a.send(personOf(b), "x"), (e) => e.kind === "state" && /did not advance/.test(e.message));
});

test("kept state: a store's own refusal reaches the app as its kind", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice } = await pair("locked");
  const said = async (refuse) => {
    const e = await h.signInWithoutPhone(tenant, alice, pw, { sink: memorySink(), store: memoryStore({ refuse }) })
      .then(() => assert.fail("signed in"), (e) => e);
    return [e.kind, e.reason];
  };
  assert.deepEqual(await said({ kind: "storeUnavailable" }), ["storeUnavailable", "refused"]);
  assert.deepEqual(await said({ kind: "deviceNotSecureEnough", reason: "noTpm" }), ["deviceNotSecureEnough", "noTpm"]);
  assert.deepEqual(await said({ kind: "deviceLockChanged", reason: "x" }), ["deviceLockChanged", undefined]);
  assert.deepEqual(await said({ kind: "somethingElse" }), ["state", undefined]);
});

test("every kind of content arrives as sent; one that breaks a rule is refused", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("content");
  const a = await h.signInWithoutPhone(tenant, alice, pw);
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const to = await h.find(a, bob);
  const all = [
    { kind: "text", text: "plain" },
    { kind: "location", latitude: 51.5007292, longitude: -0.1246254, accuracyMeters: 12, label: "Westminster" },
    { kind: "location", latitude: -90, longitude: 180 },
    { kind: "paymentRequest", amount: 1250, currency: "EUR", memo: "dinner" },
    { kind: "paymentRequest", amount: Number.MAX_SAFE_INTEGER, currency: "JPY" },
    { kind: "custom", name: "com.example.poll", data: new Uint8Array([0, 1, 255]) },
  ];
  const refused = [
    { kind: "location", latitude: 91, longitude: 0 },
    { kind: "location", latitude: NaN, longitude: 0 },
    { kind: "paymentRequest", amount: 0, currency: "USD" },
    { kind: "paymentRequest", amount: 1.5, currency: "USD" },
    { kind: "paymentRequest", amount: Number.MAX_SAFE_INTEGER + 1, currency: "USD" },
    { kind: "paymentRequest", amount: 1, currency: "usd" },
    { kind: "custom", name: "Not Valid", data: new Uint8Array() },
    { kind: "custom", name: "ok", data: [1, 2] },
    { kind: "unsupported" },
    { kind: "sticker" },
  ];
  for (const content of refused) {
    await assert.rejects(a.send(to, content), (e) => e.kind === "invalidArgument", JSON.stringify(content));
  }
  for (const content of all) await a.send(to, content);
  for (const want of all) assert.deepEqual((await next(b)).message.content, want);
  await a.send(to, "a string is text");
  assert.deepEqual((await next(b)).message.content, { kind: "text", text: "a string is text" });
});

test("send takes a person, by name or as an item names them; a device's address is refused", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("person");
  const a = await h.signInWithoutPhone(tenant, alice, pw);
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const refused = [undefined, "", b.address, `${bob}/1`, `/${bob}`, `${bob}/`];
  for (const to of refused) {
    await assert.rejects(a.send(to, "x"), (e) => e.kind === "invalidArgument" && /takes a person/.test(e.message), String(to));
  }
  await a.send(bob, "by name");
  await a.send(personOf(b), "with the tenant");
  const { message } = await next(b);
  assert.equal(message.content.text, "by name");
  assert.equal((await next(b)).message.content.text, "with the tenant");
  await b.send(message.from, "an answer");
  let got;
  do got = await next(a); while (got.kind !== "message");
  assert.equal(got.message.content.text, "an answer");
});

test("the README's example shows a hello and answers it", { timeout: 120_000 }, async () => {
  const { readFile } = await import("node:fs/promises");
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
  const loop = readme.match(/```ts\n[\s\S]*?^(for await [\s\S]*?^})\n```/m)?.[1];
  assert.ok(loop, "the README's loop was not found");
  const { tenant, pw, alice, bob } = await pair("readme");
  const a = await h.signInWithoutPhone(tenant, alice, pw);
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const shown = [];
  const AsyncFunction = (async () => {}).constructor;
  const running = new AsyncFunction("alice", "console", loop)(a, { log: (line) => shown.push(line) });
  await b.send(alice, "hello");
  let got;
  do got = await next(b); while (got.kind !== "message");
  assert.equal(got.message.content.text, "hi there");
  assert.deepEqual(shown, ["readme/readme-bob wrote: hello"]);
  await a.shutdown();
  await running;
  await b.shutdown();
});

test("keeping state takes both a sink and a store", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice } = await pair("half");
  await assert.rejects(h.signInWithoutPhone(tenant, alice, pw, { sink: memorySink() }), (e) => e.kind === "invalidArgument");
});

test("shutdown: a waiting loop ends without taking the next message, which the resumed client gets", { timeout: 120_000 }, async () => {
  const { tenant, pw, alice, bob } = await pair("shutting");
  const sink = memorySink();
  const store = memoryStore();
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const loop = a.messages().next();
  await a.shutdown();
  assert.equal((await loop).done, true);
  assert.equal((await a.messages().next()).done, true, "a loop that asks again ends too");
  await assert.rejects(a.send(personOf(b), "x"), (e) => e.kind === "invalidArgument");
  await b.send(personOf(a), "after shutdown");
  const resumed = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  assert.equal((await next(resumed)).message.content.text, "after shutdown");
});

test("the module itself refuses in a browser, without the TypeScript head", async () => {
  const { ready } = await import("../dist/socket.js");
  await ready();
  const { TacentaHandle } = await import("../wasm/tacenta.js");
  globalThis.window = {};
  try {
    await assert.rejects(
      TacentaHandle.connect("tct_x", documentUrl, JSON.stringify({ version: 1 }), () => {}),
      (e) => e.kind === "unsupportedPlatform",
    );
  } finally {
    delete globalThis.window;
  }
});

for (const [name, global] of [["window", {}], ["document", {}], ["chrome", { runtime: {} }]]) {
  test(`the head refuses in a browser (${name})`, async () => {
    const { Tenant } = await import("../dist/index.js");
    globalThis[name] = global;
    try {
      await assert.rejects(
        Tenant.connect("tct_x", server),
        (e) => e.kind === "unsupportedPlatform" && /Node only/.test(e.message),
      );
    } finally {
      delete globalThis[name];
    }
  });
}

test("kept state: a send that failed to save is never delivered", async () => {
  const { tenant, pw, alice, bob } = await pair("unsaved");
  const sink = memorySink();
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store: memoryStore() });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  const saved = sink.saves;
  sink.failSaves = true;
  await assert.rejects(a.send(personOf(b), "unsaved"), (e) => e.kind === "state");
  const pending = a.messages().next().catch((e) => e.kind);
  try {
    const result = await next(b, 12_000).catch((e) => {
      if (e.message !== "nothing arrived") throw e;
      return null;
    });
    assert.equal(sink.saves, saved);
    assert.equal(result, null, "a rejected send reached the receiver");
  } finally {
    await a.shutdown();
    await b.shutdown();
    await pending;
  }
});

test("kept state: a sign-in whose first save failed can be retried", async () => {
  const { tenant, pw, alice } = await pair("retryinit");
  const sink = memorySink();
  const store = memoryStore();
  sink.failSaves = true;
  await assert.rejects(h.signInWithoutPhone(tenant, alice, pw, { sink, store }), (e) => e.kind === "state");
  sink.failSaves = false;
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  await a.shutdown();
});

test("kept state: a sign-in that failed after binding is retried under the same key", async () => {
  const { tenant, pw, alice, bob } = await pair("bindfail");
  const sink = memorySink();
  const store = memoryStore();
  // The pending identity saves; the full state after binding does not.
  sink.allow = 1;
  await assert.rejects(h.signInWithoutPhone(tenant, alice, pw, { sink, store }), (e) => e.kind === "state");
  sink.allow = Infinity;
  const a = await h.signInWithoutPhone(tenant, alice, pw, { sink, store });
  const b = await h.signInWithoutPhone(tenant, bob, pw);
  try {
    await a.send(personOf(b), "after the retry");
    const got = await next(b, 10_000);
    assert.equal(got.message.content.text, "after the retry");
  } finally {
    await a.shutdown();
    await b.shutdown();
  }
});

/** The words each phone of these tests backed up. */
const wordsOf = new Map();

/** Sign `name` up as a phone with the account key from byte `n`, and back its words up. */
async function phone(tenant, name, n, keep) {
  const { signUp, backUp } = await import("../dist/harness.js");
  const client = await signUp(tenant, name, "correct horse battery", new Uint8Array(32).fill(n), keep);
  const backup = await backUp(client, new Uint8Array(32).fill(n));
  assert.equal(backup.words.length, 13);
  await backup.confirm(backup.words.map((w) => w.slice(0, 4)));
  wordsOf.set(client, backup.words);
  return client;
}

test("phones: two sign up, back their words up, check each other by scanning, and talk", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant, checkContact } = await import("../dist/harness.js");
  const tenant = await Tenant.connect(await signUpTenant(server, "phones", "admin@phones.example", "correct horse"), server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  try {
    const ac = await checkContact(a, "bob");
    const bc = await checkContact(b, "alice");
    assert.equal(ac.user, "phones/bob");
    assert.match(ac.code, /^TACENTA-VERIFY:/);
    await assert.rejects(ac.scan(ac.code), (e) => e.kind === "invalidArgument");
    await assert.rejects(ac.confirm("inPerson"), (e) => e.kind === "invalidArgument");
    await ac.scan(bc.code);
    await bc.scan(ac.code);
    await assert.rejects(ac.confirm("nearby"), (e) => e.kind === "invalidArgument");
    await ac.confirm("inPerson");
    // One way only: Bob cannot send to Alice yet.
    await assert.rejects(b.send(personOf(a), "too early"), (e) => e.kind === "notChecked");
    await bc.confirm("video");
    const [noted] = await a.contacts().list();
    assert.equal(noted.user, "phones/bob");
    assert.equal(noted.by, "scan");
    assert.equal(noted.met, "inPerson");
    assert.match(noted.on, /^20[0-9]{2}-[0-9]{2}-[0-9]{2}$/);
    assert.equal((await b.contacts().list())[0].met, "video");
    await a.send(personOf(b), "hi bob");
    assert.equal((await next(b)).message.content.text, "hi bob");
  } finally {
    await a.shutdown();
    await b.shutdown();
  }
});

test("the chat example as the phone's computer: added by code and numbers, then the same device with no code", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant, checkContact, addComputer } = await import("../dist/harness.js");
  const { chat, signInComputer } = await import("../examples/chat.mjs");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const tenant = await Tenant.connect(await signUpTenant(server, "excomp", "admin@excomp.example", "correct horse"), server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  const dir = await mkdtemp(path.join(tmpdir(), "tacenta-chat-"));
  try {
    const ac = await checkContact(a, "bob");
    const bc = await checkContact(b, "alice");
    await ac.scan(bc.code);
    await bc.scan(ac.code);
    await ac.confirm("inPerson");
    await bc.confirm("inPerson");
    const reading = (async () => {
      for await (const _ of a.messages());
    })();
    // The phone: scan the code it is shown, then type the numbers.
    let codes = 0;
    let gotCode, gotNumbers;
    const code = new Promise((r) => (gotCode = r));
    const numbers = new Promise((r) => (gotNumbers = r));
    const phoneAdds = (async () => {
      const pending = await addComputer(a, await code);
      const typed = await numbers;
      while (!(await pending.ready())) await new Promise((r) => setTimeout(r, 100));
      assert.equal(await pending.confirm(typed, new Uint8Array(32).fill(1)), "linked");
    })();
    const signIn = (keep) =>
      signInComputer(tenant, "alice", "correct horse battery", keep, () => {}, (c) => {
        codes += 1;
        gotCode(c);
        return true;
      }, gotNumbers);
    const store = memoryStore();
    const run = (options) =>
      chat({ signIn, them: "bob", folder: path.join(dir, "alice"), store, show: () => {}, ...options });
    const first = await run({ say: "hello from the example", listenMs: 30_000, until: () => true });
    await phoneAdds;
    assert.match(first.sent, /^[0-9a-f]{32}$/);
    assert.equal((await next(b)).message.content.text, "hello from the example");
    await b.send("alice", "hello back");
    const second = await run({ listenMs: 30_000, until: (s) => s.received.length === 1 });
    assert.equal(codes, 1, "the second run is the kept device: no code");
    assert.deepEqual(second.received.map((m) => m.text), ["hello back"]);
    await a.shutdown();
    await reading;
  } finally {
    await a.shutdown();
    await b.shutdown();
    await rm(dir, { recursive: true, force: true });
  }
});

test("the chat example is told when the numbers did not match; a friend checked later reaches it; each device shows what the other sent", { timeout: 60_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant, checkContact, addComputer, advanceClock, keepSignedIn } = await import("../dist/harness.js");
  const { signInComputer } = await import("../examples/chat.mjs");
  const tenant = await Tenant.connect(await signUpTenant(server, "idlecomp", "admin@idlecomp.example", "correct horse"), server);
  const pause = (ms) => new Promise((r) => setTimeout(r, ms));
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  const key = new Uint8Array(32).fill(1);
  const read = async (c, into) => {
    for await (const item of c.messages()) into.push(item);
  };
  const atPhone = [], atComputer = [];
  const reading = [read(a, atPhone)];
  // The phone scans the code and types the numbers `typed` makes of those shown.
  const signIn = async (typed, outcomes) => {
    let gotCode, gotNumbers;
    const code = new Promise((r) => (gotCode = r));
    const numbers = new Promise((r) => (gotNumbers = r));
    const phoneAdds = (async () => {
      const pending = await addComputer(a, await code);
      const type = typed(await numbers);
      while (!(await pending.ready())) await pause(100);
      for (const outcome of outcomes) assert.equal(await pending.confirm(type, key), outcome);
    })();
    const draw = (c) => {
      gotCode(c);
      return true;
    };
    const [computer] = await Promise.allSettled([
      signInComputer(tenant, "alice", "correct horse battery", undefined, () => {}, draw, gotNumbers),
      phoneAdds,
    ]);
    await phoneAdds;
    return computer;
  };
  let computer;
  try {
    const wrong = (n) => String((Number(n) + 1) % 1_000_000).padStart(6, "0");
    const refused = await signIn(wrong, ["tryAgain", "stopped"]);
    assert.equal(refused.status, "rejected");
    assert.equal(refused.reason.kind, "invalidArgument");

    const added = await signIn((n) => n, ["linked"]);
    assert.equal(added.status, "fulfilled", String(added.reason));
    computer = added.value;
    reading.push(read(computer, atComputer));
    // Both idle: a check by scanning sends no message to wake the phone.
    await pause(1_000);
    assert.deepEqual(await computer.contacts().list(), []);
    const ac = await checkContact(a, "bob");
    const bc = await checkContact(b, "alice");
    await ac.scan(bc.code);
    await bc.scan(ac.code);
    await ac.confirm("inPerson");
    await bc.confirm("inPerson");
    for (let i = 0; i < 100 && (await computer.contacts().list()).length === 0; i++) await pause(100);
    assert.deepEqual(await computer.contacts().list(), await a.contacts().list());
    // What one of Alice's devices sends, the other shows, under the id that
    // `send` returned.
    const text = { kind: "text", text: "from the phone" };
    const poll = { kind: "custom", name: "com.example.poll", data: new Uint8Array([0, 1, 255]) };
    const fromPhone = await a.send("bob", text);
    for (let i = 0; i < 100 && atComputer.length === 0; i++) await pause(100);
    assert.deepEqual(atComputer, [{ kind: "sent", to: "idlecomp/bob", content: text, id: fromPhone }]);
    const fromComputer = await computer.send("bob", poll);
    for (let i = 0; i < 100 && atPhone.length === 0; i++) await pause(100);
    assert.deepEqual(atPhone, [{ kind: "sent", to: "idlecomp/bob", content: poll, id: fromComputer }]);
    // Bob has each once, from Alice.
    for (const want of [text, poll]) {
      const { message } = await next(b);
      assert.deepEqual([message.from, message.content], ["idlecomp/alice", want]);
    }
    // "Keep signed in", both idle again.
    const state = async () => (await computer.devices().profile()).computerState;
    for (const c of [a, computer]) await advanceClock(c, 12 * 24 * 60);
    assert.equal(await state(), "endingSoon");
    await pause(1_000);
    await keepSignedIn(a, key);
    for (let i = 0; i < 100 && (await state()) !== "signedIn"; i++) await pause(100);
    assert.equal(await state(), "signedIn");
  } finally {
    await computer?.shutdown();
    await a.shutdown();
    await b.shutdown();
    await Promise.allSettled(reading);
  }
});

test("phones: wrong words back nothing up; a kept phone resumes with its code and words", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const { signUpTenant, signUp, checkContact, backUp } = await import("../dist/harness.js");
  const tenant = await Tenant.connect(await signUpTenant(server, "kept-phone", "admin@kept-phone.example", "correct horse"), server);
  const sink = memorySink();
  const store = memoryStore();
  const c = await signUp(tenant, "carol", "correct horse battery", new Uint8Array(32).fill(3), { sink, store });
  assert.equal((await c.devices().profile()).backup, "ready");
  const backup = await backUp(c, new Uint8Array(32).fill(3));
  const swapped = [backup.words[1], backup.words[0], ...backup.words.slice(2)];
  await assert.rejects(backup.confirm(swapped), (e) => e.kind === "invalidArgument");
  const code = (await checkContact(c, "dave")).code;
  await c.shutdown();
  const again = await h.signIn(tenant, "carol", { sink, store });
  try {
    assert.equal((await checkContact(again, "dave")).code, code);
    // The kept words came back with the state, and back up now.
    assert.equal((await again.devices().profile()).backup, "ready");
    const kept = await backUp(again, new Uint8Array(32).fill(3));
    assert.deepEqual(kept.words, backup.words);
    await kept.confirm(kept.words);
    assert.equal((await again.devices().profile()).backup, "backedUp");
  } finally {
    await again.shutdown();
  }
});

/** Two phones, alice with kept state and bob, who checked each other and have talked. */
async function friends(tag, keep) {
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(await h.signUpTenant(server, tag, `admin@${tag}.example`, "correct horse"), server);
  const a = await phone(tenant, "alice", 1, keep);
  const b = await phone(tenant, "bob", 2);
  await check(a, "bob", b, "alice");
  await a.send("bob", "one");
  assert.equal((await next(b)).message.content.text, "one");
  await b.send("alice", "two");
  assert.equal((await nextMessage(a)).content.text, "two");
  return { tenant, a, b };
}

/** Each checks the other by scanning. */
async function check(a, bob, b, alice) {
  const ac = await h.checkContact(a, bob);
  const bc = await h.checkContact(b, alice);
  await ac.scan(bc.code);
  await bc.scan(ac.code);
  await ac.confirm("inPerson");
  await bc.confirm("inPerson");
}

/** The next message, past any `delivered` items. */
async function nextMessage(client) {
  for (;;) {
    const item = await next(client);
    if (item.kind !== "delivered") {
      assert.equal(item.kind, "message", JSON.stringify(item));
      return item.message;
    }
  }
}

/** Alice starts again from what she kept, and still reads bob: her sessions were not dropped. */
async function stillReads(tenant, a, b, keep, text = "after the restart") {
  await a.shutdown();
  const again = await h.signIn(tenant, "alice", keep);
  try {
    await b.send("alice", text);
    // The last message may be given again, since the app asked for no more.
    let got;
    do got = await nextMessage(again); while (got.content.text === "two");
    assert.equal(got.content.text, text);
  } finally {
    await again.shutdown();
    await b.shutdown();
  }
}

/** While `down`, no socket opens and none stays open: the network is gone. */
function cutNetwork() {
  const Real = globalThis.WebSocket;
  const open = new Set();
  let down = false;
  globalThis.WebSocket = class extends Real {
    constructor(url) {
      super(down ? "ws://127.0.0.1:1/" : url);
      open.add(this);
      this.addEventListener("close", () => open.delete(this));
    }
  };
  return {
    down() { down = true; for (const ws of open) ws.close(); },
    up() { down = false; },
    restore() { globalThis.WebSocket = Real; },
  };
}

test("kept state: a refused send costs no session at the next start", { timeout: 120_000 }, async () => {
  const keep = { sink: memorySink(), store: memoryStore() };
  const { tenant, a, b } = await friends("refusedsend", keep);
  for (const [to, kind] of [["carol", "notChecked"], ["alice", "invalidArgument"], ["bob/1", "invalidArgument"]]) {
    await assert.rejects(a.send(to, "x"), (e) => e.kind === kind, to);
  }
  await stillReads(tenant, a, b, keep);
});

test("kept state: a send whose save fails costs no session at the next start", { timeout: 120_000 }, async () => {
  const keep = { sink: memorySink(), store: memoryStore() };
  const { tenant, a, b } = await friends("failedsave", keep);
  keep.sink.failSaves = true;
  for (let i = 0; i < 3; i++) await assert.rejects(a.send("bob", "never"), (e) => e.kind === "state" && /disk full/.test(e.message));
  // Not by asking for messages either, nor by any other call that saves.
  await assert.rejects(a.devices().profile(), (e) => e.kind === "state");
  await assert.rejects(a.messages().next(), (e) => e.kind === "state");
  keep.sink.failSaves = false;
  await stillReads(tenant, a, b, keep);
});

test("kept state: a send whose counter cannot be stored says why, and costs no session at the next start", { timeout: 120_000 }, { timeout: 120_000 }, async () => {
  const keep = { sink: memorySink(), store: memoryStore() };
  const { tenant, a, b } = await friends("lockedsend", keep);
  const commit = keep.store.commitRollbackCounter;
  keep.store.commitRollbackCounter = async () => {
    throw Object.assign(new Error("keychain locked"), { kind: "storeUnavailable" });
  };
  await assert.rejects(a.send("bob", "never"), (e) => e.kind === "storeUnavailable" && e.reason === "keychain locked");
  keep.store.commitRollbackCounter = commit;
  await stillReads(tenant, a, b, keep);
});

for (const refuses of ["store", "sink"]) test(`kept state: sends the ${refuses} refuses do not add up ahead of the store's counter`, async () => {
  const keep = { sink: memorySink(), store: memoryStore() };
  const { a, b } = await friends(`refusedby${refuses}`, keep);
  const commit = keep.store.commitRollbackCounter;
  const before = keep.store.counter;
  let kind = "state";
  if (refuses === "sink") keep.sink.failSaves = true;
  else {
    kind = "storeUnavailable";
    keep.store.commitRollbackCounter = async () => {
      throw Object.assign(new Error("keychain locked"), { kind });
    };
  }
  for (let i = 0; i < 10; i++) {
    await assert.rejects(a.send("bob", "never"), { kind, reason: refuses === "store" ? "keychain locked" : undefined });
  }
  keep.sink.failSaves = false;
  keep.store.commitRollbackCounter = commit;
  await a.send("bob", "goes");
  assert.equal((await next(b)).message.content.text, "goes");
  // One for the refused sends, one for this, one a receipt may have owed.
  assert.ok(keep.store.counter > before && keep.store.counter <= before + 3n, `${before} to ${keep.store.counter}`);
  await a.shutdown();
  await b.shutdown();
});

test("kept state: a send the network failed costs no session at the next start", { timeout: 180_000 }, async () => {
  const net = cutNetwork();
  try {
    const keep = { sink: memorySink(), store: memoryStore() };
    const { tenant, a, b } = await friends("cutsend", keep);
    const c = await phone(tenant, "carol", 3);
    await check(a, "carol", c, "alice");
    await c.shutdown();
    net.down();
    // To bob it is kept, and goes once there is a network again.
    await a.send("bob", "kept");
    // To carol, whom alice never wrote to: no session, so nothing is kept.
    await assert.rejects(a.send("carol", "never"), (e) => e.kind === "network");
    net.up();
    await a.shutdown();
    const again = await h.signIn(tenant, "alice", keep);
    const reading = nextMessage(again).then((m) => (m.content.text === "two" ? nextMessage(again) : m));
    assert.equal((await nextMessage(b)).content.text, "kept");
    await b.send("alice", "after the restart");
    assert.equal((await reading).content.text, "after the restart");
    await again.shutdown();
    await b.shutdown();
  } finally {
    net.restore();
  }
});

test("kept state: a stop right after the counter is stored costs no session at the next start", { timeout: 120_000 }, async () => {
  const keep = { sink: memorySink(), store: memoryStore() };
  const { sink, store } = keep;
  const { tenant, a, b } = await friends("counted", keep);
  const commit = store.commitRollbackCounter;
  let found;
  store.commitRollbackCounter = async (value) => {
    await commit(value);
    found = sink.state;
  };
  await a.send("bob", "three");
  assert.equal((await next(b)).message.content.text, "three");
  assert.ok(found, "nothing was counted");
  store.commitRollbackCounter = commit;
  await a.shutdown();
  // What the app would find had it stopped there.
  sink.state = found;
  await stillReads(tenant, a, b, keep);
});

/**
 * Alice wrote to bob while he was held, for his new phone, and has checked
 * him again with no network: her next poll sends it. Returns once that
 * poll is about to run; `next()` starts it.
 */
async function heldForNextPoll(tag, keep, net) {
  const { tenant, a, b } = await friends(tag, keep);
  await b.shutdown();
  const bob = await h.recoverOnThisPhone(tenant, "bob", wordsOf.get(b), new Uint8Array(32).fill(4));
  await a.send("bob", "while held");
  assert.equal((await a.contacts().list())[0].held, true);
  const ac = await h.checkContact(a, "bob");
  const bc = await h.checkContact(bob, "alice");
  await ac.scan(bc.code);
  await bc.scan(ac.code);
  await bc.confirm("inPerson");
  net.down();
  await ac.confirm("inPerson");
  net.up();
  return { tenant, a, bob };
}

test("kept state: messages a poll sends cost no session if the app stops right after", { timeout: 180_000 }, async () => {
  const net = cutNetwork();
  try {
    const keep = { sink: memorySink(), store: memoryStore() };
    const { tenant, a, bob } = await heldForNextPoll("heldstop", keep, net);
    // The app stops as soon as the message has been counted.
    const commit = keep.store.commitRollbackCounter;
    const before = keep.store.counter;
    let stopped;
    keep.store.commitRollbackCounter = async (value) => {
      await commit(value);
      stopped ??= a.shutdown();
    };
    assert.equal((await a.messages().next()).done, true);
    await stopped;
    assert.ok(keep.store.counter > before, "the poll sent nothing");
    assert.equal((await next(bob)).message.content.text, "while held");
    await stillReads(tenant, a, bob, keep);
  } finally {
    net.restore();
  }
});

test("kept state: a message a poll cannot save does not go, and goes once it can", { timeout: 180_000 }, async () => {
  const net = cutNetwork();
  try {
    const keep = { sink: memorySink(), store: memoryStore() };
    const { tenant, a, bob } = await heldForNextPoll("heldunsaved", keep, net);
    // The save before the poll works; the one before the message goes does not.
    keep.sink.allow = keep.sink.saves + 1;
    const before = keep.store.counter;
    const polling = a.messages().next().catch((e) => e.kind);
    const got = next(bob, 30_000);
    const early = await Promise.race([got, new Promise((r) => setTimeout(() => r("nothing"), 3000))]);
    assert.equal(early, "nothing");
    await a.shutdown();
    await polling;
    keep.sink.allow = Infinity;
    assert.equal(keep.store.counter, before, "counted, though not saved");
    // The next start sends it, and has lost no session.
    const again = await h.signIn(tenant, "alice", keep);
    const reading = again.messages().next();
    assert.equal((await got).message.content.text, "while held");
    await again.shutdown();
    assert.equal((await reading).done, true);
    await stillReads(tenant, again, bob, keep);
  } finally {
    net.restore();
  }
});

/** Run `source` as a program of its own, from this folder; `say` types a line, `line` waits for one it prints. */
function program(source, args = [], env = {}) {
  const child = spawn(process.execPath, ["--input-type=module-typescript", "--eval", source, "--", ...args], {
    cwd: path.dirname(fileURLToPath(import.meta.url)),
    env: { ...process.env, SERVER: server, ...env },
  });
  let out = "";
  const exit = new Promise((r) => child.on("exit", (code) => r(code)));
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (d) => (out += d));
  processes.push(child);
  return {
    say: (text) => child.stdin.write(`${text}\n`),
    end: () => child.stdin.end(),
    async line(pattern) {
      for (let i = 0; i < 300; i++) {
        const found = out.match(pattern);
        if (found) return found;
        if (child.exitCode !== null) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`no ${pattern} in:\n${out}`);
    },
    /** Its exit code, or "still running" after `ms`. */
    exits: (ms = 10_000) => Promise.race([exit, new Promise((r) => setTimeout(() => r("still running"), ms).unref())]),
  };
}

test("a program ends by itself after shutdown, and after a refused sign-in", { timeout: 60_000 }, async () => {
  const key = await h.signUpTenant(server, "ending", "admin@ending.example", "correct horse");
  const [alice, bob, pw] = ["ending-alice", "ending-bob", "correct horse battery"];
  const ends = program(`
    const { Tenant } = await import("../dist/index.js");
    const h = await import("../dist/harness.js");
    const tenant = await Tenant.connect(${JSON.stringify(key)}, process.env.SERVER);
    for (const name of ["${alice}", "${bob}"]) await h.signUpWithoutPhone(tenant, name, "${pw}");
    await h.signInWithoutPhone(tenant, "${alice}", "wrong").catch((e) => console.log(e.kind));
    const a = await h.signInWithoutPhone(tenant, "${alice}", "${pw}");
    const b = await h.signInWithoutPhone(tenant, "${bob}", "${pw}");
    const reading = (async () => { for await (const item of b.messages()) console.log(item.kind); })();
    const waiting = a.messages().next();
    await a.send("${bob}", "hello");
    await new Promise((r) => setTimeout(r, 500));
    await a.shutdown();
    await b.shutdown();
    await Promise.all([reading, waiting]);
    console.log("shut down;", process.getActiveResourcesInfo().filter((r) => r === "Timeout").length, "timers");
  `);
  await ends.line(/signInRefused[^]*message[^]*shut down; 0 timers/);
  assert.equal(await ends.exits(), 0);
});

/**
 * A proxy to the gateway. `silence`: connections stay open, and nothing
 * passes or is answered. `leave`: the same for those there are, and new ones
 * pass. `slow`: all passes, 200 ms late. `cut`: they end,
 * and so does each new one, until `mend`. `through` is what a program runs first to go by it.
 */
async function badNetwork() {
  const target = Number(server.split(":")[1]);
  const all = new Set();
  const left = new Set();
  let silent = false;
  let late = 0;
  let down = false;
  const cut = () => { for (const s of all) s.destroy(); };
  const proxy = createServer((from) => {
    if (down) return from.destroy();
    const to = tcpConnect({ host: "127.0.0.1", port: target });
    all.add(from).add(to);
    for (const [one, other] of [[from, to], [to, from]]) {
      one.on("data", (d) => silent || left.has(from) || (late ? setTimeout(() => other.write(d), late) : other.write(d)));
      one.on("end", () => silent || left.has(from) || other.end());
      one.on("error", () => {});
    }
  });
  await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
  return {
    through: `
      const Real = globalThis.WebSocket;
      globalThis.WebSocket = class extends Real {
        constructor(url: string) { super(url.replace(process.env.SERVER!, "127.0.0.1:${proxy.address().port}")); }
      };`,
    port: proxy.address().port,
    silence() { silent = true; },
    leave() { for (const s of all) left.add(s); },
    slow() { late = 200; },
    cut() { down = true; cut(); },
    mend() { down = false; },
    close() { cut(); proxy.close(); },
  };
}

for (const [name, tag, trouble, say, ms] of [
  ["a live network", "live", undefined, undefined, 0],
  ["a network gone silent", "silent", "silence", undefined, 0],
  // It asks again every two seconds: one of those questions waits.
  ["a silent network, waiting for a receipt", "silentreceipt", "silence", "before", 4_000],
  ["a silent network, in the middle of a send", "silentsend", "silence", "after", 500],
  ["a network that is gone, while it tries to connect", "gone", "cut", undefined, 1_000],
]) {
  test(`a program ends by itself after shutdown on ${name}`, { timeout: 60_000 }, async () => {
    const key = await h.signUpTenant(server, tag, `admin@${tag}.example`, "correct horse");
    const { Tenant } = await import("../dist/index.js");
    const tenant = await Tenant.connect(key, server);
    for (const name of ["alice", "bob"]) await h.signUpWithoutPhone(tenant, name, "correct horse battery");
    // Bob was here once, so that he can be written to, and is gone.
    await (await h.signInWithoutPhone(tenant, "bob", "correct horse battery")).shutdown();
    const network = await badNetwork();
    const ends = program(`${network.through}
      const { Tenant } = await import("../dist/index.js");
      const h = await import("../dist/harness.js");
      const tenant = await Tenant.connect(${JSON.stringify(key)}, process.env.SERVER);
      const a = await h.signInWithoutPhone(tenant, "alice", "correct horse battery");
      const reading = (async () => { for await (const _ of a.messages()); })();
      if (${say !== undefined}) await a.send("bob", "hi");
      console.log("reading");
      process.stdin.on("data", async (typed) => {
        if (String(typed).trim() === "send") {
          a.send("bob", "hi").then(() => console.log("kept"), (e) => console.log(e.kind));
          return;
        }
        process.stdin.destroy();
        await a.shutdown();
        await reading;
        console.log("shut down");
      });
    `);
    try {
      await ends.line(/reading/);
      await new Promise((r) => setTimeout(r, 500));
      if (trouble) network[trouble]();
      if (say === "after") ends.say("send");
      await new Promise((r) => setTimeout(r, ms));
      const asked = Date.now();
      ends.say("stop");
      await ends.line(/shut down/);
      assert.equal(await ends.exits(), 0);
      assert.ok(Date.now() - asked < 12_000, `it took ${Date.now() - asked} ms`);
    } finally {
      network.close();
    }
  });
}

test("a message sent as the network goes silent arrives over a new connection, once", { timeout: 90_000 }, async () => {
  const key = await h.signUpTenant(server, "silence", "admin@silence.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  for (const name of ["alice", "bob"]) await h.signUpWithoutPhone(tenant, name, "correct horse battery");
  const bob = await h.signInWithoutPhone(tenant, "bob", "correct horse battery");
  const network = await badNetwork();
  const Real = globalThis.WebSocket;
  globalThis.WebSocket = class extends Real {
    constructor(url) { super(url.replace(server, `127.0.0.1:${network.port}`)); }
  };
  try {
    const alice = await h.signInWithoutPhone(tenant, "alice", "correct horse battery");
    await alice.send("bob", "before");
    assert.equal((await nextMessage(bob)).content.text, "before");
    network.leave();
    const asked = Date.now();
    const late = new Promise((_, reject) => setTimeout(() => reject(new Error("held up by a dead connection")), 40_000).unref());
    await Promise.race([late, Promise.all([alice.send("bob", "into silence"), alice.contacts().list()])]);
    const took = Date.now() - asked;
    assert.ok(took > 19_000, `it took ${took} ms`);
    await alice.send("bob", "after");
    assert.equal((await nextMessage(bob)).content.text, "into silence");
    assert.equal((await nextMessage(bob)).content.text, "after");
    await alice.shutdown();
    await bob.shutdown();
  } finally {
    globalThis.WebSocket = Real;
    network.close();
  }
});

test("a program that only waits notices a connection gone silent", { timeout: 120_000 }, async () => {
  const key = await h.signUpTenant(server, "listen", "admin@listen.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  for (const name of ["alice", "bob"]) await h.signUpWithoutPhone(tenant, name, "correct horse battery");
  const bob = await h.signInWithoutPhone(tenant, "bob", "correct horse battery");
  const network = await badNetwork();
  const Real = globalThis.WebSocket;
  globalThis.WebSocket = class extends Real {
    constructor(url) { super(url.replace(server, `127.0.0.1:${network.port}`)); }
  };
  try {
    const alice = await h.signInWithoutPhone(tenant, "alice", "correct horse battery");
    await bob.send("alice", "before");
    assert.equal((await nextMessage(alice)).content.text, "before");
    const after = (async () => {
      for await (const item of alice.messages()) if (item.kind === "message") return item.message.content.text;
    })();
    // Her receipt for the first one is on its way before the network goes.
    await new Promise((r) => setTimeout(r, 3_000));
    network.leave();
    await bob.send("alice", "after");
    const late = new Promise((_, reject) => setTimeout(() => reject(new Error("it did not notice")), 75_000).unref());
    assert.equal(await Promise.race([late, after]), "after");
    await alice.shutdown();
    await bob.shutdown();
  } finally {
    globalThis.WebSocket = Real;
    network.close();
  }
});

test("a long message goes to the socket only as fast as it leaves, and ends with it", { timeout: 60_000 }, async () => {
  // Taken whole, it would look like silence on a slow network, and be cut.
  const key = await h.signUpTenant(server, "slow", "admin@slow.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  for (const name of ["alice", "bob"]) await h.signUpWithoutPhone(tenant, name, "correct horse battery");
  const bob = await h.signInWithoutPhone(tenant, "bob", "correct horse battery");
  let most = 0;
  let stuck;
  const Real = globalThis.WebSocket;
  /** Sends one message every 20 ms, and holds the rest. The one that is `stuck` sends no more. */
  globalThis.WebSocket = class extends Real {
    waiting = [];
    get bufferedAmount() { return this.waiting.reduce((sum, bytes) => sum + bytes.length, 0); }
    send(bytes) {
      this.waiting.push(bytes.slice());
      most = Math.max(most, this.bufferedAmount);
      if (stuck === "next") stuck = this;
      if (stuck !== this) setTimeout(() => super.send(this.waiting.shift()), 20 * this.waiting.length);
    }
  };
  try {
    const alice = await h.signInWithoutPhone(tenant, "alice", "correct horse battery");
    const text = "long ".repeat(60_000);
    await alice.send("bob", text);
    assert.ok((await nextMessage(bob)).content.text === text);
    assert.ok(most <= 64 * 1024, `${most} bytes at once`);

    // The socket closes with the message half taken: what waits for room is let go.
    stuck = "next";
    const asked = Date.now();
    const sending = alice.send("bob", text);
    while (stuck === "next" || stuck.waiting.length < 2) await new Promise((r) => setTimeout(r, 10));
    stuck.close();
    await sending;
    assert.ok(Date.now() - asked < 10_000, `it took ${Date.now() - asked} ms`);
    assert.ok((await nextMessage(bob)).content.text === text);
    await alice.shutdown();
    await bob.shutdown();
  } finally {
    globalThis.WebSocket = Real;
  }
});

test("what is written before a socket opens is let go once it has left, or cannot", { timeout: 5_000 }, async () => {
  const { openSocket } = await import("../dist/socket.js");
  const Real = globalThis.WebSocket;
  /** As in some releases of Node 22 and 23: a refused connection is an error, and no close. */
  const NoClose = class extends Real { set onclose(_) {} };
  const refused = `127.0.0.1:${await freePort()}/`;
  try {
    for (const [at, WebSocket] of [[`${server}/v1/ws/relay`, Real], [refused, Real], [refused, NoClose]]) {
      globalThis.WebSocket = WebSocket;
      const opened = new Set();
      let socket;
      await new Promise((left) => {
        const held = (bytes) => bytes === 0 && left();
        socket = openSocket(`ws://${at}`, { push() {}, close() {}, held }, opened);
        // Less than a frame, or the server would close the socket.
        socket.send(new Uint8Array(3));
      });
      assert.equal(opened.has(socket), at !== refused);
      socket.close();
    }
  } finally {
    globalThis.WebSocket = Real;
  }
});

/** Alice's phone adds the computer that shows `code` and `numbers`. */
async function addComputer(phone, code, numbers) {
  const pending = await h.addComputer(phone, code);
  const typed = await numbers();
  while (!(await pending.ready())) await new Promise((r) => setTimeout(r, 100));
  assert.equal(await pending.confirm(typed, new Uint8Array(32).fill(1)), "linked");
}

test("a program ends by itself after the phone stopped its link", { timeout: 60_000 }, async () => {
  const key = await h.signUpTenant(server, "stopped", "admin@stopped.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const a = await phone(await Tenant.connect(key, server), "alice", 1);
  const reading = (async () => { for await (const _ of a.messages()); })();
  const ends = program(`
    const { Tenant } = await import("../dist/index.js");
    const tenant = await Tenant.connect(${JSON.stringify(key)}, process.env.SERVER);
    const { link } = await tenant.signInComputer("alice", "correct horse battery");
    console.log(link.code);
    let numbers;
    while (!(numbers = await link.numbers())) await new Promise((r) => setTimeout(r, 100));
    console.log("numbers", numbers);
    try {
      while (!(await link.finish())) await new Promise((r) => setTimeout(r, 100));
    } catch (e) {
      console.log(e.kind);
    }
  `);
  try {
    const pending = await h.addComputer(a, (await ends.line(/(TACENTA-LINK:.*)/))[1]);
    const shown = (await ends.line(/numbers (\d{6})/))[1];
    const wrong = String((Number(shown) + 1) % 1_000_000).padStart(6, "0");
    while (!(await pending.ready())) await new Promise((r) => setTimeout(r, 100));
    for (const outcome of ["tryAgain", "stopped"]) {
      assert.equal(await pending.confirm(wrong, new Uint8Array(32).fill(1)), outcome);
    }
    await ends.line(/invalidArgument/);
    assert.equal(await ends.exits(), 0);
  } finally {
    await a.shutdown();
    await reading;
  }
});

test("a link goes on after a call on it failed", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(await h.signUpTenant(server, "linkagain", "admin@linkagain.example", "correct horse"), server);
  const a = await phone(tenant, "alice", 1);
  const reading = (async () => { for await (const _ of a.messages()); })();
  const net = cutNetwork();
  try {
    const { link } = await tenant.signInComputer("alice", "correct horse battery");
    net.down();
    await assert.rejects(link.finish(), (e) => e.kind === "network");
    net.up();
    await addComputer(a, await link.newCode(), async () => {
      for (;;) {
        const numbers = await link.numbers();
        if (numbers) return numbers;
        await new Promise((r) => setTimeout(r, 100));
      }
    });
    let computer;
    while (!(computer = await link.finish())) await new Promise((r) => setTimeout(r, 100));
    await computer.shutdown();
  } finally {
    net.restore();
    await a.shutdown();
    await reading;
  }
});

/** Alice's computer, once her phone `a` has added it. */
async function linkedComputer(tenant, a, keep) {
  const { link } = await tenant.signInComputer("alice", "correct horse battery", keep);
  const every100ms = async (ask) => {
    let got;
    while (!(got = await ask())) await new Promise((r) => setTimeout(r, 100));
    return got;
  };
  await addComputer(a, link.code, () => every100ms(() => link.numbers()));
  return await every100ms(() => link.finish());
}

/** Read `client` until it throws; the kind of what it threw, or "ended". */
async function readUntilError(client) {
  try {
    for await (const _ of client.messages());
    return "ended";
  } catch (e) {
    return e.kind;
  }
}

test("the phone deletes the account: its computer is told, running and at its next start, and keeps what it has", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(await h.signUpTenant(server, "deleted", "admin@deleted.example", "correct horse"), server);
  const pw = "correct horse battery";
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  await check(a, "bob", b, "alice");
  const phoneReads = readUntilError(a);
  const Real = globalThis.WebSocket;
  let opened = 0;
  let computer;
  try {
    const keep = { sink: memorySink(), store: memoryStore() };
    computer = await linkedComputer(tenant, a, keep);
    const reading = readUntilError(computer);
    // Its friends have come and it is idle: nothing more is saved.
    for (let i = 0; i < 100 && (await computer.contacts().list()).length === 0; i++) await new Promise((r) => setTimeout(r, 100));
    assert.equal((await computer.contacts().list()).length, 1);
    await assert.rejects(h.deleteAccount(a, "wrong"), (e) => e.kind === "signInRefused");
    await new Promise((r) => setTimeout(r, 1_000));
    const kept = { state: keep.sink.state, counter: keep.store.counter };
    const unchanged = (when) => {
      assert.deepEqual(keep.sink.state, kept.state, `${when}: the kept state changed`);
      assert.equal(keep.store.counter, kept.counter, `${when}: the counter changed`);
    };

    await h.deleteAccount(a, pw);
    assert.equal(await reading, "accountDeleted");
    unchanged("told while running");
    // An app that starts the loop again all the same: each start asks the
    // server anew, and waits for no retries in between.
    globalThis.WebSocket = class extends Real {
      constructor(url) { super(url); opened += 1; }
    };
    for (let i = 0; i < 5; i++) assert.equal(await readUntilError(computer), "accountDeleted");
    assert.ok(opened > 0 && opened <= 10, `${opened} connections for 5 loops`);
    // One loop is one question: with nobody reading, nothing goes on.
    const before = opened;
    await new Promise((r) => setTimeout(r, 3_000));
    assert.equal(opened, before, "it went on connecting by itself");
    // Not sent, and told why: not that bob is gone.
    await assert.rejects(computer.send("bob", "still me"), (e) => e.kind === "accountDeleted");
    unchanged("asked again");
    await computer.shutdown();

    // At the next start: from what it kept, whatever password is typed.
    for (const password of [pw, "another password"]) {
      await assert.rejects(tenant.signInComputer("alice", password, keep), (e) => e.kind === "accountDeleted");
      unchanged("told at sign-in");
    }
    // A device the server does not know is told nothing.
    await assert.rejects(tenant.signInComputer("alice", pw), (e) => e.kind === "signInRefused");
    await assert.rejects(b.send("alice", "still there?"), (e) => e.kind === "notFound");
  } finally {
    globalThis.WebSocket = Real;
    await computer?.shutdown();
    await a.shutdown();
    await b.shutdown();
    await phoneReads;
  }
});

test("the account is deleted: a computer that keeps nothing is told too, one that waits for the phone as well, and the person can sign out", { timeout: 120_000 }, async () => {
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(await h.signUpTenant(server, "deleted2", "admin@deleted2.example", "correct horse"), server);
  const pw = "correct horse battery";
  const a = await phone(tenant, "alice", 1);
  const phoneReads = readUntilError(a);
  const keep = { sink: memorySink(), store: memoryStore() };
  let computer;
  try {
    computer = await linkedComputer(tenant, a, keep);
    const { link } = await tenant.signInComputer("alice", pw);
    await h.deleteAccount(a, pw);
    assert.equal(await readUntilError(computer), "accountDeleted");
    await assert.rejects(link.finish(), (e) => e.kind === "accountDeleted");
    // What the person's "clear it" does: nothing of the account stays.
    const kept = keep.sink.state.length;
    await computer.devices().signOut();
    assert.ok(keep.sink.state.length < 10 && kept > 100, `${keep.sink.state.length} of ${kept} bytes stay`);
    await assert.rejects(tenant.signInComputer("alice", pw, keep), (e) => e.kind === "signInRefused");
  } finally {
    await computer?.shutdown();
    await a.shutdown();
    await phoneReads;
  }
});

/**
 * `examples/whole-program.mts` as a program, `chat`, linked by alice's phone
 * `a` in a tenant of its own. Bob's phone is `b`: not checked yet.
 */
async function wholeProgram(tag) {
  const { readFile } = await import("node:fs/promises");
  let source = await readFile(new URL("../examples/whole-program.mts", import.meta.url), "utf8");
  const key = await h.signUpTenant(server, tag, `admin@${tag}.example`, "correct horse");
  // Only what a test must not touch is changed: the server, the chip
  // and the file.
  for (const [from, to] of [
    ['"@tacenta/sdk"', '"../dist/index.js"'],
    ["process.env.TACENTA_API_KEY!", `${JSON.stringify(key)}, process.env.SERVER`],
    ["process.env.TACENTA_PASSWORD!", '"correct horse battery"'],
    ['fileStateSink("alice.state")', "{ save: async () => {}, load: async () => null }"],
    [`process.platform === "darwin"
    ? touchIdStore("alice-chip", "com.example.alice")
    : tpmStore("alice-chip", "com.example.alice", process.env.TACENTA_PIN!)`, "memoryStore()"],
  ]) {
    assert.equal(source.split(from).length, 2, `the program has ${from} once`);
    source = source.replace(from, () => to);
  }
  source += `
    function memoryStore() {
      let counter = 0n;
      return {
        wrapKey: async () => new Uint8Array(32).fill(1),
        rollbackCounter: async () => counter,
        commitRollbackCounter: async (value: bigint) => { counter = value; },
      };
    }
    void [fileStateSink, touchIdStore, tpmStore];`;
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  const reading = readUntilError(a);
  const network = await badNetwork();
  const chat = program(network.through + source);
  const close = async (phoneReads = "ended") => {
    network.close();
    await a.shutdown();
    await b.shutdown();
    assert.equal(await reading, phoneReads);
  };
  try {
    const [, code] = await chat.line(/(TACENTA-LINK:.*)/);
    await addComputer(a, code, async () => (await chat.line(/Type (\d{6}) on/))[1]);
    await chat.line(/Write to bob:/);
  } catch (e) {
    await close();
    throw e;
  }
  return { a, b, network, chat, close };
}

test("the whole program says that the account was deleted, asks no more, and still ends", { timeout: 120_000 }, async () => {
  const { a, chat, close } = await wholeProgram("wholegone");
  try {
    await h.deleteAccount(a, "correct horse battery");
    await chat.line(/This account was deleted\./);
    // Longer than it waits before it tries again.
    await new Promise((r) => setTimeout(r, 6_000));
    const said = (await chat.line(/[^]*/))[0];
    assert.equal(said.match(/This account was deleted/g).length, 1, said);
    assert.doesNotMatch(said, /Messages can't come in now/);
    chat.end();
    assert.equal(await chat.exits(), 0);
  } finally {
    await close("accountDeleted");
  }
});

/** Type "hello" until bob has one: a check takes a moment to reach the computer. */
async function helloArrives(chat, b) {
  let got;
  const arrived = nextMessage(b).then((m) => (got = m));
  for (let i = 0; i < 50 && !got; i++) {
    chat.say("hello");
    await new Promise((r) => setTimeout(r, 300));
  }
  return await arrived;
}

test("the whole program, from top to bottom: it links, shows, sends, and ends by itself", { timeout: 120_000 }, async () => {
  const { a, b, network, chat, close } = await wholeProgram("whole");
  try {
    // Bob is not checked yet: the program says so and goes on.
    chat.say("too early");
    await chat.line(/Not sent: whole\/bob is not checked on this device: scan their code/);
    await check(a, "bob", b, "alice");
    // Later tries work, since the program reads all the while.
    const got = await helloArrives(chat, b);
    assert.equal(got.content.text, "hello");
    assert.equal(got.from, "whole/alice");
    await a.send("bob", "from the phone");
    await chat.line(/you wrote to whole\/bob on your phone: .*from the phone/);
    await b.send("alice", "hi alice");
    await chat.line(/whole\/bob wrote: .*hi alice/);
    // Bob asks for more, as an app does: his receipts go out.
    void b.messages().next();
    await chat.line(/message [0-9a-f]{32} arrived/);
    // The network is away for longer than the client tries. The chat says
    // so, and goes on by itself.
    network.cut();
    await chat.line(/Messages can't come in now/);
    network.mend();
    await b.send("alice", "are you back?");
    await chat.line(/whole\/bob wrote: .*are you back\?/);
    chat.end();
    assert.equal(await chat.exits(), 0);
  } finally {
    await close();
  }
});

test("the whole program sends what was typed just before Ctrl-D, in order, also on a slow network", { timeout: 120_000 }, async () => {
  const { a, b, network, chat, close } = await wholeProgram("lastlines");
  try {
    await check(a, "bob", b, "alice");
    await helloArrives(chat, b);
    network.slow();
    const typed = ["one", "two", "three"];
    for (const line of typed) chat.say(line);
    chat.end();
    assert.equal(await chat.exits(), 0);
    const got = [];
    while (got.at(-1) !== "three") got.push((await nextMessage(b)).content.text);
    assert.deepEqual(got.filter((text) => text !== "hello"), typed);
  } finally {
    await close();
  }
});

test("the whole program ends after Ctrl-D on a silent network, and says what was not sent", { timeout: 120_000 }, async () => {
  const { a, b, network, chat, close } = await wholeProgram("silentlines");
  try {
    await check(a, "bob", b, "alice");
    await helloArrives(chat, b);
    network.silence();
    chat.say("one");
    chat.say("two");
    chat.end();
    assert.equal(await chat.exits(25_000), 0);
    // The first is kept, and goes at the next start; the second never began.
    await chat.line(/Not sent: the client is shut down/);
  } finally {
    await close();
  }
});

test("the example chat ends by itself on a silent network, and says its message was not sent", { timeout: 60_000 }, async () => {
  const key = await h.signUpTenant(server, "silentchat", "admin@silentchat.example", "correct horse");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  for (const name of ["alice", "bob"]) await h.signUpWithoutPhone(tenant, name, "correct horse battery");
  await (await h.signInWithoutPhone(tenant, "bob", "correct horse battery")).shutdown();
  const folder = await mkdtemp(path.join(tmpdir(), "tacenta-chat-"));
  const network = await badNetwork();
  const ends = program(`${network.through}
    const { Tenant } = await import("../dist/index.js");
    const h = await import("../dist/harness.js");
    const { chat } = await import("../examples/chat.mjs");
    const tenant = await Tenant.connect(${JSON.stringify(key)}, process.env.SERVER);
    const signIn = async () => {
      const client = await h.signInWithoutPhone(tenant, "alice", "correct horse battery");
      console.log("signed in");
      await new Promise((r) => process.stdin.once("data", r));
      process.stdin.destroy();
      return client;
    };
    await chat({ signIn, them: "bob", say: "hello", folder: process.env.FOLDER })
      .catch((e) => console.log("failed:", e.kind));
    console.log("over");`, [], { FOLDER: folder });
  try {
    await ends.line(/signed in/);
    network.silence();
    ends.say("go");
    assert.equal(await ends.exits(25_000), 0);
    await ends.line(/not sent to bob: hello[^]*failed: [^]*over/);
  } finally {
    network.close();
    await rm(folder, { recursive: true, force: true });
  }
});

test("the program `tacenta init typescript` writes ends when its send gets no answer, and says so", { timeout: 60_000 }, async () => {
  const { readFile } = await import("node:fs/promises");
  const init = await readFile(path.join(repo, "crates/tacenta-cli/src/init.rs"), "utf8");
  const source = init.match(/"index\.mjs",\n\s*r#"([^]*?)"#/)[1];
  const key = await h.signUpTenant(server, "starter", "admin@starter.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  await check(a, "bob", b, "alice");
  const reading = (async () => { for await (const _ of a.messages()); })();
  const network = await badNetwork();
  // Silent once a session is open: a first message asks the directory, and
  // the client gives that a limit of its own.
  const send = "const sent = await Promise.race([";
  assert.equal(source.split(send).length, 2);
  const starter = program(network.through + source.replace('"@tacenta/sdk"', '"../dist/index.js"').replace(send, `
    await client.send(friend, "first");
    console.log("ready");
    await new Promise((r) => process.stdin.once("data", r));
    process.stdin.destroy();
    ${send}`), ["index.mjs", "alice"], {
    TACENTA_API_KEY: key, TACENTA_PASSWORD: "correct horse battery", TACENTA_SERVER: server, PATH: "",
  });
  try {
    const [, code] = await starter.line(/(TACENTA-LINK:.*)/);
    await addComputer(a, code, async () => (await starter.line(/Type (\d{6}) on/))[1]);
    await starter.line(/ready/);
    network.silence();
    starter.say("go");
    assert.equal(await starter.exits(20_000), 1);
    await starter.line(/the server did not answer, so starter\/bob may not get your message/);
  } finally {
    network.close();
    await a.shutdown();
    await b.shutdown();
    await reading;
  }
});

test("the example chat on a computer: a friend checked after it was added is reached by the next run that writes", { timeout: 120_000 }, async () => {
  const { chat } = await import("../examples/chat.mjs");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(await h.signUpTenant(server, "chatcomp", "admin@chatcomp.example", "correct horse"), server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  const reading = (async () => { for await (const _ of a.messages()); })();
  const dir = await mkdtemp(path.join(tmpdir(), "tacenta-chat-"));
  const store = memoryStore();
  const signIn = async (keep) => {
    const signed = await tenant.signInComputer("alice", "correct horse battery", keep);
    if ("client" in signed) return signed.client;
    await addComputer(a, signed.link.code, async () => {
      for (;;) {
        const numbers = await signed.link.numbers();
        if (numbers) return numbers;
        await new Promise((r) => setTimeout(r, 100));
      }
    });
    for (;;) {
      const client = await signed.link.finish();
      if (client) return client;
    }
  };
  const run = (options) => chat({ signIn, them: "bob", folder: dir, store, show: () => {}, listenMs: 200, ...options });
  try {
    await assert.rejects(run({ say: "too early", checkMs: 500 }), /check bob on your phone first/);
    await check(a, "bob", b, "alice");
    const { sent } = await run({ say: "hello" });
    assert.match(sent, /^[0-9a-f]{32}$/);
    assert.equal((await nextMessage(b)).content.text, "hello");
  } finally {
    await a.shutdown();
    await b.shutdown();
    await reading;
    await rm(dir, { recursive: true, force: true });
  }
});

test("the program `tacenta init typescript` writes: it links, sends, shows the answer, and ends by itself", { timeout: 60_000 }, async () => {
  const { readFile } = await import("node:fs/promises");
  const init = await readFile(path.join(repo, "crates/tacenta-cli/src/init.rs"), "utf8");
  // Run with --eval, so the name comes one place earlier than from a file.
  const source = init.match(/"index\.mjs",\s*r#"([\s\S]*?)"#/)[1]
    .replace('"@tacenta/sdk"', '"../dist/index.js"')
    .replace("process.argv[2]", "process.argv[1]");
  const key = await h.signUpTenant(server, "initts", "admin@initts.example", "correct horse");
  const { Tenant } = await import("../dist/index.js");
  const tenant = await Tenant.connect(key, server);
  const a = await phone(tenant, "alice", 1);
  const b = await phone(tenant, "bob", 2);
  const reading = (async () => { for await (const _ of a.messages()); })();
  const app = program(source, ["alice"], {
    TACENTA_API_KEY: key, TACENTA_PASSWORD: "correct horse battery", TACENTA_SERVER: server, PATH: "",
  });
  try {
    const [, code] = await app.line(/^(TACENTA-LINK:.*)$/m);
    await addComputer(a, code, async () => (await app.line(/Type (\d{6}) on/))[1]);
    // Checked once the program is past the link, so that only reading brings
    // the check to it.
    await new Promise((r) => setTimeout(r, 2_500));
    await check(a, "bob", b, "alice");
    await app.line(/sent an encrypted message to initts\/bob/);
    assert.equal((await nextMessage(b)).content.text, "hello from node");
    await b.send("alice", "hello back");
    await app.line(/initts\/bob: hello back/);
    assert.equal(await app.exits(), 0);
  } finally {
    await a.shutdown();
    await b.shutdown();
    await reading;
  }
});
