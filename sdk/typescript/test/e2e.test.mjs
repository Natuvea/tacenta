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
  const bin = (name) => path.join(repo, "target", "debug", name);
  const serverProcess = spawn(bin("tacenta-server"), [], {
    env: { ...process.env, ...ports, TACENTA_BIND: "127.0.0.1" },
    stdio: ["ignore", "ignore", "inherit"],
  });
  const gateway = spawn(bin("tacenta-gateway"), [], {
    env: { ...process.env, ...ports, GATEWAY_BIND: `127.0.0.1:${gatewayPort}` },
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

test("the shared conversation passes against a local server", async () => {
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
}, { timeout: 180_000 });

/** A store for the test: the key and counter in memory, as a keychain would hold them. */
function memoryStore({ failCommit = false, forget = false, unavailable = false } = {}) {
  const key = new Uint8Array(32).map((_, i) => i + 1);
  const store = {
    counter: 0n,
    commits: 0,
    async wrapKey() {
      if (unavailable) throw Object.assign(new Error("keychain locked"), { kind: "storeUnavailable" });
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
  await tenant.signUp(`${tag}-alice`, pw);
  await tenant.signUp(`${tag}-bob`, pw);
  return { tenant, pw, alice: `${tag}-alice`, bob: `${tag}-bob` };
}

/** The next item, or a rejection after `ms`. */
async function next(client, ms = 15_000) {
  const step = client.messages().next();
  const timer = new Promise((_, reject) => setTimeout(() => reject(new Error("nothing arrived")), ms).unref());
  const got = await Promise.race([step, timer]);
  assert.ok(!got.done, "the client was shut down");
  return got.value;
}

test("a send resolves to its id, and its receipt comes back as a delivered item naming it", async () => {
  const { tenant, pw, alice, bob } = await pair("delivered");
  const a = await tenant.signIn(alice, pw);
  const b = await tenant.signIn(bob, pw);
  const id = await a.send(b.address, "one");
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.notEqual(await a.send(b.address, "two"), id);
  assert.equal((await next(b)).message.content.text, "one");
  assert.equal((await next(b)).message.content.text, "two");
  // Bob asks again, as an app's loop does: his receipts go out.
  const waiting = b.messages().next();
  assert.deepEqual(await next(a), { kind: "delivered", to: b.address, id });
  assert.equal((await next(a)).kind, "delivered");
  await b.shutdown();
  assert.ok((await waiting).done);
  await a.shutdown();
}, { timeout: 120_000 });

test("the example that keeps state: the same device across runs, each message once, a send marked delivered", async () => {
  const { chat } = await import("../examples/chat.mjs");
  const { mkdtemp, readFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { tenant, pw, alice, bob } = await pair("example");
  const dir = await mkdtemp(path.join(tmpdir(), "tacenta-chat-"));
  try {
    const stores = { [alice]: memoryStore(), [bob]: memoryStore() };
    const run = (me, them, options) =>
      chat({ tenant, me, password: pw, them, folder: path.join(dir, me), store: stores[me], show: () => {}, ...options });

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
    assert.ok(kept.to.includes(bob), `kept for ${kept.to}`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, { timeout: 180_000 });

test("kept state: saved at once, each send's counter stored before it goes out", async () => {
  const { tenant, pw, alice, bob } = await pair("kept");
  const sink = memorySink();
  const store = memoryStore();
  const a = await tenant.signIn(alice, pw, { sink, store });
  // The new identity before it is bound, then the full state.
  assert.equal(sink.saves, 2, "saved at sign-in");
  const b = await tenant.signIn(bob, pw);
  await a.send(await a.find(bob), "one");
  assert.equal(store.counter, 1n);
  assert.ok(sink.saves >= 3, "saved before the send");
  assert.equal((await next(b)).message.content.text, "one");
}, { timeout: 120_000 });

test("kept state: a receipt is saved before it goes out", async () => {
  const { awaitingReceipt } = await import("../dist/harness.js");
  const { tenant, pw, alice, bob } = await pair("receipt");
  const a = await tenant.signIn(alice, pw);
  const sink = memorySink();
  const b = await tenant.signIn(bob, pw, { sink, store: memoryStore() });
  await a.send(b.address, "one");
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
}, { timeout: 120_000 });

test("kept state: an older copy is recovered from and reported once", async () => {
  const { tenant, pw, alice, bob } = await pair("older");
  const sink = memorySink();
  const store = memoryStore();
  let a = await tenant.signIn(alice, pw, { sink, store });
  const b = await tenant.signIn(bob, pw);
  await a.send(b.address, "one");
  assert.equal((await next(b)).message.content.text, "one");
  const older = sink.state;
  await b.send(a.address, "two");
  assert.equal((await next(a)).message.content.text, "two");
  await a.send(b.address, "three");
  assert.equal((await next(b)).message.content.text, "three");
  await a.shutdown();
  sink.state = older;
  a = await tenant.signIn(alice, pw, { sink, store });
  assert.notDeepEqual(sink.state, older, "the older copy was kept");
  await b.send(a.address, "lost-1");
  await b.send(a.address, "lost-2");
  assert.deepEqual(await next(a), { kind: "sessionsReset" });
  assert.deepEqual(await next(a), { kind: "unreadable", from: b.address });
  await a.send(b.address, "again");
  let got;
  do got = await next(b); while (got.kind !== "message");
  assert.equal(got.message.content.text, "again");
  await b.send(a.address, "healed");
  const healed = await next(a);
  assert.equal(healed.kind, "message", "reported twice");
  assert.equal(healed.message.content.text, "healed");
}, { timeout: 120_000 });

test("kept state: a sink that cannot load stops the sign-in and saves nothing", async () => {
  const { tenant, pw, alice } = await pair("noload");
  const sink = memorySink();
  sink.failLoad = true;
  await assert.rejects(tenant.signIn(alice, pw, { sink, store: memoryStore() }), (e) => e.kind === "state");
  assert.equal(sink.saves, 0);
}, { timeout: 120_000 });

test("kept state: a store that cannot commit fails the send before it goes out", async () => {
  const { tenant, pw, alice, bob } = await pair("failing");
  const a = await tenant.signIn(alice, pw, { sink: memorySink(), store: memoryStore({ failCommit: true }) });
  const b = await tenant.signIn(bob, pw);
  await assert.rejects(a.send(b.address, "never"), (e) => e.kind === "state");
  await assert.rejects(next(b, 1500), /nothing arrived/);
}, { timeout: 120_000 });

test("kept state: a store that does not keep the counter fails the send", async () => {
  const { tenant, pw, alice, bob } = await pair("forget");
  const a = await tenant.signIn(alice, pw, { sink: memorySink(), store: memoryStore({ forget: true }) });
  const b = await tenant.signIn(bob, pw);
  await assert.rejects(a.send(b.address, "x"), (e) => e.kind === "state" && /did not advance/.test(e.message));
}, { timeout: 120_000 });

test("kept state: a locked store is reported as storeUnavailable", async () => {
  const { tenant, pw, alice } = await pair("locked");
  await assert.rejects(
    tenant.signIn(alice, pw, { sink: memorySink(), store: memoryStore({ unavailable: true }) }),
    (e) => e.kind === "storeUnavailable",
  );
}, { timeout: 120_000 });

test("every kind of content arrives as sent; one that breaks a rule is refused", async () => {
  const { tenant, pw, alice, bob } = await pair("content");
  const a = await tenant.signIn(alice, pw);
  const b = await tenant.signIn(bob, pw);
  const to = await a.find(bob);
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
}, { timeout: 120_000 });

test("a send to something that is not an address is invalidArgument", async () => {
  const { tenant, pw, alice } = await pair("notaddress");
  const a = await tenant.signIn(alice, pw);
  await assert.rejects(a.send(undefined, "x"), (e) => e.kind === "invalidArgument");
  await assert.rejects(a.send("no-device", "x"), (e) => e.kind === "invalidArgument");
}, { timeout: 120_000 });

test("keeping state takes both a sink and a store", async () => {
  const { tenant, pw, alice } = await pair("half");
  await assert.rejects(tenant.signIn(alice, pw, { sink: memorySink() }), (e) => e.kind === "invalidArgument");
}, { timeout: 120_000 });

test("kept state on the real keychain: an older copy is caught", { skip: process.env.TACENTA_KEYCHAIN_TEST !== "1" }, async () => {
  const { osKeychainStore } = await import("../dist/index.js");
  const { tenant, pw, alice, bob } = await pair("keychain");
  const service = `com.tacenta.keychain-test.${Math.random().toString(16).slice(2, 10)}`;
  const store = osKeychainStore(service);
  const sink = memorySink();
  try {
    let a = await tenant.signIn(alice, pw, { sink, store });
    const b = await tenant.signIn(bob, pw);
    const older = sink.state;
    await a.send(b.address, "hi");
    assert.equal(await store.rollbackCounter(), 1n);
    await a.shutdown();
    sink.state = older;
    a = await tenant.signIn(alice, pw, { sink, store });
    await b.send(a.address, "lost");
    assert.equal((await next(a)).kind, "sessionsReset");
    assert.equal((await next(a)).kind, "unreadable");
  } finally {
    const { spawnSync } = await import("node:child_process");
    for (const account of ["state-wrap-key.v1", "state-rollback-counter.v1"]) {
      if (process.platform === "darwin") spawnSync("/usr/bin/security", ["delete-generic-password", "-s", service, "-a", account]);
      else spawnSync("secret-tool", ["clear", "service", service, "account", account]);
    }
  }
}, { timeout: 120_000 });

test("shutdown: a waiting loop ends without taking the next message, which the resumed client gets", async () => {
  const { tenant, pw, alice, bob } = await pair("shutting");
  const sink = memorySink();
  const store = memoryStore();
  const a = await tenant.signIn(alice, pw, { sink, store });
  const b = await tenant.signIn(bob, pw);
  const loop = a.messages().next();
  await a.shutdown();
  assert.equal((await loop).done, true);
  await assert.rejects(a.send(b.address, "x"), (e) => e.kind === "invalidArgument");
  await b.send(a.address, "after shutdown");
  const resumed = await tenant.signIn(alice, pw, { sink, store });
  assert.equal((await next(resumed)).message.content.text, "after shutdown");
}, { timeout: 120_000 });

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
  const a = await tenant.signIn(alice, pw, { sink, store: memoryStore() });
  const b = await tenant.signIn(bob, pw);
  const saved = sink.saves;
  sink.failSaves = true;
  await assert.rejects(a.send(b.address, "unsaved"), (e) => e.kind === "state");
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
  await assert.rejects(tenant.signIn(alice, pw, { sink, store }), (e) => e.kind === "state");
  sink.failSaves = false;
  const a = await tenant.signIn(alice, pw, { sink, store });
  await a.shutdown();
});

test("kept state: a sign-in that failed after binding is retried under the same key", async () => {
  const { tenant, pw, alice, bob } = await pair("bindfail");
  const sink = memorySink();
  const store = memoryStore();
  // The pending identity saves; the full state after binding does not.
  sink.allow = 1;
  await assert.rejects(tenant.signIn(alice, pw, { sink, store }), (e) => e.kind === "state");
  sink.allow = Infinity;
  const a = await tenant.signIn(alice, pw, { sink, store });
  const b = await tenant.signIn(bob, pw);
  try {
    await a.send(b.address, "after the retry");
    const got = await next(b, 10_000);
    assert.equal(got.message.content.text, "after the retry");
  } finally {
    await a.shutdown();
    await b.shutdown();
  }
});
