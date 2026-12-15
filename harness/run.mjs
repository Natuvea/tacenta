// The cross-language delivery harness. Starts tacenta-server and
// tacenta-gateway from target/debug, makes a tenant, starts one driver per
// head (harness/PROTOCOL.md), and runs every scenario for every ordered pair
// of heads: whatever one head sends, the other must receive exactly once and
// in order, through resume from kept state, an older copy of it put back,
// a server that claims the state is older without proof (decision 0163),
// offline delivery and a crashed receiver. Prints one line per step and a matrix; exit status is the verdict.
//
//   node harness/run.mjs [--heads rust,typescript,swift,kotlin] [--restart]
//
// --restart keeps the server's state in a fresh TACENTA_DATA_DIR and adds a
// last scenario: the server is stopped and started again (SIGTERM, as a
// deploy does) while mail is queued. With TACENTA_DATABASE_URL set, the
// server and gateway keep accounts in that PostgreSQL (build them with
// --features postgres).
//
// Driver commands default to the build outputs below; override any with
// TACENTA_DRIVER_<HEAD>="command args".
import { isDeepStrictEqual } from "node:util";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createServer, connect as tcpConnect } from "node:net";
import path from "node:path";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { FaultProxy } from "./faults.mjs";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const heads = arg("heads", "rust,typescript,swift,kotlin").split(",");
const restart = process.argv.includes("--restart") || process.argv.includes("--kill");
// --kill: also kill the server without warning (SIGKILL) while mail is
// queued, as an out-of-memory kill or a host crash would. The server is
// expected to lose nothing it accepted.
const kill = process.argv.includes("--kill");
// --app-crash: the receiving app is handed a message and its process dies
// before the app has saved anything; restored from its last saved state, it
// must be handed the message again.
const appCrash = process.argv.includes("--app-crash");
// --quick: only the first five scenarios (no faults, no load, no parallel stage).
const quick = process.argv.includes("--quick");
// --sweep: cut each of the four targets at every offset in sweepOffsets
// rather than at 40 and 400 bytes (slow: for a nightly run).
const sweep = process.argv.includes("--sweep");
/** Where to cut a stream that one message's round trip moves `size` bytes on. */
const cutPoints = (size) => sweep
  ? [...new Set(Array.from({ length: 64 }, (_, i) => Math.floor((i * size) / 64)))]
  : [Math.floor(size / 5), Math.floor((size * 7) / 10)];
/** Sends that reported failure and were sent again, for the report. */
const retries = [];

const defaults = {
  rust: [path.join(repo, "target/debug/examples/harness_driver")],
  typescript: [process.execPath, path.join(repo, "harness/drivers/typescript.mjs")],
  swift: [path.join(repo, "bindings/swift/.build/debug/harness-driver")],
  kotlin: [path.join(repo, "bindings/android/conformance/build/install/tacenta-conformance/bin/tacenta-conformance"), "driver"],
};
const commandFor = (head) => {
  const o = process.env[`TACENTA_DRIVER_${head.toUpperCase()}`];
  return o ? o.split(" ") : defaults[head];
};

const started = Date.now();
const log = (line) => console.log(`${String(Date.now() - started).padStart(7)}ms  ${line}`);

// --- the local server ------------------------------------------------------

const freePort = () => new Promise((resolve) => {
  const srv = createServer();
  srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
});
const portUp = (port) => new Promise((r) => {
  const c = tcpConnect({ host: "127.0.0.1", port }, () => { c.end(); r(true); });
  c.on("error", () => r(false));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const children = [];
const stopAll = () => { for (const c of children) c.kill("SIGKILL"); };
process.on("exit", stopAll);
process.on("SIGINT", () => process.exit(130));

// --server-bin runs another build of the server (an older release, for
// version skew); the gateway and the drivers stay this tree's.
const serverBin = arg("server-bin", null);
const bin = (n) => (n === "tacenta-server" && serverBin) ? path.resolve(serverBin) : path.join(repo, "target", "debug", n);
const waitPorts = async (ports) => {
  for (const p of ports) {
    for (let i = 0; !(await portUp(p)); i++) { if (i > 600) throw new Error(`port ${p} did not come up`); await sleep(100); }
  }
};
const server = { env: null, proc: null };
/**
 * Two sides, each a gateway with its own fault proxies in front of the one
 * server: a pair's first client (the receiver, `x`) connects through side
 * `a` and its peer (`y`) through side `b`, so a fault can be aimed at one of
 * them: the sender's send or acknowledgement, the receiver's delivery or
 * acknowledgement.
 */
const sides = { a: null, b: null, c: null };
function spawnGateway(side) {
  side.proc = spawn(bin("tacenta-gateway"), [], { env: side.env, stdio: ["ignore", "ignore", "inherit"] });
  children.push(side.proc);
}
/** Stop the gateways (SIGTERM) and start them again on the same ports. */
async function restartGateway(only = Object.values(sides)) {
  for (const side of [only].flat()) {
    const exited = new Promise((r) => side.proc.once("exit", r));
    side.proc.kill("SIGTERM");
    await exited;
    spawnGateway(side);
    await waitPorts([side.port]);
  }
}
/** Every fault proxy on both sides. */
const allProxies = () => Object.values(sides).flatMap((side) => Object.values(side.proxies));
function spawnServer() {
  server.proc = spawn(bin("tacenta-server"), [], { env: server.env, stdio: ["ignore", "ignore", "inherit"] });
  children.push(server.proc);
}
/** Stop the server as a deploy does (SIGTERM, so it writes its state), or
 *  without warning (SIGKILL), then start it again on the same ports. */
async function restartServer(signal = "SIGTERM") {
  const exited = new Promise((r) => server.proc.once("exit", r));
  server.proc.kill(signal);
  await exited;
  spawnServer();
  await waitPorts(server.ports);
}

async function startServer() {
  const ports = {
    TACENTA_DIRECTORY_PORT: String(await freePort()),
    TACENTA_RELAY_PORT: String(await freePort()),
    TACENTA_ACCOUNTS_PORT: String(await freePort()),
    TACENTA_PROVISIONING_PORT: String(await freePort()),
  };
  const db = process.env.TACENTA_DATABASE_URL;
  server.env = { ...process.env, ...ports, TACENTA_BIND: "127.0.0.1" };
  if (restart) server.env.TACENTA_DATA_DIR = mkdtempSync(path.join(tmpdir(), "tacenta-harness-"));
  server.ports = Object.values(ports).map(Number);
  spawnServer();
  // Each side: every service behind a fault proxy; its gateway names the
  // proxies in its service document and dials them for the WebSocket
  // carriage too.
  // Side c: a gateway with a tiny directory-upgrade limit, for the
  // refusals stage (every head must report its refusal as rateLimited).
  for (const name of ["a", "b", "c"]) {
    const side = { proxies: {}, port: await freePort() };
    const proxied = {};
    for (const [service, port] of Object.entries(ports)) {
      const proxy = await FaultProxy.start(Number(port));
      side.proxies[service.replace(/^TACENTA_|_PORT$/g, "").toLowerCase()] = proxy;
      proxied[service] = String(proxy.port);
    }
    side.env = { ...process.env, ...proxied, GATEWAY_BIND: `127.0.0.1:${side.port}` };
    if (db) side.env.DATABASE_URL = db;
    // Every driver dials from loopback, one address for the gateway's
    // per-address limit: a and b allow far more than a sweep makes, c three.
    side.env.GATEWAY_DIRECTORY_UPGRADES_PER_HOUR = name === "c" ? "3" : "1000000";
    side.server = `127.0.0.1:${side.port}`;
    spawnGateway(side);
    sides[name] = side;
  }
  const first = sides.a.server;
  await waitPorts([sides.a.port, sides.b.port, sides.c.port, ...server.ports]);
  const { signUpTenant } = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
  for (let i = 0; ; i++) {
    try { return { server: first, apiKey: await signUpTenant(first, "mesh", "admin@mesh.example", "correct horse") }; }
    catch (e) { if (i > 20) throw e; await sleep(500); }
  }
}

// --- drivers ---------------------------------------------------------------

class Driver {
  constructor(head) { this.head = head; this.start(); }
  start() {
    const [cmd, ...args] = commandFor(this.head);
    this.proc = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    children.push(this.proc);
    this.waiting = [];
    this.stderr = "";
    this.proc.stderr.on("data", (d) => { this.stderr = (this.stderr + d).slice(-4000); });
    createInterface({ input: this.proc.stdout }).on("line", (line) => {
      const w = this.waiting.shift();
      if (w) w.resolve(line);
    });
    this.proc.on("exit", (code, signal) => {
      for (const w of this.waiting.splice(0)) w.reject(new Error(`${this.head} driver exited (${code ?? signal}): ${this.stderr.trim().slice(-3000)}`));
    });
    this.proc.on("error", (e) => {
      for (const w of this.waiting.splice(0)) w.reject(new Error(`${this.head} driver did not start: ${e.message}`));
    });
  }
  /** Kill the process outright, as a crash would, and start a fresh one. */
  async crash() {
    this.proc.kill("SIGKILL");
    await new Promise((r) => this.proc.exitCode !== null || this.proc.signalCode !== null ? r() : this.proc.once("exit", r));
    this.start();
  }
  async call(op, fields = {}, timeoutMs = 60_000) {
    const line = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${this.head} ${op} timed out`)), timeoutMs);
      this.waiting.push({ resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } });
      this.proc.stdin.write(JSON.stringify({ op, ...fields }) + "\n");
    });
    const reply = JSON.parse(line);
    if (!reply.ok) throw Object.assign(new Error(`${this.head} ${op}: ${reply.kind}: ${reply.message}`), { kind: reply.kind });
    return reply;
  }
}

// --- scenarios -------------------------------------------------------------

class Mismatch extends Error {}
const expect = (ok, message) => { if (!ok) throw new Mismatch(message); };
const tag = () => Math.random().toString(16).slice(2, 10);

/**
 * The ids each client has stored, as an app that stores by id keeps them
 * (decision 0153): the last message handed over before a client stopped
 * comes again to the next sign-in with the same id, and is skipped as
 * stored. A copy whose text differs from what that id carried is a fault.
 */
const stored = new Map();
const storedBy = (d, id) => {
  const key = `${d.head}/${id}`;
  if (!stored.has(key)) stored.set(key, new Map());
  return stored.get(key);
};

/**
 * The delivered notices each client was given (decision 0166), kept by
 * `nextItem`, which skips them so the steps about messages need not.
 */
const notices = new Map();
const noticesOf = (d, id) => {
  const key = `${d.head}/${id}`;
  if (!notices.has(key)) notices.set(key, []);
  return notices.get(key);
};

/** One item other than a delivered notice, or null after `timeoutMs`. */
const nextItem = async (d, id, timeoutMs) => {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const item = (await d.call("next", { id, timeoutMs: Math.max(1, until - Date.now()) })).item;
    if (item?.kind !== "delivered") return item;
    noticesOf(d, id).push(item);
    if (Date.now() >= until) return null;
  }
};

/** Receive until `texts` have arrived (from `from`), failing on anything else. */
async function expectTexts(driver, id, from, texts, what) {
  const seen = storedBy(driver, id);
  const got = [];
  const deadline = Date.now() + Number(process.env.HARNESS_WAIT_MS ?? 30_000) + texts.length * 100;
  while (got.length < texts.length && Date.now() < deadline) {
    const item = await nextItem(driver, id, 2_000);
    if (!item) continue;
    expect(item.kind === "message", `${what}: ${JSON.stringify(item)} where a message was expected`);
    expect(item.from === from, `${what}: a message from ${item.from}, expected ${from}`);
    if (seen.has(item.id)) {
      expect(seen.get(item.id) === item.text, `${what}: id ${item.id} came again with other text`);
      continue;
    }
    seen.set(item.id, item.text);
    got.push(item.text);
  }
  const brief = (list) => JSON.stringify(list.length > 12 ? [...list.slice(0, 5), `... ${list.length} in all ...`, ...list.slice(-3)] : list).replace(/"([^"]{60})[^"]{20,}"/g, '"$1..."');
  if (JSON.stringify(got) !== JSON.stringify(texts)) {
    const i = got.findIndex((t, k) => t !== texts[k]);
    throw new Mismatch(`${what}: got ${got.length} ${brief(got)}, expected ${texts.length} ${brief(texts)}; first difference at ${i < 0 ? got.length : i}`);
  }
  // Nothing more: exactly once.
  await nothingMore(driver, id, what, 500);
}

/**
 * Nothing new arrives for a while: no message not already stored, and no
 * report of a loss (a redelivered copy is not a loss).
 */
async function nothingMore(d, id, what, timeoutMs = 3_000) {
  const seen = storedBy(d, id);
  const until = Date.now() + timeoutMs;
  for (;;) {
    const item = await nextItem(d, id, Math.max(100, until - Date.now()));
    if (!item) return;
    if (item.kind === "message" && seen.get(item.id) === item.text) continue;
    throw new Mismatch(`${what}: then ${JSON.stringify(item)}`);
  }
}

const PASSWORD = "correct horse battery staple";

async function pair(x, y) {
  await x.call("connect", connOf("a"));
  await y.call("connect", connOf("b"));
  const a = `a-${tag()}`, b = `b-${tag()}`;
  const ax = `${a}@${x.head}`, by = `${b}@${y.head}`;
  // The receiver keeps its state: the head's file sink and a test store.
  const dir = mkdtempSync(path.join(tmpdir(), "tacenta-keep-"));
  const keep = { path: path.join(dir, "state"), store: path.join(dir, "store") };
  const signInX = async () => (await x.call("signIn", { id: ax, user: a, password: PASSWORD, keep })).address;
  const crashX = async () => { await x.crash(); await x.call("connect", connOf("a")); };
  await x.call("signUp", { user: a, password: PASSWORD });
  await y.call("signUp", { user: b, password: PASSWORD });
  const aAddr = await signInX();
  const bAddr = (await y.call("signIn", { id: by, user: b, password: PASSWORD })).address;
  const steps = [];
  const step = async (name, f) => {
    try { await f(); } catch (e) { e.message = `[${name}] ${e.message}`; throw e; }
    steps.push(name);
  };
  // The ids the first step's sends returned (decision 0166).
  const sentThere = [], sentBack = [];
  try {

  await step("first contact, five each way, in order", async () => {
    const toB = (await x.call("find", { id: ax, user: b })).address;
    expect(toB === bAddr, `find gave ${toB}, expected ${bAddr}`);
    expect((await x.call("find", { id: ax, user: `nobody-${tag()}` })).address === null, "find of a stranger was not null");
    const there = [1, 2, 3, 4, 5].map((i) => `${x.head}->${y.head} ${i}`);
    for (const t of there) sentThere.push((await x.call("send", { id: ax, to: bAddr, text: t })).sent);
    await expectTexts(y, by, aAddr, there, `${y.head} receiving`);
    const back = [1, 2, 3, 4, 5].map((i) => `${y.head}->${x.head} ${i}`);
    for (const t of back) sentBack.push((await y.call("send", { id: by, to: aAddr, text: t })).sent);
    await expectTexts(x, ax, bAddr, back, `${x.head} receiving`);
  });

  await step("content: every kind arrives as sent; one that breaks a rule is refused", async () => {
    // Absent optional fields are null in the protocol, both ways.
    const sent = [
      { kind: "location", latitude: 51.5007292, longitude: -0.1246254, accuracyMeters: 12, label: "Westminster" },
      { kind: "location", latitude: -90, longitude: 180, accuracyMeters: null, label: null },
      { kind: "paymentRequest", amount: 1250, currency: "EUR", memo: "dinner", reference: "inv-42" },
      { kind: "paymentRequest", amount: Number.MAX_SAFE_INTEGER, currency: "JPY", memo: null, reference: null },
      { kind: "custom", name: "com.example.poll", data: "0001ff" },
      { kind: "text", text: "after the others" },
    ];
    // Values every head's types can hold, so each is the SDK's refusal.
    const refused = [
      { kind: "location", latitude: 91, longitude: 0, accuracyMeters: null, label: null },
      { kind: "location", latitude: 0, longitude: -180.5, accuracyMeters: null, label: null },
      { kind: "location", latitude: 0, longitude: 0, accuracyMeters: null, label: "x".repeat(257) },
      { kind: "paymentRequest", amount: 0, currency: "USD", memo: null, reference: null },
      { kind: "paymentRequest", amount: 1, currency: "usd", memo: null, reference: null },
      { kind: "paymentRequest", amount: 1, currency: "USD", memo: "m".repeat(1025), reference: null },
      { kind: "custom", name: "Not Valid", data: "" },
      { kind: "custom", name: "x".repeat(65), data: "" },
      { kind: "unsupported" },
    ];
    for (const content of refused) {
      let kind = "accepted";
      try { await x.call("send", { id: ax, to: bAddr, content }); } catch (e) { kind = e.kind ?? "untyped"; }
      expect(kind === "invalidArgument", `${x.head} refused ${JSON.stringify(content).slice(0, 80)} as ${kind}`);
    }
    for (const content of sent) await x.call("send", { id: ax, to: bAddr, content });
    const seen = storedBy(y, by);
    const got = [];
    const deadline = Date.now() + 30_000;
    while (got.length < sent.length && Date.now() < deadline) {
      const item = await nextItem(y, by, 2_000);
      if (!item) continue;
      expect(item.kind === "message", `${y.head}: ${JSON.stringify(item)} where content was expected`);
      if (seen.has(item.id)) continue;
      seen.set(item.id, item.text);
      got.push(item.content);
    }
    // Key order is the head's own (Swift's dictionaries keep none).
    expect(isDeepStrictEqual(got, sent),
      `${y.head} received ${JSON.stringify(got)}, expected ${JSON.stringify(sent)}`);
  });

  await step("delivery confirmed: each sender's outbox empties", async () => {
    // Every message is framed (decision 0156): each side's next receives
    // send its receipts and take the other's.
    const count = async (d, id) => (await d.call("awaitingReceipt", { id })).count;
    const until = Date.now() + 30_000;
    let waiting;
    for (;;) {
      await nothingMore(x, ax, `${x.head} while confirming`, 500);
      await nothingMore(y, by, `${y.head} while confirming`, 500);
      waiting = [await count(x, ax), await count(y, by)];
      if (waiting.every((n) => n === 0) || Date.now() > until) break;
    }
    expect(waiting.every((n) => n === 0), `still unconfirmed: ${x.head} ${waiting[0]}, ${y.head} ${waiting[1]}`);
    // Each send returned an id, and its receipt came back as a delivered
    // notice naming it and the recipient (decision 0166).
    for (const [d, id, to, sent] of [[x, ax, bAddr, sentThere], [y, by, aAddr, sentBack]]) {
      expect(sent.length === 5 && sent.every((s) => /^[0-9a-f]{32}$/.test(s)) && new Set(sent).size === 5,
        `${d.head} send ids: ${JSON.stringify(sent)}`);
      const given = noticesOf(d, id);
      expect(given.every((n) => n.to === to), `${d.head} notices name ${JSON.stringify(given.map((n) => n.to))}`);
      const ids = new Set(given.map((n) => n.id));
      const missing = sent.filter((s) => !ids.has(s));
      expect(missing.length === 0, `${d.head} was not told of ${missing.length} delivered: ${JSON.stringify(missing)}`);
    }
  });

  await step("resume from kept state", async () => {
    await x.call("shutdown", { id: ax });
    expect((await signInX()) === aAddr, "a new address after resuming");
    const texts = ["after resume 1", "after resume 2"];
    for (const t of texts) await y.call("send", { id: by, to: aAddr, text: t });
    await expectTexts(x, ax, bAddr, texts, `resumed ${x.head}`);
    await x.call("send", { id: ax, to: bAddr, text: "resumed reply" });
    await expectTexts(y, by, aAddr, ["resumed reply"], `${y.head} from resumed`);
  });

  await step("offline: queued while the receiver is away", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["queued 1", "queued 2", "queued 3"];
    for (const t of texts) await y.call("send", { id: by, to: aAddr, text: t });
    await signInX();
    await expectTexts(x, ax, bAddr, texts, `${x.head} back online`);
  });

  await step("crash: the receiver's process is killed and restored", async () => {
    const texts = ["while down 1", "while down 2"];
    await crashX();
    for (const t of texts) await y.call("send", { id: by, to: aAddr, text: t });
    await signInX();
    await expectTexts(x, ax, bAddr, texts, `${x.head} after a crash`);
  });

  /** Receive once, until something arrives: an app handed a message. */
  const handedOnce = async (d, id) => {
    const until = Date.now() + 30_000;
    for (;;) {
      const item = await nextItem(d, id, 2_000);
      if (item || Date.now() > until) return item;
    }
  };

  if (appCrash) await step("app crash: handed a message, died before asking again, restored", async () => {
    const text = `handed then lost? ${tag()}`;
    await y.call("send", { id: by, to: aAddr, text });
    // Handed over once, and nothing more: the app dies before it asks
    // again (asking again is what says it has stored it).
    const handed = await handedOnce(x, ax);
    expect(handed?.kind === "message" && handed.text === text, `${x.head} was handed ${JSON.stringify(handed)}`);
    await crashX();
    await signInX();
    const again = await handedOnce(x, ax);
    expect(again?.kind === "message" && again.text === text && again.id === handed.id,
      `${x.head} restored was handed ${JSON.stringify(again)}, expected ${JSON.stringify(handed)}`);
    storedBy(x, ax).set(again.id, again.text);
    await nothingMore(x, ax, `${x.head} restored after the app crashed`);
  });

  if (appCrash) await step("app crash: asked again after being handed it, then died: not handed again", async () => {
    const text = `stored then crashed ${tag()}`;
    await y.call("send", { id: by, to: aAddr, text });
    const handed = await handedOnce(x, ax);
    expect(handed?.kind === "message" && handed.text === text, `${x.head} was handed ${JSON.stringify(handed)}`);
    storedBy(x, ax).set(handed.id, handed.text);
    // Asking again says it is stored: the client saves past it.
    expect((await nextItem(x, ax, 1_000)) === null, `${x.head} was handed more`);
    await crashX();
    await signInX();
    const again = await nextItem(x, ax, 3_000);
    expect(again === null, `${x.head} restored was handed ${JSON.stringify(again)} again`);
    const after = `after the stored crash ${tag()}`;
    await y.call("send", { id: by, to: aAddr, text: after });
    await expectTexts(x, ax, bAddr, [after], `${x.head} after the stored crash`);
  });

  if (appCrash) await step("app crash: a send saves while a message is held, the app dies, it comes back once", async () => {
    // A send saves the state before it goes out, while the message the app
    // was handed is not yet confirmed: the save carries it, and the
    // restored client hands it over again, same id.
    const text = `handed before a send ${tag()}`;
    await y.call("send", { id: by, to: aAddr, text });
    const handed = await handedOnce(x, ax);
    expect(handed?.kind === "message" && handed.text === text, `${x.head} was handed ${JSON.stringify(handed)}`);
    expect(typeof handed.id === "string" && handed.id.length === 32, `${x.head} gave message id ${handed.id}`);
    const reply = `sent while holding it ${tag()}`;
    await x.call("send", { id: ax, to: bAddr, text: reply });
    await crashX();
    await signInX();
    const again = await handedOnce(x, ax);
    expect(again?.kind === "message" && again.text === text && again.id === handed.id,
      `${x.head} restored was handed ${JSON.stringify(again)}, expected ${JSON.stringify(handed)}`);
    storedBy(x, ax).set(again.id, again.text);
    await expectTexts(y, by, aAddr, [reply], `${y.head} from the send that saved`);
    await nothingMore(x, ax, `${x.head} after confirming it`);
  });

  await step("an older copy of the state: caught, the loss reported once, the conversation heals", async () => {
    const older = readFileSync(keep.path);
    await x.call("send", { id: ax, to: bAddr, text: "moves past the older copy" });
    await expectTexts(y, by, aAddr, ["moves past the older copy"], `${y.head} before the older copy`);
    await x.call("shutdown", { id: ax });
    writeFileSync(keep.path, older);
    expect((await signInX()) === aAddr, "a new address after the older copy");
    expect(!readFileSync(keep.path).equals(older), `${x.head} kept the older copy`);
    // The peer still holds its session and sends into it: this device can
    // no longer read it, and must say so once rather than drop it in
    // silence, however many arrive.
    const lost = [`lost 1 ${tag()}`, `lost 2 ${tag()}`];
    for (const t of lost) await y.call("send", { id: by, to: aAddr, text: t });
    // First the reset, before anything that arrived after it.
    const reset = await handedOnce(x, ax);
    expect(reset?.kind === "sessionsReset", `${x.head} after the older copy took ${JSON.stringify(reset)} first`);
    const notice = await handedOnce(x, ax);
    expect(notice?.kind === "unreadable" && notice.from === bAddr, `${x.head} after the older copy took ${JSON.stringify(notice)}`);
    // One message from this device starts a new session; the peer's next
    // message then arrives, with no second report.
    await x.call("send", { id: ax, to: bAddr, text: "starting again" });
    await expectTexts(y, by, aAddr, ["starting again"], `${y.head} after the older copy`);
    await y.call("send", { id: by, to: aAddr, text: "healed" });
    await expectTexts(x, ax, bAddr, ["healed"], `${x.head} after starting again`);
  });

  await step("the server says the state is older and cannot prove it: nothing changes", async () => {
    // Decision 0163: an older verdict without this device's own signed
    // record is ignored. The receiver signs in again from its kept state
    // while the directory lies; it keeps its sessions and shows nothing.
    const directory = sides.a.proxies.directory;
    await x.call("shutdown", { id: ax });
    const before = directory.lies;
    directory.lieOlder();
    try {
      expect((await signInX()) === aAddr, "a new address after the server's claim");
    } finally {
      directory.stopLying();
    }
    expect(directory.lies > before, `${x.head} did not ask the directory to witness`);
    const text = `after the claim ${tag()}`;
    await y.call("send", { id: by, to: aAddr, text });
    await expectTexts(x, ax, bAddr, [text], `${x.head} after the server's claim`);
    const back = `still here ${tag()}`;
    await x.call("send", { id: ax, to: bAddr, text: back });
    await expectTexts(y, by, aAddr, [back], `${y.head} from the device the server lied to`);
  });

  if (!quick) {
    const recvRelay = sides.a.proxies.relay, sendRelay = sides.b.proxies.relay;
    // A send that reports failure is sent again, as an app would: the
    // message must then still arrive exactly once.
    const sendRetrying = async (d, id, to, text) => {
      for (let attempt = 1; ; attempt++) {
        try { return await d.call("send", { id, to, text }); }
        catch (e) { if (attempt >= 3) throw e; retries.push(`${d.head} "${text}": ${e.kind}`); await sleep(500); }
      }
    };
    const roundTrip = async (label, n = 3) => {
      const there = Array.from({ length: n }, (_, i) => `${label} ${i + 1}`);
      for (const t of there) await sendRetrying(y, by, aAddr, t);
      await expectTexts(x, ax, bAddr, there, `${x.head} (${label})`);
      await sendRetrying(x, ax, bAddr, `${label} back`);
      await expectTexts(y, by, aAddr, [`${label} back`], `${y.head} (${label})`);
    };
    await step("fault: every relay connection cut while idle", async () => {
      const n = recvRelay.cutAll() + sendRelay.cutAll();
      expect(n > 0, "no relay connection was open to cut");
      await roundTrip("after a cut");
    });

    const targets = [
      ["the sender's send", sendRelay, "up"],
      ["the sender's acknowledgement from the relay", sendRelay, "down"],
      ["the receiver's delivery", recvRelay, "down"],
      ["the receiver's acknowledgement to the relay", recvRelay, "up"],
    ];
    // Calibrate: what one message's round trip moves on each stream.
    const before = targets.map(([, proxy, direction]) => proxy.bytes[direction]);
    await roundTrip("calibrating", 1);
    const sizes = targets.map(([, proxy, direction], i) => proxy.bytes[direction] - before[i]);
    for (const [k, [what, proxy, direction]] of targets.entries()) {
      expect(sizes[k] > 0, `no traffic on ${what} to aim at`);
      for (const after of cutPoints(sizes[k])) {
        await step(`fault: ${what} cut after ${after} of ${sizes[k]} bytes`, async () => {
          proxy.arm(direction, after);
          const before = proxy.cuts;
          try { await roundTrip(`cut ${what} ${after}/${sizes[k]}`, sweep ? 1 : 3); } finally { proxy.disarm(); }
          expect(proxy.cuts > before, "the armed cut never fired: no traffic reached it");
        });
      }
    }

    await step("fault: the relay stalls for four seconds while mail is sent", async () => {
      sendRelay.stall(4_000);
      recvRelay.stall(4_000);
      await roundTrip("through a stall");
    });

    await step("fault: 30 ms latency with up to 40 ms jitter on every service", async () => {
      for (const p of allProxies()) p.latency(30, 40);
      try { await roundTrip("slow link", 10); } finally { for (const p of allProxies()) p.clear(); }
    });

    await step("load: both sides send 20 at once", async () => {
      const mine = Array.from({ length: 20 }, (_, i) => `${x.head} at once ${i + 1}`);
      const theirs = Array.from({ length: 20 }, (_, i) => `${y.head} at once ${i + 1}`);
      await Promise.all([
        (async () => { for (const t of mine) await x.call("send", { id: ax, to: bAddr, text: t }); })(),
        (async () => { for (const t of theirs) await y.call("send", { id: by, to: aAddr, text: t }); })(),
      ]);
      await expectTexts(y, by, aAddr, mine, `${y.head} (at once)`);
      await expectTexts(x, ax, bAddr, theirs, `${x.head} (at once)`);
    });

    await step("load: a burst of 300", async () => {
      const burst = Array.from({ length: 300 }, (_, i) => `burst ${i + 1}`);
      for (const t of burst) await y.call("send", { id: by, to: aAddr, text: t });
      await expectTexts(x, ax, bAddr, burst, `${x.head} (burst)`);
    });

    await step("load: a message just under the size limit, each way", async () => {
      // MAX_MESSAGE_BYTES is 1 MiB less 1024; stay a little under it.
      const big = (tag) => `${tag}:` + "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28_000);
      await y.call("send", { id: by, to: aAddr, text: big("there") }, 120_000);
      await expectTexts(x, ax, bAddr, [big("there")], `${x.head} (large)`);
      await x.call("send", { id: ax, to: bAddr, text: big("back") }, 120_000);
      await expectTexts(y, by, aAddr, [big("back")], `${y.head} (large)`);
    });
  }

  if (restart) await step("server restart: mail queued across it arrives once, in order", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["before restart 1", "before restart 2", "before restart 3"];
    for (const t of texts) await y.call("send", { id: by, to: aAddr, text: t });
    await restartServer();
    await signInX();
    await expectTexts(x, ax, bAddr, texts, `${x.head} after the restart`);
    // The peer stayed signed in through the restart: both directions still work.
    await y.call("send", { id: by, to: aAddr, text: "after restart" });
    await expectTexts(x, ax, bAddr, ["after restart"], `${x.head} from a peer that lived through the restart`);
    await x.call("send", { id: ax, to: bAddr, text: "after restart, back" });
    await expectTexts(y, by, aAddr, ["after restart, back"], `${y.head} through the restart`);
  });
  if (kill) await step("server killed without warning: mail it accepted is not lost", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["before the kill 1", "before the kill 2", "before the kill 3"];
    // Each send returned: the relay has accepted the message.
    for (const t of texts) await y.call("send", { id: by, to: aAddr, text: t });
    await restartServer("SIGKILL");
    await signInX();
    await expectTexts(x, ax, bAddr, texts, `${x.head} after the server was killed`);
    await y.call("send", { id: by, to: aAddr, text: "after the kill" });
    await expectTexts(x, ax, bAddr, ["after the kill"], `${x.head} from a peer that lived through the kill`);
  });
  } finally {
    // Stop the receiver before its state and store go: a client still
    // running would save into a directory that is gone.
    await x.call("shutdown", { id: ax }).catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
  return steps;
}

// --- run -------------------------------------------------------------------

const { server: serverName, apiKey } = await startServer();
log(`server up at ${serverName}; heads ${heads.join(", ")}${restart ? "; restart scenario on" : ""}${process.env.TACENTA_DATABASE_URL ? "; accounts on PostgreSQL" : ""}`);
const connOf = (side) => ({ apiKey, server: sides[side].server });
const conn = connOf("a");
const drivers = {};
for (const h of heads) {
  drivers[h] = new Driver(h);
  await drivers[h].call("connect", conn);
  log(`${h} driver connected`);
}
const results = [];
for (const x of heads) {
  for (const y of heads) {
    // A driver crashing in a pair must not take the other side's clients
    // with it when both are the same head: give the receiver its own driver.
    // Every head takes the document's WebSocket carriage (decision 0157),
    // so each pair starts on a freshly restarted gateway: clients are
    // checked against one that has been restarted.
    await restartGateway();
    const sender = x === y ? new Driver(y) : drivers[y];
    if (x === y) await sender.call("connect", conn);
    try {
      const steps = await pair(drivers[x], sender);
      for (const s of steps) log(`${x} -> ${y}: ${s}`);
      results.push({ x, y, ok: true });
    } catch (e) {
      log(`${x} -> ${y}: FAIL ${e.message}`);
      results.push({ x, y, ok: false, error: e.message });
      // Start the drivers afresh so one failure does not cascade.
      for (const d of new Set([drivers[x], sender])) { await d.crash(); await d.call("connect", conn); }
    }
    if (x === y) sender.proc.kill();
  }
}

// Tenants are closed: a user in a second tenant ("rival") is unreachable
// from every head in this one. Looking up its username finds nobody (it
// exists only there), and a send to its address, typed out directly as an
// app could, is refused as notFound; nothing reaches it.
let tenantsOk = true;
if (!quick) {
  const { signUpTenant } = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
  const rivalKey = await signUpTenant(serverName, `rival${tag()}`, `admin@rival${tag()}.example`, "correct horse");
  const rival = new Driver(heads[0]);
  const target = `target-${tag()}`;
  let rivalAddr;
  try {
    await rival.call("connect", { apiKey: rivalKey, server: serverName });
    await rival.call("signUp", { user: target, password: PASSWORD });
    rivalAddr = (await rival.call("signIn", { id: "t", user: target, password: PASSWORD })).address;
    for (const h of heads) {
      const d = new Driver(h);
      try {
        const me = `t-${h}-${tag()}`;
        await d.call("connect", connOf("a"));
        await d.call("signUp", { user: me, password: PASSWORD });
        await d.call("signIn", { id: "m", user: me, password: PASSWORD });
        const found = (await d.call("find", { id: "m", user: target })).address;
        let kind = null;
        try { await d.call("send", { id: "m", to: rivalAddr, text: "across tenants" }); }
        catch (e) { kind = e.kind ?? "untyped"; }
        if (found !== null || kind !== "notFound") {
          tenantsOk = false;
          log(`tenants ${h}: FAIL find gave ${found}, send to ${rivalAddr} gave ${kind ?? "success"}`);
        } else log(`tenants ${h}: the other tenant's user is not found and a send to it is refused as notFound`);
      } finally { d.proc.kill(); }
    }
    const got = await nextItem(rival, "t", 2000);
    if (got) { tenantsOk = false; log(`tenants: FAIL the other tenant's user received ${JSON.stringify(got)}`); }
  } finally { rival.proc.kill(); }
}

// Refusals: each head signs in through gateway c (three directory
// upgrades an hour) until it is refused, and must say so as rateLimited,
// not as a network error.
let refusalsOk = true;
if (!quick) {
  for (const h of heads) {
    await restartGateway(sides.c);
    const d = new Driver(h);
    try {
      await d.call("connect", { apiKey, server: sides.c.server });
      let kind = null;
      // A new user each time: a second identity on one account would be
      // refused as identityMismatch before the limit is reached.
      for (let i = 0; i < 8 && !kind; i++) {
        const user = `limited-${h}-${i}-${tag()}`;
        try {
          await d.call("signUp", { user, password: PASSWORD });
          await d.call("signIn", { id: `l${i}`, user, password: PASSWORD });
        } catch (e) { kind = e.kind ?? "untyped"; }
      }
      if (kind !== "rateLimited") { refusalsOk = false; log(`refusals ${h}: FAIL refused as ${kind ?? "nothing (never refused)"}`); }
      else log(`refusals ${h}: the gateway's limit is reported as rateLimited`);
    } finally { d.proc.kill(); }
  }
}

// Every ordered pair at once, each on fresh drivers: one server under the
// matrix's whole load, with first contact and a burst per pair.
let parallelOk = true;
if (!quick) {
  // A fresh gateway first, so the parallel stage connects through a
  // gateway that has been restarted.
  await restartGateway();
  log("gateway restarted for the parallel stage");
  const runs = [];
  for (const x of heads) for (const y of heads) runs.push((async () => {
    const dx = new Driver(x), dy = new Driver(y);
    try {
      await dx.call("connect", connOf("a")); await dy.call("connect", connOf("b"));
      const a = `pa-${tag()}`, b = `pb-${tag()}`;
      await dx.call("signUp", { user: a, password: PASSWORD }); await dy.call("signUp", { user: b, password: PASSWORD });
      const aAddr = (await dx.call("signIn", { id: "a", user: a, password: PASSWORD })).address;
      const bAddr = (await dy.call("signIn", { id: "b", user: b, password: PASSWORD })).address;
      const there = Array.from({ length: 50 }, (_, i) => `parallel ${i + 1}`);
      const back = Array.from({ length: 50 }, (_, i) => `parallel back ${i + 1}`);
      await Promise.all([
        (async () => { for (const t of there) await dx.call("send", { id: "a", to: bAddr, text: t }); })(),
        (async () => { for (const t of back) await dy.call("send", { id: "b", to: aAddr, text: t }); })(),
      ]);
      await expectTexts(dy, "b", aAddr, there, `${y.head} (parallel, from ${x})`);
      await expectTexts(dx, "a", bAddr, back, `${x.head} (parallel, from ${y})`);
      return { x, y, ok: true };
    } catch (e) {
      return { x, y, ok: false, error: e.message };
    } finally {
      dx.proc.kill(); dy.proc.kill();
    }
  })());
  for (const r of await Promise.all(runs)) {
    if (!r.ok) { parallelOk = false; log(`parallel ${r.x} -> ${r.y}: FAIL ${r.error}`); }
  }
  log(`parallel stage: ${runs.length} pairs at once, ${parallelOk ? "all passed" : "FAILED"}`);
}

console.log("\npeer ->      " + heads.map((h) => h.padEnd(11)).join(""));
for (const x of heads) {
  console.log(`${x.padEnd(11)} ` + heads.map((y) => (results.find((r) => r.x === x && r.y === y).ok ? "pass" : "FAIL").padEnd(11)).join(""));
}
console.log("(row: the head that sends first and is restored; column: its peer)");
if (retries.length) log(`sends that reported failure and were sent again (${retries.length}): ${retries.slice(0, 20).join("; ")}`);
const failed = results.filter((r) => !r.ok);
const verdict = failed.length === 0 && parallelOk && refusalsOk && tenantsOk;
log(verdict
  ? `PASS ${results.length} pairs${quick ? "" : ", tenants, refusals and the parallel stage"}`
  : `FAIL ${failed.length} of ${results.length} pairs${tenantsOk ? "" : "; the tenants stage failed"}${refusalsOk ? "" : "; the refusals stage failed"}${parallelOk ? "" : "; the parallel stage failed"}`);
stopAll();
process.exit(verdict ? 0 : 1);
