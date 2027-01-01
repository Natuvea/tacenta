// The cross-language delivery harness. Starts tacenta-server and
// tacenta-gateway from target/debug, makes a tenant, starts one driver per
// head (harness/PROTOCOL.md), and runs every scenario for every ordered pair
// of heads: whatever one head sends, the other must receive exactly once and
// in order, through resume from kept state, an older copy of it put back,
// a server that claims the state is older without proof (decision 0163),
// offline delivery and a crashed receiver. Prints one line per step and a matrix; exit status is the verdict.
//
//   node harness/run.mjs [--heads rust,typescript,swift,kotlin] [--restart]
//                        [--carriage websocket|tcp]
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
import { randomBytes } from "node:crypto";
import { FaultProxy } from "./faults.mjs";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
// --carriage: how the clients reach the services. The heads take whatever
// the gateway's service document offers, so for tcp it offers no WebSocket.
// The TypeScript head has no TCP carriage and is left out of that run.
const carriage = arg("carriage", "websocket");
if (!["websocket", "tcp"].includes(carriage)) throw new Error(`--carriage is websocket or tcp, not ${carriage}`);
const heads = arg("heads", carriage === "tcp" ? "rust,swift,kotlin" : "rust,typescript,swift,kotlin").split(",");
if (carriage === "tcp" && heads.includes("typescript")) throw new Error("the TypeScript head has no TCP carriage");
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
/**
 * The heads whose driver has the calls that delete an account (decision 0177).
 * TypeScript is a computer and has none.
 */
const deletesAccounts = ["rust", "swift", "kotlin"];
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
  server.env = { ...process.env, ...ports, TACENTA_BIND: "127.0.0.1", TACENTA_TENANT_SIGNUP: "open" };
  // Every pair signs up its own users in the one tenant, past the default
  // of 200 an hour (decision 0168); the cap has its own tests in the server.
  server.env.TACENTA_USER_SIGNUPS_PER_TENANT_HOUR = "1000000";
  server.env.TACENTA_ACCOUNT_DELETION = "on";
  // Wakes are recorded here, not sent to Apple or Google (increment 16).
  server.pushLog = path.join(mkdtempSync(path.join(tmpdir(), "tacenta-push-")), "wakes.jsonl");
  server.env.TACENTA_PUSH_LOG = server.pushLog;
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
    // Side c keeps its WebSocket: its limit is on the gateway's sockets, and
    // tenants sign up through it with the TypeScript module.
    if (carriage === "tcp" && name !== "c") side.env.GATEWAY_SERVICE_WS = "none";
    if (db) side.env.DATABASE_URL = db;
    side.env.GATEWAY_ACCOUNT_DELETION = "on";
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
    try { return { server: first, apiKey: await signUpTenant(sides.c.server, "mesh", "admin@mesh.example", "correct horse") }; }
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

/**
 * The `sent` items each client was given: what its person wrote on their
 * other device. Set aside by `nextItem` too, every one, so that a step can see
 * one given twice.
 */
const copies = new Map();
const copiesOf = (d, id) => {
  const key = `${d.head}/${id}`;
  if (!copies.has(key)) copies.set(key, []);
  return copies.get(key);
};

/** One item other than a delivered notice or a sent copy, or null after `timeoutMs`. */
const nextItem = async (d, id, timeoutMs) => {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const item = (await d.call("next", { id, timeoutMs: Math.max(1, until - Date.now()) })).item;
    if (item?.kind === "delivered") noticesOf(d, id).push(item);
    else if (item?.kind === "sent") copiesOf(d, id).push(item);
    else return item;
    if (Date.now() >= until) return null;
  }
};

/** Who an address belongs to: `tenant/user/device` without the device. */
const personOf = (address) => address.slice(0, address.lastIndexOf("/"));

/**
 * Increment 14b: sign `user` up as a phone on `d` (no words shown), then
 * back the words up, typed back in full. Its address, its person and the words.
 */
async function phoneUp(d, id, user, scalar, keep) {
  const { address } = await d.call("signUpPhone", { id, user, password: PASSWORD, scalar, keep });
  const { words } = await d.call("backUp", { id, scalar });
  await d.call("confirmBackup", { id, words });
  return { address, person: personOf(address), words };
}

/**
 * Decision 0162: f's phone on `x`, f's computer on `y` added by it, and g's
 * phone on `y`, checked with f's phone before the computer was added. f's two
 * devices keep their state as `keepF` and `keepC` say.
 */
async function phoneComputerFriend(x, y, keepF, keepC) {
  const f = `f-${tag()}`, g = `g-${tag()}`;
  const fx = `${f}@${x.head}`, gy = `${g}@${y.head}`, cy = `${f}-computer@${y.head}`;
  const scalarF = randomBytes(32).toString("hex");
  const { address: fAddr, person: fUser, words: wordsF } = await phoneUp(x, fx, f, scalarF, keepF);
  const gUser = (await phoneUp(y, gy, g, randomBytes(32).toString("hex"))).person;
  const codeF = (await x.call("verifyCode", { id: fx, user: g })).code;
  const codeG = (await y.call("verifyCode", { id: gy, user: f })).code;
  await x.call("check", { id: fx, user: g, code: codeG, met: "inPerson" });
  await y.call("check", { id: gy, user: f, code: codeF, met: "inPerson" });
  const code = (await y.call("signInComputer", { id: cy, user: f, password: PASSWORD, keep: keepC })).code;
  await x.call("addComputer", { id: fx, code });
  let numbers = null, ready = false;
  const until = Date.now() + 60_000;
  while ((numbers === null || !ready) && Date.now() < until) {
    await nextItem(x, fx, 300);
    numbers = (await y.call("linkNumbers", { id: cy })).numbers;
    ready = (await x.call("linkReady", { id: fx })).ready;
  }
  expect(ready && typeof numbers === "string", `${x.head} and ${y.head} never linked (${numbers})`);
  expect((await x.call("confirmLink", { id: fx, numbers, scalar: scalarF })).outcome === "linked", `${x.head} did not link`);
  expect(typeof (await y.call("finishLink", { id: cy })).address === "string", `${y.head}'s computer was not added`);
  return { f, g, fx, gy, cy, fAddr, fUser, gUser, scalarF, wordsF };
}

/** Receive until `texts` have arrived (from the person `from`), failing on anything else. */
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

/**
 * Receive until `d` was given everything in `sent` (`{ id, content }`, in
 * order) as written to `to` on its person's other device. That device sends
 * the copies as it receives, so `other` receives meanwhile.
 */
async function expectCopies(d, id, [other, otherId], to, sent, what) {
  const until = Date.now() + 30_000;
  while (copiesOf(d, id).length < sent.length && Date.now() < until) {
    for (const [h, who] of [[other, otherId], [d, id]]) {
      const item = await nextItem(h, who, 300);
      expect(item === null, `${what}: ${h.head} was handed ${JSON.stringify(item)}`);
    }
  }
  const got = copiesOf(d, id).map((c) => ({ to: c.to, id: c.id, content: c.content }));
  const want = sent.map((s) => ({ to, id: s.id, content: s.content }));
  expect(isDeepStrictEqual(got, want), `${what}: got ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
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
  // An address names a device; people are sent to, and named by every item.
  const aUser = personOf(aAddr), bUser = personOf(bAddr);
  const steps = [];
  const step = async (name, f) => {
    try { await f(); } catch (e) { e.message = `[${name}] ${e.message}`; throw e; }
    steps.push(name);
  };
  // The ids the first step's sends returned (decision 0166).
  const sentThere = [], sentBack = [];
  try {

  await step("first contact, five each way, in order", async () => {
    const toB = (await x.call("find", { id: ax, user: b })).person;
    expect(toB === bUser, `find gave ${toB}, expected ${bUser}`);
    expect((await x.call("find", { id: ax, user: `nobody-${tag()}` })).person === null, "find of a stranger was not null");
    const there = [1, 2, 3, 4, 5].map((i) => `${x.head}->${y.head} ${i}`);
    for (const t of there) sentThere.push((await x.call("send", { id: ax, to: bUser, text: t })).sent);
    await expectTexts(y, by, aUser, there, `${y.head} receiving`);
    const back = [1, 2, 3, 4, 5].map((i) => `${y.head}->${x.head} ${i}`);
    for (const t of back) sentBack.push((await y.call("send", { id: by, to: aUser, text: t })).sent);
    await expectTexts(x, ax, bUser, back, `${x.head} receiving`);
  });

  await step("send takes a person, by name too; a device's address is refused and nothing goes", async () => {
    let refused = "accepted";
    try { await x.call("send", { id: ax, to: bAddr, text: "to a device" }); } catch (e) { refused = e.kind ?? "untyped"; }
    expect(refused === "invalidArgument", `${x.head} sent to a device's address (${refused})`);
    const byName = `${x.head}->${y.head} by name`;
    await x.call("send", { id: ax, to: b, text: byName });
    await expectTexts(y, by, aUser, [byName], `${y.head} sent to by name`);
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
      try { await x.call("send", { id: ax, to: bUser, content }); } catch (e) { kind = e.kind ?? "untyped"; }
      expect(kind === "invalidArgument", `${x.head} refused ${JSON.stringify(content).slice(0, 80)} as ${kind}`);
    }
    for (const content of sent) await x.call("send", { id: ax, to: bUser, content });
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

  await step("phones: words typed back, each checks the other by scanning, then they talk", async () => {
    // Decision 0162, increment 4: two new users whose phones these devices
    // are. Sending needs a check of the recipient once a phone's list is
    // published; the check and the list are kept across a sign-in.
    const c = `c-${tag()}`, d = `d-${tag()}`;
    const cx = `${c}@${x.head}`, dy = `${d}@${y.head}`;
    const scalar = () => randomBytes(32).toString("hex");
    const pdir = mkdtempSync(path.join(tmpdir(), "tacenta-phone-"));
    const keepC = { path: path.join(pdir, "state"), store: path.join(pdir, "store") };
    const refusal = async (f) => { try { await f(); return "accepted"; } catch (e) { return e.kind ?? "untyped"; } };
    const scalarC = scalar();
    // Sign-up shows no words (increment 14b); the backup does.
    const cAddr = (await x.call("signUpPhone", { id: cx, user: c, password: PASSWORD, scalar: scalarC, keep: keepC })).address;
    const cUser = personOf(cAddr);
    const dUser = (await phoneUp(y, dy, d, scalar())).person;
    const wordsC = (await x.call("backUp", { id: cx, scalar: scalarC })).words;
    expect(wordsC.length === 13, `${wordsC.length} words, expected 13`);
    const swapped = [wordsC[1], wordsC[0], ...wordsC.slice(2)];
    const wrong = await refusal(() => x.call("confirmBackup", { id: cx, words: swapped }));
    expect(wrong === "invalidArgument", `${x.head} took words out of order as ${wrong}`);
    // Each word or its first four letters.
    await x.call("confirmBackup", { id: cx, words: wordsC.map((w) => w.slice(0, 4)) });
    const codeC = (await x.call("verifyCode", { id: cx, user: d })).code;
    const codeD = (await y.call("verifyCode", { id: dy, user: c })).code;
    // A code for someone else names who it is for; checking oneself is
    // refused too.
    const wrongPerson = await refusal(() => x.call("check", { id: cx, user: d, code: codeC, met: "inPerson" }));
    expect(wrongPerson === "invalidArgument", `${x.head} took its own code for ${d}'s as ${wrongPerson}`);
    await x.call("verifyCode", { id: cx, user: c });
    const self = await refusal(() => x.call("check", { id: cx, user: c, code: codeC, met: "inPerson" }));
    expect(self === "invalidArgument", `${x.head} checked itself (${self})`);
    await x.call("verifyCode", { id: cx, user: d });
    await x.call("check", { id: cx, user: d, code: codeD, met: "inPerson" });
    // One way only: d has not checked c, so d cannot send to c ...
    const refusedSend = await refusal(() => y.call("send", { id: dy, to: cUser, text: "too early" }));
    expect(refusedSend === "notChecked", `${y.head} sent to someone it had not checked (${refusedSend})`);
    // ... and what c sends d is held off unread until d checks c back, then
    // read from c's resend.
    const early = `${x.head}->${y.head} before ${y.head} checked back`;
    await x.call("send", { id: cx, to: dUser, text: early });
    await nothingMore(y, dy, `${y.head} before checking back`, 3_000);
    await y.call("check", { id: dy, user: c, code: codeC, met: "video" });
    {
      const seen = storedBy(y, dy);
      const until = Date.now() + 60_000;
      let got = null;
      while (!got && Date.now() < until) {
        // c polls, which is when it resends.
        const atC = await nextItem(x, cx, 300);
        expect(atC === null, `${x.head} was handed ${JSON.stringify(atC)}`);
        const atD = await nextItem(y, dy, 300);
        if (atD) got = atD;
      }
      expect(got?.kind === "message" && got.from === cUser && got.text === early,
        `${y.head} after checking back got ${JSON.stringify(got)}, expected the held-off message`);
      seen.set(got.id, got.text);
    }
    // Each keeps how, where (as its person said) and the day.
    const noted = async (h, id, user, by, met) => {
      const { checked } = await h.call("checked", { id });
      const one = checked.length === 1 ? checked[0] : null;
      expect(one?.user?.endsWith(`/${user}`) && one.by === by && one.met === met && /^20\d\d-\d\d-\d\d$/.test(one.on ?? ""),
        `${h.head} listed ${JSON.stringify(checked)}, expected ${user} by ${by}, ${met}`);
    };
    await noted(x, cx, d, "scan", "inPerson");
    await noted(y, dy, c, "scan", "video");
    const there = `${x.head}->${y.head} checked`, back = `${y.head}->${x.head} checked`;
    await x.call("send", { id: cx, to: dUser, text: there });
    await expectTexts(y, dy, cUser, [there], `${y.head} receiving from a checked phone`);
    await y.call("send", { id: dy, to: cUser, text: back });
    await expectTexts(x, cx, dUser, [back], `${x.head} receiving from a checked phone`);
    // Honest phones that hold each other's current lists have nothing to be
    // told; acknowledging an alert that is not waiting changes nothing.
    for (const [h, id] of [[x, cx], [y, dy]]) {
      await h.call("acknowledgeAlert", { id, alert: "1" });
      const { alerts } = await h.call("alerts", { id });
      expect(Array.isArray(alerts) && alerts.length === 0, `${h.head} had alerts ${JSON.stringify(alerts)}`);
    }
    // c publishes a newer list that nobody tells d about; c's next message
    // is still read, with nothing to report. That the list travelled with
    // it (rather than being fetched) is not visible to the heads; the Rust
    // tests (tests/lists_travel.rs) check it.
    await x.call("publishNextList", { id: cx, scalar: scalarC });
    const after = `${x.head}->${y.head} after a list change`;
    await x.call("send", { id: cx, to: dUser, text: after });
    await expectTexts(y, dy, cUser, [after], `${y.head} after ${x.head}'s list changed`);
    const late = await y.call("alerts", { id: dy });
    expect(late.alerts.length === 0, `${y.head} raised ${JSON.stringify(late.alerts)} for a list that came with the message`);
    // The kept phone signs in again: its list and its check were saved.
    await x.call("shutdown", { id: cx });
    const again = (await x.call("signIn", { id: cx, user: c, password: PASSWORD, keep: keepC })).address;
    expect(again === cAddr, `${x.head} came back as ${again}, was ${cAddr}`);
    await noted(x, cx, d, "scan", "inPerson");
    const later = `${x.head}->${y.head} after signing in again`;
    await x.call("send", { id: cx, to: dUser, text: later });
    await expectTexts(y, dy, cUser, [later], `${y.head} receiving after ${x.head} signed in again`);
    await x.call("shutdown", { id: cx });
    await y.call("shutdown", { id: dy });
    rmSync(pdir, { recursive: true, force: true });
  });

  await step("phones: a call check, the same six numbers on both, one mistyped, then they talk; no match leaves only scanning", async () => {
    // Decision 0162, increment 7: two phones on a video call. Both start;
    // while each receives, the phones swap their lists and the random
    // numbers, and each shows the same six digits. The listener types what
    // was read out; one mistake may be typed again.
    const f = `f-${tag()}`, g = `g-${tag()}`;
    const fx = `${f}@${x.head}`, gy = `${g}@${y.head}`;
    const scalar = () => randomBytes(32).toString("hex");
    const fUser = (await phoneUp(x, fx, f, scalar())).person;
    const gUser = (await phoneUp(y, gy, g, scalar())).person;
    // A name nobody has is "not found", the answer finding them gives.
    let missing = "accepted";
    try { await x.call("checkByCall", { id: fx, user: `nobody-${tag()}` }); } catch (e) { missing = e.kind ?? "untyped"; }
    expect(missing === "notFound", `${x.head} started a call check with nobody (${missing})`);
    await x.call("checkByCall", { id: fx, user: g });
    await y.call("checkByCall", { id: gy, user: f });
    let atF = null, atG = null;
    const until = Date.now() + 60_000;
    while ((atF === null || atG === null) && Date.now() < until) {
      // Nothing to show while they swap: the check's messages are not mail.
      const inF = await nextItem(x, fx, 300);
      expect(inF === null, `${x.head} was handed ${JSON.stringify(inF)} during a call check`);
      const inG = await nextItem(y, gy, 300);
      expect(inG === null, `${y.head} was handed ${JSON.stringify(inG)} during a call check`);
      atF = (await x.call("callNumbers", { id: fx, user: g })).numbers;
      atG = (await y.call("callNumbers", { id: gy, user: f })).numbers;
    }
    expect(typeof atF === "string" && /^[0-9]{6}$/.test(atF), `${x.head} showed ${JSON.stringify(atF)}`);
    expect(atF === atG, `${x.head} showed ${atF}, ${y.head} showed ${atG}`);
    const wrong = String((Number(atF) + 1) % 1_000_000).padStart(6, "0");
    const first = (await y.call("confirmCall", { id: gy, user: f, numbers: wrong })).outcome;
    expect(first === "tryAgain", `${y.head} took wrong numbers as ${first}`);
    const spaced = `${atF.slice(0, 3)} ${atF.slice(3)}`;
    const second = (await y.call("confirmCall", { id: gy, user: f, numbers: spaced })).outcome;
    expect(second === "checked", `${y.head} took the right numbers as ${second}`);
    const third = (await x.call("confirmCall", { id: fx, user: g, numbers: atG })).outcome;
    expect(third === "checked", `${x.head} took the right numbers as ${third}`);
    for (const [h, id, user] of [[x, fx, g], [y, gy, f]]) {
      const { checked } = await h.call("checked", { id });
      expect(checked.length === 1 && checked[0].user.endsWith(`/${user}`) && checked[0].by === "call" && checked[0].met === "video",
        `${h.head} listed ${JSON.stringify(checked)} after a call check`);
    }
    const hello = `${x.head}->${y.head} checked on a call`;
    await x.call("send", { id: fx, to: gUser, text: hello });
    await expectTexts(y, gy, fUser, [hello], `${y.head} receiving after a call check`);
    // A second check where the numbers never match: six digits only, one
    // retype, then "noMatch"; after it only scanning works with f, and a
    // scan lets a call check run again.
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (e) { return e.kind ?? "untyped"; } };
    await x.call("checkByCall", { id: fx, user: g });
    await y.call("checkByCall", { id: gy, user: f });
    let again = null;
    const by = Date.now() + 60_000;
    while (again === null && Date.now() < by) {
      await nextItem(x, fx, 300);
      await nextItem(y, gy, 300);
      again = (await y.call("callNumbers", { id: gy, user: f })).numbers;
    }
    expect(typeof again === "string" && /^[0-9]{6}$/.test(again), `${y.head} showed ${JSON.stringify(again)} the second time`);
    const short = await refusal(() => y.call("confirmCall", { id: gy, user: f, numbers: "12345" }));
    expect(short === "invalidArgument", `${y.head} took five digits as ${short}`);
    const off = String((Number(again) + 1) % 1_000_000).padStart(6, "0");
    const once = (await y.call("confirmCall", { id: gy, user: f, numbers: off })).outcome;
    expect(once === "tryAgain", `${y.head} took wrong numbers as ${once}`);
    const twice = (await y.call("confirmCall", { id: gy, user: f, numbers: off })).outcome;
    expect(twice === "noMatch", `${y.head} took wrong numbers twice as ${twice}`);
    const locked = await refusal(() => y.call("checkByCall", { id: gy, user: f }));
    expect(locked === "invalidArgument", `${y.head} started a call check after no match (${locked})`);
    await y.call("verifyCode", { id: gy, user: f });
    const codeF = (await x.call("verifyCode", { id: fx, user: g })).code;
    await y.call("check", { id: gy, user: f, code: codeF, met: "video" });
    await y.call("checkByCall", { id: gy, user: f });
    await x.call("shutdown", { id: fx });
    await y.call("shutdown", { id: gy });
  });

  await step("phones: a phone adds a computer by its code and six numbers; the computer has the phone's checks and talks, and cannot check", async () => {
    // Decision 0162, increment 9: the computer signs in and shows a code;
    // the phone scans it; while both receive, they swap what they need and
    // the computer shows six numbers, which the person types on the phone.
    const f = `f-${tag()}`, g = `g-${tag()}`;
    const fx = `${f}@${x.head}`, gy = `${g}@${y.head}`, cy = `${f}-computer@${y.head}`;
    const scalarF = randomBytes(32).toString("hex");
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (e) { return e.kind ?? "untyped"; } };
    const fUser = (await phoneUp(x, fx, f, scalarF)).person;
    const gUser = (await phoneUp(y, gy, g, randomBytes(32).toString("hex"))).person;
    const codeF = (await x.call("verifyCode", { id: fx, user: g })).code;
    const codeG = (await y.call("verifyCode", { id: gy, user: f })).code;
    await x.call("check", { id: fx, user: g, code: codeG, met: "inPerson" });
    await y.call("check", { id: gy, user: f, code: codeF, met: "inPerson" });
    const pdir = mkdtempSync(path.join(tmpdir(), "tacenta-computer-"));
    const keepC = { path: path.join(pdir, "state"), store: path.join(pdir, "store") };
    const first = (await y.call("signInComputer", { id: cy, user: f, password: PASSWORD, keep: keepC })).code;
    expect(typeof first === "string" && first.startsWith("TACENTA-LINK:"), `${y.head} showed ${JSON.stringify(first)}`);
    const code = (await y.call("newLinkCode", { id: cy })).code;
    expect(code.startsWith("TACENTA-LINK:") && code !== first, `${y.head} made no new code`);
    // A friend's code is not a computer's.
    const none = (await x.call("linkedComputer", { id: fx })).address;
    expect(none === null, `${x.head} named a computer before linking (${none})`);
    const wrongKind = await refusal(() => x.call("addComputer", { id: fx, code: codeG }));
    expect(wrongKind === "invalidArgument", `${x.head} took a friend's code as a computer's (${wrongKind})`);
    await x.call("addComputer", { id: fx, code });
    let numbers = null, ready = false;
    const until = Date.now() + 60_000;
    while ((numbers === null || !ready) && Date.now() < until) {
      const inF = await nextItem(x, fx, 300);
      expect(inF === null, `${x.head} was handed ${JSON.stringify(inF)} while linking`);
      numbers = (await y.call("linkNumbers", { id: cy })).numbers;
      ready = (await x.call("linkReady", { id: fx })).ready;
    }
    expect(typeof numbers === "string" && /^[0-9]{6}$/.test(numbers), `${y.head} showed ${JSON.stringify(numbers)}`);
    expect(ready, `${x.head} never had the computer's answer`);
    const early = (await y.call("finishLink", { id: cy })).address;
    expect(early === null, `${y.head} was added before the numbers were typed (${early})`);
    const wrong = String((Number(numbers) + 1) % 1_000_000).padStart(6, "0");
    const once = (await x.call("confirmLink", { id: fx, numbers: wrong, scalar: scalarF })).outcome;
    expect(once === "tryAgain", `${x.head} took wrong numbers as ${once}`);
    const spaced = `${numbers.slice(0, 3)} ${numbers.slice(3)}`;
    const linked = (await x.call("confirmLink", { id: fx, numbers: spaced, scalar: scalarF })).outcome;
    expect(linked === "linked", `${x.head} took the right numbers as ${linked}`);
    const cAddr = (await y.call("finishLink", { id: cy })).address;
    expect(typeof cAddr === "string" && cAddr.split("/")[1] === f, `${y.head} finished as ${JSON.stringify(cAddr)}`);
    const shown = (await x.call("linkedComputer", { id: fx })).address;
    expect(shown === cAddr, `${x.head} shows its computer as ${shown}, is ${cAddr}`);
    // The phone's checks reach the computer while both receive.
    let onComputer = [];
    const by = Date.now() + 60_000;
    while (onComputer.length === 0 && Date.now() < by) {
      await nextItem(x, fx, 300);
      await nextItem(y, cy, 300);
      onComputer = (await y.call("checked", { id: cy })).checked;
    }
    expect(onComputer.length === 1 && onComputer[0].user.endsWith(`/${g}`),
      `${y.head}'s computer listed ${JSON.stringify(onComputer)}`);
    const hello = `${y.head} computer of ${x.head} phone`;
    await y.call("send", { id: cy, to: gUser, text: hello });
    await expectTexts(y, gy, fUser, [hello], `${y.head} receiving from a linked computer`);
    // Checking people and adding devices are the phone's.
    await y.call("verifyCode", { id: cy, user: g });
    const checkOnComputer = await refusal(() => y.call("check", { id: cy, user: g, code: codeG, met: "inPerson" }));
    expect(checkOnComputer === "needsPhone", `${y.head}'s computer checked someone (${checkOnComputer})`);
    const addOnComputer = await refusal(() => y.call("addComputer", { id: cy, code }));
    expect(addOnComputer === "needsPhone", `${y.head}'s computer added a device (${addOnComputer})`);
    // Signed in again from what it kept: ready, no code.
    await y.call("shutdown", { id: cy });
    const again = await y.call("signInComputer", { id: cy, user: f, password: PASSWORD, keep: keepC });
    expect(again.address === cAddr && again.code === undefined, `${y.head}'s computer came back as ${JSON.stringify(again)}`);
    await x.call("shutdown", { id: fx });
    await y.call("shutdown", { id: gy });
    await y.call("shutdown", { id: cy });
    rmSync(pdir, { recursive: true, force: true });
  });

  await step("phones: what the phone sends shows on the computer, and the other way round, once, under the same id", async () => {
    const { fx, gy, cy, fUser, gUser } = await phoneComputerFriend(x, y);
    // The computer shows copies only for friends it knows are checked; the
    // phone's checks reach it while both receive.
    const by = Date.now() + 60_000;
    while ((await y.call("checked", { id: cy })).checked.length === 0 && Date.now() < by) {
      await nextItem(x, fx, 300);
      await nextItem(y, cy, 300);
    }
    const sendAll = async (d, id, contents) => {
      const sent = [];
      for (const content of contents) sent.push({ id: (await d.call("send", { id, to: gUser, content })).sent, content });
      return sent;
    };
    const place = { kind: "location", latitude: 51.5007292, longitude: -0.1246254, accuracyMeters: 12, label: null };
    const onPhone = `${x.head} phone`, onComputer = `${y.head} computer`;
    const fromPhone = await sendAll(x, fx, [{ kind: "text", text: onPhone }, place, { kind: "custom", name: "com.example.poll", data: "0001ff" }]);
    await expectCopies(y, cy, [x, fx], gUser, fromPhone, `${onComputer} showing what the phone sent`);
    const fromComputer = await sendAll(y, cy, [{ kind: "text", text: onComputer }]);
    await expectCopies(x, fx, [y, cy], gUser, fromComputer, `${onPhone} showing what the computer sent`);
    // The friend has each once, all from the one person, and no copies.
    const texts = [onPhone, null, null, onComputer];
    await expectTexts(y, gy, fUser, texts, `${y.head} friend of both devices`);
    expect(copiesOf(y, gy).length === 0, `${y.head} friend was given copies`);
    // Only the device that sent a message is told it arrived: a copy has no
    // delivered notice of its own.
    const told = (d, id) => new Set(noticesOf(d, id).map((n) => n.id));
    const until = Date.now() + 30_000;
    const all = () => told(x, fx).size >= fromPhone.length && told(y, cy).size >= fromComputer.length;
    while (!all() && Date.now() < until) {
      for (const [d, id] of [[y, gy], [x, fx], [y, cy]]) await nothingMore(d, id, `${d.head} waiting for receipts`, 300);
    }
    for (const [d, id, sent, what] of [[x, fx, fromPhone, onPhone], [y, cy, fromComputer, onComputer]]) {
      const got = [...told(d, id)].sort(), want = sent.map((s) => s.id).sort();
      expect(isDeepStrictEqual(got, want), `${what} was told of ${JSON.stringify(got)} delivered, expected ${JSON.stringify(want)}`);
    }
    // Still one copy each, after all that receiving.
    expect(copiesOf(y, cy).length === fromPhone.length && copiesOf(x, fx).length === fromComputer.length,
      `${copiesOf(y, cy).length} copies on the ${onComputer} and ${copiesOf(x, fx).length} on the ${onPhone}`);
    await x.call("shutdown", { id: fx });
    for (const id of [gy, cy]) await y.call("shutdown", { id });
  });

  await step("phones: a message reaches the phone and the computer; the contact is told, and stops at 14 days; the computer stops at 13", async () => {
    // Decision 0162, increment 10. g checked f's phone before f added a
    // computer; f's next message carries the new list and g is told. A
    // message to f then reaches both of f's devices, until g's clock is 14
    // days past the list; the computer, by its own clock, stops at 13.
    const { f, fx, gy, cy, fUser, gUser } = await phoneComputerFriend(x, y);
    const told = `${x.head} phone with a computer`;
    await x.call("send", { id: fx, to: gUser, text: told });
    await expectTexts(y, gy, fUser, [told], `${y.head} receiving the new list`);
    const { alerts } = await y.call("alerts", { id: gy });
    expect(alerts.some((a) => a.kind === "computerAdded" && a.user.endsWith(`/${f}`)),
      `${y.head} was not told of ${f}'s computer: ${JSON.stringify(alerts)}`);
    const both = `${y.head} to both of ${f}'s devices`;
    await y.call("send", { id: gy, to: fUser, text: both });
    await expectTexts(x, fx, gUser, [both], `${x.head} phone receiving`);
    await expectTexts(y, cy, gUser, [both], `${y.head} computer receiving`);
    // g's clock 14 days on: the phone only.
    await y.call("advanceClock", { id: gy, minutes: 14 * 24 * 60 });
    const late = `${y.head} after 14 days`;
    await y.call("send", { id: gy, to: fUser, text: late });
    await expectTexts(x, fx, gUser, [late], `${x.head} phone after the lapse`);
    await nothingMore(y, cy, `${y.head} computer after the lapse`, 3_000);
    // The computer's own clock: told at 12 days, signed out at 13.
    const state = async () => (await y.call("computerState", { id: cy })).state;
    expect((await x.call("computerState", { id: fx })).state === null, `${x.head}'s phone has a computer state`);
    expect(await state() === "signedIn", `${y.head}'s computer is ${await state()}`);
    await y.call("advanceClock", { id: cy, minutes: 12 * 24 * 60 });
    expect(await state() === "endingSoon", `${y.head}'s computer at 12 days is ${await state()}`);
    await y.call("advanceClock", { id: cy, minutes: 24 * 60 });
    expect(await state() === "signedOut", `${y.head}'s computer at 13 days is ${await state()}`);
    let refused = "accepted";
    try { await y.call("send", { id: cy, to: gUser, text: "signed out" }); } catch (e) { refused = e.kind ?? "untyped"; }
    expect(refused === "needsPhone", `${y.head}'s signed-out computer sent (${refused})`);
    await x.call("shutdown", { id: fx });
    await y.call("shutdown", { id: gy });
    await y.call("shutdown", { id: cy });
  });

  await step("phones: the phone keeps its computer signed in, then removes it; friends follow, and the computer signs out", async () => {
    // Decision 0162, increment 11. Every clock moves on a week: the phone
    // asks to keep its computer, renews, and its friend g, who takes the
    // renewed list from its next message, still reaches the computer 20
    // days after the link (it would have stopped at 14). Then the phone
    // removes the computer: g reaches only the phone, and the computer
    // finds it was removed and signs out.
    const { fx, gy, cy, fUser, gUser, scalarF } = await phoneComputerFriend(x, y);
    const week = 7 * 24 * 60;
    expect((await x.call("renewalDue", { id: fx })).due === false, `${x.head}: renewal due at once`);
    for (const [d, id] of [[x, fx], [y, gy], [y, cy]]) await d.call("advanceClock", { id, minutes: week });
    expect((await x.call("renewalDue", { id: fx })).due === true, `${x.head}: no renewal due after a week`);
    await x.call("keepSignedIn", { id: fx, scalar: scalarF });
    expect((await x.call("renewalDue", { id: fx })).due === false, `${x.head}: renewal still due after renewing`);
    const renewed = `${x.head} renewed`;
    await x.call("send", { id: fx, to: gUser, text: renewed });
    await expectTexts(y, gy, fUser, [renewed], `${y.head} receiving the renewed list`);
    // The phone sends the computer its records, the renewed list among
    // them, as it receives; the computer takes them as it receives.
    await nothingMore(x, fx, `${x.head} phone after renewing`, 1_000);
    await nothingMore(y, cy, `${y.head} computer taking the renewed list`, 3_000);
    // g at 20 days from the link, 13 from the renewal; the computer at 19,
    // 12 from the renewal (it signs itself out at 13).
    await y.call("advanceClock", { id: gy, minutes: 13 * 24 * 60 });
    await y.call("advanceClock", { id: cy, minutes: 12 * 24 * 60 });
    const at19 = (await y.call("computerState", { id: cy })).state;
    expect(at19 === "endingSoon", `${y.head}'s renewed computer 19 days after the link is ${at19}`);
    const kept = `${y.head} after the renewal`;
    await y.call("send", { id: gy, to: fUser, text: kept });
    await expectTexts(x, fx, gUser, [kept], `${x.head} phone after the renewal`);
    await expectTexts(y, cy, gUser, [kept], `${y.head} computer after the renewal`);
    // Removal.
    await x.call("removeComputer", { id: fx, scalar: scalarF });
    expect((await x.call("linkedComputer", { id: fx })).address === null, `${x.head} still names a computer`);
    let again = "accepted";
    try { await x.call("removeComputer", { id: fx, scalar: scalarF }); } catch (e) { again = e.kind ?? "untyped"; }
    expect(again === "invalidArgument", `${x.head} removed a computer twice (${again})`);
    let renewNone = "accepted";
    try { await x.call("keepSignedIn", { id: fx, scalar: scalarF }); } catch (e) { renewNone = e.kind ?? "untyped"; }
    expect(renewNone === "invalidArgument", `${x.head} renewed no computer (${renewNone})`);
    const removed = `${x.head} without a computer`;
    await x.call("send", { id: fx, to: gUser, text: removed });
    await expectTexts(y, gy, fUser, [removed], `${y.head} receiving the list without the computer`);
    const after = `${y.head} after the removal`;
    await y.call("send", { id: gy, to: fUser, text: after });
    await expectTexts(x, fx, gUser, [after], `${x.head} phone after the removal`);
    await nothingMore(y, cy, `${y.head} computer after the removal`, 3_000);
    // The computer asks the directory at most once a minute.
    await y.call("advanceClock", { id: cy, minutes: 1 });
    expect((await y.call("computerState", { id: cy })).state === "removed",
      `${y.head}'s removed computer is ${(await y.call("computerState", { id: cy })).state}`);
    let sent = "accepted";
    try { await y.call("send", { id: cy, to: gUser, text: "removed" }); } catch (e) { sent = e.kind ?? "untyped"; }
    expect(sent === "needsPhone", `${y.head}'s removed computer sent (${sent})`);
    let phoneOut = "accepted";
    try { await x.call("signOutComputer", { id: fx }); } catch (e) { phoneOut = e.kind ?? "untyped"; }
    expect(phoneOut === "invalidArgument", `${x.head}'s phone signed out as a computer (${phoneOut})`);
    await y.call("signOutComputer", { id: cy });
    let closed = "accepted";
    try { await y.call("computerState", { id: cy }); } catch (e) { closed = e.kind ?? "untyped"; }
    expect(closed === "invalidArgument", `${y.head}'s computer answered after signing out (${closed})`);
    await x.call("shutdown", { id: fx });
    await y.call("shutdown", { id: gy });
  });

  await step("phones: the old phone and the words move the account to a new phone; the friend and the computer follow", async () => {
    // Decision 0162, increment 12. f's phone on x, its computer and friend
    // g on y; f's new phone on y, bound by the words alone. "Add a
    // computer" refuses the new phone's code; "Move to a new phone" takes
    // it; the numbers typed on the old phone approve the move. The old
    // phone finds itself moved and shuts down; g reaches the new phone and
    // the computer; the new phone starts again with no password.
    const { f, fx, gy, cy, fAddr, fUser, gUser, scalarF, wordsF } = await phoneComputerFriend(x, y);
    const ny = `${f}-new@${y.head}`;
    const ndir = mkdtempSync(path.join(tmpdir(), "tacenta-move-"));
    const keepN = { path: path.join(ndir, "state"), store: path.join(ndir, "store") };
    const scalarN = randomBytes(32).toString("hex");
    let short = "accepted";
    try {
      await y.call("moveToThisPhone", { id: ny, user: f, words: wordsF.slice(0, 12), scalar: scalarN, keep: keepN });
    } catch (e) { short = e.kind ?? "untyped"; }
    expect(short === "invalidArgument", `${y.head} took 12 words (${short})`);
    const typed = wordsF.map((w) => w.slice(0, 4));
    const code = (await y.call("moveToThisPhone", { id: ny, user: f, words: typed, scalar: scalarN, keep: keepN })).code;
    let wrongPlace = "accepted";
    try { await x.call("addComputer", { id: fx, code }); } catch (e) { wrongPlace = e.kind ?? "untyped"; }
    expect(wrongPlace === "invalidArgument", `${x.head} added a phone as a computer (${wrongPlace})`);
    await x.call("moveToPhone", { id: fx, code });
    let numbers = null, ready = false;
    const until = Date.now() + 60_000;
    while ((numbers === null || !ready) && Date.now() < until) {
      await nextItem(x, fx, 300);
      numbers = (await y.call("linkNumbers", { id: ny })).numbers;
      expect((await y.call("finishLink", { id: ny })).address === null, `${y.head}'s new phone moved before approval`);
      ready = (await x.call("linkReady", { id: fx })).ready;
    }
    expect(ready && typeof numbers === "string", `${x.head} and ${y.head} never linked for the move (${numbers})`);
    expect((await x.call("confirmLink", { id: fx, numbers, scalar: scalarF })).outcome === "linked", `${x.head} did not approve`);
    let nAddr = null;
    const moveUntil = Date.now() + 60_000;
    while (nAddr === null && Date.now() < moveUntil) {
      nAddr = (await y.call("finishLink", { id: ny })).address;
      if (nAddr === null) await new Promise((r) => setTimeout(r, 200));
    }
    expect(typeof nAddr === "string" && nAddr !== fAddr, `${y.head}'s new phone did not take the account (${nAddr})`);
    let moved = false;
    const awayUntil = Date.now() + 60_000;
    while (!moved && Date.now() < awayUntil) {
      moved = (await x.call("movedAway", { id: fx })).moved;
      if (!moved) await new Promise((r) => setTimeout(r, 200));
    }
    expect(moved, `${x.head}'s old phone never found itself moved`);
    let oldSend = "accepted";
    try { await x.call("send", { id: fx, to: gUser, text: "old phone" }); } catch (e) { oldSend = e.kind ?? "untyped"; }
    expect(oldSend !== "accepted", `${x.head}'s old phone sent after the move`);
    // g takes the new phone from its first message, and reaches both.
    const hello = `${y.head} new phone`;
    await y.call("send", { id: ny, to: gUser, text: hello });
    await expectTexts(y, gy, fUser, [hello], `${y.head} friend receiving the new phone`);
    const back = `${y.head} to the moved account`;
    await y.call("send", { id: gy, to: fUser, text: back });
    await expectTexts(y, ny, gUser, [back], `${y.head} new phone receiving`);
    await expectTexts(y, cy, gUser, [back], `${y.head} computer after the move`);
    // Started again from what it kept, with no password.
    await y.call("shutdown", { id: ny });
    const again = (await y.call("signInPhone", { id: ny, user: f, keep: keepN })).address;
    expect(again === nAddr, `${y.head}'s new phone came back as ${again}, was ${nAddr}`);
    const still = `${y.head} still the phone`;
    await y.call("send", { id: ny, to: gUser, text: still });
    await expectTexts(y, gy, fUser, [still], `${y.head} friend after the restart`);
    await x.call("shutdown", { id: fx });
    await y.call("shutdown", { id: ny });
    await y.call("shutdown", { id: gy });
    await y.call("shutdown", { id: cy });
  });

  await step("phones: the words alone move the account to a new phone; the friend holds until they check again", async () => {
    // Decision 0162, increment 13. f's phone on x, its computer and friend
    // g on y; the phone is lost. f's new phone on y takes the account with
    // the words alone and starts with nobody checked. The old phone finds
    // itself moved and the computer signs out. g's next message is kept
    // and g is told; once the two check each other again it arrives.
    const { f, g, fx, gy, cy, fAddr, fUser, gUser, wordsF } = await phoneComputerFriend(x, y);
    // g learns of the computer from f's next message, as in the steps above.
    const hi = `${x.head} with a computer`;
    await x.call("send", { id: fx, to: gUser, text: hi });
    await expectTexts(y, gy, fUser, [hi], `${y.head} friend before the loss`);
    const before = `${y.head} before the loss`;
    await y.call("send", { id: gy, to: fUser, text: before });
    await expectTexts(x, fx, gUser, [before], `${x.head} phone before the loss`);
    await expectTexts(y, cy, gUser, [before], `${y.head} computer before the loss`);
    const ny = `${f}-new@${y.head}`;
    const scalarN = randomBytes(32).toString("hex");
    let short = "accepted";
    try {
      await y.call("recoverOnThisPhone", { id: ny, user: f, words: wordsF.slice(0, 12), scalar: scalarN });
    } catch (e) { short = e.kind ?? "untyped"; }
    expect(short === "invalidArgument", `${y.head} recovered with 12 words (${short})`);
    const typed = wordsF.map((w) => w.slice(0, 4));
    const nAddr = (await y.call("recoverOnThisPhone", { id: ny, user: f, words: typed, scalar: scalarN })).address;
    expect(typeof nAddr === "string" && nAddr !== fAddr, `${y.head}'s new phone did not take the account (${nAddr})`);
    const none = (await y.call("checked", { id: ny })).checked;
    expect(none.length === 0, `${y.head}'s recovered phone kept ${JSON.stringify(none)}`);
    // The old phone and the computer look at most once a minute.
    await x.call("advanceClock", { id: fx, minutes: 2 });
    expect((await x.call("movedAway", { id: fx })).moved, `${x.head}'s old phone never found itself moved`);
    await y.call("advanceClock", { id: cy, minutes: 2 });
    const state = (await y.call("computerState", { id: cy })).state;
    expect(state === "removed", `${y.head}'s computer after the recovery is ${state}`);
    // g's message is kept, and g is told.
    const held = `${y.head} while held`;
    await y.call("send", { id: gy, to: fUser, text: held });
    const seen = (await y.call("checked", { id: gy })).checked;
    expect(seen.some((c) => c.user.endsWith(`/${f}`) && c.held === true), `${y.head} friend not holding: ${JSON.stringify(seen)}`);
    const told = (await y.call("alerts", { id: gy })).alerts;
    expect(told.some((a) => a.kind === "newPhone" && a.user.endsWith(`/${f}`)), `${y.head} friend not told: ${JSON.stringify(told)}`);
    await nothingMore(y, ny, `${y.head} new phone while held`, 2_000);
    // They check each other again: the new phone first, so it reads g.
    const codeN = (await y.call("verifyCode", { id: ny, user: g })).code;
    const codeG = (await y.call("verifyCode", { id: gy, user: f })).code;
    await y.call("check", { id: ny, user: g, code: codeG, met: "inPerson" });
    await y.call("check", { id: gy, user: f, code: codeN, met: "inPerson" });
    await expectTexts(y, ny, gUser, [held], `${y.head} new phone after the check`);
    const back = `${y.head} new phone, same person`;
    await y.call("send", { id: ny, to: gUser, text: back });
    await expectTexts(y, gy, fUser, [back], `${y.head} friend after the check`);
    await x.call("shutdown", { id: fx });
    for (const id of [ny, gy, cy]) await y.call("shutdown", { id });
  });

  await step("phones: a new words card needs the old one; afterwards only the new words move the account", async () => {
    // Decision 0162, increment 14. f's phone on x, its computer and friend
    // g on y. The old words start a new card; the new words, typed back,
    // take its place at the server, at g and at the computer. Then the
    // phone is lost: the old words bind nothing, the new ones recover.
    const { f, fx, gy, cy, fAddr, fUser, gUser, scalarF, wordsF } = await phoneComputerFriend(x, y);
    const shuffled = [...wordsF.slice(1), wordsF[0]];
    let wrong = "accepted";
    try { await x.call("newWords", { id: fx, words: shuffled }); } catch (e) { wrong = e.kind ?? "untyped"; }
    expect(wrong === "invalidArgument", `${x.head} started a card with the wrong words (${wrong})`);
    let onComputer = "accepted";
    try { await y.call("newWords", { id: cy, words: wordsF }); } catch (e) { onComputer = e.kind ?? "untyped"; }
    expect(onComputer === "needsPhone", `${y.head}'s computer started a card (${onComputer})`);
    const fresh = (await x.call("newWords", { id: fx, words: wordsF.map((w) => w.slice(0, 4)) })).words;
    expect(Array.isArray(fresh) && fresh.length === 13, `${x.head} new words ${JSON.stringify(fresh)}`);
    const mistyped = [fresh[1], fresh[0], ...fresh.slice(2)];
    let typo = "accepted";
    try { await x.call("confirmNewWords", { id: fx, words: mistyped, scalar: scalarF }); } catch (e) { typo = e.kind ?? "untyped"; }
    expect(typo === "invalidArgument", `${x.head} took the new words mistyped (${typo})`);
    await x.call("confirmNewWords", { id: fx, words: fresh, scalar: scalarF });
    let again = "accepted";
    try { await x.call("newWords", { id: fx, words: wordsF }); } catch (e) { again = e.kind ?? "untyped"; }
    expect(again === "invalidArgument", `${x.head} still took the old words (${again})`);
    const hi = `${x.head} with a new card`;
    await x.call("send", { id: fx, to: gUser, text: hi });
    await expectTexts(y, gy, fUser, [hi], `${y.head} friend after the new card`);
    // The computer takes the new card from the record, by the old one, and
    // stays signed in.
    await y.call("advanceClock", { id: cy, minutes: 2 });
    const state = (await y.call("computerState", { id: cy })).state;
    expect(state === "signedIn", `${y.head}'s computer after the new card is ${state}`);
    // The phone is lost.
    const ny = `${f}-new@${y.head}`;
    const scalarN = randomBytes(32).toString("hex");
    let oldWords = "accepted";
    try { await y.call("recoverOnThisPhone", { id: ny, user: f, words: wordsF, scalar: scalarN }); } catch (e) { oldWords = e.kind ?? "untyped"; }
    expect(oldWords !== "accepted", `${y.head} recovered with the old words`);
    const nAddr = (await y.call("recoverOnThisPhone", { id: ny, user: f, words: fresh, scalar: scalarN })).address;
    expect(typeof nAddr === "string" && nAddr !== fAddr, `${y.head} did not recover with the new words (${nAddr})`);
    await y.call("send", { id: gy, to: fUser, text: `${y.head} after the recovery` });
    const seen = (await y.call("checked", { id: gy })).checked;
    expect(seen.some((c) => c.user.endsWith(`/${f}`) && c.held === true), `${y.head} friend not holding: ${JSON.stringify(seen)}`);
    await x.call("shutdown", { id: fx });
    for (const id of [ny, gy, cy]) await y.call("shutdown", { id });
  });

  await step("phones: sign-up shows no words; from the first friend the backup is due, and nothing waits on it after", async () => {
    // Increment 14b: the phone keeps the words until they are backed up;
    // a computer is not added before.
    const e = `e-${tag()}`, h = `h-${tag()}`;
    const ex = `${e}@${x.head}`, hy = `${h}@${y.head}`, cy = `${e}-computer@${y.head}`;
    const scalar = randomBytes(32).toString("hex");
    const pdir = mkdtempSync(path.join(tmpdir(), "tacenta-resume-"));
    const keepE = { path: path.join(pdir, "state"), store: path.join(pdir, "store") };
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (err) { return err.kind ?? "untyped"; } };
    const state = async () => (await x.call("backupState", { id: ex })).state;
    const addr = (await x.call("signUpPhone", { id: ex, user: e, password: PASSWORD, scalar, keep: keepE })).address;
    // The app stops and starts again: the list and the kept words are there.
    await x.call("shutdown", { id: ex });
    const again = await x.call("resumePhone", { id: ex, user: e, password: PASSWORD, scalar, keep: keepE });
    expect(again.address === addr, `${x.head} resumed as ${JSON.stringify(again)}, was ${addr}`);
    expect(await state() === "ready", `${x.head} backup before any friend: ${await state()}`);
    const hUser = (await phoneUp(y, hy, h, randomBytes(32).toString("hex"))).person;
    const codeE = (await x.call("verifyCode", { id: ex, user: h })).code;
    const codeH = (await y.call("verifyCode", { id: hy, user: e })).code;
    await x.call("check", { id: ex, user: h, code: codeH, met: "inPerson" });
    await y.call("check", { id: hy, user: e, code: codeE, met: "inPerson" });
    expect(await state() === "due", `${x.head} backup after a friend: ${await state()}`);
    const code = (await y.call("signInComputer", { id: cy, user: e, password: PASSWORD })).code;
    const early = await refusal(() => x.call("addComputer", { id: ex, code }));
    expect(early === "invalidArgument", `${x.head} added a computer before the backup (${early})`);
    const otherKey = await refusal(() => x.call("backUp", { id: ex, scalar: randomBytes(32).toString("hex") }));
    expect(otherKey === "invalidArgument", `${x.head} showed the words for another key (${otherKey})`);
    const words = (await x.call("backUp", { id: ex, scalar })).words;
    await x.call("confirmBackup", { id: ex, words: words.map((w) => w.slice(0, 4)) });
    expect(await state() === "backedUp", `${x.head} backup after typing back: ${await state()}`);
    const shown = await refusal(() => x.call("backUp", { id: ex, scalar }));
    expect(shown === "invalidArgument", `${x.head} showed the words again (${shown})`);
    await x.call("addComputer", { id: ex, code });
    await x.call("send", { id: ex, to: hUser, text: "backed up" });
    await expectTexts(y, hy, personOf(addr), ["backed up"], `${y.head} receiving after the backup`);
    await x.call("shutdown", { id: ex });
    const done = await x.call("resumePhone", { id: ex, user: e, password: PASSWORD, scalar, keep: keepE });
    expect(done.address === addr, `${x.head} finished came back as ${JSON.stringify(done)}`);
    expect(await state() === "backedUp", `${x.head} kept words after the backup: ${await state()}`);
    await x.call("shutdown", { id: ex });
    for (const id of [hy, cy]) await y.call("shutdown", { id });
    rmSync(pdir, { recursive: true, force: true });
  });

  await step("phones: a closed phone is woken, and the wake says nothing", async () => {
    // Increment 16. The server records each wake in place of sending it.
    const p = `p-${tag()}`, q = `q-${tag()}`;
    const px = `${p}@${x.head}`, qy = `${q}@${y.head}`;
    const { person: pUser } = await phoneUp(x, px, p, randomBytes(32).toString("hex"));
    await phoneUp(y, qy, q, randomBytes(32).toString("hex"));
    const codeP = (await x.call("verifyCode", { id: px, user: q })).code;
    const codeQ = (await y.call("verifyCode", { id: qy, user: p })).code;
    await x.call("check", { id: px, user: q, code: codeQ, met: "inPerson" });
    await y.call("check", { id: qy, user: p, code: codeP, met: "inPerson" });
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (err) { return err.kind ?? "untyped"; } };
    const bad = await refusal(() => x.call("setPush", { id: px, platform: "apple", token: "not hex" }));
    expect(bad === "invalidArgument", `${x.head} gave a token that is not one (${bad})`);
    const token = randomBytes(32).toString("hex");
    await x.call("setPush", { id: px, platform: "apple", token });
    await x.call("shutdown", { id: px });
    const wakes = () => {
      let text = "";
      try { text = readFileSync(server.pushLog, "utf8"); } catch {}
      return text.split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((w) => w.token === token);
    };
    const until = Date.now() + 30_000;
    while (wakes().length === 0 && Date.now() < until) {
      await y.call("send", { id: qy, to: pUser, text: `are you there ${p}` });
      await new Promise((r) => setTimeout(r, 200));
    }
    const got = wakes();
    expect(got.length === 1, `${x.head} phone woken ${got.length} times for ${y.head}'s messages`);
    if (got.length > 0) {
      expect(got[0].platform === "apple" && got[0].body === '{"aps":{"content-available":1}}', `the wake: ${JSON.stringify(got[0])}`);
      for (const name of [p, q, "are you there"]) {
        expect(!JSON.stringify(got[0]).includes(name), `${name} in the wake`);
      }
    }
    await y.call("shutdown", { id: qy });
  });

  await step("phones: only the phone sets the password, with its key and the current one or the words", async () => {
    // Increment 15. A computer's sign-in on the other head shows whether
    // a password is the one now.
    const p = `p-${tag()}`;
    const px = `${p}@${x.head}`;
    const scalar = randomBytes(32).toString("hex");
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (err) { return err.kind ?? "untyped"; } };
    let n = 0;
    const signsIn = (password) => refusal(async () => {
      const id = `${p}-computer-${n++}@${y.head}`;
      await y.call("signInComputer", { id, user: p, password });
      await y.call("shutdown", { id });
    });
    const { words } = await phoneUp(x, px, p, scalar);
    const alone = await refusal(() => x.call("changePassword", { id: px, current: PASSWORD, new: `${PASSWORD}-alone` }));
    expect(alone === "needsPhone", `${x.head} changed a phone's password without its key (${alone})`);
    const otherKey = await refusal(() => x.call("changePasswordByPhone", { id: px, scalar: randomBytes(32).toString("hex"), current: PASSWORD, new: `${PASSWORD}-other` }));
    expect(otherKey === "invalidArgument", `${x.head} changed the password under another key (${otherKey})`);
    const wrong = await refusal(() => x.call("changePasswordByPhone", { id: px, scalar, current: `${PASSWORD}-wrong`, new: `${PASSWORD}-wrong-new` }));
    expect(wrong === "signInRefused", `${x.head} with a wrong current password: ${wrong}`);
    const weak = await refusal(() => x.call("changePasswordByPhone", { id: px, scalar, current: PASSWORD, new: "short" }));
    expect(weak === "weakPassword", `${x.head} with a weak new password: ${weak}`);
    const shuffled = [...words.slice(1), words[0]];
    const notTheCard = await refusal(() => x.call("resetPassword", { id: px, scalar, words: shuffled, new: `${PASSWORD}-shuffled` }));
    expect(notTheCard === "invalidArgument", `${x.head} reset with words not the card (${notTheCard})`);
    expect(await signsIn(PASSWORD) === "accepted", `${y.head} computer refused before any change`);

    const changed = `${PASSWORD}-changed`;
    await x.call("changePasswordByPhone", { id: px, scalar, current: PASSWORD, new: changed });
    const old = await signsIn(PASSWORD);
    expect(old === "signInRefused", `${y.head} computer signed in with the old password (${old})`);
    expect(await signsIn(changed) === "accepted", `${y.head} computer refused the changed password`);

    const forgotten = `${PASSWORD}-forgotten`;
    await x.call("resetPassword", { id: px, scalar, words: words.map((w) => w.slice(0, 4)), new: forgotten });
    const before = await signsIn(changed);
    expect(before === "signInRefused", `${y.head} computer signed in with the password before the reset (${before})`);
    expect(await signsIn(forgotten) === "accepted", `${y.head} computer refused the reset password`);
    await x.call("shutdown", { id: px });
  });

  // An older server (--server-bin) deletes no account.
  if (deletesAccounts.includes(x.head) && !serverBin) await step("phones: opening the app is heard; the phone deletes the account and is wiped; its computer and friend are told", async () => {
    const refusal = async (fn) => { try { await fn(); return "accepted"; } catch (e) { return e.kind ?? "untyped"; } };
    const pdir = mkdtempSync(path.join(tmpdir(), "tacenta-delete-"));
    const keepIn = (name) => ({ path: path.join(pdir, name), store: path.join(pdir, `${name}-store`) });
    const keepF = keepIn("phone"), keepC = keepIn("computer");
    const { f, fx, gy, cy, fUser, scalarF } = await phoneComputerFriend(x, y, keepF, keepC);
    const state = async () => await x.call("deletionState", { id: fx });
    const opened = async (kept = {}) => (await x.call("appOpened", { id: fx, ...kept })).notice;
    expect((await state()).state === "none", `${x.head} saw a request nobody made`);
    expect(await opened() === false, `${x.head} had a notice to show`);
    // The web page needs accounts the gateway shares with the server.
    if (process.env.TACENTA_DATABASE_URL) {
      const ask = async () => {
        const answer = await fetch(`http://${sides.a.server}/v1/account/delete`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ organisation: "mesh", username: f, password: PASSWORD }),
        });
        expect(answer.ok, `the web request: ${answer.status}`);
        return (await answer.json()).due;
      };
      const due = await ask();
      const waiting = await state();
      expect(waiting.state === "waiting" && waiting.due === due, `${x.head} saw ${JSON.stringify(waiting)}, due ${due}`);
      expect(await opened() === true, `${x.head} was not told of the web request`);
      expect((await state()).state === "stopped", `${x.head} did not stop the web request`);
      await x.call("deletionNoticeShown", { id: fx });
      expect(await opened() === false, `${x.head} was told again`);
      // The same with no client open, which changes nothing kept.
      await x.call("shutdown", { id: fx });
      await ask();
      const kept = { user: f, keep: keepF };
      const before = readFileSync(keepF.path), store = readFileSync(keepF.store);
      expect(await opened(kept) === true, `${x.head} was not told, from what it kept`);
      await x.call("deletionNoticeShown", { id: fx, ...kept });
      expect(await opened(kept) === false, `${x.head} was told again, from what it kept`);
      expect(readFileSync(keepF.path).equals(before) && readFileSync(keepF.store).equals(store), `${x.head} changed what it kept`);
      await x.call("signInPhone", { id: fx, user: f, keep: keepF });
    }

    const wrong = await refusal(() => x.call("deleteAccount", { id: fx, password: `${PASSWORD}-wrong` }));
    expect(wrong === "signInRefused", `${x.head} with a wrong password: ${wrong}`);
    const otherKey = await refusal(() => x.call("deleteAccount", { id: fx, scalar: randomBytes(32).toString("hex") }));
    expect(otherKey === "invalidArgument", `${x.head} under another key: ${otherKey}`);
    const wiped = async (keep) => (await x.call("isWiped", { id: fx, keep })).wiped;
    expect(await wiped(keepF) === false, `${x.head} was wiped by a refusal`);
    await x.call("deleteAccount", { id: fx, scalar: scalarF });
    expect(await wiped(keepF) === true, `${x.head} was not wiped`);
    expect((await x.call("next", { id: fx, timeoutMs: 5_000 })).item === null, `${x.head} went on receiving`);
    const back = await refusal(() => x.call("signInPhone", { id: fx, user: f, keep: keepF }));
    expect(back === "signInRefused", `${x.head} came back as ${back}`);
    const again = await refusal(() => x.call("signUpPhone", { id: fx, user: f, password: PASSWORD, scalar: scalarF }));
    expect(again === "usernameTaken", `${x.head} signed ${f} up again: ${again}`);

    // The computer is told, running and at its next start, and keeps what it has.
    const told = await refusal(async () => { for (let i = 0; i < 30; i++) await nextItem(y, cy, 1_000); });
    expect(told === "accountDeleted", `${y.head}'s computer: ${told}`);
    await y.call("shutdown", { id: cy });
    const kept = readFileSync(keepC.path);
    const start = await refusal(() => y.call("signInComputer", { id: cy, user: f, password: PASSWORD, keep: keepC }));
    expect(start === "accountDeleted", `${y.head}'s computer at its next start: ${start}`);
    expect(readFileSync(keepC.path).equals(kept), `${y.head}'s computer changed what it kept`);
    const send = await refusal(() => y.call("send", { id: gy, to: fUser, text: "still there?" }));
    expect(send === "notFound", `${y.head} sent to a deleted friend: ${send}`);
    await y.call("shutdown", { id: gy });

    // By the password, and by the words.
    for (const by of ["password", "words"]) {
      const h = `h-${tag()}`, hx = `${h}@${x.head}`, keep = keepIn(by);
      const { words } = await phoneUp(x, hx, h, randomBytes(32).toString("hex"), keep);
      const proof = by === "password" ? { password: PASSWORD } : { words: words.map((w) => w.slice(0, 4)) };
      await x.call("deleteAccount", { id: hx, ...proof });
      expect(await wiped(keep) === true, `${x.head} was not wiped, by the ${by}`);
      await x.call("shutdown", { id: hx });
    }
    rmSync(pdir, { recursive: true, force: true });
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
    for (const [d, id, to, sent] of [[x, ax, bUser, sentThere], [y, by, aUser, sentBack]]) {
      expect(sent.length === 5 && sent.every((s) => /^[0-9a-f]{32}$/.test(s)) && new Set(sent).size === 5,
        `${d.head} send ids: ${JSON.stringify(sent)}`);
      const given = noticesOf(d, id);
      expect(given.every((n) => n.to === to), `${d.head} notices name ${JSON.stringify(given.map((n) => n.to))}`);
      const ids = new Set(given.map((n) => n.id));
      const missing = sent.filter((s) => !ids.has(s));
      expect(missing.length === 0, `${d.head} was not told of ${missing.length} delivered: ${JSON.stringify(missing)}`);
      // Neither has another device, so neither is shown one's messages.
      expect(copiesOf(d, id).length === 0, `${d.head} was given copies: ${JSON.stringify(copiesOf(d, id))}`);
    }
  });

  await step("resume from kept state", async () => {
    await x.call("shutdown", { id: ax });
    expect((await signInX()) === aAddr, "a new address after resuming");
    const texts = ["after resume 1", "after resume 2"];
    for (const t of texts) await y.call("send", { id: by, to: aUser, text: t });
    await expectTexts(x, ax, bUser, texts, `resumed ${x.head}`);
    await x.call("send", { id: ax, to: bUser, text: "resumed reply" });
    await expectTexts(y, by, aUser, ["resumed reply"], `${y.head} from resumed`);
  });

  await step("offline: queued while the receiver is away", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["queued 1", "queued 2", "queued 3"];
    for (const t of texts) await y.call("send", { id: by, to: aUser, text: t });
    await signInX();
    await expectTexts(x, ax, bUser, texts, `${x.head} back online`);
  });

  await step("crash: the receiver's process is killed and restored", async () => {
    const texts = ["while down 1", "while down 2"];
    await crashX();
    for (const t of texts) await y.call("send", { id: by, to: aUser, text: t });
    await signInX();
    await expectTexts(x, ax, bUser, texts, `${x.head} after a crash`);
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
    await y.call("send", { id: by, to: aUser, text });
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
    await y.call("send", { id: by, to: aUser, text });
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
    await y.call("send", { id: by, to: aUser, text: after });
    await expectTexts(x, ax, bUser, [after], `${x.head} after the stored crash`);
  });

  if (appCrash) await step("app crash: a send saves while a message is held, the app dies, it comes back once", async () => {
    // A send saves the state before it goes out, while the message the app
    // was handed is not yet confirmed: the save carries it, and the
    // restored client hands it over again, same id.
    const text = `handed before a send ${tag()}`;
    await y.call("send", { id: by, to: aUser, text });
    const handed = await handedOnce(x, ax);
    expect(handed?.kind === "message" && handed.text === text, `${x.head} was handed ${JSON.stringify(handed)}`);
    expect(typeof handed.id === "string" && handed.id.length === 32, `${x.head} gave message id ${handed.id}`);
    const reply = `sent while holding it ${tag()}`;
    await x.call("send", { id: ax, to: bUser, text: reply });
    await crashX();
    await signInX();
    const again = await handedOnce(x, ax);
    expect(again?.kind === "message" && again.text === text && again.id === handed.id,
      `${x.head} restored was handed ${JSON.stringify(again)}, expected ${JSON.stringify(handed)}`);
    storedBy(x, ax).set(again.id, again.text);
    await expectTexts(y, by, aUser, [reply], `${y.head} from the send that saved`);
    await nothingMore(x, ax, `${x.head} after confirming it`);
  });

  await step("an older copy of the state: caught, the loss reported once, the conversation heals", async () => {
    const older = readFileSync(keep.path);
    await x.call("send", { id: ax, to: bUser, text: "moves past the older copy" });
    await expectTexts(y, by, aUser, ["moves past the older copy"], `${y.head} before the older copy`);
    await x.call("shutdown", { id: ax });
    writeFileSync(keep.path, older);
    expect((await signInX()) === aAddr, "a new address after the older copy");
    expect(!readFileSync(keep.path).equals(older), `${x.head} kept the older copy`);
    // The peer still holds its session and sends into it: this device can
    // no longer read it, and must say so once rather than drop it in
    // silence, however many arrive.
    const lost = [`lost 1 ${tag()}`, `lost 2 ${tag()}`];
    for (const t of lost) await y.call("send", { id: by, to: aUser, text: t });
    // First the reset, before anything that arrived after it.
    const reset = await handedOnce(x, ax);
    expect(reset?.kind === "sessionsReset", `${x.head} after the older copy took ${JSON.stringify(reset)} first`);
    const notice = await handedOnce(x, ax);
    expect(notice?.kind === "unreadable" && notice.from === bUser, `${x.head} after the older copy took ${JSON.stringify(notice)}`);
    // One message from this device starts a new session; the peer's next
    // message then arrives, with no second report.
    await x.call("send", { id: ax, to: bUser, text: "starting again" });
    await expectTexts(y, by, aUser, ["starting again"], `${y.head} after the older copy`);
    await y.call("send", { id: by, to: aUser, text: "healed" });
    await expectTexts(x, ax, bUser, ["healed"], `${x.head} after starting again`);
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
    await y.call("send", { id: by, to: aUser, text });
    await expectTexts(x, ax, bUser, [text], `${x.head} after the server's claim`);
    const back = `still here ${tag()}`;
    await x.call("send", { id: ax, to: bUser, text: back });
    await expectTexts(y, by, aUser, [back], `${y.head} from the device the server lied to`);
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
      for (const t of there) await sendRetrying(y, by, aUser, t);
      await expectTexts(x, ax, bUser, there, `${x.head} (${label})`);
      await sendRetrying(x, ax, bUser, `${label} back`);
      await expectTexts(y, by, aUser, [`${label} back`], `${y.head} (${label})`);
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
        (async () => { for (const t of mine) await x.call("send", { id: ax, to: bUser, text: t }); })(),
        (async () => { for (const t of theirs) await y.call("send", { id: by, to: aUser, text: t }); })(),
      ]);
      await expectTexts(y, by, aUser, mine, `${y.head} (at once)`);
      await expectTexts(x, ax, bUser, theirs, `${x.head} (at once)`);
    });

    await step("load: a burst of 300", async () => {
      const burst = Array.from({ length: 300 }, (_, i) => `burst ${i + 1}`);
      for (const t of burst) await y.call("send", { id: by, to: aUser, text: t });
      await expectTexts(x, ax, bUser, burst, `${x.head} (burst)`);
    });

    await step("load: a message just under the size limit, each way", async () => {
      // MAX_MESSAGE_BYTES is 1 MiB less 4096; stay a little under it.
      const big = (tag) => `${tag}:` + "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28_000);
      await y.call("send", { id: by, to: aUser, text: big("there") }, 120_000);
      await expectTexts(x, ax, bUser, [big("there")], `${x.head} (large)`);
      await x.call("send", { id: ax, to: bUser, text: big("back") }, 120_000);
      await expectTexts(y, by, aUser, [big("back")], `${y.head} (large)`);
    });
  }

  if (restart) await step("server restart: mail queued across it arrives once, in order", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["before restart 1", "before restart 2", "before restart 3"];
    for (const t of texts) await y.call("send", { id: by, to: aUser, text: t });
    await restartServer();
    await signInX();
    await expectTexts(x, ax, bUser, texts, `${x.head} after the restart`);
    // The peer stayed signed in through the restart: both directions still work.
    await y.call("send", { id: by, to: aUser, text: "after restart" });
    await expectTexts(x, ax, bUser, ["after restart"], `${x.head} from a peer that lived through the restart`);
    await x.call("send", { id: ax, to: bUser, text: "after restart, back" });
    await expectTexts(y, by, aUser, ["after restart, back"], `${y.head} through the restart`);
  });
  if (kill) await step("server killed without warning: mail it accepted is not lost", async () => {
    await x.call("shutdown", { id: ax });
    const texts = ["before the kill 1", "before the kill 2", "before the kill 3"];
    // Each send returned: the relay has accepted the message.
    for (const t of texts) await y.call("send", { id: by, to: aUser, text: t });
    await restartServer("SIGKILL");
    await signInX();
    await expectTexts(x, ax, bUser, texts, `${x.head} after the server was killed`);
    await y.call("send", { id: by, to: aUser, text: "after the kill" });
    await expectTexts(x, ax, bUser, ["after the kill"], `${x.head} from a peer that lived through the kill`);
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
log(`server up at ${serverName}; heads ${heads.join(", ")}; carriage ${carriage}${restart ? "; restart scenario on" : ""}${process.env.TACENTA_DATABASE_URL ? "; accounts on PostgreSQL" : ""}`);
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
    // Over the WebSocket every connection goes through the gateway, so each
    // pair starts on a freshly restarted gateway: clients are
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
// exists only there), and a send to its full name, `rival/user`, as an app
// could type it, is refused as notFound; nothing reaches it.
let tenantsOk = true;
if (!quick) {
  const { signUpTenant } = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
  const rivalKey = await signUpTenant(sides.c.server, `rival${tag()}`, `admin@rival${tag()}.example`, "correct horse");
  const rival = new Driver(heads[0]);
  const target = `target-${tag()}`;
  let rivalUser;
  try {
    await rival.call("connect", { apiKey: rivalKey, server: serverName });
    await rival.call("signUp", { user: target, password: PASSWORD });
    rivalUser = personOf((await rival.call("signIn", { id: "t", user: target, password: PASSWORD })).address);
    for (const h of heads) {
      const d = new Driver(h);
      try {
        const me = `t-${h}-${tag()}`;
        await d.call("connect", connOf("a"));
        await d.call("signUp", { user: me, password: PASSWORD });
        await d.call("signIn", { id: "m", user: me, password: PASSWORD });
        const found = (await d.call("find", { id: "m", user: target })).person;
        let kind = null;
        try { await d.call("send", { id: "m", to: rivalUser, text: "across tenants" }); }
        catch (e) { kind = e.kind ?? "untyped"; }
        if (found !== null || kind !== "notFound") {
          tenantsOk = false;
          log(`tenants ${h}: FAIL find gave ${found}, send to ${rivalUser} gave ${kind ?? "success"}`);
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
      const aUser = personOf((await dx.call("signIn", { id: "a", user: a, password: PASSWORD })).address);
      const bUser = personOf((await dy.call("signIn", { id: "b", user: b, password: PASSWORD })).address);
      const there = Array.from({ length: 50 }, (_, i) => `parallel ${i + 1}`);
      const back = Array.from({ length: 50 }, (_, i) => `parallel back ${i + 1}`);
      await Promise.all([
        (async () => { for (const t of there) await dx.call("send", { id: "a", to: bUser, text: t }); })(),
        (async () => { for (const t of back) await dy.call("send", { id: "b", to: aUser, text: t }); })(),
      ]);
      await expectTexts(dy, "b", aUser, there, `${y.head} (parallel, from ${x})`);
      await expectTexts(dx, "a", bUser, back, `${x.head} (parallel, from ${y})`);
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
