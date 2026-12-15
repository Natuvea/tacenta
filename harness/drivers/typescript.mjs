// The TypeScript head's harness driver (harness/PROTOCOL.md), on the built
// package in sdk/typescript/dist. Node 22 or later.
import { createInterface } from "node:readline";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";

const { Tenant, fileStateSink } = await import("../../sdk/typescript/dist/index.js");
const { awaitingReceipt } = await import("../../sdk/typescript/dist/harness.js");

let tenant;
const clients = new Map();
/** Per client: its stream, and the `next` a timed-out call left running. */
const streams = new Map();
const inflight = new Map();

/** The protocol's test store: key and counter in one file. */
function fileStore(path) {
  if (!existsSync(path)) write(path, new Uint8Array(randomBytes(32)), 0n);
  const read = () => {
    const bytes = readFileSync(path);
    return { key: new Uint8Array(bytes.subarray(0, 32)), counter: bytes.readBigUInt64BE(32) };
  };
  return {
    async wrapKey() { return read().key; },
    async rollbackCounter() { return read().counter; },
    async commitRollbackCounter(value) {
      const { key, counter } = read();
      if (value > counter) write(path, key, value);
    },
  };
}

function write(path, key, counter) {
  const bytes = Buffer.alloc(40);
  Buffer.from(key).copy(bytes, 0);
  bytes.writeBigUInt64BE(counter, 32);
  writeFileSync(`${path}.tmp`, bytes, { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

const client = (id) => {
  const c = clients.get(id);
  if (!c) throw Object.assign(new Error(`no client ${id}`), { kind: "invalidArgument" });
  return c;
};

async function forget(id) {
  const c = clients.get(id);
  clients.delete(id); streams.delete(id); inflight.delete(id);
  if (c) await c.shutdown();
}

// The protocol's content (PROTOCOL.md): custom data in hex, absent fields
// null. Passed on unchecked: every rule is the SDK's to apply. A null field
// becomes absent, as an app would leave it out.
function contentIn(c) {
  if (c === null || typeof c !== "object") {
    throw Object.assign(new Error("send takes text or content"), { kind: "badCommand" });
  }
  const out = {};
  for (const [k, v] of Object.entries(c)) if (v !== null) out[k] = v;
  if (out.kind === "custom") out.data = Uint8Array.from(Buffer.from(String(out.data), "hex"));
  return out;
}

function contentOut(c) {
  const out = { ...c };
  if (c.kind === "custom") out.data = Buffer.from(c.data).toString("hex");
  const optional = {
    location: ["accuracyMeters", "label"],
    paymentRequest: ["memo", "reference"],
  }[c.kind] ?? [];
  for (const k of optional) if (out[k] === undefined) out[k] = null;
  return out;
}

const ops = {
  async connect({ apiKey, server }) {
    tenant = await Tenant.connect(apiKey, server);
    return {};
  },
  async signUp({ user, password }) { await tenant.signUp(user, password); return {}; },
  async signIn({ id, user, password, keep }) {
    await forget(id);
    const c = await tenant.signIn(user, password, keep ? { sink: fileStateSink(keep.path), store: fileStore(keep.store) } : undefined);
    clients.set(id, c);
    streams.set(id, c.messages());
    return { address: c.address };
  },
  async find({ id, user }) { return { address: (await client(id).find(user)) ?? null }; },
  async send({ id, to, text, content }) {
    return { sent: await client(id).send(to, text !== undefined ? text : contentIn(content)) };
  },
  async next({ id, timeoutMs }) {
    client(id);
    let p = inflight.get(id);
    if (!p) { p = streams.get(id).next(); inflight.set(id, p); }
    const got = await Promise.race([p, new Promise((r) => setTimeout(() => r(undefined), timeoutMs))]);
    if (got === undefined) return { item: null };
    inflight.delete(id);
    if (got.done) return { item: null };
    const item = got.value;
    switch (item.kind) {
      case "message":
        return {
          item: {
            kind: "message",
            from: item.message.from,
            id: item.message.id,
            content: contentOut(item.message.content),
            text: item.message.content.kind === "text" ? item.message.content.text : null,
          },
        };
      case "unreadable":
        return { item: { kind: "unreadable", from: item.from } };
      case "delivered":
        return { item: { kind: "delivered", to: item.to, id: item.id } };
      case "sessionsReset":
        return { item: { kind: "sessionsReset" } };
      default:
        throw Object.assign(new Error(`an item of unknown kind ${item.kind}`), { kind: "internal" });
    }
  },
  async awaitingReceipt({ id }) { return { count: await awaitingReceipt(client(id)) }; },
  async shutdown({ id }) { await forget(id); return {}; },
};

const out = (o) => process.stdout.write(JSON.stringify(o) + "\n");
const lines = createInterface({ input: process.stdin });
// One command at a time, in order: replies line up with commands.
let chain = Promise.resolve();
lines.on("line", (line) => {
  chain = chain.then(async () => {
    let cmd;
    try {
      cmd = JSON.parse(line);
      const op = ops[cmd.op];
      if (!op) throw Object.assign(new Error(`unknown op ${cmd.op}`), { kind: "invalidArgument" });
      out({ ok: true, ...(await op(cmd)) });
    } catch (e) {
      out({ ok: false, kind: e?.kind ?? "internal", message: String(e?.message ?? e) });
    }
  });
});
lines.on("close", () => chain.then(() => process.exit(0)));
