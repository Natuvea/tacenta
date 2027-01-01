// The TypeScript head's harness driver (harness/PROTOCOL.md), on the built
// package in sdk/typescript/dist. Node 22 or later.
import { createInterface } from "node:readline";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";

const { Tenant, fileStateSink } = await import("../../sdk/typescript/dist/index.js");
const h = await import("../../sdk/typescript/dist/harness.js");
const { awaitingReceipt, checkContact, checkByCall, publishNextList, addComputer, advanceClock, keepSignedIn, removeComputer, moveToThisPhone, moveToPhone, recoverOnThisPhone, newWords, backUp, changePasswordByPhone, setPush } = h;
const profile = (c) => c.devices().profile();

let tenant;
const clients = new Map();
/** Per client: its stream, and the `next` a timed-out call left running. */
const streams = new Map();
const inflight = new Map();
/** A phone's backup waiting for its words, and checks begun, per client id. */
const backups = new Map();
const checks = new Map();
const calls = new Map();
/** A computer waiting for its phone, and a computer being added, per client id. */
const computers = new Map();
const links = new Map();
const cards = new Map();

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

const keepFrom = (keep) => keep ? { sink: fileStateSink(keep.path), store: fileStore(keep.store) } : undefined;

function adopt(id, c) {
  clients.set(id, c);
  streams.set(id, c.messages());
  return { address: c.address };
}

const client = (id) => {
  const c = clients.get(id);
  if (!c) throw Object.assign(new Error(`no client ${id}`), { kind: "invalidArgument" });
  return c;
};

async function forget(id) {
  const c = clients.get(id);
  clients.delete(id); streams.delete(id); inflight.delete(id); backups.delete(id);
  for (const k of checks.keys()) if (k.startsWith(`${id}\n`)) checks.delete(k);
  for (const k of calls.keys()) if (k.startsWith(`${id}\n`)) calls.delete(k);
  computers.delete(id); links.delete(id); cards.delete(id);
  if (c) await c.shutdown();
}

const computerLink = (id) => {
  const l = computers.get(id);
  if (!l) throw Object.assign(new Error("signInComputer first"), { kind: "badCommand" });
  return l;
};

const pendingLink = (id) => {
  const l = links.get(id);
  if (!l) throw Object.assign(new Error("addComputer first"), { kind: "badCommand" });
  return l;
};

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

/** The text of a text message, for a scenario to compare. */
const textOf = (c) => c.kind === "text" ? c.text : null;

const ops = {
  async connect({ apiKey, server }) {
    tenant = await Tenant.connect(apiKey, server);
    return {};
  },
  async signUp({ user, password }) { await h.signUpWithoutPhone(tenant, user, password); return {}; },
  async signIn({ id, user, password, keep }) {
    await forget(id);
    return adopt(id, await h.signInWithoutPhone(tenant, user, password, keepFrom(keep)));
  },
  async signUpPhone({ id, user, password, scalar, keep }) {
    await forget(id);
    return adopt(id, await h.signUp(tenant, user, password, Uint8Array.from(Buffer.from(scalar, "hex")), keepFrom(keep)));
  },
  async resumePhone({ id, user, password, scalar, keep }) {
    await forget(id);
    return adopt(id, await h.resumeSignUp(tenant, user, password, Uint8Array.from(Buffer.from(scalar, "hex")), keepFrom(keep)));
  },
  async backupState({ id }) { return { state: (await profile(client(id))).backup }; },
  async backUp({ id, scalar }) {
    const backup = await backUp(client(id), Uint8Array.from(Buffer.from(scalar, "hex")));
    backups.set(id, backup);
    return { words: backup.words };
  },
  async confirmBackup({ id, words: typed }) {
    const backup = backups.get(id);
    if (!backup) throw Object.assign(new Error(`no backup ${id}`), { kind: "badCommand" });
    await backup.confirm(typed);
    backups.delete(id);
    return {};
  },
  async setPush({ id, platform, token }) {
    await setPush(client(id), platform === undefined ? undefined : { platform, token });
    return {};
  },
  async changePassword({ id, current, new: next }) {
    await h.changePassword(client(id), current, next);
    return {};
  },
  async changePasswordByPhone({ id, scalar, current, new: next }) {
    await changePasswordByPhone(client(id), Uint8Array.from(Buffer.from(scalar, "hex")), { current }, next);
    return {};
  },
  async resetPassword({ id, scalar, words, new: next }) {
    await changePasswordByPhone(client(id), Uint8Array.from(Buffer.from(scalar, "hex")), { words }, next);
    return {};
  },
  async deleteAccount({ id, password }) {
    if (typeof password !== "string") throw Object.assign(new Error("deleteAccount takes password here"), { kind: "badCommand" });
    await h.deleteAccount(client(id), password);
    return {};
  },
  async verifyCode({ id, user }) {
    const check = await checkContact(client(id), user);
    checks.set(`${id}\n${user}`, check);
    return { code: check.code };
  },
  async check({ id, user, code, met }) {
    const check = checks.get(`${id}\n${user}`);
    if (!check) throw Object.assign(new Error("verifyCode first"), { kind: "badCommand" });
    await check.scan(code);
    await check.confirm(met);
    checks.delete(`${id}\n${user}`);
    return {};
  },
  async signInComputer({ id, user, password, keep }) {
    await forget(id);
    const r = await tenant.signInComputer(user, password, keepFrom(keep));
    if ("client" in r) return adopt(id, r.client);
    computers.set(id, r.link);
    return { code: r.link.code };
  },
  async moveToThisPhone({ id, user, words: typed, scalar, keep }) {
    await forget(id);
    const m = await moveToThisPhone(tenant, user, typed, Uint8Array.from(Buffer.from(scalar, "hex")), keepFrom(keep));
    computers.set(id, m);
    return { code: m.code };
  },
  async moveToPhone({ id, code }) {
    links.set(id, await moveToPhone(client(id), code));
    return {};
  },
  async movedAway({ id }) { return { moved: (await profile(client(id))).moved }; },
  async newWords({ id, words: old }) {
    const card = await newWords(client(id), old);
    cards.set(id, card);
    return { words: card.words };
  },
  async confirmNewWords({ id, words: typed, scalar }) {
    const card = cards.get(id);
    if (!card) throw Object.assign(new Error(`no new card ${id}`), { kind: "badCommand" });
    await card.confirm(typed, Uint8Array.from(Buffer.from(scalar, "hex")));
    cards.delete(id);
    return {};
  },
  async signInPhone({ id, user, keep }) {
    await forget(id);
    return adopt(id, await h.signIn(tenant, user, keepFrom(keep)));
  },
  async recoverOnThisPhone({ id, user, words: typed, scalar, keep }) {
    await forget(id);
    return adopt(id, await recoverOnThisPhone(tenant, user, typed, Uint8Array.from(Buffer.from(scalar, "hex")), keepFrom(keep)));
  },
  async newLinkCode({ id }) { return { code: await computerLink(id).newCode() }; },
  async linkNumbers({ id }) { return { numbers: await computerLink(id).numbers() }; },
  async finishLink({ id }) {
    const c = await computerLink(id).finish();
    if (!c) return { address: null };
    computers.delete(id);
    return adopt(id, c);
  },
  async addComputer({ id, code }) {
    links.set(id, await addComputer(client(id), code));
    return {};
  },
  async computerState({ id }) { return { state: (await profile(client(id))).computerState }; },
  async renewalDue({ id }) { return { due: (await profile(client(id))).renewalDue }; },
  async keepSignedIn({ id, scalar }) { await keepSignedIn(client(id), Uint8Array.from(Buffer.from(scalar, "hex"))); return {}; },
  async removeComputer({ id, scalar }) { await removeComputer(client(id), Uint8Array.from(Buffer.from(scalar, "hex"))); return {}; },
  async signOutComputer({ id }) { await client(id).devices().signOut(); return {}; },
  async advanceClock({ id, minutes }) { await advanceClock(client(id), minutes); return {}; },
  async linkedComputer({ id }) { return { address: (await profile(client(id))).computer }; },
  async linkReady({ id }) { return { ready: await pendingLink(id).ready() }; },
  async confirmLink({ id, numbers, scalar }) {
    return { outcome: await pendingLink(id).confirm(numbers, Uint8Array.from(Buffer.from(scalar, "hex"))) };
  },
  async checkByCall({ id, user }) {
    calls.set(`${id}\n${user}`, await checkByCall(client(id), user));
    return {};
  },
  async callNumbers({ id, user }) {
    const call = calls.get(`${id}\n${user}`);
    if (!call) throw Object.assign(new Error("checkByCall first"), { kind: "badCommand" });
    return { numbers: await call.numbers() };
  },
  async confirmCall({ id, user, numbers }) {
    const call = calls.get(`${id}\n${user}`);
    if (!call) throw Object.assign(new Error("checkByCall first"), { kind: "badCommand" });
    return { outcome: await call.confirm(numbers) };
  },
  async checked({ id }) { return { checked: await client(id).contacts().list() }; },
  async alerts({ id }) { return { alerts: await client(id).alerts() }; },
  async publishNextList({ id, scalar }) {
    await publishNextList(client(id), Uint8Array.from(Buffer.from(scalar, "hex")));
    return {};
  },
  async acknowledgeAlert({ id, alert }) { await client(id).acknowledgeAlert(alert); return {}; },
  async find({ id, user }) { return { person: (await h.find(client(id), user)) ?? null }; },
  // Passed on unchecked, so a refusal is the SDK's own.
  async send({ id, to, text, content }) {
    return { sent: await client(id).send(to, text !== undefined ? text : contentIn(content)) };
  },
  async next({ id, timeoutMs }) {
    client(id);
    let p = inflight.get(id);
    if (!p) { p = streams.get(id).next(); inflight.set(id, p); }
    let got;
    try {
      got = await Promise.race([p, new Promise((r) => setTimeout(() => r(undefined), timeoutMs))]);
    } catch (e) {
      // An error ends the loop; an app starts another, and so does the next call.
      inflight.delete(id);
      streams.set(id, client(id).messages());
      throw e;
    }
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
            text: textOf(item.message.content),
          },
        };
      case "sent":
        return {
          item: { kind: "sent", to: item.to, id: item.id, content: contentOut(item.content), text: textOf(item.content) },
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
