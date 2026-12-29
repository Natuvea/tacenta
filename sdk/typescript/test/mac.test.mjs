// touchIdStore with a fake Secure Enclave and an in-memory counter; and, on
// a Mac with a Secure Enclave, the real one through osascript, with a key
// that needs no finger (so nothing asks for one).

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createHash, createHmac } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { makeTouchIdStore, osascriptEnclave, refusal, touchIdStore } = await import("../dist/mac.js");

const KEY_FILE = "se-key.v1";
const sha = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return Uint8Array.from(h.digest());
};
const point = (tag) => Uint8Array.from([4, ...sha("x", tag), ...sha("y", tag)]);

const oneFinger = Uint8Array.of(1);

function fakeEnclave({ refuseAgree, fingers = oneFinger } = {}) {
  const enclave = {
    made: 0,
    agreed: 0,
    async create() {
      enclave.made += 1;
      const tag = String(enclave.made);
      return { blob: sha("blob", tag), public: point(tag), peer: point(`peer${tag}`), fingers: typeof fingers === "string" ? undefined : fingers };
    },
    async fingers() {
      return fingers;
    },
    async agree(blob, expectPublic, peer) {
      enclave.agreed += 1;
      if (refuseAgree) throw refuseAgree;
      return sha(blob, expectPublic, peer);
    },
  };
  return enclave;
}

function memoryCounter({ forgets = false } = {}) {
  let v;
  return { async read() { return v; }, async write(x) { if (!forgets) v = x; } };
}

const dirs = [];
function dir() {
  const d = mkdtempSync(join(tmpdir(), "touch-store-test-"));
  dirs.push(d);
  return d;
}
test.after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

test("a new store over the same files gives the same key; the key is made once", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  const counter = memoryCounter();
  const key = await makeTouchIdStore(d, enclave, counter).wrapKey();
  assert.equal(key.length, 32);
  assert.deepEqual(await makeTouchIdStore(d, enclave, counter).wrapKey(), key);
  assert.equal(enclave.made, 1);
  assert.equal(await counter.read(), 0n);
});

test("the file holds the blob, the public half, the peer and the fingers, each with a two-byte length", async () => {
  const d = dir();
  await makeTouchIdStore(d, fakeEnclave(), memoryCounter()).wrapKey();
  const f = readFileSync(join(d, KEY_FILE));
  assert.equal(f.readUInt16BE(0), 32);
  assert.equal(f.readUInt16BE(2 + 32), 65);
  assert.equal(f.readUInt16BE(2 + 32 + 2 + 65), 65);
  assert.equal(f.readUInt16BE(2 + 32 + 2 + 65 + 2 + 65), 1);
  assert.equal(f.length, 2 + 32 + 2 + 65 + 2 + 65 + 2 + 1);
  // Without the last part the key still opens; with a fifth it is refused.
  const counter = memoryCounter();
  await counter.write(0n);
  const enclave = fakeEnclave();
  const open = (bytes) => {
    writeFileSync(join(d, KEY_FILE), bytes);
    return makeTouchIdStore(d, enclave, counter).wrapKey();
  };
  await open(f.subarray(0, -3));
  assert.equal(enclave.agreed, 1);
  await assert.rejects(open(Buffer.concat([f, Buffer.from([0, 1, 9])])), { kind: "state" });
});

test("a kept key that is refused: the lock changed only if the fingers did, and a cancel is a cancel", async () => {
  const no = (kind, reason) => Object.assign(new Error(reason), { kind, reason });
  const failed = no("storeUnavailable", "touchIdFailed: x -3");
  const notMatched = no("storeUnavailable", "fingerNotMatched");
  const none = no("deviceNotSecureEnough", "noTouchId");
  const cancelled = no("storeUnavailable", "cancelled");
  const broken = no("state", undefined);
  const other = Uint8Array.of(2);
  // The fingers when made, the refusal, the fingers now, and whether that is
  // a changed lock.
  const cases = [
    [oneFinger, failed, other, true],
    [oneFinger, notMatched, other, true],
    [oneFinger, none, "none", true],
    ["unknown", none, "none", true],
    [oneFinger, failed, oneFinger, false],
    [oneFinger, notMatched, oneFinger, false],
    [oneFinger, failed, "unknown", false],
    [oneFinger, none, "unknown", false],
    ["unknown", failed, other, false],
    [oneFinger, cancelled, other, false],
    [oneFinger, broken, other, false],
  ];
  for (const [n, [then, refuseAgree, now, changed]] of cases.entries()) {
    const d = dir();
    const counter = memoryCounter();
    await makeTouchIdStore(d, fakeEnclave({ fingers: then }), counter).wrapKey();
    const before = readFileSync(join(d, KEY_FILE));
    const kept = makeTouchIdStore(d, fakeEnclave({ refuseAgree, fingers: now }), counter);
    await assert.rejects(kept.wrapKey(), (e) => {
      if (changed) assert.equal(e.kind, "deviceLockChanged", `case ${n}`);
      else assert.deepEqual([e.kind, e.reason], [refuseAgree.kind, refuseAgree.reason], `case ${n}`);
      return true;
    });
    assert.deepEqual(readFileSync(join(d, KEY_FILE)), before);
  }
  // Failing to read the fingers does not hide the refusal.
  const d = dir();
  const counter = memoryCounter();
  await makeTouchIdStore(d, fakeEnclave(), counter).wrapKey();
  const enclave = fakeEnclave({ refuseAgree: failed });
  enclave.fingers = async () => { throw new Error("no answer"); };
  await assert.rejects(makeTouchIdStore(d, enclave, counter).wrapKey(), { kind: failed.kind, reason: failed.reason });
});

test("asking which fingers are enrolled asks for none", { skip: process.platform !== "darwin" }, async () => {
  const now = await osascriptEnclave().fingers();
  assert.ok(now === "none" || now === "unknown" || now.length > 0);
});

test("the first finger comes before the key is kept: a refused first use keeps nothing", async () => {
  const d = dir();
  const no = Object.assign(new Error("noTouchId"), { kind: "deviceNotSecureEnough", reason: "noTouchId" });
  await assert.rejects(makeTouchIdStore(d, fakeEnclave({ refuseAgree: no }), memoryCounter()).wrapKey(), { reason: "noTouchId" });
  assert.equal(existsSync(join(d, KEY_FILE)), false);
});

test("a missing counter is refused once the key exists", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  await makeTouchIdStore(d, enclave, memoryCounter()).wrapKey();
  const fresh = makeTouchIdStore(d, enclave, memoryCounter());
  await assert.rejects(fresh.rollbackCounter(), { kind: "state", message: "the rollback counter is missing" });
});

test("a counter with no key is refused, and nothing is made", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  const counter = memoryCounter();
  await counter.write(3n);
  await assert.rejects(makeTouchIdStore(d, enclave, counter).wrapKey(), { kind: "state" });
  assert.equal(enclave.made, 0);
});

test("the counter only goes up, and one that does not advance is refused", async () => {
  const d = dir();
  const counter = memoryCounter();
  const store = makeTouchIdStore(d, fakeEnclave(), counter);
  await store.wrapKey();
  await store.commitRollbackCounter(5n);
  await store.commitRollbackCounter(2n);
  assert.equal(await store.rollbackCounter(), 5n);
  const e = dir();
  const forgetful = makeTouchIdStore(e, fakeEnclave(), memoryCounter({ forgets: true }));
  await assert.rejects(forgetful.commitRollbackCounter(1n), { kind: "state" });
});

test("a damaged key file is refused as state, before the enclave is asked, and kept", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  const counter = memoryCounter();
  await makeTouchIdStore(d, enclave, counter).wrapKey();
  const good = readFileSync(join(d, KEY_FILE));
  const cases = [
    good.subarray(0, good.length - 1),
    Buffer.concat([good, Buffer.from([0])]),
    Buffer.from([0, 0]),
    (() => { const b = Buffer.from(good); b.writeUInt16BE(64, 2 + 32); return b; })(),
  ];
  for (const bad of cases) {
    writeFileSync(join(d, KEY_FILE), bad);
    const before = enclave.agreed;
    await assert.rejects(makeTouchIdStore(d, enclave, counter).wrapKey(), { kind: "state" });
    assert.equal(enclave.agreed, before, "the enclave is not asked");
    assert.deepEqual(readFileSync(join(d, KEY_FILE)), bad);
  }
});

test("a key of the wrong shape from the enclave is refused and not kept", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  enclave.create = async () => ({ blob: sha("b"), public: point("p").subarray(0, 64), peer: point("q") });
  await assert.rejects(makeTouchIdStore(d, enclave, memoryCounter()).wrapKey(), { kind: "state" });
  assert.equal(existsSync(join(d, KEY_FILE)), false);
});

test("Touch ID's refusals: only the public codes are named", () => {
  const la = "com.apple.LocalAuthentication";
  const kinds = (domain, code, creating = false) => {
    const e = refusal(domain, code, creating);
    return [e.kind, e.reason];
  };
  assert.deepEqual(kinds(la, -8), ["storeUnavailable", "fingerLocked"]);
  for (const c of [-2, -4, -9, -1004]) assert.deepEqual(kinds(la, c), ["storeUnavailable", "cancelled"]);
  for (const c of [-5, -6, -7]) assert.deepEqual(kinds(la, c), ["deviceNotSecureEnough", "noTouchId"]);
  assert.deepEqual(kinds(la, -1), ["storeUnavailable", "fingerNotMatched"]);
  assert.deepEqual(kinds("NSOSStatusErrorDomain", -128), ["storeUnavailable", "cancelled"]);
  assert.deepEqual(kinds("CryptoTokenKit", -3), ["storeUnavailable", "touchIdFailed: CryptoTokenKit -3"]);
  assert.deepEqual(kinds(la, -8, true), ["deviceNotSecureEnough", `noSecureEnclave: ${la} -8`]);
});

test("off a Mac, every call is deviceNotSecureEnough unsupportedSystem", { skip: process.platform === "darwin" }, async () => {
  const store = touchIdStore(dir(), "com.example.tacenta-node-touch");
  for (const call of [store.wrapKey(), store.rollbackCounter(), store.commitRollbackCounter(1n)]) {
    await assert.rejects(call, { kind: "deviceNotSecureEnough", reason: "unsupportedSystem" });
  }
});

test("the real Secure Enclave reopens the same key and refuses a changed one", { skip: process.platform !== "darwin" }, async () => {
  const d = dir();
  const open = () => makeTouchIdStore(d, osascriptEnclave(false), memoryCounter());
  let key;
  try {
    key = await open().wrapKey();
  } catch (e) {
    // A Mac with no Secure Enclave (an Intel runner).
    if (e.kind === "deviceNotSecureEnough") return;
    throw e;
  }
  const counter = memoryCounter();
  await counter.write(0n);
  const again = () => makeTouchIdStore(d, osascriptEnclave(false), counter);
  assert.deepEqual(await again().wrapKey(), key, "a new store, the same key");
  const good = readFileSync(join(d, KEY_FILE));
  const blobLen = good.readUInt16BE(0);
  const other = Buffer.from(good);
  other[2 + blobLen + 2 + 10] ^= 1;
  writeFileSync(join(d, KEY_FILE), other);
  await assert.rejects(again().wrapKey(), { kind: "state", message: /did not give back/ });
  for (const at of [0, 41, 60, blobLen >> 1, blobLen - 1]) {
    const bad = Buffer.from(good);
    bad[2 + at] ^= 1;
    writeFileSync(join(d, KEY_FILE), bad);
    await assert.rejects(again().wrapKey(), `a blob changed at ${at} is refused`);
  }
});

// The store's own key, made as it makes it: used with prompts forbidden, it
// must refuse for want of a finger, where the plain key above agrees.
test("the key needs a finger", { skip: process.platform !== "darwin" }, async (t) => {
  const use = async (enclave) => {
    const { blob } = await enclave.create();
    const script = fileURLToPath(new URL("../test-support/touch-no-prompt.js", import.meta.url));
    const r = spawnSync("/usr/bin/osascript", ["-l", "JavaScript", script, Buffer.from(blob).toString("base64")], {
      encoding: "utf8",
      timeout: 30_000,
    });
    return r.stdout.trim() || r.stderr;
  };
  let plain;
  try {
    plain = await use(osascriptEnclave(false));
  } catch (e) {
    if (e.kind === "deviceNotSecureEnough") return; // no Secure Enclave
    throw e;
  }
  assert.equal(plain, "agreed", "the control: this check can see a key that needs none");
  let finger;
  try {
    finger = await use(osascriptEnclave());
  } catch (e) {
    if (e.kind !== "deviceNotSecureEnough") throw e;
    return t.skip("this Mac has no finger set up");
  }
  assert.match(finger, /^agree refused: com\.apple\.LocalAuthentication /);
});

// A stand-in for osascript that gives a fixed answer and exit code.
function fakeOsascript(answer, code = 0) {
  const d = dir();
  const program = join(d, "osascript");
  writeFileSync(program, `#!${process.execPath}\nprocess.stdin.resume();process.stdin.on("end",()=>{process.stdout.write(${JSON.stringify(answer)});process.exit(${code});});\n`);
  chmodSync(program, 0o755);
  return program;
}
const shared = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 5) & 0xff);
const sharedHex = Buffer.from(shared).toString("hex");
const some = new Uint8Array(65);

// These stand a script in for osascript, which Windows can't start.
const shebang = process.platform === "win32" && "needs a #! script";

test("the shared secret is read as exactly 64 hex digits, high nibble first", { skip: shebang }, async () => {
  const agree = (answer, code) => osascriptEnclave(false, fakeOsascript(answer, code)).agree(some, some, some);
  assert.deepEqual(await agree(`shared:${sharedHex}\n`), shared);
  assert.deepEqual(await agree(`shared:${sharedHex}`), shared);
  for (const bad of [`shared:${sharedHex.slice(2)}\n`, `shared:${sharedHex}Z`, `shared:${sharedHex}0\n`, `shared:${sharedHex.slice(0, 63)}g\n`]) {
    await assert.rejects(agree(bad), { kind: "state" }, bad);
  }
  await assert.rejects(agree(`shared:${sharedHex}\n`, 1), { kind: "state" }, "a failed run is refused");
});

test("the script's other answers: a refusal keeps its kind; anything else is state", { skip: shebang }, async () => {
  const create = (answer) => osascriptEnclave(false, fakeOsascript(answer)).create();
  const la = "com.apple.LocalAuthentication";
  await assert.rejects(create(JSON.stringify({ error: { domain: la, code: -8, creating: true } })), { kind: "deviceNotSecureEnough" });
  const agree = (answer) => osascriptEnclave(false, fakeOsascript(answer)).agree(some, some, some);
  await assert.rejects(agree(JSON.stringify({ error: { domain: la, code: -8, creating: false } })), { kind: "storeUnavailable", reason: "fingerLocked" });
  await assert.rejects(agree(JSON.stringify({ different: true })), { kind: "state", message: /did not give back/ });
  await assert.rejects(create(JSON.stringify({ noBlob: true })), { kind: "deviceNotSecureEnough" });
  for (const bad of ["null", "[]", "7", "not json", JSON.stringify({ error: { domain: "", code: 0 } })]) {
    await assert.rejects(create(bad), { kind: "state" }, bad);
  }
});

test("the wrapping key is the HMAC of the label under the shared secret, as in the Rust store", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  enclave.agree = async () => shared.slice();
  const key = await makeTouchIdStore(d, enclave, memoryCounter()).wrapKey();
  const expected = createHmac("sha256", shared).update("tacenta:state-wrap-key:v1").digest();
  assert.deepEqual(Buffer.from(key), expected);
  // A fixed answer the Rust store's test checks too, so both derive alike.
  assert.equal(Buffer.from(key).toString("hex"), "f9b53f5c40c9b1036b4ab40b9e00b56bd7c943a633e8c40423eb3aefcaecbd9c");
});

test("a key file with parts of the wrong size is refused", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  const counter = memoryCounter();
  await counter.write(0n);
  const part = (n) => { const b = Buffer.alloc(2 + n, 1); b.writeUInt16BE(n, 0); return b; };
  for (const [pub, peer] of [[64, 66], [66, 64], [65, 64], [64, 65]]) {
    writeFileSync(join(d, KEY_FILE), Buffer.concat([part(32), part(pub), part(peer)]));
    await assert.rejects(makeTouchIdStore(d, enclave, counter).wrapKey(), { kind: "state" }, `${pub}/${peer}`);
  }
  assert.equal(enclave.agreed, 0);
});

test("Touch ID's codes count only from its own domain", () => {
  assert.deepEqual([refusal("Other", -8, false).kind, refusal("Other", -8, false).reason], ["storeUnavailable", "touchIdFailed: Other -8"]);
  assert.equal(refusal("Other", -6, false).kind, "storeUnavailable");
});

test("one store asks the enclave once, and two calls at once make one key", async () => {
  const d = dir();
  const enclave = fakeEnclave();
  enclave.agree = async (...a) => { enclave.agreed += 1; await new Promise((r) => setTimeout(r, 20)); return sha(...a); };
  const store = makeTouchIdStore(d, enclave, memoryCounter());
  const [a, b] = await Promise.all([store.wrapKey(), store.wrapKey()]);
  assert.deepEqual(a, b);
  await store.wrapKey();
  assert.equal(enclave.made, 1);
  assert.equal(enclave.agreed, 1);
});

test("a count past 64 bits is refused and not written", async () => {
  const d = dir();
  const counter = memoryCounter();
  const store = makeTouchIdStore(d, fakeEnclave(), counter);
  await store.wrapKey();
  await assert.rejects(store.commitRollbackCounter(0x1_0000_0000_0000_0000n), { kind: "state" });
  assert.equal(await counter.read(), 0n);
});
