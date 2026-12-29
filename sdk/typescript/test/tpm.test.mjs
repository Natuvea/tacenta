// tpmStore with a fake chip and an in-memory counter; and, when asked
// (TACENTA_REAL_TPM=1, on Linux with a TPM this user may use), on the real
// chip. The real run spends one guess of the chip's limit.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { makeTpmStore, refusal, shortestPin, shortestPinOn, parseLimits, parseWindowsLimits, validPin, tpmStore, tpmShortestPin } =
  await import("../dist/tpm.js");
const tbs = await import("../dist/tbs.js");

const GOOD = { lockoutAuthSet: true, ownerAuthSet: false, inLockout: false, maxAuthFail: 32n, lockoutInterval: 7200n, manufacturer: 0x494e5443 };
// Windows' usual settings, as measured: 31 wrong PINs, then one every ten minutes.
const WINDOWS = { ...GOOD, maxAuthFail: 31n, lockoutInterval: 600n, manufacturer: 0x49465800 };
const sha = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return Uint8Array.from(h.digest());
};

function fakeChip(limits) {
  const chip = {
    made: 0,
    hmacs: 0,
    async limits() {
      if (typeof limits === "string") throw Object.assign(new Error(limits), { kind: "deviceNotSecureEnough", reason: limits });
      return limits;
    },
    async create(pin) {
      chip.made += 1;
      const seed = sha("seed", String(chip.made));
      return { pub: Uint8Array.from(Buffer.from("public")), priv: Uint8Array.from(Buffer.concat([seed, sha(pin)])) };
    },
    async hmac(pub, priv, pin, data) {
      chip.hmacs += 1;
      if (!Buffer.from(priv.subarray(32)).equals(Buffer.from(sha(pin)))) {
        throw Object.assign(new Error("wrongPin"), { kind: "storeUnavailable", reason: "wrongPin" });
      }
      return sha(priv.subarray(0, 32), data);
    },
  };
  return chip;
}

function memoryCounter() {
  let v;
  return { async read() { return v; }, async write(x) { v = x; } };
}

const dirs = [];
function dir() {
  const d = mkdtempSync(join(tmpdir(), "tpm-store-test-"));
  dirs.push(d);
  return d;
}
test.after(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

test("the same chip and PIN give the same key after a restart", async () => {
  const d = dir();
  const counter = memoryCounter();
  const first = makeTpmStore(d, "123456", fakeChip(GOOD), counter);
  const key = await first.wrapKey();
  assert.deepEqual(await first.wrapKey(), key);
  await first.commitRollbackCounter(1n);
  const chip = fakeChip(GOOD);
  const again = makeTpmStore(d, "123456", chip, counter);
  assert.deepEqual(await again.wrapKey(), key);
  assert.equal(chip.made, 0, "no second key is made");
  assert.equal(await again.rollbackCounter(), 1n);
});

test("a wrong PIN gives no key and is not cached", async () => {
  const d = dir();
  const counter = memoryCounter();
  const key = await makeTpmStore(d, "123456", fakeChip(GOOD), counter).wrapKey();
  const wrong = makeTpmStore(d, "654321", fakeChip(GOOD), counter);
  for (let i = 0; i < 2; i++) await assert.rejects(wrong.wrapKey(), { kind: "storeUnavailable", reason: "wrongPin" });
  assert.deepEqual(await makeTpmStore(d, "123456", fakeChip(GOOD), counter).wrapKey(), key);
});

test("a chip that fails its checks makes nothing", async () => {
  const cases = [
    ["noTpm", "noTpm"],
    ["tpmNotAllowed", "tpmNotAllowed"],
    ["addonMissing", "addonMissing"],
    [{ ...GOOD, lockoutAuthSet: false }, "tpmChecksFailed"],
    [{ ...GOOD, ownerAuthSet: true }, "tpmChecksFailed"],
    [{ ...GOOD, maxAuthFail: 0n }, "tpmChecksFailed"],
    [{ ...GOOD, lockoutInterval: 0n }, "tpmChecksFailed"],
    [{ ...GOOD, lockoutInterval: 6n }, "tpmChecksFailed"],
    [{ ...GOOD, manufacturer: 0x49424d00 }, "softwareTpm"],
  ];
  for (const [limits, reason] of cases) {
    const d = dir();
    const counter = memoryCounter();
    const chip = fakeChip(limits);
    await assert.rejects(makeTpmStore(d, "123456", chip, counter).wrapKey(), { kind: "deviceNotSecureEnough", reason });
    assert.equal(chip.made, 0, reason);
    assert.equal(await counter.read(), undefined, reason);
    assert.equal(existsSync(join(d, "tpm-key.v1")), false);
  }
});

test("the limit sits where the documentation says", () => {
  const at = (s) => ({ ...GOOD, lockoutInterval: s });
  assert.equal(shortestPin(at(632n)), 6);
  assert.equal(shortestPin(at(631n)), 7);
  assert.equal(shortestPin(at(64n)), 7);
  assert.equal(shortestPin(at(63n)), 8);
  assert.equal(shortestPin(at(7n)), 8);
  assert.equal(shortestPin(at(6n)), undefined);
  assert.equal(refusal(at(6n)), "tpmChecksFailed");
  assert.equal(refusal(at(7n)), undefined);
  assert.equal(shortestPin(GOOD), 6);
  assert.equal(shortestPin(WINDOWS), 7);
  assert.equal(refusal(WINDOWS), undefined);
  assert.equal(refusal(GOOD), undefined);
  for (const m of [0x49424d00, 0x49424d20]) assert.equal(refusal({ ...GOOD, manufacturer: m }), "softwareTpm");
});

test("a PIN shorter than the chip needs makes no key, but an old key opens", async () => {
  const d = dir();
  const counter = memoryCounter();
  const chip = fakeChip(WINDOWS);
  await assert.rejects(makeTpmStore(d, "123456", chip, counter).wrapKey(), { kind: "storeUnavailable", reason: "pinTooShort" });
  assert.equal(chip.made, 0);
  assert.equal(chip.hmacs, 0);
  assert.equal(await counter.read(), undefined);
  await makeTpmStore(d, "1234567", fakeChip(WINDOWS), counter).wrapKey();
  const old = dir();
  const c2 = memoryCounter();
  const key = await makeTpmStore(old, "123456", fakeChip(GOOD), c2).wrapKey();
  assert.deepEqual(await makeTpmStore(old, "123456", fakeChip(WINDOWS), c2).wrapKey(), key);
});

test("the shortest PIN is read from the chip without a guess", async () => {
  const chip = fakeChip(GOOD);
  assert.equal(await shortestPinOn(chip), 6);
  assert.equal(chip.hmacs, 0);
  assert.equal(await shortestPinOn(fakeChip(WINDOWS)), 7);
  assert.equal(await shortestPinOn(fakeChip({ ...WINDOWS, inLockout: true })), 7);
  for (const [limits, reason] of [
    [{ ...GOOD, manufacturer: 0x49424d00 }, "softwareTpm"],
    ["noTpm", "noTpm"],
    [{ ...GOOD, lockoutInterval: 6n }, "tpmChecksFailed"],
  ]) {
    await assert.rejects(shortestPinOn(fakeChip(limits)), { kind: "deviceNotSecureEnough", reason });
  }
});

test("a locked chip is retried later and spends no guess", async () => {
  const chip = fakeChip({ ...GOOD, inLockout: true });
  await assert.rejects(makeTpmStore(dir(), "123456", chip, memoryCounter()).wrapKey(), {
    kind: "storeUnavailable",
    reason: "pinLocked",
  });
  assert.equal(chip.hmacs, 0);
});

test("a lost counter or a lost key is refused; a stopped first run starts again", async () => {
  const d = dir();
  const counter = memoryCounter();
  const s = makeTpmStore(d, "123456", fakeChip(GOOD), counter);
  await s.wrapKey();
  await s.commitRollbackCounter(1n);
  const lost = makeTpmStore(d, "123456", fakeChip(GOOD), memoryCounter());
  await assert.rejects(lost.rollbackCounter(), { kind: "state" });
  await assert.rejects(lost.commitRollbackCounter(2n), { kind: "state" });
  unlinkSync(join(d, "tpm-key.v1"));
  await assert.rejects(makeTpmStore(d, "123456", fakeChip(GOOD), counter).wrapKey(), { kind: "state" });

  const zero = memoryCounter();
  await zero.write(0n);
  await makeTpmStore(dir(), "123456", fakeChip(GOOD), zero).wrapKey();
});

test("a malformed key file is refused", async () => {
  for (const hex of ["", "000000", "00000000" + "7879", "00000002" + "7879", "00000009" + "7879"]) {
    const d = dir();
    writeFileSync(join(d, "tpm-key.v1"), Buffer.from(hex, "hex"));
    await assert.rejects(makeTpmStore(d, "123456", fakeChip(GOOD), memoryCounter()).wrapKey(), { kind: "state" }, hex);
  }
});

test("only digit PINs of six to thirty-two are taken", () => {
  for (const good of ["123456", "0000000000", "9".repeat(32)]) assert.ok(validPin(good));
  for (const bad of ["", "12345", "12345a", "123 456", "１２３４５６", "1".repeat(33), "1".repeat(65), "123456\n", undefined, null, 123456, ["123456"]]) {
    assert.ok(!validPin(bad), bad);
    assert.throws(() => makeTpmStore(dir(), bad, fakeChip(GOOD), memoryCounter()), { kind: "invalidArgument" });
  }
});

test("the chip report is read strictly", () => {
  const report =
    "TPM2_PT_PERMANENT:\n  ownerAuthSet:              0\n  lockoutAuthSet:            1\n  inLockout:                 0\nTPM2_PT_MAX_AUTH_FAIL: 0x20\nTPM2_PT_LOCKOUT_INTERVAL: 0x1C20\nTPM2_PT_MANUFACTURER:\n  raw: 0x494E5443\n  value: \"INTC\"\n";
  assert.deepEqual(parseLimits(report), GOOD);
  assert.throws(() => parseLimits(report.replace("  raw: 0x494E5443\n", "")));
  assert.throws(() => parseLimits(report.replace("  lockoutAuthSet:            1\n", "")));
  assert.throws(() => parseLimits(report.replace("lockoutAuthSet:            1", "lockoutAuthSet: 2")));
  assert.throws(() => parseLimits(report.replace("0x1C20", "zz")));
});

test("the Windows chip report is read strictly", () => {
  const report = [
    [0x105, 0x49465800],
    [0x200, 0b100],
    [0x20e, 0],
    [0x20f, 31],
    [0x210, 600],
  ];
  assert.deepEqual(parseWindowsLimits(report), WINDOWS);
  const flags = (p) => parseWindowsLimits(report.map(([q, v]) => [q, q === 0x200 ? p : v]));
  assert.ok(flags(1).ownerAuthSet && !flags(1).lockoutAuthSet);
  assert.ok(flags(1 << 9).inLockout);
  for (const p of [0x105, 0x200, 0x20f, 0x210]) {
    assert.throws(() => parseWindowsLimits(report.filter(([q]) => q !== p)), { kind: "state" }, String(p));
  }
});

// The same bytes as the Rust head's tests in tpm_store/tbs.rs.
test("a TPM command is laid out as the specification says", () => {
  const c = tbs.hmac(0x80000001, Buffer.from("123456"), Buffer.from("ab"));
  assert.equal(
    Buffer.from(c).toString("hex"),
    "8002" + "00000027" + "00000155" + "80000001" + "0000000f" + "40000009" + "0000" + "01" + "0006" +
      Buffer.from("123456").toString("hex") + "0002" + "6162" + "000b",
  );
  assert.equal(Buffer.from(tbs.getCapability(0x200, 18)).toString("hex"), "8001" + "00000016" + "0000017a" + "00000006" + "00000200" + "00000012");
  const create = Buffer.from(tbs.create(tbs.SRK, Buffer.from("123456"))).toString("hex");
  // The key's template: keyedhash, SHA-256, the attributes (no noDA), HMAC-SHA-256.
  assert.ok(create.includes("0008000b00040072" + "0000" + "0005000b" + "0000"), create);
  assert.equal(tbs.KEY_ATTRIBUTES & (1 << 10), 0);
});

test("TPM answers are read strictly", () => {
  const answer = (tag, rc, body) => {
    const b = Buffer.alloc(10);
    b.writeUInt16BE(tag, 0);
    b.writeUInt32BE(10 + body.length, 2);
    b.writeUInt32BE(rc, 6);
    return Uint8Array.from(Buffer.concat([b, Buffer.from(body)]));
  };
  assert.deepEqual(tbs.parseProperties(answer(0x8001, 0, [1, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 2, 0x0f, 0, 0, 0, 31])), [[0x20f, 31]]);
  const short = answer(0x8001, 0, [1, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 2, 0x0f, 0, 0, 0, 31]).subarray(0, 26);
  assert.throws(() => tbs.parseProperties(short));
  assert.throws(() => tbs.parseHmac(answer(0x8002, 0x98e, [])), (e) => e.rc === 0x98e);
  const ok = [0, 0, 0, 34, 0, 32, ...new Array(32).fill(7), 0, 0, 1, 0, 0];
  assert.deepEqual(tbs.parseHmac(answer(0x8002, 0, ok)), new Uint8Array(32).fill(7));
  assert.throws(() => tbs.parseHmac(answer(0x8002, 0, [0, 0, 0, 33, 0, 31, ...new Array(31).fill(7)])));
  assert.throws(() => tbs.parseHmac(answer(0x8003, 0, ok)));
  for (const rc of [0x8e, 0x98e, 0xa8e, 0x88e]) assert.ok(tbs.isAuthFail(rc), rc.toString(16));
  for (const rc of [0x9a2, 0x8b, 0x1ce, 0x921, 0x0e, 0x10e, 0x1098e]) assert.ok(!tbs.isAuthFail(rc), rc.toString(16));
  const created = tbs.parseCreate(answer(0x8002, 0, [0, 0, 0, 10, 0, 3, 1, 2, 3, 0, 2, 9, 9, 0xee]));
  assert.deepEqual([...created.priv], [0, 3, 1, 2, 3]);
  assert.deepEqual([...created.pub], [0, 2, 9, 9]);
  assert.ok(tbs.isOneTpm2b(created.pub) && tbs.isOneTpm2b(created.priv));
  assert.ok(!tbs.isOneTpm2b(Uint8Array.from([0, 2, 9])) && !tbs.isOneTpm2b(Uint8Array.from([0, 1, 9, 9])));
  assert.ok(!tbs.isOneTpm2b(Uint8Array.from([0, 0])));
});

test("off Linux and Windows the store says so", { skip: ["linux", "win32"].includes(process.platform) }, async () => {
  await assert.rejects(tpmStore(dir(), "com.example.t", "123456").wrapKey(), {
    kind: "deviceNotSecureEnough",
    reason: "unsupportedSystem",
  });
  await assert.rejects(tpmShortestPin(), { kind: "deviceNotSecureEnough", reason: "unsupportedSystem" });
});

test("on a real chip", { skip: process.env.TACENTA_REAL_TPM !== "1" }, async () => {
  const { makeTpmStore: make } = await import("../dist/tpm.js");
  const realChip = (await import("../dist/tpm.js")).tpmStoreChipForTests;
  assert.ok(realChip, "the real chip is reachable for tests");
  const d = dir();
  const counter = memoryCounter();
  const key = await make(d, "24681357", realChip, counter).wrapKey();
  assert.deepEqual(await make(d, "24681357", realChip, counter).wrapKey(), key);
  await assert.rejects(make(d, "13572468", realChip, counter).wrapKey(), { kind: "storeUnavailable", reason: "wrongPin" });
  assert.ok(!readFileSync(join(d, "tpm-key.v1")).includes(Buffer.from("24681357")));
  if (process.env.TACENTA_RUST_KEY_DIR) {
    // A key file the Rust head made, with its key, opens to the same key here.
    const rust = make(process.env.TACENTA_RUST_KEY_DIR, "24681357", realChip, memoryCounter());
    assert.equal(Buffer.from(await rust.wrapKey()).toString("hex"), process.env.TACENTA_RUST_KEY_HEX);
  }
});

// Needs a logged-in Windows session (over ssh with a key there is no
// Credential Manager). Leaves the item "tacenta/<service>/..." to remove.
test("the counter round-trips through Credential Manager", { skip: process.env.TACENTA_REAL_KEYCHAIN !== "1" || process.platform !== "win32" }, async () => {
  const { keychainCounter } = await import("../dist/keychain.js");
  const c = keychainCounter(process.env.TACENTA_KEYCHAIN_SERVICE ?? "test.ts-counter");
  await c.write(0n);
  assert.equal(await c.read(), 0n);
  await c.write(41n);
  assert.equal(await c.read(), 41n);
});
