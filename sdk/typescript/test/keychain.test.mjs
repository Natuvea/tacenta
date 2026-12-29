// The rollback counter's keychain item: what each system's tool answers and
// what it means. Only "not there" may be read as absent: were a locked or
// broken keychain read so, a first run would write a new zero over the real
// count. The same cases as the Rust head's (os_keychain.rs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

const { credentialManager, keychainCounter, secretTool, securityTool } = await import("../dist/keychain.js");
const skip = process.platform === "win32" && "needs a #! script";

/** A script in a tool's place: it notes its arguments and input, then answers as told. */
async function withTool(code, stdout, stderr, use) {
  const dir = mkdtempSync(join(tmpdir(), "tacenta-keychain-tool-"));
  try {
    writeFileSync(join(dir, "out"), stdout);
    writeFileSync(join(dir, "err"), stderr);
    const tool = join(dir, "tool");
    writeFileSync(tool, `#!/bin/sh\ncd '${dir}' || exit 99\nprintf '%s\\n' "$@" > args\ncat > in\ncat out\ncat err >&2\nexit ${code}\n`);
    chmodSync(tool, 0o755);
    const got = await use(tool).catch((e) => ({ refused: e.kind, reason: e.reason }));
    return { got, saw: (what) => readFileSync(join(dir, what), "utf8") };
  } finally {
    // Read by `saw` first: every caller does so before the next tool.
    process.once("exit", () => rmSync(dir, { recursive: true, force: true }));
  }
}

const unavailable = { refused: "storeUnavailable", reason: "keyringLocked" };
const state = { refused: "state", reason: undefined };
/** A computer without `secret-tool`, but with a session bus. */
async function secretToolGone() {
  const bus = process.env.DBUS_SESSION_BUS_ADDRESS;
  process.env.DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/bus";
  try {
    return await secretTool("/nowhere/secret-tool").read("svc", "acc");
  } finally {
    if (bus === undefined) delete process.env.DBUS_SESSION_BUS_ADDRESS;
    else process.env.DBUS_SESSION_BUS_ADDRESS = bus;
  }
}
const locked = "security: SecKeychainItemCopyContent: User interaction is not allowed.";

test("what the Mac's security tool answers", { skip }, async () => {
  for (const [code, out, err, want] of [
    [0, "41\n", "", "41"],
    [44, "", "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.", undefined],
    [36, "", locked, unavailable],
    [1, "", "the keychain is LOCKED", unavailable],
    [37, "", "security: SecKeychainSearchCopyNext: A default keychain could not be found.", state],
    [1, "", "", state],
  ]) {
    const { got, saw } = await withTool(code, out, err, (t) => securityTool(t).read("svc", "acc"));
    assert.deepEqual(got, want, `${code} ${err}`);
    assert.equal(saw("args"), "find-generic-password\n-s\nsvc\n-a\nacc\n-w\n");
  }
  for (const [code, err, want] of [
    [0, "", undefined],
    [0, "password has been changed.", undefined],
    [0, "add-generic-password: returned Error -25299", state],
    [0, "the command failed", state],
    [1, "", state],
    [36, locked, unavailable],
    [0, "error: the keychain is locked", unavailable],
  ]) {
    const { got, saw } = await withTool(code, "", err, (t) => securityTool(t).write("svc", "acc", "42"));
    assert.deepEqual(got, want, `${code} ${err}`);
    // The value is on standard input, where no other process sees it.
    assert.equal(saw("args"), "-i\n");
    assert.equal(saw("in"), "add-generic-password -U -s svc -a acc -w 42\n");
  }
  await assert.rejects(securityTool("/nowhere/security").read("svc", "acc"), { kind: "deviceNotSecureEnough", reason: "addonMissing" });
  await assert.rejects(secretToolGone(), { kind: "deviceNotSecureEnough", reason: "addonMissing" });
  await assert.rejects(securityTool("/nowhere/security").write("svc", "acc", "1\ndelete"), { kind: "state" });
});

test("what Linux's secret-tool answers", { skip }, async () => {
  const bus = process.env.DBUS_SESSION_BUS_ADDRESS;
  process.env.DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/bus";
  const down = "secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY";
  try {
    for (const [code, out, err, want] of [
      [0, "41\n", "", "41"],
      [0, "41", "", "41"],
      [1, "", "", undefined],
      [1, "", down, unavailable],
      [0, "", "", unavailable],
      [2, "", "", unavailable],
      [1, "41\n", down, unavailable],
    ]) {
      const { got, saw } = await withTool(code, out, err, (t) => secretTool(t).read("svc", "acc"));
      assert.deepEqual(got, want, `${code} ${err}`);
      assert.equal(saw("args"), "lookup\nservice\nsvc\naccount\nacc\n");
    }
    for (const [code, want] of [[0, undefined], [1, unavailable]]) {
      const { got, saw } = await withTool(code, "", "", (t) => secretTool(t).write("svc", "acc", "42"));
      assert.deepEqual(got, want);
      assert.equal(saw("args"), "store\n--label=tacenta svc acc\nservice\nsvc\naccount\nacc\n");
      assert.equal(saw("in"), "42");
    }
    // No bus: secret-tool would answer as if the item were not there.
    delete process.env.DBUS_SESSION_BUS_ADDRESS;
    const { got } = await withTool(1, "", "", (t) => secretTool(t).read("svc", "acc"));
    assert.deepEqual(got, unavailable);
    const written = await withTool(0, "", "", (t) => secretTool(t).write("svc", "acc", "42"));
    assert.deepEqual(written.got, unavailable);
  } finally {
    if (bus === undefined) delete process.env.DBUS_SESSION_BUS_ADDRESS;
    else process.env.DBUS_SESSION_BUS_ADDRESS = bus;
  }
});

// The Windows helper is a powershell.exe; here a script takes its place.
test("what the Windows helper answers", { skip }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "tacenta-helper-"));
  const path = process.env.PATH;
  process.env.PATH = `${dir}:${path}`;
  writeFileSync(join(dir, "powershell.exe"), `#!/bin/sh\nread -r asked\n[ -s '${dir}/answer' ] && cat '${dir}/answer'\nexit 0\n`);
  chmodSync(join(dir, "powershell.exe"), 0o755);
  try {
    for (const [answer, want] of [
      ["N", undefined],
      ["V 3431", "41"],
      ["F 1312", unavailable],
      // The helper itself failed: there is nothing to unlock.
      ["", state],
      ["F OutOfMemoryException", state],
    ]) {
      writeFileSync(join(dir, "answer"), answer && `${answer}\n`);
      for (const call of want?.refused ? ["read", "write"] : ["read"]) {
        const got = await credentialManager[call]("svc", "acc", "42").catch((e) => ({ refused: e.kind, reason: e.reason }));
        assert.deepEqual(got, want, `${call}: ${answer}`);
        // Each answer is from a helper of its own.
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  } finally {
    process.env.PATH = path;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a service name cannot carry a command", () => {
  for (const bad of ["", ".x", "a b", "a\nadd", "a;b"]) {
    assert.throws(() => keychainCounter(bad), { kind: "invalidArgument" }, JSON.stringify(bad));
  }
  keychainCounter("com.example.a-w");
});

// Asked for by name, since it writes to the login keychain (its own item,
// removed after); the mac-stores CI job asks.
const real = process.platform === "darwin" && process.env.TACENTA_REAL_KEYCHAIN === "1";
test("the counter round-trips through the login keychain", { skip: !real }, async () => {
  const service = `com.tacenta.test.counter-${randomBytes(8).toString("hex")}`;
  const security = (...args) => spawnSync("/usr/bin/security", args);
  const c = keychainCounter(service);
  try {
    assert.equal(await c.read(), undefined);
    for (const n of [0n, 41n, 0xffff_ffff_ffff_ffffn]) {
      await c.write(n);
      assert.equal(await c.read(), n);
    }
    for (const bad of ["x1", "041", "18446744073709551616"]) {
      security("add-generic-password", "-U", "-s", service, "-a", "tpm-state-rollback-counter.v1", "-w", bad);
      await assert.rejects(c.read(), { kind: "state" }, bad);
    }
  } finally {
    security("delete-generic-password", "-s", service);
  }
  assert.equal(await c.read(), undefined);
});
