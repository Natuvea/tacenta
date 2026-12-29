// The TypeScript head checks itself against the surface manifest (decision
// 0090, choice 6): every symbol the manifest says this head exposes must be
// a method on the built package, and every public method on the package's
// two classes must be in the manifest, so the head can neither fall behind
// the manifest nor grow past it unrecorded. What the package exports at all
// is a fixed list, so nothing else reaches an app unnoticed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(path.join(here, "../../surface.json"), "utf8"));

function methodsOf(cls) {
  const names = new Set();
  for (const owner of [cls, cls.prototype]) {
    for (const name of Object.getOwnPropertyNames(owner)) {
      if (["length", "name", "prototype", "constructor"].includes(name)) continue;
      names.add(name);
    }
  }
  return names;
}

test("the TypeScript head matches the manifest, both ways", async () => {
  const { Tenant, Client } = await import("../dist/index.js");
  const classes = { Tenant, Client };
  // Contacts and Devices are interfaces an app gets from the client, so
  // their members are read from the declarations the package ships.
  const declarations = readFileSync(path.join(here, "../dist/index.d.ts"), "utf8");
  const interfaceMembers = (name) => {
    const m = declarations.match(new RegExp(`export interface ${name} \\{([\\s\\S]*?)\\n\\}`));
    return m ? new Set([...m[1].matchAll(/^\s+(\w+)\(/gm)].map((x) => x[1])) : undefined;
  };
  const inManifest = new Map(Object.keys(classes).map((k) => [k, new Set()]));
  const unlisted = manifest.unlisted.typescript ?? {};
  for (const key of Object.keys(unlisted)) {
    if (key === "about") continue;
    const [cls, name] = key.split(".");
    inManifest.get(cls).add(name);
  }
  const missing = [];
  for (const object of manifest.objects) {
    for (const call of object.calls) {
      if (!call.typescript) continue;
      const [cls, name] = call.typescript.split(".");
      if (classes[cls]) {
        inManifest.get(cls).add(name);
        if (!methodsOf(classes[cls]).has(name)) missing.push(call.typescript);
      } else if (!interfaceMembers(cls)?.has(name)) {
        missing.push(call.typescript);
      }
    }
  }
  assert.deepEqual(missing, [], "manifest names symbols the package lacks");
  for (const [cls, ctor] of Object.entries(classes)) {
    const extra = [...methodsOf(ctor)].filter((n) => !inManifest.get(cls).has(n));
    assert.deepEqual(extra, [], `${cls} exposes methods the manifest does not list`);
  }
  for (const cls of ["Contacts", "Devices"]) {
    const listed = new Set(
      manifest.objects.flatMap((o) => o.calls).map((c) => c.typescript).filter((t) => t?.startsWith(`${cls}.`)).map((t) => t.split(".")[1]),
    );
    const extra = [...(interfaceMembers(cls) ?? [])].filter((n) => !listed.has(n));
    assert.deepEqual(extra, [], `${cls} declares members the manifest does not list`);
  }
});

test("the TypeScript error kinds match the manifest, both ways", async () => {
  const { TacentaError, ERROR_KINDS } = await import("../dist/index.js");
  assert.equal(typeof TacentaError, "function", "TacentaError is exported");
  // ERROR_KINDS is the one list the ErrorKind type and the runtime check
  // both derive from, so comparing it is comparing both.
  const named = manifest.errors.kinds.map((k) => JSON.parse(k.typescript));
  assert.deepEqual([...ERROR_KINDS].sort(), [...named].sort(), "ERROR_KINDS and the manifest differ");
});

test("the package exports only the app surface", async () => {
  const exported = Object.keys(await import("../dist/index.js")).sort();
  assert.deepEqual(exported, [
    "Client",
    "DEFAULT_SERVER",
    "ERROR_KINDS",
    "Message",
    "TacentaError",
    "Tenant",
    "WELL_KNOWN_PATH",
    "fileStateSink",
    "touchIdStore",
    "tpmShortestPin",
    "tpmStore",
    "validPin",
  ]);
});

// `instanceof TacentaError` is how an app tells the SDK's errors from its own.
test("every exported function throws only a TacentaError", async () => {
  const sdk = await import("../dist/index.js");
  const { makeTpmStore } = await import("../dist/tpm.js");
  const { makeTouchIdStore } = await import("../dist/mac.js");
  const { keychainCounter } = await import("../dist/keychain.js");
  const onError = async (call) => {
    try {
      await call();
      return undefined;
    } catch (e) {
      return e;
    }
  };
  const odd = [undefined, null, 7, "", {}];
  const refused = [];
  for (const bad of odd) {
    refused.push(
      [`tpmStore ${bad}`, await onError(() => makeTpmStore("dir", bad, {}, {}))],
      [`tpmStore dir ${bad}`, await onError(() => makeTpmStore(bad, "123456", {}, {}))],
      [`touchIdStore ${bad}`, await onError(() => makeTouchIdStore(bad, {}, {}))],
      [`service ${bad}`, await onError(() => keychainCounter(bad))],
      [`fileStateSink ${bad}`, await onError(() => sdk.fileStateSink(bad))],
      [`connect ${bad}`, await onError(() => sdk.Tenant.connect(bad))],
    );
    // No server is tacenta.com.
    if (bad !== undefined) {
      const key = `tct_${"0".repeat(64)}`;
      refused.push([`server ${bad}`, await onError(() => sdk.Tenant.connect(key, bad))]);
    }
    assert.equal(sdk.validPin(bad), false);
  }
  for (const [what, e] of refused) {
    assert.ok(e instanceof sdk.TacentaError, `${what}: ${e}`);
    assert.equal(e.kind, "invalidArgument", what);
  }
  // A folder that can't be read, a chip or a counter that fails its own way.
  const broken = async () => {
    throw new RangeError("odd");
  };
  const file = new URL(import.meta.url).pathname;
  for (const [what, call] of [
    ["the chip", () => makeTpmStore("dir", "123456", { limits: broken }, {}).wrapKey()],
    ["the counter", () => makeTouchIdStore("dir", {}, { read: broken }).rollbackCounter()],
    ["a sink's folder", () => sdk.fileStateSink(`${file}/state`).save(new Uint8Array(1))],
    ["a sink's file", () => sdk.fileStateSink(`${file}/state`).load()],
  ]) {
    const e = await onError(call);
    assert.ok(e instanceof sdk.TacentaError, `${what}: ${e}`);
    assert.equal(e.kind, "state", what);
  }
  const shortest = await onError(() => sdk.tpmShortestPin());
  assert.ok(shortest === undefined || shortest instanceof sdk.TacentaError, String(shortest));
});

test("TacentaError carries a reason", async () => {
  const { TacentaError } = await import("../dist/index.js");
  const e = new TacentaError("deviceNotSecureEnough", "m", "tpmNotAllowed");
  assert.equal(e.reason, "tpmNotAllowed");
  assert.equal(new TacentaError("state", "m").reason, undefined);
});
