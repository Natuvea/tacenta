// What ships must lack the test harness: the module built with
// `npm run build:wasm` (no harness feature) exposes no tenant creation, and
// the package's file list carries no harness code. Runs only when
// TACENTA_SHIPPED=1, against that build, so `npm test` on a harness build
// does not fail it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const shipped = process.env.TACENTA_SHIPPED === "1";

test("the shipped module has no tenant creation", { skip: !shipped }, async () => {
  const { TacentaHandle } = await import("../wasm/tacenta.js");
  assert.equal(TacentaHandle.prototype.signUpTenant, undefined, "signUpTenant is the harness's, not the package's");
});

test("the package carries no harness file", { skip: !shipped }, () => {
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: path.join(here, ".."),
    encoding: "utf8",
  });
  const files = JSON.parse(out)[0].files.map((f) => f.path);
  assert.ok(files.length > 0, "npm pack lists files");
  assert.deepEqual(files.filter((f) => /harness/.test(f)), [], "no harness file in the tarball");
});

test("the shipped module has no harness-only client call", { skip: !shipped }, async () => {
  const { Client } = await import("../wasm/tacenta.js");
  assert.equal(Client.prototype.awaitingReceipt, undefined, "awaitingReceipt is the harness's, not the package's");
  assert.equal(Client.prototype.find, undefined, "find is the harness's since increment 17");
  assert.equal(Client.prototype.changePassword, undefined, "a password changes on the phone");
  assert.equal(Client.prototype.setPush, undefined, "push wakes a phone, never a Node app");
  const { ContactChecks, Devices } = await import("../wasm/tacenta.js");
  assert.equal(ContactChecks.prototype.check, undefined, "checking contacts happens on the phone");
  assert.equal(ContactChecks.prototype.checkByCall, undefined, "a call check too");
  assert.equal(typeof ContactChecks.prototype.list, "function", "a computer lists who was checked");
  for (const m of ["add", "moveTo", "keepSignedIn", "remove", "backUp", "changePassword", "newWords"]) {
    assert.equal(Devices.prototype[m], undefined, `Devices.${m} is the phone's`);
  }
  for (const m of ["profile", "signOut"]) assert.equal(typeof Devices.prototype[m], "function", `a computer has Devices.${m}`);
});

test("the shipped module signs a computer in and nothing else", { skip: !shipped }, async () => {
  const { TacentaHandle } = await import("../wasm/tacenta.js");
  for (const m of ["signUp", "resumeSignUp", "signIn", "moveToThisPhone", "recoverOnThisPhone"]) {
    assert.equal(TacentaHandle.prototype[m], undefined, `${m}: a Node app is never a phone (decision 0162)`);
  }
  for (const m of ["signUpWithoutPhone", "signInWithoutPhone"]) {
    assert.equal(TacentaHandle.prototype[m], undefined, `${m}: every account is a phone's (increment 17)`);
  }
  assert.equal(typeof TacentaHandle.prototype.signInComputer, "function", "a computer signs in for its phone to add");
});

test("every module the package imports is in the package", { skip: !shipped }, async () => {
  const { readFile } = await import("node:fs/promises");
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: path.join(here, ".."),
    encoding: "utf8",
  });
  const files = new Set(JSON.parse(out)[0].files.map((f) => f.path));
  const missing = [];
  for (const f of files) {
    if (!f.startsWith("dist/") || !f.endsWith(".js")) continue;
    const source = await readFile(path.join(here, "..", f), "utf8");
    for (const [, spec] of source.matchAll(/from\s+"(\.{1,2}\/[^"]+)"/g)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(f), spec));
      if (!files.has(target)) missing.push(`${f} imports ${spec}`);
    }
  }
  assert.deepEqual(missing, [], "an import the tarball does not carry");
});
