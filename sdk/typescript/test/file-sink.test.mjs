// What fileStateSink's file looks like to another user of the machine, and
// what a save does when something is already at a name it could use.
//
// The node test runner runs each file in its own process, so the umask set
// here applies to this file only. Under umask 000 a plain create yields 0666,
// which the probe file shows, so the 0600 checks are not the umask's doing.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, statSync, lstatSync, symlinkSync, chmodSync, mkdirSync, rmSync, unlinkSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { syncBuiltinESMExports } from "node:module";

const unix = process.platform !== "win32";
let root;
let fileStateSink;

before(async () => {
  ({ fileStateSink } = await import("../dist/index.js"));
  root = mkdtempSync(path.join(tmpdir(), "tacenta-file-sink-"));
  if (unix) process.umask(0o000);
});

after(() => {
  if (root) rmSync(root, { recursive: true, force: true });
});

function scratch(name) {
  const dir = path.join(root, name);
  mkdirSync(dir);
  return dir;
}

const mode = (p) => statSync(p).mode & 0o777;
const names = (dir) => readdirSync(dir).sort();

test("the state file is owner-only when created and when saved over a wider one", { skip: !unix }, async () => {
  const dir = scratch("modes");
  writeFileSync(path.join(dir, "probe"), "");
  assert.equal(mode(path.join(dir, "probe")), 0o666, "the umask was not relaxed");

  const fresh = fileStateSink(path.join(dir, "fresh.state"));
  await fresh.save(new TextEncoder().encode("one"));
  assert.equal(mode(path.join(dir, "fresh.state")), 0o600);
  await fresh.save(new TextEncoder().encode("two"));
  assert.equal(mode(path.join(dir, "fresh.state")), 0o600);
  assert.equal(new TextDecoder().decode(await fresh.load()), "two");

  const replaced = path.join(dir, "replaced.state");
  writeFileSync(replaced, "old");
  chmodSync(replaced, 0o644);
  await fileStateSink(replaced).save(new TextEncoder().encode("new"));
  assert.equal(mode(replaced), 0o600);
  assert.equal(readFileSync(replaced, "utf8"), "new");

  assert.deepEqual(names(dir), ["fresh.state", "probe", "replaced.state"], "a temporary file was left behind");
});

test("a link at the old staging name is not followed", { skip: !unix }, async () => {
  const dir = scratch("links");
  const victim = path.join(dir, "victim");
  writeFileSync(victim, "victim");
  chmodSync(victim, 0o644);
  const elsewhere = path.join(dir, "elsewhere");

  for (const [name, target] of [["live", victim], ["dangling", elsewhere]]) {
    const file = path.join(dir, `${name}.state`);
    symlinkSync(target, `${file}.tmp`);
    const sink = fileStateSink(file);
    await sink.save(new TextEncoder().encode("state"));
    assert.equal(new TextDecoder().decode(await sink.load()), "state");
    assert.ok(!lstatSync(file).isSymbolicLink(), "the link was renamed onto the sink's file");
    assert.equal(mode(file), 0o600);
  }

  assert.equal(readFileSync(victim, "utf8"), "victim", "what the link points at was written");
  assert.equal(mode(victim), 0o644, "what the link points at was changed in mode");
  assert.ok(!existsSync(elsewhere), "a file was created through the link");
});

test("a link at the name a save picks is not followed", { skip: !unix }, async () => {
  // The first temporary name is made predictable and a link is planted there;
  // the save must refuse that name and stage under another.
  const dir = scratch("picked");
  const victim = path.join(dir, "victim");
  writeFileSync(victim, "victim");
  chmodSync(victim, 0o644);
  const elsewhere = path.join(dir, "elsewhere");
  const file = path.join(dir, "picked.state");
  const fixed = Buffer.alloc(8, 0xab);
  const real = crypto.randomBytes;
  const restore = () => {
    crypto.randomBytes = real;
    syncBuiltinESMExports();
  };
  try {
    for (const target of [victim, elsewhere]) {
      const planted = `${file}.${fixed.toString("hex")}.tmp`;
      symlinkSync(target, planted);
      let calls = 0;
      crypto.randomBytes = (n, ...rest) => (calls++ === 0 ? Buffer.from(fixed) : real(n, ...rest));
      syncBuiltinESMExports();
      await fileStateSink(file).save(new TextEncoder().encode("state"));
      restore();
      assert.ok(calls >= 2, "the planted name was not tried first");
      assert.ok(lstatSync(planted).isSymbolicLink(), "the planted link was replaced");
      // unlinkSync, not rmSync: Node 23's rmSync returns without removing a
      // link whose target is missing, which the second round plants.
      unlinkSync(planted);
      assert.ok(!lstatSync(file).isSymbolicLink());
      assert.equal(readFileSync(file, "utf8"), "state");
      assert.equal(mode(file), 0o600);
    }
  } finally {
    restore();
  }
  assert.equal(readFileSync(victim, "utf8"), "victim", "what the link points at was written");
  assert.equal(mode(victim), 0o644, "what the link points at was changed in mode");
  assert.ok(!existsSync(elsewhere), "a file was created through the link");
  assert.deepEqual(names(dir), ["picked.state", "victim"]);
});

test("a failed save removes its temporary file", { skip: !unix }, async () => {
  // The rename fails: the target is a directory with something in it.
  const dir = scratch("failed");
  const target = path.join(dir, "busy.state");
  mkdirSync(target);
  writeFileSync(path.join(target, "inside"), "");
  const sink = fileStateSink(target);
  for (let i = 0; i < 3; i++) {
    await assert.rejects(sink.save(new TextEncoder().encode("state")));
  }
  assert.deepEqual(names(dir), ["busy.state"], "a failed save left its temporary file");
  assert.deepEqual(readdirSync(target), ["inside"]);
});

test("a save does not create a missing directory", async () => {
  const dir = path.join(root, "missing");
  await assert.rejects(fileStateSink(path.join(dir, "x.state")).save(new Uint8Array([1])), { name: "TacentaError", kind: "state", message: /ENOENT/ });
  assert.ok(!existsSync(dir));
});
