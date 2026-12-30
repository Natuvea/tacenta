// The package's declarations must typecheck in a project that targets Node
// alone: no DOM library, library checks on, strict. An app never constructs
// a Client, so the WebAssembly module's types (which name browser globals)
// must not reach what the package exports. Needs `npm run build` first.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";

const pkg = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

/** What a new developer copies must work: the README's example, and the whole program. */
const readme = readFileSync(path.join(pkg, "README.md"), "utf8").match(/```ts\n([\s\S]*?)```/)[1];
const whole = readFileSync(path.join(pkg, "examples", "whole-program.mts"), "utf8");

test("the declarations, the README's example and the whole program typecheck in a Node-only project", () => {
  const app = mkdtempSync(path.join(tmpdir(), "tacenta-types-"));
  try {
    writeFileSync(path.join(app, "package.json"), '{"type":"module","private":true}\n');
    mkdirSync(path.join(app, "node_modules", "@tacenta"), { recursive: true });
    symlinkSync(pkg, path.join(app, "node_modules", "@tacenta", "sdk"), "dir");
    symlinkSync(path.join(pkg, "node_modules", "@types"), path.join(app, "node_modules", "@types"), "dir");
    writeFileSync(
      path.join(app, "app.mts"),
      `import { Tenant, type Client, type ComputerSignIn, type Content, type Incoming } from "@tacenta/sdk";
export async function run(t: Tenant, content: Content): Promise<void> {
  const signIn: ComputerSignIn = await t.signInComputer("alice", "placeholder");
  const a: Client | null = "client" in signIn ? signIn.client : await signIn.link.finish();
  if (!a) return;
  const [b] = await a.contacts().list();
  if (b) await a.send(b.user, content);
  const profile = await a.devices().profile();
  if (profile.computerState === "signedOut") return;
  for (const alert of await a.alerts()) await a.acknowledgeAlert(alert.id);
  for await (const item of a.messages()) {
    const event: Incoming = item;
    if (event.kind === "message") await a.send(event.message.from, content);
    if (event.kind === "sent") console.log(event.to, event.content.kind, event.id);
  }
  await a.shutdown();
}
`,
    );
    writeFileSync(path.join(app, "readme.mts"), readme);
    writeFileSync(path.join(app, "whole.mts"), whole);
    const tsc = path.join(pkg, "node_modules", "typescript", "bin", "tsc");
    let out = "";
    try {
      execFileSync(
        process.execPath,
        [tsc, "--noEmit", "--strict", "--target", "es2022", "--module", "nodenext",
          "--lib", "es2022", "--types", "node", "app.mts", "readme.mts", "whole.mts"],
        { cwd: app, encoding: "utf8", stdio: "pipe" },
      );
    } catch (e) {
      out = `${e.stdout}${e.stderr}`;
    }
    assert.equal(out, "", "tsc on a Node-only consumer");
  } finally {
    rmSync(app, { recursive: true, force: true });
  }
});
