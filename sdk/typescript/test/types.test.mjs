// The package's declarations must typecheck in a project that targets Node
// alone: no DOM library, library checks on, strict. An app never constructs
// a Client, so the WebAssembly module's types (which name browser globals)
// must not reach what the package exports. Needs `npm run build` first.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";

const pkg = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

test("the declarations typecheck in a Node-only project", () => {
  const app = mkdtempSync(path.join(tmpdir(), "tacenta-types-"));
  try {
    writeFileSync(path.join(app, "package.json"), '{"type":"module","private":true}\n');
    mkdirSync(path.join(app, "node_modules", "@tacenta"), { recursive: true });
    symlinkSync(pkg, path.join(app, "node_modules", "@tacenta", "sdk"), "dir");
    symlinkSync(path.join(pkg, "node_modules", "@types"), path.join(app, "node_modules", "@types"), "dir");
    writeFileSync(
      path.join(app, "app.mts"),
      `import { Tenant, type Client, type Content, type Incoming } from "@tacenta/sdk";
export async function run(t: Tenant, content: Content): Promise<void> {
  const a: Client = await t.signIn("alice", "placeholder");
  const b = await a.find("bob");
  if (b) await a.send(b, content);
  for await (const item of a.messages()) {
    const event: Incoming = item;
    if (event.kind === "message") console.log(event.message.id);
  }
  await a.shutdown();
}
`,
    );
    const tsc = path.join(pkg, "node_modules", "typescript", "bin", "tsc");
    let out = "";
    try {
      execFileSync(
        process.execPath,
        [tsc, "--noEmit", "--strict", "--target", "es2022", "--module", "nodenext",
          "--lib", "es2022", "--types", "node", "app.mts"],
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
