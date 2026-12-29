// The website's quickstart (tacenta.com/quickstart), against a local server
// and gateway from target/debug: `tacenta try KEY`, then `tacenta chat KEY`
// with one typed line, over TCP and over the WebSocket carriage, for each CLI
// named. Name the CLI being released and the one users already have
// installed: both must pass against this server. Since increment 17 a
// published CLI signs in only as a phone's computer, which needs a person
// and a phone; build the one named here with `--features test-accounts`,
// which makes throwaway accounts with no phone (test builds only).
//
//   node harness/quickstart.mjs [<cli> ...]     (default target/debug/tacenta)
//
// Needs the server, gateway and TypeScript SDK built as for run.mjs. Server
// settings come from the environment (TACENTA_DIRECTORY_TENANT_LOOKUP, say).
// Exit status is the verdict.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";

const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const named = process.argv.slice(2).map((c) => path.resolve(c));
const clis = named.length ? named : [path.join(repo, "target/debug/tacenta")];
const children = [];
process.on("exit", () => children.forEach((c) => c.kill("SIGKILL")));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });

const ports = {};
for (const k of ["DIRECTORY", "RELAY", "ACCOUNTS", "PROVISIONING"]) ports[`TACENTA_${k}_PORT`] = String(await freePort());
const gw = await freePort();
const env = { ...process.env, ...ports, TACENTA_BIND: "127.0.0.1", TACENTA_TENANT_SIGNUP: "open" };
children.push(spawn(path.join(repo, "target/debug/tacenta-server"), [], { env, stdio: "ignore" }));
children.push(spawn(path.join(repo, "target/debug/tacenta-gateway"), [], { env: { ...env, GATEWAY_BIND: `127.0.0.1:${gw}`, GATEWAY_DIRECTORY_UPGRADES_PER_HOUR: "1000000" }, stdio: "ignore" }));
const server = `127.0.0.1:${gw}`;
const { signUpTenant } = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
let key;
for (let i = 0; !key; i++) {
  try { key = await signUpTenant(server, "quick", "admin@quick.example", "correct horse"); }
  catch (e) { if (i > 40) throw e; await sleep(250); }
}

let failed = false;
for (const cli of clis) {
  for (const transport of ["tcp", "websocket"]) {
    const run = (args, input) => spawnSync(cli, args, {
      input, encoding: "utf8", timeout: 60_000,
      env: { ...process.env, HOME: mkdtempSync(path.join(tmpdir(), "tacenta-quickstart-")), TACENTA_GATEWAY_URL: `http://127.0.0.1:${gw}`, TACENTA_TRANSPORT: transport },
    });
    for (const [name, args, input, want] of [
      ["try", ["try", key], "", /got "hello from tacenta" back/],
      ["chat", ["chat", key], "quickstart line\n", /quickstart line/],
    ]) {
      const r = run(args, input);
      const out = (r.stdout + r.stderr).trim();
      const ok = r.status === 0 && want.test(out);
      if (!ok) failed = true;
      console.log(`\n=== ${cli} ${name} over ${transport}: ${ok ? "OK" : `FAILED (exit ${r.status})`}`);
      console.log(out.split("\n").slice(0, 14).map((l) => `  ${l}`).join("\n"));
    }
  }
}
process.exit(failed ? 1 : 0);
