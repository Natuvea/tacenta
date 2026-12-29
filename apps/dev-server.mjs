// A development server for the reference apps: tacenta-server and its
// gateway on this machine, with one tenant whose API key the apps read.
//
// You need Rust, Node, wasm-pack and wasm-bindgen (sdk/typescript/BUILDING.md
// says which versions). From the top of the repository:
//
//   cargo build -p tacenta-server -p tacenta-gateway
//   (cd sdk/typescript && npm install)
//   (cd sdk/typescript && npm run build:wasm:harness && npm run build)
//   node apps/dev-server.mjs
//
// The gateway listens on 127.0.0.1:4780, the address `Tenant.connect`
// takes as `localhost:4780` (plain HTTP is accepted from this machine
// only). The iOS simulator shares this machine's loopback; an Android
// phone or emulator reaches it after `adb reverse tcp:4780 tcp:4780`. A real
// iPhone can't reach it: use the simulator.
// State lives in apps/.dev-server/ across restarts; the tenant's API key is
// written to apps/.dev-server/api-key once.
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..");
const dir = path.join(here, ".dev-server");
mkdirSync(path.join(dir, "data"), { recursive: true });
const keyFile = path.join(dir, "api-key");

const children = [];
const stop = () => { for (const c of children) c.kill("SIGTERM"); };
process.on("SIGINT", () => { stop(); process.exit(130); });
process.on("SIGTERM", () => { stop(); process.exit(143); });

const up = (port) => new Promise((resolve) => {
  const s = net.connect(port, "127.0.0.1");
  s.once("connect", () => { s.destroy(); resolve(true); });
  s.once("error", () => resolve(false));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(port) {
  for (let i = 0; !(await up(port)); i++) {
    if (i > 300) throw new Error(`port ${port} did not come up`);
    await sleep(100);
  }
}

const bin = (n) => path.join(repo, "target", "debug", n);
const server = spawn(bin("tacenta-server"), [], {
  env: {
    ...process.env,
    TACENTA_BIND: "127.0.0.1",
    TACENTA_TENANT_SIGNUP: "open",
    TACENTA_DATA_DIR: path.join(dir, "data"),
    // Pushes are written here rather than sent, unless
    // Apple's or Google's settings are in the environment.
    ...(process.env.TACENTA_APNS_KEY || process.env.TACENTA_FCM_SERVICE_ACCOUNT
      ? {} : { TACENTA_PUSH_LOG: path.join(dir, "wakes.jsonl") }),
  },
  stdio: ["ignore", "inherit", "inherit"],
});
children.push(server);
for (const p of [4720, 4721, 4722, 4723]) await waitFor(p);
const gateway = spawn(bin("tacenta-gateway"), [], {
  env: { ...process.env, GATEWAY_BIND: "127.0.0.1:4780" },
  stdio: ["ignore", "inherit", "inherit"],
});
children.push(gateway);
await waitFor(4780);

if (!existsSync(keyFile)) {
  const { signUpTenant } = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
  let key;
  for (let i = 0; !key; i++) {
    try { key = await signUpTenant("localhost:4780", "dev", "admin@dev.example", "dev tenant password"); }
    catch (e) { if (i > 20) throw e; await sleep(500); }
  }
  writeFileSync(keyFile, key + "\n", { mode: 0o600 });
}
console.log(`dev server: localhost:4780, tenant "dev", API key in ${keyFile}`);
console.log(`api-key: ${readFileSync(keyFile, "utf8").trim()}`);
await new Promise(() => {});
