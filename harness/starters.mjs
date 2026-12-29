// The programs `tacenta init` writes, one per language, built and run as a
// new developer would, against a local server. Each must link to a phone,
// send, show the friend's answer and end; and when it can no longer read
// messages, or the server goes silent as it sends, it must say why and end,
// not wait for ever.
//
//   node harness/starters.mjs [typescript] [swift] [kotlin] [rust]   (default all)
//
// Needs the server, gateway, CLI and TypeScript SDK built as for run.mjs;
// for swift, bindings/swift/build-xcframework.sh; for kotlin,
// `bindings/android/generate-kotlin.sh release target/kotlin`.
// Exit status is the verdict.
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";

const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const languages = process.argv.length > 2 ? process.argv.slice(2) : ["typescript", "swift", "kotlin", "rust"];
const folder = mkdtempSync(path.join(tmpdir(), "tacenta-starters-"));
const children = [];
process.on("exit", () => {
  children.forEach((c) => c.kill("SIGKILL"));
  rmSync(folder, { recursive: true, force: true });
});
// The READMEs say to build the SDK in ../tacenta.
symlinkSync(repo, path.join(folder, "tacenta"));
// No `tacenta qr`, so that each prints its code as text.
mkdirSync(path.join(folder, "bin"));
writeFileSync(path.join(folder, "bin", "tacenta"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });

const { Tenant } = await import(path.join(repo, "sdk/typescript/dist/index.js"));
const h = await import(path.join(repo, "sdk/typescript/dist/harness.js"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
const scalar = (n) => new Uint8Array(32).fill(n);
const password = "correct horse battery";

/** How each is built and run, as its README says. */
const gradle = [path.join(repo, "bindings/android/gradlew"), "--no-daemon", "-q"];
// For the last run, `hold` is put before `send` in the program: it says HOLD
// and waits, so that the server is silent by the time it sends.
const starters = {
  typescript: { build: [["npm", "install", "--no-audit", "--no-fund"]], run: ["node", "index.mjs", "alice"],
    source: "index.mjs", send: "// On a network that went silent a send gets no answer", hold: `console.log("HOLD"); await pause(3000);` },
  swift: { build: [["swift", "build"]], run: ["swift", "run", "tacenta-app", "alice"],
    source: "Sources/main.swift", send: "_ = try await client.send(", hold: `print("HOLD"); try await Task.sleep(nanoseconds: 3_000_000_000)` },
  kotlin: { build: [[...gradle, "installDist"]], run: [...gradle, "run", "--args=alice"],
    source: "src/main/kotlin/Main.kt", send: "client.send(", hold: `println("HOLD"); delay(3000)` },
  rust: { build: [["cargo", "build", "-q"]], run: ["cargo", "run", "-q", "--", "alice"],
    source: "src/main.rs", send: "client.send(", hold: `println!("HOLD"); tokio::time::sleep(Duration::from_secs(3)).await;` },
};
/** A server with alice and bob, who checked each other, on it. */
async function start() {
  const ports = {};
  for (const k of ["DIRECTORY", "RELAY", "ACCOUNTS", "PROVISIONING"]) ports[`TACENTA_${k}_PORT`] = String(await freePort());
  const gateway = `127.0.0.1:${await freePort()}`;
  const env = { ...process.env, ...ports, TACENTA_BIND: "127.0.0.1", TACENTA_TENANT_SIGNUP: "open" };
  const running = [
    spawn(path.join(repo, "target/debug/tacenta-server"), [], { env, stdio: "ignore" }),
    spawn(path.join(repo, "target/debug/tacenta-gateway"), [], { env: { ...env, GATEWAY_BIND: gateway }, stdio: "ignore" }),
  ];
  children.push(...running);
  let key;
  for (let i = 0; !key; i++) {
    try { key = await h.signUpTenant(gateway, "start", "admin@start.example", "correct horse"); }
    catch (e) { if (i > 40) throw e; await sleep(250); }
  }
  const tenant = await Tenant.connect(key, gateway);
  const [alice, bob] = [await h.signUp(tenant, "alice", password, scalar(1)), await h.signUp(tenant, "bob", password, scalar(2))];
  const backup = await h.backUp(alice, scalar(1));
  await backup.confirm(backup.words.map((w) => w.slice(0, 4)));
  const [a, b] = [await h.checkContact(alice, "bob"), await h.checkContact(bob, "alice")];
  await a.scan(b.code);
  await b.scan(a.code);
  await a.confirm("inPerson");
  await b.confirm("inPerson");
  // Alice's phone reads on; bob answers whatever he gets.
  let answer = true;
  const reading = [
    (async () => { for await (const _ of alice.messages()); })(),
    (async () => {
      for await (const item of bob.messages()) if (item.kind === "message" && answer) await bob.send("alice", "hello back");
    })(),
  ];
  // Once the server is stopped, theirs fail too.
  Promise.allSettled(reading);
  return {
    key, gateway, alice,
    silent() { answer = false; },
    /** Stopped, not ended: connections stay open and nothing answers. */
    freeze() { running.forEach((c) => c.kill("SIGSTOP")); },
    stop() { running.forEach((c) => c.kill("SIGKILL")); },
  };
}

/** Run a built starter in `dir` until it says `until`, linking it to alice's phone on the way. */
async function runStarter(server, dir, command, until = /sent an encrypted message to start\/bob/) {
  const child = spawn(command[0], command.slice(1), {
    cwd: dir,
    env: { ...process.env, PATH: `${path.join(folder, "bin")}:${process.env.PATH}`, TACENTA_API_KEY: server.key, TACENTA_PASSWORD: password, TACENTA_SERVER: server.gateway,
      // Swift keeps back what it prints to a pipe, unless told not to.
      NSUnbufferedIO: "YES" },
  });
  children.push(child);
  let out = "";
  for (const s of [child.stdout, child.stderr]) s.on("data", (d) => (out += d));
  const line = async (pattern) => {
    for (let i = 0; i < 600 && child.exitCode === null; i++) {
      const found = out.match(pattern);
      if (found) return found;
      await sleep(100);
    }
    const found = out.match(pattern);
    if (found) return found;
    throw new Error(`no ${pattern} in:\n${out}`);
  };
  const pending = await h.addComputer(server.alice, (await line(/(TACENTA-LINK:.*)\n/))[1]);
  const numbers = (await line(/Type (\d{6}) on/))[1];
  while (!(await pending.ready())) await sleep(100);
  await pending.confirm(numbers, scalar(1));
  await line(until);
  return {
    line,
    /** Its exit code, once it ended by itself. */
    async exits() {
      for (let i = 0; i < 900; i++) {
        if (child.exitCode !== null) return child.exitCode;
        await sleep(100);
      }
      throw new Error(`still running, having said:\n${out}`);
    },
  };
}

let failed = false;
for (const language of languages) {
  const { build, run, source, send, hold } = starters[language];
  const dir = path.join(folder, `tacenta-${language}`);
  const server = await start();
  let unanswered;
  try {
    execFileSync(path.join(repo, "target/debug/tacenta"), ["init", language, dir, "--api-key", server.key], { stdio: "ignore" });
    if (language === "rust") copyFileSync(path.join(repo, "Cargo.lock"), path.join(dir, "Cargo.lock"));
    const make = () => {
      for (const [command, ...args] of build) execFileSync(command, args, { cwd: dir, stdio: "inherit" });
    };
    make();

    const answered = await runStarter(server, dir, run);
    await answered.line(/start\/bob: hello back/);
    const code = await answered.exits();
    if (code !== 0) throw new Error(`ended with ${code} after the answer`);

    server.silent();
    const cut = await runStarter(server, dir, run);
    server.stop();
    if ((await cut.exits()) === 0) throw new Error("ended as if all was well when it could not read");

    const text = readFileSync(path.join(dir, source), "utf8");
    if (text.split(send).length !== 2) throw new Error(`not one "${send}" in ${source}`);
    writeFileSync(path.join(dir, source), text.replace(send, `${hold}\n${send}`));
    make();
    unanswered = await start();
    const held = await runStarter(unanswered, dir, run, /HOLD/);
    unanswered.freeze();
    if ((await held.exits()) === 0) throw new Error("ended as if all was well when its send got no answer");
    await held.line(/the server did not answer|timed out|TimedOut/);
    console.log(`${language}: OK, also when its send got no answer, and when it could not read: ${(await cut.line(/^.*(could not read messages: |TacentaError: |Exception\S*: ).*$/m))[0].trim()}`);
  } catch (e) {
    failed = true;
    console.log(`${language}: FAILED: ${e.message}`);
  } finally {
    server.stop();
    unanswered?.stop();
  }
}
process.exit(failed ? 1 : 0);
