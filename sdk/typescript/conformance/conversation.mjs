// The conversation every check of the TypeScript head runs: two users sign
// up and in, find each other, message both ways, send while a receive
// waits, resume from kept state, recover from an older copy of it, and stop.
// Shared by the end-to-end test (against a local server) and the
// conformance run (against hosted Tacenta), so the two exercise the same
// thing and drift together or not at all. Swift and Kotlin say the same,
// line for line (tooling/check-conformance-lines.sh).

import { isDeepStrictEqual } from "node:util";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const suffix = () => Math.random().toString(16).slice(2, 10);

/**
 * Run the conversation on `tenant`, reporting each step through `log`.
 * Throws on the first mismatch. Returns the addresses involved.
 */
export async function conversation(tenant, log = () => {}) {
  const { fileStateSink } = await import("../dist/index.js");
  // Accounts with no phone are test-only since increment 17 (decision 0162):
  // the conversation runs on the harness build (`npm run build:wasm:harness`).
  const { signUpWithoutPhone, signInWithoutPhone, find, changePassword } = await import("../dist/harness.js");
  const a = `conform-a-${suffix()}`;
  const b = `conform-b-${suffix()}`;
  const password = `p-${suffix()}-${suffix()}`;
  const dir = await mkdtemp(path.join(tmpdir(), "tacenta-conformance-"));
  const statePath = path.join(dir, "alice.state");
  const store = memoryStore();
  const keep = { sink: fileStateSink(statePath), store };
  try {
    await signUpWithoutPhone(tenant, a, password);
    await signUpWithoutPhone(tenant, b, password);
    log(`signed up ${a} and ${b}`);

    let alice = await signInWithoutPhone(tenant, a, password, keep);
    const bob = await signInWithoutPhone(tenant, b, password);
    log(`signed in as ${alice.address} and ${bob.address}`);
    // The two people, as `send` takes them and an item names them.
    const toAlice = personOf(alice);

    const refused = await kindOf(() => signInWithoutPhone(tenant, a, `${password}-wrong`));
    expect(refused === "signInRefused", `a wrong password was refused as ${refused}`);
    log(`a wrong password was refused as ${refused}`);
    const taken = await kindOf(() => signUpWithoutPhone(tenant, a, password));
    expect(taken === "usernameTaken", `a second sign-up was refused as ${taken}`);
    log(`a second sign-up was refused as ${taken}`);

    const toBob = await find(alice, b);
    expect(toBob === personOf(bob), `find(${b}) gave ${toBob}, expected ${personOf(bob)}`);
    expect((await find(alice, `nobody-${suffix()}`)) === undefined, "find of a stranger was not undefined");
    log(`found ${b} at ${toBob}`);

    const tenantName = toBob.split("/")[0];
    const nobody = await kindOf(() => alice.send(`${tenantName}/nobody-${suffix()}`, "to no one"));
    expect(nobody === "notFound", `a send to an unregistered address was refused as ${nobody}`);
    log(`a send to an unregistered address was refused as ${nobody}`);

    const firstId = await alice.send(toBob, "conformance: first contact");
    const first = await nextMessage(bob, `${b} received`);
    expectText(first, "conformance: first contact", `${b} received`);
    expect(first.from === toAlice, `from was ${first.from}`);
    log(`${b} received the first message from ${first.from}`);

    await bob.send(toAlice, "conformance: reply");
    expectText(await nextMessage(alice, `${a} received`), "conformance: reply", `${a} received`);
    log(`${a} received the reply`);
    await expectDelivered(alice, bob, firstId, `${a} told of delivery`);
    log(`${a} was told the first message was delivered (${firstId})`);

    // Content other than text arrives as sent, and content that breaks a
    // rule is refused before anything goes out (decision 0159).
    const place = { kind: "location", latitude: 51.5007292, longitude: -0.1246254, accuracyMeters: 12, label: "conformance" };
    const request = { kind: "paymentRequest", amount: 1250, currency: "EUR", memo: "conformance" };
    const outOfRange = await kindOf(() => bob.send(toAlice, { ...place, latitude: 91 }));
    expect(outOfRange === "invalidArgument", `a location out of range was refused as ${outOfRange}`);
    log(`a location out of range was refused as ${outOfRange}`);
    await bob.send(toAlice, place);
    await bob.send(toAlice, request);
    for (const want of [place, request]) {
      const got = (await nextMessage(alice, `${a} received`)).content;
      expect(isDeepStrictEqual(got, want), `${a} received ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
    }
    log(`${a} received a location and a payment request as sent`);

    // A receive left waiting does not hold the client: a send goes through
    // meanwhile, and the waiting receive gets the reply it provokes.
    const waiting = nextMessage(alice, `the waiting receive of ${a}`);
    await alice.send(toBob, "conformance: while receiving");
    expectText(await nextMessage(bob, `${b} received while ${a} was receiving`), "conformance: while receiving", `${b} received while ${a} was receiving`);
    await bob.send(toAlice, "conformance: to the waiting receive");
    expectText(await waiting, "conformance: to the waiting receive", `the waiting receive of ${a}`);
    log(`${a} sent while its own receive was waiting, and that receive got the reply`);

    // Kept state: a new sign-in resumes the same device and its sessions.
    await alice.shutdown();
    alice = await signInWithoutPhone(tenant, a, password, keep);
    await bob.send(toAlice, "conformance: after resume");
    expectText(await nextMessage(alice, `resumed ${a} received`), "conformance: after resume", `resumed ${a} received`);
    const kept = (await readFile(statePath)).length;
    log(`${a} resumed from ${kept} bytes of state and received again`);

    // An older copy of the state put back is caught by the store's counter:
    // the client recovers by itself, and what it can no longer read is
    // reported once.
    const older = await readFile(statePath);
    await alice.send(toBob, "conformance: kept");
    expectText(await nextMessage(bob, `${b} received from ${a}`), "conformance: kept", `${b} received from ${a}`);
    await alice.shutdown();
    await writeFile(statePath, older);
    alice = await signInWithoutPhone(tenant, a, password, keep);
    await bob.send(toAlice, "conformance: to the older copy");
    const reset = await next(alice, `${a} after the older copy`);
    expect(reset.kind === "sessionsReset", `${a} after the older copy took ${JSON.stringify(reset)} first`);
    log("an older copy reported its sessions reset before anything else");
    const notice = await next(alice, `${a} after the older copy`);
    expect(notice.kind === "unreadable" && notice.from === toBob, `${a} after the older copy took ${JSON.stringify(notice)}`);
    log(`an older copy was recovered from, and the message lost with it was reported as unreadable from ${notice.from}`);
    await alice.send(toBob, "conformance: after recovery");
    expectText(await nextMessage(bob, `${b} after recovery`), "conformance: after recovery", `${b} after recovery`);
    await bob.send(toAlice, "conformance: healed");
    expectText(await nextMessage(alice, `${a} after recovery`), "conformance: healed", `${a} after recovery`);
    log(`the conversation continued both ways after recovery`);

    // A password change needs the current password, and the old one then
    // stops signing in; the client carries on (decision 0169).
    const wrongCurrent = await kindOf(() => changePassword(bob, `${password}-wrong`, `${password}-new`));
    expect(wrongCurrent === "signInRefused", `a password change with a wrong current one was refused as ${wrongCurrent}`);
    const weakNew = await kindOf(() => changePassword(bob, password, "short"));
    expect(weakNew === "weakPassword", `a password change to a weak one was refused as ${weakNew}`);
    await changePassword(bob, password, `${password}-new`);
    const oldPassword = await kindOf(() => signInWithoutPhone(tenant, b, password));
    expect(oldPassword === "signInRefused", `the old password after a change was refused as ${oldPassword}`);
    await bob.send(toAlice, "conformance: after a password change");
    expectText(await nextMessage(alice, `${a} after the password change`), "conformance: after a password change", `${a} after the password change`);
    log(`a password change with a wrong current one was refused as ${wrongCurrent}, to a weak one as ${weakNew}, and after the change the old one was refused as ${oldPassword}`);

    // Stopping ends a waiting loop, and later calls are refused.
    const loop = alice.messages().next();
    await alice.shutdown();
    const ended = await loop;
    expect(ended.done === true, `the loop of ${a} went on after shutdown`);
    const after = await kindOf(() => alice.send(toBob, "never"));
    expect(after === "invalidArgument", `a send after shutdown was refused as ${after}`);
    log(`after shutdown the loop ended and a send was refused as ${after}`);
    await bob.shutdown();

    return { alice: alice.address, bob: bob.address };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Who is signed in on `client`, `tenant/name`: its address without the device. */
const personOf = (client) => client.address.slice(0, client.address.lastIndexOf("/"));

/**
 * The ids of the messages taken so far, as an app that stores by id keeps
 * them: the last message a client was handed before it stopped comes again
 * to the next sign-in, with the same id, and is skipped as already stored.
 */
const stored = new Set();

/** The ids of delivered notices the run was given (decision 0166). */
const notices = new Set();

/**
 * One call in flight per client, kept when a short wait gives up on it: an
 * abandoned call would still take the item it was waiting for.
 */
const inflight = new Map();
function stepOf(client) {
  let step = inflight.get(client);
  if (!step) {
    step = client.messages().next();
    inflight.set(client, step);
    step.then(() => inflight.delete(client), () => inflight.delete(client));
  }
  return step;
}

/** The next item to arrive at `client` that is not already stored, within thirty seconds. */
async function next(client, what) {
  for (;;) {
    const step = stepOf(client);
    const timer = new Promise((_, reject) => setTimeout(() => reject(new Error(`${what}: nothing within 30 s`)), 30_000).unref());
    const got = await Promise.race([step, timer]);
    expect(!got.done, `${what}: the client was shut down`);
    if (got.value.kind === "message") {
      if (stored.has(got.value.message.id)) continue;
      stored.add(got.value.message.id);
    }
    if (got.value.kind === "delivered") {
      notices.add(got.value.id);
      continue;
    }
    return got.value;
  }
}

/** One short ask at `client`. A delivered notice is recorded; anything else here is a fault. */
async function pollOnce(client, what) {
  const step = stepOf(client);
  let timer;
  const quiet = new Promise((resolve) => { timer = setTimeout(() => resolve(null), 500); });
  const got = await Promise.race([step, quiet]);
  clearTimeout(timer);
  if (got === null || got.done) return;
  expect(got.value.kind === "delivered", `${what}: ${JSON.stringify(got.value)} while waiting for a receipt`);
  notices.add(got.value.id);
}

/** Decision 0166: the message `sent` (the id `send` returned) comes back to the sender as a delivered notice, once the recipient has asked again. */
async function expectDelivered(sender, recipient, sent, what) {
  expect(/^[0-9a-f]{32}$/.test(sent), `${what}: send returned ${sent}`);
  for (let i = 0; i < 60; i++) {
    if (notices.has(sent)) return;
    await pollOnce(recipient, what);
    await pollOnce(sender, what);
  }
  throw new Error(`${what}: no delivered notice for ${sent}`);
}

async function nextMessage(client, what) {
  const item = await next(client, what);
  expect(item.kind === "message", `${what}: ${JSON.stringify(item)}, expected a message`);
  return item.message;
}

/** A secure store held in memory: a stand-in for the keychain an app uses. */
function memoryStore() {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const store = {
    counter: 0n,
    async wrapKey() {
      return key;
    },
    async rollbackCounter() {
      return store.counter;
    },
    async commitRollbackCounter(value) {
      if (value > store.counter) store.counter = value;
    },
  };
  return store;
}

/** The kind a call fails with, or "accepted" if it did not fail. */
async function kindOf(call) {
  try {
    await call();
    return "accepted";
  } catch (e) {
    return e && typeof e === "object" && "kind" in e ? e.kind : `an untyped error: ${e}`;
  }
}

function expect(ok, message) {
  if (!ok) throw new Error(message);
}

function expectText(message, text, what) {
  const got = message.content.kind === "text" ? message.content.text : message.content;
  expect(got === text, `${what} ${JSON.stringify(got)}, expected ${JSON.stringify(text)}`);
}
