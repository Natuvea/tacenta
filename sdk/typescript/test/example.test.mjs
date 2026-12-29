// The example chat (examples/chat.mjs) with a client made up here, for what
// a server cannot be made to give on demand: a copy from the other device
// given twice, one's own missing messages, and a friend not checked yet.
// e2e.test.mjs runs the same example against a real server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { chat } from "../examples/chat.mjs";

/** Run the example as acme/alice on her computer, given `items`. */
async function run(items, options = {}) {
  const folder = await mkdtemp(path.join(tmpdir(), "tacenta-example-"));
  const shown = [];
  const client = {
    address: "acme/alice/2",
    send: async () => "a1",
    async *messages() { yield* items; },
    shutdown: async () => {},
    ...options.client,
  };
  try {
    const seen = await chat({ signIn: async () => client, them: "bob", say: options.say, checkMs: options.checkMs, sendMs: options.sendMs, listenMs: options.listenMs, until: options.until, folder, show: (line) => shown.push(line) });
    return { seen, shown, book: JSON.parse(await readFile(path.join(folder, "messages.json"), "utf8").catch(() => "{}")) };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

const text = (t) => ({ kind: "text", text: t });

test("the example shows what you sent on your other device, once, as yours", async () => {
  const sent = { kind: "sent", to: "acme/bob", content: text("from the phone"), id: "c1" };
  const { seen, shown, book } = await run([
    sent,
    sent,
    { kind: "message", message: { from: "acme/bob", content: text("hi"), id: "m1" } },
  ]);
  assert.deepEqual(shown, ["you to acme/bob, from your other device: from the phone", "acme/bob: hi"]);
  assert.deepEqual(seen.sentElsewhere, ["c1"]);
  assert.deepEqual(book, {
    c1: { to: "acme/bob", text: "from the phone" },
    m1: { from: "acme/bob", text: "hi" },
  });
});

test("the example marks a message delivered once, however many devices the friend has", async () => {
  const delivered = { kind: "delivered", to: "acme/bob", id: "a1" };
  const { shown, book } = await run([delivered, delivered], { say: "hello" });
  assert.deepEqual(shown, ["you to bob: hello", "delivered: hello"]);
  assert.deepEqual(book, { a1: { to: "acme/bob", text: "hello", delivered: true } });
});

test("the example says whose messages are missing: one's own, or a friend's", async () => {
  const { shown } = await run(["acme/alice", "acme/bob", "acme/ali"].map((from) => ({ kind: "unreadable", from })));
  assert.deepEqual(shown, [
    "some messages you sent from your other device may be missing here",
    "a message from acme/bob could not be read",
    "a message from acme/ali could not be read",
  ]);
});

test("the example says to check a friend first, and passes any other error on", async () => {
  const refusing = (kind) => ({ send: async () => { throw Object.assign(new Error(kind), { kind }); } });
  await assert.rejects(run([], { say: "x", checkMs: 0, client: refusing("notChecked") }), /check bob on your phone first/);
  await assert.rejects(run([], { say: "x", client: refusing("rateLimited") }), /^Error: rateLimited/);
});

test("the example reads while it writes, since the phone's checks arrive that way", { timeout: 10_000 }, async () => {
  let checked = false, ended;
  const end = new Promise((r) => (ended = r));
  const { shown } = await run([], {
    say: "hello",
    client: {
      send: async () => {
        if (!checked) throw Object.assign(new Error("notChecked"), { kind: "notChecked" });
        return "a1";
      },
      async *messages() {
        checked = true; // The phone's records came with this read.
        yield { kind: "delivered", to: "acme/bob", id: "another" };
        await new Promise((r) => setTimeout(r, 700));
        yield { kind: "delivered", to: "acme/bob", id: "a1" };
      },
      shutdown: async () => ended(),
    },
  });
  await end;
  assert.deepEqual(shown, ["you to bob: hello", "delivered: hello"]);
});

test("the example that has seen enough still sends first, and then ends at once", { timeout: 10_000 }, async () => {
  let checked = false, ended;
  const end = new Promise((r) => (ended = r));
  const started = Date.now();
  const { seen } = await run([], {
    say: "hello",
    checkMs: 2_000,
    until: (s) => s.received.length === 1,
    client: {
      send: async () => {
        if (!checked) throw Object.assign(new Error("notChecked"), { kind: "notChecked" });
        return "a1";
      },
      async *messages() {
        yield { kind: "message", message: { from: "acme/bob", content: text("hi"), id: "m1" } };
        checked = true; // The phone's records came with this read.
        await end;
      },
      shutdown: async () => ended(),
    },
  });
  assert.equal(seen.sent, "a1");
  assert.ok(Date.now() - started < 3_000, "it listened on");
});

test("the example keeps every message that arrives while it sends", async () => {
  for (let i = 0; i < 20; i++) {
    const { seen, book } = await run(["m1", "m2", "m3"].map((id) => (
      { kind: "message", message: { from: "acme/bob", content: text(id), id } })), { say: "hello" });
    assert.equal(seen.received.length, 3);
    assert.deepEqual(Object.keys(book).sort(), ["a1", "m1", "m2", "m3"]);
  }
});

test("the example keeps a message in its book if reading fails while it goes", async () => {
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let going;
  const folder = await mkdtemp(path.join(tmpdir(), "tacenta-example-"));
  const client = {
    address: "acme/alice/2",
    send: async () => { await (going = wait(100)); return "a1"; },
    async *messages() { await wait(20); throw new Error("no network"); },
    // The real one waits for a call under way.
    shutdown: async () => { await going; },
  };
  try {
    await assert.rejects(chat({ signIn: async () => client, them: "bob", say: "hello", folder, show: () => {} }), /no network/);
    assert.deepEqual(JSON.parse(await readFile(path.join(folder, "messages.json"), "utf8")), {
      a1: { to: "acme/bob", text: "hello", delivered: false },
    });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test("the example stops a send that gets no answer, and says it was not sent", { timeout: 10_000 }, async () => {
  const shown = [];
  let cut;
  const over = new Promise((_, no) => (cut = () => no(new Error("no network"))));
  over.catch(() => {});
  const client = {
    address: "acme/alice/2",
    // As on a network gone silent: only shutting down ends it.
    send: () => over,
    async *messages() { await over.catch(() => {}); },
    shutdown: async () => cut(),
  };
  const folder = await mkdtemp(path.join(tmpdir(), "tacenta-example-"));
  try {
    await assert.rejects(
      chat({ signIn: async () => client, them: "bob", say: "hello", sendMs: 50, folder, show: (line) => shown.push(line) }),
      /no network/,
    );
    assert.deepEqual(shown, ["not sent to bob: hello"]);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test("the example listens for its whole time after a send, however short a send may take", { timeout: 10_000 }, async () => {
  let ended;
  const end = new Promise((r) => (ended = r));
  const { shown } = await run([], {
    say: "hello",
    sendMs: 100,
    listenMs: 500,
    client: {
      async *messages() {
        // Shut down before that, it gives nothing.
        if (await Promise.race([end, new Promise((r) => setTimeout(r, 300, "early"))]) !== "early") return;
        yield { kind: "message", message: { from: "acme/bob", content: text("hi"), id: "m1" } };
        await end;
      },
      shutdown: async () => ended(),
    },
  });
  assert.deepEqual(shown, ["you to bob: hello", "acme/bob: hi"]);
});

test("the example leaves no timer behind when reading fails before the friend is checked", { timeout: 10_000 }, async () => {
  const timers = () => process.getActiveResourcesInfo().filter((r) => r === "Timeout").length;
  const before = timers();
  // A client that was shut down refuses every call.
  let kind = "notChecked";
  let tries = 0;
  await assert.rejects(run([], {
    say: "hello",
    client: {
      send: async () => { tries += 1; throw Object.assign(new Error(kind), { kind }); },
      async *messages() { throw new Error("no network"); },
      shutdown: async () => { kind = "closed"; },
    },
  }), /no network/);
  // Its next try, half a second later, was already on its way.
  await new Promise((r) => setTimeout(r, 700));
  assert.equal(tries, 2);
  assert.equal(timers(), before, "a timer would keep the program running");
});
