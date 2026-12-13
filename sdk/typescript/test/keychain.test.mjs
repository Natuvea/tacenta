// osKeychainStore against the real keychain of the machine it runs on. It
// writes and then removes items under a random service name, so it runs only
// when asked: TACENTA_KEYCHAIN_TEST=1 npm test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";

const asked = process.env.TACENTA_KEYCHAIN_TEST === "1";

function remove(service) {
  for (const account of ["state-wrap-key.v1", "state-rollback-counter.v1"]) {
    if (process.platform === "darwin") {
      spawnSync("/usr/bin/security", ["delete-generic-password", "-s", service, "-a", account]);
    } else {
      spawnSync("secret-tool", ["clear", "service", service, "account", account]);
    }
  }
}

function overwrite(service, account, value) {
  if (process.platform === "darwin") {
    execFileSync("/usr/bin/security", ["-i"], { input: `add-generic-password -U -s ${service} -a ${account} -w ${value}\n` });
  } else {
    execFileSync("secret-tool", ["store", "--label=t", "service", service, "account", account], { input: value });
  }
}

test("osKeychainStore: a stable key, a counter that only goes up, refusals", { skip: !asked }, async () => {
  const { osKeychainStore } = await import("../dist/index.js");
  const service = `com.tacenta.keychain-test.${Math.random().toString(16).slice(2, 10)}`;
  try {
    const store = osKeychainStore(service);
    const key = await store.wrapKey();
    assert.equal(key.length, 32);
    assert.deepEqual(await store.wrapKey(), key);
    assert.deepEqual(await osKeychainStore(service).wrapKey(), key, "a new instance reads the same key");
    assert.equal(await store.rollbackCounter(), 0n);
    await store.commitRollbackCounter(3n);
    assert.equal(await store.rollbackCounter(), 3n);
    await store.commitRollbackCounter(2n);
    assert.equal(await osKeychainStore(service).rollbackCounter(), 3n, "a lower commit does not lower it");

    overwrite(service, "state-rollback-counter.v1", "x1");
    await assert.rejects(store.rollbackCounter(), (e) => e.kind === "state");
    remove(service);
    overwrite(service, "state-wrap-key.v1", "ab".repeat(32));
    await assert.rejects(store.rollbackCounter(), (e) => e.kind === "state" && /missing/.test(e.message),
      "once the key exists, a missing counter is refused, not read as zero");
  } finally {
    remove(service);
  }
});
