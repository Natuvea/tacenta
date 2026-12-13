/**
 * A ready-made {@link SecureStore} on the operating system's keychain, with
 * no dependency beyond the tools the system ships: `security` on macOS (the
 * login Keychain) and `secret-tool` on Linux (the Secret Service, as
 * GNOME Keyring and KWallet provide it). Secrets go to those tools on their
 * standard input, never on a command line another process could read.
 *
 * A keychain that is locked or not running is reported as
 * `storeUnavailable` (retry later, keep the blob); a missing tool or an
 * unsupported system is `unsupportedPlatform`; anything else, including an
 * item that is the wrong shape, is `state`. Use one `service` per account on
 * the machine and one process at a time; calls within a process are
 * serialised.
 *
 * A headless server usually has no Secret Service running, so this store
 * reports `storeUnavailable` there: such a machine has no keychain to offer,
 * and an app must decide where its key and counter live.
 */

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import type { SecureStore } from "./index.js";

const KEY_ACCOUNT = "state-wrap-key.v1";
const COUNTER_ACCOUNT = "state-rollback-counter.v1";

class KeychainError extends Error {
  constructor(
    public readonly kind: "storeUnavailable" | "unsupportedPlatform" | "state",
    message: string,
  ) {
    super(message);
  }
}

interface Ran {
  code: number | null;
  stdout: string;
  stderr: string;
  missing: boolean;
}

function run(cmd: string, args: string[], input?: string): Promise<Ran> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", (e: NodeJS.ErrnoException) =>
      resolve({ code: null, stdout, stderr: String(e), missing: e.code === "ENOENT" }),
    );
    child.on("close", (code) => resolve({ code, stdout, stderr, missing: false }));
    child.stdin.end(input ?? "");
  });
}

/** One platform's two primitives: read an item, or write one in place. */
interface Backend {
  read(service: string, account: string): Promise<string | undefined>;
  write(service: string, account: string, value: string): Promise<void>;
}

function missingTool(tool: string): KeychainError {
  return new KeychainError("unsupportedPlatform", `the keychain tool ${tool} is not installed`);
}

const macos: Backend = {
  async read(service, account) {
    const r = await run("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-w"]);
    if (r.missing) throw missingTool("security");
    if (r.code === 0) return r.stdout.replace(/\n$/, "");
    // 44: errSecItemNotFound, as the tool reports it.
    if (r.code === 44 || /could not be found/.test(r.stderr)) return undefined;
    if (/interaction is not allowed|User interaction|locked/i.test(r.stderr)) {
      throw new KeychainError("storeUnavailable", `the Keychain is locked: ${r.stderr.trim()}`);
    }
    throw new KeychainError("state", `the Keychain refused a read: ${r.stderr.trim()}`);
  },
  async write(service, account, value) {
    // `security -i` reads its commands from standard input, so the value is
    // never on a command line. -U updates in place.
    if (!/^[0-9a-z.-]+$/i.test(service) || !/^[0-9a-z.-]+$/i.test(value)) {
      throw new KeychainError("state", "a keychain name or value has characters this store does not write");
    }
    const r = await run(
      "/usr/bin/security",
      ["-i"],
      `add-generic-password -U -s ${service} -a ${account} -w ${value}\n`,
    );
    if (r.missing) throw missingTool("security");
    if (r.code !== 0 || /error|fail/i.test(r.stderr)) {
      if (/interaction is not allowed|locked/i.test(r.stderr)) {
        throw new KeychainError("storeUnavailable", `the Keychain is locked: ${r.stderr.trim()}`);
      }
      throw new KeychainError("state", `the Keychain refused a write: ${r.stderr.trim()}`);
    }
  },
};

// Without a session bus there is no Secret Service, and secret-tool's lookup
// then exits as it does for an item that is absent: refuse first, so a
// counter is never read as zero for want of a keyring.
function requireBus(): void {
  if (!process.env.DBUS_SESSION_BUS_ADDRESS) {
    throw new KeychainError("storeUnavailable", "no session bus, so no Secret Service to keep the key and counter");
  }
}

const linux: Backend = {
  async read(service, account) {
    requireBus();
    const r = await run("secret-tool", ["lookup", "service", service, "account", account]);
    if (r.missing) throw missingTool("secret-tool");
    if (r.code === 0 && r.stdout.length > 0) return r.stdout.replace(/\n$/, "");
    if (r.code === 1 && r.stderr.trim() === "") return undefined;
    throw new KeychainError("storeUnavailable", `the Secret Service is not available: ${r.stderr.trim()}`);
  },
  async write(service, account, value) {
    requireBus();
    const r = await run(
      "secret-tool",
      ["store", `--label=tacenta ${service} ${account}`, "service", service, "account", account],
      value,
    );
    if (r.missing) throw missingTool("secret-tool");
    if (r.code !== 0) {
      throw new KeychainError("storeUnavailable", `the Secret Service refused a write: ${r.stderr.trim()}`);
    }
  },
};

/**
 * The operating system's keychain as a {@link SecureStore}, under `service`
 * (for example `"com.example.bot.alice"`). macOS and Linux only.
 */
export function osKeychainStore(service: string): SecureStore {
  if (!/^[0-9a-z][0-9a-z.-]*$/i.test(service)) {
    throw new KeychainError("state", "service must be letters, digits, '.' or '-'");
  }
  const backend =
    process.platform === "darwin" ? macos : process.platform === "linux" ? linux : undefined;
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: (b: Backend) => Promise<T>): Promise<T> => {
    const next = queue.then(() => {
      if (!backend) {
        throw new KeychainError("unsupportedPlatform", `no keychain store for ${process.platform}`);
      }
      return f(backend);
    });
    queue = next.catch(() => {});
    return next;
  };

  const readCounter = async (b: Backend): Promise<bigint> => {
    const text = await b.read(service, COUNTER_ACCOUNT);
    if (text === undefined) {
      if ((await b.read(service, KEY_ACCOUNT)) !== undefined) {
        throw new KeychainError("state", "the rollback counter is missing");
      }
      return 0n;
    }
    if (!/^(0|[1-9][0-9]{0,19})$/.test(text) || BigInt(text) > 0xffff_ffff_ffff_ffffn) {
      throw new KeychainError("state", "the rollback counter is not a 64-bit count");
    }
    return BigInt(text);
  };

  return {
    wrapKey: () =>
      serial(async (b) => {
        const stored = await b.read(service, KEY_ACCOUNT);
        if (stored !== undefined) {
          if (!/^[0-9a-f]{64}$/.test(stored)) {
            throw new KeychainError("state", "the wrapping key is not 32 bytes");
          }
          return Uint8Array.from(Buffer.from(stored, "hex"));
        }
        if ((await b.read(service, COUNTER_ACCOUNT)) !== undefined) {
          throw new KeychainError("state", "a rollback counter exists without its key");
        }
        const key = randomBytes(32);
        // The counter first: once the key exists, a missing counter is refused.
        await b.write(service, COUNTER_ACCOUNT, "0");
        await b.write(service, KEY_ACCOUNT, key.toString("hex"));
        if ((await b.read(service, KEY_ACCOUNT)) !== key.toString("hex")) {
          throw new KeychainError("state", "the wrapping key could not be read back");
        }
        return Uint8Array.from(key);
      }),
    rollbackCounter: () => serial(readCounter),
    commitRollbackCounter: (value) =>
      serial(async (b) => {
        if (value > (await readCounter(b))) {
          await b.write(service, COUNTER_ACCOUNT, value.toString());
        }
        if ((await readCounter(b)) < value) {
          throw new KeychainError("state", "the rollback counter did not advance");
        }
      }),
  };
}
