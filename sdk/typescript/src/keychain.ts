/**
 * The rollback counter of a store whose key is elsewhere (`tpmStore`,
 * `touchIdStore`), as one item in the operating system's keychain: the
 * Secret Service on Linux (through `secret-tool`), the user's Credential
 * Manager on Windows, and the login keychain on a Mac (through `security`).
 * Values go to those tools on their standard input, never on a command
 * line. A keychain that is locked or not running is `storeUnavailable`
 * `keyringLocked`; one whose tool is not installed is `deviceNotSecureEnough`
 * `addonMissing`.
 *
 * No store keeps its key here: a key in the keychain is readable by any
 * program running as the user, which is too weak to offer.
 */

import { spawn } from "node:child_process";
import { TacentaError } from "./errors.js";
import { HelperError, credentialRead, credentialWrite } from "./windows.js";

const locked = (message: string) => new TacentaError("storeUnavailable", message, "keyringLocked");
const state = (message: string) => new TacentaError("state", message);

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
export interface Backend {
  read(service: string, account: string): Promise<string | undefined>;
  write(service: string, account: string, value: string): Promise<void>;
}

function missingTool(tool: string): TacentaError {
  return new TacentaError("deviceNotSecureEnough", `the keychain tool ${tool} is not installed`, "addonMissing");
}

// Without a session bus there is no Secret Service, and secret-tool's lookup
// then exits as it does for an item that is absent: refuse first, so a
// counter is never read as zero for want of a keyring.
function requireBus(): void {
  if (!process.env.DBUS_SESSION_BUS_ADDRESS) {
    throw locked("no session bus, so no Secret Service to keep the key and counter");
  }
}

/** `secret-tool`; the path is a parameter for tests. Not part of the package's API. */
export const secretTool = (tool = "secret-tool"): Backend => ({
  async read(service, account) {
    requireBus();
    const r = await run(tool, ["lookup", "service", service, "account", account]);
    if (r.missing) throw missingTool("secret-tool");
    if (r.code === 0 && r.stdout.length > 0) return r.stdout.replace(/\n$/, "");
    if (r.code === 1 && r.stderr.trim() === "") return undefined;
    throw locked(`the Secret Service is not available: ${r.stderr.trim()}`);
  },
  async write(service, account, value) {
    requireBus();
    const r = await run(
      tool,
      ["store", `--label=tacenta ${service} ${account}`, "service", service, "account", account],
      value,
    );
    if (r.missing) throw missingTool("secret-tool");
    if (r.code !== 0) {
      throw locked(`the Secret Service refused a write: ${r.stderr.trim()}`);
    }
  },
});

// A Mac: the login keychain, through the `security` tool, as the Rust
// SDK's counter does. The path is a parameter for tests.
export const securityTool = (tool = "/usr/bin/security"): Backend => ({
  async read(service, account) {
    const r = await run(tool, ["find-generic-password", "-s", service, "-a", account, "-w"]);
    if (r.missing) throw missingTool("security");
    if (r.code === 0) return r.stdout.replace(/\n$/, "");
    // 44: errSecItemNotFound, as the tool reports it. Nothing else counts as
    // absent: "a default keychain could not be found" does not mean there
    // was no counter.
    if (r.code === 44) return undefined;
    if (/interaction is not allowed|locked/i.test(r.stderr)) {
      throw locked(`the Keychain is locked: ${r.stderr.trim()}`);
    }
    throw state(`the Keychain refused a read: ${r.stderr.trim()}`);
  },
  async write(service, account, value) {
    // `security -i` reads its commands from standard input, so the value is
    // never on a command line. -U updates in place. The service is checked
    // by keychainCounter; the value is a decimal count.
    if (!/^[0-9]+$/.test(value)) throw state("a counter is a decimal count");
    const r = await run(tool, ["-i"], `add-generic-password -U -s ${service} -a ${account} -w ${value}\n`);
    if (r.missing) throw missingTool("security");
    if (r.code !== 0 || /error|fail/i.test(r.stderr)) {
      if (/interaction is not allowed|locked/i.test(r.stderr)) {
        throw locked(`the Keychain is locked: ${r.stderr.trim()}`);
      }
      throw state(`the Keychain refused a write: ${r.stderr.trim()}`);
    }
  },
});

/** A refusal by Credential Manager, or a helper that failed, which nobody can unlock. */
const credentialError = (e: unknown) =>
  (e instanceof HelperError && e.kind === "credentials" ? locked : state)((e as Error).message);

/**
 * Windows: the user's Credential Manager, through the shared helper. Only the
 * store's counter lives here. Exported for tests; not part of the package's API.
 */
export const credentialManager: Backend = {
  async read(service, account) {
    try {
      return await credentialRead(service, account);
    } catch (e) {
      throw credentialError(e);
    }
  },
  async write(service, account, value) {
    try {
      await credentialWrite(service, account, value);
    } catch (e) {
      throw credentialError(e);
    }
  },
};

/**
 * The rollback counter alone, as a keychain item of its own, for a store
 * whose key is elsewhere (`tpmStore`, `touchIdStore`). The same item the
 * Rust SDK's chip stores use: the Secret Service on Linux, the user's
 * Credential Manager on Windows (`tacenta/<service>/tpm-state-rollback-counter.v1`,
 * kept on this machine only), the login keychain on a Mac.
 */
export function keychainCounter(service: string): {
  read(): Promise<bigint | undefined>;
  write(value: bigint): Promise<void>;
} {
  if (typeof service !== "string" || !/^[0-9a-z][0-9a-z.-]*$/i.test(service)) {
    throw new TacentaError("invalidArgument", "service must be letters, digits, '.' or '-'");
  }
  const account = "tpm-state-rollback-counter.v1";
  const backend = process.platform === "win32" ? credentialManager : process.platform === "darwin" ? securityTool() : secretTool();
  return {
    async read() {
      const text = await backend.read(service, account);
      if (text === undefined) return undefined;
      if (!/^(0|[1-9][0-9]{0,19})$/.test(text) || BigInt(text) > 0xffff_ffff_ffff_ffffn) {
        throw state("the rollback counter is not a 64-bit count");
      }
      return BigInt(text);
    },
    write: (value) => backend.write(service, account, value.toString()),
  };
}
