/**
 * A {@link SecureStore} for a computer whose key is held by its TPM 2.0
 * security chip and opened with a PIN the chip limits guesses on.
 * Linux, through the `tpm2-tools` programs and `/dev/tpmrm0`;
 * Windows, through its TPM Base Services (reached by a PowerShell helper,
 * since Node cannot call them). The same store, file for file and item for
 * item, as the Rust crate's `TpmStore`, so either can open what the other
 * made.
 *
 * On first use the chip makes an HMAC key inside itself, bound to this chip
 * and usable only with the PIN, under the chip's guess limit. The wrapping
 * key is the chip's HMAC of a fixed label; the chip's own secret never
 * leaves it. The chip's wrapped copy of the key sits in `dir`, useless on
 * any other chip.
 *
 * Before the PIN is ever sent, the store checks the chip: reachable, its guess
 * limit on and not clearable without the lockout password, and few enough
 * guesses a year that the PIN lasts ten years on average: at most 50,000 for
 * six digits, 500,000 for seven. {@link tpmShortestPin} says how many digits
 * this chip needs (six on a Linux chip after the setup step, seven on Windows'
 * usual settings). A chip that fails is `deviceNotSecureEnough`, with `reason`
 * one of:
 *
 * - `noTpm`: no TPM;
 * - `tpmNotAllowed`: this user may not use it (usually: not in the `tss` group);
 * - `addonMissing`: Linux only, a program it uses is not installed:
 *   `tpm2-tools`, or `secret-tool` (in `libsecret-tools` or `libsecret`);
 * - `tpmChecksFailed`: the guess limit is off, too weak even for an
 *   eight-digit PIN, or clearable, or the storage owner has a password;
 * - `softwareTpm`: the chip says it is a software one (as in most virtual
 *   machines), whose guess limit a copy of its files escapes;
 * - `unsupportedSystem`: neither Linux nor Windows.
 *
 * A wrong PIN is `storeUnavailable` with reason `wrongPin`, and counts
 * against the chip's limit; a chip taking no guesses for now is `pinLocked`;
 * a PIN shorter than the chip needs is `pinTooShort` when the key is first
 * made (a key made before still opens), and spends no guess.
 *
 * The counter is kept in the Secret Service on Linux (GNOME Keyring or
 * KWallet, reached by `secret-tool`) and the user's Credential Manager on
 * Windows, under its own item. While that is locked or not running, as in a
 * plain ssh session, the store is `storeUnavailable` `keyringLocked`. On Windows the guess
 * limit is Windows' own: Windows keeps no password that resets it, which
 * this store cannot check on every machine; each call starts a helper
 * process, so a save takes about a second longer than on Linux. The
 * software-chip check is a tripwire on the maker the chip reports: it
 * catches swtpm and IBM's simulator, not a virtual chip that names another
 * maker, nor one made to lie. The maker's certificate is not checked. The PIN and the wrapping key cross the bus to the chip
 * unencrypted. Clearing the chip loses the key. One process at a time per
 * folder.
 */

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { constants as fsc, promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TacentaError, asTacentaError, needText } from "./errors.js";
import type { SecureStore } from "./index.js";
import { keychainCounter } from "./keychain.js";
import * as tbs from "./tbs.js";
import { HelperError, tpmSession } from "./windows.js";

const MIN_PIN = 6;
const MAX_PIN = 32;
/** The longest PIN a chip may ask for. */
const LONGEST_REQUIRED_PIN = 8;

const LABEL = "tacenta:state-wrap-key:v1";
const KEY_FILE = "tpm-key.v1";
const DEVICE = "/dev/tpmrm0";
const ATTRIBUTES = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign";

export const noKey = (reason: string) => new TacentaError("deviceNotSecureEnough", reason, reason);
export const unavailable = (reason: string) => new TacentaError("storeUnavailable", reason, reason);
export const state = (message: string) => new TacentaError("state", message);

/** One call at a time; whatever stops one is a `TacentaError`. */
export function oneAtATime(): <T>(f: () => Promise<T>) => Promise<T> {
  let queue: Promise<unknown> = Promise.resolve();
  return (f) => {
    const next = queue.then(f).catch((e) => {
      throw asTacentaError(e, "state");
    });
    queue = next.catch(() => {});
    return next;
  };
}

/** The chip's dictionary-attack settings. */
export interface Limits {
  lockoutAuthSet: boolean;
  ownerAuthSet: boolean;
  inLockout: boolean;
  maxAuthFail: bigint;
  lockoutInterval: bigint;
  /** TPM2_PT_MANUFACTURER: four ASCII letters as a big-endian number. */
  manufacturer: number;
}

/** The maker code of swtpm and IBM's simulator; IBM makes no PC TPM. */
const SOFTWARE_MAKERS = [0x4942_4d00, 0x4942_4d20];

/**
 * The fewest digits a PIN needs on this chip so that guessing it takes ten
 * years on average (at most 10^n / 20 guesses a year for n digits), or
 * undefined if even eight would not, or the limit is off.
 */
export function shortestPin(l: Limits): number | undefined {
  if (l.maxAuthFail === 0n || l.lockoutInterval === 0n) return undefined;
  const aYear = l.maxAuthFail + (365n * 24n * 3600n) / l.lockoutInterval;
  for (let n = MIN_PIN; n <= LONGEST_REQUIRED_PIN; n++) {
    if (aYear <= 10n ** BigInt(n) / 20n) return n;
  }
  return undefined;
}

/** Why these settings are refused, or undefined if they are good enough. */
export function refusal(l: Limits): string | undefined {
  if (SOFTWARE_MAKERS.includes(l.manufacturer)) return "softwareTpm";
  if (!l.lockoutAuthSet || l.ownerAuthSet) return "tpmChecksFailed";
  if (shortestPin(l) === undefined) return "tpmChecksFailed";
  return undefined;
}

/** The chip as the store uses it; tests pass a fake. */
export interface Chip {
  limits(): Promise<Limits>;
  create(pin: string): Promise<{ pub: Uint8Array; priv: Uint8Array }>;
  hmac(pub: Uint8Array, priv: Uint8Array, pin: string, data: Uint8Array): Promise<Uint8Array>;
}

/** Where the counter lives; tests pass one in memory. */
export interface Counter {
  read(): Promise<bigint | undefined>;
  write(value: bigint): Promise<void>;
}

/**
 * Whether `pin` is one the store takes: six to thirty-two digits. A chip may
 * need more than six ({@link tpmShortestPin}).
 */
export function validPin(pin: string): boolean {
  return typeof pin === "string" && pin.length >= MIN_PIN && pin.length <= MAX_PIN && /^[0-9]+$/.test(pin);
}

interface Ran {
  ok: boolean;
  stdout: string;
  stderr: string;
  missing: boolean;
}

function run(cmd: string, args: string[], input = ""): Promise<Ran> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, TPM2TOOLS_TCTI: "device:/dev/tpmrm0" },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", (e: NodeJS.ErrnoException) =>
      resolve({ ok: false, stdout, stderr: String(e), missing: e.code === "ENOENT" }),
    );
    child.on("close", (code) => resolve({ ok: code === 0, stdout, stderr: stderr.trim(), missing: false }));
    child.stdin.end(input);
  });
}

async function tool(cmd: string, args: string[], input = ""): Promise<string> {
  const r = await run(cmd, args, input);
  if (r.missing) throw noKey("addonMissing");
  if (r.ok) return r.stdout;
  const lower = r.stderr.toLowerCase();
  // TPM_RC_AUTH_FAIL for the first session: a wrong PIN, counted.
  if (lower.includes("(0x98e)") || lower.includes("0x0000098e")) {
    throw unavailable("wrongPin");
  }
  // TPM_RC_LOCKOUT: the chip is taking no guesses for now.
  if (lower.includes("(0x921)") || lower.includes("0x00000921")) {
    throw unavailable("pinLocked");
  }
  throw state(`${cmd} failed: ${r.stderr}`);
}

/** Read the chip's report strictly. */
export function parseLimits(text: string): Limits {
  const value = (name: string): bigint => {
    const line = text
      .split("\n")
      .map((l) => l.trim())
      .find((l) => l.split(":")[0] === name);
    if (line === undefined) throw state(`the chip did not report ${name}`);
    const raw = line.slice(name.length + 1).trim();
    if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(raw)) throw state(`the chip reported ${name} as ${raw}`);
    return BigInt(raw);
  };
  const flag = (name: string): boolean => {
    const v = value(name);
    if (v !== 0n && v !== 1n) throw state(`the chip reported ${name} as ${v}`);
    return v === 1n;
  };
  const lines = text.split("\n").map((l) => l.trim());
  const at = lines.indexOf("TPM2_PT_MANUFACTURER:");
  const raw = at >= 0 ? /^raw: 0x([0-9a-fA-F]{1,8})$/.exec(lines[at + 1] ?? "") : null;
  if (!raw) throw state("the chip did not report its maker");
  return {
    manufacturer: parseInt(raw[1], 16),
    lockoutAuthSet: flag("lockoutAuthSet"),
    ownerAuthSet: flag("ownerAuthSet"),
    inLockout: flag("inLockout"),
    maxAuthFail: value("TPM2_PT_MAX_AUTH_FAIL"),
    lockoutInterval: value("TPM2_PT_LOCKOUT_INTERVAL"),
  };
}

async function withWork<T>(f: (dir: string) => Promise<T>): Promise<T> {
  const base = process.env.XDG_RUNTIME_DIR || tmpdir();
  const dir = join(base, `tacenta-tpm-${randomBytes(16).toString("hex")}`);
  await fs.mkdir(dir, { mode: 0o700 });
  try {
    return await f(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function primary(work: string): Promise<string> {
  const ctx = join(work, "primary.ctx");
  await tool("tpm2_createprimary", ["-Q", "-C", "o", "-g", "sha256", "-G", "ecc256", "-c", ctx]);
  return ctx;
}

/** The real chip, through tpm2-tools. The PIN goes on standard input. */
const tools: Chip = {
  async limits() {
    try {
      const fd = await fs.open(DEVICE, fsc.O_RDWR);
      await fd.close();
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENOENT") throw noKey("noTpm");
      if (code === "EACCES" || code === "EPERM") throw noKey("tpmNotAllowed");
      throw state(`could not open ${DEVICE}: ${String(e)}`);
    }
    const variable = await tool("tpm2_getcap", ["properties-variable"]);
    const fixed = await tool("tpm2_getcap", ["properties-fixed"]);
    return parseLimits(`${variable}\n${fixed}`);
  },
  create: (pin) =>
    withWork(async (work) => {
      const parent = await primary(work);
      const pub = join(work, "k.pub");
      const priv = join(work, "k.priv");
      await tool(
        "tpm2_create",
        ["-Q", "-C", parent, "-G", "hmac", "-g", "sha256", "-a", ATTRIBUTES, "-p", "file:-", "-u", pub, "-r", priv],
        pin,
      );
      return { pub: await fs.readFile(pub), priv: await fs.readFile(priv) };
    }),
  hmac: (pub, priv, pin, data) =>
    withWork(async (work) => {
      const parent = await primary(work);
      const put = async (name: string, bytes: Uint8Array) => {
        const path = join(work, name);
        await fs.writeFile(path, bytes, { mode: 0o600, flag: "wx" });
        return path;
      };
      const pubPath = await put("k.pub", pub);
      const privPath = await put("k.priv", priv);
      const input = await put("in.bin", data);
      const key = join(work, "k.ctx");
      await tool("tpm2_load", ["-Q", "-C", parent, "-u", pubPath, "-r", privPath, "-c", key]);
      const out = join(work, "out.bin");
      await tool("tpm2_hmac", ["-c", key, "-p", "file:-", "-g", "sha256", "-o", out, input], pin);
      const bytes = await fs.readFile(out);
      if (bytes.length !== 32) throw state("the chip's HMAC is not 32 bytes");
      return Uint8Array.from(bytes);
    }),
};

/** Read the chip's properties from a Windows GetCapability answer. */
export function parseWindowsLimits(properties: Array<[number, number]>): Limits {
  const value = (p: number, name: string): number => {
    const found = properties.find(([q]) => q === p);
    if (found === undefined) throw state(`the chip did not report ${name}`);
    return found[1];
  };
  const permanent = value(tbs.PT_PERMANENT, "TPM2_PT_PERMANENT");
  return {
    manufacturer: value(tbs.PT_MANUFACTURER, "TPM2_PT_MANUFACTURER"),
    ownerAuthSet: (permanent & 1) !== 0,
    lockoutAuthSet: (permanent & 4) !== 0,
    inLockout: (permanent & (1 << 9)) !== 0,
    maxAuthFail: BigInt(value(tbs.PT_MAX_AUTH_FAIL, "TPM2_PT_MAX_AUTH_FAIL")),
    lockoutInterval: BigInt(value(tbs.PT_LOCKOUT_INTERVAL, "TPM2_PT_LOCKOUT_INTERVAL")),
  };
}

function windowsError(e: unknown): unknown {
  if (e instanceof tbs.TpmRc) {
    if (tbs.isAuthFail(e.rc)) return unavailable("wrongPin");
    if (e.rc === tbs.RC_LOCKOUT) return unavailable("pinLocked");
    return state(e.message);
  }
  if (e instanceof tbs.TpmMalformed) return state(e.message);
  if (e instanceof HelperError && e.kind === "tbs") {
    // TBS_E_TPM_NOT_FOUND, TBS_E_SERVICE_NOT_RUNNING, TBS_E_ACCESS_DENIED.
    if (e.code === 0x8028400f || e.code === 0x80284008) return noKey("noTpm");
    if (e.code === 0x80284012) return noKey("tpmNotAllowed");
  }
  if (e instanceof HelperError) return state(e.message);
  return e;
}

async function onWindows<T>(f: (submit: (c: Uint8Array) => Promise<Uint8Array>) => Promise<T>): Promise<T> {
  try {
    return await tpmSession(f);
  } catch (e) {
    throw windowsError(e);
  }
}

/** The real chip on Windows, through TPM Base Services. */
const windowsChip: Chip = {
  limits: () =>
    onWindows(async (submit) => {
      const props = [
        ...tbs.parseProperties(await submit(tbs.getCapability(tbs.PT_MANUFACTURER, 1))),
        ...tbs.parseProperties(await submit(tbs.getCapability(tbs.PT_PERMANENT, 18))),
      ];
      return parseWindowsLimits(props);
    }),
  create: (pin) =>
    onWindows(async (submit) => {
      const parts = tbs.parseCreate(await submit(tbs.create(tbs.SRK, new TextEncoder().encode(pin))));
      if (!tbs.isOneTpm2b(parts.pub) || !tbs.isOneTpm2b(parts.priv)) throw state("the chip's new key is malformed");
      return parts;
    }),
  hmac: (pub, priv, pin, data) =>
    onWindows(async (submit) => {
      if (!tbs.isOneTpm2b(pub) || !tbs.isOneTpm2b(priv)) throw state("the chip's key file is malformed");
      const key = tbs.parseLoad(await submit(tbs.load(tbs.SRK, pub, priv)));
      try {
        return tbs.parseHmac(await submit(tbs.hmac(key, new TextEncoder().encode(pin), data)));
      } finally {
        await submit(tbs.flush(key)).catch(() => {});
      }
    }),
};

function platformChip(): Chip | undefined {
  if (process.platform === "linux") return tools;
  if (process.platform === "win32") return windowsChip;
  return undefined;
}

async function readKeyFile(path: string): Promise<{ pub: Uint8Array; priv: Uint8Array } | undefined> {
  let bytes: Buffer;
  try {
    bytes = await fs.readFile(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw state(`could not read ${path}: ${String(e)}`);
  }
  if (bytes.length < 4) throw state("the chip's key file is malformed");
  const len = bytes.readUInt32BE(0);
  const rest = bytes.subarray(4);
  if (len === 0 || len >= rest.length) throw state("the chip's key file is malformed");
  return { pub: Uint8Array.from(rest.subarray(0, len)), priv: Uint8Array.from(rest.subarray(len)) };
}

async function writeKeyFile(dir: string, pub: Uint8Array, priv: Uint8Array): Promise<void> {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(pub.length, 0);
  await writeWhole(dir, KEY_FILE, Buffer.concat([head, pub, priv]));
}

/**
 * Write `name` in `dir` (made owner-only if missing) whole or not at all:
 * a synced temporary file renamed over it, then the folder synced.
 */
export async function writeWhole(dir: string, name: string, bytes: Uint8Array): Promise<void> {
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const temp = join(dir, `.${name}.new`);
  const fd = await fs.open(temp, "w", 0o600);
  try {
    await fd.writeFile(bytes);
    await fd.sync();
  } finally {
    await fd.close();
  }
  await fs.rename(temp, join(dir, name));
  // Windows cannot sync a folder (and NTFS logs the rename itself); the Rust
  // SDK skips it there too.
  if (process.platform === "win32") return;
  const d = await fs.open(dir, "r");
  try {
    await d.sync();
  } finally {
    await d.close();
  }
}

/** The real chip, for the real-chip test only. */
export const tpmStoreChipForTests: Chip = process.platform === "win32" ? windowsChip : tools;

/** The store from its parts. Exported for tests; apps use {@link tpmStore}. */
export function makeTpmStore(dir: string, pin: string, chip: Chip, counter: Counter): SecureStore {
  needText(dir, "the store needs the path of its folder");
  if (!validPin(pin)) throw new TacentaError("invalidArgument", "the PIN must be six to thirty-two digits");
  let cached: Uint8Array | undefined;
  const serial = oneAtATime();
  const keyFile = join(dir, KEY_FILE);
  const counterValue = async (): Promise<bigint> => {
    const v = await counter.read();
    if (v !== undefined) return v;
    if ((await readKeyFile(keyFile)) !== undefined) throw state("the rollback counter is missing");
    return 0n;
  };
  return {
    wrapKey: () =>
      serial(async () => {
        if (cached) return cached.slice();
        const limits = await chip.limits();
        const refused = refusal(limits);
        if (refused) throw noKey(refused);
        if (limits.inLockout) throw unavailable("pinLocked");
        let parts = await readKeyFile(keyFile);
        if (parts === undefined) {
          const shortest = shortestPin(limits);
          if (shortest === undefined || pin.length < shortest) {
            throw unavailable("pinTooShort");
          }
          // The counter first; a counter still at zero is what a first run
          // that stopped before the key file leaves.
          const held = await counter.read();
          if (held === undefined) await counter.write(0n);
          else if (held !== 0n) throw state("a rollback counter exists without the chip's key");
          parts = await chip.create(pin);
          await writeKeyFile(dir, parts.pub, parts.priv);
        }
        const key = await chip.hmac(parts.pub, parts.priv, pin, new TextEncoder().encode(LABEL));
        cached = key.slice();
        return key;
      }),
    rollbackCounter: () => serial(counterValue),
    commitRollbackCounter: (value) =>
      serial(async () => {
        if (value > 0xffff_ffff_ffff_ffffn) throw state("the rollback counter is exhausted");
        if (value > (await counterValue())) await counter.write(value);
        if ((await counterValue()) < value) throw state("the rollback counter did not advance");
      }),
  };
}

/**
 * A computer's TPM-held key, opened with `pin` (six to thirty-two digits),
 * as a {@link SecureStore}. The chip's files live in `dir`; the counter is
 * the keychain item under `service`. Linux and Windows; elsewhere every
 * call is `deviceNotSecureEnough` with reason `unsupportedSystem`.
 */
export function tpmStore(dir: string, service: string, pin: string): SecureStore {
  const chip = platformChip();
  if (chip === undefined) {
    const refuse = () => Promise.reject(noKey("unsupportedSystem"));
    return { wrapKey: refuse, rollbackCounter: refuse, commitRollbackCounter: refuse };
  }
  return makeTpmStore(dir, pin, chip, keychainCounter(service));
}

/** {@link tpmShortestPin} on a given chip. Exported for tests. */
export async function shortestPinOn(chip: Chip): Promise<number> {
  const limits = await chip.limits();
  const refused = refusal(limits);
  if (refused) throw noKey(refused);
  const n = shortestPin(limits);
  if (n === undefined) throw noKey("tpmChecksFailed");
  return n;
}

/**
 * The fewest digits a new PIN needs on this computer's chip (six to eight),
 * so that guessing it takes ten years on average. Ask before the user
 * chooses one. Spends no guess; refuses as {@link tpmStore} does when the
 * chip cannot hold the key at all.
 */
export async function tpmShortestPin(): Promise<number> {
  const chip = platformChip();
  if (chip === undefined) throw noKey("unsupportedSystem");
  return oneAtATime()(() => shortestPinOn(chip));
}
