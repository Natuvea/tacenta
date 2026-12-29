/**
 * A {@link SecureStore} for a Mac computer whose key is held by its Secure
 * Enclave and used only after a current fingerprint. The same store, file for
 * file and item for item, as the Rust crate's `TouchIdStore`, so either can
 * open what the other made.
 *
 * Node cannot call the Secure Enclave itself, so each call runs a short
 * script in macOS's own JavaScript (`osascript -l JavaScript`), which ships
 * with every Mac, as the Windows TPM is reached through PowerShell.
 *
 * On first use the Secure Enclave makes a P-256 key that never leaves it,
 * usable only after a match with a finger enrolled when it was made: adding
 * or removing a finger kills it. Its blob, useless on any other Mac, sits in
 * `dir` with its public half and a peer's public key whose private half was
 * thrown away. The wrapping key is the HMAC of a fixed label under their
 * shared secret, so it exists only after a finger, on this Mac. On every
 * open the key's public half must match the one saved, so a blob the system
 * silently replaces with a new key is refused.
 *
 * A key that can't be made (no Secure Enclave, no Touch ID or no finger
 * enrolled) is `deviceNotSecureEnough` with reason `noSecureEnclave: <domain>
 * <code>`; the store asks for the first finger before it keeps the key, so a
 * Mac where no finger can be used keeps nothing. Later, Touch ID's public
 * refusals: no Touch ID or no finger enrolled is `deviceNotSecureEnough`
 * `noTouchId`; a lockout after failed matches (until the Mac's password is
 * typed) is `storeUnavailable` `fingerLocked`; a cancelled prompt
 * is `cancelled`; any other refusal is `storeUnavailable` `touchIdFailed:
 * <domain> <code>`. The system has no code of its own for a key whose fingers
 * changed, so a kept key that is refused, not by a cancel, while the enrolled
 * fingers differ from the ones it was made under, or none is left, is
 * `deviceLockChanged`. (Not yet tried by changing a finger on a real Mac.)
 * Anywhere but a Mac, every call is `deviceNotSecureEnough`
 * `unsupportedSystem`.
 *
 * The counter is the login keychain item the TPM store uses
 * (`tpm-state-rollback-counter.v1` under `service`).
 *
 * What it does not do: someone who knows the Mac's password can unlock the
 * finger check again after a lockout and try more fingers; a finger can be
 * forced. The blob is read back through an attribute Apple's own CryptoKit
 * uses but does not document (`"toid"`); if that changed, the store refuses.
 * The shared secret passes through the script's output: this store wipes its
 * own copies; the script's are freed when it exits, not wiped. One process
 * at a time per folder.
 */

import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { promises as fs } from "node:fs";
import { join } from "node:path";
import { TacentaError, needText } from "./errors.js";
import type { SecureStore } from "./index.js";
import { keychainCounter } from "./keychain.js";
import { noKey, oneAtATime, state, unavailable, writeWhole, type Counter } from "./tpm.js";

const LABEL = "tacenta:state-wrap-key:v1";
/**
 * The parts (blob, public half, peer and, if the system said, the fingers it
 * was made under), each with a two-byte big-endian length.
 */
const KEY_FILE = "se-key.v1";
/** The largest count the counter item holds. */
const MAX_COUNTER = 0xffff_ffff_ffff_ffffn;
/** An uncompressed P-256 point. */
const POINT_LEN = 65;

/**
 * A key: its blob, its public half, the peer's public key, and the fingers
 * enrolled when it was made, if known.
 */
export interface Key {
  blob: Uint8Array;
  public: Uint8Array;
  peer: Uint8Array;
  fingers?: Uint8Array;
}

/**
 * The fingers this Mac takes now, as the system sums them up (other fingers,
 * another value); `"none"` if none is enrolled; `"unknown"` if the system
 * does not say now (a lockout, say).
 */
export type Fingers = Uint8Array | "none" | "unknown";

/** The Secure Enclave, as this store uses it. Tests use a fake. */
export interface Enclave {
  /** Make a key that needs a current finger, and a peer key; asks for no finger. */
  create(): Promise<Key>;
  /** The fingers enrolled now; asks for no finger. */
  fingers(): Promise<Fingers>;
  /** The key from its blob, checked against `expectPublic`, then the shared secret with `peer` (asks for the finger). */
  agree(blob: Uint8Array, expectPublic: Uint8Array, peer: Uint8Array): Promise<Uint8Array>;
}

/**
 * What a refusal from the Secure Enclave or Touch ID means, from its error
 * domain and code: only the public `LAError` codes and the system's cancel
 * (-128) are named. A key that cannot be made means this Mac cannot keep
 * one. Exported for tests.
 */
export function refusal(domain: string, code: number, creating: boolean): TacentaError {
  const la = domain === "com.apple.LocalAuthentication";
  if (creating) return noKey(`noSecureEnclave: ${domain} ${code}`);
  if (la && code === -8) return unavailable("fingerLocked");
  if (la && [-2, -4, -9, -1004].includes(code)) return unavailable("cancelled");
  if (la && code >= -7 && code <= -5) return noKey("noTouchId");
  if (la && code === -1) return unavailable("fingerNotMatched");
  if (code === -128) return unavailable("cancelled");
  return unavailable(`touchIdFailed: ${domain} ${code}`);
}

// The script each call runs. Its answer is one line: `shared:<hex>`, or JSON
// with the new key's parts (base64), `{"different":true}`, or a refusal
// `{"error":{"domain","code","creating"}}`. The bridge gives a null result
// as an object whose isNil() is true; reading through one crashes it.
const SCRIPT = String.raw`
ObjC.import('Foundation'); ObjC.import('Security'); ObjC.import('LocalAuthentication');
const K = (n) => ObjC.castRefToObject($[n]);
const nil = (r) => ObjC.castRefToObject(r).isNil();
const b64 = (o) => o.base64EncodedStringWithOptions(0).js;
const data = (s) => $.NSData.alloc.initWithBase64EncodedStringOptions($(s), 0);
class Refused { constructor(e, creating) { this.e = e; this.creating = creating; } }
function check(r, e, creating) { if (nil(r)) throw new Refused(e, creating); return r; }
function publicOf(key) {
  const e = Ref();
  const pub = check($.SecKeyCopyPublicKey(key), e, false);
  return check($.SecKeyCopyExternalRepresentation(pub, e), e, false);
}
// LAPolicyDeviceOwnerAuthenticationWithBiometrics is 1; LAErrorPasscodeNotSet
// is -5 and LAErrorBiometryNotEnrolled -7.
function fingers() {
  const c = $.LAContext.alloc.init;
  const e = $();
  if (c.canEvaluatePolicyError(1, e)) {
    const sum = c.evaluatedPolicyDomainState;
    return sum.isNil() ? 'unknown' : b64(sum);
  }
  return !e.isNil() && (e.code === -5 || e.code === -7) ? 'none' : 'unknown';
}
function create(finger) {
  // Before the key, so a finger added meanwhile never passes for one the key
  // was made under.
  const now = finger ? fingers() : 'unknown';
  const e = Ref();
  const flags = finger ? ((1 << 30) | (1 << 3)) : (1 << 30);
  const access = check($.SecAccessControlCreateWithFlags($.kCFAllocatorDefault,
    K('kSecAttrAccessibleWhenUnlockedThisDeviceOnly'), flags, e), e, true);
  const priv = $.NSMutableDictionary.alloc.init;
  priv.setObjectForKey($.NSNumber.numberWithBool(false), K('kSecAttrIsPermanent'));
  priv.setObjectForKey(ObjC.castRefToObject(access), K('kSecAttrAccessControl'));
  const attrs = $.NSMutableDictionary.alloc.init;
  attrs.setObjectForKey(K('kSecAttrKeyTypeECSECPrimeRandom'), K('kSecAttrKeyType'));
  attrs.setObjectForKey($.NSNumber.numberWithInt(256), K('kSecAttrKeySizeInBits'));
  attrs.setObjectForKey(K('kSecAttrTokenIDSecureEnclave'), K('kSecAttrTokenID'));
  attrs.setObjectForKey(priv, K('kSecPrivateKeyAttrs'));
  const key = check($.SecKeyCreateRandomKey(attrs, e), e, true);
  const blob = ObjC.castRefToObject($.SecKeyCopyAttributes(key)).objectForKey('toid');
  if (blob.isNil()) return JSON.stringify({ noBlob: true });
  const pa = $.NSMutableDictionary.alloc.init;
  pa.setObjectForKey(K('kSecAttrKeyTypeECSECPrimeRandom'), K('kSecAttrKeyType'));
  pa.setObjectForKey($.NSNumber.numberWithInt(256), K('kSecAttrKeySizeInBits'));
  const peer = check($.SecKeyCreateRandomKey(pa, e), e, false);
  return JSON.stringify({
    blob: b64(blob),
    public: b64(ObjC.castRefToObject(publicOf(key))),
    peer: b64(ObjC.castRefToObject(publicOf(peer))),
    fingers: now,
  });
}
function agree(blob, expect, peer) {
  const e = Ref();
  const ro = $.NSMutableDictionary.alloc.init;
  ro.setObjectForKey(K('kSecAttrTokenIDSecureEnclave'), K('kSecAttrTokenID'));
  ro.setObjectForKey(data(blob), 'toid');
  const key = check($.SecKeyCreateWithData($.NSData.data, ro, e), e, false);
  if (!ObjC.castRefToObject(publicOf(key)).isEqualToData(data(expect))) {
    return JSON.stringify({ different: true });
  }
  const pa = $.NSMutableDictionary.alloc.init;
  pa.setObjectForKey(K('kSecAttrKeyTypeECSECPrimeRandom'), K('kSecAttrKeyType'));
  pa.setObjectForKey(K('kSecAttrKeyClassPublic'), K('kSecAttrKeyClass'));
  pa.setObjectForKey($.NSNumber.numberWithInt(256), K('kSecAttrKeySizeInBits'));
  const peerKey = check($.SecKeyCreateWithData(data(peer), pa, e), e, false);
  const shared = ObjC.castRefToObject(check($.SecKeyCopyKeyExchangeResult(key,
    K('kSecKeyAlgorithmECDHKeyExchangeStandard'), peerKey, $.NSDictionary.dictionary, e), e, false));
  const bytes = shared.bytes;
  let out = 'shared:';
  for (let i = 0; i < shared.length; i++) out += ('0' + bytes[i].toString(16)).slice(-2);
  return out;
}
function run(argv) {
  try {
    if (argv[0] === 'create') return create(argv[1] === 'finger');
    if (argv[0] === 'fingers') return JSON.stringify({ fingers: fingers() });
    if (argv[0] === 'agree') return agree(argv[1], argv[2], argv[3]);
    return JSON.stringify({ unknown: argv[0] });
  } catch (x) {
    if (!(x instanceof Refused)) throw x;
    // A refusal that set no error leaves the reference untouched, and the
    // bridge cannot read an untouched one.
    let err;
    try { err = ObjC.castRefToObject(x.e[0]); } catch (_) { err = undefined; }
    if (err === undefined || err.isNil()) return JSON.stringify({ error: { domain: '', code: 0, creating: x.creating } });
    return JSON.stringify({ error: { domain: err.domain.js, code: err.code, creating: x.creating } });
  }
}
`;

/** Run the script with `args`; its answer, as bytes the caller wipes. */
function script(program: string, args: string[]): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const child = spawn(program, ["-l", "JavaScript", "-", ...args], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const out: Buffer[] = [];
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => out.push(d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", (e) => reject(state(`could not run osascript: ${String(e)}`)));
    child.on("close", (code) => {
      const all = Buffer.concat(out);
      for (const b of out) b.fill(0);
      if (code === 0) return resolve(all);
      all.fill(0);
      reject(state(`osascript failed: ${stderr.trim()}`));
    });
    child.stdin.end(SCRIPT);
  });
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");

/** What the script answered, other than a shared secret. */
function answer(out: Buffer): Record<string, unknown> {
  try {
    const parsed = JSON.parse(out.toString("utf8"));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw state("osascript gave an answer this store does not read");
    }
    if (parsed.error) {
      const { domain, code, creating } = parsed.error;
      if (domain === "") throw state("the Secure Enclave refused, with no error");
      throw refusal(String(domain), Number(code), Boolean(creating));
    }
    return parsed;
  } catch (e) {
    if (e instanceof TacentaError) throw e;
    throw state("osascript gave an answer this store does not read");
  }
}

/** The script's word for the fingers: base64, `none` or `unknown`. */
function fingersFrom(word: unknown): Fingers {
  if (word === "none" || word === "unknown") return word;
  const sum = typeof word === "string" ? Uint8Array.from(Buffer.from(word, "base64")) : undefined;
  return sum?.length ? sum : "unknown";
}

/** Whether a key made under the fingers `then` can't work under those of `now`. */
function changed(then: Uint8Array | undefined, now: Fingers): boolean {
  if (now === "none") return true;
  return now !== "unknown" && then !== undefined && !Buffer.from(then).equals(now);
}

/**
 * The Mac's Secure Enclave, through `osascript`. `finger: false` and another
 * `program` are for tests only.
 */
export function osascriptEnclave(finger = true, program = "/usr/bin/osascript"): Enclave {
  return {
    async create() {
      const a = answer(await script(program, ["create", finger ? "finger" : "none"]));
      if (a.noBlob) throw noKey("noSecureEnclave: the key has no blob");
      const part = (k: string) => {
        if (typeof a[k] !== "string") throw state("osascript gave an answer this store does not read");
        return Uint8Array.from(Buffer.from(a[k] as string, "base64"));
      };
      const now = fingersFrom(a.fingers);
      return {
        blob: part("blob"),
        public: part("public"),
        peer: part("peer"),
        fingers: typeof now === "string" ? undefined : now,
      };
    },
    async fingers() {
      return fingersFrom(answer(await script(program, ["fingers"])).fingers);
    },
    async agree(blob, expectPublic, peer) {
      const out = await script(program, ["agree", b64(blob), b64(expectPublic), b64(peer)]);
      const prefix = Buffer.from("shared:");
      if (out.subarray(0, prefix.length).equals(prefix)) {
        // Decode the hex from the bytes themselves, so no string holds it.
        const hex = out.subarray(prefix.length).subarray(0, 64);
        const shared = new Uint8Array(32);
        const digit = (c: number) => (c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x61 && c <= 0x66 ? c - 0x57 : -1);
        // Exactly 64 hex digits, then at most the newline osascript adds.
        const end = prefix.length + 64;
        let ok = out.length === end || (out.length === end + 1 && out[end] === 0x0a);
        for (let i = 0; ok && i < 32; i++) {
          const hi = digit(hex[2 * i]);
          const lo = digit(hex[2 * i + 1]);
          if (hi < 0 || lo < 0) ok = false;
          else shared[i] = (hi << 4) | lo;
        }
        out.fill(0);
        if (!ok) {
          shared.fill(0);
          throw state("the shared secret has the wrong length");
        }
        return shared;
      }
      const a = answer(out);
      if (a.different) throw state("the Secure Enclave did not give back the key this store made");
      throw state("osascript gave an answer this store does not read");
    },
  };
}

async function readKeyFile(path: string): Promise<Key | undefined> {
  let bytes: Buffer;
  try {
    bytes = await fs.readFile(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw state(`could not read ${path}: ${String(e)}`);
  }
  const bad = () => state("the Secure Enclave key file is malformed");
  const parts: Uint8Array[] = [];
  let at = 0;
  while (at < bytes.length) {
    if (at + 2 > bytes.length) throw bad();
    const len = bytes.readUInt16BE(at);
    at += 2;
    if (len === 0 || at + len > bytes.length) throw bad();
    parts.push(Uint8Array.from(bytes.subarray(at, at + len)));
    at += len;
  }
  if (parts.length < 3 || parts.length > 4) throw bad();
  if (parts[1].length !== POINT_LEN || parts[2].length !== POINT_LEN) throw bad();
  return { blob: parts[0], public: parts[1], peer: parts[2], fingers: parts[3] };
}

function wrapKeyFrom(shared: Uint8Array): Uint8Array {
  const key = Uint8Array.from(createHmac("sha256", shared).update(LABEL).digest());
  shared.fill(0);
  return key;
}

/** The store from its parts. Exported for tests; apps use {@link touchIdStore}. */
export function makeTouchIdStore(dir: string, enclave: Enclave, counter: Counter): SecureStore {
  needText(dir, "the store needs the path of its folder");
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
        const kept = await readKeyFile(keyFile);
        if (kept === undefined) {
          // The counter first, as in the TPM store: once the key exists, a
          // missing counter is refused.
          const held = await counter.read();
          if (held === undefined) await counter.write(0n);
          else if (held !== 0n) throw state("a rollback counter exists without the Secure Enclave key");
          const made = await enclave.create();
          if (made.public.length !== POINT_LEN || made.peer.length !== POINT_LEN || made.blob.length === 0) {
            throw state("the Secure Enclave gave a key of the wrong shape");
          }
          const file: Buffer[] = [];
          const all = [made.blob, made.public, made.peer];
          if (made.fingers?.length) all.push(made.fingers);
          for (const part of all) {
            if (part.length > 0xffff) throw state("a Secure Enclave key part is too long");
            const len = Buffer.alloc(2);
            len.writeUInt16BE(part.length, 0);
            file.push(len, Buffer.from(part));
          }
          // The first finger before the key is kept: a Mac where no finger
          // can be used keeps no key it could never open.
          const key = wrapKeyFrom(await enclave.agree(made.blob, made.public, made.peer));
          await writeWhole(dir, KEY_FILE, Buffer.concat(file));
          cached = key.slice();
          return key;
        }
        let shared: Uint8Array;
        try {
          shared = await enclave.agree(kept.blob, kept.public, kept.peer);
        } catch (e) {
          const refused = e as TacentaError;
          const asked = refused.kind === "storeUnavailable" || refused.kind === "deviceNotSecureEnough";
          if (asked && refused.reason !== "cancelled") {
            // Not knowing the fingers must not hide the refusal itself.
            const now = await enclave.fingers().catch((): Fingers => "unknown");
            if (changed(kept.fingers, now)) {
              throw new TacentaError("deviceLockChanged", "the fingers on this Mac changed, so its key no longer works");
            }
          }
          throw e;
        }
        const key = wrapKeyFrom(shared);
        cached = key.slice();
        return key;
      }),
    rollbackCounter: () => serial(counterValue),
    commitRollbackCounter: (value) =>
      serial(async () => {
        if (value > MAX_COUNTER) throw state("the rollback counter is exhausted");
        if (value > (await counterValue())) await counter.write(value);
        if ((await counterValue()) < value) throw state("the rollback counter did not advance");
      }),
  };
}

/**
 * A Mac computer's Secure Enclave key, used only with a finger on Touch ID,
 * as a {@link SecureStore}. The key's files live in `dir` (made owner-only
 * if missing); the counter is the login keychain item under `service`
 * (letters, digits, `.` and `-`). Nothing touches the Secure Enclave until
 * the key is first asked for. A Mac only; elsewhere every call is
 * `deviceNotSecureEnough` with reason `unsupportedSystem`.
 */
export function touchIdStore(dir: string, service: string): SecureStore {
  if (process.platform !== "darwin") {
    const refuse = () => Promise.reject(noKey("unsupportedSystem"));
    return { wrapKey: refuse, rollbackCounter: refuse, commitRollbackCounter: refuse };
  }
  return makeTouchIdStore(dir, osascriptEnclave(true), keychainCounter(service));
}
