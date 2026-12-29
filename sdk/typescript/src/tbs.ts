/**
 * TPM 2.0 commands, built and read byte by byte, for the chip on
 * Windows. The twin of the Rust SDK's `tpm_store/tbs.rs`: the same
 * six commands, the same bytes. Internal; not part of the package's surface.
 */

export class TpmRc extends Error {
  constructor(public readonly rc: number) {
    super(`the chip refused: 0x${rc.toString(16)}`);
  }
}

export class TpmMalformed extends Error {}

/** TPM_RC_LOCKOUT: the chip is taking no guesses for now. */
export const RC_LOCKOUT = 0x921;

/** TPM_RC_AUTH_FAIL, with or without the session it names: a wrong PIN. */
export function isAuthFail(rc: number): boolean {
  return rc < 0x1000 && (rc & 0x80) !== 0 && (rc & 0x3f) === 0x0e && (rc & 0x40) === 0;
}

/** The storage key Windows keeps in every chip it sets up. */
export const SRK = 0x8100_0001;
export const PT_MANUFACTURER = 0x105;
export const PT_PERMANENT = 0x200;
export const PT_MAX_AUTH_FAIL = 0x20f;
export const PT_LOCKOUT_INTERVAL = 0x210;
/** fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign; not noDA. */
export const KEY_ATTRIBUTES = 0x0004_0072;

const ST_NO_SESSIONS = 0x8001;
const ST_SESSIONS = 0x8002;

function u16(n: number): number[] {
  return [(n >>> 8) & 0xff, n & 0xff];
}
function u32(n: number): number[] {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}
function tpm2b(bytes: ArrayLike<number>): number[] {
  return [...u16(bytes.length), ...Array.from(bytes)];
}

function command(code: number, handles: number[], password: Uint8Array | undefined, params: number[]): Uint8Array {
  const body: number[] = handles.flatMap(u32);
  if (password !== undefined) {
    const session = [...u32(0x4000_0009), ...tpm2b([]), 0x01, ...tpm2b(password)];
    body.push(...u32(session.length), ...session);
  }
  body.push(...params);
  const tag = password !== undefined ? ST_SESSIONS : ST_NO_SESSIONS;
  return Uint8Array.from([...u16(tag), ...u32(10 + body.length), ...u32(code), ...body]);
}

class Reader {
  constructor(
    private b: Uint8Array,
    public at = 0,
  ) {}
  take(n: number): Uint8Array {
    if (this.at + n > this.b.length) throw new TpmMalformed("the chip's answer is cut short");
    const out = this.b.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }
  u8(): number {
    return this.take(1)[0];
  }
  u16(): number {
    const b = this.take(2);
    return (b[0] << 8) | b[1];
  }
  u32(): number {
    const b = this.take(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }
  tpm2b(): Uint8Array {
    return this.take(this.u16());
  }
  /** A sized buffer with its two-byte size kept in front. */
  tpm2bWhole(): Uint8Array {
    const start = this.at;
    this.tpm2b();
    return this.b.slice(start, this.at);
  }
  rest(): Uint8Array {
    return this.take(this.b.length - this.at);
  }
}

function response(bytes: Uint8Array, handles: number): { handles: number[]; params: Uint8Array } {
  const r = new Reader(bytes);
  const tag = r.u16();
  const size = r.u32();
  const rc = r.u32();
  if (size !== bytes.length) throw new TpmMalformed("the chip's answer has the wrong size");
  if (rc !== 0) throw new TpmRc(rc);
  const hs: number[] = [];
  for (let i = 0; i < handles; i++) hs.push(r.u32());
  let params: Uint8Array;
  if (tag === ST_SESSIONS) params = r.take(r.u32());
  else if (tag === ST_NO_SESSIONS) params = r.rest();
  else throw new TpmMalformed("the chip's answer has an unknown tag");
  return { handles: hs, params };
}

export function getCapability(first: number, count: number): Uint8Array {
  return command(0x17a, [], undefined, [...u32(6), ...u32(first), ...u32(count)]);
}

export function parseProperties(bytes: Uint8Array): Array<[number, number]> {
  const r = new Reader(response(bytes, 0).params);
  r.u8();
  if (r.u32() !== 6) throw new TpmMalformed("the chip answered about something else");
  const n = r.u32();
  if (n > 256) throw new TpmMalformed("the chip listed too many properties");
  const out: Array<[number, number]> = [];
  for (let i = 0; i < n; i++) out.push([r.u32(), r.u32()]);
  return out;
}

function keyTemplate(): number[] {
  return [...u16(0x0008), ...u16(0x000b), ...u32(KEY_ATTRIBUTES), ...tpm2b([]), ...u16(0x0005), ...u16(0x000b), ...tpm2b([])];
}

export function create(parent: number, pin: Uint8Array): Uint8Array {
  const sensitive = [...tpm2b(pin), ...tpm2b([])];
  const params = [...tpm2b(sensitive), ...tpm2b(keyTemplate()), ...tpm2b([]), ...u32(0)];
  return command(0x153, [parent], new Uint8Array(), params);
}

/** The new key's public and wrapped private parts, each size-prefixed. */
export function parseCreate(bytes: Uint8Array): { pub: Uint8Array; priv: Uint8Array } {
  const r = new Reader(response(bytes, 0).params);
  const priv = r.tpm2bWhole();
  const pub = r.tpm2bWhole();
  return { pub, priv };
}

export function load(parent: number, pub: Uint8Array, priv: Uint8Array): Uint8Array {
  return command(0x157, [parent], new Uint8Array(), [...priv, ...pub]);
}

export function parseLoad(bytes: Uint8Array): number {
  return response(bytes, 1).handles[0];
}

/** Whether `bytes` is one size-prefixed buffer, exactly. */
export function isOneTpm2b(bytes: Uint8Array): boolean {
  if (bytes.length < 3) return false;
  return ((bytes[0] << 8) | bytes[1]) === bytes.length - 2;
}

export function hmac(key: number, pin: Uint8Array, data: Uint8Array): Uint8Array {
  return command(0x155, [key], pin, [...tpm2b(data), ...u16(0x000b)]);
}

export function parseHmac(bytes: Uint8Array): Uint8Array {
  const out = new Reader(response(bytes, 0).params).tpm2b();
  if (out.length !== 32) throw new TpmMalformed("the chip's HMAC is not 32 bytes");
  return Uint8Array.from(out);
}

export function flush(handle: number): Uint8Array {
  return command(0x165, [], undefined, u32(handle));
}
