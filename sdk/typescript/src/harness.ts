/**
 * Test-only: what the end-to-end tests and the cross-language harness need
 * beyond the app surface. Works only against a harness build of the module
 * (`npm run build:wasm:harness`); the package's `exports` map does not
 * include this file, and the published module has no such methods.
 */

import { TacentaHandle } from "../wasm/tacenta.js";
import { documentUrl, openSocket, ready } from "./socket.js";
import { Client, TacentaError, type BackupState, type KeepState, type Tenant } from "./index.js";

/** Create a tenant on a local server through the carriage; its API key. */
export async function signUpTenant(
  server: string,
  username: string,
  email: string,
  password: string,
): Promise<string> {
  await ready();
  const url = documentUrl(server);
  const res = await fetch(url);
  const document = await res.text();
  const handle = await TacentaHandle.connect("tct_none_yet", url, document, openSocket);
  const h = handle as unknown as {
    signUpTenant?: (u: string, e: string, p: string) => Promise<string>;
  };
  if (!h.signUpTenant) throw new Error("not a harness build of the module");
  return await h.signUpTenant(username, email, password);
}

/** How many of `client`'s sent messages are not yet confirmed. */
export async function awaitingReceipt(client: Client): Promise<number> {
  const inner = (client as unknown as { inner: { awaitingReceipt?: () => Promise<number> } }).inner;
  if (!inner.awaitingReceipt) throw new Error("not a harness build of the module");
  return await inner.awaitingReceipt();
}

/** Publish `client`'s list again at the next version, signed by the key of `scalar`. */
export async function publishNextList(client: Client, scalar: Uint8Array): Promise<void> {
  const inner = (client as unknown as { inner: { publishNextList?: (s: Uint8Array) => Promise<void> } }).inner;
  if (!inner.publishNextList) throw new Error("not a harness build of the module");
  await wrapped(() => inner.publishNextList!(scalar));
}

/** Rethrow what the module raised as the head's own error. */
async function wrapped<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (thrown) {
    if (thrown instanceof TacentaError) throw thrown;
    const kind = (thrown as { kind?: string } | null)?.kind ?? "internal";
    const message = thrown instanceof Error ? thrown.message : String(thrown);
    const reason = (thrown as { reason?: string } | null)?.reason;
    throw new TacentaError(kind as TacentaError["kind"], message, reason);
  }
}

/**
 * Sign `username` up with this device as its phone, under an account key
 * held in memory from `scalar` (32 bytes): the first list is published and
 * the client returned; the phone keeps the words until `backUp`. Harness
 * only: a Node app is never a phone, whose account key is in a security chip.
 */
export async function signUp(
  tenant: Tenant,
  username: string,
  password: string,
  scalar: Uint8Array,
  keep?: KeepState,
): Promise<Client> {
  const handle = (tenant as unknown as { handle: { signUp?: (...a: unknown[]) => Promise<unknown> } }).handle;
  if (!handle.signUp) throw new Error("not a harness build of the module");
  const inner = await wrapped(() => handle.signUp!(username, password, keep?.sink, keep?.store, scalar));
  return new Client(inner as ConstructorParameters<typeof Client>[0]);
}

/**
 * Carry on a phone's sign-up after the app stopped part way (decision
 * 0162): the first list is finished (a saved one published, one never
 * signed signed now) and the client returned. Harness only, as `signUp`.
 */
export async function resumeSignUp(
  tenant: Tenant,
  username: string,
  password: string,
  scalar: Uint8Array,
  keep?: KeepState,
): Promise<Client> {
  const handle = (tenant as unknown as { handle: { resumeSignUp?: (...a: unknown[]) => Promise<unknown> } }).handle;
  if (!handle.resumeSignUp) throw new Error("not a harness build of the module");
  const inner = await wrapped(() => handle.resumeSignUp!(username, password, keep?.sink, keep?.store, scalar));
  return new Client(inner as ConstructorParameters<typeof Client>[0]);
}

/** A check in progress (decision 0162). */
export interface Check {
  /** This user's code, for the other person to scan. */
  readonly code: string;
  /** Who is being checked, `tenant/username`. */
  readonly user: string;
  /** The other person's code as scanned; refused with the reason if not theirs. */
  scan(text: string): Promise<void>;
  /** Keep the scanned list, with where the two were, as the person said. */
  confirm(met: "inPerson" | "video"): Promise<void>;
}

type WasmChecks = {
  check(u: string): Promise<{ code(): string; user(): string; scan(t: string): Promise<void>; confirm(met: string): Promise<void> }>;
  checkByCall(u: string): Promise<{ user(): string; numbers(): Promise<string | undefined>; confirm(t: string): Promise<string> }>;
  list(): Promise<{ user: string; by?: string; met?: string; on?: string; held?: boolean }[]>;
};

/** A call check in progress (decision 0162, path B). */
export interface CallCheck {
  /** Who is being checked, `tenant/username`. */
  readonly user: string;
  /** The six numbers to read aloud, or null before both phones are ready. */
  numbers(): Promise<string | null>;
  /** The numbers the other person read aloud, as typed. */
  confirm(typed: string): Promise<"checked" | "tryAgain" | "noMatch">;
}

/** Start checking `username` on a video call, as `client`. */
export async function checkByCall(client: Client, username: string): Promise<CallCheck> {
  const call = await wrapped(() => checks(client).checkByCall(username));
  return {
    user: call.user(),
    numbers: async () => (await wrapped(() => call.numbers())) ?? null,
    confirm: async (typed) => (await wrapped(() => call.confirm(typed))) as "checked" | "tryAgain" | "noMatch",
  };
}

function checks(client: Client): WasmChecks {
  const inner = (client as unknown as { inner: { contacts: () => Partial<WasmChecks> } }).inner;
  const c = inner.contacts();
  if (!c.check || !c.checkByCall) throw new Error("not a harness build of the module");
  return c as WasmChecks;
}

/** Start checking `username`, as `client`. */
export async function checkContact(client: Client, username: string): Promise<Check> {
  const pending = await wrapped(() => checks(client).check(username));
  return {
    code: pending.code(),
    user: pending.user(),
    scan: (text) => wrapped(() => pending.scan(text)),
    confirm: (met) => wrapped(() => pending.confirm(met)),
  };
}

/** Whose push service wakes the phone (decision 0162, increment 16). */
export type PushPlatform = "apple" | "google";

/**
 * On the phone `client`: wake the app through Apple's or Google's push
 * service when a message waits and the app is closed (increment 16), or
 * with `undefined`, stop. The wake says only that something waits: not who
 * from, not how many, not what. Give the token at each start.
 * `invalidArgument` on a computer, for a token that is not one, or where
 * the server has no push service for the platform.
 */
export async function setPush(
  client: Client,
  push: { platform: PushPlatform; token: string } | undefined,
): Promise<void> {
  const inner = (client as unknown as {
    inner: { setPush?(platform?: string, token?: string): Promise<void> };
  }).inner;
  if (!inner.setPush) throw new Error("not a harness build of the module");
  await wrapped(() => inner.setPush!(push?.platform, push?.token));
}

/** A computer being added on the phone (decision 0162, increment 9). */
export interface PendingLink {
  /** Whether the numbers can be typed: the computer has answered, or the link's time is over and typing says so. */
  ready(): Promise<boolean>;
  /** The numbers the computer shows, as typed; a match signs the new list with the key of `scalar`. */
  confirm(typed: string, scalar: Uint8Array): Promise<"linked" | "tryAgain" | "stopped">;
}

type WasmPendingLink = { ready(): Promise<boolean>; confirm(t: string, s: Uint8Array): Promise<string> };
type WasmDevices = {
  add(code: string): Promise<WasmPendingLink>;
  moveTo(code: string): Promise<WasmPendingLink>;
  keepSignedIn(scalar: Uint8Array): Promise<void>;
  remove(scalar: Uint8Array): Promise<void>;
  newWords(old: string[]): Promise<WasmNewWords>;
  backUp(scalar: Uint8Array): Promise<WasmBackup>;
  changePassword(scalar: Uint8Array, current: string | undefined, words: string[] | undefined, newPassword: string): Promise<boolean>;
  deleteAccount(password: string): Promise<void>;
};

type WasmBackup = { words(): string[]; confirm(typed: string[]): Promise<void> };

/** The secret words the phone kept since sign-up, waiting to be typed back. */
export interface Backup {
  /** The 13 words, in order, to write down. */
  readonly words: string[];
  /** The words as typed back; a match backs them up and the phone forgets them. */
  confirm(typed: string[]): Promise<void>;
}


/**
 * On the phone `client`: the kept words, once the key of `scalar` has
 * signed. Refused as `invalidArgument` if backed up already, and as
 * `needsPhone` on a computer.
 */
export async function backUp(client: Client, scalar: Uint8Array): Promise<Backup> {
  const backup = await wrapped(() => devices(client).backUp(scalar));
  return {
    words: backup.words(),
    confirm: (typed) => wrapped(() => backup.confirm(typed)),
  };
}
/**
 * On the phone `client`: set the password a computer signs in with
 * (increment 15), signed by the key of `scalar`, with the password now
 * (`{ current }`) or the 13 words as typed (`{ words }`). The computer, if
 * there is one, is signed out by the same request, and `true` says so.
 * A wrong current password is `signInRefused`; words that are not this
 * account's card, or used before the backup, are `invalidArgument`; a weak
 * new one `weakPassword`; on a computer `needsPhone`.
 */
export async function changePasswordByPhone(
  client: Client,
  scalar: Uint8Array,
  withWhat: { current: string } | { words: string[] },
  newPassword: string,
): Promise<boolean> {
  const current = "current" in withWhat ? withWhat.current : undefined;
  const words = "words" in withWhat ? withWhat.words : undefined;
  return wrapped(() => devices(client).changePassword(scalar, current, words, newPassword));
}

/**
 * On the phone `client`: have the server delete the account, with its
 * password (decision 0177), to test what its computer is told. This phone
 * only asks: unlike a real one it keeps no note, and is not wiped.
 */
export async function deleteAccount(client: Client, password: string): Promise<void> {
  await wrapped(() => devices(client).deleteAccount(password));
}

type WasmNewWords = { words(): string[]; confirm(typed: string[], scalar: Uint8Array): Promise<void> };

/** A new secret words card waiting to be typed back (decision 0162, increment 14). */
export interface NewWords {
  /** The 13 new words, in order, to write down. */
  readonly words: string[];
  /** The new words as typed back; a match signs the change with the key of `scalar` and the old card. */
  confirm(typed: string[], scalar: Uint8Array): Promise<void>;
}

/**
 * On the phone `client`, "Make a new secret words card": `old` is the old
 * card's 13 words as typed. Refused as `invalidArgument` unless they are this
 * account's card, and as `needsPhone` on a computer.
 */
export async function newWords(client: Client, old: string[]): Promise<NewWords> {
  const card = await wrapped(() => devices(client).newWords(old));
  return {
    words: card.words(),
    confirm: (typed, scalar) => wrapped(() => card.confirm(typed, scalar)),
  };
}


/** On the phone `client`: keep its computer signed in, signed by the account key's scalar. */
export async function keepSignedIn(client: Client, scalar: Uint8Array): Promise<void> {
  await wrapped(() => devices(client).keepSignedIn(scalar));
}

/** On the phone `client`: remove its computer, signed by the account key's scalar. */
export async function removeComputer(client: Client, scalar: Uint8Array): Promise<void> {
  await wrapped(() => devices(client).remove(scalar));
}

function devices(client: Client): WasmDevices {
  const inner = (client as unknown as { inner: { devices: () => Partial<WasmDevices> } }).inner;
  const d = inner.devices();
  if (!d.add || !d.backUp) throw new Error("not a harness build of the module");
  return d as WasmDevices;
}



/** Move `client`'s clock for the contact rules on by `minutes`; it then stands still. */
export async function advanceClock(client: Client, minutes: number): Promise<void> {
  const inner = (client as unknown as { inner: { advanceClock?: (m: number) => Promise<void> } }).inner;
  if (!inner.advanceClock) throw new Error("not a harness build of the module");
  await wrapped(() => inner.advanceClock!(minutes));
}

/** On the phone `client`: add the computer whose code was scanned. */
export async function addComputer(client: Client, code: string): Promise<PendingLink> {
  return pendingOf(await wrapped(() => devices(client).add(code)));
}

/** On the old phone `client`, at "Move to a new phone": take the new phone's code; `"linked"` approves the move. */
export async function moveToPhone(client: Client, code: string): Promise<PendingLink> {
  return pendingOf(await wrapped(() => devices(client).moveTo(code)));
}


type WasmLink = {
  code(): string;
  newCode(): Promise<string>;
  numbers(): Promise<string | undefined>;
  finish(): Promise<unknown>;
};

/** A new phone taking the account over (decision 0162, increment 12). */
export interface PhoneMove {
  /** The code to show for the old phone to scan. */
  readonly code: string;
  /** A new code, after five minutes or after the link stopped. */
  newCode(): Promise<string>;
  /** The six numbers once the old phone has scanned the code, or null before. */
  numbers(): Promise<string | null>;
  /**
   * The client once the old phone approved and the move is published, or
   * null before. Rejects as `invalidArgument` once the old phone stopped the
   * link, or its time is over.
   */
  finish(): Promise<Client | null>;
}

/**
 * "I have a new phone": bind this device by `username` and the 13 words
 * typed, with no password, under an account key held in memory from
 * `scalar`. Harness only, as `signUp`.
 */
export async function moveToThisPhone(
  tenant: Tenant,
  username: string,
  words: string[],
  scalar: Uint8Array,
  keep?: KeepState,
): Promise<PhoneMove> {
  const handle = (tenant as unknown as { handle: { moveToThisPhone?: (...a: unknown[]) => Promise<WasmLink> } }).handle;
  if (!handle.moveToThisPhone) throw new Error("not a harness build of the module");
  const moving = await wrapped(() => handle.moveToThisPhone!(username, words, keep?.sink, keep?.store, scalar));
  let code = moving.code();
  return {
    get code() {
      return code;
    },
    newCode: async () => (code = await wrapped(() => moving.newCode())),
    numbers: async () => (await wrapped(() => moving.numbers())) ?? null,
    finish: async () => {
      const done = await wrapped(() => moving.finish());
      return done ? new Client(done as ConstructorParameters<typeof Client>[0]) : null;
    },
  };
}

/**
 * "I have a new phone", the old phone lost: bind this device by `username`
 * and the 13 words typed, sign a first list naming only it under an account
 * key held in memory from `scalar`, and move the account here with the
 * words. Friends check again. Harness only, as `signUp`.
 */
export async function recoverOnThisPhone(
  tenant: Tenant,
  username: string,
  words: string[],
  scalar: Uint8Array,
  keep?: KeepState,
): Promise<Client> {
  const handle = (tenant as unknown as { handle: { recoverOnThisPhone?: (...a: unknown[]) => Promise<unknown> } }).handle;
  if (!handle.recoverOnThisPhone) throw new Error("not a harness build of the module");
  const client = await wrapped(() => handle.recoverOnThisPhone!(username, words, keep?.sink, keep?.store, scalar));
  return new Client(client as ConstructorParameters<typeof Client>[0]);
}

/** Sign a phone in again from what it kept, with no password. */
export async function signIn(tenant: Tenant, username: string, keep: KeepState): Promise<Client> {
  const handle = (tenant as unknown as { handle: { signIn?: (...a: unknown[]) => Promise<unknown> } }).handle;
  if (!handle.signIn) throw new Error("not a harness build of the module");
  const client = await wrapped(() => handle.signIn!(username, keep.sink, keep.store));
  return new Client(client as ConstructorParameters<typeof Client>[0]);
}

function pendingOf(pending: WasmPendingLink): PendingLink {
  return {
    ready: () => wrapped(() => pending.ready()),
    confirm: async (typed, scalar) =>
      (await wrapped(() => pending.confirm(typed, scalar))) as "linked" | "tryAgain" | "stopped",
  };
}

/**
 * Create `username` with no phone (decision 0162, increment 17: removed
 * from the app surface). Such an account cannot reach a phone account, which
 * sends only to people it checked, and a check needs a signed list. For the
 * tests that exercise the server and the sessions without phones.
 */
export async function signUpWithoutPhone(tenant: Tenant, username: string, password: string): Promise<void> {
  const handle = (tenant as unknown as { handle: { signUpWithoutPhone?: (u: string, p: string) => Promise<void> } }).handle;
  if (!handle.signUpWithoutPhone) throw new Error("not a harness build of the module");
  await wrapped(() => handle.signUpWithoutPhone!(username, password));
}

/** Sign an account made by `signUpWithoutPhone` in, keeping state as `keep` says. */
export async function signInWithoutPhone(
  tenant: Tenant,
  username: string,
  password: string,
  keep?: KeepState,
): Promise<Client> {
  if (keep !== undefined && (!keep?.sink || !keep?.store)) {
    throw new TacentaError("invalidArgument", "keeping state takes both a sink and a store");
  }
  const handle = (tenant as unknown as { handle: { signInWithoutPhone?: (...a: unknown[]) => Promise<unknown> } }).handle;
  if (!handle.signInWithoutPhone) throw new Error("not a harness build of the module");
  const inner = await wrapped(() => handle.signInWithoutPhone!(username, password, keep?.sink, keep?.store));
  return new Client(inner as ConstructorParameters<typeof Client>[0]);
}

/** Look a username up in the tenant, as `client`: the person, as `send` takes them, or undefined. Test-only. */
export async function find(client: Client, username: string): Promise<string | undefined> {
  const inner = (client as unknown as { inner: { find?: (u: string) => Promise<string | undefined> } }).inner;
  if (!inner.find) throw new Error("not a harness build of the module");
  return await wrapped(() => inner.find!(username));
}

/**
 * Change the password of an account with no phone, with the current one.
 * Test-only; a phone account changes it on the phone (`changePasswordByPhone`).
 */
export async function changePassword(client: Client, current: string, newPassword: string): Promise<void> {
  const inner = (client as unknown as { inner: { changePassword?: (c: string, n: string) => Promise<void> } }).inner;
  if (!inner.changePassword) throw new Error("not a harness build of the module");
  await wrapped(() => inner.changePassword!(current, newPassword));
}
