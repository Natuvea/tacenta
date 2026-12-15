/**
 * @tacenta/sdk: end-to-end encrypted messaging for your app, on Node. It
 * does not run in a browser, a Chrome extension included: a browser can
 * neither protect keys at rest from the page's scripts nor keep a counter
 * that a rewrite of the site's data cannot roll back, so it refuses there.
 *
 * The protocol, the sessions and the kept state are the same Rust the
 * native clients run, compiled to WebAssembly; the calls are the same as on
 * every head (`sdk/SURFACE.md`, decision 0157).
 *
 *     const tenant = await Tenant.connect("tct_your_api_key");
 *     await tenant.signUp("alice", "correct horse");
 *     const alice = await tenant.signIn("alice", "correct horse", {
 *       sink: fileStateSink("alice.state"),
 *       store: osKeychainStore("com.example.alice"),
 *     });
 *     const bob = await alice.find("bob");
 *     if (bob) await alice.send(bob, "hello");
 *     for await (const item of alice.messages()) {
 *       if (item.kind === "message") console.log(item.message.from, item.message.content);
 *       else if (item.kind === "unreadable") console.log(`a message from ${item.from} could not be read`);
 *       else if (item.kind === "delivered") console.log(`message ${item.id} arrived on ${item.to}`);
 *       else console.log("some earlier messages can't be shown on this device");
 *     }
 */

import { TacentaHandle, Client as WasmClient } from "../wasm/tacenta.js";
import { documentUrl, openSocket, ready } from "./socket.js";

/** Where the document that names the services lives on a server. */
export const WELL_KNOWN_PATH = "/.well-known/tacenta";

/** The hosted service. */
export const DEFAULT_SERVER = "tacenta.com";

/**
 * The kinds of `TacentaError`, the same on every head (decision record
 * 0090); `sdk/SURFACE.md` describes each. A kind may be added, so handle
 * the ones you branch on and let the rest fall through.
 */
export const ERROR_KINDS = [
  "network",
  "discovery",
  "unknownTenant",
  "usernameTaken",
  "invalidUsername",
  "weakPassword",
  "signUpRefused",
  "signInRefused",
  "identityMismatch",
  "notFound",
  "rateLimited",
  "serverFailure",
  "state",
  "storeUnavailable",
  "unsupportedPlatform",
  "invalidArgument",
  "internal",
] as const;

/** What an app can branch on: the kind of a `TacentaError`. */
export type ErrorKind = (typeof ERROR_KINDS)[number];

/** Every error this package throws. */
export class TacentaError extends Error {
  constructor(
    /** The kind, to branch on. */
    public readonly kind: ErrorKind,
    message: string,
  ) {
    super(message);
    this.name = "TacentaError";
  }
}

function isKind(value: unknown): value is ErrorKind {
  return typeof value === "string" && (ERROR_KINDS as readonly string[]).includes(value);
}

/**
 * Run a call against the wasm module and make whatever it throws a
 * `TacentaError`: the module throws an Error carrying a `kind`; anything
 * else (a failed instantiation, a bad argument the glue rejects) is
 * `internal` with its message.
 */
async function wrap<T>(call: () => T | Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (thrown) {
    if (thrown instanceof TacentaError) throw thrown;
    const kind = (thrown as { kind?: unknown } | null)?.kind;
    const message = thrown instanceof Error ? thrown.message : String(thrown);
    throw new TacentaError(isKind(kind) ? kind : "internal", message);
  }
}

/**
 * What a message carries (decision 0159). `send` also takes a string, as
 * text.
 *
 * - `text`: the size limit only.
 * - `location`: a place for the app to show on a map. Degrees, carried to
 *   1e-7 degree; latitude -90 to 90, longitude -180 to 180; the label at
 *   most 256 bytes.
 * - `paymentRequest`: data only; the SDK moves no money. The amount is in
 *   the currency's minor unit (cents), a whole number from 1 to
 *   `Number.MAX_SAFE_INTEGER`; the currency three letters A to Z; the memo
 *   at most 1024 bytes and the reference 256.
 * - `custom`: an app's own kind of message, under a name of 1 to 64 bytes
 *   of a to z, 0 to 9, `.`, `-` and `_`.
 * - `unsupported`: content this version cannot read; show it as a message
 *   this version cannot display. Never sent.
 *
 * Content that breaks a rule is refused with `invalidArgument`.
 */
export type Content =
  | { kind: "text"; text: string }
  | {
      kind: "location";
      latitude: number;
      longitude: number;
      accuracyMeters?: number;
      label?: string;
    }
  | {
      kind: "paymentRequest";
      amount: number;
      currency: string;
      memo?: string;
      reference?: string;
    }
  | { kind: "custom"; name: string; data: Uint8Array }
  | { kind: "unsupported" };

/** A message, decrypted. */
export class Message {
  constructor(
    /** The sender, `user/device`. */
    public readonly from: string,
    /** What it carries. */
    public readonly content: Content,
    /**
     * Stable across redelivery: a message handed over again after a crash
     * has the same id, so an app that stores by id stores it once.
     */
    public readonly id: string,
  ) {}
}

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));

/** Content as the client reads it: JSON, with custom data in hex. */
function contentJson(content: Content | string): string {
  if (typeof content === "string") return JSON.stringify({ kind: "text", text: content });
  if (content === null || typeof content !== "object") {
    throw new TacentaError("invalidArgument", "content must be a string or a Content");
  }
  if (content.kind === "custom") {
    if (!(content.data instanceof Uint8Array)) {
      throw new TacentaError("invalidArgument", "a custom content's data must be a Uint8Array");
    }
    return JSON.stringify({ ...content, data: toHex(content.data) });
  }
  return JSON.stringify(content);
}

/** Content from the client's JSON. Absent optional fields are left out. */
function contentOf(json: string): Content {
  const raw = JSON.parse(json);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) if (v !== null) out[k] = v;
  if (out.kind === "custom") out.data = fromHex(String(out.data));
  return out as Content;
}

/**
 * What arrives, in order: a message, or notice that a message from `from`
 * arrived and could not be read (its content is lost to this device, for
 * instance after an older backup was restored; given once per sender until
 * one of their messages reads again), or notice that this device's sessions
 * were discarded at sign-in (`sessionsReset`: its saved state was found
 * older than one already seen, by the secure store's counter or by a record
 * this device signed that the server showed, which the server cannot cause
 * by itself; contacts' next messages start new sessions and what they sent
 * under the old ones is lost; show one quiet line, such as "Some earlier
 * messages can't be shown on this phone.", in the chats it affects), or
 * notice that a message this device sent arrived on `to`'s device
 * (`delivered`: `id` is what `send` returned; given again if the app
 * restarts before it asks for the next item, so mark it by id; until then a
 * sent message is on its way, and the server keeps it until the recipient's
 * device takes it). Within one delivery, `unreadable` items come first,
 * then the messages, then the `delivered` items.
 */
export type Incoming =
  | { kind: "message"; message: Message }
  | { kind: "unreadable"; from: string }
  | { kind: "delivered"; to: string; id: string }
  | { kind: "sessionsReset" };

/**
 * The store that makes sealed state rollback-resistant: a 32-byte key and a
 * counter that only goes up, both kept in the operating system's secure
 * storage (a keychain), never beside the state.
 *
 * Throw an error whose `kind` is `"storeUnavailable"` when the storage exists
 * but cannot be reached now (a locked keychain); the client reports that kind
 * so the app can retry. Anything else thrown is reported as `"state"`.
 */
export interface SecureStore {
  /** The wrapping key: 32 bytes, created on first use, the same on every run. */
  wrapKey(): Promise<Uint8Array>;
  /** The highest counter value committed, or `0n` if none has been. */
  rollbackCounter(): Promise<bigint>;
  /**
   * Store `value` as the counter if it is higher than the one held, durably,
   * before the promise resolves. Never lower it.
   */
  commitRollbackCounter(value: bigint): Promise<void>;
}

/**
 * Where a client's state is saved. The client calls `save` with the full
 * sealed state at sign-in and whenever it changes, and `load` once, at
 * sign-in. Resolve `save` once the bytes are durable; reject to refuse the
 * operation the save was for. `load` resolves to what was saved last, or
 * null if nothing was; reject if it cannot tell, which stops the sign-in
 * rather than start a new identity over the saved one. The bytes are
 * encrypted and authenticated under the secure store's key (decision 0167);
 * keep them private all the same. `fileStateSink` is ready made.
 */
export interface StateSink {
  save(state: Uint8Array): Promise<void>;
  load(): Promise<Uint8Array | null>;
}

/**
 * How a signed-in client keeps its state: where it is saved, and the secure
 * store it is sealed under (`osKeychainStore`). Without it nothing is kept,
 * and the next sign-in is a new device identity, which suits a bot or a
 * test, not a person.
 */
export interface KeepState {
  sink: StateSink;
  store: SecureStore;
}

/**
 * A `StateSink` that keeps the state in one file at `path`, written
 * atomically: a temporary file beside it, fsync, rename, then fsync of the
 * directory (skipped on Windows, where a directory cannot be opened for it).
 * On Unix the file is readable by its owner only (mode 0600) from the moment
 * it exists, and a file saved over is replaced by an owner-only one. The
 * temporary file has a fresh random name each time and is created
 * exclusively, so a file or link already at that name is never opened; it is
 * removed if the save fails. The directory must exist; put the file where
 * only the app can read it.
 */
export function fileStateSink(path: string): StateSink {
  return {
    async save(state: Uint8Array): Promise<void> {
      const { open, rename, unlink } = await import("node:fs/promises");
      const { constants } = await import("node:fs");
      const { randomBytes } = await import("node:crypto");
      const { dirname } = await import("node:path");
      // O_EXCL fails on anything already at the name, a link included, dangling
      // or not; O_NOFOLLOW is added where the platform has it.
      const flags =
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
      let temp = "";
      let file: import("node:fs/promises").FileHandle | undefined;
      for (let attempt = 1; file === undefined; attempt++) {
        temp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
        try {
          file = await open(temp, flags, 0o600);
        } catch (e) {
          if ((e as { code?: string }).code !== "EEXIST" || attempt >= 8) throw e;
        }
      }
      try {
        try {
          await file.writeFile(state);
          await file.sync();
        } finally {
          await file.close();
        }
        await rename(temp, path);
      } catch (e) {
        // The temporary file was created here, exclusively, so removing it
        // touches nothing else.
        await unlink(temp).catch(() => {});
        throw e;
      }
      if (process.platform === "win32") return;
      const dir = await open(dirname(path), "r");
      try {
        await dir.sync();
      } finally {
        await dir.close();
      }
    },
    async load(): Promise<Uint8Array | null> {
      const { readFile } = await import("node:fs/promises");
      try {
        return new Uint8Array(await readFile(path));
      } catch (e) {
        if ((e as { code?: string }).code === "ENOENT") return null;
        throw e;
      }
    },
  };
}

/**
 * This head runs on Node only. A browser (a Chrome extension included) has
 * no storage that protects keys from the page's scripts or resists rollback,
 * so the head refuses there rather than offer weaker protection.
 */
function requireNode(): void {
  const g = globalThis as { process?: { versions?: { node?: string } }; window?: unknown; document?: unknown; chrome?: { runtime?: unknown } };
  const browser = g.window !== undefined || g.document !== undefined || g.chrome?.runtime !== undefined;
  if (browser || !g.process?.versions?.node) {
    throw new TacentaError(
      "unsupportedPlatform",
      "the Tacenta TypeScript SDK runs on Node only: a browser cannot keep keys or the rollback counter safe",
    );
  }
}

/** One user signed in on one device. */
export class Client {
  /** @internal */
  constructor(private readonly inner: WasmClient) {}

  /** This device's address, `user/device`. */
  get address(): string {
    return this.inner.address();
  }

  /** Look a username up in this tenant: its address, or undefined. */
  async find(username: string): Promise<string | undefined> {
    return await wrap(() => this.inner.find(username));
  }

  /**
   * Send content to an address (`user/device`): a string is text. Content
   * that breaks a rule is refused with `invalidArgument` and nothing is
   * sent. Kept and resent until the recipient's device confirms it: once this
   * resolves, do not send it again, even after a network failure. Resolves
   * to the message's id, which a `delivered` item names when it arrives.
   * Refused with `rateLimited` while too many sent messages still await
   * their receipts; nothing is sent, so retry later.
   */
  async send(to: string, content: Content | string): Promise<string> {
    if (typeof to !== "string") {
      throw new TacentaError("invalidArgument", "to must be an address, user/device");
    }
    const json = contentJson(content);
    return await wrap(() => this.inner.send(to, json));
  }


  /**
   * Change this user's password. Ask the person for their current password
   * as well as the new one, so someone holding an unlocked device cannot
   * change it. Every other session ends. A wrong current password is
   * `signInRefused` (`rateLimited` after too many), a weak new one is
   * `weakPassword`. This client carries on as it was. If it fails with a
   * network error the server may have made the change: the client then
   * tries the new password if the old one is refused when it signs itself in
   * again, and trying the change again is `signInRefused` if it went through.
   */
  async changePassword(current: string, newPassword: string): Promise<void> {
    await wrap(() => this.inner.changePassword(current, newPassword));
  }

  /**
   * What arrives, one at a time, in order, for
   * `for await (const item of client.messages())`. It ends once the client
   * is shut down. Run one loop per client; a send goes through while it
   * waits.
   */
  async *messages(): AsyncGenerator<Incoming, void, void> {
    for (;;) {
      const item = await wrap(() => this.inner.next());
      if (item === undefined) return;
      if (item.kind === "message") {
        yield { kind: "message", message: new Message(item.from, contentOf(item.content!), item.id!) };
      } else if (item.kind === "sessionsReset") {
        yield { kind: "sessionsReset" };
      } else if (item.kind === "delivered") {
        yield { kind: "delivered", to: item.to!, id: item.id! };
      } else if (item.kind === "unreadable") {
        yield { kind: "unreadable", from: item.from };
      } else {
        throw new TacentaError("internal", `an item of unknown kind ${item.kind}`);
      }
    }
  }

  /**
   * Stop: a `messages` loop that is waiting ends, and later calls are
   * refused. Resolves once nothing more can be taken from the server.
   */
  async shutdown(): Promise<void> {
    await this.inner.shutdown();
  }
}

/** One tenant on one server, from its API key: signs users up and in. */
export class Tenant {
  /** @internal */
  private constructor(private readonly handle: TacentaHandle) {}

  /**
   * Connect with the tenant's API key to hosted Tacenta, or to the
   * self-hosted server named by `server`, or to a development server on this
   * machine (`localhost:4780`).
   */
  static async connect(apiKey: string, server: string = DEFAULT_SERVER): Promise<Tenant> {
    requireNode();
    await wrap(ready);
    const url = documentUrl(server);
    const document = await fetchDocument(url);
    // The Rust side holds the document to what a document from that origin
    // may say, with the native client's rule and tests.
    const handle = await wrap(() =>
      TacentaHandle.connect(apiKey, url, JSON.stringify(document), openSocket),
    );
    return new Tenant(handle);
  }

  /** Create a user in this tenant. */
  async signUp(username: string, password: string): Promise<void> {
    await wrap(() => this.handle.signUp(username, password));
  }

  /** Sign a user in on this device, keeping its state as `keep` says. */
  async signIn(username: string, password: string, keep?: KeepState): Promise<Client> {
    if (keep !== undefined && (!keep?.sink || !keep?.store)) {
      throw new TacentaError("invalidArgument", "keeping state takes both a sink and a store");
    }
    return new Client(
      await wrap(() => this.handle.signIn(username, password, keep?.sink, keep?.store)),
    );
  }
}

/** A URL for an error message: no userinfo, and never very long. */
function shown(url: string): string {
  try {
    const u = new URL(url);
    u.username = "";
    u.password = "";
    return u.href.slice(0, 256);
  } catch {
    return url.slice(0, 256);
  }
}


/** The service document a server publishes; `ws` is what this head uses. */
interface ServiceDocument {
  version: number;
  ws?: string;
}

async function fetchDocument(url: string): Promise<ServiceDocument> {
  let res: Response;
  try {
    // No redirects (a document must come from the origin it is checked
    // against) and no cookies (the fetch carries no ambient authority).
    res = await fetch(url, {
      headers: { accept: "application/json" },
      redirect: "error",
      credentials: "omit",
    });
  } catch (e) {
    throw new TacentaError("discovery", `service discovery failed: ${shown(url)}: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!res.ok) {
    throw new TacentaError("discovery", `service discovery failed: ${shown(url)}: ${res.status} ${res.statusText}`);
  }
  try {
    return (await res.json()) as ServiceDocument;
  } catch (e) {
    throw new TacentaError("discovery", `service discovery failed: ${shown(url)}: ${e instanceof Error ? e.message : String(e)}`);
  }
}

export { osKeychainStore } from "./keychain.js";
