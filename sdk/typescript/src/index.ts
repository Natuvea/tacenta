/**
 * @tacenta/sdk: end-to-end encrypted messaging for your app, on Node. It
 * does not run in a browser, a Chrome extension included: a browser can
 * neither protect keys at rest from the page's scripts nor keep a counter
 * that a rewrite of the site's data cannot roll back, so it refuses there.
 *
 * The protocol, the sessions and the kept state are the same Rust the
 * native clients run, compiled to WebAssembly; the calls are the same in
 * every language (`sdk/SURFACE.md`).
 *
 * A person's account lives on their phone, in the Tacenta app; this
 * package signs a computer in for that phone to add:
 *
 *     const tenant = await Tenant.connect("tct_your_api_key");
 *     const signIn = await tenant.signInComputer("alice", "her computer password", {
 *       sink: fileStateSink("alice.state"),
 *       store: tpmStore("alice-chip", "com.example.alice", pin), // the PIN the TPM limits
 *     });
 *     // Otherwise show link.code as a QR code for the phone to scan, then
 *     // link.numbers() for the person to compare, then link.finish() until
 *     // it gives the client.
 *     const alice = "client" in signIn ? signIn.client : await waitForPhone(signIn.link);
 *     // Read from the start: the friends checked on the phone come this way too.
 *     for await (const item of alice.messages()) {
 *       if (item.kind === "message") console.log("from", item.message.from, item.message.content);
 *       if (item.kind === "sent") console.log("from me, on my phone, to", item.to, item.content);
 *       if (item.kind === "delivered") console.log("arrived:", item.id);
 *     }
 *
 * And, while that loop runs, to write to a friend checked on the phone:
 *
 *     const id = await alice.send("bob", "hello");
 */

import { TacentaHandle, Client as WasmClient } from "../wasm/tacenta.js";
import { TacentaError, asTacentaError, needText } from "./errors.js";
import { type OpenSocket, documentUrl, openSocket, ready } from "./socket.js";

/** Where the document that names the services lives on a server. */
export const WELL_KNOWN_PATH = "/.well-known/tacenta";

/** The hosted service. */
export const DEFAULT_SERVER = "tacenta.com";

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
    throw asTacentaError(thrown, "internal");
  }
}

/**
 * What a message carries. `send` also takes a string, as text.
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

/** Someone wrote to you: a message, decrypted. */
export class Message {
  constructor(
    /** Who wrote it, `tenant/name`. To answer, send to this. */
    public readonly from: string,
    /** What it carries. */
    public readonly content: Content,
    /**
     * Stable across redelivery: a message handed over again after a crash
     * has the same id, so an app that stores by id stores it once. It is
     * this device's own id for it, not the one `send` gave the sender.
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
 * What arrives, in order.
 *
 * - `message`: someone wrote to you.
 * - `sent`: you wrote it on your other device.
 * - `delivered`: it arrived.
 *
 * People are named `tenant/name` everywhere here, as `contacts().list()`
 * gives them and `send` takes them. The details:
 *
 * - `sent`: on the computer, what you sent from the phone, and the other way
 *   round. Show it in `to`'s chat as your own message, with no alert. `id`
 *   is what `send` returned on that device, and an item may be given again,
 *   so store it by id. It does not say that the friend has the message: only
 *   the device that sent it is told that.
 * - `delivered`: a message this device sent is on one of `to`'s devices;
 *   `id` is what `send` returned. It comes once for each device the friend
 *   has, and again if the app restarts before it asks for the next item, so
 *   mark the message by id. Until then the message is on its way, and the
 *   server keeps it until the friend's device takes it.
 * - `unreadable`: a message from `from` arrived and could not be read. Its
 *   content is lost to this device, for instance after an older backup was
 *   restored. Given once per device it came from, until a message from there
 *   reads again. If `from` is you, some messages you sent from your phone may
 *   be missing here, and it is given again when more may be. Show one line
 *   that says so ("may be": it can also be something your two devices tell
 *   each other), and open no chat with yourself. To tell whether it is you:
 *   `client.address.startsWith(item.from + "/")`.
 * - `sessionsReset`: this device's sessions were discarded at sign-in. Its
 *   saved state was found older than one already seen, by the secure store's
 *   counter or by a record this device signed that the server showed; the
 *   server cannot cause it by itself. What friends sent under the old
 *   sessions is lost, and their next messages start new ones. Show one quiet
 *   line, such as "Some earlier messages can't be shown on this computer.",
 *   in the chats it affects.
 *
 * Within one delivery, `unreadable` items come first, then `message` and
 * `sent` items in the order they arrived, then the `delivered` items.
 */
export type Incoming =
  | { kind: "message"; message: Message }
  | { kind: "sent"; to: string; content: Content; id: string }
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
 * so the app can retry. It passes on `"deviceNotSecureEnough"` (with your
 * `reason`) and `"deviceLockChanged"` too. Anything else thrown is reported as
 * `"state"`.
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
 * operation the save was for. `load` resolves to what was saved last, or null
 * if nothing was; reject if it cannot tell, which stops the sign-in rather
 * than start a new identity over the saved one. The bytes are encrypted and
 * authenticated under the secure store's key; keep them private all the same.
 * `fileStateSink` is ready made.
 */
export interface StateSink {
  save(state: Uint8Array): Promise<void>;
  load(): Promise<Uint8Array | null>;
}

/**
 * How a signed-in client keeps its state: where it is saved, and the secure
 * store it is sealed under (`tpmStore`, or `touchIdStore` on a Mac). Without it nothing is kept,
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
  needText(path, "fileStateSink needs the path of its file");
  const file: StateSink = {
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
  const orState = (e: unknown): never => {
    throw asTacentaError(e, "state");
  };
  return {
    save: (state) => file.save(state).catch(orState),
    load: () => file.load().catch(orState),
  };
}

/**
 * This package runs on Node only. A browser (a Chrome extension included) has
 * no storage that protects keys from the page's scripts or resists rollback,
 * so it refuses there rather than offer weaker protection.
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

/**
 * Something to tell the person: `listUpdateMissed`, `user`'s devices
 * changed and the change could not be fetched; `computerAdded`, `user`
 * added a computer; `newPhone`, `user` moved to a new phone with their
 * secret words alone, and what is sent to them waits until they are
 * checked again. A kind may be added.
 */
export type AlertKind = "listUpdateMissed" | "computerAdded" | "newPhone";

/** Something to tell the person. */
export interface Alert {
  /** Names it for `acknowledgeAlert`. */
  readonly id: string;
  readonly kind: AlertKind;
  /** Who it is about, `tenant/username`. */
  readonly user: string;
}

/** A checked person: how, where (as the person said) and the day, each null for a check kept before notes. */
export interface Checked {
  /** `tenant/username`; `send` takes it. */
  readonly user: string;
  readonly by: "scan" | "call" | null;
  readonly met: "inPerson" | "video" | null;
  /** `YYYY-MM-DD`, UTC. */
  readonly on: string | null;
  /** They moved to a new phone with their secret words alone: what is sent to them waits until a person checks them again. */
  readonly held: boolean;
}

/** The people this user has checked. */
export interface Contacts {
  /** Everyone checked, in order. */
  list(): Promise<Checked[]>;
}

/** On a computer the phone added: whether it is signed in by its own clock. */
export type ComputerState = "signedIn" | "endingSoon" | "signedOut" | "removed" | "signedOutHere";

/** Where the backup of the phone's secret words stands. */
export type BackupState = "backedUp" | "ready" | "due";

/** What a Devices screen shows. */
export interface Profile {
  /** On an old phone: the account moved away, and the client shut down. */
  readonly moved: boolean;
  /** On the phone: its computer (`tenant/user/device`), or null. */
  readonly computer: string | null;
  /** On a computer: whether it is signed in; null on a phone. */
  readonly computerState: ComputerState | null;
  /** On the phone: time to ask "Stay signed in on [name]?". */
  readonly renewalDue: boolean;
  /** Where the backup of the secret words stands. */
  readonly backup: BackupState;
  /** Whether this device gave a push token the server took. */
  readonly push: boolean;
}

/** This account's devices, as a computer sees them. */
export interface Devices {
  /** What a Devices screen shows, in one read. */
  profile(): Promise<Profile>;
  /** Sign out on this computer; the client shuts down. The phone sees it. */
  signOut(): Promise<void>;
}

/** A computer waiting for its phone. */
export interface ComputerLink {
  /** The code to show as a QR code. Good for one use and five minutes. */
  readonly code: string;
  /** A new code, after five minutes or after the link stopped; after a stop, refused for a minute or two. */
  newCode(): Promise<string>;
  /** The six numbers to show once the phone has scanned the code, or null before. */
  numbers(): Promise<string | null>;
  /**
   * The client once the phone has added this computer, or null before.
   * Rejects as `invalidArgument` once the phone stopped the link (the
   * numbers did not match twice), or its time is over: say so, and start
   * again with a new sign-in, or a new code within ten minutes of signing in.
   * When a call on the link fails its connections are closed, so a program
   * that gives up ends.
   */
  finish(): Promise<Client | null>;
}

/** Where a computer's sign-in stands. */
export type ComputerSignIn = { client: Client } | { link: ComputerLink };

/** One user signed in on one device. */
export class Client {
  /** @internal */
  constructor(private readonly inner: WasmClient) {}

  /** This device's address, `tenant/name/device`: who is signed in, and on which of their devices. */
  get address(): string {
    return this.inner.address();
  }

  /**
   * Send a message to a person: `client.send("bob", "hello")`.
   *
   * `to` is a person, not a device: a name such as `bob`, or `acme/bob` as
   * `contacts().list()` gives it. To answer a message, send to its `from`.
   * It goes to every device they have, and your own other device shows it
   * too, as a `sent` item. A device's address (`acme/bob/1`) is refused with
   * `invalidArgument`, and so is your own name.
   *
   * `content` is a string for text, or a `Content`. Content that breaks a
   * rule is refused with `invalidArgument` and nothing is sent.
   *
   * Resolves to the message's id, which a `delivered` item names when it
   * arrives. The message is kept and sent again until then: once this
   * resolves, do not send it again, even after a network failure. If the
   * person has a new phone and must be checked again, the message is kept and
   * goes once they are checked: `contacts().list()` shows them as `held`.
   *
   * Refused with `notChecked` for someone you have not checked on the phone.
   * The friends you checked arrive while `messages()` is read, so start
   * reading before the first send. Refused with `notFound` for someone who
   * has deleted their account. Refused with `rateLimited` while too many
   * sent messages have not arrived yet: try again later. Nothing is sent
   * when it is refused.
   */
  async send(to: string, content: Content | string): Promise<string> {
    if (typeof to !== "string") {
      throw new TacentaError("invalidArgument", "send takes a person, such as bob or acme/bob");
    }
    const json = contentJson(content);
    return await wrap(() => this.inner.send(to, json));
  }

  /**
   * What arrives, one at a time, in order, for
   * `for await (const item of client.messages())`. It ends once the client
   * is shut down. When the network is away for more than some seconds it
   * throws an error of kind `network`: wait a moment and start it again.
   * After `accountDeleted` do not: the account is gone, and each new start
   * asks the server and throws the same.
   * Run one loop per client; a send goes through while it waits.
   */
  async *messages(): AsyncGenerator<Incoming, void, void> {
    for (;;) {
      const item = await wrap(() => this.inner.next());
      if (item === undefined) return;
      if (item.kind === "message") {
        yield { kind: "message", message: new Message(item.from, contentOf(item.content!), item.id!) };
      } else if (item.kind === "sent") {
        yield { kind: "sent", to: item.to!, content: contentOf(item.content!), id: item.id! };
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
   * What to tell the person, oldest first, until each is acknowledged: a
   * friend's devices changed and the change could not be fetched, a friend
   * added a computer, or a friend moved to a new phone with their secret words
   * alone.
   */
  async alerts(): Promise<Alert[]> {
    const got = await wrap(() => this.inner.alerts());
    return got.map((a) => ({ id: a.id, kind: a.kind as AlertKind, user: a.user }));
  }

  /** The person saw alert `id`: it is not returned again. */
  async acknowledgeAlert(id: string): Promise<void> {
    await wrap(() => this.inner.acknowledgeAlert(id));
  }

  /** The people this user has checked. Checking happens on the phone. */
  contacts(): Contacts {
    const inner = this.inner.contacts();
    return {
      list: async () =>
        (await wrap(() => inner.list())).map((c) => ({
          user: c.user,
          by: (c.by ?? null) as Checked["by"],
          met: (c.met ?? null) as Checked["met"],
          on: c.on ?? null,
          held: Boolean(c.held),
        })),
    };
  }

  /** This account's devices, as a computer sees them. */
  devices(): Devices {
    const inner = this.inner.devices();
    return {
      profile: async () => {
        const p = await wrap(() => inner.profile());
        return {
          moved: p.moved,
          computer: p.computer ?? null,
          computerState: (p.computerState ?? null) as ComputerState | null,
          renewalDue: p.renewalDue,
          backup: p.backup as BackupState,
          push: p.push,
        };
      },
      signOut: () => wrap(() => inner.signOut()),
    };
  }

  /**
   * Stop: a `messages` loop that is waiting ends, and later calls are
   * refused. Resolves once nothing more can be taken from the server. A call
   * that still waits for the server has five seconds. Every connection is
   * closed, so a program with nothing else to do ends.
   */
  async shutdown(): Promise<void> {
    await this.inner.shutdown();
  }
}

/** One tenant on one server, from its API key: signs computers in. */
export class Tenant {
  /** @internal */
  private constructor(
    private readonly handle: TacentaHandle,
    /** The same handle again, opening its sockets with `open`. */
    private readonly connectWith: (open: typeof openSocket) => Promise<TacentaHandle>,
  ) {}

  /**
   * Connect with the tenant's API key to hosted Tacenta, or to the
   * self-hosted server named by `server`, or to a development server on this
   * machine (`localhost:4780`). A wrong key is noticed when a computer signs in.
   */
  static async connect(apiKey: string, server: string = DEFAULT_SERVER): Promise<Tenant> {
    requireNode();
    needText(apiKey, "connect needs your API key");
    needText(server, "connect needs the server's name, or nothing for tacenta.com");
    await wrap(ready);
    const url = documentUrl(server);
    const document = await fetchDocument(url);
    // The Rust side holds the document to what a document from that origin
    // may say, with the native client's rule and tests.
    const connectWith = (open: typeof openSocket) =>
      wrap(() => TacentaHandle.connect(apiKey, url, JSON.stringify(document), open));
    return new Tenant(await connectWith(openSocket), connectWith);
  }

  /**
   * Sign `username` in on this computer, for their phone to add: the link to
   * show, or the client if the phone added this computer before and its state
   * was kept. The password is the one the person set on their phone for their
   * computer. Keep the state, or the phone has to add this computer again at
   * the next start.
   *
   * `accountDeleted` if the account was deleted; what is kept is left as it
   * is. Without kept state it is `signInRefused`, as the server tells only a
   * device it knows.
   */
  async signInComputer(username: string, password: string, keep?: KeepState): Promise<ComputerSignIn> {
    if (keep !== undefined && (!keep?.sink || !keep?.store)) {
      throw new TacentaError("invalidArgument", "keeping state takes both a sink and a store");
    }
    const opened = new Set<OpenSocket>();
    const handle = await this.connectWith((url, channel) => openSocket(url, channel, opened));
    const signed = await wrap(() => handle.signInComputer(username, password, keep?.sink, keep?.store));
    const client = signed.client();
    if (client) return { client: new Client(client) };
    const link = signed.link()!;
    let code = link.code();
    // An app gives a link up when a call on it fails, and has no way to
    // close it: its connections would keep the program running. A new code
    // after that opens them again.
    const orClose = <T>(call: () => Promise<T>): Promise<T> =>
      wrap(call).catch((e) => {
        for (const socket of opened) socket.close();
        throw e;
      });
    return {
      link: {
        get code() {
          return code;
        },
        newCode: async () => (code = await orClose(() => link.newCode())),
        numbers: async () => (await orClose(() => link.numbers())) ?? null,
        finish: async () => {
          const done = await orClose(() => link.finish());
          return done ? new Client(done) : null;
        },
      },
    };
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


/** The service document a server publishes; `ws` is what this package uses. */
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

export { ERROR_KINDS, TacentaError, type ErrorKind } from "./errors.js";
export { tpmShortestPin, tpmStore, validPin } from "./tpm.js";
export { touchIdStore } from "./mac.js";
