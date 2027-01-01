/**
 * The two things the WebAssembly module asks of JavaScript: load it, and
 * open a socket when told to. Internal to the package; not exported.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { channel as diagnostics } from "node:diagnostics_channel";
import type { Socket } from "node:net";
import init, { Channel } from "../wasm/tacenta.js";

/** How long a server may take to answer a close before its socket is dropped. */
const CLOSE_LIMIT_MS = 2_000;

/** How often to look how much of what was sent has left. A WebSocket has no event for it. */
const HELD_MS = 10;

/**
 * The network connection under each WebSocket. Closing a WebSocket waits for
 * the server's answer with no limit, and Node gives no call to drop it, so a
 * server that went silent would keep a program running. Node does name the
 * connection each request goes out on, in the context that made the request.
 */
const connection = new AsyncLocalStorage<{ tcp?: Socket }>();
diagnostics("undici:client:sendHeaders").subscribe((message) => {
  const ours = connection.getStore();
  if (ours) ours.tcp = (message as { socket?: Socket }).socket;
});

/** What the Rust side writes to a socket through. */
export interface OpenSocket {
  send(bytes: Uint8Array): void;
  close(): void;
}

/**
 * What the Rust side asks of JavaScript: open a socket at `url`, push what
 * it receives into `channel`, tell `channel` how much of what was sent has
 * not left yet, and hand back `send` and `close`. Bytes sent before the
 * socket opens are queued. While it is open it is in `opened`.
 */
export function openSocket(url: string, channel: Channel, opened = new Set<OpenSocket>()): OpenSocket {
  const under: { tcp?: Socket } = {};
  const ws = connection.run(under, () => new WebSocket(url));
  ws.binaryType = "arraybuffer";
  let open = false;
  const queue: Uint8Array[] = [];
  let looking: ReturnType<typeof setTimeout> | undefined;
  const look = () => {
    clearTimeout(looking);
    // A closed socket never sends what it holds, and nobody is to wait for that.
    const held = ws.readyState === WebSocket.OPEN ? ws.bufferedAmount : 0;
    channel.held(held);
    if (held > 0) looking = setTimeout(look, HELD_MS).unref();
  };
  ws.onopen = () => {
    open = true;
    for (const bytes of queue) ws.send(bytes);
    queue.length = 0;
    look();
  };
  ws.onmessage = (event: MessageEvent) => {
    channel.push(new Uint8Array(event.data as ArrayBuffer));
  };
  const ended = (code: number | undefined) => {
    opened.delete(socket);
    look();
    channel.close(code);
  };
  // The close code reaches the SDK: the gateway's rate-limit refusal is a
  // close code, since a refused upgrade's HTTP status is not readable here.
  ws.onclose = (event: CloseEvent) => ended(event.code);
  // Some releases of Node 22 and 23 tell of a refused connection with this alone.
  ws.onerror = () => ended(undefined);
  const socket: OpenSocket = {
    send(bytes: Uint8Array) {
      if (!open) return void queue.push(bytes.slice());
      ws.send(bytes);
      look();
    },
    close() {
      ws.close();
      // Without `unref` this timer would itself keep the program running.
      setTimeout(() => {
        if (ws.readyState !== WebSocket.CLOSED) under.tcp?.destroy();
      }, CLOSE_LIMIT_MS).unref();
    },
  };
  opened.add(socket);
  return socket;
}

let initialised: Promise<void> | undefined;

/** Load the WebAssembly module once, from the file next to it (Node only). */
export function ready(): Promise<void> {
  if (!initialised) {
    initialised = (async () => {
      const { readFile } = await import("node:fs/promises");
      const bytes = await readFile(new URL("../wasm/tacenta_bg.wasm", import.meta.url));
      await init({ module_or_path: bytes });
    })();
  }
  return initialised;
}

/**
 * The document's URL for `server`: HTTPS, or plain HTTP for a development
 * server on this machine (`localhost:4780`), as in every language.
 */
export function documentUrl(server: string): string {
  const host = server.startsWith("[") ? server.slice(1, server.indexOf("]")) : server.split(":")[0];
  const loopback = host === "localhost" || host === "::1" || /^127\.\d+\.\d+\.\d+$/.test(host);
  return `${loopback ? "http" : "https"}://${server}/.well-known/tacenta`;
}
