/**
 * The two things the WebAssembly module asks of JavaScript: load it, and
 * open a socket when told to. Internal to the package; not exported.
 */

import init, { Channel } from "../wasm/tacenta.js";

/**
 * What the Rust side asks of JavaScript: open a socket at `url`, push what
 * it receives into `channel`, and hand back `send` and `close`. Bytes sent
 * before the socket opens are queued.
 */
export function openSocket(
  url: string,
  channel: Channel,
): { send(bytes: Uint8Array): void; close(): void } {
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  let open = false;
  const queue: Uint8Array[] = [];
  ws.onopen = () => {
    open = true;
    for (const bytes of queue) ws.send(bytes);
    queue.length = 0;
  };
  ws.onmessage = (event: MessageEvent) => {
    channel.push(new Uint8Array(event.data as ArrayBuffer));
  };
  // The close code reaches the SDK: the gateway's rate-limit refusal is a
  // close code, since a refused upgrade's HTTP status is not readable here.
  ws.onclose = (event: CloseEvent) => channel.close(event.code);
  ws.onerror = () => channel.close(undefined);
  return {
    send(bytes: Uint8Array) {
      if (open) ws.send(bytes);
      else queue.push(bytes.slice());
    },
    close() {
      ws.close();
    },
  };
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
 * server on this machine (`localhost:4780`), as on every head.
 */
export function documentUrl(server: string): string {
  const host = server.startsWith("[") ? server.slice(1, server.indexOf("]")) : server.split(":")[0];
  const loopback = host === "localhost" || host === "::1" || /^127\.\d+\.\d+\.\d+$/.test(host);
  return `${loopback ? "http" : "https"}://${server}/.well-known/tacenta`;
}
