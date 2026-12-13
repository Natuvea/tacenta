// A TCP proxy in front of one of the server's services, for the harness's
// fault scenarios. Every connection to the service passes through it, from
// native clients (the service document names the proxy) and from the
// gateway's WebSocket carriage alike, and it can cut, stall or delay them.
import { createServer, connect } from "node:net";

export class FaultProxy {
  /** Listen on an ephemeral port and forward to `target` on 127.0.0.1. */
  static async start(target) {
    const p = new FaultProxy(target);
    await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
    p.port = p.server.address().port;
    return p;
  }

  constructor(target) {
    this.target = target;
    this.links = new Set();
    this.delayMs = 0;
    this.jitterMs = 0;
    this.stalledUntil = 0;
    /** An armed cut: { direction: "down" | "up", after: bytes left } or null. */
    this.armed = null;
    this.cuts = 0;
    /** Bytes forwarded, by direction, since the proxy started. */
    this.bytes = { up: 0, down: 0 };
    /**
     * When set, the directory lies: a request frame `answer` returns bytes
     * for is answered with them here and never reaches the service.
     */
    this.answer = null;
    /** Requests answered that way. */
    this.lies = 0;
    this.server = createServer((client) => this.link(client));
  }

  link(client) {
    const upstream = connect({ host: "127.0.0.1", port: this.target });
    const link = { client, upstream, chains: { up: Promise.resolve(), down: Promise.resolve() } };
    this.links.add(link);
    const end = () => {
      if (!this.links.delete(link)) return;
      client.destroy();
      upstream.destroy();
    };
    for (const s of [client, upstream]) {
      s.setNoDelay(true);
      s.on("error", end);
      s.on("close", end);
    }
    // down: service to client; up: client to service.
    upstream.on("data", (chunk) => this.forward(link, "down", chunk, client, end));
    client.on("data", (chunk) => this.forward(link, "up", chunk, upstream, end));
  }

  /**
   * Answer requests as the directory would, but lying (decision 0163): from
   * now on, every signed witness (`WitnessRecord`, request tag 10) is
   * answered that the state is older, at the highest generation, with no
   * record to prove it (`Older`, response tag 20).
   */
  lieOlder() {
    this.answer = (body) => (body[0] === 10
      ? Buffer.concat([Buffer.from([20]), Buffer.alloc(8, 0xff), Buffer.alloc(4)])
      : null);
  }

  stopLying() { this.answer = null; }

  /** Split the client's bytes into frames; answer those `answer` claims. */
  lie(link, chunk, to) {
    link.pending = link.pending ? Buffer.concat([link.pending, chunk]) : chunk;
    for (;;) {
      if (link.pending.length < 4) return;
      const len = link.pending.readUInt32BE(0);
      if (link.pending.length < 4 + len) return;
      const frame = link.pending.subarray(0, 4 + len);
      link.pending = link.pending.subarray(4 + len);
      const reply = this.answer?.(frame.subarray(4));
      if (reply) {
        this.lies += 1;
        const head = Buffer.alloc(4);
        head.writeUInt32BE(reply.length);
        link.client.write(Buffer.concat([head, reply]));
      } else {
        to.write(frame);
      }
    }
  }

  forward(link, direction, chunk, to, end) {
    // Order is kept per direction: each chunk waits for the one before.
    link.chains[direction] = link.chains[direction].then(async () => {
      if (!this.links.has(link)) return;
      const wait = Math.max(0, this.stalledUntil - Date.now()) + this.delayMs + Math.random() * this.jitterMs;
      if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      if (!this.links.has(link)) return;
      if (direction === "up" && (this.answer || link.pending?.length)) {
        this.bytes.up += chunk.length;
        this.lie(link, chunk, to);
        return;
      }
      const armed = this.armed;
      if (armed && armed.direction === direction) {
        if (chunk.length >= armed.after) {
          // Deliver the bytes before the cut point, then cut mid-stream.
          this.armed = null;
          this.cuts += 1;
          if (armed.after > 0) to.write(chunk.subarray(0, armed.after));
          this.bytes[direction] += armed.after;
          end();
          return;
        }
        armed.after -= chunk.length;
      }
      this.bytes[direction] += chunk.length;
      to.write(chunk);
    });
  }

  /** Close every open connection at once, as a network drop does. */
  cutAll() {
    const n = this.links.size;
    for (const l of [...this.links]) { this.links.delete(l); l.client.destroy(); l.upstream.destroy(); }
    this.cuts += n;
    return n;
  }

  /** Cut the connection carrying the next traffic in `direction` once `after` more bytes have passed. */
  arm(direction, after) { this.armed = { direction, after }; }

  disarm() { this.armed = null; }

  /** Hold all traffic for `ms`; it flows again, in order, afterwards. */
  stall(ms) { this.stalledUntil = Date.now() + ms; }

  /** Add `ms` (plus up to `jitter` more) to every chunk, each direction in order. */
  latency(ms, jitter = 0) { this.delayMs = ms; this.jitterMs = jitter; }

  clear() { this.armed = null; this.delayMs = 0; this.jitterMs = 0; this.stalledUntil = 0; }

  close() { this.cutAll(); this.server.close(); }
}
