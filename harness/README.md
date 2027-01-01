# Cross-language delivery harness

Every head drives one real server through the same operations, and every
ordered pair of heads is checked for exactly-once, in-order delivery through:

1. first contact, five messages each way; `send` takes a person, and refuses
   a device's address;
2. resume from an exported state;
3. offline delivery: the receiver signs out, mail queues, it comes back;
4. a crash: the receiver's process is killed and restored from its export;
5. sealed restore: an older sealed export is caught, the latest resumes,
   and a directory that says the state is older without the device's own
   signed record changes nothing (decision 0163);
6. with `--restart`: the server is stopped (SIGTERM, as a deploy does) and
   started again while mail is queued, with its state in a fresh
   `TACENTA_DATA_DIR`; the queued mail arrives once and in order, and a peer
   that stayed signed in through the restart still reaches the receiver.

Every pair also runs the phone scenarios: checking friends, adding, keeping
and removing a computer, moving to a new phone, the password, and, with a
Rust, Swift or Kotlin phone, deleting the account. A request made on the web page
needs accounts in PostgreSQL (below), and without them is left out. In one of
them the first head is a person's phone and the second their computer: what
either sends shows on the other as a `sent` item, once and under the id `send`
returned, and the friend has it once. Elsewhere `run.mjs` sets `sent` and
`delivered` items aside, so a step about messages need not expect them.

Then, unless `--quick`:

- **faults**, through TCP proxies in front of every service
  ([faults.mjs](faults.mjs)). A pair's two clients connect through separate
  gateways, each with its own proxies, so a cut is aimed: at the sender's
  send, the relay's acknowledgement to the sender, the receiver's delivery,
  or the receiver's acknowledgement to the relay. One calibrating message
  measures each stream; the cuts land a fifth and seven tenths of the way
  through it (`--sweep`: at 64 points across it). Also: every relay
  connection cut while idle, the relay stalled for four seconds, and 30 ms
  latency with up to 40 ms jitter on every service. Each cut step checks its
  cut fired. A send that reports failure is sent again, as an app would, and
  the message must still arrive exactly once; the report lists any.
- **load**: both sides sending 20 at once, a burst of 300, and a message just
  under the 1 MiB limit each way;
- **refusals**: each head signs in through a third gateway allowed three
  directory connections an hour until it is refused, and must report the
  refusal as `rateLimited`. It always uses the WebSocket carriage, where
  the gateway is in the path, whichever carriage the run is for;
- **a parallel stage**: all ordered pairs at once on fresh drivers, 50
  messages each way per pair, through a gateway restarted just before.

`run.mjs` starts `tacenta-server` and `tacenta-gateway` from `target/debug`,
makes a tenant, starts one driver per head and prints a matrix; the exit
status is the verdict. The drivers speak the line protocol in
[PROTOCOL.md](PROTOCOL.md).

## Build the drivers, then run

```bash
cargo build -p tacenta-server -p tacenta-gateway
cargo build -p tacenta-client --example harness_driver            # Rust
(cd sdk/typescript && npm run build:wasm:harness && npm run build)  # TypeScript
bash bindings/swift/build-xcframework.sh harness && (cd bindings/swift && swift build --product harness-driver -Xswiftc -DTACENTA_HARNESS)
bindings/android/generate-kotlin.sh debug target/kotlin harness && (cd bindings/android && TACENTA_HARNESS=1 ./gradlew -p conformance -q installDist)
node harness/run.mjs                        # all heads, the WebSocket carriage
node harness/run.mjs --carriage tcp         # Rust, Swift and Kotlin over TCP
node harness/run.mjs --heads rust,kotlin    # a subset
node harness/run.mjs --restart              # with the server restart
node harness/run.mjs --kill                 # and a server killed without warning
node harness/run.mjs --sweep                # cut at 64 points on each stream (slow)
node harness/run.mjs --app-crash            # and an app that dies before saving what it was handed
# Accounts on PostgreSQL, and requests to delete one: build the server and gateway with --features postgres, then
TACENTA_DATABASE_URL=postgres://... node harness/run.mjs --restart
```

The gateway allows each address 120 directory upgrades an hour, kept in
memory. Over the WebSocket carriage a pair uses about 40, so the harness
restarts the gateway before each pair; that is also how it checks clients
reconnecting through a restarted gateway.

The website's quickstart (`tacenta try`, then `tacenta chat`) against this
server, over both carriages, for each CLI named. Name the CLI being released
and the one users already have installed. A published CLI signs in only as a
phone's computer, which needs a person and a phone, so build the one under
test with the test-accounts feature, which makes throwaway accounts with no
phone:

```bash
cargo build -p tacenta-cli --features test-accounts
node harness/quickstart.mjs target/debug/tacenta ~/.local/bin/tacenta
```

The heads take the WebSocket carriage when the gateway offers it, which it
does unless the run is for TCP. The TypeScript head has no other, so a TCP
run leaves it out. A driver's command can be replaced with
`TACENTA_DRIVER_<HEAD>="command args"`.

The programs `tacenta init` writes, built and run as a new developer would:
each must link, send, show the answer and end, and when the server goes away
or goes silent it must say why and end. The first lines of [starters.mjs](starters.mjs) say
what to build before:

```bash
node harness/starters.mjs                # or name some: typescript swift kotlin rust
```

## What it has caught

On its first runs the offline scenario lost the first queued message on the
TypeScript, Swift and Kotlin heads: a receive left pending on a client the app
had finished with kept that client alive, and it took the message. That is
what `Client.shutdown()` is for, and each driver calls it before letting a
client go; with that call removed, the offline scenario fails again. The
restart scenario then found the TypeScript driver replacing clients on a
second sign-in without shutting the old ones down: they lived through the
restart and took a message. It now shuts down before every replacement, as
the Swift and Kotlin drivers do.

`--kill` failed before the server's journal: the server replied to a send
before anything was written, so a server killed without warning lost the
mail it had accepted since its last snapshot. It now writes every change to
a journal and replies only once it is fsynced; `--kill` passes on every
pair, and fails again with the relay's recording removed.
