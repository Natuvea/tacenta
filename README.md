# Tacenta

**Verifiable end-to-end encrypted messaging for your app.**

Website: [tacenta.com](https://tacenta.com) ·
[Quickstart](https://tacenta.com/quickstart/) ·
[SDK](https://tacenta.com/sdk/) ·
[Assurance](https://tacenta.com/assurance/)

One Rust protocol core, shared by the server and every client binding, with its
security-critical zones machine-checked against a Lean spec, and a recipe to
rerun the proofs yourself. Where most messaging stacks ask you to trust the
implementation, Tacenta ships the proofs and the commands to check them.

The core is [tacenta-core](https://github.com/Natuvea/tacenta-core): a
standalone, clean-room cryptographic engine written from the published Signal
Protocol specifications, with its own proofs. Tacenta is its first consumer,
adding the directory, delivery, accounts, transport, and the SDK heads a
product needs.

## Using it

One protocol core, exposed through several heads so an application uses its
native language:

- **TypeScript / JavaScript** (Node only): `@tacenta/sdk`, the client
  compiled to WebAssembly. See [sdk/typescript/README.md](sdk/typescript/README.md).
- **Swift and Kotlin**: native bindings over the same Rust client via UniFFI.
  See [crates/tacenta-ffi/README.md](crates/tacenta-ffi/README.md).
- **Rust**: the client crate directly (`tacenta-client`): `Tenant::connect`,
  `sign_up`, `sign_in` and `sign_in_computer`, then `send`, `messages` and
  `shutdown`, the same calls as every head.
  `crates/tacenta-client/examples/chat.rs` is a chat on a computer your phone
  adds, which keeps its device between runs under the computer's security chip
  (`cargo run -p tacenta-client --example chat -- alice bob "hello"`). See
  [crates/tacenta-client/README.md](crates/tacenta-client/README.md).

**You need a phone account first.** Every account lives on a phone, in your own
organisation. To get one, build the example app with your own API key and make
the account there: [apps/README.md](apps/README.md) has the steps.

Every head is tested against one surface manifest, so the heads stay at parity;
[sdk/SURFACE.md](sdk/SURFACE.md) is the rendered grid. TypeScript is on
npm (`@tacenta/sdk`), Kotlin is on Maven Central
(`com.tacenta:tacenta-android`), and Swift is a package at
[Natuvea/tacenta-swift](https://github.com/Natuvea/tacenta-swift). Rust is used
from this repository. To see it run, start the Rust end-to-end demo (**Running
the demo** below).

## Assurance

The point of a verification-first stack is that you do not take its word for it.
[docs/reproduce.md](docs/reproduce.md) is the single ordered recipe to rebuild
the proofs and rerun the checks from a clean checkout (the model-layer proofs
and the committed Rust-to-Lean translation's T1/T3 proofs reproduce on any
machine with the pinned toolchains; only *regenerating* that translation needs
the pinned Aeneas release, whose tag and archive digest tacenta-core's
`CLAIMS.md` states, and which ships for linux-x86_64 only), and the story is
kept honest across four documents:

- [docs/claims.md](docs/claims.md): proven versus tested versus assumed,
  claim by claim. Its opening says which of them CI enforces on every push.
- [docs/threat-model.md](docs/threat-model.md): what the system defends,
  against whom, and its stated non-goals and limits (metadata, user signup
  capped per tenant per hour rather than stopped, authorization logic that is
  proven of the specification and tested, not refined, on the Rust apart from
  the directory trust core; the sign-in throttle counts in one server's
  memory).
- [docs/verification-tcb.md](docs/verification-tcb.md): the trusted
  computing base of the proofs: what a green proof assumes (Lean kernel,
  Charon/Aeneas, the spec being the intended one) and what it does not cover.
- [docs/side-channels.md](docs/side-channels.md): where Tacenta's own code
  makes a timing choice (auth dummy-verify, high-entropy token lookup), the
  reasoning written out rather than left implicit.

**What is proven today.** Three zones are proven correct as written: the Rust is
translated to Lean (Charon/Aeneas) and machine-checked against the
specification: the v1 envelope codec (panic-freedom on arbitrary input plus a
full round trip), both delivery state machines (session and multi-device user),
and the **directory trust core**: trust on first use holds on the shipped
`register_core`/`rotate_core`, so a bound device cannot be silently reassigned
to a different identity. The security-critical logic not yet refined (authorized
rotation/recovery, the relay's per-device isolation, account/provisioning
authorization) is spec-proven and its Rust is written-to-match, tested, fuzzed,
and differential-conformance-tested against the spec. `docs/claims.md` draws the
line precisely.

**Status: pre-alpha.** The API is not yet stable and nothing is packaged for a
registry.

## Layout

```
spec/        Lean 4 protocol specification and proofs (lake project)
contracts/   Conformance vectors extracted from the spec (CI-checked)
crates/      Rust workspace
  tacenta-wire/   Wire formats — the verified zone (Aeneas-friendly subset)
  tacenta-state/  Delivery state machines — the verified zone
  tacenta-relay/  Cryptographically blind message router (server core)
  tacenta-directory-core/ Directory trust core (register/rotate) — verified zone
  tacenta-directory/ Public-key directory (identity keys, prekey bundles)
  tacenta-transport/ Framed TCP/TLS server + client for the four services,
                     and the WebSocket carriage of the same framing
  tacenta-core/   Protocol engine + crypto integration (client)
  tacenta-accounts/ Control-plane identity: tenants + users, username /
                    email / password (argon2id), API keys
  tacenta-discovery/ The service document a server publishes and a client
                    reads to find the four services (decision 0090)
  tacenta-client/ High-level client SDK: the tenant handle, connect / send /
                  receive
  tacenta-ffi/    Swift + Kotlin bindings for the client, via UniFFI
  tacenta-server/ The server binary: directory + relay over one store
  tacenta-gateway/ HTTP control plane: tenant signup, API keys, the service
                   document
  tacenta-cli/    The `tacenta` command: try, chat, contexts, keys
  tacenta-demo/   Runnable end-to-end demonstration
  tacenta-wasm/   The client compiled to WebAssembly, for the TypeScript head
apps/          The Tacenta iPhone and Android apps, and a server for trying them
sdk/typescript/ @tacenta/sdk: the TypeScript head on the client (Node only)
sdk/surface.json The SDK surface manifest every head is tested against; SURFACE.md
                 is its rendered parity grid
tooling/     Repository checks, and the scripts that build and package
docs/        Decision records, claims ledger, Aeneas findings, backlog
assets/      Brand assets
```

## Running the demo

```bash
cargo run -p tacenta-demo
```

Starts a real server in the same process over a shared directory (the
directory service and the relay server), then has two clients register
their keys over the directory socket, authenticate to the relay, look each
other up, and drive an end-to-end encrypted conversation over real TCP,
printing each step and the ciphertext the server sees.

## Running the server

```bash
cargo run -p tacenta-server
```

Binds four services over one shared store and serves until interrupted,
printing each address: the **directory** (public keys), the **relay**
(message routing), the **account** service (user signup and sign-in),
and **provisioning** (a signed-in user binds its device into the directory
under its handle). Configuration comes from the environment, all optional:

- `TACENTA_BIND`: bind address (default `127.0.0.1`)
- `TACENTA_DIRECTORY_PORT`: directory service port (default `4720`)
- `TACENTA_RELAY_PORT`: relay server port (default `4721`)
- `TACENTA_ACCOUNTS_PORT`: account service port (default `4722`)
- `TACENTA_PROVISIONING_PORT`: provisioning service port (default `4723`)
- `TACENTA_DATABASE_URL`: keep accounts in this PostgreSQL (the server must
  be built with the `postgres` feature, as the deploy image is; default:
  none, accounts are kept with the rest of the state). Accounts kept without
  it are not moved into it: a new database starts with no tenants or users
- `TACENTA_DATA_DIR`: persist state here across restarts (default: none,
  state is in memory only; see below). The server
  creates a missing directory `0700` and writes its files `0600`; keep an
  existing directory owner-only too (`chmod 700`), because the server does
  not change one.
- `TACENTA_SNAPSHOT_SECS`: also snapshot on this interval, not only on
  shutdown, bounding crash loss to one interval (needs `TACENTA_DATA_DIR`)
- `TACENTA_TENANT_SIGNUP`: `open` lets the account service create tenants, for
  local development only (default: refused; tenants are created through the
  gateway, `POST /v1/tenants`. That needs PostgreSQL: both built with the
  `postgres` feature, and the gateway's `DATABASE_URL` naming the same database
  as `TACENTA_DATABASE_URL`. A gateway with no `DATABASE_URL` answers `503`)
- `TACENTA_ACCOUNT_DELETION`: `on` lets a person delete their account (decision
  0177; default: off). The gateway's `GATEWAY_ACCOUNT_DELETION=on` also takes
  requests from a web page. Turn them on only when the server you would go back
  to has them too: an older one does not know which accounts are gone
- `TACENTA_TLS_CERT` / `TACENTA_TLS_KEY`: PEM certificate and PKCS#8 key;
  set both to serve TLS on every port (default: none, plaintext TCP)
- Wake push for phones (decision 0162). Apple: `TACENTA_APNS_KEY` (the `.p8` key file),
  `TACENTA_APNS_KEY_ID`, `TACENTA_APNS_TEAM_ID`, `TACENTA_APNS_TOPIC` (the
  app's bundle id), and `TACENTA_APNS_SANDBOX=1` for development builds.
  Google: `TACENTA_FCM_SERVICE_ACCOUNT` (the service account's JSON key
  file). Default: none, and phones' push tokens are refused. A service that
  is set but does not load stops startup; an empty setting is not set.
  `TACENTA_PUSH_LOG` records each
  wake to a file in place of sending it, for the cross-language harness;
  never with users.

The account and provisioning services carry plaintext passwords and tokens,
so serve them over TLS in any real deployment.

What survives a restart, with `TACENTA_DATA_DIR` set:

- **The directory and the relay** (bindings, bundles, queued mail): every
  change is appended to a journal in the data directory, and its reply waits
  until the record is on disk. On start the server loads the last snapshot
  and replays the journal after it, so nothing a client was told succeeded
  is lost to a crash (`crates/tacenta-server/src/journal.rs`). Snapshots
  (on shutdown, and every `TACENTA_SNAPSHOT_SECS`) only shorten the replay.
- **Accounts** (tenants, users, API keys, sessions): in PostgreSQL when
  `TACENTA_DATABASE_URL` is set, which is durable on its own. Without it
  they are snapshotted beside the directory, but not journaled, so a crash
  loses account changes since the last snapshot.
- **Phones' push tokens:** snapshotted, not journaled. A crash loses tokens
  given since the last snapshot; a phone gives its token again each time it
  connects.

Production runs PostgreSQL for accounts and a data directory for the rest.
Back up both together, and restore them together.
TLS encrypts the transport and authenticates the server; message content is
end-to-end encrypted underneath regardless, so TLS is defence in depth.

## Building

```
cargo test --workspace        # Rust workspace
cd spec && lake build         # check the specification (no sorry)
```

Toolchains: Rust (via rustup), Lean 4 (via elan; version pinned in
`spec/lean-toolchain`).

## Trademarks and non-affiliation

Tacenta is not affiliated with or endorsed by Signal Messenger LLC or the
Signal Foundation. It implements published Signal Protocol specifications via
an independent, clean-room implementation. See [TRADEMARKS.md](TRADEMARKS.md).
