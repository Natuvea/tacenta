# Building the package

`npm install @tacenta/sdk` needs none of this. To build it yourself you need
Node, [Rust](https://rustup.rs),
[wasm-pack](https://github.com/rustwasm/wasm-pack) and
[protoc](https://protobuf.dev/installation/). In this folder,
`sdk/typescript`:

```bash
npm install          # the TypeScript compiler
npm run build:wasm   # compiles crates/tacenta-wasm with wasm-pack into wasm/
npm run build        # compiles src/ into dist/
```

`wasm/` and `dist/` are build output and not tracked. The end-to-end test
needs a harness build of the module, which adds tenant creation for the test's
own use and is not what the package ships (`npm pack` rebuilds the module
without it first):

```bash
npm run build:wasm:harness && npm run build && npm test
```

It builds and starts a local `tacenta-server` and `tacenta-gateway` from the
workspace, then signs two users up and in, messages both ways, resumes from
kept state and recovers from an older copy of it, entirely through the
carriage. The same run also checks the package against the SDK surface
manifest, `sdk/surface.json`, in both directions: every call the manifest says
this package has must exist, and every public method must be in the manifest.

`conformance/run.mjs` is the same conversation against a real server, for the
conformance run every release tag makes against hosted Tacenta
(a private conformance workflow); it prints a transcript and needs a
tenant's API key:

```bash
TACENTA_API_KEY=tct_... node conformance/run.mjs
```

## What the module build fetches

`build:wasm`, `build:wasm:harness` and `prepack` run `wasm-pack`. It is not a
dependency of this package, so the version that builds is the one on `PATH`.
To compile and post-process the module, wasm-pack uses two more tools and
downloads each when it does not find a suitable one already installed:

- the `wasm-bindgen` command-line tool, at the version of the `wasm-bindgen`
  crate in `Cargo.lock` (0.2.126 at the time of writing);
- `wasm-opt` from Binaryen, which `crates/tacenta-wasm/Cargo.toml`
  (`[package.metadata.wasm-pack.profile.release]`) configures to optimise the
  module with `-Os` and two feature flags.

This repository pins no checksum for any of the three, and no version of
`wasm-opt`. Nothing here checks what those downloads served at build time, so
the bytes of `wasm/tacenta_bg.wasm` and `wasm/tacenta.js` depend on them as
well as on the source. A build that must be checkable installs all three
beforehand, at versions and from sources you have chosen and verified (for
example `cargo install --locked wasm-bindgen-cli --version =0.2.126`), so that
wasm-pack finds them and fetches nothing. `npm pack --ignore-scripts` skips
the rebuild and packs whatever `wasm/` holds.

## The example

`examples/chat.mjs` is a chat that sends one message a run and keeps its
messages between runs. The first run shows a code for the phone to scan. It
saves the state with `fileStateSink` under `touchIdStore` on a Mac and
`tpmStore` elsewhere, or keeps nothing if the chip can't hold the key. It
keeps each message by its id before asking for the next one, so a message
handed over twice is shown once. It shows what you sent from your phone too,
and marks a message delivered when it arrives. Run it from this folder once
the SDK is built:

```bash
TACENTA_API_KEY=tct_... TACENTA_PASSWORD='your computer password' node examples/chat.mjs alice bob hello
```

The test suite runs it against a local server, and `tacenta init typescript`
puts the same file in a new project as `chat.mjs`.

`examples/whole-program.mts` is a chat you type into, line by line. It shows how
to keep reading when the network goes away, and how to end without losing the
last lines.
