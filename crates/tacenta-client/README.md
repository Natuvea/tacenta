# tacenta-client

The Tacenta client for Rust: the same calls as the other languages
([sdk/SURFACE.md](../../sdk/SURFACE.md)).

## Get it

The crate is not on crates.io. A project uses it from this repository. You need
[Rust](https://rustup.rs) and
[protoc](https://protobuf.dev/installation/). In your `Cargo.toml`, name your
copy of the repository:

```toml
[dependencies]
tacenta-client = { path = "../tacenta/crates/tacenta-client" }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time"] }

# The protocol code is meant to run with these checks. Cargo takes this
# setting from your project, not from ours.
[profile.release]
overflow-checks = true

# Without optimisation, one call into the ML-KEM code takes up to 600 KB of
# stack on Intel, and Windows gives a program's first thread 1 MB.
[profile.dev.package.libcrux-ml-kem]
opt-level = 1
```

Or name the git repository and one commit, in place of the path:

```toml
tacenta-client = { git = "https://github.com/Natuvea/tacenta", rev = "<commit>" }
```

Take the commit whose documentation you are reading: the calls still change
between versions.

## Your first chat

1. **Your API key**, from [tacenta.com/signup](https://tacenta.com/signup/).
2. **On your phone**, an account in your own organisation. You make it in the
   example app, which you build yourself with that key:
   [apps/README.md](../../apps/README.md). Save your 13 secret words there,
   choose the password for your computer, and check one friend.
3. **On this computer**, `examples/chat.rs`. It uses only what your own project
   can use: copy it to `src/main.rs`, or run it here:

   ```bash
   export TACENTA_API_KEY=tct_... TACENTA_PASSWORD='your computer password'
   cargo run -p tacenta-client --example chat -- alice bob "hello"
   ```

   The first run shows a code for your phone to scan. Its first lines say what
   Linux and Windows need too.

`tooling/outside/rust.sh` builds that file in a new project outside this
repository, as in step 3.
