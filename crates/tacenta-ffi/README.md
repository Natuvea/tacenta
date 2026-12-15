# tacenta-ffi

Foreign-language bindings for the Tacenta client, via
[UniFFI](https://mozilla.github.io/uniffi-rs/). Exposes the
[`tacenta-client`](../tacenta-client) facade to Swift and Kotlin from one Rust
surface: the eight calls of decision 0157 (`Tenant.connect`, `signUp`,
`signIn`; `address`, `find`, `send`, `messages`, `shutdown` on the client)
and `changePassword` (decision 0169),
the `KeepState` that `signIn` takes, and the `SecureStore` and `StateSink`
protocols an app may implement.

Every call is **async**: Swift sees `async` methods and Kotlin `suspend
fun`s. Each call spawns its work on the crate's own two-worker runtime and
awaits the task, so the work runs on the SDK's threads, and a call the app
cancels detaches from a task that still completes. The `SecureStore` and
`StateSink` callbacks an app implements are synchronous and run on those
threads, from inside a call.

## Swift usage

```swift
let tenant = try await Tenant.connect(apiKey: apiKey)
try await tenant.signUp(username: "alice", password: "…")
let keep = KeepState(sink: fileStateSink(path: statePath),
                     store: KeychainSecureStore(service: "com.example.alice"))
let client = try await tenant.signIn(username: "alice", password: "…", keep: keep)

if let bob = try await client.find(username: "bob") {
    _ = try await client.send(to: bob, content: .text(text: "hello"))
}
for try await item in client.messages() {
    if case let .message(from, content, _) = item {
        print("\(from.user): \(content)")
    }
}
```

The Kotlin surface mirrors this: `Tenant.connect(apiKey)`,
`tenant.signIn("alice", password, keep)`, `client.find("bob")`,
`client.messages().asFlow()`.

## Generating the bindings

Build the library, then run the workspace's bindgen crate against it:

```bash
cargo build -p tacenta-ffi
cargo run -p tacenta-uniffi-bindgen -- generate \
  --library target/debug/libtacenta_ffi.dylib \
  --language swift --out-dir <out>          # or --language kotlin
```

This emits `tacenta_ffi.swift` (or `.kt`), a C header, and a modulemap.
The Rust surface is verified by `tests/binding.rs` (a full conversation
through the exported functions); the generated Swift is verified to compile
on macOS with `swiftc -typecheck`.

## Packaged Swift SDK (xcframework)

For distribution, [`bindings/swift/`](../../bindings/swift) packages this
crate as a Swift Package. `build-xcframework.sh` builds the static library
for macOS, iOS device, and the iOS simulator, generates the bindings once,
and assembles `dist/TacentaFFI.xcframework`; `Package.swift` wraps that
framework plus the generated Swift as the `Tacenta` library, and
`examples/quickstart` is a runnable app that reaches **hosted Tacenta**
through the `Tenant` handle (`connect` / `signUp` / `signIn`, decision
record 0090: no host or port in the app). The
`swift-package` job in the project's private CI builds the xcframework and
compiles the package and
example on every push, so the packaging cannot rot. The built xcframework
is a large binary artifact (~140 MB) — it is git-ignored and, for a
release, zipped and hosted like the CLI binaries, with `Package.swift`'s
`binaryTarget` switched from `path:` to `url:` + `checksum:`.

The Android `.aar` is the Kotlin-side equivalent: `bindings/android/build-aar.sh`
builds it, and the `android-package` CI job checks it on every push (see
`bindings/android/README.md`). Neither is on a package registry yet
(`docs/publishing.md`).
