# tacenta-ffi

Foreign-language bindings for the Tacenta client, via
[UniFFI](https://mozilla.github.io/uniffi-rs/). Exposes the
[`tacenta-client`](../tacenta-client) facade to Swift and Kotlin from one Rust
surface. Every call, and what it is named in each language, is in
[`sdk/SURFACE.md`](../../sdk/SURFACE.md).

Every call is **async**: Swift sees `async` methods and Kotlin `suspend
fun`s. Each call spawns its work on the crate's own two-worker runtime and
awaits the task, so the work runs on the SDK's threads, and a call the app
cancels detaches from a task that still completes. The `SecureStore` and
`StateSink` callbacks an app implements are synchronous and run on those
threads, from inside a call.

## Swift usage

```swift
let tenant = try await Tenant.connect(apiKey: apiKey)
let keep = KeepState(sink: fileStateSink(path: statePath),
                     store: KeychainSecureStore(service: "com.example.alice"))
let key = try SecureEnclaveAccountSigner.create(tag: "com.example.account", prompt: "Sign in")
let client = try await tenant.signUp(username: "alice", password: computerPassword,
                                     keep: keep, accountKey: key)

let check = try await client.contacts().check(username: "bob")
showQrCode(check.code())
try await check.scan(text: try await scanQrCode())
try await check.confirm(met: .inPerson)
_ = try await client.send(to: check.user(), content: .text(text: "hello"))
for try await item in client.messages() {
    if case let .message(from, content, _) = item {
        print("\(from): \(content)")
    }
}
```

Every account is a phone's (decision 0162); a computer signs in with
`signInComputer` for the phone to add. The Kotlin surface mirrors this:
`Tenant.connect(apiKey)`, `tenant.signUp("alice", password, keep, key)`,
`client.contacts().check("bob")`, `client.messages().asFlow()`. The accounts without a phone that the
tests use (`signUpWithoutPhone`, `signInWithoutPhone`, `find`,
`changePassword` on the client) are built only with the `harness` feature.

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
`examples/quickstart` is a runnable program that signs a Mac in as a
person's computer on **hosted Tacenta** (`Tenant.connect`, then
`signInComputer`), for their phone to add. The
`swift-package` job in the project's private CI builds the xcframework and
compiles the package and
example on every push, so the packaging cannot rot. The built xcframework is
git-ignored; `make-package.sh` there writes the package an app installs by
address, for a zip hosted elsewhere (`docs/artifacts.md`).

The Android `.aar` is the Kotlin-side equivalent: `bindings/android/build-aar.sh`
builds it, and the `android-package` CI job checks it on every push (see
`bindings/android/README.md`). Neither is on a package registry yet
(`docs/artifacts.md`).
