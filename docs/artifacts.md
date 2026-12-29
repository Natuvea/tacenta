# The artifacts

What a release builds for the SDK heads, how big it is, and how a consumer
checks it (decision 0090). The CLI
binaries have their own note in the CLI publish workflow and
`docs/releasing.md`; this is about the packages.

## The release profile

`Cargo.toml` sets one release profile for everything that ships:

| Setting | Value | Why |
|---|---|---|
| `lto` | `fat` | Whole-program optimisation across every crate. Measured on the macOS slice: an app linking the FFI library is 2.75 MB against 3.19 MB without it. |
| `codegen-units` | `1` | The rest of that gain; slower to compile, which a release build can afford. |
| `strip` | `symbols` | The CLI and the Android `.so` files are stripped by the linker. A static library is not linked, so the xcframework build strips its slices itself (below). |
| `panic` | `unwind` (the default) | UniFFI catches a panic at the boundary and reports it to Swift and Kotlin as an internal error; `abort` would end the host app instead. Left at the default on purpose. |
| `overflow-checks` | `true` for tacenta-core's crates | tacenta-core sets this on its own release profile, but a dependency takes the root workspace's profile, so the product restates it for those packages. |

## The xcframework

`bindings/swift/build-xcframework.sh` builds a static library for macOS,
iOS and the iOS simulator, generates the Swift, assembles
`dist/TacentaFFI.xcframework`, and then makes it fit to download:

1. **Bitcode removed.** Under LTO, rustc embeds LLVM bitcode in every object
   of a static library, and it is most of the archive: about 80 MB of a slice
   before, 26 MB after, for the same linked app. Nothing reads it (Apple
   retired bitcode in Xcode 14). Each slice is unpacked, the `__LLVM`
   sections removed with the toolchain's `llvm-objcopy`, and the archive
   rebuilt.
2. **Symbols stripped** (`strip -S -x`): debug and local symbols go, the
   exported symbols an app links against stay.
3. **The bindgen kept out.** The `uniffi-bindgen` entrypoint used to be a
   binary of the FFI crate, and the Cargo feature it needs pulled the whole
   generator (clap, goblin, the UDL parser, the templates) into the library
   an app links, about a fifth of it. It is `crates/uniffi-bindgen` now.
4. **Zipped as SwiftPM wants a `binaryTarget`**, in a fixed order and with a
   fixed date, so the same built files give the same zip and checksum,
   with `swift package compute-checksum` written beside it as
   `TacentaFFI.xcframework.zip.checksum`, a `SHA256SUMS`, and, when the
   signing key is in the environment, `TacentaFFI.xcframework.zip.asc`.

Measured on 2026-09-05, after all three: a slice is 9.8 MB against 49 MB
before, the xcframework 28 MB against 140 MB, and its zip 10 MB. The project's CI builds all of this and keeps `dist/` as a
workflow artifact, so the zip and its checksum exist for every commit;
publishing them is the gated step below.

`bindings/swift/make-package.sh <version>` then writes the package an app
installs from a web address, in `dist/package`: a `Package.swift` that names
the zip's address and checksum, the Swift source and the notices. SwiftPM
refuses a download whose checksum differs. The address of the package's own
repository is one setting, `TACENTA_SWIFT_PACKAGE_URL`; the zip is a file of
that repository's release for the version. `Package.swift` in `bindings/swift`
stays as it is, for building from this repository.

## The `.aar`

`bindings/android/build-aar.sh` builds the four ABIs' shared libraries
(stripped by the profile), generates the Kotlin (which carries the one
hand-written source, the inbound Flow, from `bindings/android/sugar`), and
assembles `dist/tacenta.aar` with the licence and notices inside, then writes
`SHA256SUMS` and, with the key, `tacenta.aar.asc`. The CI `android-package`
job keeps `dist/` as a workflow artifact.

## Signing

`tooling/sign-artifacts.sh` writes a detached, ASCII-armoured GPG signature
beside each file it is given, from a key in the environment:

- `TACENTA_SIGNING_KEY`: the ASCII-armoured private key
  (`gpg --armor --export-secret-keys <id>`);
- `TACENTA_SIGNING_PASSPHRASE`: its passphrase.

Both are repository secrets the CI jobs pass through. Without them the
script says the artifacts are unsigned and exits 0, so a build without the
key still produces everything else; a publish step that requires signatures
checks for the `.asc` files. The public half belongs at
`tacenta.com/.well-known/tacenta-signing-key.asc` and on a keyserver
(`keys.openpgp.org`), which is what Maven Central checks against.

Creating the key, once, by a person, is a manual release step.

## Maven Central

`bindings/android/lib/build.gradle.kts` describes the package,
`com.tacenta:tacenta-android`, with Gradle's own `maven-publish` and `signing`
plugins. `./gradlew :lib:publishReleasePublicationToFolderRepository` writes it
to `lib/build/maven`, a folder on this computer: the `.aar`, the sources, a
documentation jar and the POM, signed when the key above is in the
environment. The `.aar` carries the rules an app's shrinker (R8) needs
(`consumer-rules.pro`), so an app adds none.

## Tried from outside

`tooling/outside/` has one script for each package. Each makes a new project
in an empty folder, uses the package as a developer would, and runs or
inspects the result. The project's CI runs all four.

| Script | What it does | What it does not show |
|---|---|---|
| `npm.sh` | installs the tarball, type-checks the README's example, runs a program | a sign-in |
| `android.sh` | builds a release app shrunk by R8, checks that every native call kept its name | the app running on a phone |
| `swift.sh` | installs by address and version, checks the checksum, runs a program | the download itself, or an iPhone |
| `rust.sh` | builds and starts `examples/chat.rs` from a git address | a sign-in |

## Uploading

`tooling/publish-package.sh npm|android|swift <version>` builds one package,
tries it from outside and stops. With `--upload` it uploads it too. A person
starts it; no workflow does, and the server's deploy does not touch it. It
refuses a version that is not the tree's and a nightly compiler, and before an
upload also a tree that is not clean and at the tag. Its first lines say what
each upload needs. The Rust crate is used from the git repository, and is not
uploaded.

Uploaded so far: `@tacenta/sdk` 2.0.0 on npm and
`com.tacenta:tacenta-android` 2.0.0 on Maven Central (29 December 2026). The
Swift package 2.0.0 is at `Natuvea/tacenta-swift`, the same day.
