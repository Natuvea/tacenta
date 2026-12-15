//! `tacenta init <language> [directory]`: scaffold the language's quickstart
//! with the developer's API key beside it (decision 0090). The sample is the
//! one the site's language page shows and the repository tests, so what a
//! developer runs first is what the documentation promised.
//!
//! There is no registry package to install yet (decision 0090), so every scaffold depends on the SDK built from a
//! checkout, the way the site describes, and says so in its README.
//!
//! The key is never in source. It goes in `tacenta.env`, written owner-only
//! and listed in a `.gitignore`, and the sample reads `TACENTA_API_KEY` from
//! the environment at run time. The sample signs up two users with a fresh
//! suffix each run, so running it again works.

use std::path::{Path, PathBuf};

/// The heads a scaffold exists for, spelt as the site's `/sdk/<language>`.
pub const LANGUAGES: [&str; 4] = ["typescript", "swift", "kotlin", "rust"];

/// One file of a scaffold: its path under the directory, its contents, and
/// whether it holds the key (written owner-only).
pub struct File {
    pub path: &'static str,
    pub contents: String,
    pub secret: bool,
}

/// The file the key goes in.
pub const KEY_FILE: &str = "tacenta.env";

/// The scaffold for `language` with `api_key` in place, or `None` for a
/// language this command does not know. `checkout` is where the README
/// tells the developer to build the SDK from.
pub fn scaffold(language: &str, api_key: &str) -> Option<Vec<File>> {
    let mut files = match language {
        "typescript" => typescript(),
        "swift" => swift(),
        "kotlin" => kotlin(),
        "rust" => rust(),
        _ => return None,
    };
    files.push(File {
        path: KEY_FILE,
        contents: format!("TACENTA_API_KEY={api_key}\n"),
        secret: true,
    });
    // The key, and where the example that keeps state keeps each device.
    files.push(file(".gitignore", format!("{KEY_FILE}\ntacenta-data/\n")));
    Some(files)
}

/// Write `files` under `dir`, which must not already hold any of them.
pub fn write(dir: &Path, files: &[File]) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        let path = dir.join(file.path);
        if path.exists() {
            return Err(format!(
                "{} already exists; choose another directory or move it aside",
                path.display()
            ));
        }
    }
    for file in files {
        let path = dir.join(file.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        write_file(&path, file).map_err(|e| format!("could not write {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

/// Write one file; a secret one is created owner-only, never readable by
/// others even for a moment.
fn write_file(path: &Path, file: &File) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if file.secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    use std::io::Write as _;
    options.open(path)?.write_all(file.contents.as_bytes())
}

fn file(path: &'static str, contents: String) -> File {
    File {
        path,
        contents,
        secret: false,
    }
}

/// The example that keeps state, where a head has one: the same file its
/// test suite runs against a local server, so the scaffold cannot drift
/// from what is tested.
const CHAT_TYPESCRIPT: &str = include_str!("../../../sdk/typescript/examples/chat.mjs");
const CHAT_RUST: &str = include_str!("../../tacenta-client/examples/chat.rs");

/// The README's paragraph on the example that keeps state, for a head that
/// has one: how to run it.
fn chat_paragraph(run: &str) -> String {
    format!(
        "\n`chat` is a small chat that does keep state: each user's device lives in\n\
         `tacenta-data/<user>`, sealed under a key in your keychain, with the messages\n\
         it has kept by id. Run it again and it is the same device. Set a password\n\
         too, then start with the person you will write to:\n\n\
         ```bash\nexport TACENTA_PASSWORD='a long password'\n{run}\n```\n"
    )
}

fn readme(language: &str, build: &str, run: &str) -> File {
    readme_with(language, build, run, String::new())
}

fn readme_with(language: &str, build: &str, run: &str, chat: String) -> File {
    file(
        "README.md",
        format!(
            "# A Tacenta {language} app\n\n\
             Scaffolded by `tacenta init {language}`. Your tenant's API key is in\n\
             `tacenta.env`, readable only by you and listed in `.gitignore`; the sample\n\
             reads it from the environment. The key is a secret: keep it out of your\n\
             app's source and out of version control.\n\n\
             The SDK is not on a package registry yet, so it is built from a checkout of\n\
             the `tacenta` repository, as https://tacenta.com/sdk/{language}/ describes:\n\n\
             ```bash\n{build}\n```\n\n\
             Then, from this directory (the first line puts the key in the environment):\n\n\
             ```bash\n{run}\n```\n\n\
             The sample signs two new users up in your tenant (named afresh each run, so\n\
             it runs again), sends one message between them, and prints it decrypted on\n\
             the receiving side. It keeps no state, so each run is a new device: a real\n\
             app keeps state (see the reference). The generated reference for\n\
             this head is at https://tacenta.com/dl/reference/{language}/ and the whole\n\
             surface, head by head, at https://tacenta.com/dl/sdk/SURFACE.md.\n{chat}",
        ),
    )
}

fn typescript() -> Vec<File> {
    vec![
        file(
            "index.mjs",
            r#"// The Tacenta TypeScript head, from Node. `npm install` the package built
// from the repository first (see README.md), then `node index.mjs`.
import { randomUUID } from "node:crypto";
import { Tenant } from "@tacenta/sdk";

const apiKey = process.env.TACENTA_API_KEY;
if (!apiKey) throw new Error("set TACENTA_API_KEY (see README.md)");
const password = "correct-horse-battery-staple";
const run = randomUUID().slice(0, 8);
const [aliceName, bobName] = [`alice-${run}`, `bob-${run}`];

const tenant = await Tenant.connect(apiKey);
await tenant.signUp(aliceName, password);
await tenant.signUp(bobName, password);

const alice = await tenant.signIn(aliceName, password);
const bob = await tenant.signIn(bobName, password);

const toBob = await alice.find(bobName);
if (toBob) await alice.send(toBob, "hello from node");

for await (const item of bob.messages()) {
  if (item.kind === "message") console.log(item.message.from, item.message.content);
  break;
}
await alice.shutdown();
await bob.shutdown();
"#
            .to_owned(),
        ),
        file(
            "package.json",
            r#"{
  "name": "tacenta-app",
  "private": true,
  "type": "module",
  "scripts": {
    "start": "node index.mjs",
    "chat": "node chat.mjs"
  },
  "dependencies": {
    "@tacenta/sdk": "file:../tacenta/sdk/typescript"
  }
}
"#
            .to_owned(),
        ),
        file("chat.mjs", CHAT_TYPESCRIPT.to_owned()),
        readme_with(
            "typescript",
            "git clone https://github.com/Natuvea/tacenta ../tacenta\ncd ../tacenta/sdk/typescript && npm install && npm run build:wasm && npm run build",
            "set -a; . ./tacenta.env; set +a\nnpm install\nnpm start",
            chat_paragraph(
                "npm run chat -- bob alice\nnpm run chat -- alice bob \"hello\"\nnpm run chat -- bob alice",
            ),
        ),
    ]
}

fn swift() -> Vec<File> {
    vec![
        file(
            "Package.swift",
            r#"// swift-tools-version:5.9
import PackageDescription

// The Tacenta Swift head as a local package: build it from the repository
// first (see README.md), then `swift run`.
let package = Package(
    name: "tacenta-app",
    platforms: [.macOS(.v12)],
    dependencies: [.package(path: "../tacenta/bindings/swift")],
    targets: [
        .executableTarget(
            name: "tacenta-app",
            dependencies: [.product(name: "Tacenta", package: "swift")],
            path: "Sources"
        ),
    ]
)
"#
            .to_owned(),
        ),
        file(
            "Sources/main.swift",
            r#"import Foundation
import Tacenta

guard let apiKey = ProcessInfo.processInfo.environment["TACENTA_API_KEY"] else {
    print("set TACENTA_API_KEY (see README.md)")
    exit(1)
}
let password = "correct-horse-battery-staple"
let run = UUID().uuidString.prefix(8).lowercased()
let aliceName = "alice-\(run)", bobName = "bob-\(run)"

do {
    let tenant = try await Tenant.connect(apiKey: apiKey)
    try await tenant.signUp(username: aliceName, password: password)
    try await tenant.signUp(username: bobName, password: password)

    let alice = try await tenant.signIn(username: aliceName, password: password)
    let bob = try await tenant.signIn(username: bobName, password: password)

    if let toBob = try await alice.find(username: bobName) {
        _ = try await alice.send(to: toBob, content: .text(text: "hello from swift"))
    }

    for try await item in bob.messages() {
        if case let .message(from, .text(text), _) = item {
            print(from.user, text)
        }
        break
    }
} catch {
    print("error: \(error)")
    exit(1)
}
"#
            .to_owned(),
        ),
        readme(
            "swift",
            "git clone https://github.com/Natuvea/tacenta ../tacenta\n(cd ../tacenta && bindings/swift/build-xcframework.sh)",
            "set -a; . ./tacenta.env; set +a\nswift run",
        ),
    ]
}

fn kotlin() -> Vec<File> {
    vec![
        file(
            "src/main/kotlin/Main.kt",
            r#"// The Tacenta Kotlin head, from the JVM: the same Kotlin the Android .aar
// carries, bound to the library built for this machine (see README.md).
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.asFlow

fun main() = runBlocking {
    val apiKey = System.getenv("TACENTA_API_KEY")
        ?: error("set TACENTA_API_KEY (see README.md)")
    val password = "correct-horse-battery-staple"
    val run = java.util.UUID.randomUUID().toString().take(8)
    val aliceName = "alice-$run"
    val bobName = "bob-$run"

    val tenant = Tenant.connect(apiKey)
    tenant.signUp(aliceName, password)
    tenant.signUp(bobName, password)

    val alice = tenant.signIn(aliceName, password)
    val bob = tenant.signIn(bobName, password)

    alice.find(bobName)?.let { toBob ->
        alice.send(toBob, Content.Text("hello from kotlin"))
    }

    val item = bob.messages().asFlow().first()
    if (item is Incoming.Message) {
        println("${item.from.user} ${item.content}")
    }
}
"#
            .to_owned(),
        ),
        file(
            "build.gradle.kts",
            r#"// A JVM project against the Kotlin the repository generates and the FFI
// library built for this machine; an Android app takes the .aar instead
// (see README.md).
plugins {
    kotlin("jvm") version "2.0.20"
    application
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("net.java.dev.jna:jna:5.14.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")
}

val tacenta = rootDir.resolve("../tacenta")
sourceSets["main"].kotlin.srcDir(tacenta.resolve("target/kotlin"))
sourceSets["main"].kotlin.srcDir(tacenta.resolve("bindings/android/lib/src/main/kotlin"))

application {
    mainClass = "MainKt"
}

tasks.named<JavaExec>("run") {
    systemProperty("jna.library.path", tacenta.resolve("target/release").absolutePath)
}
"#
            .to_owned(),
        ),
        file(
            "settings.gradle.kts",
            "rootProject.name = \"tacenta-app\"\n".to_owned(),
        ),
        readme(
            "kotlin",
            "git clone https://github.com/Natuvea/tacenta ../tacenta\n(cd ../tacenta && bindings/android/generate-kotlin.sh release target/kotlin)\n# For an Android app, bindings/android/build-aar.sh produces the .aar instead.",
            "set -a; . ./tacenta.env; set +a\ngradle run",
        ),
    ]
}

fn rust() -> Vec<File> {
    vec![
        file(
            "Cargo.toml",
            r#"[package]
name = "tacenta-app"
version = "0.1.0"
edition = "2024"
default-run = "tacenta-app"

# The Tacenta Rust head, from a checkout beside this directory (see README.md).
# Copy its Cargo.lock here before the first build, so every dependency is the
# version the repository is tested with, not the newest one published since.
[dependencies]
tacenta-client = { path = "../tacenta/crates/tacenta-client" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time"] }
serde_json = "1"
"#
            .to_owned(),
        ),
        file(
            "src/main.rs",
            r#"use tacenta_client::{Incoming, Tenant};

#[tokio::main]
async fn main() -> Result<(), tacenta_client::Error> {
    let api_key = std::env::var("TACENTA_API_KEY").expect("set TACENTA_API_KEY (see README.md)");
    let password = "correct-horse-battery-staple";
    // A fresh suffix each run, so the sample runs again.
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .subsec_nanos();
    let (alice_name, bob_name) = (format!("alice-{run:08x}"), format!("bob-{run:08x}"));

    let tenant = Tenant::connect(&api_key).await?;
    tenant.sign_up(&alice_name, password).await?;
    tenant.sign_up(&bob_name, password).await?;

    let alice = tenant.sign_in(&alice_name, password, None).await?;
    let bob = tenant.sign_in(&bob_name, password, None).await?;

    if let Some(to_bob) = alice.find(&bob_name).await? {
        alice.send(&to_bob, "hello from rust").await?;
    }

    if let Some(item) = bob.messages().next().await {
        if let Incoming::Message(m) = item? {
            println!("{}: {:?}", m.from, m.content);
        }
    }
    Ok(())
}
"#
            .to_owned(),
        ),
        file("src/bin/chat.rs", CHAT_RUST.to_owned()),
        readme_with(
            "rust",
            "git clone https://github.com/Natuvea/tacenta ../tacenta\n# The versions the repository is tested with:\ncp ../tacenta/Cargo.lock .",
            "set -a; . ./tacenta.env; set +a\ncargo run",
            chat_paragraph(
                "cargo run --bin chat -- bob alice\ncargo run --bin chat -- alice bob \"hello\"\ncargo run --bin chat -- bob alice",
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_keeps_the_key_out_of_source() {
        for language in LANGUAGES {
            let files = scaffold(language, "tct_example_key").unwrap();
            assert!(files.iter().any(|f| f.path == "README.md"), "{language}");
            let with_key: Vec<_> = files
                .iter()
                .filter(|f| f.contents.contains("tct_example_key"))
                .collect();
            assert_eq!(
                with_key.len(),
                1,
                "{language}: the key goes in exactly one file"
            );
            assert_eq!(with_key[0].path, KEY_FILE, "{language}");
            assert!(with_key[0].secret, "{language}: written owner-only");
            assert!(
                files
                    .iter()
                    .any(|f| f.path == ".gitignore" && f.contents.lines().any(|l| l == KEY_FILE)),
                "{language}: the key file is ignored"
            );
            assert!(
                files
                    .iter()
                    .any(|f| f.contents.contains("TACENTA_API_KEY") && f.path != KEY_FILE),
                "{language}: the sample reads the key from the environment"
            );
            assert!(
                files.iter().all(|f| !f.contents.contains("your_api_key")),
                "{language}: no placeholder survives"
            );
        }
        assert!(scaffold("cobol", "tct_x").is_none());
    }

    #[test]
    fn the_rust_app_builds_with_the_repository_lockfile() {
        let files = scaffold("rust", "tct_example_key").unwrap();
        let readme = files.iter().find(|f| f.path == "README.md").unwrap();
        assert!(
            readme.contents.contains("cp ../tacenta/Cargo.lock ."),
            "the setup copies the tested lockfile"
        );
        // The lockfile is copied, not written: an app keeps its own once it
        // has one.
        assert!(files.iter().all(|f| f.path != "Cargo.lock"));
    }

    #[test]
    fn writing_refuses_to_clobber() {
        let dir = std::env::temp_dir().join(format!("tacenta-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files = scaffold("rust", "tct_example_key").unwrap();
        let written = write(&dir, &files).unwrap();
        assert_eq!(written.len(), files.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode =
                |p: &str| std::fs::metadata(dir.join(p)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(KEY_FILE), 0o600, "the key file is owner-only");
        }
        assert!(write(&dir, &files).unwrap_err().contains("already exists"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
