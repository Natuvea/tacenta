//! `tacenta init <language> [directory]`: scaffold the language's quickstart
//! with the developer's API key beside it (decision 0090). The sample is the
//! one the site's language page shows and the repository tests, so what a
//! developer runs first is what the documentation promised.
//!
//! Every scaffold depends on the SDK built from a checkout, the way the site
//! describes, and says so in its README. It says nothing of packages: they are
//! uploaded after the tag that ships this program.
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
    /// Read where files have modes; on Windows the folder's own access list
    /// decides who reads it.
    #[cfg_attr(not(unix), allow(dead_code))]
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

/// The README's paragraph on the example that keeps state, for a head that
/// has one: how to run it.
fn chat_paragraph(run: &str) -> String {
    format!(
        "\n`chat` is a small chat that does keep state: this computer lives in\n\
         `tacenta-data/<you>`, sealed under a key in its security chip: the TPM, opened\n\
         with a PIN (`TACENTA_PIN`, as many digits as it asks for), or on a Mac the Secure\n\
         Enclave, used with your finger on Touch ID. It keeps the messages it has had by id.\n\
         Run it again and it is the same computer, with no new scan. On a computer whose\n\
         chip can't hold the key (a Mac without Touch ID, say) it keeps nothing.\n\
         Give your name, then a friend you checked on the phone:\n\n\
         ```bash\n{run}\n```\n"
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
             It uses the SDK built from a checkout of the `tacenta` repository, as\n\
             https://tacenta.com/sdk/{language}/ describes:\n\n\
             ```bash\n{build}\n```\n\n\
             Then, from this directory (the first line puts the key in the environment):\n\n\
             ```bash\n{run}\n```\n\n\
             Your account is your phone's: make it first, in a Tacenta app built with this\n\
             same API key. There, save your 13 secret words (Me, then Back up your\n\
             account), since you can add a computer only after that, and check a friend.\n\
             The sample signs this computer in for your phone to add: it\n\
             shows a code (drawn by `tacenta qr`), your phone scans it (Me, then\n\
             Computer, then Add a computer), and you type the six numbers it shows on\n\
             the phone. It then sends one encrypted message to that friend and prints\n\
             their reply. It keeps no state, so each run is a new computer that takes\n\
             the last one's place: a real app keeps state (see the reference). Set\n\
             TACENTA_SERVER to try it against a server of your own. The generated reference for\n\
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
// from the repository first (see README.md), then `npm start -- <your name>`.
//
// Your account is your phone's, made in the Tacenta app. This program signs
// in as your phone's computer: it shows a code, your phone scans it (Me,
// then Computer, then Add a computer), and you type the six numbers shown
// here on the phone. Then it writes to a friend you checked on the phone.
import { spawnSync } from "node:child_process";
import { Tenant } from "@tacenta/sdk";

const apiKey = process.env.TACENTA_API_KEY;
const password = process.env.TACENTA_PASSWORD;
const name = process.argv[2];
if (!apiKey || !password || !name) throw new Error("set TACENTA_API_KEY and TACENTA_PASSWORD, and give your name (see README.md)");
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

const tenant = await Tenant.connect(apiKey, process.env.TACENTA_SERVER);
const signIn = await tenant.signInComputer(name, password);
let client = signIn.client;
if (!client) {
  const { link } = signIn;
  console.log("On your phone: Me, then Computer, then Add a computer. Scan this:");
  // `tacenta qr` draws the code; without it, the code is printed as text.
  if (spawnSync("tacenta", ["qr", link.code], { stdio: "inherit" }).status !== 0) console.log(link.code);
  let shown = false;
  while (!client) {
    const numbers = shown ? null : await link.numbers();
    if (numbers) {
      console.log(`Type ${numbers} on your phone.`);
      shown = true;
    }
    client = await link.finish();
    if (!client) await pause(1000);
  }
}

// Read from the start, before writing: the friends the phone checked arrive
// only while messages are read. The friend's first answer ends the loop.
let friend;
const reading = (async () => {
  for await (const item of client.messages()) {
    if (item.kind !== "message" || item.message.from !== friend || item.message.content.kind !== "text") continue;
    console.log(`${friend}: ${item.message.content.text}`);
    break;
  }
})();
for (let i = 0; i < 30 && !friend; i++) {
  friend = (await client.contacts().list()).find((f) => !f.held)?.user;
  if (!friend) await pause(1000);
}
if (friend) {
  // On a network that went silent a send gets no answer: it has ten seconds.
  const late = new Promise((r) => setTimeout(r, 10_000).unref());
  const sent = await Promise.race([client.send(friend, "hello from node"), late]);
  if (!sent) throw new Error(`the server did not answer, so ${friend} may not get your message: run this again`);
  console.log(`sent an encrypted message to ${friend}; waiting for a reply`);
  await reading;
} else {
  console.log("Add a friend in the phone app first, then run this again.");
}
await client.shutdown();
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
            "set -a; . ./tacenta.env; set +a\nread -rs TACENTA_PASSWORD && export TACENTA_PASSWORD\nnpm install\nnpm start -- alice",
            chat_paragraph("npm run chat -- alice bob \"hello\"\nnpm run chat -- alice bob"),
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
// first (see README.md), then `swift run tacenta-app <your name>`.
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
            r#"// Your account is your phone's, made in the Tacenta app. This program
// signs in as your phone's computer: it shows a code, your phone scans it
// (Me, then Computer, then Add a computer), and you type the six numbers
// shown here on the phone. Then it writes to a friend you checked on the
// phone.
import Foundation
import Tacenta

let env = ProcessInfo.processInfo.environment
guard let apiKey = env["TACENTA_API_KEY"], let password = env["TACENTA_PASSWORD"],
      CommandLine.arguments.count == 2 else {
    print("set TACENTA_API_KEY and TACENTA_PASSWORD, and give your name (see README.md)")
    exit(1)
}
let name = CommandLine.arguments[1]

/// `tacenta qr` draws the code; without it, the code is printed as text.
func show(_ code: String) {
    let qr = Process()
    qr.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    qr.arguments = ["tacenta", "qr", code]
    if (try? qr.run()) != nil { qr.waitUntilExit() }
    if qr.terminationStatus != 0 { print(code) }
}

do {
    let tenant = try await Tenant.connect(apiKey: apiKey, server: env["TACENTA_SERVER"] ?? "tacenta.com")
    let client: Client
    switch try await tenant.signInComputer(username: name, password: password, keep: nil) {
    case let .ready(c):
        client = c
    case let .link(link):
        print("On your phone: Me, then Computer, then Add a computer. Scan this:")
        show(link.code())
        var shown = false
        while true {
            if !shown, let numbers = try await link.numbers() {
                print("Type \(numbers) on your phone.")
                shown = true
            }
            if let c = try await link.finish() { client = c; break }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }

    // The phone sends the friends it checked, as messages: they are taken in
    // only while messages are read, so start reading now.
    let (replies, reply) = AsyncStream<(String, String)>.makeStream()
    Task {
        do {
            for try await item in client.messages() {
                if case let .message(from, .text(text), _) = item { reply.yield((from, text)) }
            }
        } catch {
            // No reply can come any more, so do not wait for one.
            print("could not read messages: \(error)")
            exit(1)
        }
    }
    var friends: [Checked] = []
    for _ in 0..<30 where friends.isEmpty {
        friends = try await client.contacts().list().filter { !$0.held }
        if friends.isEmpty { try await Task.sleep(nanoseconds: 1_000_000_000) }
    }
    if let friend = friends.first?.user {
        _ = try await client.send(to: friend, content: .text(text: "hello from swift"))
        print("sent an encrypted message to \(friend); waiting for a reply")
        for await (from, text) in replies where from == friend {
            print("\(friend): \(text)")
            break
        }
    } else {
        print("Add a friend in the phone app first, then run this again.")
    }
    await client.shutdown()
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
            "set -a; . ./tacenta.env; set +a\nread -rs TACENTA_PASSWORD && export TACENTA_PASSWORD\nswift run tacenta-app alice",
        ),
    ]
}

fn kotlin() -> Vec<File> {
    vec![
        file(
            "src/main/kotlin/Main.kt",
            r#"// The Tacenta Kotlin head, from the JVM: the same Kotlin the Android .aar
// carries, bound to the library built for this machine (see README.md).
//
// Your account is your phone's, made in the Tacenta app. This program signs
// in as your phone's computer: it shows a code, your phone scans it (Me,
// then Computer, then Add a computer), and you type the six numbers shown
// here on the phone. Then it writes to a friend you checked on the phone.
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ComputerSignIn
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.asFlow

/** `tacenta qr` draws the code; without it, the code is printed as text. */
fun show(code: String) {
    val drawn = runCatching { ProcessBuilder("tacenta", "qr", code).inheritIO().start().waitFor() == 0 }
    if (drawn.getOrDefault(false) != true) println(code)
}

fun main(args: Array<String>) = runBlocking {
    val apiKey = System.getenv("TACENTA_API_KEY")
    val password = System.getenv("TACENTA_PASSWORD")
    val name = args.singleOrNull()
    if (apiKey == null || password == null || name == null) {
        error("set TACENTA_API_KEY and TACENTA_PASSWORD, and give your name (see README.md)")
    }

    val tenant = Tenant.connect(apiKey, System.getenv("TACENTA_SERVER") ?: "tacenta.com")
    val client: Client = when (val signIn = tenant.signInComputer(name, password, null)) {
        is ComputerSignIn.Ready -> signIn.client
        is ComputerSignIn.Link -> {
            println("On your phone: Me, then Computer, then Add a computer. Scan this:")
            show(signIn.link.code())
            var shown = false
            var added: Client? = null
            while (added == null) {
                if (!shown) signIn.link.numbers()?.let { println("Type $it on your phone."); shown = true }
                added = signIn.link.finish()
                if (added == null) delay(1000)
            }
            added
        }
    }

    // The phone sends the friends it checked, as messages: they are taken in
    // only while messages are read, so start reading now.
    val replies = Channel<Incoming.Message>(Channel.UNLIMITED)
    val reader = launch { client.messages().asFlow().collect { if (it is Incoming.Message) replies.send(it) } }
    var friends = emptyList<String>()
    for (i in 0 until 30) {
        friends = client.contacts().list().filter { !it.held }.map { it.user }
        if (friends.isNotEmpty()) break
        delay(1000)
    }
    val friend = friends.firstOrNull()
    if (friend == null) {
        println("Add a friend in the phone app first, then run this again.")
    } else {
        client.send(friend, Content.Text("hello from kotlin"))
        println("sent an encrypted message to $friend; waiting for a reply")
        val reply = replies.receiveAsFlow().first { it.from == friend && it.content is Content.Text }
        println("$friend: ${(reply.content as Content.Text).text}")
    }
    reader.cancel()
    client.shutdown()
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
    standardInput = System.`in`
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
            "set -a; . ./tacenta.env; set +a\nread -rs TACENTA_PASSWORD && export TACENTA_PASSWORD\ngradle run --args=alice",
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

# The Tacenta Rust head, from a checkout beside this directory (see README.md).
# Copy its Cargo.lock here before the first build, so every dependency is the
# version the repository is tested with, not the newest one published since.
[dependencies]
tacenta-client = { path = "../tacenta/crates/tacenta-client" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time", "sync"] }

# The protocol code is meant to run with these checks. Cargo takes this
# setting from your project, not from ours.
[profile.release]
overflow-checks = true

# Without optimisation, one call into the ML-KEM code takes up to 600 KB of
# stack on Intel, and Windows gives a program's first thread 1 MB.
[profile.dev.package.libcrux-ml-kem]
opt-level = 1
"#
            .to_owned(),
        ),
        file(
            "src/main.rs",
            r#"//! Your account is your phone's, made in the Tacenta app. This program
//! signs in as your phone's computer: it shows a code, your phone scans it
//! (Me, then Computer, then Add a computer), and you type the six numbers
//! shown here on the phone. Then it writes to a friend you checked on the
//! phone.

use std::time::Duration;

use tacenta_client::{ComputerSignIn, Content, Incoming, Tenant};

#[tokio::main]
async fn main() -> Result<(), tacenta_client::Error> {
    let (Ok(api_key), Ok(password), Some(name)) = (
        std::env::var("TACENTA_API_KEY"),
        std::env::var("TACENTA_PASSWORD"),
        std::env::args().nth(1),
    ) else {
        eprintln!("set TACENTA_API_KEY and TACENTA_PASSWORD, and give your name (see README.md)");
        std::process::exit(1);
    };
    let server = std::env::var("TACENTA_SERVER").unwrap_or_else(|_| "tacenta.com".into());

    let tenant = Tenant::connect_to(&api_key, &server).await?;
    let client = match tenant.sign_in_computer(&name, &password, None).await? {
        ComputerSignIn::Ready(client) => client,
        ComputerSignIn::Link(link) => {
            println!("On your phone: Me, then Computer, then Add a computer. Scan this:");
            // `tacenta qr` draws the code; without it, the code is printed as text.
            let drawn = std::process::Command::new("tacenta").args(["qr", &link.code()]).status();
            if !drawn.is_ok_and(|s| s.success()) {
                println!("{}", link.code());
            }
            let mut shown = false;
            loop {
                if !shown && let Some(numbers) = link.numbers().await? {
                    println!("Type {numbers} on your phone.");
                    shown = true;
                }
                if let Some(client) = link.finish().await? {
                    break client;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };

    // The phone sends the friends it checked, as messages: they are taken in
    // only while messages are read, so start reading now.
    let (reply, mut replies) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn({
        let client = client.clone();
        async move {
            let mut messages = client.messages();
            while let Some(item) = messages.next().await {
                match item {
                    Ok(Incoming::Message(m)) => {
                        if let Content::Text(text) = m.content {
                            let _ = reply.send((m.from, text));
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        // No reply can come any more, so do not wait for one.
                        eprintln!("could not read messages: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
    });
    let mut friends = Vec::new();
    for _ in 0..30 {
        friends = client.contacts().list().await?;
        friends.retain(|f| !f.held);
        if !friends.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    match friends.first() {
        None => println!("Add a friend in the phone app first, then run this again."),
        Some(friend) => {
            client.send(&friend.user, "hello from rust").await?;
            println!("sent an encrypted message to {}; waiting for a reply", friend.user);
            while let Some((from, text)) = replies.recv().await {
                if from == friend.user {
                    println!("{from}: {text}");
                    break;
                }
            }
        }
    }
    client.shutdown().await;
    Ok(())
}
"#
            .to_owned(),
        ),
        readme(
            "rust",
            "git clone https://github.com/Natuvea/tacenta ../tacenta\n# The versions the repository is tested with:\ncp ../tacenta/Cargo.lock .",
            "set -a; . ./tacenta.env; set +a\nread -rs TACENTA_PASSWORD && export TACENTA_PASSWORD\ncargo run -- alice",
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
