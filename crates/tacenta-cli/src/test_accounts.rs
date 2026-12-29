//! The round trip between two accounts with no phone: `tacenta try` and
//! `tacenta chat` as they were before every account became a phone's
//! (decision 0162, G6). Test builds only (`--features test-accounts`): the
//! conformance run's Rust head drives `try` against the deployed server, as
//! the SDK heads run their test builds. The published CLI is built without
//! it, so it never makes an account; its `try` and `chat` are in `phone.rs`.

use std::collections::VecDeque;
use std::io::Write as _;

use rand::{RngCore as _, TryRngCore as _};
use tacenta_client::{Engine as Client, TenantHandle as Tacenta};

use crate::{friendly, print_chat_next, print_journey, resolve_key, tenant};

const MESSAGE: &[u8] = b"hello from tacenta";

// --- try: the round trip -----------------------------------------------------

pub(crate) async fn try_cmd(explicit_key: Option<String>) -> Result<(), String> {
    let api_key = resolve_key(explicit_key)?;
    let tenant = tenant(&api_key).await?;

    print_journey(3);

    // Two fresh throwaway users each run, so re-running never collides with a
    // device already bound under trust-on-first-use.
    let sender = Cred::random("you");
    let responder = Cred::random("echo");

    eprintln!(
        "  signing up two users in your tenant: {} and {}...",
        sender.name, responder.name
    );
    let mut you = provision(&tenant, &sender).await?;
    let mut echo = provision(&tenant, &responder).await?;
    let (mut you_pending, mut echo_pending) = (VecDeque::new(), VecDeque::new());

    // The sender finds the responder in the tenant directory and sends. `find`
    // returns the responder's device address and primes the session.
    eprintln!(
        "  {} is sending an encrypted message to {}...",
        sender.name, responder.name
    );
    let target = you
        .find(&responder.name)
        .await
        .map_err(friendly)?
        .ok_or_else(|| format!("could not find {} in your tenant", responder.name))?;
    you.send(&target.address, MESSAGE).await.map_err(friendly)?;
    println!("  → {} sent \"{}\"", sender.name, text(MESSAGE));

    // The responder receives it and echoes it straight back on the same session.
    let incoming = wait_for_message(&mut echo, &mut echo_pending).await?;
    echo.send(&incoming.from, &incoming.plaintext)
        .await
        .map_err(friendly)?;
    println!("  ↔ {} received it and echoed it back", responder.name);

    // The sender reads the reply — decrypted locally.
    let reply = wait_for_message(&mut you, &mut you_pending).await?;
    println!(
        "  ← {} got \"{}\" back, decrypted on your device",
        sender.name,
        text(&reply.plaintext),
    );
    println!("\n  end to end: both users are yours, and the server only ever saw ciphertext.");
    // Lead with an action, not links: the round trip is the moment of most
    // intent, and `tacenta chat` lets you keep using it with your own words
    // before the harder step of writing app code.
    println!("\n  next:");
    println!("    chat with your own words   tacenta chat");
    println!("    build it into an app       https://tacenta.com/sdk/");
    println!("    what is proven             https://tacenta.com/assurance/");
    println!("    tell us what broke         https://tacenta.com/sdk/#feedback");
    Ok(())
}

// --- chat: interactive, the rung between `try` and an SDK integration --------

/// `tacenta chat` in two shapes:
///
/// - no `--as`: an echo chat that narrates each step (entered, encrypted, sent,
///   received, decrypted) so the encryption is *visible* — the teaching demo.
/// - `--as <name> [--to <name>]`: a real two-terminal chat between two of your
///   own users. One side names the other with `--to`; the other learns its peer
///   from the first message it receives.
///
/// Either way *you* type the messages, which is the "now what?" that `try`'s
/// canned round trip leaves unanswered.
pub(crate) async fn chat_cmd(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut as_name: Option<String> = None;
    let mut to_name: Option<String> = None;
    let mut key: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--as" => as_name = Some(args.next().ok_or("--as needs a name")?),
            "--to" => to_name = Some(args.next().ok_or("--to needs a name")?),
            other if !other.starts_with('-') && key.is_none() => key = Some(other.to_owned()),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    if to_name.is_some() && as_name.is_none() {
        return Err(
            "--to needs --as: name yourself first, e.g. `tacenta chat --as me --to them`".into(),
        );
    }
    let api_key = resolve_key(key)?;
    let tenant = tenant(&api_key).await?;

    match as_name {
        None => chat_echo(&tenant).await,
        Some(name) => chat_peer(&tenant, &name, to_name).await,
    }
}

/// The echo demo: type a line, watch it go through every step. Turn-based, so
/// the whole round trip can be narrated in order.
async fn chat_echo(tenant: &Tacenta) -> Result<(), String> {
    print_journey(4);
    let sender = Cred::random("you");
    let responder = Cred::random("echo");
    eprintln!(
        "  signing you in as {} and starting an echo bot ({}), both users in your tenant...",
        sender.name, responder.name
    );
    let mut you = provision(tenant, &sender).await?;
    let mut echo = provision(tenant, &responder).await?;
    let (mut you_pending, mut echo_pending) = (VecDeque::new(), VecDeque::new());
    let target = you
        .find(&responder.name)
        .await
        .map_err(friendly)?
        .ok_or_else(|| format!("could not find {} in your tenant", responder.name))?;

    eprintln!();
    eprintln!("  chatting with an echo bot. each line is shown at every step, so you");
    eprintln!("  can see the encryption happen. ctrl-d or /quit to leave.");
    eprintln!();

    let stdin = std::io::stdin();
    loop {
        print!("  > ");
        std::io::stdout()
            .flush()
            .map_err(|e| format!("could not write to stdout: {e}"))?;

        let mut line = String::new();
        let n = stdin
            .read_line(&mut line)
            .map_err(|e| format!("could not read input: {e}"))?;
        if n == 0 {
            eprintln!("\n  (end of input)");
            break; // ctrl-d
        }
        let msg = line.trim_end_matches(['\n', '\r']);
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "/quit" || trimmed == "/exit" {
            break;
        }

        // Each step, spelled out. It is honest: this is literally the pipeline.
        println!("    entered      {}", text(msg.as_bytes()));
        you.send(&target.address, msg.as_bytes())
            .await
            .map_err(friendly)?;
        println!("    encrypted →  sent as ciphertext (all the server sees)");

        match wait_for_message(&mut echo, &mut echo_pending).await {
            Ok(incoming) => {
                if let Err(e) = echo.send(&incoming.from, &incoming.plaintext).await {
                    eprintln!("  ! the echo bot could not reply: {}", friendly(e));
                    continue;
                }
            }
            Err(e) => {
                eprintln!("  ! the echo bot did not receive it: {e}");
                continue;
            }
        }

        match wait_for_message(&mut you, &mut you_pending).await {
            Ok(reply) => {
                println!("    received  ←  ciphertext came back");
                println!("    decrypted    {}", text(&reply.plaintext));
            }
            Err(e) => eprintln!("  ! no reply came back: {e}"),
        }
    }
    print_chat_next();
    Ok(())
}

/// A real two-terminal chat between two of your own users. `receive` blocks, so
/// stdin is read on a side thread and fed through a channel while the main loop
/// polls [`Engine::drain`](tacenta_client::Engine::drain) for incoming mail
/// between sends — that is how one process both listens and lets you type.
///
/// Terminal echo and incoming lines interleave without raw-mode terminal
/// control; a polished TUI is a later step. What matters here is that it is a
/// genuine session between two devices, not a puppeted one.
async fn chat_peer(tenant: &Tacenta, as_name: &str, to_name: Option<String>) -> Result<(), String> {
    print_journey(4);
    // A random suffix keeps names unique, so re-running never collides with a
    // device already bound under trust-on-first-use.
    let me_cred = Cred::random(as_name);
    eprintln!("  signing you in as {}...", me_cred.name);
    let mut me = provision(tenant, &me_cred).await?;

    // With `--to`, resolve the peer now and speak first. Without it, wait to
    // learn the peer from whoever messages us.
    let mut peer = None;
    if let Some(to) = &to_name {
        let contact = me.find(to).await.map_err(friendly)?.ok_or_else(|| {
            format!(
                "could not find '{to}' — is the other terminal running, and is that its exact name?"
            )
        })?;
        peer = Some(contact.address);
    }

    eprintln!();
    eprintln!(
        "  you are {}. messages are end-to-end encrypted; the server routes only",
        me_cred.name
    );
    eprintln!("  ciphertext. ctrl-d or /quit to leave.");
    if peer.is_none() {
        eprintln!();
        eprintln!("  open another terminal and run:");
        eprintln!("      tacenta chat --as <name> --to {}", me_cred.name);
    }
    eprintln!();

    // stdin blocks, so read it off-thread and hand lines to the loop.
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        loop {
            let mut line = String::new();
            match stdin.read_line(&mut line) {
                Ok(0) | Err(_) => break, // EOF or error drops tx, closing the channel
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });

    'chat: loop {
        // Send anything typed since the last tick.
        loop {
            match rx.try_recv() {
                Ok(line) => {
                    let msg = line.trim_end_matches(['\n', '\r']);
                    let trimmed = msg.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed == "/quit" || trimmed == "/exit" {
                        break 'chat;
                    }
                    match &peer {
                        Some(addr) => {
                            me.send(addr, msg.as_bytes()).await.map_err(friendly)?;
                            println!("    → sent (encrypted)");
                        }
                        None => {
                            eprintln!("  (no one connected yet — waiting for the other terminal)")
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break 'chat, // stdin closed
            }
        }

        // Check for incoming; learn the peer from the first message.
        for msg in me.drain().await.map_err(friendly)? {
            let who = msg.from.user.clone();
            println!("  ← {}: {}", who, text(&msg.plaintext));
            if peer.is_none() {
                eprintln!("  (connected to {who})");
                peer = Some(msg.from.clone());
            }
        }

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }

    print_chat_next();
    Ok(())
}

/// A throwaway account: a random username under `prefix` and a random password.
struct Cred {
    name: String,
    password: String,
}

impl Cred {
    fn random(prefix: &str) -> Cred {
        let mut seed = [0u8; 4];
        rand::rngs::OsRng.unwrap_err().fill_bytes(&mut seed);
        let name = format!("{prefix}-{:08x}", u32::from_le_bytes(seed));
        let mut p = [0u8; 16];
        rand::rngs::OsRng.unwrap_err().fill_bytes(&mut p);
        let password = p.iter().map(|b| format!("{b:02x}")).collect();
        Cred { name, password }
    }
}

/// Sign up a throwaway user in the tenant and sign in, returning a connected
/// client. Where the services are is the tenant handle's business.
async fn provision(tenant: &Tacenta, cred: &Cred) -> Result<Client, String> {
    tenant
        .sign_up(&cred.name, &cred.password)
        .await
        .map_err(friendly)?;
    tenant
        .sign_in(&cred.name, &cred.password)
        .await
        .map_err(friendly)
}

/// The next message for `client`, waiting up to 15 s. A delivery can carry
/// more than one message; the rest wait in `pending` for the next call rather
/// than being dropped. (A late message can therefore show up under a later
/// line of the chat, which is better than losing it.)
///
/// `receive` blocks until mail arrives, so bound it with a timeout — otherwise a
/// message that never comes would hang the command forever.
async fn wait_for_message(
    client: &mut Client,
    pending: &mut VecDeque<tacenta_client::Received>,
) -> Result<tacenta_client::Received, String> {
    if let Some(message) = pending.pop_front() {
        return Ok(message);
    }
    let wait = std::time::Duration::from_secs(15);
    match tokio::time::timeout(wait, client.receive()).await {
        Ok(Ok(batch)) => {
            pending.extend(batch);
            pending
                .pop_front()
                .ok_or_else(|| "the delivery was empty".to_owned())
        }
        Ok(Err(e)) => Err(friendly(e)),
        Err(_) => Err("no message arrived within 15s".into()),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
