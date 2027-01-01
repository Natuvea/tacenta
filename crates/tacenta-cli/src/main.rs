//! The `tacenta` CLI.
//!
//! ```text
//!   tacenta try [<api-key>] [--to <friend>]   sign this terminal in as your phone's computer, then chat
//!   tacenta chat [<api-key>] [--to <friend>]  the same, from the "chat" step of the guide
//!   tacenta context create <name>        save an API key and make it active
//!   tacenta context list|use|active|delete
//!   tacenta keys create [--label <text>] mint a tenant API key
//!   tacenta keys list|revoke <prefix>
//!   tacenta init <language> [dir]        scaffold an app with the key in place
//!   tacenta qr [<code>]                  draw an app's code for a phone to scan
//! ```
//!
//! Every account is a phone's (decision 0162, G6), so `try` and `chat` never
//! make one: you make your account in the phone app, and this terminal signs
//! in as its computer. It shows a code for the phone to scan and six numbers
//! to type on it, then chats with a friend the phone has checked (`phone.rs`).
//! On a computer whose security chip can hold the key, it stays signed in,
//! opened with a PIN (Linux and Windows, the TPM) or a finger (a Mac with
//! Touch ID) (`keep.rs`); `--fresh` forgets that.
//! A test build (`--features test-accounts`) keeps the old round trip
//! between two accounts with no phone, for the conformance run only.
//!
//! `try` and `chat` resolve the tenant API key from, in order: the inline argument, the
//! `TACENTA_API_KEY` environment variable, then the active context saved with
//! `tacenta context create`.
//!
//! `keys` manages the tenant's actual API keys through the gateway (decision
//! record 0048) — a different, tenant-admin credential from the API key
//! `context`/`try` use, so it prompts for the tenant's email and password
//! fresh each time rather than reading a saved context; there is no tenant
//! session yet for the gateway to hold instead.
//!
//! Environment (one or the other, never both):
//! - `TACENTA_HOST` — the server host (default `tacenta.com`). `try` and `chat`
//!   fetch `https://{host}/.well-known/tacenta`, the service document that says
//!   where the four TCP services are (decision 0090), so no port is
//!   known here; `keys` reaches the gateway at `https://` that same host.
//! - `TACENTA_GATEWAY_URL` — the gateway's full base URL instead, for pointing
//!   every command at a locally-run gateway (e.g. `http://127.0.0.1:4780`):
//!   `keys` posts there, and `try`/`chat` fetch the service document from
//!   there. A gateway run with no `GATEWAY_SERVICE_HOST` publishes a loopback
//!   document, so `cargo run -p tacenta-server` and `cargo run -p
//!   tacenta-gateway` are the whole local setup for `try` and `chat` (with
//!   `TACENTA_TENANT_SIGNUP=open` on the server, to make a tenant). `keys`
//!   needs both built with the `postgres` feature, on one database.
//!
//! `TACENTA_TRANSPORT=websocket` makes `try` and `chat` reach the services
//! over the document's WebSocket carriage (`/v1/ws/...` on the gateway)
//! instead of their TCP ports: the path a browser takes, checked from here.
//!
//! The service document is cached (`~/.cache/tacenta/service.toml`) for the
//! five minutes the gateway says it may be, so a second `try` within that
//! time does not fetch it again.

mod cache;
mod config;
mod gateway;
mod init;
mod keep;
#[cfg(not(feature = "test-accounts"))]
mod phone;
mod qr;
#[cfg(feature = "test-accounts")]
mod test_accounts;
// The test build has no phone journey, so draws no codes.

use std::io::Write as _;

use tacenta_client::{ClientTls, TenantHandle as Tacenta};

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("\n  error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        #[cfg(not(feature = "test-accounts"))]
        Some("try") => phone::link_cmd(args, 3).await,
        #[cfg(not(feature = "test-accounts"))]
        Some("chat") => phone::link_cmd(args, 4).await,
        #[cfg(feature = "test-accounts")]
        Some("try") => test_accounts::try_cmd(args.next()).await,
        #[cfg(feature = "test-accounts")]
        Some("chat") => test_accounts::chat_cmd(args).await,
        Some("context") | Some("ctx") => context_cmd(args),
        Some("keys") => keys_cmd(args).await,
        Some("init") => init_cmd(args),
        Some("qr") => qr::qr_cmd(args),
        None | Some("help") | Some("-h") | Some("--help") => {
            print_help();
            Ok(())
        }
        Some(other) => Err(format!("unknown command '{other}'. run `tacenta help`")),
    }
}

/// The tenant handle: where the services are comes from the server's service
/// document (decision 0090), fetched from the same gateway base URL
/// `keys` uses, or taken from the cache while that is fresh. Only a document
/// the handle accepted is cached, so a refused one is fetched again next
/// time rather than refused again from the cache.
async fn tenant(api_key: &str) -> Result<Tacenta, String> {
    let tls = ClientTls::web_pki();
    let url = format!(
        "{}{}",
        gateway::resolve_base_url()?,
        tacenta_client::WELL_KNOWN_PATH
    );
    let tenant = match cache::load().filter(|c| c.is_fresh_for(&url)) {
        Some(cached) => Tacenta::from_discovered(api_key, &url, &cached.document, &tls)
            .await
            .map_err(friendly)?,
        None => {
            let doc = Tacenta::fetch_document(&url, &tls)
                .await
                .map_err(friendly)?;
            let tenant = Tacenta::from_discovered(api_key, &url, &doc, &tls)
                .await
                .map_err(friendly)?;
            // A cache; if it cannot be written, the next run fetches again.
            let _ = cache::save(&cache::CachedService {
                url,
                fetched_at: cache::CachedService::now(),
                document: doc,
            });
            tenant
        }
    };
    match std::env::var("TACENTA_TRANSPORT").as_deref() {
        Ok("websocket") => tenant.websocket().map_err(friendly),
        Ok("tcp") | Err(_) => Ok(tenant),
        Ok(other) => Err(format!(
            "TACENTA_TRANSPORT is {other:?}; it must be `tcp` or `websocket`"
        )),
    }
}

fn print_chat_next() {
    println!("\n  next:");
    println!("    build it into an app   https://tacenta.com/sdk/");
    println!("    what is proven         https://tacenta.com/assurance/");
    println!("    tell us what broke     https://tacenta.com/sdk/#feedback");
}

/// A one-line map of the getting-started path with the current step marked, so
/// the sense of place exists in the terminal too, not only on the website — the
/// terminal is where the "now what?" gulf actually is.
fn print_journey(here: usize) {
    let steps = ["get a key", "install", "try", "chat", "build"];
    let mapped: Vec<String> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if i + 1 == here {
                format!("[{s}]")
            } else {
                (*s).to_string()
            }
        })
        .collect();
    eprintln!("  step {here} of 5:  {}", mapped.join("  ·  "));
    eprintln!();
}

/// Resolve the tenant API key: inline argument, then `TACENTA_API_KEY`, then the
/// active context.
fn resolve_key(explicit: Option<String>) -> Result<String, String> {
    if let Some(k) = explicit {
        return validate_key(k);
    }
    if let Ok(k) = std::env::var("TACENTA_API_KEY")
        && !k.is_empty()
    {
        return validate_key(k);
    }
    if let Some(ctx) = config::load().active() {
        return Ok(ctx.api_key.clone());
    }
    Err(
        "no API key. pass it inline (`tacenta try <api-key>`), set TACENTA_API_KEY, \
         or save one with `tacenta context create <name>`"
            .into(),
    )
}

fn validate_key(k: String) -> Result<String, String> {
    if k.starts_with("tct_") {
        Ok(k)
    } else {
        Err("that does not look like an API key (it starts with tct_)".into())
    }
}

// --- context: the credential store -------------------------------------------

fn context_cmd(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    match args.next().as_deref() {
        Some("create") | Some("add") => ctx_create(args),
        Some("list") | Some("ls") => ctx_list(),
        Some("use") => ctx_use(args.next()),
        Some("active") | Some("current") => ctx_active(),
        Some("delete") | Some("rm") => ctx_delete(args.next()),
        _ => Err("usage: tacenta context <create|list|use|active|delete> [name]".into()),
    }
}

fn ctx_create(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut key: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--api-key" => key = Some(args.next().ok_or("--api-key needs a value")?),
            other if !other.starts_with('-') && name.is_none() => name = Some(other.to_owned()),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let name = name.ok_or("usage: tacenta context create <name> [--api-key <key>]")?;

    // No key inline: prompt without echoing it to the terminal.
    let key = match key {
        Some(k) => k,
        None => rpassword::prompt_password("  API key: ")
            .map_err(|e| format!("could not read the API key: {e}"))?,
    };
    let key = validate_key(key.trim().to_owned())?;

    let mut cfg = config::load();
    match cfg.contexts.iter_mut().find(|c| c.name == name) {
        Some(c) => c.api_key = key,
        None => cfg.contexts.push(config::Context {
            name: name.clone(),
            api_key: key,
        }),
    }
    cfg.active_context = Some(name.clone());
    config::save(&cfg)?;
    println!("  saved context '{name}' and set it active");
    println!("  run:  tacenta try");
    Ok(())
}

fn ctx_list() -> Result<(), String> {
    let cfg = config::load();
    if cfg.contexts.is_empty() {
        println!("  no contexts. create one with `tacenta context create <name>`");
        return Ok(());
    }
    let active = cfg.active_context.as_deref();
    for c in &cfg.contexts {
        let mark = if Some(c.name.as_str()) == active {
            "*"
        } else {
            " "
        };
        println!("  {mark} {}", c.name);
    }
    Ok(())
}

fn ctx_use(name: Option<String>) -> Result<(), String> {
    let name = name.ok_or("usage: tacenta context use <name>")?;
    let mut cfg = config::load();
    if cfg.get(&name).is_none() {
        return Err(format!("no context named '{name}'"));
    }
    cfg.active_context = Some(name.clone());
    config::save(&cfg)?;
    println!("  active context: {name}");
    Ok(())
}

fn ctx_active() -> Result<(), String> {
    match config::load().active() {
        Some(c) => println!("  {}", c.name),
        None => println!("  (none)"),
    }
    Ok(())
}

fn ctx_delete(name: Option<String>) -> Result<(), String> {
    let name = name.ok_or("usage: tacenta context delete <name>")?;
    let mut cfg = config::load();
    let before = cfg.contexts.len();
    cfg.contexts.retain(|c| c.name != name);
    if cfg.contexts.len() == before {
        return Err(format!("no context named '{name}'"));
    }
    if cfg.active_context.as_deref() == Some(name.as_str()) {
        cfg.active_context = None;
    }
    config::save(&cfg)?;
    println!("  deleted context '{name}'");
    Ok(())
}

// --- keys: tenant API-key management -----------------------------------------

async fn keys_cmd(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    match args.next().as_deref() {
        Some("create") => keys_create(args).await,
        Some("list") | Some("ls") => keys_list().await,
        Some("revoke") | Some("rm") => keys_revoke(args.next()).await,
        _ => Err("usage: tacenta keys <create|list|revoke> [args]".into()),
    }
}

async fn keys_create(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut label: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--label" => label = Some(args.next().ok_or("--label needs a value")?),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let email = prompt_email()?;
    let password = rpassword::prompt_password("  tenant password: ")
        .map_err(|e| format!("could not read the password: {e}"))?;

    let base = gateway::resolve_base_url()?;
    let created = gateway::create_key(&base, &email, &password, label.as_deref()).await?;
    println!("  key created: {}", created.key_prefix);
    println!(
        "  this API key is shown once. store it somewhere safe now:\n\n    {}\n",
        created.api_key
    );
    println!(
        "  use it with:  tacenta context create <name> --api-key {}",
        created.api_key
    );
    Ok(())
}

async fn keys_list() -> Result<(), String> {
    let email = prompt_email()?;
    let password = rpassword::prompt_password("  tenant password: ")
        .map_err(|e| format!("could not read the password: {e}"))?;

    let base = gateway::resolve_base_url()?;
    let listed = gateway::list_keys(&base, &email, &password).await?;
    if listed.keys.is_empty() {
        println!("  no keys");
        return Ok(());
    }
    for k in &listed.keys {
        let label = k.label.as_deref().unwrap_or("(no label)");
        println!("  {}  {}  created_at={}", k.prefix, label, k.created_at);
    }
    Ok(())
}

async fn keys_revoke(prefix: Option<String>) -> Result<(), String> {
    let prefix = prefix.ok_or("usage: tacenta keys revoke <prefix>")?;
    let email = prompt_email()?;
    let password = rpassword::prompt_password("  tenant password: ")
        .map_err(|e| format!("could not read the password: {e}"))?;

    let base = gateway::resolve_base_url()?;
    let revoked = gateway::revoke_key(&base, &email, &password, &prefix).await?;
    if revoked.revoked {
        println!("  revoked {prefix}");
    } else {
        println!("  no key with prefix {prefix}");
    }
    Ok(())
}

/// Prompt for the tenant email on stdin. Not a secret, so echoed normally —
/// only the password after it is hidden.
fn prompt_email() -> Result<String, String> {
    print!("  tenant email: ");
    std::io::stdout()
        .flush()
        .map_err(|e| format!("could not write to stdout: {e}"))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("could not read the email: {e}"))?;
    let email = line.trim().to_owned();
    if email.is_empty() {
        return Err("no email given".into());
    }
    Ok(email)
}

fn print_help() {
    eprintln!(
        "tacenta - end-to-end encrypted messaging\n\
         \n\
         usage:\n\
        \x20 tacenta try [<api-key>]          sign in as your phone's computer, chat\n\
        \x20 tacenta chat [<api-key>]         the same; --to <friend> picks who,\n\
        \x20                                  --fresh forgets this computer's sign-in\n\
        \x20 tacenta context create <name>    save an API key and make it active\n\
        \x20 tacenta context list             list saved contexts\n\
        \x20 tacenta context use <name>       switch the active context\n\
        \x20 tacenta context active           print the active context\n\
        \x20 tacenta context delete <name>    remove a context\n\
        \x20 tacenta keys create [--label]    mint a tenant API key\n\
        \x20 tacenta keys list                list the tenant's keys\n\
        \x20 tacenta keys revoke <prefix>     revoke a tenant key\n\
        \x20 tacenta init <language> [dir]    scaffold an app with your key in place\n\
        \x20 tacenta qr [<code>]             draw an app's code for a phone to scan\n\
         \n\
         Make your account in the Tacenta phone app first: `try` and `chat`\n\
         sign this terminal in as its computer, with a code your phone scans.\n\
         It stays signed in with a PIN (Linux and Windows, with a TPM chip)\n\
         or your finger (a Mac with Touch ID).\n\
         `try` and `init` take the key from the inline argument (`--api-key`\n\
         for init), then TACENTA_API_KEY, then the active context. `init`\n\
         knows typescript, swift, kotlin and rust. `keys` prompts for the tenant's email and\n\
         password, a different credential from the API key context/try use."
    );
}

// --- init: an app scaffolded with the key in place ---------------------------

/// `tacenta init <language> [directory] [--api-key <key>]`: the language's
/// quickstart, with the key already in the sample, the way the site's
/// language page shows it (decision 0090).
fn init_cmd(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut language: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut key: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--api-key" => key = Some(args.next().ok_or("--api-key needs a value")?),
            other if other.starts_with('-') => {
                return Err(format!("unexpected argument '{other}'"));
            }
            other if language.is_none() => language = Some(other.to_owned()),
            other if dir.is_none() => dir = Some(other.to_owned()),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    let usage = format!(
        "usage: tacenta init <{}> [directory] [--api-key <key>]",
        init::LANGUAGES.join("|")
    );
    let language = language.ok_or_else(|| usage.clone())?;
    let files = init::scaffold(&language, "")
        .ok_or_else(|| format!("no scaffold for '{language}'. {usage}"))?;
    drop(files);
    let api_key = resolve_key(key)?;
    let files = init::scaffold(&language, &api_key).expect("checked above");
    let dir = std::path::PathBuf::from(dir.unwrap_or_else(|| format!("tacenta-{language}")));
    let written = init::write(&dir, &files)?;

    print_journey(5);
    eprintln!("  scaffolded a {language} app in {}:", dir.display());
    for path in &written {
        eprintln!("    {}", path.display());
    }
    eprintln!();
    eprintln!(
        "  your API key is in {} (owner-only, git-ignored), not in the source.",
        init::KEY_FILE
    );
    eprintln!("  the README says how to build the SDK from a checkout and run the sample.");
    println!("\n  next:");
    println!(
        "    build and run it          see {}/README.md",
        dir.display()
    );
    println!("    the {language} page         https://tacenta.com/sdk/{language}/");
    println!("    tell us what broke        https://tacenta.com/sdk/#feedback");
    Ok(())
}

// --- helpers -----------------------------------------------------------------
fn friendly(e: tacenta_client::Error) -> String {
    match e.kind() {
        // The server's word alone clears nothing here: the person does.
        tacenta_client::ErrorKind::AccountDeleted => {
            "your account was deleted, and nobody can use its name again. To clear \
             what this terminal kept of it, run this again with --fresh"
                .to_owned()
        }
        _ => format!("{e}"),
    }
}
