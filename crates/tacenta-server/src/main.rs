//! `cargo run -p tacenta-server` — bind the directory service and the
//! relay server over one shared directory and serve until interrupted.
//!
//! Configuration is read from the environment, all optional:
//!
//! - `TACENTA_BIND` — bind address (default `127.0.0.1`)
//! - `TACENTA_DIRECTORY_PORT` — directory service port (default `4720`)
//! - `TACENTA_RELAY_PORT` — relay server port (default `4721`)
//! - `TACENTA_ACCOUNTS_PORT` — account service port (default `4722`)
//! - `TACENTA_PROVISIONING_PORT` — provisioning service port (default `4723`)
//! - `TACENTA_DATABASE_URL` — run accounts on this PostgreSQL (needs the
//!   `postgres` feature; default: none, in-memory snapshot store)
//! - `TACENTA_DATA_DIR` — persist state here across restarts (default: none,
//!   state is in memory only)
//! - `TACENTA_SNAPSHOT_SECS` — also snapshot on this interval, not only on
//!   shutdown (needs `TACENTA_DATA_DIR`; default: shutdown-only)
//! - `TACENTA_TENANT_SIGNUP` — `open` lets the account service create tenants,
//!   for local development only (default: refused, decision 0175)
//! - `TACENTA_ACCOUNT_DELETION` — `on` lets accounts be deleted, by their
//!   phone and by a web request that is due (decision 0177; default: off).
//!   Turn it on only when the server to go back to is one that has this
//!   setting too: an older one does not know which accounts are gone
//! - `TACENTA_TLS_CERT` / `TACENTA_TLS_KEY` — PEM certificate and PKCS#8 key;
//!   set both to serve TLS (default: none, plaintext TCP)
//! - Wake push for phones (decision 0162, increment 16; default: none, and
//!   phones' push tokens are refused). Apple: `TACENTA_APNS_KEY` (the `.p8`
//!   key file), `TACENTA_APNS_KEY_ID`, `TACENTA_APNS_TEAM_ID`,
//!   `TACENTA_APNS_TOPIC` (the app's bundle id), and `TACENTA_APNS_SANDBOX=1`
//!   for development builds. Google: `TACENTA_FCM_SERVICE_ACCOUNT` (the
//!   service account's JSON key file). A set service that does not load
//!   stops startup; an empty setting is not set. `TACENTA_PUSH_LOG` instead records each wake as a JSON
//!   line in that file and sends nothing: for the harness, never with users.
//!
//! A client points its directory connection at the directory address and
//! its relay connection at the relay address.

use std::net::IpAddr;
use std::path::PathBuf;
use tacenta_server::{Config, RegistrationPolicy, Server, TlsFiles};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let config = config_from_env();
    let server = Server::bind(&config).await?;
    let push = push_from_env(&server)?;
    let deletion = std::env::var("TACENTA_ACCOUNT_DELETION")
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("on"));
    if deletion {
        server.deletions().allow();
    }
    let scheme = if server.is_tls() {
        "TLS"
    } else {
        "plaintext TCP"
    };
    println!("tacenta-server ({scheme})");
    println!("  directory service  {}", server.directory_addr()?);
    println!("  relay server       {}", server.relay_addr()?);
    println!("  account service    {}", server.accounts_addr()?);
    println!("  provisioning       {}", server.provisioning_addr()?);
    match (&config.data_dir, config.snapshot_interval) {
        (Some(dir), Some(period)) => println!(
            "  persisting state to {} (every {}s and on SIGINT/SIGTERM)",
            dir.display(),
            period.as_secs()
        ),
        (Some(dir), None) => println!(
            "  persisting state to {} (saved on SIGINT/SIGTERM)",
            dir.display()
        ),
        (None, _) => println!("  state is in memory only (set TACENTA_DATA_DIR to persist)"),
    }
    println!("  wake push          {push}");
    println!(
        "  account deletion   {}",
        if deletion { "on" } else { "off" }
    );
    server.serve().await
}

/// Set the push services the environment names; what is set, to print.
fn push_from_env(server: &Server) -> std::io::Result<String> {
    use std::sync::Arc;
    use tacenta_server::push::{APNS_PRODUCTION, APNS_SANDBOX, FCM, Platform, PushSink};
    use tacenta_server::push_http::{Apns, Fcm, Recording};
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, what.to_owned());
    // An empty one is not set: Compose passes a setting its `.env` lacks so.
    let given = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    // The error names the setting and not its value, which may be a key
    // pasted there by mistake.
    let read = |name: &str, path: std::ffi::OsString| {
        std::fs::read_to_string(path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("the file {name} names cannot be read: {e}"),
            )
        })
    };
    if let Some(log) = given("TACENTA_PUSH_LOG") {
        for platform in [Platform::Apple, Platform::Google] {
            let sink: Arc<dyn PushSink> =
                Arc::new(Recording::new(platform, Some(log.clone().into())));
            server.push().set_sink(platform, Some(sink));
        }
        return Ok(format!(
            "recorded to {} (nothing is sent)",
            PathBuf::from(log).display()
        ));
    }
    let mut set = Vec::new();
    if let Some(key) = given("TACENTA_APNS_KEY") {
        let var = |name: &str| {
            given(name)
                .and_then(|value| value.into_string().ok())
                .ok_or_else(|| bad(&format!("{name} is not set")))
        };
        let sandbox = std::env::var("TACENTA_APNS_SANDBOX").is_ok_and(|v| v == "1");
        let apns = Apns::new(
            if sandbox {
                APNS_SANDBOX
            } else {
                APNS_PRODUCTION
            },
            &var("TACENTA_APNS_TOPIC")?,
            &var("TACENTA_APNS_KEY_ID")?,
            &var("TACENTA_APNS_TEAM_ID")?,
            &read("TACENTA_APNS_KEY", key)?,
        )
        .ok_or_else(|| bad("TACENTA_APNS_KEY is not a P-256 PKCS#8 key"))?;
        server
            .push()
            .set_sink(Platform::Apple, Some(Arc::new(apns)));
        set.push(if sandbox { "Apple (sandbox)" } else { "Apple" });
    }
    if let Some(account) = given("TACENTA_FCM_SERVICE_ACCOUNT") {
        let fcm = Fcm::new(FCM, &read("TACENTA_FCM_SERVICE_ACCOUNT", account)?)
            .ok_or_else(|| bad("TACENTA_FCM_SERVICE_ACCOUNT is not a service account key file"))?;
        server
            .push()
            .set_sink(Platform::Google, Some(Arc::new(fcm)));
        set.push("Google");
    }
    Ok(if set.is_empty() {
        "off (no push service set)".into()
    } else {
        set.join(", ")
    })
}

/// Read [`Config`] from the environment, falling back to defaults. An
/// unparseable value is ignored in favour of the default rather than
/// aborting startup.
fn config_from_env() -> Config {
    let mut config = Config::default();
    if let Some(bind) = std::env::var("TACENTA_BIND")
        .ok()
        .and_then(|v| v.parse::<IpAddr>().ok())
    {
        config.bind = bind;
    }
    if let Some(port) = std::env::var("TACENTA_DIRECTORY_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.directory_port = port;
    }
    if let Some(port) = std::env::var("TACENTA_RELAY_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.relay_port = port;
    }
    if let Some(port) = std::env::var("TACENTA_ACCOUNTS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.accounts_port = port;
    }
    if let Some(port) = std::env::var("TACENTA_PROVISIONING_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.provisioning_port = port;
    }
    if let Ok(url) = std::env::var("TACENTA_DATABASE_URL") {
        config.database_url = Some(url);
    }
    if let Some(dir) = std::env::var_os("TACENTA_DATA_DIR") {
        config.data_dir = Some(PathBuf::from(dir));
    }
    if let Some(secs) = std::env::var("TACENTA_SNAPSHOT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| *s > 0)
    {
        config.snapshot_interval = Some(std::time::Duration::from_secs(secs));
    }
    // The relay's whole-node memory ceiling, in bytes; unset uses the built-in
    // default. Set this from the node's RAM on a public self-service listener.
    if let Some(bytes) = std::env::var("TACENTA_RELAY_MAX_TOTAL_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|b| *b > 0)
    {
        config.relay_max_total_bytes = Some(bytes);
    }
    // New handle registrations allowed per source IP per hour (RA-1); unset uses
    // the built-in default. Raise it for NAT headroom.
    if let Some(n) = std::env::var("TACENTA_REGISTRATION_MAX_PER_HOUR")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
    {
        config.registration_max_per_hour = Some(n);
    }
    // New users one tenant may create per hour (decision 0168); unset uses the
    // built-in default, and zero refuses every user signup.
    if let Some(n) = std::env::var("TACENTA_USER_SIGNUPS_PER_TENANT_HOUR")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
    {
        config.user_signups_per_tenant_hour = Some(n);
    }
    // Tenant signup on the account service: refused by default, because only the
    // gateway can limit it by address (decision 0175). `open` allows it, for
    // local development and tests.
    if let Ok(signup) = std::env::var("TACENTA_TENANT_SIGNUP") {
        config.open_tenant_signup = signup.trim().eq_ignore_ascii_case("open");
    }
    // The per-listener connection cap; unset uses the built-in default.
    // Set it below the node's file-descriptor budget on a public listener.
    if let Some(n) = std::env::var("TACENTA_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
    {
        config.max_connections = Some(n);
    }
    // Registration policy (RA-1 layer 2): `accounts-only` closes unauthenticated
    // self-registration; anything else (or unset) is the open default.
    if let Ok(policy) = std::env::var("TACENTA_REGISTRATION_POLICY") {
        config.registration_policy = match policy.trim().to_ascii_lowercase().as_str() {
            "accounts-only" | "accounts_only" => Some(RegistrationPolicy::AccountsOnly),
            _ => Some(RegistrationPolicy::Open),
        };
    }
    // Anonymous directory lookups of tenant users: refused by default, so a
    // tenant's users are found only from inside the tenant. `open` answers
    // them, for clients from v1.12 and older, which find users only that way.
    if let Ok(lookup) = std::env::var("TACENTA_DIRECTORY_TENANT_LOOKUP") {
        config.close_tenant_lookup = !lookup.trim().eq_ignore_ascii_case("open");
    }
    // TLS needs both a certificate and a key; set both or neither.
    if let (Some(cert), Some(key)) = (
        std::env::var_os("TACENTA_TLS_CERT"),
        std::env::var_os("TACENTA_TLS_KEY"),
    ) {
        config.tls = Some(TlsFiles {
            cert_pem: PathBuf::from(cert),
            key_pem: PathBuf::from(key),
        });
    }
    config
}
