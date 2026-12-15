//! A chat that keeps its device, and its messages, between runs.
//!
//! ```text
//! export TACENTA_API_KEY=tct_...  TACENTA_PASSWORD='a long password'
//! cargo run --bin chat -- bob alice          # bob signs in and listens
//! cargo run --bin chat -- alice bob "hello"  # alice sends, and listens
//! cargo run --bin chat -- bob alice          # bob again: the same device
//! cargo run --bin chat -- alice bob          # alice sees it was delivered
//! ```
//!
//! That is in a project made by `tacenta init rust`, where this file is
//! `src/bin/chat.rs`. In the Tacenta repository it is an example of the
//! client crate: `cargo run -p tacenta-client --example chat -- bob alice`.
//!
//! Each user's device lives in a folder, `tacenta-data/<user>`: its saved
//! state, sealed under a key in the operating system's keychain, and the
//! messages it has kept, by id. Run it again and it is the same device. A
//! message it already showed does not come back, and a message it sent is
//! marked delivered when the other device has it. The same example is in
//! the TypeScript SDK (`sdk/typescript/examples/chat.mjs`).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tacenta_client::{
    Content, ErrorKind, FileStateSink, Incoming, KeepState, OsKeychainStore, SecureStore, Tenant,
};

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// One run of the chat.
pub struct Chat<'a> {
    pub tenant: &'a Tenant,
    pub me: &'a str,
    pub password: &'a str,
    pub them: &'a str,
    /// A message to send first, if any.
    pub say: Option<&'a str>,
    /// Where this device's state and messages are kept.
    pub folder: PathBuf,
    pub store: Arc<dyn SecureStore + Send + Sync>,
    /// How long to show what arrives.
    pub listen: Duration,
    /// Stop early once this is true of what this run has seen.
    pub until: &'a (dyn Fn(&Seen) -> bool + Sync),
    pub show: &'a (dyn Fn(&str) + Sync),
}

/// What one run saw.
#[derive(Debug, Default)]
pub struct Seen {
    pub sent: Option<String>,
    /// `(id, from, text)` of each message shown for the first time.
    pub received: Vec<(String, String, String)>,
    pub delivered: Vec<String>,
}

/// Sign in, send `say` if given, then show what arrives.
pub async fn chat(c: Chat<'_>) -> Result<Seen, Failure> {
    create_private_dir(&c.folder)?;
    let mut book = Book::open(c.folder.join("messages.json"))?;
    let keep = KeepState {
        sink: Arc::new(FileStateSink::new(c.folder.join("state"))),
        store: c.store.clone(),
    };
    let client = c.tenant.sign_in(c.me, c.password, Some(keep)).await?;
    let mut seen = Seen::default();
    let run = async {
        if let Some(text) = c.say {
            let Some(to) = client.find(c.them).await? else {
                return Err(format!("{} has not signed in on any device yet", c.them).into());
            };
            let id = client.send(&to, text).await?;
            book.put(
                &id,
                json!({ "to": to.to_string(), "text": text, "delivered": false }),
            )?;
            (c.show)(&format!("you to {}: {text}", c.them));
            seen.sent = Some(id);
        }
        let deadline = tokio::time::Instant::now() + c.listen;
        let mut items = client.messages();
        while let Ok(Some(item)) = tokio::time::timeout_at(deadline, items.next()).await {
            match item? {
                // Keep it before asking for the next item: the client lets go
                // of a message only then, so a crash in between gives it
                // again, and the id says it is one already kept.
                Incoming::Message(m) => {
                    if !book.has(&m.id) {
                        let text = match &m.content {
                            Content::Text(text) => text.clone(),
                            other => format!("({other:?})"),
                        };
                        let from = m.from.to_string();
                        book.put(&m.id, json!({ "from": from, "text": text }))?;
                        (c.show)(&format!("{from}: {text}"));
                        seen.received.push((m.id, from, text));
                    }
                }
                // Once per message; marking it again changes nothing.
                Incoming::Delivered { id, .. } => {
                    if let Some(text) = book.mark_delivered(&id)? {
                        (c.show)(&format!("delivered: {text}"));
                        seen.delivered.push(id);
                    }
                }
                Incoming::Unreadable { from } => {
                    (c.show)(&format!("a message from {from} could not be read"));
                }
                Incoming::SessionsReset => {
                    (c.show)("some earlier messages can't be shown on this device");
                }
            }
            if (c.until)(&seen) {
                break;
            }
        }
        Ok::<(), Failure>(())
    }
    .await;
    client.shutdown().await;
    run.map(|()| seen)
}

/// The messages this device has kept, by id, in one JSON file. Each change
/// is written to a temporary file, synced, then renamed over the old one, so
/// a crash leaves the old book or the new one, never half of one.
struct Book {
    file: PathBuf,
    entries: BTreeMap<String, Value>,
}

impl Book {
    fn open(file: PathBuf) -> Result<Book, Failure> {
        let entries = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Book { file, entries })
    }

    fn has(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    fn put(&mut self, id: &str, entry: Value) -> Result<(), Failure> {
        self.entries.insert(id.to_owned(), entry);
        self.save()
    }

    /// Mark a sent message delivered, and give its text; `None` if it is
    /// not one this device sent, or was marked already.
    fn mark_delivered(&mut self, id: &str) -> Result<Option<String>, Failure> {
        let Some(entry) = self.entries.get_mut(id) else {
            return Ok(None);
        };
        if entry["delivered"] != json!(false) {
            return Ok(None);
        }
        entry["delivered"] = json!(true);
        let text = entry["text"].as_str().unwrap_or_default().to_owned();
        self.save()?;
        Ok(Some(text))
    }

    fn save(&self) -> Result<(), Failure> {
        let tmp = self.file.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut out = options.open(&tmp)?;
        out.write_all(&serde_json::to_vec_pretty(&self.entries)?)?;
        out.sync_all()?;
        std::fs::rename(&tmp, &self.file)?;
        Ok(())
    }
}

/// Create `dir`, readable by its owner only where the platform has modes.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(me), Some(them)) = (args.first(), args.get(1)) else {
        eprintln!(
            "usage: chat <me> <them> [message]  (with TACENTA_API_KEY and TACENTA_PASSWORD set)"
        );
        std::process::exit(2);
    };
    let api_key = std::env::var("TACENTA_API_KEY").map_err(|_| "set TACENTA_API_KEY")?;
    let password = std::env::var("TACENTA_PASSWORD").map_err(|_| "set TACENTA_PASSWORD")?;
    let tenant = match std::env::var("TACENTA_SERVER") {
        Ok(server) => Tenant::connect_to(&api_key, &server).await?,
        Err(_) => Tenant::connect(&api_key).await?,
    };
    // The first run makes the account; later runs find it taken and sign in.
    match tenant.sign_up(me, &password).await {
        Err(e) if e.kind() != ErrorKind::UsernameTaken => return Err(e.into()),
        _ => {}
    }
    chat(Chat {
        tenant: &tenant,
        me,
        password: &password,
        them,
        say: args.get(2).map(String::as_str),
        folder: Path::new("tacenta-data").join(me),
        store: Arc::new(OsKeychainStore::new(&format!(
            "com.example.tacenta-chat.{me}"
        ))?),
        listen: Duration::from_secs(5),
        until: &|_| false,
        show: &|line| println!("{line}"),
    })
    .await?;
    Ok(())
}
