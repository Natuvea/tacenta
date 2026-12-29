//! A chat on this computer that keeps its device, and its messages, between
//! runs. The account is your phone's, made in the Tacenta app; this computer
//! signs in for the phone to add, with the password you set there for your
//! computer (decision 0162). Chat with someone you checked on the phone.
//!
//! ```text
//! export TACENTA_API_KEY=tct_...  TACENTA_PASSWORD='your computer password'
//! export TACENTA_PIN=...   # Linux and Windows: the TPM's PIN, chosen on the first run
//! cargo run -p tacenta-client --example chat -- alice bob "hello"  # first run: your phone scans the code
//! cargo run -p tacenta-client --example chat -- alice bob          # again: the same device, no scan
//! ```
//!
//! The device lives in a folder, `tacenta-data/<user>`: its saved state,
//! sealed under a key in this computer's security chip, and the messages it
//! has kept, by id. The chip is the one the `tacenta` CLI uses: on a Mac the
//! Secure Enclave, opened with a finger
//! ([`TouchIdStore`](tacenta_client::TouchIdStore)); on Linux and Windows the
//! TPM, opened with the PIN in `TACENTA_PIN`
//! ([`TpmStore`](tacenta_client::TpmStore)). A computer whose chip can't hold
//! the key keeps nothing: each run is a new device the phone adds again. Run
//! it again and it is the same device. A message it already showed does not
//! come back, and a message it sent is marked delivered when the other
//! person's device has it. The TypeScript SDK's `examples/chat.mjs` is the
//! same program.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tacenta_client::{
    Client, ComputerSignIn, Content, ErrorKind, FileStateSink, Incoming, KeepState, SecureStore,
    SecureStoreError, Tenant, TouchIdStore, TpmStore, tpm_shortest_pin,
};

type Failure = Box<dyn std::error::Error + Send + Sync>;
/// How long a run waits for the friend to write to: on a newly added
/// computer, the phone's checked friends are still arriving.
const FRIENDS_ARRIVE: Duration = Duration::from_secs(15);
/// How long a send may take before it is stopped.
const SEND_LIMIT: Duration = Duration::from_secs(10);
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, Failure>> + Send + 'a>>;

/// One run of the chat.
pub struct Chat<'a> {
    /// Sign in, keeping state as given (`None`: this run only).
    pub sign_in: &'a (dyn Fn(Option<KeepState>) -> Pending<'a, Client> + Sync),
    /// The person to write to, such as `bob`.
    pub them: &'a str,
    /// A message to send first, if any.
    pub say: Option<&'a str>,
    /// Where this device's state and messages are kept.
    pub folder: PathBuf,
    /// The store the state is sealed under; `None` keeps nothing.
    pub store: Option<Arc<dyn SecureStore + Send + Sync>>,
    /// How long to show what arrives, from the send if there is one.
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
    /// The id of each message sent from this person's other device.
    pub sent_elsewhere: Vec<String>,
    pub delivered: Vec<String>,
}

/// Sign in, show what arrives, and send `say` if given.
pub async fn chat(c: Chat<'_>) -> Result<Seen, Failure> {
    create_private_dir(&c.folder)?;
    let mut book = Book::open(c.folder.join("messages.json"))?;
    let keep = c.store.clone().map(|store| KeepState {
        sink: Arc::new(FileStateSink::new(c.folder.join("state"))),
        store,
    });
    let client = (c.sign_in)(keep).await?;
    let mut seen = Seen::default();
    let sending = send(&client, &c);
    tokio::pin!(sending);
    let mut sent = c.say.is_none();
    let mut deadline = tokio::time::Instant::now() + c.listen;
    let mut items = client.messages();
    let run = async {
        // Read from the start, also while the message goes: the friends the
        // phone checked reach this computer only while messages are read.
        while !(sent && (c.until)(&seen)) {
            let item = tokio::select! {
                said = &mut sending, if !sent => {
                    sent = true;
                    keep_sent(&mut book, &mut seen, said?)?;
                    deadline = tokio::time::Instant::now() + c.listen;
                    continue;
                }
                item = items.next() => item,
                () = tokio::time::sleep_until(deadline), if sent => break,
            };
            let Some(item) = item else { break };
            match item? {
                // Someone wrote to you. Keep it before asking for the next
                // item: the client lets go of a message only then, so a crash
                // in between gives it again, and the id says it is one
                // already kept.
                Incoming::Message(m) => {
                    if !book.has(&m.id) {
                        let text = text_of(&m.content);
                        book.put(&m.id, json!({ "from": m.from, "text": text }))?;
                        (c.show)(&format!("{}: {text}", m.from));
                        seen.received.push((m.id, m.from, text));
                    }
                }
                // You wrote it on your other device. Kept by id too. That
                // device is the one told when it arrives.
                Incoming::Sent { to, content, id } => {
                    if !book.has(&id) {
                        let text = text_of(&content);
                        book.put(&id, json!({ "to": to, "text": text }))?;
                        (c.show)(&format!("you to {to}, from your other device: {text}"));
                        seen.sent_elsewhere.push(id);
                    }
                }
                // It arrived. Once for each device the friend has; marking
                // it again changes nothing.
                Incoming::Delivered { id, .. } => {
                    if let Some(text) = book.mark_delivered(&id)? {
                        (c.show)(&format!("delivered: {text}"));
                        seen.delivered.push(id);
                    }
                }
                // From oneself: not a friend's message.
                Incoming::Unreadable { from } if from == client.address().user => {
                    (c.show)("some messages you sent from your other device may be missing here");
                }
                Incoming::Unreadable { from } => {
                    (c.show)(&format!("a message from {from} could not be read"));
                }
                Incoming::SessionsReset => {
                    (c.show)("some earlier messages can't be shown on this device");
                }
            }
        }
        Ok::<(), Failure>(())
    }
    .await;
    if sent {
        client.shutdown().await;
    } else {
        // A message on its way when reading failed may have gone: it belongs
        // in the book, or you would think it did not and send it twice.
        let ((), said) = tokio::join!(client.shutdown(), &mut sending);
        match said {
            Ok(message) => keep_sent(&mut book, &mut seen, message)?,
            Err(e) => return Err(run.err().unwrap_or(e)),
        }
    }
    run.map(|()| seen)
}

/// Send `c.say` to `c.them`; gives who it went to by their full name, as
/// every item names people, the text and the message's id.
async fn send(client: &Client, c: &Chat<'_>) -> Result<(String, String, String), Failure> {
    let (them, text) = (c.them, c.say.unwrap_or_default());
    // The first tries may come before the friends the phone checked.
    let give_up = tokio::time::Instant::now() + FRIENDS_ARRIVE;
    loop {
        let going = client.send(them, text);
        tokio::pin!(going);
        let said = tokio::select! {
            said = &mut going => said,
            // On a network that went silent, only shutting down ends a send.
            () = tokio::time::sleep(SEND_LIMIT) => {
                tokio::join!(client.shutdown(), &mut going).1
            }
        };
        match said {
            Ok(id) => {
                let tenant = client.address().user.split('/').next().unwrap_or_default();
                let to = match them.contains('/') {
                    true => them.to_lowercase(),
                    false => format!("{tenant}/{them}").to_lowercase(),
                };
                (c.show)(&format!("you to {them}: {text}"));
                return Ok((to, text.to_owned(), id));
            }
            Err(e) if e.kind() == ErrorKind::NotChecked => {
                if tokio::time::Instant::now() >= give_up {
                    let first = "on your phone first: Friends, then New friends";
                    return Err(format!("check {them} {first}").into());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(e) => {
                (c.show)(&format!("not sent to {them}: {text}"));
                return Err(e.into());
            }
        }
    }
}

/// Keep a message this device sent, by its id.
fn keep_sent(
    book: &mut Book,
    seen: &mut Seen,
    (to, text, id): (String, String, String),
) -> Result<(), Failure> {
    book.put(&id, json!({ "to": to, "text": text, "delivered": false }))?;
    seen.sent = Some(id);
    Ok(())
}

/// The words to show for a message.
fn text_of(content: &Content) -> String {
    match content {
        Content::Text(text) => text.clone(),
        other => format!("({other:?})"),
    }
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
        eprintln!("usage: chat <me> <them> [message]");
        std::process::exit(2);
    };
    let api_key = std::env::var("TACENTA_API_KEY").map_err(|_| "set TACENTA_API_KEY")?;
    let password = std::env::var("TACENTA_PASSWORD").map_err(|_| "set TACENTA_PASSWORD")?;
    let tenant = match std::env::var("TACENTA_SERVER") {
        Ok(server) => Tenant::connect_to(&api_key, &server).await?,
        Err(_) => Tenant::connect(&api_key).await?,
    };
    let folder = Path::new("tacenta-data").join(me);
    let (tenant, password) = (&tenant, password.as_str());
    // `tacenta qr` draws the code; without it, the code is printed as text.
    let show = |step: Step<'_>| match step {
        Step::Code(code) => {
            println!("On your phone: Me, then Computer, then Add a computer. Scan this:");
            let drawn = std::process::Command::new("tacenta")
                .args(["qr", code])
                .status()
                .is_ok_and(|s| s.success());
            if !drawn {
                println!("\n  {code}\n");
            }
        }
        Step::Numbers(numbers) => println!("Type {numbers} on your phone."),
    };
    let sign_in = |keep| -> Pending<'_, Client> {
        Box::pin(sign_in_computer(tenant, me, password, keep, &show))
    };
    chat(Chat {
        sign_in: &sign_in,
        them,
        say: args.get(2).map(String::as_str),
        store: chip(&folder.join("chip"), me)?,
        folder,
        listen: Duration::from_secs(5),
        until: &|_| false,
        show: &|line| println!("{line}"),
    })
    .await?;
    Ok(())
}

/// Sign `me` in on this computer: the kept device if the phone added it
/// before, or else a code for the phone to scan and numbers to compare,
/// each given to `show`.
pub async fn sign_in_computer(
    tenant: &Tenant,
    me: &str,
    password: &str,
    keep: Option<KeepState>,
    show: &(dyn Fn(Step<'_>) + Sync),
) -> Result<Client, Failure> {
    let link = match tenant.sign_in_computer(me, password, keep).await? {
        ComputerSignIn::Ready(client) => return Ok(client),
        ComputerSignIn::Link(link) => link,
    };
    show(Step::Code(&link.code()));
    let mut shown = false;
    loop {
        if !shown && let Some(numbers) = link.numbers().await? {
            show(Step::Numbers(&numbers));
            shown = true;
        }
        if let Some(client) = link.finish().await? {
            return Ok(client);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// What the person does to add this computer: scan the code, then type the
/// numbers on the phone.
pub enum Step<'a> {
    Code(&'a str),
    Numbers(&'a str),
}

/// The store this device's state is sealed under: this computer's chip, as
/// the CLI uses it. `None`, so nothing is kept, if the chip can't hold the
/// key; no weaker store is used instead.
fn chip(dir: &Path, me: &str) -> Result<Option<Arc<dyn SecureStore + Send + Sync>>, Failure> {
    let service = format!("com.example.tacenta-chat.{me}");
    // With nothing kept yet, a computer that can't keep the key runs this
    // once; a kept device is never given up (the phone would have to add a
    // new one), so then the refusal stops the run.
    let kept = dir.with_file_name("state").exists();
    let nothing = |why: String| {
        println!("This computer can't keep you signed in ({why}): this run only.");
        Ok(None)
    };
    if cfg!(target_os = "macos") {
        // Asks for the finger now.
        let store = TouchIdStore::new(dir, &service)?;
        if kept {
            println!("Touch the sensor to open your saved sign-in.");
        } else {
            println!(
                "Touch the sensor: this Mac keeps you signed in, and asks for your finger each time it opens."
            );
        }
        return match store.wrap_key() {
            Ok(_) => Ok(Some(Arc::new(store))),
            Err(SecureStoreError::DeviceNotSecureEnough(why)) if !kept => nothing(why),
            Err(e) => Err(e.into()),
        };
    }
    let shortest = match tpm_shortest_pin() {
        Ok(n) => n,
        Err(SecureStoreError::DeviceNotSecureEnough(why)) if !kept => return nothing(why),
        Err(e) => return Err(e.into()),
    };
    let pin = std::env::var("TACENTA_PIN").unwrap_or_default();
    if pin.len() < shortest || pin.len() > 32 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        eprintln!(
            "set TACENTA_PIN to {shortest} to 32 digits: the PIN that opens what this computer keeps"
        );
        std::process::exit(2);
    }
    Ok(Some(Arc::new(TpmStore::new(dir, &service, &pin)?)))
}
