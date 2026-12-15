//! The Rust head's driver for the cross-language delivery harness
//! (harness/PROTOCOL.md): one JSON command per line on standard input, one
//! JSON reply per line on standard output, in order. It uses the app surface
//! (decision 0157) and, for `awaitingReceipt` only, the engine beneath it.
//!
//!   cargo build -p tacenta-client --example harness_driver
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tacenta_client::{
    Address, Client, Content, Error, FileStateSink, Incoming, KeepState, Location, PaymentRequest,
    Result as ClientResult, SecureStore, SecureStoreError, Tenant,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;

/// The protocol's test store: the key and the counter in one file, which
/// outlives the driver as a keychain outlives an app.
struct FileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileStore {
    fn open(path: &str) -> std::io::Result<FileStore> {
        let store = FileStore {
            path: PathBuf::from(path),
            lock: Mutex::new(()),
        };
        if !store.path.exists() {
            let mut key = [0u8; 32];
            use rand::TryRngCore as _;
            rand::rngs::OsRng
                .try_fill_bytes(&mut key)
                .map_err(std::io::Error::other)?;
            store.write(&key, 0)?;
        }
        Ok(store)
    }

    fn read(&self) -> std::io::Result<([u8; 32], u64)> {
        let bytes = std::fs::read(&self.path)?;
        let short = || std::io::Error::other("the store file is short");
        let key: [u8; 32] = bytes.get(..32).ok_or_else(short)?.try_into().unwrap();
        let counter: [u8; 8] = bytes.get(32..40).ok_or_else(short)?.try_into().unwrap();
        Ok((key, u64::from_be_bytes(counter)))
    }

    fn write(&self, key: &[u8; 32], counter: u64) -> std::io::Result<()> {
        let mut bytes = key.to_vec();
        bytes.extend_from_slice(&counter.to_be_bytes());
        // The key wraps the saved state: owner-only, like the state itself.
        tacenta_core::persist::write_atomically(&self.path, &bytes)
    }
}

fn store_err(e: std::io::Error) -> SecureStoreError {
    SecureStoreError::Backend(e.to_string())
}

impl SecureStore for FileStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        Ok(self.read().map_err(store_err)?.0)
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.read().map_err(store_err)?.1)
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _held = self.lock.lock().unwrap();
        let (key, counter) = self.read().map_err(store_err)?;
        self.write(&key, counter + 1).map_err(store_err)?;
        Ok(counter + 1)
    }
}

struct Failure {
    kind: String,
    message: String,
}

impl From<Error> for Failure {
    fn from(e: Error) -> Failure {
        Failure {
            kind: e.kind().as_str().to_owned(),
            message: e.to_string(),
        }
    }
}

fn bad(message: impl Into<String>) -> Failure {
    Failure {
        kind: "invalidArgument".into(),
        message: message.into(),
    }
}

type Next = JoinHandle<Option<ClientResult<Incoming>>>;

#[derive(Default)]
struct Driver {
    tenant: Option<Tenant>,
    clients: HashMap<String, Client>,
    /// The `next` a timed-out call left running, per client.
    inflight: HashMap<String, Next>,
}

/// A command the driver cannot read: told apart from the SDK's own
/// `invalidArgument`, so a refusal the harness expects is the SDK's.
fn malformed(message: impl Into<String>) -> Failure {
    Failure {
        kind: "badCommand".into(),
        message: message.into(),
    }
}

fn optional_string(v: &Value, name: &str) -> Result<Option<String>, Failure> {
    match &v[name] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(malformed(format!("{name} is a string or null"))),
    }
}

fn number(v: &Value, name: &str) -> Result<f64, Failure> {
    v[name]
        .as_f64()
        .ok_or_else(|| malformed(format!("{name} is a number")))
}

/// The protocol's content (PROTOCOL.md), passed on unchecked: every rule
/// is the SDK's to apply.
fn content_from(cmd: &Value) -> Result<Content, Failure> {
    if let Some(text) = cmd["text"].as_str() {
        return Ok(Content::Text(text.to_owned()));
    }
    let c = &cmd["content"];
    let text_of = |name: &str| {
        c[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| malformed(format!("{name} is a string")))
    };
    Ok(match c["kind"].as_str() {
        Some("text") => Content::Text(text_of("text")?),
        Some("location") => Content::Location(Location {
            latitude: number(c, "latitude")?,
            longitude: number(c, "longitude")?,
            accuracy_meters: match &c["accuracyMeters"] {
                Value::Null => None,
                v => Some(
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| malformed("accuracyMeters is a u32 or null"))?,
                ),
            },
            label: optional_string(c, "label")?,
        }),
        Some("paymentRequest") => Content::PaymentRequest(PaymentRequest {
            amount: c["amount"]
                .as_u64()
                .ok_or_else(|| malformed("amount is a whole number"))?,
            currency: text_of("currency")?,
            memo: optional_string(c, "memo")?,
            reference: optional_string(c, "reference")?,
        }),
        Some("custom") => Content::Custom {
            name: text_of("name")?,
            data: hex::decode(text_of("data")?).map_err(|_| malformed("data is hex"))?,
        },
        Some("unsupported") => Content::Unsupported,
        _ => return Err(malformed("send takes text or content")),
    })
}

fn content_json(content: &Content) -> Value {
    match content {
        Content::Text(text) => json!({ "kind": "text", "text": text }),
        Content::Location(l) => json!({
            "kind": "location",
            "latitude": l.latitude,
            "longitude": l.longitude,
            "accuracyMeters": l.accuracy_meters,
            "label": l.label,
        }),
        Content::PaymentRequest(p) => json!({
            "kind": "paymentRequest",
            "amount": p.amount,
            "currency": p.currency,
            "memo": p.memo,
            "reference": p.reference,
        }),
        Content::Custom { name, data } => {
            json!({ "kind": "custom", "name": name, "data": hex::encode(data) })
        }
        Content::Unsupported => json!({ "kind": "unsupported" }),
    }
}

fn field<'a>(cmd: &'a Value, name: &str) -> Result<&'a str, Failure> {
    cmd[name]
        .as_str()
        .ok_or_else(|| bad(format!("missing field {name}")))
}

fn parse_addr(s: &str) -> Result<Address, Failure> {
    let (user, device) = s
        .rsplit_once('/')
        .ok_or_else(|| bad("an address is user/device"))?;
    let device = device.parse().map_err(|_| bad("a device is a number"))?;
    Ok(Address::new(user, device))
}

impl Driver {
    fn tenant(&self) -> Result<&Tenant, Failure> {
        self.tenant.as_ref().ok_or_else(|| bad("not connected"))
    }

    fn client(&self, id: &str) -> Result<&Client, Failure> {
        self.clients
            .get(id)
            .ok_or_else(|| bad(format!("no client {id}")))
    }

    async fn forget(&mut self, id: &str) {
        self.inflight.remove(id);
        if let Some(c) = self.clients.remove(id) {
            c.shutdown().await;
        }
    }

    async fn run(&mut self, cmd: &Value) -> Result<Value, Failure> {
        match field(cmd, "op")? {
            "connect" => {
                let tenant =
                    Tenant::connect_to(field(cmd, "apiKey")?, field(cmd, "server")?).await?;
                self.tenant = Some(tenant);
                Ok(json!({}))
            }
            "signUp" => {
                self.tenant()?
                    .sign_up(field(cmd, "user")?, field(cmd, "password")?)
                    .await?;
                Ok(json!({}))
            }
            "signIn" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let keep = match cmd.get("keep") {
                    Some(k) if !k.is_null() => {
                        let store = FileStore::open(field(k, "store")?)
                            .map_err(|e| bad(format!("the test store: {e}")))?;
                        Some(KeepState {
                            sink: Arc::new(FileStateSink::new(field(k, "path")?)),
                            store: Arc::new(store),
                        })
                    }
                    _ => None,
                };
                let client = self
                    .tenant()?
                    .sign_in(field(cmd, "user")?, field(cmd, "password")?, keep)
                    .await?;
                let address = client.address().to_string();
                self.clients.insert(id, client);
                Ok(json!({ "address": address }))
            }
            "find" => {
                let found = self
                    .client(field(cmd, "id")?)?
                    .find(field(cmd, "user")?)
                    .await?;
                Ok(json!({ "address": found.map(|a| a.to_string()) }))
            }
            "send" => {
                let to = parse_addr(field(cmd, "to")?)?;
                let content = content_from(cmd)?;
                let sent = self.client(field(cmd, "id")?)?.send(&to, content).await?;
                Ok(json!({ "sent": sent }))
            }
            "next" => {
                let id = field(cmd, "id")?.to_owned();
                let ms = cmd["timeoutMs"].as_u64().unwrap_or(1000);
                let client = self.client(&id)?.clone();
                let mut task = self
                    .inflight
                    .remove(&id)
                    .unwrap_or_else(|| tokio::spawn(async move { client.messages().next().await }));
                let wait = std::time::Duration::from_millis(ms);
                let got = match tokio::time::timeout(wait, &mut task).await {
                    Err(_) => {
                        self.inflight.insert(id, task);
                        return Ok(json!({ "item": null }));
                    }
                    Ok(joined) => joined.map_err(|e| Failure {
                        kind: "internal".into(),
                        message: e.to_string(),
                    })?,
                };
                Ok(match got {
                    None => json!({ "item": null }),
                    Some(Err(e)) => return Err(e.into()),
                    Some(Ok(Incoming::Message(m))) => {
                        let text = match &m.content {
                            Content::Text(text) => Some(text.clone()),
                            _ => None,
                        };
                        json!({ "item": {
                            "kind": "message",
                            "from": m.from.to_string(),
                            "id": m.id,
                            "content": content_json(&m.content),
                            "text": text,
                        }})
                    }
                    Some(Ok(Incoming::Unreadable { from })) => json!({ "item": {
                        "kind": "unreadable",
                        "from": from.to_string(),
                    }}),
                    Some(Ok(Incoming::Delivered { to, id })) => json!({ "item": {
                        "kind": "delivered",
                        "to": to.to_string(),
                        "id": id,
                    }}),
                    Some(Ok(Incoming::SessionsReset)) => json!({ "item": {
                        "kind": "sessionsReset",
                    }}),
                })
            }
            "awaitingReceipt" => {
                let client = self.client(field(cmd, "id")?)?;
                let count = client.engine().lock().await.unconfirmed_sends();
                Ok(json!({ "count": count }))
            }
            "shutdown" => {
                self.forget(field(cmd, "id")?).await;
                Ok(json!({}))
            }
            other => Err(bad(format!("unknown op {other}"))),
        }
    }
}

#[tokio::main]
async fn main() {
    let mut driver = Driver::default();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Ok(Some(line)) = lines.next_line().await {
        let reply = match serde_json::from_str::<Value>(&line) {
            Err(e) => json!({ "ok": false, "kind": "invalidArgument", "message": e.to_string() }),
            Ok(cmd) => match driver.run(&cmd).await {
                Ok(mut v) => {
                    v["ok"] = json!(true);
                    v
                }
                Err(f) => json!({ "ok": false, "kind": f.kind, "message": f.message }),
            },
        };
        let mut text = reply.to_string();
        text.push('\n');
        if stdout.write_all(text.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
            break;
        }
    }
}
