//! The Rust head's driver for the cross-language delivery harness
//! (harness/PROTOCOL.md): one JSON command per line on standard input, one
//! JSON reply per line on standard output, in order. It uses the app surface
//! (decision 0157) and, for `awaitingReceipt` only, the engine beneath it;
//! the phone ops use an account key held in memory, which only the
//! `test-signer` feature has.
//!
//!   cargo build -p tacenta-client --example harness_driver
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tacenta_client::{
    Client, Content, DeleteWith, DeletionState, Error, FileStateSink, Incoming, KeepState,
    Location, PaymentRequest, PendingCheck, Result as ClientResult, SecureStore, SecureStoreError,
    SoftwareAccountSigner, Tenant,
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
    /// A phone's backup waiting for its words to be typed back, per
    /// client id.
    backups: HashMap<String, tacenta_client::Backup>,
    /// A check started by `verifyCode`, per client id and user.
    checks: HashMap<(String, String), PendingCheck>,
    calls: HashMap<(String, String), tacenta_client::CallCheck>,
    /// A computer waiting for its phone, per client id.
    computers: HashMap<String, tacenta_client::ComputerLink>,
    /// A computer being added, or a move being approved, per phone client id.
    links: HashMap<String, tacenta_client::PendingLink>,
    /// A new phone taking the account over, per client id.
    moves: HashMap<String, tacenta_client::PhoneMove>,
    /// A new words card waiting to be typed back, per phone client id.
    cards: HashMap<String, tacenta_client::NewWords>,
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

/// The text of a text message, for a scenario to compare.
fn text_of(content: &Content) -> Option<&str> {
    match content {
        Content::Text(text) => Some(text),
        _ => None,
    }
}

fn field<'a>(cmd: &'a Value, name: &str) -> Result<&'a str, Failure> {
    cmd[name]
        .as_str()
        .ok_or_else(|| bad(format!("missing field {name}")))
}

/// The optional `keep` of `signIn` and `signUpPhone`.
fn keep_from(cmd: &Value) -> Result<Option<KeepState>, Failure> {
    match cmd.get("keep") {
        Some(k) if !k.is_null() => {
            let store = FileStore::open(field(k, "store")?)
                .map_err(|e| bad(format!("the test store: {e}")))?;
            Ok(Some(KeepState {
                sink: Arc::new(FileStateSink::new(field(k, "path")?)),
                store: Arc::new(store),
            }))
        }
        _ => Ok(None),
    }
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
        self.backups.remove(id);
        self.checks.retain(|(client, _), _| client != id);
        self.calls.retain(|(client, _), _| client != id);
        self.links.remove(id);
        self.moves.remove(id);
        self.cards.remove(id);
        // A computer not yet added: its client is the link's, and goes with it.
        self.computers.remove(id);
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
                    .sign_up_without_phone(field(cmd, "user")?, field(cmd, "password")?)
                    .await?;
                Ok(json!({}))
            }
            "signIn" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let keep = keep_from(cmd)?;
                let client = self
                    .tenant()?
                    .sign_in_without_phone(field(cmd, "user")?, field(cmd, "password")?, keep)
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
                Ok(json!({ "person": found }))
            }
            "send" => {
                // Passed on unchecked, so a refusal is the SDK's own.
                let to = field(cmd, "to")?;
                let content = content_from(cmd)?;
                let sent = self.client(field(cmd, "id")?)?.send(to, content).await?;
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
                    Some(Ok(Incoming::Message(m))) => json!({ "item": {
                        "kind": "message",
                        "from": m.from,
                        "id": m.id,
                        "content": content_json(&m.content),
                        "text": text_of(&m.content),
                    }}),
                    Some(Ok(Incoming::Sent { to, content, id })) => json!({ "item": {
                        "kind": "sent",
                        "to": to,
                        "id": id,
                        "content": content_json(&content),
                        "text": text_of(&content),
                    }}),
                    Some(Ok(Incoming::Unreadable { from })) => json!({ "item": {
                        "kind": "unreadable",
                        "from": from,
                    }}),
                    Some(Ok(Incoming::Delivered { to, id })) => json!({ "item": {
                        "kind": "delivered",
                        "to": to,
                        "id": id,
                    }}),
                    Some(Ok(Incoming::SessionsReset)) => json!({ "item": {
                        "kind": "sessionsReset",
                    }}),
                })
            }
            "signUpPhone" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let client = self
                    .tenant()?
                    .sign_up(
                        field(cmd, "user")?,
                        field(cmd, "password")?,
                        keep_from(cmd)?,
                        Arc::new(key),
                    )
                    .await?;
                let address = client.address().to_string();
                self.clients.insert(id, client);
                Ok(json!({ "address": address }))
            }
            "resumePhone" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let client = self
                    .tenant()?
                    .resume_sign_up(
                        field(cmd, "user")?,
                        field(cmd, "password")?,
                        keep_from(cmd)?,
                        Arc::new(key),
                    )
                    .await?;
                let address = client.address().to_string();
                self.clients.insert(id, client);
                Ok(json!({ "address": address }))
            }
            "backupState" => {
                let state = match self
                    .client(field(cmd, "id")?)?
                    .devices()
                    .profile()
                    .await
                    .map(|p| p.backup)?
                {
                    tacenta_client::BackupState::Due => "due",
                    tacenta_client::BackupState::Ready => "ready",
                    _ => "backedUp",
                };
                Ok(json!({ "state": state }))
            }
            "backUp" => {
                let id = field(cmd, "id")?.to_owned();
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let backup = self.client(&id)?.devices().back_up(&key).await?;
                let words = backup.words();
                self.backups.insert(id, backup);
                Ok(json!({ "words": words }))
            }
            "confirmBackup" => {
                let id = field(cmd, "id")?.to_owned();
                let typed: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                self.backups
                    .get(&id)
                    .ok_or_else(|| bad(format!("no backup {id}")))?
                    .confirm(&typed)
                    .await?;
                self.backups.remove(&id);
                Ok(json!({}))
            }
            "changePassword" => {
                let id = field(cmd, "id")?.to_owned();
                self.client(&id)?
                    .change_password(field(cmd, "current")?, field(cmd, "new")?)
                    .await?;
                Ok(json!({}))
            }
            "setPush" => {
                let id = field(cmd, "id")?.to_owned();
                let push = match cmd.get("platform").and_then(|p| p.as_str()) {
                    None => None,
                    Some(platform) => Some(tacenta_client::PushToken {
                        platform: match platform {
                            "apple" => tacenta_client::PushPlatform::Apple,
                            "google" => tacenta_client::PushPlatform::Google,
                            _ => return Err(malformed("platform is apple or google")),
                        },
                        token: field(cmd, "token")?.to_owned(),
                    }),
                };
                self.client(&id)?.set_push(push).await?;
                Ok(json!({}))
            }
            "changePasswordByPhone" => {
                let id = field(cmd, "id")?.to_owned();
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                self.client(&id)?
                    .devices()
                    .change_password(
                        &key,
                        &tacenta_client::PasswordWith::Current(field(cmd, "current")?.into()),
                        field(cmd, "new")?,
                    )
                    .await?;
                Ok(json!({}))
            }
            "resetPassword" => {
                let id = field(cmd, "id")?.to_owned();
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let words: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                self.client(&id)?
                    .devices()
                    .change_password(
                        &key,
                        &tacenta_client::PasswordWith::Words(words.to_vec()),
                        field(cmd, "new")?,
                    )
                    .await?;
                Ok(json!({}))
            }
            "deleteAccount" => {
                let with = if let Some(password) = cmd["password"].as_str() {
                    DeleteWith::Current(password.into())
                } else if !cmd["words"].is_null() {
                    let words = cmd["words"]
                        .as_array()
                        .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                        .ok_or_else(|| bad("words is a list of strings"))?;
                    DeleteWith::Words(words)
                } else {
                    let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                    let key = SoftwareAccountSigner::from_scalar(&scalar)
                        .ok_or_else(|| bad("not a P-256 scalar"))?;
                    DeleteWith::AccountKey(Arc::new(key))
                };
                self.client(field(cmd, "id")?)?
                    .devices()
                    .delete_account(&with)
                    .await?;
                Ok(json!({}))
            }
            // With `keep`, for an account that has no client here.
            "appOpened" => {
                let notice = match keep_from(cmd)? {
                    None => {
                        let client = self.client(field(cmd, "id")?)?;
                        client.devices().app_opened().await?
                    }
                    Some(keep) => {
                        let user = field(cmd, "user")?;
                        self.tenant()?.app_opened(user, &keep).await?
                    }
                };
                Ok(json!({ "notice": notice }))
            }
            "deletionNoticeShown" => {
                match keep_from(cmd)? {
                    None => {
                        let client = self.client(field(cmd, "id")?)?;
                        client.devices().deletion_notice_shown().await?;
                    }
                    Some(keep) => {
                        let user = field(cmd, "user")?;
                        self.tenant()?.deletion_notice_shown(user, &keep).await?;
                    }
                }
                Ok(json!({}))
            }
            "deletionState" => {
                let client = self.client(field(cmd, "id")?)?;
                Ok(match client.devices().deletion_state().await? {
                    DeletionState::None => json!({ "state": "none" }),
                    DeletionState::Waiting { due } => json!({ "state": "waiting", "due": due }),
                    DeletionState::Stopped => json!({ "state": "stopped" }),
                })
            }
            "isWiped" => {
                let keep = keep_from(cmd)?.ok_or_else(|| bad("isWiped takes keep"))?;
                Ok(json!({ "wiped": keep.is_wiped()? }))
            }
            "verifyCode" => {
                let id = field(cmd, "id")?.to_owned();
                let user = field(cmd, "user")?.to_owned();
                let check = self.client(&id)?.contacts().check(&user).await?;
                let code = check.code().to_owned();
                self.checks.insert((id, user), check);
                Ok(json!({ "code": code }))
            }
            "checked" => {
                let all = self.client(field(cmd, "id")?)?.contacts().list().await?;
                let all: Vec<_> = all
                    .into_iter()
                    .map(|c| {
                        json!({
                            "user": c.user,
                            "by": c.by.map(|b| match b {
                                tacenta_client::CheckedBy::Call => "call",
                                _ => "scan",
                            }),
                            "met": c.met.map(|m| match m {
                                tacenta_client::Met::Video => "video",
                                _ => "inPerson",
                            }),
                            "on": c.on,
                            "held": c.held,
                        })
                    })
                    .collect();
                Ok(json!({ "checked": all }))
            }
            "signInComputer" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let signed = self
                    .tenant()?
                    .sign_in_computer(
                        field(cmd, "user")?,
                        field(cmd, "password")?,
                        keep_from(cmd)?,
                    )
                    .await?;
                match signed {
                    tacenta_client::ComputerSignIn::Ready(client) => {
                        let address = client.address().to_string();
                        self.clients.insert(id, client);
                        Ok(json!({ "address": address }))
                    }
                    tacenta_client::ComputerSignIn::Link(link) => {
                        let code = link.code();
                        self.computers.insert(id, link);
                        Ok(json!({ "code": code }))
                    }
                }
            }
            "moveToThisPhone" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let typed: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                let moving = self
                    .tenant()?
                    .move_to_this_phone(field(cmd, "user")?, &typed, keep_from(cmd)?, Arc::new(key))
                    .await?;
                let code = moving.code();
                self.moves.insert(id, moving);
                Ok(json!({ "code": code }))
            }
            "moveToPhone" => {
                let id = field(cmd, "id")?.to_owned();
                let pending = self
                    .client(&id)?
                    .devices()
                    .move_to(field(cmd, "code")?)
                    .await?;
                self.links.insert(id, pending);
                Ok(json!({}))
            }
            "newWords" => {
                let id = field(cmd, "id")?.to_owned();
                let old: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                let card = self.client(&id)?.devices().new_words(&old).await?;
                let words = card.words();
                self.cards.insert(id, card);
                Ok(json!({ "words": words }))
            }
            "confirmNewWords" => {
                let id = field(cmd, "id")?.to_owned();
                let typed: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let card = self
                    .cards
                    .get(&id)
                    .ok_or_else(|| bad(format!("no new card {id}")))?;
                card.confirm(&typed, &key).await?;
                self.cards.remove(&id);
                Ok(json!({}))
            }
            "movedAway" => {
                let moved = self
                    .client(field(cmd, "id")?)?
                    .devices()
                    .profile()
                    .await
                    .map(|p| p.moved)?;
                Ok(json!({ "moved": moved }))
            }
            "signInPhone" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let keep = keep_from(cmd)?.ok_or_else(|| bad("signInPhone takes keep"))?;
                let client = self.tenant()?.sign_in(field(cmd, "user")?, keep).await?;
                let address = client.address().to_string();
                self.clients.insert(id, client);
                Ok(json!({ "address": address }))
            }
            "recoverOnThisPhone" => {
                let id = field(cmd, "id")?.to_owned();
                self.forget(&id).await;
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let typed: Vec<String> = cmd["words"]
                    .as_array()
                    .and_then(|a| a.iter().map(|w| w.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| bad("words is a list of strings"))?;
                let client = self
                    .tenant()?
                    .recover_on_this_phone(
                        field(cmd, "user")?,
                        &typed,
                        keep_from(cmd)?,
                        Arc::new(key),
                    )
                    .await?;
                let address = client.address().to_string();
                self.clients.insert(id, client);
                Ok(json!({ "address": address }))
            }
            "newLinkCode" | "linkNumbers" | "finishLink"
                if self.moves.contains_key(field(cmd, "id")?) =>
            {
                let id = field(cmd, "id")?.to_owned();
                let moving = &self.moves[&id];
                match field(cmd, "op")? {
                    "newLinkCode" => Ok(json!({ "code": moving.new_code().await? })),
                    "linkNumbers" => Ok(json!({ "numbers": moving.numbers().await? })),
                    _ => {
                        let Some(client) = moving.finish().await? else {
                            return Ok(json!({ "address": null }));
                        };
                        self.moves.remove(&id);
                        let address = client.address().to_string();
                        self.clients.insert(id, client);
                        Ok(json!({ "address": address }))
                    }
                }
            }
            "newLinkCode" | "linkNumbers" | "finishLink" => {
                let id = field(cmd, "id")?.to_owned();
                let link = self
                    .computers
                    .get(&id)
                    .ok_or_else(|| bad("signInComputer first"))?;
                match field(cmd, "op")? {
                    "newLinkCode" => Ok(json!({ "code": link.new_code().await? })),
                    "linkNumbers" => Ok(json!({ "numbers": link.numbers().await? })),
                    _ => {
                        let Some(client) = link.finish().await? else {
                            return Ok(json!({ "address": null }));
                        };
                        self.computers.remove(&id);
                        let address = client.address().to_string();
                        self.clients.insert(id, client);
                        Ok(json!({ "address": address }))
                    }
                }
            }
            "addComputer" => {
                let id = field(cmd, "id")?.to_owned();
                let pending = self.client(&id)?.devices().add(field(cmd, "code")?).await?;
                self.links.insert(id, pending);
                Ok(json!({}))
            }
            "computerState" => {
                let state = self
                    .client(field(cmd, "id")?)?
                    .devices()
                    .profile()
                    .await
                    .map(|p| p.computer_state)?;
                Ok(json!({ "state": state.map(|s| match s {
                    tacenta_client::ComputerState::SignedIn => "signedIn",
                    tacenta_client::ComputerState::EndingSoon => "endingSoon",
                    tacenta_client::ComputerState::Removed => "removed",
                    tacenta_client::ComputerState::SignedOutHere => "signedOutHere",
                    _ => "signedOut",
                }) }))
            }
            "renewalDue" => {
                let due = self
                    .client(field(cmd, "id")?)?
                    .devices()
                    .profile()
                    .await
                    .map(|p| p.renewal_due)?;
                Ok(json!({ "due": due }))
            }
            "keepSignedIn" | "removeComputer" => {
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let devices = self.client(field(cmd, "id")?)?.devices();
                if field(cmd, "op")? == "keepSignedIn" {
                    devices.keep_signed_in(&key).await?;
                } else {
                    devices.remove(&key).await?;
                }
                Ok(json!({}))
            }
            "signOutComputer" => {
                self.client(field(cmd, "id")?)?.devices().sign_out().await?;
                Ok(json!({}))
            }
            "advanceClock" => {
                let minutes = cmd["minutes"]
                    .as_u64()
                    .ok_or_else(|| malformed("minutes is a whole number"))?;
                self.client(field(cmd, "id")?)?
                    .advance_clock(minutes)
                    .await?;
                Ok(json!({}))
            }
            "linkedComputer" => {
                let found = self
                    .client(field(cmd, "id")?)?
                    .devices()
                    .profile()
                    .await
                    .map(|p| p.computer)?;
                Ok(json!({ "address": found.map(|a| a.to_string()) }))
            }
            "linkReady" | "confirmLink" => {
                let id = field(cmd, "id")?.to_owned();
                let pending = self
                    .links
                    .get(&id)
                    .ok_or_else(|| bad("addComputer first"))?;
                if field(cmd, "op")? == "linkReady" {
                    return Ok(json!({ "ready": pending.ready().await? }));
                }
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                let outcome = match pending.confirm(field(cmd, "numbers")?, &key).await? {
                    tacenta_client::LinkOutcome::Linked => "linked",
                    tacenta_client::LinkOutcome::TryAgain => "tryAgain",
                    _ => "stopped",
                };
                Ok(json!({ "outcome": outcome }))
            }
            "checkByCall" => {
                let id = field(cmd, "id")?.to_owned();
                let user = field(cmd, "user")?.to_owned();
                let call = self.client(&id)?.contacts().check_by_call(&user).await?;
                self.calls.insert((id, user), call);
                Ok(json!({}))
            }
            "callNumbers" | "confirmCall" => {
                let key = (field(cmd, "id")?.to_owned(), field(cmd, "user")?.to_owned());
                let call = self
                    .calls
                    .get(&key)
                    .ok_or_else(|| bad("checkByCall first"))?;
                if field(cmd, "op")? == "callNumbers" {
                    return Ok(json!({ "numbers": call.numbers().await? }));
                }
                let outcome = match call.confirm(field(cmd, "numbers")?).await? {
                    tacenta_client::CallOutcome::Checked => "checked",
                    tacenta_client::CallOutcome::TryAgain => "tryAgain",
                    _ => "noMatch",
                };
                Ok(json!({ "outcome": outcome }))
            }
            "alerts" => {
                let alerts = self.client(field(cmd, "id")?)?.alerts().await?;
                let alerts: Vec<_> = alerts
                    .into_iter()
                    .map(|a| json!({ "id": a.id, "kind": a.kind, "user": a.user }))
                    .collect();
                Ok(json!({ "alerts": alerts }))
            }
            "publishNextList" => {
                let scalar: [u8; 32] = hex::decode(field(cmd, "scalar")?)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("a scalar is 64 hex digits"))?;
                let key = SoftwareAccountSigner::from_scalar(&scalar)
                    .ok_or_else(|| bad("not a P-256 scalar"))?;
                self.client(field(cmd, "id")?)?
                    .publish_next_list(&key)
                    .await?;
                Ok(json!({}))
            }
            "acknowledgeAlert" => {
                let client = self.client(field(cmd, "id")?)?;
                client.acknowledge_alert(field(cmd, "alert")?).await?;
                Ok(json!({}))
            }
            "check" => {
                let key = (field(cmd, "id")?.to_owned(), field(cmd, "user")?.to_owned());
                let check = self
                    .checks
                    .get(&key)
                    .ok_or_else(|| bad("verifyCode first"))?;
                check.scan(field(cmd, "code")?).await?;
                check
                    .confirm(match cmd.get("met").and_then(Value::as_str) {
                        Some("video") => tacenta_client::Met::Video,
                        Some("inPerson") => tacenta_client::Met::InPerson,
                        _ => return Err(bad("met: inPerson or video")),
                    })
                    .await?;
                self.checks.remove(&key);
                Ok(json!({}))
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
