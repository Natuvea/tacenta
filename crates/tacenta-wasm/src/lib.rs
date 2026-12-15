//! The TypeScript head's WebAssembly module (decision 0090).
//!
//! What crosses the boundary is small on purpose: JavaScript fetches the
//! service document (its own `fetch`, under Node's TLS), opens a
//! WebSocket per service when asked, and pushes the bytes it receives into
//! a [`Channel`]; everything above the bytes, the four protocols, the
//! sessions, the persisted state, is the same Rust the native clients run.
//!
//! The JavaScript side supplies one function, `open(url, channel)`, which
//! must return an object with `send(bytes)` and `close()`. Bytes the socket
//! receives go to `channel.push(bytes)`; when the socket closes,
//! `channel.close()`.
//!
//! A handle built with [`TacentaHandle::connect`] holds the document to the
//! same rule the native client applies (`TenantHandle::from_discovered`):
//! over an https origin it may not turn TLS off, name another domain, or
//! offer a carriage that is not `wss://` on that domain, so credentials
//! cannot be steered by a compromised gateway any more than a native
//! client's can.
//!
//! What it exports is the app surface of decision 0157, built from the same
//! engine the native facade wraps. The state sink and the secure store are
//! JavaScript promises here, so this module does the saving the native
//! facade leaves to its synchronous sink, at the same moments.

use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;

use futures_util::FutureExt;
use futures_util::future::{LocalBoxFuture, Shared};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use js_sys::{Function, Reflect, Uint8Array};
use std::collections::VecDeque;
use tacenta_client::{
    ClientTls, Connecting, Connector, Content, DefaultClient, DeviceAddr, Location, PaymentRequest,
    SecureStore, SecureStoreError, ServiceDocument, TenantHandle,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;

/// The receiving end of one socket, handed to JavaScript: push what the
/// socket receives, close when it closes.
#[wasm_bindgen]
pub struct Channel {
    incoming: mpsc::Sender<Option<Vec<u8>>>,
    /// Set when the socket closed with the gateway's rate-limit code.
    refused: Arc<AtomicBool>,
}

/// How many messages may wait unread on one socket. The JavaScript WebSocket
/// offers no receive backpressure, so this is the bound on what a server can
/// make the process hold; a reader that falls this far behind is a closed connection.
const INBOUND_QUEUE: usize = 1024;

#[wasm_bindgen]
impl Channel {
    /// Bytes the socket received. Taken by value: wasm-bindgen builds the
    /// vector straight from the JavaScript array, one copy rather than two.
    pub fn push(&self, bytes: Vec<u8>) {
        if self.incoming.try_send(Some(bytes)).is_err() {
            // Full, or the reader is gone: end the stream rather than grow.
            // Dropping the sender is the close the reader sees.
            let _ = self.incoming.try_send(None);
        }
    }

    /// The socket closed, with the close event's code (none for an error).
    pub fn close(&self, code: Option<u16>) {
        if code == Some(tacenta_transport::CLOSE_RATE_LIMITED) {
            self.refused.store(true, Ordering::SeqCst);
        }
        let _ = self.incoming.try_send(None);
    }
}

/// A byte stream over a JavaScript socket: reads drain what the
/// [`Channel`] was pushed, writes are queued for a pump that calls the
/// socket's `send`. Both halves are plain queues, so the stream is `Send`
/// even though the JavaScript objects behind it are not.
struct JsStream {
    incoming: mpsc::Receiver<Option<Vec<u8>>>,
    /// The last message received, and how much of it readers have taken:
    /// a cursor rather than a drain, so reading a frame's four-byte length
    /// prefix does not move the whole body.
    pending: Vec<u8>,
    taken: usize,
    eof: bool,
    refused: Arc<AtomicBool>,
    outgoing: mpsc::UnboundedSender<Option<Vec<u8>>>,
}

impl AsyncRead for JsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.taken < self.pending.len() {
                let rest = &self.pending[self.taken..];
                let n = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..n]);
                self.taken += n;
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                if self.refused.load(Ordering::SeqCst) {
                    return Poll::Ready(Err(tacenta_transport::rate_limited()));
                }
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.incoming.poll_recv(cx)) {
                Some(Some(bytes)) => {
                    self.pending = bytes;
                    self.taken = 0;
                }
                Some(None) | None => self.eof = true,
            }
        }
    }
}

impl AsyncWrite for JsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.outgoing
            .send(Some(buf.to_vec()))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "socket closed"))?;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.outgoing.send(None);
        Poll::Ready(Ok(()))
    }
}

/// The JavaScript `open` function, kept on this thread (it is not `Send`)
/// and reached through a request queue so the [`Connector`] can be.
struct JsOpener {
    open: Function,
    base: String,
}

impl JsOpener {
    /// Open one socket: call `open(url, channel)`, wire its `send` and
    /// `close` to a pump on the event loop, return the stream.
    fn open(&self, service: &str) -> std::io::Result<JsStream> {
        let url = format!("{}/{service}", self.base.trim_end_matches('/'));
        let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let refused = Arc::new(AtomicBool::new(false));
        let channel = Channel {
            incoming: in_tx,
            refused: refused.clone(),
        };
        let socket = self
            .open
            .call2(&JsValue::NULL, &JsValue::from_str(&url), &channel.into())
            .map_err(|e| js_err("open", e))?;
        let send = Reflect::get(&socket, &JsValue::from_str("send"))
            .ok()
            .and_then(|f| f.dyn_into::<Function>().ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "open() returned no send()",
                )
            })?;
        let close = Reflect::get(&socket, &JsValue::from_str("close"))
            .ok()
            .and_then(|f| f.dyn_into::<Function>().ok());
        wasm_bindgen_futures::spawn_local(async move {
            while let Some(item) = out_rx.recv().await {
                match item {
                    Some(bytes) => {
                        let array = Uint8Array::from(bytes.as_slice());
                        if send.call1(&socket, &array).is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            if let Some(close) = close {
                let _ = close.call0(&socket);
            }
        });
        Ok(JsStream {
            incoming: in_rx,
            pending: Vec::new(),
            taken: 0,
            eof: false,
            refused,
            outgoing: out_tx,
        })
    }
}

/// The [`Connector`] the handle dials through: requests cross to the
/// thread-bound opener over a queue, answered by a pump on the event loop.
struct JsConnector {
    requests: mpsc::UnboundedSender<(
        String,
        tokio::sync::oneshot::Sender<std::io::Result<JsStream>>,
    )>,
}

impl JsConnector {
    fn new(open: Function, base: String) -> JsConnector {
        let (tx, mut rx) = mpsc::unbounded_channel::<(String, tokio::sync::oneshot::Sender<_>)>();
        let opener = JsOpener { open, base };
        wasm_bindgen_futures::spawn_local(async move {
            while let Some((service, reply)) = rx.recv().await {
                let _ = reply.send(opener.open(&service));
            }
        });
        JsConnector { requests: tx }
    }
}

impl Connector for JsConnector {
    fn open(&self, service: &str) -> Connecting {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let sent = self.requests.send((service.to_owned(), reply_tx));
        Box::pin(async move {
            sent.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "opener gone"))?;
            let stream = reply_rx.await.map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "opener dropped the request")
            })??;
            Ok(Box::new(stream) as Box<dyn tacenta_client::ByteStream>)
        })
    }
}

fn js_err(what: &str, e: JsValue) -> std::io::Error {
    std::io::Error::other(format!(
        "{what}: {}",
        e.as_string().unwrap_or_else(|| format!("{e:?}"))
    ))
}

/// A thrown value JavaScript can branch on: a real `Error` (so it carries a
/// stack and `instanceof Error` holds even where the TypeScript head has
/// not wrapped it) named `TacentaError`, with a `kind` property that is one
/// of the kinds every head shares (decision 0090); the TypeScript head turns
/// it into its own `TacentaError` class.
fn err_kind(kind: &str, message: impl std::fmt::Display) -> JsValue {
    let out = js_sys::Error::new(&message.to_string());
    out.set_name("TacentaError");
    let _ = Reflect::set(&out, &JsValue::from_str("kind"), &JsValue::from_str(kind));
    out.into()
}

/// The client's error, with its kind.
fn err(e: tacenta_client::Error) -> JsValue {
    err_kind(e.kind().as_str(), e)
}

/// The kind [`err_kind`] set on a raised error, if it is one of ours.
fn kind_of(e: &JsValue) -> Option<String> {
    Reflect::get(e, &JsValue::from_str("kind"))
        .ok()
        .and_then(|k| k.as_string())
}

/// One tenant's handle: the API key, the service document JavaScript
/// fetched, and the socket opener. The TypeScript head presents it as
/// `Tenant`.
#[wasm_bindgen]
pub struct TacentaHandle {
    inner: TenantHandle,
    #[cfg(feature = "harness")]
    connector: Arc<JsConnector>,
}

#[wasm_bindgen]
impl TacentaHandle {
    /// Build a handle from the document fetched from `document_url`, holding
    /// the document to what a document from that origin may say (the native
    /// client's rule), and reaching the services through `open` at the
    /// document's `ws` base URL.
    pub async fn connect(
        api_key: String,
        document_url: String,
        document_json: String,
        open: Function,
    ) -> Result<TacentaHandle, JsValue> {
        require_node()?;
        let doc: ServiceDocument =
            serde_json::from_str(&document_json).map_err(|e| err_kind("discovery", e))?;
        // The guarded path: the same check, error text and tests as native.
        let guarded =
            TenantHandle::from_discovered(&api_key, &document_url, &doc, &ClientTls::web_pki())
                .await
                .map_err(err)?;
        let base = doc.ws.clone().ok_or_else(|| {
            err_kind(
                "discovery",
                "the service document offers no websocket carriage",
            )
        })?;
        let connector = Arc::new(JsConnector::new(open, base));
        let inner = guarded.with_connector(connector.clone());
        #[cfg(not(feature = "harness"))]
        drop(connector);
        Ok(TacentaHandle {
            inner,
            #[cfg(feature = "harness")]
            connector,
        })
    }

    /// Create a tenant on the server behind this handle and return its API
    /// key: the harness's way to start from an empty server. Not built into
    /// the published package.
    #[cfg(feature = "harness")]
    #[wasm_bindgen(js_name = signUpTenant)]
    pub async fn sign_up_tenant(
        &self,
        username: String,
        email: String,
        password: String,
    ) -> Result<String, JsValue> {
        use tacenta_accounts::AccountResponse;
        let stream = self
            .connector
            .open("accounts")
            .await
            .map_err(|e| err_kind("network", e))?;
        let mut accounts = tacenta_transport::AccountConnection::establish(stream)
            .await
            .map_err(|e| err_kind("network", e))?;
        match accounts
            .sign_up_tenant(&username, &email, &password)
            .await
            .map_err(|e| err_kind("network", e))?
        {
            AccountResponse::TenantCreated { api_key, .. } => Ok(api_key),
            AccountResponse::ServerError => {
                Err(err_kind("serverFailure", "tenant signup: server error"))
            }
            AccountResponse::RateLimited => {
                Err(err_kind("rateLimited", "tenant signup: rate limited"))
            }
            other => Err(err_kind(
                "signUpRefused",
                format!("tenant signup refused: {other:?}"),
            )),
        }
    }

    /// Create a user in this tenant.
    #[wasm_bindgen(js_name = signUp)]
    pub async fn sign_up(&self, username: String, password: String) -> Result<(), JsValue> {
        self.inner.sign_up(&username, &password).await.map_err(err)
    }

    /// Sign a user in on this device. With a `sink` and a `store` the state
    /// is kept, sealed: resumed from what the sink loads, or started fresh
    /// and saved at once. With neither, nothing is kept.
    #[wasm_bindgen(js_name = signIn)]
    pub async fn sign_in(
        &self,
        username: String,
        password: String,
        sink: JsValue,
        store: JsValue,
    ) -> Result<Client, JsValue> {
        let keep = match (
            sink.is_undefined() || sink.is_null(),
            store.is_undefined() || store.is_null(),
        ) {
            (true, true) => None,
            (false, false) => Some((sink, store)),
            _ => {
                return Err(err_kind(
                    "invalidArgument",
                    "keeping state takes both a sink and a store",
                ));
            }
        };
        let signer = Rc::new(Signer {
            handle: self.inner.clone(),
            username,
            password: RefCell::new(zeroize::Zeroizing::new(password)),
            unconfirmed: RefCell::new(None),
            keep,
        });
        let (engine, hook) = signer.sign_in().await?;
        Ok(Client::new(engine, hook, signer))
    }
}

/// What a sign-in needs, kept so the client can sign in again by itself
/// after the directory catches an older state (as the native facade does).
struct Signer {
    handle: TenantHandle,
    username: String,
    /// Replaced by `Client.changePassword`.
    password: RefCell<zeroize::Zeroizing<String>>,
    /// A new password whose change ended without an answer: tried if
    /// `password` is refused, and kept if it signs in (as the native facade
    /// does, decision 0169).
    unconfirmed: RefCell<Option<zeroize::Zeroizing<String>>>,
    keep: Option<(JsValue, JsValue)>,
}

impl Signer {
    async fn sign_in(&self) -> Result<(DefaultClient, Option<Rc<SealedHook>>), JsValue> {
        let password = self.password.borrow().clone();
        let refused = match self.sign_in_as(&password).await {
            Err(e)
                if kind_of(&e).as_deref()
                    == Some(tacenta_client::ErrorKind::SignInRefused.as_str()) =>
            {
                e
            }
            other => return other,
        };
        let Some(candidate) = self.unconfirmed.borrow_mut().take() else {
            return Err(refused);
        };
        let signed_in = self.sign_in_as(&candidate).await?;
        *self.password.borrow_mut() = candidate;
        Ok(signed_in)
    }

    /// A refusal means nothing changed; any other failure may have come
    /// after the change was made.
    fn note_change(&self, new: String, outcome: &Result<(), tacenta_client::Error>) {
        use tacenta_client::ErrorKind;
        let new = zeroize::Zeroizing::new(new);
        match outcome.as_ref().map_err(|e| e.kind()) {
            Ok(()) => {
                *self.password.borrow_mut() = new;
                *self.unconfirmed.borrow_mut() = None;
            }
            Err(
                ErrorKind::SignInRefused
                | ErrorKind::WeakPassword
                | ErrorKind::RateLimited
                | ErrorKind::InvalidArgument,
            ) => {}
            Err(_) => *self.unconfirmed.borrow_mut() = Some(new),
        }
    }

    async fn sign_in_as(
        &self,
        password: &str,
    ) -> Result<(DefaultClient, Option<Rc<SealedHook>>), JsValue> {
        let user = self.username.as_str();
        let Some((sink, store)) = &self.keep else {
            let engine = self.handle.sign_in(user, password).await.map_err(err)?;
            return Ok((engine, None));
        };
        let hook = SealedHook::load(store.clone()).await?;
        let loaded = load_from_sink(sink).await?;
        // A pending identity is saved before the device is bound; its
        // failure comes back here with its own kind, not as a sink error.
        let failed_save = std::cell::RefCell::new(None);
        let failed = &failed_save;
        let signed_in = self
            .handle
            .sign_in_kept(
                user,
                password,
                loaded,
                hook.cache.clone(),
                |bytes| async move {
                    match save_to_sink(sink, &bytes).await {
                        Ok(()) => Ok(()),
                        Err(e) => {
                            failed.replace(Some(e));
                            Err(tacenta_client::Error::StateSink(
                                "the pending identity".into(),
                            ))
                        }
                    }
                },
            )
            .await;
        let mut engine = match signed_in {
            Ok(engine) => engine,
            Err(e) => return Err(failed_save.take().unwrap_or_else(|| err(e))),
        };
        // Receipts go out after this head's own save, like any send.
        engine.host_saves();
        // Saves now: a fresh identity, or the state a recovery from an older
        // one left, replaces what the sink held before anything is sent.
        let hook = Rc::new(hook);
        let state = sink_state(&engine, Some(hook.clone())).await?;
        save_to_sink(sink, &state).await?;
        engine.state_saved();
        Ok((engine, Some(hook)))
    }
}

/// Call `sink.load()`: the bytes saved last, or `None`. What it raises is
/// kind `state`, and stops the sign-in rather than start a new identity.
async fn load_from_sink(sink: &JsValue) -> Result<Option<Vec<u8>>, JsValue> {
    let method = Reflect::get(sink, &JsValue::from_str("load"))
        .ok()
        .and_then(|m| m.dyn_into::<Function>().ok())
        .ok_or_else(|| err_kind("invalidArgument", "the state sink has no method load"))?;
    let returned = method.call0(sink).map_err(load_failure)?;
    let loaded = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&returned))
        .await
        .map_err(load_failure)?;
    if loaded.is_undefined() || loaded.is_null() {
        return Ok(None);
    }
    let bytes = loaded.dyn_into::<Uint8Array>().map_err(|_| {
        err_kind(
            "state",
            "the state sink's load must return a Uint8Array or null",
        )
    })?;
    Ok(Some(bytes.to_vec()))
}

fn load_failure(raised: JsValue) -> JsValue {
    err_kind(
        "state",
        format!("the state could not be loaded: {}", js_message(&raised)),
    )
}

/// The native facade's resend tick, in milliseconds.
const RESEND_TICK_MS: i32 = 2000;

/// Wait `ms` on JavaScript's own timer.
async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        let set_timeout = Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|f| f.dyn_into::<Function>().ok());
        if let Some(set_timeout) = set_timeout {
            let _ = set_timeout.call2(&JsValue::NULL, &resolve, &JsValue::from(ms));
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// The directory caught an older state after sign-in: sign in again.
fn rolled_back(e: &tacenta_client::Error) -> bool {
    matches!(
        e,
        tacenta_client::Error::Directory(tacenta_client::DirResponse::RolledBack)
    )
}

/// What arrives, as JavaScript sees it: `kind` is `"message"` (with
/// `content`, as JSON, and `id`), `"unreadable"` (a message from `from`
/// arrived and could not be read), `"delivered"` (the message `id` that
/// this device sent arrived on `to`'s device; `from` is this device;
/// decision 0166) or `"sessionsReset"` (this device's sessions were
/// discarded at sign-in; `from` is this device).
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct Incoming {
    pub kind: String,
    pub from: String,
    pub to: Option<String>,
    pub content: Option<String>,
    pub id: Option<String>,
}

fn invalid(message: &str) -> JsValue {
    err_kind("invalidArgument", message)
}

/// Content from the TypeScript head's JSON (decision 0159): `kind`, and the
/// kind's fields, with a custom content's `data` in hex. Only the shape is
/// checked here; the rules are the client's, the same for every head.
fn content_from_json(json: &str) -> Result<Content, JsValue> {
    use serde_json::Value;
    let v: Value = serde_json::from_str(json).map_err(|_| invalid("content is not valid"))?;
    let string = |name: &str| -> Result<String, JsValue> {
        v[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid(&format!("{name} must be a string")))
    };
    let optional = |name: &str| -> Result<Option<String>, JsValue> {
        match &v[name] {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.clone())),
            _ => Err(invalid(&format!("{name} must be a string"))),
        }
    };
    // A number that is not finite arrives as null (JSON has no NaN), and
    // the client refuses it as out of range.
    let degrees = |name: &str| v[name].as_f64().unwrap_or(f64::NAN);
    Ok(match v["kind"].as_str() {
        Some("text") => Content::Text(string("text")?),
        Some("location") => Content::Location(Location {
            latitude: degrees("latitude"),
            longitude: degrees("longitude"),
            accuracy_meters: match &v["accuracyMeters"] {
                Value::Null => None,
                n => Some(
                    n.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| invalid("accuracyMeters is a whole number of metres"))?,
                ),
            },
            label: optional("label")?,
        }),
        Some("paymentRequest") => Content::PaymentRequest(PaymentRequest {
            // Not a whole number, or below zero: 0, which the client refuses.
            amount: v["amount"].as_u64().unwrap_or(0),
            currency: string("currency")?,
            memo: optional("memo")?,
            reference: optional("reference")?,
        }),
        Some("custom") => Content::Custom {
            name: string("name")?,
            data: from_hex(&string("data")?).ok_or_else(|| invalid("data must be bytes"))?,
        },
        Some("unsupported") => Content::Unsupported,
        _ => return Err(invalid("content has no kind this version knows")),
    })
}

fn content_to_json(content: &Content) -> String {
    use serde_json::json;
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
            json!({ "kind": "custom", "name": name, "data": to_hex(data) })
        }
        Content::Unsupported => json!({ "kind": "unsupported" }),
    }
    .to_string()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn shown(a: &DeviceAddr) -> String {
    format!("{}/{}", a.user, a.device)
}

/// A signed-in client. Methods are asynchronous and take turns on the
/// underlying client; JavaScript sees promises.
#[wasm_bindgen]
pub struct Client {
    inner: Rc<tokio::sync::Mutex<DefaultClient>>,
    address: String,
    /// The secure store, when the state is kept.
    sealed: Rc<RefCell<Option<Rc<SealedHook>>>>,
    signer: Rc<Signer>,
    /// Set by `shutdown`; wakes a receive that is waiting for mail.
    closer: Rc<Closer>,
    /// What a poll returned and `next` has not yet given.
    pending: Rc<RefCell<VecDeque<Incoming>>>,
    /// The one `next` in flight, shared by every caller awaiting it, so an
    /// abandoned promise's item waits for the next call.
    inflight: Rc<RefCell<Option<Next>>>,
}

/// A client's closed flag and the wake-up for a receive waiting on mail.
#[derive(Default)]
struct Closer {
    closed: Cell<bool>,
    wake: tokio::sync::Notify,
}

fn closed_error() -> JsValue {
    err_kind("invalidArgument", "the client is shut down")
}

type Next = Shared<LocalBoxFuture<'static, Result<Option<Incoming>, JsValue>>>;

/// The notice owed when signing in discarded the sessions (decision 0078).
fn reset_notice(engine: &DefaultClient) -> Option<Incoming> {
    (engine.restore_outcome() == tacenta_client::RestoreOutcome::SessionsDiscarded).then(|| {
        Incoming {
            kind: "sessionsReset".to_owned(),
            from: shown(engine.address()),
            to: None,
            content: None,
            id: None,
        }
    })
}

/// The parts of a [`Client`] a `next` in flight holds.
#[derive(Clone)]
struct Parts {
    inner: Rc<tokio::sync::Mutex<DefaultClient>>,
    sealed: Rc<RefCell<Option<Rc<SealedHook>>>>,
    signer: Rc<Signer>,
    closer: Rc<Closer>,
    pending: Rc<RefCell<VecDeque<Incoming>>>,
}

impl Client {
    fn new(engine: DefaultClient, hook: Option<Rc<SealedHook>>, signer: Rc<Signer>) -> Client {
        let mut pending = VecDeque::new();
        if let Some(reset) = reset_notice(&engine) {
            pending.push_back(reset);
        }
        Client {
            address: shown(engine.address()),
            inner: Rc::new(tokio::sync::Mutex::new(engine)),
            sealed: Rc::new(RefCell::new(hook)),
            signer,
            closer: Rc::new(Closer::default()),
            pending: Rc::new(RefCell::new(pending)),
            inflight: Rc::new(RefCell::new(None)),
        }
    }

    fn parts(&self) -> Parts {
        Parts {
            inner: self.inner.clone(),
            sealed: self.sealed.clone(),
            signer: self.signer.clone(),
            closer: self.closer.clone(),
            pending: self.pending.clone(),
        }
    }

    fn open(&self) -> Result<(), JsValue> {
        if self.closer.closed.get() {
            return Err(closed_error());
        }
        Ok(())
    }
}

impl Parts {
    fn hook(&self) -> Option<Rc<SealedHook>> {
        self.sealed.borrow().clone()
    }

    fn sink(&self) -> Option<JsValue> {
        self.signer.keep.as_ref().map(|(sink, _)| sink.clone())
    }

    /// Sign in again in place of `engine`.
    async fn renew(&self, engine: &mut DefaultClient) -> Result<(), JsValue> {
        let (fresh, hook) = self.signer.sign_in().await?;
        *engine = fresh;
        *self.sealed.borrow_mut() = hook;
        // Ahead of anything already waiting: what follows is read under the
        // new sessions.
        if let Some(reset) = reset_notice(engine) {
            self.pending.borrow_mut().push_front(reset);
        }
        Ok(())
    }

    /// One poll, under the lock: save past what the app has had, send the
    /// receipts owed (each after a save), then take what is waiting.
    async fn poll(&self) -> Result<(tacenta_client::MailSignal, bool), JsValue> {
        let mut engine = self.inner.lock().await;
        let mut batch = None;
        for _ in 0..2 {
            if let Some(sink) = self.sink() {
                if engine.save_due() {
                    engine.confirm_handed();
                    let state = sink_state(&engine, self.hook()).await?;
                    save_to_sink(&sink, &state).await?;
                    engine.state_saved();
                }
                let hook = self.hook();
                engine
                    .send_receipts_saving(|state| {
                        let (sink, hook) = (sink.clone(), hook.clone());
                        async move {
                            let saved = async {
                                if let Some(hook) = &hook {
                                    hook.settle().await?;
                                }
                                save_to_sink(&sink, &state).await
                            };
                            saved
                                .await
                                .map_err(|e| tacenta_client::Error::StateSink(js_message(&e)))
                        }
                    })
                    .await
                    .map_err(err)?;
            }
            match engine.drain().await {
                Err(e) if rolled_back(&e) && batch.is_none() => {
                    self.renew(&mut engine).await?;
                }
                other => {
                    batch = Some(other.map_err(err)?);
                    break;
                }
            }
        }
        let batch = batch.unwrap_or_default();
        // Record the receive's advances, best effort, as the native client
        // does: the messages are decrypted and must be returned.
        if let Some(hook) = self.hook() {
            let _ = hook.settle().await;
        }
        let mut pending = self.pending.borrow_mut();
        pending.extend(engine.undecryptable().into_iter().map(|u| Incoming {
            kind: "unreadable".to_owned(),
            from: shown(&u.from),
            to: None,
            content: None,
            id: None,
        }));
        pending.extend(batch.into_iter().map(|m| Incoming {
            kind: "message".to_owned(),
            from: shown(&m.from),
            to: None,
            content: Some(content_to_json(&tacenta_client::decode_content(
                &m.plaintext,
            ))),
            id: Some(m.id),
        }));
        let me = shown(engine.address());
        pending.extend(engine.delivered().into_iter().map(|(to, id)| Incoming {
            kind: "delivered".to_owned(),
            from: me.clone(),
            to: Some(shown(&to)),
            content: None,
            id: Some(id),
        }));
        Ok((engine.mail(), engine.unconfirmed_sends() > 0))
    }

    async fn next(self) -> Result<Option<Incoming>, JsValue> {
        loop {
            if self.closer.closed.get() {
                return Ok(None);
            }
            if let Some(item) = self.pending.borrow_mut().pop_front() {
                return Ok(Some(item));
            }
            let (mail, awaiting) = self.poll().await?;
            if !self.pending.borrow().is_empty() {
                continue;
            }
            let woken = self.closer.wake.notified();
            futures_util::pin_mut!(woken);
            if self.closer.closed.get() {
                return Ok(None);
            }
            let wait = mail.wait();
            futures_util::pin_mut!(wait);
            // While a sent message awaits its receipt, wake on a timer too,
            // so resends go on without other traffic (as natively).
            let tick = async {
                if awaiting {
                    sleep_ms(RESEND_TICK_MS).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            futures_util::pin_mut!(tick);
            let either = futures_util::future::select(wait, woken);
            futures_util::future::select(either, tick).await;
        }
    }
}

/// The bytes a sink saves: the sealed state, its counter first committed to
/// the store, when a secure store is attached; otherwise the plain state.
async fn sink_state(
    client: &DefaultClient,
    hook: Option<Rc<SealedHook>>,
) -> Result<Vec<u8>, JsValue> {
    if let Some(hook) = hook {
        hook.settle().await?;
    }
    client.state_for_sink().await.map_err(err)
}

/// Call `sink.save(state)` and await what it returns. A failure is kind
/// `state`.
async fn save_to_sink(sink: &JsValue, state: &[u8]) -> Result<(), JsValue> {
    let method = Reflect::get(sink, &JsValue::from_str("save"))
        .ok()
        .and_then(|m| m.dyn_into::<Function>().ok())
        .ok_or_else(|| err_kind("invalidArgument", "the state sink has no method save"))?;
    let bytes = js_sys::Uint8Array::from(state);
    let returned = method.call1(sink, &bytes).map_err(sink_failure)?;
    wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&returned))
        .await
        .map_err(sink_failure)?;
    Ok(())
}

/// What a sink raised, as kind `state`.
fn sink_failure(raised: JsValue) -> JsValue {
    err_kind(
        "state",
        format!("the state could not be saved: {}", js_message(&raised)),
    )
}

/// The message of a raised JavaScript value.
fn js_message(raised: &JsValue) -> String {
    Reflect::get(raised, &JsValue::from_str("message"))
        .ok()
        .and_then(|m| m.as_string())
        .or_else(|| raised.as_string())
        .unwrap_or_else(|| "the sink failed".to_owned())
}

#[wasm_bindgen]
impl Client {
    /// This client's address, `user/device`.
    pub fn address(&self) -> String {
        self.address.clone()
    }

    /// Look a username up in the tenant; the address to send to, or
    /// `undefined`.
    pub async fn find(&self, username: String) -> Result<Option<String>, JsValue> {
        self.open()?;
        let inner = self.inner.clone();
        let mut client = inner.lock().await;
        let found = client.find(&username).await.map_err(err)?;
        Ok(found.map(|c| shown(&c.address)))
    }

    /// Change this user's password (decision 0169): `current` as well as
    /// `newPassword`. Every other session ends. A wrong `current` is
    /// `signInRefused` (`rateLimited` after too many), a weak new one is
    /// `weakPassword`. This client carries on, and signs in again with the
    /// new one.
    #[wasm_bindgen(js_name = changePassword)]
    pub async fn change_password(
        &self,
        current: String,
        new_password: String,
    ) -> Result<(), JsValue> {
        self.open()?;
        let signer = self.signer.clone();
        let outcome = signer
            .handle
            .change_password(&signer.username, &current, &new_password)
            .await;
        signer.note_change(new_password, &outcome);
        outcome.map_err(err)
    }

    /// Send `content` (JSON, as `content_from_json` reads it) to `to`
    /// (`user/device`). Content that breaks a rule is refused with
    /// `invalidArgument` and nothing is sent. Kept and resent until the
    /// recipient's device confirms it. Returns the message's id, which a
    /// `"delivered"` item names when it arrives (decision 0166).
    pub async fn send(&self, to: String, content: String) -> Result<String, JsValue> {
        let content = content_from_json(&content)?;
        let body = tacenta_client::encode_content(&content).map_err(invalid)?;
        let body = body.as_slice();
        self.open()?;
        let to = parse_address(&to)?;
        let parts = self.parts();
        let mut client = parts.inner.lock().await;
        // A full outbox refuses before the store's counter is written
        // ahead, so a refusal commits nothing, as natively (decision 0166).
        if !client.has_room_for(&to) {
            return Err(err(tacenta_client::Error::OutboxFull));
        }
        for attempt in 0..2 {
            // With a store: the value the send will advance to is written
            // first, so it is stored before the message goes out (the native
            // rule). A store that cannot write fails the send, as natively.
            let hook = parts.hook();
            if let Some(hook) = &hook {
                hook.write_ahead(hook.cache.current().saturating_add(1))
                    .await?;
            }
            let sent = match parts.sink() {
                None => client.send(&to, body).await,
                // The state past this message is saved before it goes out
                // (decision 0153); a failed save sends nothing.
                Some(sink) => {
                    client
                        .send_saving(&to, body, move |state| async move {
                            let saved = async {
                                if let Some(hook) = &hook {
                                    hook.settle().await?;
                                }
                                save_to_sink(&sink, &state).await
                            };
                            saved
                                .await
                                .map_err(|e| tacenta_client::Error::StateSink(js_message(&e)))
                        })
                        .await
                }
            };
            match sent {
                // Refused before anything was kept: send on the new one.
                Err(e) if rolled_back(&e) && attempt == 0 => parts.renew(&mut client).await?,
                other => return other.map_err(err),
            }
        }
        unreachable!("the second attempt returns")
    }

    /// The next thing to arrive, waiting for it; `undefined` once the client
    /// is shut down.
    pub async fn next(&self) -> Result<Option<Incoming>, JsValue> {
        self.open()?;
        let pending = {
            let mut slot = self.inflight.borrow_mut();
            // A finished error nobody collected is not this call's answer.
            if slot
                .as_ref()
                .is_some_and(|pending| matches!(pending.peek(), Some(Err(_))))
            {
                *slot = None;
            }
            match slot.as_ref() {
                Some(pending) => pending.clone(),
                None => {
                    let pending: Next = self.parts().next().boxed_local().shared();
                    *slot = Some(pending.clone());
                    pending
                }
            }
        };
        let item = pending.await;
        // Delivered: the next call starts a fresh wait.
        let mut slot = self.inflight.borrow_mut();
        if slot.as_ref().is_some_and(|p| p.peek().is_some()) {
            *slot = None;
        }
        item
    }

    /// Stop: a `next` waiting for mail resolves with `undefined`, a drain
    /// already in progress finishes and its item waits, and every later call
    /// is refused. The connection is released when the client is
    /// garbage-collected.
    pub async fn shutdown(&self) {
        self.closer.closed.set(true);
        self.closer.wake.notify_waiters();
        // Wait out a drain that is under way, so this returns only once no
        // message can still be taken by this client.
        drop(self.inner.lock().await);
    }
}

/// What the cross-language harness needs beyond the app surface: built only
/// with the `harness` feature, never in the published package.
#[cfg(feature = "harness")]
#[wasm_bindgen]
impl Client {
    /// How many sent messages the recipients have not yet confirmed.
    #[wasm_bindgen(js_name = awaitingReceipt)]
    pub async fn awaiting_receipt(&self) -> u32 {
        let n = self.inner.lock().await.unconfirmed_sends();
        u32::try_from(n).unwrap_or(u32::MAX)
    }
}

/// The secure store as the client sees it: the key and the counter, read
/// from JavaScript once (the store's methods are asynchronous, the client's
/// hook is not) and kept here.
///
/// The counter's persistence stays exact because the binding writes it in
/// JavaScript at the points the native client commits it, before the call
/// continues:
/// - a `send` writes `current + 1` before the client runs, so the client's
///   one advance before the message goes out lands on a value already
///   stored (the native per-send rule);
/// - a receive writes the value it reached afterwards, best effort, as the
///   native client does;
/// - every save to the sink writes the current value before sealing, so
///   every sealed state that leaves the module carries a counter the store
///   holds.
struct CachedStore {
    key: [u8; 32],
    current: std::sync::atomic::AtomicU64,
}

impl CachedStore {
    fn current(&self) -> u64 {
        self.current.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Never lowers the value: a written-ahead value the client did not
    /// reach (a send that failed before its advance) is adopted, so the next
    /// sealed export cannot carry less than the store holds.
    fn raise_to(&self, value: u64) {
        self.current
            .fetch_max(value, std::sync::atomic::Ordering::SeqCst);
    }
}

impl SecureStore for CachedStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        Ok(self.key)
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.current())
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self
            .current
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .saturating_add(1))
    }
}

/// The store's counter, as a `u64`.
async fn read_counter(js: &JsValue) -> Result<u64, JsValue> {
    let counter = call_store(js, "rollbackCounter", &[]).await?;
    u64::try_from(js_sys::BigInt::from(counter.clone()))
        .ok()
        .filter(|_| counter.is_bigint())
        .ok_or_else(|| {
            err_kind(
                "state",
                "secure storage failed: rollbackCounter must return a non-negative bigint",
            )
        })
}

impl Drop for CachedStore {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

/// This module runs on Node only (decision 0150): refuse anywhere with a
/// page (`window`, `document`) or an extension runtime (`chrome.runtime`),
/// or without Node's `process.versions.node`. Checked in every handle
/// constructor, so a caller that skips the TypeScript head is refused too.
fn require_node() -> Result<(), JsValue> {
    let global = js_sys::global();
    let get =
        |o: &JsValue, k: &str| Reflect::get(o, &JsValue::from_str(k)).unwrap_or(JsValue::UNDEFINED);
    let page = !get(&global, "window").is_undefined() || !get(&global, "document").is_undefined();
    let chrome = get(&global, "chrome");
    let extension =
        !chrome.is_undefined() && !chrome.is_null() && !get(&chrome, "runtime").is_undefined();
    let process = get(&global, "process");
    let node = !process.is_undefined()
        && !process.is_null()
        && get(&get(&process, "versions"), "node").is_string();
    if page || extension || !node {
        return Err(err_kind(
            "unsupportedPlatform",
            "the Tacenta TypeScript SDK runs on Node only: a browser cannot keep keys or the rollback counter safe",
        ));
    }
    Ok(())
}

/// A JavaScript secure store and the cache the client holds of it.
struct SealedHook {
    js: JsValue,
    cache: Arc<CachedStore>,
    /// The highest value the JavaScript store has confirmed writing.
    written: Cell<u64>,
}

/// Call `store[name](...args)` and await the promise it returns.
async fn call_store(store: &JsValue, name: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let method = Reflect::get(store, &JsValue::from_str(name))
        .ok()
        .and_then(|m| m.dyn_into::<Function>().ok())
        .ok_or_else(|| {
            err_kind(
                "invalidArgument",
                format!("the secure store has no method {name}"),
            )
        })?;
    let list = js_sys::Array::new();
    for arg in args {
        list.push(arg);
    }
    let returned = method.apply(store, &list).map_err(store_failure)?;
    let promise = js_sys::Promise::resolve(&returned);
    wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(store_failure)
}

/// A store's own error: `storeUnavailable` if it says so (a keychain that
/// is locked, say), otherwise `state`, as on the native heads.
fn store_failure(raised: JsValue) -> JsValue {
    let kind = Reflect::get(&raised, &JsValue::from_str("kind"))
        .ok()
        .and_then(|k| k.as_string());
    let message = Reflect::get(&raised, &JsValue::from_str("message"))
        .ok()
        .and_then(|m| m.as_string())
        .unwrap_or_else(|| "the secure store failed".to_owned());
    if kind.as_deref() == Some("storeUnavailable") {
        err_kind(
            "storeUnavailable",
            format!("secure storage is not available: {message}"),
        )
    } else {
        err_kind("state", format!("secure storage failed: {message}"))
    }
}

impl SealedHook {
    /// Read the key and the counter from the JavaScript store.
    async fn load(js: JsValue) -> Result<SealedHook, JsValue> {
        let key = call_store(&js, "wrapKey", &[]).await?;
        let key = key
            .dyn_into::<Uint8Array>()
            .ok()
            .filter(|k| k.length() == 32)
            .ok_or_else(|| {
                err_kind(
                    "state",
                    "secure storage failed: wrapKey must return 32 bytes",
                )
            })?;
        let mut bytes = [0u8; 32];
        key.copy_to(&mut bytes);
        let counter = read_counter(&js).await?;
        Ok(SealedHook {
            js,
            cache: Arc::new(CachedStore {
                key: bytes,
                current: std::sync::atomic::AtomicU64::new(counter),
            }),
            written: Cell::new(counter),
        })
    }

    /// Have the JavaScript store write `value` ahead of the client reaching
    /// it (a send's one advance). The client's own count is left alone.
    async fn write_ahead(&self, value: u64) -> Result<(), JsValue> {
        if value > self.written.get() {
            call_store(
                &self.js,
                "commitRollbackCounter",
                &[js_sys::BigInt::from(value).into()],
            )
            .await?;
            // Read it back: the native client refuses a counter that did not
            // advance, and here the advance is the store's write, so a store
            // that resolved without keeping the value (or was reset under the
            // client) is refused the same way.
            let held = read_counter(&self.js).await?;
            if held < value {
                return Err(err_kind(
                    "state",
                    format!(
                        "the secure store's rollback counter did not advance ({held} after writing {value})"
                    ),
                ));
            }
            // Never lower: commits can resolve out of order.
            self.written.set(self.written.get().max(value));
        }
        Ok(())
    }

    /// Bring the store and the client's count level: the store holds what
    /// the client reached, and the client adopts a value written ahead that
    /// it did not reach (a send that failed before its advance), so a sealed
    /// export never carries less than the store holds.
    async fn settle(&self) -> Result<(), JsValue> {
        self.write_ahead(self.cache.current()).await?;
        self.cache.raise_to(self.written.get());
        Ok(())
    }
}

fn parse_address(s: &str) -> Result<DeviceAddr, JsValue> {
    let (user, device) = s
        .rsplit_once('/')
        .ok_or_else(|| err_kind("invalidArgument", "an address is user/device"))?;
    let device: u32 = device
        .parse()
        .map_err(|_| err_kind("invalidArgument", "an address is user/device"))?;
    if !(1..=255).contains(&device) {
        return Err(err_kind("invalidArgument", "a device number is 1 to 255"));
    }
    Ok(DeviceAddr::new(user, device))
}
