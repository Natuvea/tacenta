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
//! receives go to `channel.push(bytes)`, and how many of those sent it still
//! holds to `channel.held(bytes)`; when the socket closes, `channel.close()`.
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
use futures_util::task::AtomicWaker;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
    held: Arc<Held>,
}

/// What was written to a socket and has not left it, in bytes, and the
/// writer that waits for room.
#[derive(Default)]
struct Held {
    bytes: AtomicUsize,
    writer: AtomicWaker,
}

/// The most that one write takes, and how much a socket may hold before the
/// next one waits. The client ends a connection on which nothing moves while
/// an answer is owed, and what it sees move is what is taken here: a long
/// message taken whole would look like silence on a slow network.
const PIECE: usize = 16 * 1024;
const ROOM: usize = 2 * PIECE;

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

    /// How many bytes the socket holds that it has not sent: told after
    /// every `send`, and again as they go, down to nothing.
    pub fn held(&self, bytes: usize) {
        self.held.bytes.store(bytes, Ordering::SeqCst);
        self.held.writer.wake();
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
/// socket's `send`, and wait while the socket is full ([`ROOM`]). Both halves
/// are plain queues, so the stream is `Send` even though the JavaScript
/// objects behind it are not.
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
    held: Arc<Held>,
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
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.held.writer.register(cx.waker());
        if self.held.bytes.load(Ordering::SeqCst) >= ROOM {
            return Poll::Pending;
        }
        let buf = &buf[..buf.len().min(PIECE)];
        self.held.bytes.fetch_add(buf.len(), Ordering::SeqCst);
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
        let held = Arc::new(Held::default());
        let channel = Channel {
            incoming: in_tx,
            refused: refused.clone(),
            held: held.clone(),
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
            held,
        })
    }
}

/// The [`Connector`] a client dials through: requests cross to the
/// thread-bound opener over a queue, answered by a pump on the event loop.
struct JsConnector {
    requests: mpsc::UnboundedSender<(
        String,
        tokio::sync::oneshot::Sender<std::io::Result<JsStream>>,
    )>,
    /// The sockets opened, so that a client that stops can close them all:
    /// one left open keeps a Node program running. Weak, so that a stream
    /// the client drops still closes its socket.
    opened: Sockets,
}

type Sockets = Arc<Mutex<Vec<mpsc::WeakUnboundedSender<Option<Vec<u8>>>>>>;

impl JsConnector {
    fn new(open: Function, base: String) -> JsConnector {
        let (tx, mut rx) = mpsc::unbounded_channel::<(String, tokio::sync::oneshot::Sender<_>)>();
        let opener = JsOpener { open, base };
        let opened = Sockets::default();
        let ours = opened.clone();
        wasm_bindgen_futures::spawn_local(async move {
            while let Some((service, reply)) = rx.recv().await {
                let stream = opener.open(&service);
                if let Ok(stream) = &stream {
                    let mut opened = ours.lock().expect("one thread");
                    opened.retain(|s| s.strong_count() > 0);
                    opened.push(stream.outgoing.downgrade());
                }
                let _ = reply.send(stream);
            }
        });
        JsConnector {
            requests: tx,
            opened,
        }
    }

    /// Close every socket opened here.
    fn close(&self) {
        let mut opened = self.opened.lock().expect("one thread");
        for socket in opened.drain(..).filter_map(|s| s.upgrade()) {
            let _ = socket.send(None);
        }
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

/// [`err_kind`] with a `reason` property: the code an app matches on for a
/// security chip that cannot hold the key, or a store that is not reachable.
fn err_reason(kind: &str, message: impl std::fmt::Display, reason: &str) -> JsValue {
    let out = err_kind(kind, message);
    let _ = Reflect::set(
        &out,
        &JsValue::from_str("reason"),
        &JsValue::from_str(reason),
    );
    out
}

/// The client's error, with its kind, and its reason where it has one.
fn err(e: tacenta_client::Error) -> JsValue {
    match &e {
        tacenta_client::Error::DeviceNotSecureEnough(reason)
        | tacenta_client::Error::StoreUnavailable(reason) => {
            let reason = reason.clone();
            err_reason(e.kind().as_str(), e, &reason)
        }
        _ => err_kind(e.kind().as_str(), e),
    }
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
    /// What a client's own connector is made of.
    open: Function,
    base: String,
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
        let connector = Arc::new(JsConnector::new(open.clone(), base.clone()));
        Ok(TacentaHandle {
            inner: guarded.with_connector(connector),
            open,
            base,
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
        let stream = JsConnector::new(self.open.clone(), self.base.clone())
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

    /// Create a user with no phone, which no published build can (G6).
    #[cfg(feature = "harness")]
    #[wasm_bindgen(js_name = signUpWithoutPhone)]
    pub async fn sign_up_without_phone(
        &self,
        username: String,
        password: String,
    ) -> Result<(), JsValue> {
        self.inner.sign_up(&username, &password).await.map_err(err)
    }

    /// Sign a user with no phone in on this device (G6, harness builds
    /// only). With a `sink` and a `store` the state is kept, sealed:
    /// resumed from what the sink loads, or started fresh and saved at
    /// once. With neither, nothing is kept.
    #[cfg(feature = "harness")]
    #[wasm_bindgen(js_name = signInWithoutPhone)]
    pub async fn sign_in_without_phone(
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
        self.sign_in_on(username, password, keep, 1).await
    }
}

impl TacentaHandle {
    /// What one client signs in with, dialling through a connector of its
    /// own.
    fn signer(
        &self,
        username: String,
        password: String,
        keep: Option<(JsValue, JsValue)>,
        device: u8,
    ) -> Rc<Signer> {
        let connector = Arc::new(JsConnector::new(self.open.clone(), self.base.clone()));
        Rc::new(Signer {
            handle: self
                .inner
                .clone()
                .with_connector(connector.clone())
                .for_one_client(),
            connector,
            username,
            password: RefCell::new(zeroize::Zeroizing::new(password)),
            unconfirmed: RefCell::new(None),
            keep,
            device,
        })
    }

    async fn sign_in_on(
        &self,
        username: String,
        password: String,
        keep: Option<(JsValue, JsValue)>,
        device: u8,
    ) -> Result<Client, JsValue> {
        let signer = self.signer(username, password, keep, device);
        let (engine, hook) = signer.sign_in().await?;
        Ok(Client::new(engine, hook, signer))
    }
}

/// What a sign-in needs, kept so the client can sign in again by itself
/// after the directory catches an older state (as the native facade does).
struct Signer {
    handle: TenantHandle,
    /// What `handle` dials through; closed when the client shuts down.
    connector: Arc<JsConnector>,
    username: String,
    /// Replaced by `Client.changePassword`.
    password: RefCell<zeroize::Zeroizing<String>>,
    /// A new password whose change ended without an answer: tried if
    /// `password` is refused, and kept if it signs in (as the native facade
    /// does, decision 0169).
    unconfirmed: RefCell<Option<zeroize::Zeroizing<String>>>,
    keep: Option<(JsValue, JsValue)>,
    /// The device number; `0` has the server assign one (decision 0162).
    device: u8,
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
    #[cfg(feature = "harness")]
    fn note_change<T>(&self, new: String, outcome: &Result<T, tacenta_client::Error>) {
        use tacenta_client::ErrorKind;
        let new = zeroize::Zeroizing::new(new);
        match outcome.as_ref().map_err(|e| e.kind()) {
            Ok(_) => {
                *self.password.borrow_mut() = new;
                *self.unconfirmed.borrow_mut() = None;
            }
            Err(
                ErrorKind::SignInRefused
                | ErrorKind::WeakPassword
                | ErrorKind::RateLimited
                | ErrorKind::InvalidArgument
                | ErrorKind::NeedsPhone
                | ErrorKind::StoreUnavailable,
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
            let engine = self
                .handle
                .sign_in_device(user, password, self.device)
                .await
                .map_err(err)?;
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
            .sign_in_kept_device(
                user,
                password,
                self.device,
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
        hook.save(sink, &engine.state_for_sink().await.map_err(err)?)
            .await?;
        engine.state_saved();
        Ok((engine, Some(hook)))
    }
}

/// The card the 13 words typed make, or why they are refused. The words
/// name the card, not the account (decision 0162, increment 14).
#[cfg(feature = "harness")]
fn parse_card(words: &[String]) -> Result<std::sync::Arc<tacenta_client::RecoveryKey>, JsValue> {
    use tacenta_client::{RecoveryWords, WordsError};
    let parsed = RecoveryWords::parse_alone(words).map_err(|e| {
        err_kind(
            "invalidArgument",
            match e {
                WordsError::Count(_) => "type all 13 words",
                WordsError::NotOnList(_) => "a word is not on the list: check its spelling",
                _ => "these are not your secret words",
            },
        )
    })?;
    Ok(std::sync::Arc::new(parsed.recovery_key()))
}

#[cfg(feature = "harness")]
impl Signer {
    /// Bind a new phone by the recovery key its words make (decision 0162,
    /// increments 12 and 14), keeping state as `sign_in_as` does.
    async fn sign_in_by_words(
        &self,
        recovery: std::sync::Arc<tacenta_client::RecoveryKey>,
    ) -> Result<(DefaultClient, Option<Rc<SealedHook>>), JsValue> {
        let user = self.username.as_str();
        let Some((sink, store)) = &self.keep else {
            let engine = self
                .handle
                .sign_in_by_words(user, recovery)
                .await
                .map_err(err)?;
            return Ok((engine, None));
        };
        let hook = SealedHook::load(store.clone()).await?;
        let loaded = load_from_sink(sink).await?;
        let failed_save = std::cell::RefCell::new(None);
        let failed = &failed_save;
        let signed_in = self
            .handle
            .sign_in_by_words_kept(
                user,
                recovery,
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
        engine.host_saves();
        let hook = Rc::new(hook);
        hook.save(sink, &engine.state_for_sink().await.map_err(err)?)
            .await?;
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
const RESEND_TICK_MS: u32 = 2000;

/// The native facade's listen tick, in milliseconds: a receive that is only
/// waiting asks this often, so that a connection the network forgot is
/// noticed.
const LISTEN_TICK_MS: u32 = 30_000;

/// The directory caught an older state after sign-in: sign in again.
fn rolled_back(e: &tacenta_client::Error) -> bool {
    matches!(
        e,
        tacenta_client::Error::Directory(tacenta_client::DirResponse::RolledBack)
    )
}

/// What arrives, as JavaScript sees it. `from` and `to` are people,
/// `tenant/name`. `kind` is one of:
///
/// - `"message"`: someone wrote to you. `from`, `content` (as JSON), `id`.
/// - `"sent"`: you wrote it on your other device. `to`, `content` (as
///   JSON), and the `id` that `send` returned there.
/// - `"delivered"`: it arrived. The message `id` that this device sent is
///   on one of `to`'s devices (decision 0166).
/// - `"unreadable"`: a message from `from` arrived and could not be read.
/// - `"sessionsReset"`: this device's sessions were discarded at sign-in.
///
/// `from` is this user where nobody else is named.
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
/// underlying client; JavaScript sees promises. Every field is shared, so a
/// clone is the same client.
#[wasm_bindgen]
#[derive(Clone)]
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
            from: engine.address().user.clone(),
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
    /// Where to save and the store to save under, when the state is kept.
    fn saver(&self) -> Option<Saver> {
        let (sink, _) = self.signer.keep.as_ref()?;
        Some(Saver {
            sink: sink.clone(),
            hook: self.sealed.borrow().clone()?,
            raised: Rc::default(),
        })
    }

    /// Save to the app's sink now, for a change the person made (the first
    /// list, a check) that should not wait for the next send or receive.
    async fn save_now(&self, engine: &mut DefaultClient) -> Result<(), JsValue> {
        if let Some(saver) = self.saver() {
            let state = engine.state_for_sink().await.map_err(err)?;
            saver.hook.save(&saver.sink, &state).await?;
            engine.state_saved();
        }
        Ok(())
    }

    /// Send what was kept for a person who was held and is not any more,
    /// each message saved before it goes, like any send.
    async fn send_waiting(&self, engine: &mut DefaultClient) {
        match self.saver() {
            Some(saver) => engine.send_waiting_saving(|state| saver.save(state)).await,
            None => engine.send_waiting().await,
        }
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
            if let Some(saver) = self.saver() {
                if engine.save_due() {
                    engine.confirm_handed();
                    self.save_now(&mut engine).await?;
                }
                // A count the store refused, tried again.
                saver.hook.settle().await?;
                engine
                    .send_receipts_saving(|state| saver.save(state))
                    .await
                    .map_err(|e| saver.err(e))?;
                // A phone's records for its computer, saved first like a
                // receipt (decision 0162, increment 9).
                engine
                    .send_records_saving(|state| saver.save(state))
                    .await
                    .map_err(|e| saver.err(e))?;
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
        // What was read is handed over before anything else is sent.
        if batch.is_empty() {
            self.send_waiting(&mut engine).await;
        }
        let mut pending = self.pending.borrow_mut();
        pending.extend(engine.undecryptable().into_iter().map(|u| Incoming {
            kind: "unreadable".to_owned(),
            from: u.from.user,
            to: None,
            content: None,
            id: None,
        }));
        pending.extend(batch.into_iter().map(|m| {
            Incoming {
                kind: match m.sent_to {
                    Some(_) => "sent",
                    None => "message",
                }
                .to_owned(),
                from: m.from.user,
                to: m.sent_to,
                content: Some(content_to_json(&tacenta_client::decode_content(
                    &m.plaintext,
                ))),
                id: Some(m.id),
            }
        }));
        let me = engine.address().user.clone();
        pending.extend(engine.delivered().into_iter().map(|(to, id)| Incoming {
            kind: "delivered".to_owned(),
            from: me.clone(),
            to: Some(to.user),
            content: None,
            id: Some(id),
        }));
        Ok((engine.mail(), engine.resends_wait()))
    }

    async fn next(self) -> Result<Option<Incoming>, JsValue> {
        loop {
            if self.closer.closed.get() {
                return Ok(None);
            }
            if let Some(item) = self.pending.borrow_mut().pop_front() {
                return Ok(Some(item));
            }
            let polled = self.poll().await;
            // Shut down under way: no failure to tell of.
            if self.closer.closed.get() {
                return Ok(None);
            }
            let (mail, awaiting) = polled?;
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
            // Wake on a timer too, sooner while a sent message awaits its
            // receipt, so resends go on without other traffic (as natively).
            // Dropped, it leaves no timer behind to keep Node running.
            let tick = gloo_timers::future::TimeoutFuture::new(if awaiting {
                RESEND_TICK_MS
            } else {
                LISTEN_TICK_MS
            });
            let either = futures_util::future::select(wait, woken);
            futures_util::future::select(either, tick).await;
        }
    }
}

/// What the engine saves through while it sends: the app's sink and store,
/// and what they raised, which the engine can carry only as text.
struct Saver {
    sink: JsValue,
    hook: Rc<SealedHook>,
    raised: Rc<RefCell<Option<JsValue>>>,
}

impl Saver {
    /// Save `state`, the state past what is about to be sent. What this
    /// returns borrows nothing, since the engine keeps it while it sends.
    fn save(
        &self,
        state: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<(), tacenta_client::Error>> + use<> {
        let (sink, hook, raised) = (self.sink.clone(), self.hook.clone(), self.raised.clone());
        async move {
            if let Err(e) = hook.keep(&sink, &state).await {
                let text = js_message(&e);
                raised.replace(Some(e));
                return Err(tacenta_client::Error::StateSink(text));
            }
            // It is saved. A store that refuses its count refuses the client's
            // next step too, which stops the send as it does natively.
            if let Err(e) = hook.settle().await {
                raised.replace(Some(e));
            }
            Ok(())
        }
    }

    /// `e` for JavaScript: for a save that failed, what the sink or the
    /// store raised, so that a locked store is still `storeUnavailable`.
    fn err(&self, e: tacenta_client::Error) -> JsValue {
        use tacenta_client::Error::{StateSink, StoreUnavailable};
        match (&e, self.raised.take()) {
            (StateSink(_) | StoreUnavailable(_), Some(raised)) => raised,
            _ => err(e),
        }
    }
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

    /// Look a username up in the tenant; the person, as `send` takes them,
    /// or `undefined`. Harness builds only: people are looked up by a check
    /// (G6).
    #[cfg(feature = "harness")]
    pub async fn find(&self, username: String) -> Result<Option<String>, JsValue> {
        self.open()?;
        let inner = self.inner.clone();
        let mut client = inner.lock().await;
        let found = client.find(&username).await.map_err(err)?;
        Ok(found.map(|c| c.address.user))
    }

    /// Change this user's password (decision 0169): `current` as well as
    /// `newPassword`. Every other session ends. A wrong `current` is
    /// `signInRefused` (`rateLimited` after too many), a weak new one is
    /// `weakPassword`. This client carries on, and signs in again with the
    /// new one.
    #[cfg(feature = "harness")]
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

    /// Send `content` (JSON, as `content_from_json` reads it) to `to`: a
    /// person, such as `bob`, or `acme/bob` as a message's `from` gives
    /// them. A device's address (`acme/bob/1`), or content that breaks a
    /// rule, is refused with `invalidArgument` and nothing is sent. Kept and
    /// resent until the friend's device confirms it. Returns the message's
    /// id, which a `"delivered"` item names when it arrives (decision 0166).
    pub async fn send(&self, to: String, content: String) -> Result<String, JsValue> {
        let content = content_from_json(&content)?;
        let body = tacenta_client::encode_content(&content).map_err(invalid)?;
        let body = body.as_slice();
        self.open()?;
        let to = tacenta_client::person_to_send_to(&self.address, &to).map_err(err)?;
        let parts = self.parts();
        let mut client = parts.inner.lock().await;
        for attempt in 0..2 {
            // The state past this message is saved before it goes out
            // (decision 0153); a failed save sends nothing.
            let sent = match parts.saver() {
                None => client
                    .send(&to, body)
                    .await
                    .map_err(|e| (rolled_back(&e), err(e))),
                Some(saver) => {
                    // A count the store refused comes first: refused sends
                    // must not add up (as in the native client).
                    saver.hook.settle().await?;
                    client
                        .send_saving(&to, body, |state| saver.save(state))
                        .await
                        .map_err(|e| (rolled_back(&e), saver.err(e)))
                }
            };
            match sent {
                // Refused before anything was kept: send on the new one.
                Err((true, _)) if attempt == 0 => parts.renew(&mut client).await?,
                other => return other.map_err(|(_, e)| e),
            }
        }
        unreachable!("the second attempt returns")
    }

    /// The next thing to arrive, waiting for it; `undefined` once the client
    /// is shut down.
    pub async fn next(&self) -> Result<Option<Incoming>, JsValue> {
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
    /// is refused. Every connection is closed, so a program with nothing
    /// else to do ends. A call still waiting for the server has five seconds.
    pub async fn shutdown(&self) {
        self.closer.closed.set(true);
        self.closer.wake.notify_waiters();
        // Wait out a call that is under way, a few seconds at most, so this
        // returns only once no message can still be taken by this client;
        // then close the connections, so the server no longer counts this
        // device connected.
        let close = async { self.inner.lock().await.close_relay().await };
        self.signer.handle.leave(close).await;
        self.signer.connector.close();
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

    /// Move this client's clock for the contact rules on by `minutes`; it
    /// then stands still (decision 0162, increment 10).
    #[wasm_bindgen(js_name = advanceClock)]
    pub async fn advance_clock(&self, minutes: u32) -> Result<(), JsValue> {
        self.open()?;
        self.inner
            .lock()
            .await
            .advance_contact_clock(u64::from(minutes));
        Ok(())
    }

    /// Publish this phone's list again at the next version, signed by the
    /// account key of `scalar`, so a contact's copy falls behind (decision
    /// 0162).
    #[wasm_bindgen(js_name = publishNextList)]
    pub async fn publish_next_list(&self, scalar: Vec<u8>) -> Result<(), JsValue> {
        self.open()?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        self.inner
            .lock()
            .await
            .publish_next_list_by(&key)
            .await
            .map_err(err)
    }
}

/// The secure store as the client sees it: the key and the counter, read
/// from JavaScript once (the store's methods are asynchronous, the client's
/// hook is not) and kept here.
///
/// The client moves its count here, and the JavaScript store follows it in
/// one place only, [`SealedHook::settle`]: the state is saved first, then the
/// counter it carries is stored, then the count here moves to it and what was
/// to be sent goes out. A
/// counter stored ahead of the saved state would make the next start take
/// that state for an old copy and drop every session, so a call that is
/// refused, or fails before it saved, stores nothing.
struct CachedStore {
    key: [u8; 32],
    current: std::sync::atomic::AtomicU64,
    /// The JavaScript store refused the count the saved state carries. The
    /// count here does not move until it took it.
    refused: std::sync::atomic::AtomicBool,
}

impl CachedStore {
    fn current(&self) -> u64 {
        self.current.load(std::sync::atomic::Ordering::SeqCst)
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
        if self.refused.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(SecureStoreError::Unavailable(
                "the store did not take the counter".into(),
            ));
        }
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
    /// The count the last saved state carries.
    saved: Cell<u64>,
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
/// is locked, say), `deviceNotSecureEnough` or `deviceLockChanged` if it says
/// so of its key, otherwise `state`, as on the native heads. The first two
/// carry the store's `reason` (its message if it gave none).
fn store_failure(raised: JsValue) -> JsValue {
    let text = |name: &str| {
        Reflect::get(&raised, &JsValue::from_str(name))
            .ok()
            .and_then(|v| v.as_string())
    };
    let message = text("message").unwrap_or_else(|| "the secure store failed".to_owned());
    let reason = text("reason").unwrap_or_else(|| message.clone());
    match text("kind").as_deref() {
        Some("storeUnavailable") => err_reason(
            "storeUnavailable",
            format!("secure storage is not available: {message}"),
            &reason,
        ),
        Some("deviceNotSecureEnough") => err_reason(
            "deviceNotSecureEnough",
            format!("this device can't keep the key safe the way it is now: {message}"),
            &reason,
        ),
        Some("deviceLockChanged") => err(tacenta_client::Error::DeviceLockChanged),
        _ => err_kind("state", format!("secure storage failed: {message}")),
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
                refused: false.into(),
            }),
            written: Cell::new(counter),
            saved: Cell::new(counter),
        })
    }

    /// Save `state`, then store the count it carries.
    /// Stopped between the two, the state is one ahead of the store, and
    /// the next start brings the store up to it.
    async fn save(&self, sink: &JsValue, state: &[u8]) -> Result<(), JsValue> {
        self.keep(sink, state).await?;
        self.settle().await
    }

    /// Save `state`, and note the count it carries. A save that fails leaves
    /// both the store and the client's count where they were.
    async fn keep(&self, sink: &JsValue, state: &[u8]) -> Result<(), JsValue> {
        save_to_sink(sink, state).await?;
        let carried = tacenta_client::sealed_count(&self.cache.key, state);
        self.saved
            .set(carried.unwrap_or_else(|| self.cache.current()));
        Ok(())
    }

    /// Have the JavaScript store hold the count the last saved state carries.
    async fn settle(&self) -> Result<(), JsValue> {
        let settled = self.try_settle().await;
        self.cache
            .refused
            .store(settled.is_err(), std::sync::atomic::Ordering::SeqCst);
        settled
    }

    async fn try_settle(&self) -> Result<(), JsValue> {
        let value = self.saved.get();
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
            self.written.set(value);
        }
        Ok(())
    }
}

/// A phone signing up, for the cross-language harness only (decision 0162):
/// a Node app is never a phone, whose account key is in a security chip.
/// The key here is held in memory and exists only in harness builds.
#[cfg(feature = "harness")]
#[wasm_bindgen]
impl TacentaHandle {
    /// Create `username` with this device as its phone, under the account
    /// key with private scalar `scalar` (32 bytes): the first list is
    /// signed, saved, published and saved again, and the client returned.
    /// The phone keeps the words until `Devices.backUp`. `sink` and `store`
    /// as for `signIn`.
    #[wasm_bindgen(js_name = signUp)]
    pub async fn sign_up(
        &self,
        username: String,
        password: String,
        sink: JsValue,
        store: JsValue,
        scalar: Vec<u8>,
    ) -> Result<Client, JsValue> {
        self.inner
            .sign_up(&username, &password)
            .await
            .map_err(err)?;
        self.resume_sign_up(username, password, sink, store, scalar)
            .await
    }

    /// Carry on a phone's sign-up after the app stopped part way (decision
    /// 0162), as the native `Tenant::resume_sign_up` does: the first list is
    /// finished (a saved one published, one never signed signed now) and
    /// the client returned. `sink`, `store` and `scalar` as for
    /// `signUp`.
    #[wasm_bindgen(js_name = resumeSignUp)]
    pub async fn resume_sign_up(
        &self,
        username: String,
        password: String,
        sink: JsValue,
        store: JsValue,
        scalar: Vec<u8>,
    ) -> Result<Client, JsValue> {
        let (key, keep) = phone_parts(scalar, sink, store)?;
        let client = self.sign_in_on(username, password, keep, 0).await?;
        let parts = client.parts();
        let mut engine = parts.inner.lock().await;
        engine
            .begin_sign_up_by(self.inner.deployment_id(), &key)
            .map_err(err)?;
        // Kept through this head's sink before it is published, as the
        // native heads' engine does through theirs.
        parts.save_now(&mut engine).await?;
        engine.finish_first_list().await.map_err(err)?;
        parts.save_now(&mut engine).await?;
        drop(engine);
        Ok(client)
    }
}

/// A computer signing in for its phone to add (decision 0162, increment
/// 9).
#[wasm_bindgen]
impl TacentaHandle {
    /// Sign `username` in on a new computer: `link()` with the code to
    /// show, or `client()` if the phone added it before (a kept state).
    /// `sink` and `store` as for `signIn`.
    #[wasm_bindgen(js_name = signInComputer)]
    pub async fn sign_in_computer(
        &self,
        username: String,
        password: String,
        sink: JsValue,
        store: JsValue,
    ) -> Result<ComputerSignIn, JsValue> {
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
        let client = self.sign_in_on(username, password, keep, 0).await?;
        let deployment = self.inner.deployment_id();
        let mut engine = client.inner.lock().await;
        if engine.own_list().is_some() {
            drop(engine);
            return Ok(ComputerSignIn {
                client: Some(client),
                link: None,
            });
        }
        let code = engine.begin_link(deployment).map_err(err)?;
        drop(engine);
        Ok(ComputerSignIn {
            client: None,
            link: Some(ComputerLink {
                client,
                code: RefCell::new(code),
                deployment,
            }),
        })
    }
}

/// Moving an account to a new phone (decision 0162, increment 12). On the
/// phone only, whose account key the harness build holds in memory.
#[cfg(feature = "harness")]
#[wasm_bindgen]
impl TacentaHandle {
    /// "I have a new phone": bind this phone by the username and the 13
    /// words typed, with no password; the returned move gives the code for
    /// the old phone to scan. Words that are not 13, not on the list, or
    /// fail their check are refused as `invalidArgument` with nothing sent.
    /// `sink`, `store` and `scalar` as for `signUp`.
    #[wasm_bindgen(js_name = moveToThisPhone)]
    pub async fn move_to_this_phone(
        &self,
        username: String,
        words: Vec<String>,
        sink: JsValue,
        store: JsValue,
        scalar: Vec<u8>,
    ) -> Result<PhoneMove, JsValue> {
        let (key, keep) = phone_parts(scalar, sink, store)?;
        let recovery = parse_card(&words)?;
        let signer = self.signer(username, String::new(), keep, 0);
        let (engine, hook) = signer.sign_in_by_words(recovery.clone()).await?;
        let client = Client::new(engine, hook, signer);
        let deployment = self.inner.deployment_id();
        let (code, account) = {
            let mut engine = client.inner.lock().await;
            // The words make the card; the account id comes from its list
            // (increment 14).
            let account = engine
                .list_by_card(deployment, &recovery)
                .await
                .map_err(err)?
                .body
                .account;
            let code = engine
                .begin_move(deployment, account, recovery.clone())
                .map_err(err)?;
            (code, account)
        };
        Ok(PhoneMove {
            client,
            code: RefCell::new(code),
            deployment,
            account,
            recovery,
            key,
        })
    }

    /// "I have a new phone", the old phone lost (decision 0162, increment
    /// 13): bind this phone by the username and the 13 secret words, sign
    /// a first list naming only it, and move the account here with the
    /// words. Friends check again; this phone starts with nobody checked.
    /// Refused as for `moveToThisPhone`. `sink`, `store` and `scalar` as
    /// for `signUp`.
    #[wasm_bindgen(js_name = recoverOnThisPhone)]
    pub async fn recover_on_this_phone(
        &self,
        username: String,
        words: Vec<String>,
        sink: JsValue,
        store: JsValue,
        scalar: Vec<u8>,
    ) -> Result<Client, JsValue> {
        let (key, keep) = phone_parts(scalar, sink, store)?;
        let recovery = parse_card(&words)?;
        let signer = self.signer(username, String::new(), keep, 0);
        let (engine, hook) = signer.sign_in_by_words(recovery.clone()).await?;
        let client = Client::new(engine, hook, signer);
        let deployment = self.inner.deployment_id();
        {
            let parts = client.parts();
            let mut engine = parts.inner.lock().await;
            engine
                .recover_here(deployment, &recovery, &key)
                .await
                .map_err(err)?;
            parts.save_now(&mut engine).await?;
        }
        Ok(client)
    }

    /// Sign a phone in again from what it kept, with no password: the
    /// phone its account's list names. `sink` and `store` as for `signIn`.
    #[wasm_bindgen(js_name = signIn)]
    pub async fn sign_in(
        &self,
        username: String,
        sink: JsValue,
        store: JsValue,
    ) -> Result<Client, JsValue> {
        if sink.is_undefined() || sink.is_null() || store.is_undefined() || store.is_null() {
            return Err(err_kind(
                "invalidArgument",
                "signing a phone in again takes what it kept",
            ));
        }
        self.sign_in_on(username, String::new(), Some((sink, store)), 0)
            .await
    }
}

/// A new phone taking the account over (harness only).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct PhoneMove {
    client: Client,
    code: RefCell<String>,
    deployment: [u8; 32],
    account: [u8; 16],
    recovery: std::sync::Arc<tacenta_client::RecoveryKey>,
    key: tacenta_client::SoftwareAccountSigner,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl PhoneMove {
    /// The code to show, for the old phone to scan.
    pub fn code(&self) -> String {
        self.code.borrow().clone()
    }

    /// A new code, after five minutes or after the link stopped.
    #[wasm_bindgen(js_name = newCode)]
    pub async fn new_code(&self) -> Result<String, JsValue> {
        self.client.open()?;
        let code = self
            .client
            .inner
            .lock()
            .await
            .begin_move(self.deployment, self.account, self.recovery.clone())
            .map_err(err)?;
        self.code.borrow_mut().clone_from(&code);
        Ok(code)
    }

    /// The six numbers once the old phone has scanned the code; undefined
    /// before. Reads what has arrived.
    pub async fn numbers(&self) -> Result<Option<String>, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        if parts.inner.lock().await.is_on_a_list() {
            return Ok(None);
        }
        parts.poll().await?;
        Ok(parts.inner.lock().await.link_digits())
    }

    /// Carry the move on: undefined while it waits; the client once the
    /// old phone approved and the move is published. Refused as
    /// `invalidArgument` once the old phone stopped the link, or its time is
    /// over. Saved before this returns.
    pub async fn finish(&self) -> Result<Option<Client>, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        // Done already: nothing to read for it.
        if !parts.inner.lock().await.is_on_a_list() {
            parts.poll().await?;
        }
        let mut engine = parts.inner.lock().await;
        let done = engine.finish_move(&self.key).await.map_err(err)?;
        parts.save_now(&mut engine).await?;
        Ok(done.then(|| self.client.clone()))
    }
}

/// Where a computer's sign-in stands.
#[wasm_bindgen]
pub struct ComputerSignIn {
    client: Option<Client>,
    link: Option<ComputerLink>,
}

#[wasm_bindgen]
impl ComputerSignIn {
    /// The client, if the phone added this computer before.
    pub fn client(&self) -> Option<Client> {
        self.client.clone()
    }

    /// The link to show, if not. Taken once.
    pub fn link(&mut self) -> Option<ComputerLink> {
        self.link.take()
    }
}

/// A computer waiting for its phone.
#[wasm_bindgen]
pub struct ComputerLink {
    client: Client,
    code: RefCell<String>,
    deployment: [u8; 32],
}

#[wasm_bindgen]
impl ComputerLink {
    /// The code to show. Good for one use and five minutes.
    pub fn code(&self) -> String {
        self.code.borrow().clone()
    }

    /// A new code, after five minutes or after the link stopped; after a
    /// stop, refused for a minute or two.
    #[wasm_bindgen(js_name = newCode)]
    pub async fn new_code(&self) -> Result<String, JsValue> {
        self.client.open()?;
        let code = self
            .client
            .inner
            .lock()
            .await
            .begin_link(self.deployment)
            .map_err(err)?;
        self.code.borrow_mut().clone_from(&code);
        Ok(code)
    }

    /// The six numbers once the phone has scanned the code; undefined
    /// before. Reads what has arrived.
    pub async fn numbers(&self) -> Result<Option<String>, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        if parts.inner.lock().await.is_on_a_list() {
            return Ok(None);
        }
        parts.poll().await?;
        Ok(parts.inner.lock().await.link_digits())
    }

    /// The client once the phone has added this computer; undefined while
    /// it has not. Refused as `invalidArgument` once the phone stopped the
    /// link (the numbers did not match twice), or its time is over. Saved
    /// before this returns.
    pub async fn finish(&self) -> Result<Option<Client>, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        // Done already: nothing to read for it.
        if !parts.inner.lock().await.is_on_a_list() {
            parts.poll().await?;
        }
        let mut engine = parts.inner.lock().await;
        if !engine.finish_link().await.map_err(err)? {
            return Ok(None);
        }
        parts.save_now(&mut engine).await?;
        Ok(Some(self.client.clone()))
    }
}

/// This account's devices. A computer reads the profile and signs out; the phone's
/// calls are in the harness build, where the account key is a software key.
#[wasm_bindgen]
pub struct Devices {
    client: Client,
}

#[wasm_bindgen]
impl Devices {
    /// What the Devices screen shows (increment 17), in one read: on the
    /// phone, its computer (`user/device`), whether to ask to keep the
    /// computer signed in, and the backup (`"backedUp"`, `"ready"` or `"due"`); on
    /// a computer its state (`"signedIn"`, `"endingSoon"`, `"signedOut"`,
    /// or `"removed"` once the phone removed it, signed out here); on
    /// either, whether push is on. `moved` on an old phone the account
    /// moved away from: it wiped itself and shut down. Asks the directory
    /// at most once a minute; what changes is saved before this returns.
    pub async fn profile(&self) -> Result<Profile, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        let _ = engine.check_moved().await;
        let _ = engine.check_still_listed().await;
        parts.save_now(&mut engine).await?;
        let profile = Profile {
            moved: engine.moved_away(),
            computer: engine.linked_computer().map(|a| shown(&a)),
            computer_state: engine.computer_state().map(|s| {
                match s {
                    tacenta_client::ComputerState::SignedIn => "signedIn",
                    tacenta_client::ComputerState::EndingSoon => "endingSoon",
                    tacenta_client::ComputerState::Removed => "removed",
                    tacenta_client::ComputerState::SignedOutHere => "signedOutHere",
                    // Signed out, and any state added later.
                    _ => "signedOut",
                }
                .to_owned()
            }),
            renewal_due: engine.renewal_due(),
            backup: match engine.backup_state() {
                tacenta_client::BackupState::Due => "due",
                tacenta_client::BackupState::Ready => "ready",
                _ => "backedUp",
            }
            .to_owned(),
            push: engine.push().is_some(),
        };
        drop(engine);
        if profile.moved {
            self.client.shutdown().await;
        }
        Ok(profile)
    }

    /// On a computer: sign out here. Nothing of the account stays in the
    /// sink, and the client shuts down.
    #[wasm_bindgen(js_name = signOut)]
    pub async fn sign_out(&self) -> Result<(), JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine.sign_out_computer().await.map_err(err)?;
        parts.save_now(&mut engine).await?;
        drop(engine);
        self.client.shutdown().await;
        Ok(())
    }
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl Devices {
    /// Add the computer whose code the person scanned.
    pub async fn add(&self, code: String) -> Result<PendingLink, JsValue> {
        self.client.open()?;
        self.client
            .inner
            .lock()
            .await
            .start_link(&code)
            .await
            .map_err(err)?;
        Ok(PendingLink {
            client: self.client.clone(),
        })
    }

    /// On the old phone, at "Move to a new phone": take the new phone's
    /// code. `PendingLink.confirm`'s `"linked"` then means this phone
    /// approved the move.
    #[wasm_bindgen(js_name = moveTo)]
    pub async fn move_to(&self, code: String) -> Result<PendingLink, JsValue> {
        self.client.open()?;
        self.client
            .inner
            .lock()
            .await
            .start_move(&code)
            .await
            .map_err(err)?;
        Ok(PendingLink {
            client: self.client.clone(),
        })
    }

    /// On the phone: keep the computer signed in for 14 days from today,
    /// signed by the account key's scalar. Saved before this returns.
    #[wasm_bindgen(js_name = keepSignedIn)]
    pub async fn keep_signed_in(&self, scalar: Vec<u8>) -> Result<(), JsValue> {
        self.client.open()?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine.keep_computer_signed_in(&key).await.map_err(err)?;
        parts.save_now(&mut engine).await
    }

    /// On the phone: remove the computer, signed by the account key's
    /// scalar. Saved before this returns.
    pub async fn remove(&self, scalar: Vec<u8>) -> Result<(), JsValue> {
        self.client.open()?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine.remove_computer(&key).await.map_err(err)?;
        parts.save_now(&mut engine).await
    }

    /// On the phone: the kept words, once the account key's scalar has
    /// signed. `invalidArgument` if backed up already; `needsPhone` on a
    /// computer.
    #[wasm_bindgen(js_name = backUp)]
    pub async fn back_up(&self, scalar: Vec<u8>) -> Result<Backup, JsValue> {
        self.client.open()?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let words = self
            .client
            .inner
            .lock()
            .await
            .kept_words(&key)
            .map_err(err)?;
        Ok(Backup {
            client: self.client.clone(),
            words,
        })
    }

    /// On the phone: set the password a computer signs in with
    /// (increment 15), signed by the account key's scalar, with either the
    /// `current` password ("Change password") or the 13 `words` as typed
    /// ("Forgot password?"), not both. The computer, if there is one, is
    /// signed out by the same request, and `true` says so. A wrong current
    /// password is `signInRefused` (`rateLimited` after too many); words
    /// that are not this account's card, or used before the backup, are
    /// `invalidArgument`; a weak new one `weakPassword`; `needsPhone` on a
    /// computer.
    #[wasm_bindgen(js_name = changePassword)]
    pub async fn change_password(
        &self,
        scalar: Vec<u8>,
        current: Option<String>,
        words: Option<Vec<String>>,
        new_password: String,
    ) -> Result<bool, JsValue> {
        self.client.open()?;
        let card = match (&current, &words) {
            (Some(_), None) => None,
            (None, Some(words)) => Some(parse_card(words)?),
            _ => {
                return Err(err(tacenta_client::Error::InvalidArgument(
                    "the current password or the words, not both",
                )));
            }
        };
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let signer = self.client.signer.clone();
        let mut engine = self.client.inner.lock().await;
        let outcome = match (current, card) {
            (Some(current), None) => {
                engine
                    .change_password_by_phone(
                        &signer.handle,
                        &signer.username,
                        &key,
                        &current,
                        &new_password,
                    )
                    .await
            }
            (None, Some(card)) => {
                engine
                    .reset_password_by_phone(
                        &signer.handle,
                        &signer.username,
                        &key,
                        &card,
                        &new_password,
                    )
                    .await
            }
            _ => Err(tacenta_client::Error::InvalidArgument(
                "the current password or the words, not both",
            )),
        };
        drop(engine);
        signer.note_change(new_password, &outcome);
        outcome.map_err(err)
    }

    /// On the phone: have the server delete the account, with its password
    /// (decision 0177), to test what its computer is told. This phone only
    /// asks: unlike a real one it keeps no note, and is not wiped.
    #[wasm_bindgen(js_name = deleteAccount)]
    pub async fn delete_account(&self, password: String) -> Result<(), JsValue> {
        use rand::TryRngCore as _;
        use tacenta_core::crypto::{CryptoProvider as _, DefaultProvider};
        use tacenta_transport::{DeletionProof, ProvisionConnection, ProvisionOutcome};
        self.client.open()?;
        let (me, identity) = {
            let engine = self.client.inner.lock().await;
            let identity = zeroize::Zeroizing::new(engine.export_identity());
            (engine.address().clone(), identity)
        };
        let device = u8::try_from(me.device).map_err(|e| err_kind("internal", e))?;
        let party = DefaultProvider::from_identity(&me.user, device, &identity)
            .map_err(|e| err_kind("internal", format!("{e:?}")))?;
        let network = |e| err_kind("network", e);
        let stream = self.client.signer.connector.open("provisioning").await;
        let mut conn = ProvisionConnection::establish(stream.map_err(network)?)
            .await
            .map_err(network)?;
        let possession =
            party.sign_challenge(conn.challenge(), &mut rand::rngs::OsRng.unwrap_err());
        let proof = DeletionProof::Password(password);
        match conn
            .delete_account(&me.user, me.device, party.identity_key(), possession, proof)
            .await
            .map_err(network)?
        {
            ProvisionOutcome::Deleted => Ok(()),
            refused => Err(err(tacenta_client::Error::Provision(refused))),
        }
    }

    /// On the phone, in Settings, "Make a new secret words card"
    /// (increment 14): `old` is the old card's 13 words as typed. Refused
    /// as `invalidArgument` unless they are this account's card, and as
    /// `needsPhone` on a computer.
    #[wasm_bindgen(js_name = newWords)]
    pub async fn new_words(&self, old: Vec<String>) -> Result<NewWords, JsValue> {
        self.client.open()?;
        let mut engine = self.client.inner.lock().await;
        if engine.computer_state().is_some() {
            return Err(err(tacenta_client::Error::NeedsPhone));
        }
        if engine.backup_state() != tacenta_client::BackupState::BackedUp {
            return Err(err_kind(
                "invalidArgument",
                "back up your secret words first",
            ));
        }
        let old = parse_card(&old)?;
        if !engine.holds_card(&old).await {
            return Err(err_kind(
                "invalidArgument",
                "these are not your secret words",
            ));
        }
        let (_, fresh) = engine.new_account_words();
        drop(engine);
        Ok(NewWords {
            client: self.client.clone(),
            old,
            fresh,
        })
    }
}

/// A new secret words card waiting to be typed back (harness only).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct NewWords {
    client: Client,
    old: std::sync::Arc<tacenta_client::RecoveryKey>,
    fresh: tacenta_client::RecoveryWords,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl NewWords {
    /// The 13 new words, in order.
    pub fn words(&self) -> Vec<String> {
        self.fresh.words().iter().map(|w| (*w).to_owned()).collect()
    }

    /// The new words as typed back, then the change signed by the account
    /// key's scalar and the old card. Saved before this returns.
    pub async fn confirm(&self, typed: Vec<String>, scalar: Vec<u8>) -> Result<(), JsValue> {
        self.client.open()?;
        tacenta_client::confirm_words(&self.fresh.account(), &self.fresh, &typed).map_err(err)?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine
            .new_card(&self.old, &self.fresh, &key)
            .await
            .map_err(err)?;
        parts.save_now(&mut engine).await
    }
}

/// A computer being added (harness only).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct PendingLink {
    client: Client,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl PendingLink {
    /// Whether the numbers can be typed: the computer has answered, or the
    /// link's time is over and typing any six digits says so.
    pub async fn ready(&self) -> Result<bool, JsValue> {
        self.client.open()?;
        Ok(self.client.inner.lock().await.link_ready())
    }

    /// The numbers the computer shows, as typed, with the account key's
    /// scalar: `"linked"`, `"tryAgain"` or `"stopped"`. Saved before this
    /// returns.
    pub async fn confirm(&self, typed: String, scalar: Vec<u8>) -> Result<String, JsValue> {
        self.client.open()?;
        let (key, _) = phone_parts(scalar, JsValue::UNDEFINED, JsValue::UNDEFINED)?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        let outcome = engine.confirm_link(&typed, &key).await.map_err(err)?;
        parts.save_now(&mut engine).await?;
        Ok(match outcome {
            tacenta_client::LinkOutcome::Linked => "linked",
            tacenta_client::LinkOutcome::TryAgain => "tryAgain",
            _ => "stopped",
        }
        .to_owned())
    }
}

/// The account key from `scalar`, and what to keep state with.
#[cfg(feature = "harness")]
fn phone_parts(
    scalar: Vec<u8>,
    sink: JsValue,
    store: JsValue,
) -> Result<
    (
        tacenta_client::SoftwareAccountSigner,
        Option<(JsValue, JsValue)>,
    ),
    JsValue,
> {
    let scalar: [u8; 32] = scalar
        .try_into()
        .map_err(|_| err_kind("invalidArgument", "a scalar is 32 bytes"))?;
    let key = tacenta_client::SoftwareAccountSigner::from_scalar(&scalar)
        .ok_or_else(|| err_kind("invalidArgument", "not a P-256 scalar"))?;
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
    Ok((key, keep))
}

/// The secret words a phone kept since sign-up, waiting to be typed back
/// (harness only, increment 14b).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct Backup {
    client: Client,
    words: tacenta_client::RecoveryWords,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl Backup {
    /// The 13 words, in order.
    pub fn words(&self) -> Vec<String> {
        self.words.words().iter().map(|w| (*w).to_owned()).collect()
    }

    /// The words typed back (each word or its first four letters). If they
    /// match, the phone forgets them; saved before this returns. If not,
    /// `invalidArgument` and nothing changes.
    pub async fn confirm(&self, typed: Vec<String>) -> Result<(), JsValue> {
        self.client.open()?;
        tacenta_client::confirm_words(&self.words.account(), &self.words, &typed).map_err(err)?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine.forget_kept_words().await.map_err(err)?;
        parts.save_now(&mut engine).await
    }
}

/// The people this user has checked (decision 0162). Checking happens on the
/// phone; the published build lists them.
#[wasm_bindgen]
pub struct ContactChecks {
    client: Client,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl Client {
    /// On the phone: wake this app through Apple's (`"apple"`) or
    /// Google's (`"google"`) push service when a message waits and the app
    /// is closed (decision 0162, increment 16); with no platform, stop. The
    /// wake says only that something waits. `invalidArgument` on a
    /// computer, for a token that is not one, or where the server has no
    /// push service for the platform; `signInRefused` if the account is on a
    /// new phone now; `needsPhone` on a computer the phone removed. After
    /// `network` or `rateLimited`, try again later. Stopping is accepted from
    /// any device.
    #[wasm_bindgen(js_name = setPush)]
    pub async fn set_push(
        &self,
        platform: Option<String>,
        token: Option<String>,
    ) -> Result<(), JsValue> {
        self.open()?;
        let push = match (platform.as_deref(), token) {
            (None, None) => None,
            (Some(platform), Some(token)) => Some(tacenta_client::PushToken {
                platform: match platform {
                    "apple" => tacenta_client::PushPlatform::Apple,
                    "google" => tacenta_client::PushPlatform::Google,
                    _ => {
                        return Err(err(tacenta_client::Error::InvalidArgument(
                            "platform is apple or google",
                        )));
                    }
                },
                token,
            }),
            _ => {
                return Err(err(tacenta_client::Error::InvalidArgument(
                    "a platform and a token, or neither",
                )));
            }
        };
        if self.inner.lock().await.set_push(push).await.map_err(err)? {
            Ok(())
        } else {
            Err(err(tacenta_client::Error::InvalidArgument(
                "this device cannot be woken by push",
            )))
        }
    }
}

#[wasm_bindgen]
impl Client {
    /// What to tell the person, oldest first, until each is acknowledged:
    /// `listUpdateMissed`, `computerAdded` or `newPhone`.
    pub async fn alerts(&self) -> Result<Vec<Alert>, JsValue> {
        self.open()?;
        Ok(self
            .inner
            .lock()
            .await
            .alerts()
            .into_iter()
            .map(|a| {
                let tacenta_client::Alert { id, kind, user } = a.into();
                Alert { id, kind, user }
            })
            .collect())
    }

    /// The person saw alert `id`: it is not returned again.
    #[wasm_bindgen(js_name = acknowledgeAlert)]
    pub async fn acknowledge_alert(&self, id: String) -> Result<(), JsValue> {
        self.open()?;
        if let Ok(id) = id.parse() {
            self.inner.lock().await.acknowledge_alert(id);
        }
        Ok(())
    }

    /// The people this user has checked.
    pub fn contacts(&self) -> ContactChecks {
        ContactChecks {
            client: self.clone(),
        }
    }

    /// This account's devices (decision 0162, increment 9).
    pub fn devices(&self) -> Devices {
        Devices {
            client: self.clone(),
        }
    }
}

#[wasm_bindgen]
impl ContactChecks {
    /// Everyone checked, in order: `by` is `"scan"` or `"call"`, `met`
    /// `"inPerson"` or `"video"` (as the person said), `on` the day; each
    /// undefined for a check kept before notes.
    pub async fn list(&self) -> Result<Vec<Checked>, JsValue> {
        self.client.open()?;
        Ok(self
            .client
            .inner
            .lock()
            .await
            .checked()
            .into_iter()
            .map(|c| Checked {
                user: c.user,
                by: c.by.map(|b| match b {
                    tacenta_client::CheckedBy::Call => "call".to_owned(),
                    _ => "scan".to_owned(),
                }),
                met: c.met.map(|m| match m {
                    tacenta_client::Met::Video => "video".to_owned(),
                    _ => "inPerson".to_owned(),
                }),
                on: c.on,
                held: c.held,
            })
            .collect())
    }
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl ContactChecks {
    /// Start checking `username`: this user's code to show, and a scan of
    /// theirs to come.
    pub async fn check(&self, username: String) -> Result<PendingCheck, JsValue> {
        self.client.open()?;
        let user = tacenta_client::contact_handle(&self.client.address, &username);
        let code = self
            .client
            .inner
            .lock()
            .await
            .verify_code()
            .ok_or_else(|| err_kind("invalidArgument", "this account has no device list yet"))?;
        Ok(PendingCheck {
            client: self.client.clone(),
            user,
            code,
            scanned: RefCell::new(None),
        })
    }

    /// Start checking `username` on a video call; the numbers come once
    /// both phones have swapped what they need.
    #[wasm_bindgen(js_name = checkByCall)]
    pub async fn check_by_call(&self, username: String) -> Result<CallCheck, JsValue> {
        self.client.open()?;
        let user = tacenta_client::contact_handle(&self.client.address, &username);
        self.client
            .inner
            .lock()
            .await
            .start_call_check(&user)
            .await
            .map_err(err)?;
        Ok(CallCheck {
            client: self.client.clone(),
            user,
        })
    }
}

/// A call check in progress (harness only on Node).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct CallCheck {
    client: Client,
    user: String,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl CallCheck {
    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> String {
        self.user.clone()
    }

    /// The six numbers to read aloud, or undefined before both phones are
    /// ready.
    pub async fn numbers(&self) -> Result<Option<String>, JsValue> {
        self.client.open()?;
        Ok(self.client.inner.lock().await.call_check_code(&self.user))
    }

    /// The numbers the other person read aloud, as typed: `"checked"`,
    /// `"tryAgain"` or `"noMatch"`. A match is saved before this returns.
    pub async fn confirm(&self, typed: String) -> Result<String, JsValue> {
        self.client.open()?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        let outcome = engine.confirm_call_check(&self.user, &typed).map_err(err)?;
        parts.save_now(&mut engine).await?;
        // What waited for them while held goes now (increment 13).
        parts.send_waiting(&mut engine).await;
        parts.save_now(&mut engine).await?;
        Ok(match outcome {
            tacenta_client::CallOutcome::Checked => "checked",
            tacenta_client::CallOutcome::TryAgain => "tryAgain",
            _ => "noMatch",
        }
        .to_owned())
    }
}

/// Something to tell the person: `kind` is
/// `"listUpdateMissed"`, `"computerAdded"` or `"newPhone"`, about `user`.
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct Alert {
    pub id: String,
    pub kind: String,
    pub user: String,
}

/// What `Devices.profile` reads.
#[wasm_bindgen]
#[derive(Clone)]
pub struct Profile {
    pub moved: bool,
    #[wasm_bindgen(getter_with_clone)]
    pub computer: Option<String>,
    #[wasm_bindgen(getter_with_clone, js_name = computerState)]
    pub computer_state: Option<String>,
    #[wasm_bindgen(js_name = renewalDue)]
    pub renewal_due: bool,
    #[wasm_bindgen(getter_with_clone)]
    pub backup: String,
    pub push: bool,
}

/// A checked person.
#[wasm_bindgen]
#[derive(Clone)]
pub struct Checked {
    #[wasm_bindgen(getter_with_clone)]
    pub user: String,
    #[wasm_bindgen(getter_with_clone)]
    pub by: Option<String>,
    #[wasm_bindgen(getter_with_clone)]
    pub met: Option<String>,
    #[wasm_bindgen(getter_with_clone)]
    pub on: Option<String>,
    /// Moved to a new phone with the words alone; held until checked again.
    pub held: bool,
}

/// A check in progress (harness only on Node).
#[cfg(feature = "harness")]
#[wasm_bindgen]
pub struct PendingCheck {
    client: Client,
    user: String,
    code: String,
    scanned: RefCell<Option<tacenta_client::SignedList>>,
}

#[cfg(feature = "harness")]
#[wasm_bindgen]
impl PendingCheck {
    /// This user's code, for the other person to scan.
    pub fn code(&self) -> String {
        self.code.clone()
    }

    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> String {
        self.user.clone()
    }

    /// The other person's code as scanned; refused with the reason if it is
    /// not theirs. Nothing is kept yet.
    pub async fn scan(&self, text: String) -> Result<(), JsValue> {
        let list = self
            .client
            .inner
            .lock()
            .await
            .read_check_code(&text, &self.user)
            .map_err(err)?;
        *self.scanned.borrow_mut() = Some(list);
        Ok(())
    }

    /// Keep the scanned list, saved before this returns, with `met`
    /// (`"inPerson"` or `"video"`, as the person said). Refused before a
    /// scan.
    pub async fn confirm(&self, met: String) -> Result<(), JsValue> {
        let met = match met.as_str() {
            "inPerson" => tacenta_client::Met::InPerson,
            "video" => tacenta_client::Met::Video,
            _ => return Err(err_kind("invalidArgument", "met is inPerson or video")),
        };
        let list = self
            .scanned
            .borrow()
            .clone()
            .ok_or_else(|| err_kind("invalidArgument", "scan their code first"))?;
        self.client.open()?;
        let parts = self.client.parts();
        let mut engine = parts.inner.lock().await;
        engine
            .check_contact_as(list, tacenta_client::CheckedBy::Scan, met)
            .map_err(err)?;
        parts.save_now(&mut engine).await?;
        // What waited for them while held goes now (increment 13).
        parts.send_waiting(&mut engine).await;
        parts.save_now(&mut engine).await
    }
}
