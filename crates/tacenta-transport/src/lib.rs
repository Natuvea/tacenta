//! A TCP transport for the relay, with server push.
//!
//! The server authenticates each connection (decision record 0015) and
//! then serves the request/response protocol (decision record 0013). It
//! also *pushes*: when a message is routed to a device that has a
//! connected client, that client is notified so it can fetch without
//! polling. The relay stays blind and synchronous — the transport
//! decodes only enough of a request to know a `Send`'s recipient, so it
//! can wake that device's connection (decision record 0017).
//!
//! Framing on the stream is `[u32 big-endian length][frame bytes]`.
//! After the handshake, every server→client frame carries a one-byte
//! tag: `0` = a response to a request, `1` = a push notification. The
//! serve/connect paths are generic over the byte stream, so the same
//! frames run over plain TCP or over TLS (`serve_tls` / `connect_as_tls`,
//! decision record 0023), and, behind the `ws` feature, over a WebSocket
//! carrying the same framing as binary messages (decision 0090).

// On wasm the server side of every service is compiled but never called
// (a browser only connects), which is dead code by that target's lights
// and live code by the crate's.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
use tacenta_relay::Envelope;
use tacenta_relay::{DeviceAddr, Relay};
#[cfg(not(target_arch = "wasm32"))]
use tacenta_relay::{Request, Response, decode_request, encode_response};
// Used only by the connection-serving code, which is native-only.
#[cfg(not(target_arch = "wasm32"))]
use tacenta_relay::decode_auth;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{Notify, mpsc};

mod accounts;
mod directory;
#[cfg(not(target_arch = "wasm32"))]
mod http;
pub mod journal;
mod provisioning;

/// The tenant a handle belongs to: what precedes its first `/` (`acme` for
/// `acme/alice`), or none for a handle outside any tenant.
pub fn tenant_of(handle: &str) -> Option<&str> {
    handle.split_once('/').map(|(tenant, _)| tenant)
}

/// Whether two handles are in the same tenant, or both outside any. Tenants
/// are closed to each other: the relay delivers, and the directory answers
/// lookups, only within one (the accounts service already scoped everything
/// else to a tenant's key).
pub fn same_tenant(a: &str, b: &str) -> bool {
    tenant_of(a) == tenant_of(b)
}

/// The WebSocket close code a gateway sends when it refuses a connection
/// for its rate limit: a close code rather than an HTTP 429, because a
/// JavaScript WebSocket can read a close code and cannot read the status of
/// a refused upgrade, so every head can report the same thing.
pub const CLOSE_RATE_LIMITED: u16 = 4429;

/// The refusal the transport reports when the server rate-limited it.
#[derive(Debug)]
pub struct RateLimited;

impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rate limited by the server; retry later")
    }
}

impl std::error::Error for RateLimited {}

/// An I/O error saying the server rate-limited this connection.
pub fn rate_limited() -> std::io::Error {
    std::io::Error::other(RateLimited)
}

/// Whether `e` is the server rate-limiting this connection.
pub fn is_rate_limited(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<RateLimited>())
}
#[cfg(not(target_arch = "wasm32"))]
mod tls;
#[cfg(target_arch = "wasm32")]
#[path = "tls_stub.rs"]
mod tls;

/// Run `future` in the background: on a native target a tokio task, in the
/// browser a task on the event loop. The reader behind every connection
/// type runs through here, which is what lets the same connection code
/// serve both.
pub(crate) fn spawn<F>(future: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::spawn(future);
    }
    #[cfg(target_arch = "wasm32")]
    {
        wasm_bindgen_futures::spawn_local(future);
    }
}
pub use accounts::{
    AccountConnection, AccountServer, Listed, account_server, account_server_with_lists,
};
#[cfg(not(target_arch = "wasm32"))]
pub use accounts::{
    serve_accounts, serve_accounts_tls, serve_accounts_tls_with_limits, serve_accounts_with_limits,
};
pub use directory::{
    DirConnection, DirServer, Possession, RegistrationPolicy, dir_server, dir_server_gated,
    dir_server_with_limit,
};
#[cfg(not(target_arch = "wasm32"))]
pub use directory::{
    serve_directory, serve_directory_tls, serve_directory_tls_with_limits,
    serve_directory_with_limits,
};
#[cfg(not(target_arch = "wasm32"))]
pub use http::{DEFAULT_TIMEOUT as HTTP_TIMEOUT, get as http_get, get_within as http_get_within};
#[cfg(not(target_arch = "wasm32"))]
mod url;
#[cfg(all(feature = "ws", not(target_arch = "wasm32")))]
pub mod ws;
pub use provisioning::{
    AccountAsk, AccountRequest, ByRecovery, DeletionProof, DeletionState, ProvisionConnection,
    ProvisionOutcome, ProvisionRequest, Provisioner, SetPassword, decode_provision_outcome,
    decode_provision_request, encode_provision_outcome, encode_provision_request,
};
#[cfg(not(target_arch = "wasm32"))]
pub use provisioning::{
    serve_provisioning, serve_provisioning_tls, serve_provisioning_tls_with_limits,
    serve_provisioning_with_limits,
};
pub use tls::ClientTls;
#[cfg(not(target_arch = "wasm32"))]
pub use tls::ServerTls;
pub use tls::trust_for;

const TAG_RESPONSE: u8 = 0;
const TAG_PUSH: u8 = 1;

/// The most response frames a [`Connection`]'s reader holds for a caller that
/// has not taken them. A response that would be the next one ends the
/// connection instead of being queued: the next call to
/// [`request`](Connection::request), and any that is waiting, fails with
/// [`UnmatchedResponses`], and the caller reconnects as it does after any other
/// I/O error.
///
/// **Why 2.** A response is paired with its request only by order. A
/// `Connection` has one request in flight at a time (`request` takes
/// `&mut self`), and the response to a request that was abandoned after its
/// frame was written is taken and discarded before the next frame is written.
/// A relay that answers each request it reads once therefore never has
/// more than one response on its way to this connection, and the queue never
/// holds more than one. The bound is one past that, so that this argument is not
/// all that stands between a conforming relay and a closed connection; the
/// tests run abandoned requests against a conforming relay and do not reach it.
/// A change that lets a caller keep several requests in flight raises the bound
/// to the number in flight plus one.
///
/// **Why no more.** A queued frame can be as long as [`MAX_FRAME_LEN`], so the
/// bound is also what the queue can hold: two queued frames and the one the
/// reader is reading make 48 MiB at the frame ceiling.
pub(crate) const MAX_QUEUED_RESPONSES: usize = 2;

/// The peer sent more response frames than requests can account for, so the
/// connection ended rather than queue another. It is the payload of an
/// [`std::io::Error`] of kind [`InvalidData`](std::io::ErrorKind::InvalidData)
/// (find it with `get_ref` and `downcast_ref`); see [`Connection::request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnmatchedResponses {
    /// The most such frames the connection queues.
    pub limit: usize,
}

impl std::fmt::Display for UnmatchedResponses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the peer sent more than {} response frames that no request was waiting for",
            self.limit
        )
    }
}

impl std::error::Error for UnmatchedResponses {}

fn unmatched_responses() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        UnmatchedResponses {
            limit: MAX_QUEUED_RESPONSES,
        },
    )
}

/// Verifies a client's identity during the connection handshake. The
/// transport owns the handshake *protocol* but delegates the *crypto* —
/// producing an unpredictable challenge and checking the signature over
/// it — to an implementation of this trait, so the transport itself
/// stays free of any cryptographic dependency.
pub trait Authenticator: Send + Sync + 'static {
    /// A fresh, unpredictable challenge for one connection.
    fn challenge(&self) -> Vec<u8>;

    /// Whether `signature` is a valid signature over `challenge` by the
    /// identity registered for `device`. `false` rejects the connection.
    fn verify(&self, device: &DeviceAddr, challenge: &[u8], signature: &[u8]) -> bool;

    /// The identity key `device` is bound to now, `None` if it is bound to
    /// none. Read as a connection opens and again before each request it
    /// makes and each notification it gets: once the answer changes, the
    /// connection ends, so a deleted account or a replaced key does not live
    /// on in one that was open already (decision 0177). The default never
    /// changes.
    fn bound_identity(&self, _device: &DeviceAddr) -> Option<Vec<u8>> {
        None
    }

    /// Whether `device` is a recipient this deployment knows about, used to
    /// refuse a `Send` before it creates a queue.
    ///
    /// **Defaults to `true`, which is the permissive answer, and that is
    /// deliberate.** An implementor with no registration view should not have
    /// its behaviour changed by this method appearing; the deployment that has
    /// a directory is the one that overrides it. The alternative default would
    /// silently break every embedder on upgrade.
    ///
    /// This lives on `Authenticator` because that trait already resolves an
    /// address to a registration — `verify` reads the bound identity — so the
    /// view is here and nothing new has to be threaded through the transport.
    fn knows_recipient(&self, _device: &DeviceAddr) -> bool {
        true
    }

    /// Whether `from` may send an envelope with this payload to `to`, both
    /// registered and in one tenant. A refusal is answered as an unknown
    /// recipient. Defaults to `true`, for the reason `knows_recipient` does;
    /// the server uses it to hold a device its account's list does not name
    /// to link messages (decision 0162).
    fn may_send(&self, _from: &DeviceAddr, _to: &DeviceAddr, _payload: &[u8]) -> bool {
        true
    }

    /// Whether `key` may be a device's records key (metadata protection,
    /// M1). Defaults to `false`: a server that does not seal takes none, and
    /// its devices are stored as before.
    fn records_key_ok(&self, _key: &[u8; 32]) -> bool {
        false
    }

    /// A message from `from` sealed, with its sender, to the records key
    /// `key`. `None` if it cannot be (then the send is refused as too large,
    /// which only an envelope past the limit can cause).
    fn seal(&self, _key: &[u8; 32], _from: &DeviceAddr, _envelope: &Envelope) -> Option<Vec<u8>> {
        None
    }

    /// The tag that marks a resend of this message while the server runs:
    /// the same sender and envelope give the same tag, and nothing kept
    /// lets anyone compute it again after a restart.
    fn dedupe_tag(&self, _from: &DeviceAddr, _envelope: &Envelope) -> [u8; 32] {
        [0; 32]
    }
}

/// Wakes a device that is not connected when mail waits for it, through
/// its platform's push service (decision 0162, increment 16). The server
/// implements it; the transport calls it and stays free of tokens and of
/// any push service.
pub trait Waker: Send + Sync + 'static {
    /// Take `device`'s push token, or drop it (`None`). `false` if it was
    /// not taken: nothing is stored then.
    fn set_push(&self, device: &DeviceAddr, push: Option<tacenta_relay::PushToken>) -> bool;

    /// `device` has connected: what waits for it reaches it now.
    fn connected(&self, device: &DeviceAddr);

    /// A message was queued for `device`, which has no connection.
    fn wake(&self, device: &DeviceAddr);
}

/// A relay, its authenticator, and the set of currently connected
/// devices (each with a channel to push notifications to). The relay is
/// locked only for the synchronous request dispatch — never across an
/// `await`.
pub struct Server<A: Authenticator> {
    relay: Mutex<Relay>,
    auth: A,
    connected: Mutex<HashMap<DeviceAddr, mpsc::UnboundedSender<()>>>,
    /// When set, every accepted send and applied acknowledgement is written
    /// to it, and the reply waits until it is durable.
    journal: std::sync::OnceLock<Arc<dyn journal::Journal>>,
    /// When set, wakes a device with no connection when mail is queued
    /// for it, and answers `SetPush`.
    waker: std::sync::OnceLock<Arc<dyn Waker>>,
}

/// Wrap a relay and an authenticator for sharing across connections.
pub fn server<A: Authenticator>(relay: Relay, auth: A) -> Arc<Server<A>> {
    Arc::new(Server {
        relay: Mutex::new(relay),
        auth,
        connected: Mutex::new(HashMap::new()),
        journal: std::sync::OnceLock::new(),
        waker: std::sync::OnceLock::new(),
    })
}

impl<A: Authenticator> Server<A> {
    /// Make every change durable in `journal` before replying. Set once,
    /// before serving; a second call is ignored.
    pub fn set_journal(&self, journal: Arc<dyn journal::Journal>) {
        let _ = self.journal.set(journal);
    }

    /// Wake devices with no connection through `waker`, and let devices
    /// set their push tokens with it. Set once, before serving; a second
    /// call is ignored. Without one, `SetPush` is refused.
    pub fn set_waker(&self, waker: Arc<dyn Waker>) {
        let _ = self.waker.set(waker);
    }

    /// Snapshot the running server's relay state to bytes a caller can
    /// persist (write to disk on a schedule or at shutdown) and later
    /// hand to `Relay::restore` + `server(...)` to come back up with the
    /// queues intact. Takes the relay lock briefly and nothing else.
    pub fn snapshot(&self) -> Vec<u8> {
        self.relay.lock().expect("relay mutex poisoned").snapshot()
    }

    /// Run `f` with the relay locked: what a snapshot taken at an exact
    /// journal position needs (no change can be recorded meanwhile).
    pub fn with_relay<R>(&self, f: impl FnOnce(&Relay) -> R) -> R {
        f(&self.relay.lock().expect("relay mutex poisoned"))
    }

    /// Remove everything held for `handle`, a deleted account
    /// ([`Relay::remove_user`]), and have each of its open connections look
    /// at once whether its device is still bound.
    pub fn remove_user(&self, handle: &str) {
        self.relay
            .lock()
            .expect("relay mutex poisoned")
            .remove_user(handle);
        for (device, tx) in self
            .connected
            .lock()
            .expect("connected mutex poisoned")
            .iter()
        {
            if device.user == handle {
                let _ = tx.send(());
            }
        }
    }

    /// The devices with a connection now.
    pub fn connected_devices(&self) -> Vec<DeviceAddr> {
        self.connected
            .lock()
            .expect("connected mutex poisoned")
            .keys()
            .cloned()
            .collect()
    }

    /// Wake `device` as a queued message does, through its connection or, if
    /// it has none, the waker.
    pub fn wake(&self, device: &DeviceAddr) {
        if !self.notify_connection(device)
            && let Some(waker) = self.waker.get()
        {
            waker.wake(device);
        }
    }

    /// Notify `device` through its connection. `false` if it has none.
    fn notify_connection(&self, device: &DeviceAddr) -> bool {
        self.connected
            .lock()
            .expect("connected mutex poisoned")
            .get(device)
            .is_some_and(|tx| tx.send(()).is_ok())
    }
}

/// The largest frame `read_frame` will allocate for.
///
/// **This bounds an allocate-from-the-wire DoS.** The
/// length prefix is attacker-controlled on a public listener, and without a
/// ceiling `read_frame` would `vec![0u8; len]` for any `u32` — up to ~4 GiB per
/// frame — before reading a byte of body or authenticating anything. The
/// relay's `MAX_PENDING` bounds message *count*, not size, so the count cap
/// alone leaves this open.
///
/// 16 MiB is a deliberately generous ceiling: every legitimate frame here is a
/// protocol message — a challenge, an auth frame, a register bundle, a message
/// envelope — and all sit far below it, while a hostile frame is now bounded to
/// megabytes rather than gigabytes. This is the baseline budget; a per-context
/// bound (per envelope, per queue) is the refinement the review flags as an open
/// question. If a legitimate frame ever needs to exceed this, the limit moves
/// with a reason, it is not removed.
pub(crate) const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// The limits every accepted server connection is served under (boundary
/// review). The listeners had none: a client could open thousands of
/// connections, or one and never speak, and hold the resources open.
///
/// - `max_connections` caps how many run at once; past it a new connection
///   is closed at once rather than queued, so the cost of a flood is bounded.
/// - `handshake` bounds the TLS handshake on every service, and then how long a
///   client may take to send its first frame after the relay's challenge: the
///   slow-loris a service is otherwise open to.
/// - `idle` bounds the gap between requests on the request/response services
///   (directory, accounts, provisioning); the relay is exempt, since it
///   waits for pushes with nothing to read, and leans on keepalive instead.
///   On all four it also bounds how long a reply may wait with the client
///   taking none of it. A client that takes it slowly is served: the bound
///   starts again with each part it takes.
/// - `keepalive` is the OS TCP keepalive set on every accepted socket, so a
///   peer that vanished is reaped even on a silent long-lived connection.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub struct ServeLimits {
    pub max_connections: usize,
    pub handshake: Duration,
    pub idle: Duration,
    pub keepalive: Duration,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for ServeLimits {
    fn default() -> Self {
        // Generous enough that no legitimate client meets them, tight enough
        // that a flood or a stalled peer is bounded. The operator raises
        // `max_connections` for a large node (`TACENTA_MAX_CONNECTIONS`).
        ServeLimits {
            max_connections: 8192,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            keepalive: Duration::from_secs(60),
        }
    }
}

/// Set OS TCP keepalive on an accepted socket; best effort, since a socket
/// that refuses the option still serves.
#[cfg(not(target_arch = "wasm32"))]
fn set_keepalive(stream: &TcpStream, after: Duration) {
    let params = socket2::TcpKeepalive::new().with_time(after);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&params);
}

/// Read one frame, or `Ok(None)` if none arrives within `within` — an idle
/// or slow client is closed as if it had hung up, which is what the caller
/// does with `Ok(None)`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn read_frame_within<R: AsyncRead + Unpin>(
    stream: &mut R,
    within: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    match tokio::time::timeout(within, read_frame(stream)).await {
        Ok(result) => result,
        Err(_elapsed) => Ok(None),
    }
}

/// [`write_frame`], but `TimedOut` once the peer has taken nothing for
/// `within`. A peer that stops reading while its connection stays open would
/// otherwise hold its slot for good: the buffers fill, the write never ends,
/// and keepalive sees a live peer. The bound is on each part taken, not on the
/// whole frame, so a slow client still gets a long one.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn write_frame_within<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
    within: Duration,
) -> std::io::Result<()> {
    let framed = framed(data)?;
    let mut rest = framed.as_slice();
    while !rest.is_empty() {
        let taken = tokio::time::timeout(within, stream.write(rest)).await??;
        if taken == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        rest = &rest[taken..];
    }
    tokio::time::timeout(within, stream.flush()).await?
}

/// Accept connections forever, each served by `handle`, under `limits`:
/// keepalive on the socket, and a semaphore that closes a connection at
/// once when the cap is reached rather than queueing it. The permit is held
/// for the connection's life. A connection that cannot be accepted costs
/// itself alone: whoever opens many must not be able to stop the server.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn accept_loop<F, Fut>(
    listener: TcpListener,
    limits: ServeLimits,
    handle: F,
) -> std::io::Result<()>
where
    F: Fn(TcpStream, std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let capacity = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // One connection that ended before it was taken.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => continue,
            // No file or memory left for another. Those already open go on,
            // and as they end there is room again.
            Err(e) => {
                eprintln!("tacenta-server: a connection could not be accepted: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let Ok(permit) = capacity.clone().try_acquire_owned() else {
            // At capacity: close now rather than pile up unbounded work.
            drop(stream);
            continue;
        };
        set_keepalive(&stream, limits.keepalive);
        let fut = handle(stream, peer);
        tokio::spawn(async move {
            let _permit = permit;
            fut.await;
        });
    }
}

/// Read one length-prefixed frame. `Ok(None)` at a clean end of stream.
///
/// **Not cancel-safe.** A future dropped after it has taken some of a frame's
/// bytes has lost them. Use it where nothing else races the read; where the
/// read is one branch of a `select!`, keep a [`FrameReader`] and call
/// [`FrameReader::next`] instead.
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> std::io::Result<Option<Vec<u8>>> {
    FrameReader::new().next(stream).await
}

/// Reads length-prefixed frames and keeps its place when the read is dropped.
///
/// A [`read_frame`] future that is dropped after it has taken part of a frame
/// has lost those bytes: the next read starts in the middle of the frame and
/// takes some of its body for a length prefix. That is what happens to a read
/// that loses a `select!` to another branch. A `FrameReader` holds the bytes
/// read so far and awaits nothing but [`AsyncReadExt::read`], which has taken
/// nothing from the stream when it is dropped before it completes; so
/// [`next`](FrameReader::next) may be dropped at any await, and the next call
/// carries on with the same frame.
///
/// The reader belongs to one stream: calling `next` with a different stream
/// after a dropped call would splice two frames.
pub(crate) struct FrameReader {
    /// The length prefix, of which `header_len` bytes are read.
    header: [u8; 4],
    header_len: usize,
    /// The body, allocated once the prefix is complete and length-checked, of
    /// which `body_len` bytes are read.
    body: Vec<u8>,
    body_len: usize,
    in_body: bool,
}

impl FrameReader {
    pub(crate) fn new() -> Self {
        FrameReader {
            header: [0; 4],
            header_len: 0,
            body: Vec::new(),
            body_len: 0,
            in_body: false,
        }
    }

    /// The next frame. `Ok(None)` at a clean end of stream, which includes one
    /// that ends inside the length prefix; a stream that ends inside a body is
    /// `UnexpectedEof`. Cancel-safe: see the type's documentation.
    pub(crate) async fn next<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
    ) -> std::io::Result<Option<Vec<u8>>> {
        while self.header_len < self.header.len() {
            let read = match stream.read(&mut self.header[self.header_len..]).await {
                Ok(read) => read,
                // A stream that reports its end as an error (a TLS peer that
                // closed without saying so) ends here, as a clean end.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            };
            if read == 0 {
                return Ok(None);
            }
            self.header_len += read;
        }
        if !self.in_body {
            let len = u32::from_be_bytes(self.header) as usize;
            // Reject before allocating: the length comes from the wire.
            if len > MAX_FRAME_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "frame length exceeds the maximum",
                ));
            }
            self.body = vec![0u8; len];
            self.body_len = 0;
            self.in_body = true;
        }
        while self.body_len < self.body.len() {
            let read = stream.read(&mut self.body[self.body_len..]).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof",
                ));
            }
            self.body_len += read;
        }
        self.header_len = 0;
        self.in_body = false;
        Ok(Some(std::mem::take(&mut self.body)))
    }
}

/// `data` behind its length prefix.
fn framed(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let len = u32::try_from(data.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "frame exceeds u32 length")
    })?;
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(buf)
}

/// Write one length-prefixed frame.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    // The prefix and the body together, so a short frame is one message on
    // the WebSocket and one segment on a socket.
    stream.write_all(&framed(data)?).await?;
    stream.flush().await
}

/// Write a tagged server→client frame (`[tag][payload]`).
#[cfg(not(target_arch = "wasm32"))]
async fn write_tagged<W: AsyncWrite + Unpin>(
    stream: &mut W,
    tag: u8,
    payload: &[u8],
    within: Duration,
) -> std::io::Result<()> {
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(tag);
    framed.extend_from_slice(payload);
    write_frame_within(stream, &framed, within).await
}

/// Authenticate a connection, then serve its requests as the
/// authenticated device while pushing notifications of new mail. Generic
/// over the byte stream, so it serves plain TCP or a TLS stream over TCP
/// identically — the framed protocol is the same on either.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_connection<S, A>(
    mut stream: S,
    server: Arc<Server<A>>,
    limits: ServeLimits,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: Authenticator,
{
    // Handshake (untagged frames): challenge, signed response, accept byte.
    // The auth frame is bounded: a peer that connects and never
    // authenticates is closed rather than left holding a slot. The
    // post-handshake loop is not bounded this way — it waits for pushes with
    // nothing to read — so keepalive reaps a dead peer there instead.
    let challenge = server.auth.challenge();
    write_frame_within(&mut stream, &challenge, limits.handshake).await?;
    let Some(auth_frame) = read_frame_within(&mut stream, limits.handshake).await? else {
        return Ok(());
    };
    let Some((device, signature)) = decode_auth(&auth_frame) else {
        write_frame_within(&mut stream, &[0], limits.handshake).await?;
        return Ok(());
    };
    // Read before the check, so that a binding that changes between the two
    // ends the connection at its first request.
    let proved = server.auth.bound_identity(&device);
    if !server.auth.verify(&device, &challenge, &signature) {
        write_frame_within(&mut stream, &[0], limits.handshake).await?;
        return Ok(());
    }
    write_frame_within(&mut stream, &[1], limits.handshake).await?;

    // Register this device's push channel for the duration of the
    // connection, cleaning up on exit.
    let (push_tx, mut push_rx) = mpsc::unbounded_channel::<()>();
    server
        .connected
        .lock()
        .expect("connected mutex poisoned")
        .insert(device.clone(), push_tx.clone());
    if let Some(waker) = server.waker.get() {
        waker.connected(&device);
    }
    let result = serve_authenticated(
        &mut stream,
        &server,
        &device,
        proved.as_deref(),
        &push_tx,
        &mut push_rx,
        limits.idle,
    )
    .await;
    // Remove only this connection's registration: a device that signed in
    // again while this connection was still draining has replaced it, and
    // that live registration must not be evicted by the stale one's exit.
    let mut connected = server.connected.lock().expect("connected mutex poisoned");
    if connected
        .get(&device)
        .is_some_and(|live| live.same_channel(&push_tx))
    {
        connected.remove(&device);
    }
    drop(connected);
    result
}

/// The post-handshake loop: interleave request handling and push
/// delivery on one connection. A single task owns the socket, so
/// responses and pushes never race for the writer.
///
/// The read of the next request frame is one branch of a `select!` against the
/// push channel, so it is dropped whenever a push is ready first, including
/// when the frame is half read. It goes through a [`FrameReader`] for that
/// reason: the reader keeps the bytes it has, and the next pass through the
/// loop carries on with the same frame.
///
/// `proved` is the identity key the device was bound to when it connected
/// ([`Authenticator::bound_identity`]), and `push_tx` what the connection is
/// registered as in [`Server::connected`].
#[cfg(not(target_arch = "wasm32"))]
async fn serve_authenticated<S, A>(
    stream: &mut S,
    server: &Arc<Server<A>>,
    device: &DeviceAddr,
    proved: Option<&[u8]>,
    push_tx: &mpsc::UnboundedSender<()>,
    push_rx: &mut mpsc::UnboundedReceiver<()>,
    idle: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: Authenticator,
{
    let still_bound = || server.auth.bound_identity(device).as_deref() == proved;
    let mut frames = FrameReader::new();
    loop {
        tokio::select! {
            frame = frames.next(stream) => {
                let Some(frame) = frame? else { return Ok(()) };
                let Some(request) = decode_request(&frame) else { return Ok(()) };
                // Deleted, or bound to another key, since it connected. A
                // request already past this check when that happens can
                // leave something behind, which the server's regular
                // clean-up removes.
                if !still_bound() {
                    return Ok(());
                }
                // A push token is the waker's, never the relay's.
                if let Request::SetPush { push } = request {
                    // On a connection the device has replaced since, it comes
                    // late: the network held it back, and over the new one
                    // the person may have turned alerts off.
                    let current = server
                        .connected
                        .lock()
                        .expect("connected mutex poisoned")
                        .get(device)
                        .is_some_and(|live| live.same_channel(push_tx));
                    if !current {
                        return Ok(());
                    }
                    let accepted = server
                        .waker
                        .get()
                        .is_some_and(|waker| waker.set_push(device, push));
                    let response = encode_response(&Response::PushSet { accepted });
                    write_tagged(stream, TAG_RESPONSE, &response, idle).await?;
                    continue;
                }
                // A records key: checked here, where the crypto is,
                // then kept by the relay with the device's backlog sealed to
                // it, all under the relay's lock and journaled as one change.
                if let Request::SetRecordsKey { key } = request {
                    let mut recorded = None;
                    let accepted = server.auth.records_key_ok(&key) && {
                        let mut relay = server.relay.lock().expect("relay mutex poisoned");
                        // The same key again (a client gives it on every
                        // connection): nothing changes, nothing is journaled.
                        if relay.records_key(device) == Some(&key) {
                            true
                        } else {
                            let sealed = relay.reseal(device, |m| {
                                server.auth.seal(&key, &m.from, &m.envelope)
                            });
                            let sealed = sealed && relay.set_records_key(device, key);
                            if sealed && let Some(journal) = server.journal.get() {
                                recorded = Some(journal.record_relay(device, &frame));
                            }
                            sealed
                        }
                    };
                    if let (Some(seq), Some(journal)) = (recorded, server.journal.get()) {
                        journal.durable(seq).await?;
                    }
                    let response = encode_response(&Response::RecordsKeySet { accepted });
                    write_tagged(stream, TAG_RESPONSE, &response, idle).await?;
                    continue;
                }
                // The recipient of a Send is who we may need to wake.
                let recipient = match &request {
                    Request::Send { to, .. } => Some(to.clone()),
                    _ => None,
                };
                // **Refuse a Send to an address nobody has registered,
                // before the relay sees it.** `Relay::enqueue` creates a queue
                // on demand for whatever address it is handed, so an attacker
                // could mint queues for addresses that will never exist and
                // never drain. Gating here rather than inside the relay keeps
                // the relay blind -- it still routes to any device it is asked
                // about -- and leaves the proven `Session` model untouched.
                //
                // No legitimate sender is affected: establishing a session
                // needs the recipient's published bundle, so a client cannot
                // even construct a message for an address the directory does
                // not know.
                //
                // **Tenants are closed.** A recipient in another tenant is
                // refused exactly as an unregistered one, before the relay sees
                // it: a sender learns nothing about who exists there, and
                // nothing is queued for them.
                let payload = match &request {
                    Request::Send { envelope, .. } => envelope.payload.as_slice(),
                    _ => &[],
                };
                let unknown = recipient.as_ref().is_some_and(|to| {
                    !same_tenant(&device.user, &to.user)
                        || !server.auth.knows_recipient(to)
                        || !server.auth.may_send(device, to, payload)
                });
                let mut recorded = None;
                let mut queued = false;
                let response = if unknown {
                    encode_response(&Response::UnknownRecipient)
                } else {
                    let mut relay = server.relay.lock().expect("relay mutex poisoned");
                    // To a device with a records key, the message is sealed
                    // with its sender and stored as an item: the relay,
                    // its snapshot and the journal hold no sender for it.
                    let key = match &request {
                        Request::Send { to, .. } => relay.records_key(to).copied(),
                        _ => None,
                    };
                    let response = match (key, &request) {
                        (Some(key), Request::Send { to, envelope }) => {
                            let tag = server.auth.dedupe_tag(device, envelope);
                            let probe = tacenta_relay::Held::Sealed(tacenta_relay::SealedItem {
                                item: Vec::new(),
                                tag: Some(tag),
                            });
                            if envelope.payload.len() + device.user.len()
                                > tacenta_relay::MAX_ENVELOPE_BYTES
                            {
                                Response::TooLarge
                            } else if relay.is_waiting(to, &probe) {
                                // A resend: accepted, stored once, journaled
                                // once (decision 0155). Its first copy may
                                // not be durable yet: the reply waits for
                                // everything recorded so far, as a plain
                                // resend's does.
                                if let Some(journal) = server.journal.get() {
                                    recorded = journal.recorded();
                                }
                                Response::Ok
                            } else {
                                match server.auth.seal(&key, device, envelope) {
                                    None => Response::TooLarge,
                                    Some(item) => {
                                        let result = relay.enqueue_sealed(to, item.clone(), Some(tag));
                                        let response = match result {
                                            tacenta_relay::Enqueued::Ok => Response::Ok,
                                            tacenta_relay::Enqueued::QueueFull => Response::QueueFull,
                                            tacenta_relay::Enqueued::TooLarge => Response::TooLarge,
                                        };
                                        if response == Response::Ok
                                            && let Some(journal) = server.journal.get()
                                        {
                                            recorded = Some(journal.record_sealed(to, &item));
                                        }
                                        response
                                    }
                                }
                            }
                        }
                        _ => relay.handle(device, request),
                    };
                    queued = recipient.is_some() && response == Response::Ok;
                    if key.is_some() {
                        // Journaled above, as the sealed item.
                    } else if let Some(journal) = server.journal.get() {
                        if matches!(
                            (&recipient, &response),
                            (Some(_), Response::Ok) | (None, Response::Acked { accepted: true })
                        ) {
                            // A change is journaled under the same lock it was
                            // made under, so the journal's order is the relay's.
                            recorded = Some(journal.record_relay(device, &frame));
                        } else if matches!(
                            &response,
                            Response::Delivered { messages, .. } if !messages.is_empty()
                        ) || matches!(
                            &response,
                            Response::DeliveredSealed { items, .. } if !items.is_empty()
                        ) {
                            // **A poll hands out only what is durable.** A
                            // message is in the relay from the moment its send
                            // is handled, before its record is durable. Handed
                            // out then lost in a crash, it would be decrypted by
                            // a recipient whose next acknowledgement then
                            // counts positions the restarted relay fills with
                            // other messages. So the delivery waits for
                            // everything recorded so far, which under this
                            // lock includes every message it carries.
                            recorded = journal.recorded();
                        }
                    }
                    encode_response(&response)
                };
                // **Durable before the reply.** A sender told its message was
                // accepted, or a recipient told its acknowledgement was
                // applied, can rely on it across a crash. If the journal
                // cannot say so, the connection ends without a reply and the
                // client retries.
                if let (Some(seq), Some(journal)) = (recorded, server.journal.get()) {
                    journal.durable(seq).await?;
                }
                write_tagged(stream, TAG_RESPONSE, &response, idle).await?;
                // Only wake a recipient we actually enqueued for.
                if let Some(recipient) = recipient.filter(|_| !unknown) {
                    notify(server, device, &recipient, queued);
                }
            }
            push = push_rx.recv() => {
                // `None` cannot occur while this task holds the sender.
                if push.is_some() {
                    if !still_bound() {
                        return Ok(());
                    }
                    write_tagged(stream, TAG_PUSH, &[], idle).await?;
                }
            }
        }
    }
}

/// Wake a device's connection if it is connected. A closed receiver
/// (a race with disconnect) is harmless. A device with no connection, for
/// which a message was `queued`, is handed to the waker, if there is one;
/// not for a message from the same account's other device. Nothing in one is
/// news to the person, it would use up the few wakes the push services
/// allow, and it would tell them when the person writes on the computer.
#[cfg(not(target_arch = "wasm32"))]
fn notify<A: Authenticator>(
    server: &Arc<Server<A>>,
    from: &DeviceAddr,
    device: &DeviceAddr,
    queued: bool,
) {
    if !server.notify_connection(device)
        && queued
        && from.user != device.user
        && let Some(waker) = server.waker.get()
    {
        waker.wake(device);
    }
}

/// Accept connections forever, serving each against the shared server.
/// Returns only on a fatal accept error.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve<A: Authenticator>(
    listener: TcpListener,
    server: Arc<Server<A>>,
) -> std::io::Result<()> {
    serve_with_limits(listener, server, ServeLimits::default()).await
}

/// [`serve`] under explicit [`ServeLimits`].
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_with_limits<A: Authenticator>(
    listener: TcpListener,
    server: Arc<Server<A>>,
    limits: ServeLimits,
) -> std::io::Result<()> {
    accept_loop(listener, limits, move |stream, _peer| {
        let server = server.clone();
        // A per-connection error just ends that connection.
        async move {
            let _ = serve_connection(stream, server, limits).await;
        }
    })
    .await
}

/// Like [`serve`], but each accepted connection is wrapped in TLS before the
/// framed protocol runs. A failed TLS handshake just ends that connection.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_tls<A: Authenticator>(
    listener: TcpListener,
    server: Arc<Server<A>>,
    tls: ServerTls,
) -> std::io::Result<()> {
    serve_tls_with_limits(listener, server, tls, ServeLimits::default()).await
}

/// [`serve_tls`] under explicit [`ServeLimits`].
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_tls_with_limits<A: Authenticator>(
    listener: TcpListener,
    server: Arc<Server<A>>,
    tls: ServerTls,
    limits: ServeLimits,
) -> std::io::Result<()> {
    accept_loop(listener, limits, move |tcp, _peer| {
        let server = server.clone();
        let tls = tls.clone();
        async move {
            if let Some(stream) = tls.accept(tcp, limits.handshake).await {
                let _ = serve_connection(stream, server, limits).await;
            }
        }
    })
    .await
}

/// A client connection to a relay server, authenticated as one device.
/// A background task reads the socket and demultiplexes server frames
/// into responses (paired with requests) and push notifications. The write
/// half is boxed so the connection is agnostic to the underlying stream
/// (plain TCP, TLS over TCP, or the WebSocket carriage). The task queues at
/// most two responses that have not been taken; one more ends the connection
/// (see [`UnmatchedResponses`]).
pub struct Connection {
    write: Box<dyn AsyncWrite + Unpin + Send + Sync>,
    responses: mpsc::Receiver<Vec<u8>>,
    /// Set by the reader, before it stops, when a response arrived with the
    /// queue full. Once set, nothing is sent and nothing queued is served.
    overflowed: Arc<AtomicBool>,
    pushes: mpsc::UnboundedReceiver<()>,
    /// Pinged on every push and when the reader ends, for a waiter that
    /// holds no reference to the connection (see [`Connection::establish_with_signal`]).
    signal: Arc<Notify>,
    /// Dropped with the connection, which ends the reader task and with it
    /// the socket; nothing lingers on the runtime once the caller lets go.
    _stop: tokio::sync::oneshot::Sender<()>,
    /// Requests whose frames were written and whose responses have not been
    /// taken. A request whose future was dropped after its frame went out leaves
    /// one here; the next request drains it first, so it cannot read an older
    /// request's response.
    outstanding: usize,
    /// A request future was dropped, or its write failed, while its frame was
    /// being written: half a frame may be on the wire, so nothing more is sent.
    torn: bool,
}

impl Connection {
    /// Connect over TCP and authenticate as `device`. `sign` produces the
    /// device's signature over the server's challenge (the caller owns
    /// the identity key and the signing crypto). Fails if the server
    /// rejects the identity.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_as(
        addr: impl ToSocketAddrs,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<Connection> {
        Connection::connect_as_with_signal(addr, device, sign, Arc::new(Notify::new())).await
    }

    /// [`connect_as`](Connection::connect_as), pinging `signal` as
    /// [`establish_with_signal`](Connection::establish_with_signal) does.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_as_with_signal(
        addr: impl ToSocketAddrs,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        signal: Arc<Notify>,
    ) -> std::io::Result<Connection> {
        let stream = TcpStream::connect(addr).await?;
        Connection::establish_with_signal(stream, device, sign, signal).await
    }

    /// Connect over TLS to a server presenting `server_name`, then
    /// authenticate as `device`. `tls` decides which server certificate to
    /// trust. The handshake runs inside the encrypted stream.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_as_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls: &ClientTls,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<Connection> {
        Connection::connect_as_tls_with_signal(
            addr,
            server_name,
            tls,
            device,
            sign,
            Arc::new(Notify::new()),
        )
        .await
    }

    /// [`connect_as_tls`](Connection::connect_as_tls), pinging `signal` as
    /// [`establish_with_signal`](Connection::establish_with_signal) does.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_as_tls_with_signal(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls: &ClientTls,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        signal: Arc<Notify>,
    ) -> std::io::Result<Connection> {
        let tcp = TcpStream::connect(addr).await?;
        let stream = tls.wrap(server_name, tcp).await?;
        Connection::establish_with_signal(stream, device, sign, signal).await
    }

    /// Authenticate as `device` over an already-connected `stream`, then
    /// start the reader task. The transport layer — TCP, or TLS over TCP —
    /// is the caller's; this speaks the framed protocol over whatever it is
    /// given, so a TLS client wraps a stream and calls this.
    pub async fn establish<S>(
        stream: S,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<Connection>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        Connection::establish_with_signal(stream, device, sign, Arc::new(Notify::new())).await
    }

    /// [`establish`](Connection::establish), pinging `signal` on every push
    /// the server sends and once when the reader ends. A client hands the
    /// same signal to every connection it makes, so something that wants to
    /// wait for mail can do so without holding the connection, or the
    /// client, and then poll: the wait is a `Notify` with a stored permit,
    /// so a push that lands between a poll and the wait is not missed.
    pub async fn establish_with_signal<S>(
        mut stream: S,
        device: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        signal: Arc<Notify>,
    ) -> std::io::Result<Connection>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let challenge = read_frame(&mut stream).await?.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no challenge")
        })?;
        let signature = sign(&challenge);
        write_frame(&mut stream, &tacenta_relay::encode_auth(device, &signature)).await?;
        match read_frame(&mut stream).await?.as_deref() {
            Some([1]) => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "authentication rejected",
                ));
            }
        }

        // Split the stream; a reader task routes tagged frames.
        let (mut read, write) = tokio::io::split(stream);
        let (resp_tx, responses) = mpsc::channel(MAX_QUEUED_RESPONSES);
        let (push_tx, pushes) = mpsc::unbounded_channel();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let reader_signal = signal.clone();
        let overflowed = Arc::new(AtomicBool::new(false));
        let reader_overflowed = overflowed.clone();
        crate::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = &mut stop_rx => break,
                    read = read_frame(&mut read) => match read {
                        Ok(Some(frame)) => frame,
                        _ => break,
                    },
                };
                match frame.split_first() {
                    Some((&TAG_RESPONSE, body)) => match resp_tx.try_send(body.to_vec()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            // Nothing more is read from this peer. The flag
                            // is set before the queue is dropped with the
                            // task, so a caller that finds the queue closed
                            // finds the flag set.
                            reader_overflowed.store(true, Ordering::Release);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    },
                    Some((&TAG_PUSH, _)) => {
                        reader_signal.notify_one();
                        if push_tx.send(()).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            // The connection is gone: every waiter polls, meets the error,
            // and reconnects, rather than waiting on a socket that will never
            // push again; the permit is for a waiter that arrives later.
            reader_signal.notify_waiters();
            reader_signal.notify_one();
        });

        Ok(Connection {
            write: Box::new(write),
            responses,
            overflowed,
            _stop: stop_tx,
            pushes,
            signal,
            outstanding: 0,
            torn: false,
        })
    }

    /// Close the connection now: the reader stops and the server sees the
    /// stream end, so it treats the device as gone (and may wake it by push,
    /// decision 0162 increment 16) rather than as connected. Every later
    /// request fails with `BrokenPipe`.
    pub async fn close(&mut self) {
        // Dropping the old stop sender ends the reader task.
        self._stop = tokio::sync::oneshot::channel().0;
        let _ = self.write.shutdown().await;
        self.torn = true;
    }

    /// Send an encoded request frame and await the encoded response.
    /// The caller encodes/decodes with `tacenta_relay`'s protocol
    /// functions; this only moves bytes.
    ///
    /// The future may be dropped at any await. A request dropped after its frame
    /// was written leaves its response to arrive later; the next call takes and
    /// discards it before it writes, so it is never mistaken for the next
    /// call's own. A request dropped while its frame was being written may have
    /// left half a frame on the wire: the connection then refuses every request
    /// with `BrokenPipe` and the caller reconnects.
    ///
    /// A peer that sends more response frames than requests can account for
    /// ends the connection: this call, and every later one, fails with
    /// `InvalidData` carrying [`UnmatchedResponses`], and the caller
    /// reconnects.
    pub async fn request(&mut self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        if self.torn {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "a request was dropped while its frame was being written",
            ));
        }
        if self.overflowed.load(Ordering::Acquire) {
            return Err(unmatched_responses());
        }
        while self.outstanding > 0 {
            self.take_response().await?;
            self.outstanding -= 1;
        }
        self.torn = true;
        write_frame(&mut self.write, request).await?;
        self.torn = false;
        self.outstanding += 1;
        let response = self.take_response().await?;
        self.outstanding -= 1;
        Ok(response)
    }

    async fn take_response(&mut self) -> std::io::Result<Vec<u8>> {
        let response = self.responses.recv().await;
        // Checked after the wait, whatever it returned: a frame that was
        // queued before the overflow is not served once the connection has
        // failed, and an end of the queue caused by the overflow is reported
        // as that, not as a missing response.
        if self.overflowed.load(Ordering::Acquire) {
            return Err(unmatched_responses());
        }
        response
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no response"))
    }

    /// Await the next push notification: the server signals that mail has
    /// arrived for this device (the client then polls to fetch it).
    /// `None` if the connection has closed.
    pub async fn next_notification(&mut self) -> Option<()> {
        self.pushes.recv().await
    }

    /// The signal this connection pings on every push and when it ends.
    pub fn signal(&self) -> Arc<Notify> {
        self.signal.clone()
    }
}

#[cfg(test)]
mod server_read_tests;
#[cfg(test)]
mod unmatched_response_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tacenta_relay::{Request, StoredMessage, decode_response, encode_request};
    use tacenta_wire::{Envelope, Kind};

    fn env(byte: u8) -> Envelope {
        Envelope {
            kind: Kind::Dm,
            payload: vec![byte, byte],
        }
    }

    fn msg(from: &DeviceAddr, byte: u8) -> StoredMessage {
        StoredMessage {
            from: from.clone(),
            envelope: env(byte),
        }
    }

    /// A trivial authenticator for transport tests: the "signature" is
    /// the device name, so no real crypto is exercised here — the crypto
    /// path is validated in `tacenta-core`'s networked test. This still
    /// runs the full handshake shape (challenge, response, accept/reject).
    struct NameAuth;
    impl Authenticator for NameAuth {
        fn challenge(&self) -> Vec<u8> {
            b"fixed-test-challenge".to_vec()
        }
        fn verify(&self, device: &DeviceAddr, _challenge: &[u8], signature: &[u8]) -> bool {
            signature == device.user.as_bytes()
        }
    }

    fn sign_as(device: &DeviceAddr) -> impl FnOnce(&[u8]) -> Vec<u8> {
        let user = device.user.clone();
        move |_challenge| user.into_bytes()
    }

    /// A frame whose length prefix exceeds the cap is refused **before** the
    /// buffer is allocated: the reader sees only the 4 length bytes, not
    /// a body of the claimed size, so a hostile `u32` cannot make it allocate
    /// gigabytes. The under-cap case still reads its body normally.
    #[tokio::test]
    async fn an_oversized_frame_length_is_refused_before_allocating() {
        // Just the length prefix, claiming one byte past the cap; no body.
        let huge = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        let err = read_frame(&mut &huge[..]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // The all-ones u32 (~4 GiB) is refused the same way, on 4 bytes of input.
        let max_u32 = u32::MAX.to_be_bytes();
        assert_eq!(
            read_frame(&mut &max_u32[..]).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        // A legitimate small frame still round-trips: length prefix + body.
        let mut ok = 3u32.to_be_bytes().to_vec();
        ok.extend_from_slice(b"hey");
        assert_eq!(read_frame(&mut &ok[..]).await.unwrap().unwrap(), b"hey");
    }

    /// How `read_frame` reports a stream that ends inside a frame, and that it
    /// reads a frame the stream delivers a byte at a time. A stream that ends
    /// in the length prefix ends cleanly; one that ends in the body is an
    /// error; neither depends on how the bytes are split across reads.
    #[tokio::test]
    async fn read_frame_reports_where_a_stream_ends_and_reads_split_frames() {
        let prefix = 5u32.to_be_bytes();
        for cut in 0..4 {
            assert_eq!(
                read_frame(&mut &prefix[..cut]).await.unwrap(),
                None,
                "{cut}"
            );
        }
        let mut short = prefix.to_vec();
        short.extend_from_slice(b"abc");
        assert_eq!(
            read_frame(&mut &short[..]).await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );

        // An empty frame, then a frame, from one buffer.
        let mut two = 0u32.to_be_bytes().to_vec();
        two.extend_from_slice(&3u32.to_be_bytes());
        two.extend_from_slice(b"xyz");
        let mut input = &two[..];
        assert_eq!(read_frame(&mut input).await.unwrap().unwrap(), b"");
        assert_eq!(read_frame(&mut input).await.unwrap().unwrap(), b"xyz");
        assert_eq!(read_frame(&mut input).await.unwrap(), None);

        // A pipe that holds one byte, so every read returns at most one.
        let (mut reader, mut writer) = tokio::io::duplex(1);
        let body: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let sent = body.clone();
        tokio::spawn(async move {
            write_frame(&mut writer, &sent).await.unwrap();
        });
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), body);
    }

    /// A journal that records and holds every reply until the test opens it.
    struct GatedJournal {
        recorded: std::sync::Mutex<Vec<Vec<u8>>>,
        open: tokio::sync::watch::Sender<bool>,
    }
    impl journal::Journal for GatedJournal {
        fn record_relay(&self, _device: &DeviceAddr, request: &[u8]) -> u64 {
            let mut r = self.recorded.lock().unwrap();
            r.push(request.to_vec());
            r.len() as u64
        }
        fn record_sealed(&self, _to: &DeviceAddr, item: &[u8]) -> u64 {
            let mut r = self.recorded.lock().unwrap();
            r.push(item.to_vec());
            r.len() as u64
        }
        fn recorded(&self) -> Option<u64> {
            let n = self.recorded.lock().unwrap().len() as u64;
            (n > 0).then_some(n)
        }
        fn durable(&self, _seq: u64) -> journal::Durable<'_> {
            let mut rx = self.open.subscribe();
            Box::pin(async move {
                while !*rx.borrow_and_update() {
                    rx.changed().await.map_err(std::io::Error::other)?;
                }
                Ok(())
            })
        }
    }

    /// **Durable before the reply.** With a journal, an accepted send and an
    /// applied acknowledgement are recorded, and neither is answered until
    /// the journal says the record is durable; a poll changes nothing and is
    /// neither recorded nor held.
    #[tokio::test]
    async fn a_change_is_answered_only_once_the_journal_has_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let journal = Arc::new(GatedJournal {
            recorded: std::sync::Mutex::new(Vec::new()),
            open: tokio::sync::watch::channel(false).0,
        });
        let hub = server(Relay::new(), NameAuth);
        hub.set_journal(journal.clone());
        tokio::spawn(serve(listener, hub));

        let bob = DeviceAddr::new("+bob", 1);
        let mut conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();
        let send = encode_request(&Request::Send {
            to: bob.clone(),
            envelope: env(0x10),
        });
        // Held: the journal has not said it is durable.
        let held = tokio::time::timeout(Duration::from_millis(500), conn.request(&send)).await;
        assert!(
            held.is_err(),
            "a send was answered before its record was durable"
        );
        assert_eq!(
            journal.recorded.lock().unwrap().as_slice(),
            std::slice::from_ref(&send)
        );
        journal.open.send_replace(true);

        // Open: the next exchanges are answered, the poll unrecorded.
        let mut conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();
        let poll = conn
            .request(&encode_request(&Request::Poll {
                device: bob.clone(),
            }))
            .await
            .unwrap();
        assert!(
            matches!(decode_response(&poll), Some(Response::Delivered { ref messages, .. }) if messages.len() == 1),
            "the held send was applied"
        );
        let ack = encode_request(&Request::Ack {
            device: bob.clone(),
            up_to: 1,
        });
        assert_eq!(
            decode_response(&conn.request(&ack).await.unwrap()),
            Some(Response::Acked { accepted: true })
        );
        assert_eq!(journal.recorded.lock().unwrap().as_slice(), [send, ack]);
    }

    /// **A poll hands out only what is durable.** A send the journal has
    /// not yet made durable is in the relay's queue, but a poll that would
    /// deliver it waits with the send; a poll with nothing to deliver is
    /// answered at once.
    #[tokio::test]
    async fn a_poll_waits_until_what_it_delivers_is_durable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let journal = Arc::new(GatedJournal {
            recorded: std::sync::Mutex::new(Vec::new()),
            open: tokio::sync::watch::channel(false).0,
        });
        let hub = server(Relay::new(), NameAuth);
        hub.set_journal(journal.clone());
        tokio::spawn(serve(listener, hub));

        let alice = DeviceAddr::new("+alice", 1);
        let bob = DeviceAddr::new("+bob", 1);
        let mut bob_conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();
        let poll = encode_request(&Request::Poll {
            device: bob.clone(),
        });
        let empty = tokio::time::timeout(Duration::from_millis(500), bob_conn.request(&poll))
            .await
            .expect("a poll with nothing to deliver is not held")
            .unwrap();
        assert!(
            matches!(decode_response(&empty), Some(Response::Delivered { ref messages, .. }) if messages.is_empty())
        );

        let mut alice_conn = Connection::connect_as(addr, &alice, sign_as(&alice))
            .await
            .unwrap();
        let send = encode_request(&Request::Send {
            to: bob.clone(),
            envelope: env(0x10),
        });
        let sending = tokio::spawn(async move { alice_conn.request(&send).await });
        // The send is in the relay (recorded, not yet durable).
        for _ in 0..50 {
            if !journal.recorded.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(journal.recorded.lock().unwrap().len(), 1);
        let mut bob_conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();
        let held = tokio::time::timeout(Duration::from_millis(500), bob_conn.request(&poll)).await;
        assert!(
            held.is_err(),
            "a poll delivered a message whose record was not durable"
        );

        journal.open.send_replace(true);
        assert!(sending.await.unwrap().is_ok());
        let mut bob_conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();
        let delivered = bob_conn.request(&poll).await.unwrap();
        assert!(
            matches!(decode_response(&delivered), Some(Response::Delivered { ref messages, .. }) if messages.len() == 1),
            "once durable, it is delivered"
        );
    }

    /// A client authenticates over a real TCP socket, then exchanges
    /// frames: send two envelopes, poll them back, acknowledge, poll
    /// empty, and a cross-device poll is refused.
    #[tokio::test]
    async fn client_and_server_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, server(Relay::new(), NameAuth)));

        let bob = DeviceAddr::new("+bob", 1);
        let mut conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();

        for e in [env(0x10), env(0x20)] {
            let resp = conn
                .request(&encode_request(&Request::Send {
                    to: bob.clone(),
                    envelope: e,
                }))
                .await
                .unwrap();
            assert_eq!(decode_response(&resp), Some(Response::Ok));
        }

        let resp = conn
            .request(&encode_request(&Request::Poll {
                device: bob.clone(),
            }))
            .await
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Delivered {
                from: 0,
                messages: vec![msg(&bob, 0x10), msg(&bob, 0x20)],
            })
        );

        let resp = conn
            .request(&encode_request(&Request::Ack {
                device: bob.clone(),
                up_to: 2,
            }))
            .await
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Acked { accepted: true })
        );

        let resp = conn
            .request(&encode_request(&Request::Poll {
                device: bob.clone(),
            }))
            .await
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Delivered {
                from: 2,
                messages: vec![]
            })
        );

        // Polling a *different* device's queue is refused by the relay.
        let resp = conn
            .request(&encode_request(&Request::Poll {
                device: DeviceAddr::new("+someone-else", 1),
            }))
            .await
            .unwrap();
        assert_eq!(decode_response(&resp), Some(Response::Unauthorized));
    }

    /// A client that cannot produce a valid signature is rejected at the
    /// handshake — it never reaches the request loop.
    #[tokio::test]
    async fn bad_signature_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, server(Relay::new(), NameAuth)));

        let bob = DeviceAddr::new("+bob", 1);
        let result = Connection::connect_as(addr, &bob, |_challenge| b"wrong".to_vec()).await;
        assert!(result.is_err());
    }

    /// When Alice sends to Bob, Bob's connected client is pushed a
    /// notification — no polling required to learn mail arrived.
    #[tokio::test]
    async fn recipient_is_pushed_on_send() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, server(Relay::new(), NameAuth)));

        let alice = DeviceAddr::new("+alice", 1);
        let bob = DeviceAddr::new("+bob", 1);
        let mut alice_conn = Connection::connect_as(addr, &alice, sign_as(&alice))
            .await
            .unwrap();
        let mut bob_conn = Connection::connect_as(addr, &bob, sign_as(&bob))
            .await
            .unwrap();

        // Alice sends to Bob.
        let resp = alice_conn
            .request(&encode_request(&Request::Send {
                to: bob.clone(),
                envelope: env(0x42),
            }))
            .await
            .unwrap();
        assert_eq!(decode_response(&resp), Some(Response::Ok));

        // Bob is notified, then polls and finds the message.
        bob_conn.next_notification().await.expect("push");
        let resp = bob_conn
            .request(&encode_request(&Request::Poll { device: bob }))
            .await
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Delivered {
                from: 0,
                messages: vec![msg(&alice, 0x42)],
            })
        );
    }

    /// A request whose future is dropped after its frame was written leaves its response on the way.
    /// The next request must not take it for its own: the caller that cancels a wait (a timeout
    /// around a receive) and asks again gets the answer to the second question. The server
    /// side is scripted, so the frame is known to have been written, and the answer to it is known
    /// not to have arrived, when the future is dropped.
    #[tokio::test]
    async fn a_request_dropped_after_its_frame_was_written_does_not_answer_the_next_request() {
        let (client_end, server_end) = tokio::io::duplex(4096);
        let (mut server_read, mut server_write) = tokio::io::split(server_end);
        let (seen_tx, mut seen) = mpsc::unbounded_channel::<Vec<u8>>();
        let (answer_tx, mut answers) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            write_frame(&mut server_write, b"challenge").await.unwrap();
            read_frame(&mut server_read).await.unwrap();
            write_frame(&mut server_write, &[1]).await.unwrap();
            tokio::spawn(async move {
                while let Some(answer) = answers.recv().await {
                    let mut frame = vec![TAG_RESPONSE];
                    frame.extend_from_slice(&answer);
                    write_frame(&mut server_write, &frame).await.unwrap();
                }
            });
            while let Ok(Some(frame)) = read_frame(&mut server_read).await {
                let _ = seen_tx.send(frame);
            }
        });
        let bob = DeviceAddr::new("+bob", 1);
        let mut conn = Connection::establish(client_end, &bob, sign_as(&bob))
            .await
            .unwrap();

        // The first request runs until the server has read its frame, and is dropped there.
        {
            let mut first = Box::pin(conn.request(b"first"));
            tokio::select! {
                _ = &mut first => panic!("nothing answered the first request yet"),
                frame = seen.recv() => assert_eq!(frame.as_deref(), Some(b"first".as_slice())),
            }
        }
        // Its answer arrives afterwards, and so does the answer to the next request.
        answer_tx.send(b"answer to first".to_vec()).unwrap();
        answer_tx.send(b"answer to second".to_vec()).unwrap();
        let answer = conn.request(b"second").await.unwrap();
        assert_eq!(answer, b"answer to second");
        assert_eq!(seen.recv().await.as_deref(), Some(b"second".as_slice()));
        // And the connection carries on in step.
        answer_tx.send(b"answer to third".to_vec()).unwrap();
        assert_eq!(conn.request(b"third").await.unwrap(), b"answer to third");
    }

    /// A request dropped while its frame is being written may have left half a frame on the wire.
    /// Nothing more can be sent on that connection: the next request fails at once, so its caller
    /// reconnects, instead of writing a second frame after a partial one.
    #[tokio::test]
    async fn a_request_dropped_half_way_through_its_frame_poisons_the_connection() {
        let (client_end, mut server_end) = tokio::io::duplex(8);
        let bob = DeviceAddr::new("+bob", 1);
        tokio::spawn(async move {
            write_frame(&mut server_end, b"challenge").await.unwrap();
            read_frame(&mut server_end).await.unwrap();
            write_frame(&mut server_end, &[1]).await.unwrap();
            // Reads nothing more, so a large frame fills the pipe and the write stalls.
            std::future::pending::<()>().await;
        });
        let mut conn = Connection::establish(client_end, &bob, sign_as(&bob))
            .await
            .unwrap();
        let stalled =
            tokio::time::timeout(Duration::from_millis(50), conn.request(&[7u8; 64])).await;
        assert!(stalled.is_err(), "the write is stuck on the full pipe");
        let next = tokio::time::timeout(Duration::from_secs(10), conn.request(b"x"))
            .await
            .expect("the next request answers at once");
        assert_eq!(
            next.expect_err("the connection is unusable").kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
}

#[cfg(test)]
/// Metadata protection, M1 (code read 1, MA-1): a resend to a device with a
/// records key, matched by its tag while the first copy's record is not yet
/// durable, is not answered until it is, as a plain resend is not.
mod records_resend {
    use super::*;
    use tacenta_relay::{Request, decode_response, encode_request};
    use tacenta_wire::{Envelope, Kind};

    struct KeyAuth;
    impl Authenticator for KeyAuth {
        fn challenge(&self) -> Vec<u8> {
            b"c".to_vec()
        }
        fn verify(&self, device: &DeviceAddr, _c: &[u8], s: &[u8]) -> bool {
            s == device.user.as_bytes()
        }
        fn records_key_ok(&self, _k: &[u8; 32]) -> bool {
            true
        }
        fn seal(&self, _k: &[u8; 32], from: &DeviceAddr, e: &Envelope) -> Option<Vec<u8>> {
            let mut v = vec![0xEE];
            v.extend_from_slice(from.user.as_bytes());
            v.extend_from_slice(&e.payload);
            Some(v)
        }
        fn dedupe_tag(&self, from: &DeviceAddr, e: &Envelope) -> [u8; 32] {
            let mut t = [0u8; 32];
            t[0] = from.device as u8;
            t[1] = e.payload[0];
            t
        }
    }
    fn sign_as(d: &DeviceAddr) -> impl FnOnce(&[u8]) -> Vec<u8> {
        let u = d.user.clone();
        move |_| u.into_bytes()
    }

    struct Gated {
        n: std::sync::Mutex<u64>,
        open: tokio::sync::watch::Sender<bool>,
    }
    impl journal::Journal for Gated {
        fn record_relay(&self, _d: &DeviceAddr, _r: &[u8]) -> u64 {
            let mut n = self.n.lock().unwrap();
            *n += 1;
            *n
        }
        fn record_sealed(&self, _d: &DeviceAddr, _i: &[u8]) -> u64 {
            let mut n = self.n.lock().unwrap();
            *n += 1;
            *n
        }
        fn recorded(&self) -> Option<u64> {
            let n = *self.n.lock().unwrap();
            (n > 0).then_some(n)
        }
        fn durable(&self, _s: u64) -> journal::Durable<'_> {
            let mut rx = self.open.subscribe();
            Box::pin(async move {
                while !*rx.borrow_and_update() {
                    rx.changed().await.map_err(std::io::Error::other)?;
                }
                Ok(())
            })
        }
    }

    /// A resend that arrives on a second connection while the first send's
    /// record is not yet durable. `keyed`: bob has a records key.
    async fn resend_answered_early(keyed: bool) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut relay = Relay::new();
        let bob = DeviceAddr::new("+bob", 1);
        let alice = DeviceAddr::new("+alice", 1);
        if keyed {
            assert!(relay.set_records_key(&bob, [9; 32]));
        }
        let j = Arc::new(Gated {
            n: std::sync::Mutex::new(0),
            open: tokio::sync::watch::channel(false).0,
        });
        let hub = server(relay, KeyAuth);
        hub.set_journal(j.clone());
        tokio::spawn(serve(listener, hub));
        let send = encode_request(&Request::Send {
            to: bob.clone(),
            envelope: Envelope {
                kind: Kind::Dm,
                payload: vec![0x42, 1],
            },
        });
        // First copy: held (journal closed); the client gives up on it.
        let mut c1 = Connection::connect_as(addr, &alice, sign_as(&alice))
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_millis(300), c1.request(&send)).await;
        assert!(first.is_err(), "the first copy is held");
        drop(c1);
        // The resend on a fresh connection, journal still closed.
        let mut c2 = Connection::connect_as(addr, &alice, sign_as(&alice))
            .await
            .unwrap();
        let second = tokio::time::timeout(Duration::from_millis(300), c2.request(&send)).await;
        match second {
            Ok(Ok(r)) => {
                let _ = decode_response(&r);
                true
            }
            _ => false,
        }
    }

    #[tokio::test]
    async fn a_plain_resend_waits_for_the_first_copy() {
        assert!(!resend_answered_early(false).await);
    }
    #[tokio::test]
    async fn a_sealed_resend_waits_for_the_first_copy() {
        assert!(
            !resend_answered_early(true).await,
            "sealed resend answered Ok before durable"
        );
    }
}
