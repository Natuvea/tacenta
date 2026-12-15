//! Foreign-language bindings for the Tacenta client, via UniFFI.
//!
//! This exposes the [`tacenta_client`] app surface (decision 0157) to Swift
//! and Kotlin, and nothing else: a [`Tenant`] (`connect`, `signUp`,
//! `signIn`) and the [`Client`] it signs in (`address`, `find`, `send`,
//! `messages`, `shutdown`). Each object wraps the Rust one of the same name,
//! so a call does the same thing on every head.
//!
//! Every call that touches the network or the client's state is `async`:
//! Swift sees `async throws` methods and Kotlin `suspend fun`s. Each call
//! spawns its work on the SDK's own runtime and awaits the task, so the work
//! runs on the SDK's threads rather than on whichever thread the app awaits
//! from, and a call the app cancels detaches from a task that still runs to
//! completion: a socket round trip is never torn mid-response, and an item
//! `next` was waiting for is kept for the next call rather than lost.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::FutureExt;
use futures_util::future::Shared;
use tokio::sync::Mutex;

use tacenta_client::{
    Address as CoreAddress, Client as CoreClient, Content as CoreContent, Incoming as CoreIncoming,
    KeepState as CoreKeepState, Messages as CoreMessages, SecureStore as CoreSecureStore,
    SecureStoreError as CoreSecureStoreError, Tenant as CoreTenant,
};

uniffi::setup_scaffolding!();

/// A device's address: the user's handle (for example `acme/alice`) and the
/// device number.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Address {
    pub user: String,
    pub device: u32,
}

fn address_of(a: &CoreAddress) -> Address {
    Address {
        user: a.user.clone(),
        device: a.device,
    }
}

fn core_address(a: Address) -> CoreAddress {
    CoreAddress {
        user: a.user,
        device: a.device,
    }
}

/// What arrives, in order. Within one delivery, `Unreadable` notices come
/// first, then the messages, then the `Delivered` notices.
///
/// The message's fields sit on the case itself rather than in a `Message`
/// record: UniFFI's Kotlin nests each case as a class inside `Incoming`, and
/// a case named `Message` holding a record named `Message` does not compile.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum Incoming {
    /// A message, decrypted.
    Message {
        from: Address,
        content: Content,
        /// Stable across redelivery: a message handed over again after a
        /// crash has the same id, so an app that stores by id stores it
        /// once.
        id: String,
    },
    /// A message from `from` arrived and could not be read: its content is
    /// lost to this device, for instance after an older backup was
    /// restored. Given once per sender until one of their messages reads
    /// again.
    Unreadable { from: Address },
    /// A message this device sent arrived on `to`'s device: `id` is what
    /// `send` returned (decision 0166). Given again if the app restarts
    /// before it asks for the next item, so mark it by id. Until this, a
    /// sent message is on its way; the server keeps it until the
    /// recipient's device takes it.
    Delivered { to: Address, id: String },
    /// This device's sessions were discarded at sign-in: its saved state
    /// was found older than one already seen, by the secure store's counter
    /// or by a record this device signed that the server showed (decision
    /// 0163); the server cannot cause it by itself. Contacts' next messages
    /// start new sessions, and messages sent under the old ones are lost.
    /// Show one quiet line, such as "Some earlier messages can't be shown on
    /// this phone.", in the chats it affects. Given before anything that
    /// arrives after it.
    SessionsReset,
}

impl From<CoreIncoming> for Incoming {
    fn from(item: CoreIncoming) -> Incoming {
        match item {
            CoreIncoming::Message(m) => Incoming::Message {
                from: address_of(&m.from),
                content: m.content.into(),
                id: m.id,
            },
            CoreIncoming::Unreadable { from } => Incoming::Unreadable {
                from: address_of(&from),
            },
            CoreIncoming::Delivered { to, id } => Incoming::Delivered {
                to: address_of(&to),
                id,
            },
            CoreIncoming::SessionsReset => Incoming::SessionsReset,
        }
    }
}

/// What a message carries (decision 0159). Each case holds its fields
/// directly, as `Incoming` does, so no case shadows a record of its name.
#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum Content {
    Text {
        text: String,
    },
    /// A place, for the app to show on a map. Degrees, carried to 1e-7
    /// degree; latitude -90 to 90, longitude -180 to 180; label at most 256
    /// bytes.
    Location {
        latitude: f64,
        longitude: f64,
        accuracy_meters: Option<u32>,
        label: Option<String>,
    },
    /// A request for payment. Data only: the SDK moves no money. The amount
    /// is in the currency's minor unit, 1 to 2^53 - 1; the currency three
    /// letters A to Z; the memo at most 1024 bytes and the reference 256.
    PaymentRequest {
        amount: u64,
        currency: String,
        memo: Option<String>,
        reference: Option<String>,
    },
    /// An app's own kind of message, under a name of 1 to 64 bytes of a to
    /// z, 0 to 9, '.', '-' and '_'.
    Custom {
        name: String,
        data: Vec<u8>,
    },
    /// Content this version cannot read. Show it as a message this version
    /// cannot display. Never sent.
    Unsupported,
}

impl From<CoreContent> for Content {
    fn from(content: CoreContent) -> Content {
        match content {
            CoreContent::Text(text) => Content::Text { text },
            CoreContent::Location(l) => Content::Location {
                latitude: l.latitude,
                longitude: l.longitude,
                accuracy_meters: l.accuracy_meters,
                label: l.label,
            },
            CoreContent::PaymentRequest(p) => Content::PaymentRequest {
                amount: p.amount,
                currency: p.currency,
                memo: p.memo,
                reference: p.reference,
            },
            CoreContent::Custom { name, data } => Content::Custom { name, data },
            CoreContent::Unsupported => Content::Unsupported,
        }
    }
}

impl From<Content> for CoreContent {
    fn from(content: Content) -> CoreContent {
        match content {
            Content::Text { text } => CoreContent::Text(text),
            Content::Location {
                latitude,
                longitude,
                accuracy_meters,
                label,
            } => CoreContent::Location(tacenta_client::Location {
                latitude,
                longitude,
                accuracy_meters,
                label,
            }),
            Content::PaymentRequest {
                amount,
                currency,
                memo,
                reference,
            } => CoreContent::PaymentRequest(tacenta_client::PaymentRequest {
                amount,
                currency,
                memo,
                reference,
            }),
            Content::Custom { name, data } => CoreContent::Custom { name, data },
            Content::Unsupported => CoreContent::Unsupported,
        }
    }
}

/// Anything that can go wrong, as one case per kind an app can branch on:
/// the same kinds as every other head (decision 0090). Swift sees an enum
/// with a `reason` on each case; Kotlin a sealed exception class with one
/// subclass per kind. A case may be added, so switch with a default.
#[derive(Debug, Clone, uniffi::Error)]
pub enum ClientError {
    // Named `reason` rather than `message`: UniFFI maps an error enum to a
    // Kotlin exception, where a `message` field collides with
    // `Throwable.message` and the generated bindings do not compile. And no
    // case ends in `Error`: UniFFI's Kotlin renames such a case to
    // `...Exception`, which would break parity with the other heads.
    /// The network or the transport failed; retry later.
    Network { reason: String },
    /// The service document could not be fetched or read.
    Discovery { reason: String },
    /// The API key selects no tenant.
    UnknownTenant { reason: String },
    /// The username is already taken in this tenant.
    UsernameTaken { reason: String },
    /// The username is not one the server accepts.
    InvalidUsername { reason: String },
    /// The password is too weak.
    WeakPassword { reason: String },
    /// A sign-up was refused for another reason: registration is closed
    /// or the handle is reserved.
    SignUpRefused { reason: String },
    /// The credentials were refused, or the session expired. Coarse by
    /// design.
    SignInRefused { reason: String },
    /// The address is bound to a different device identity (trust on first
    /// use): resume from the saved state, or use another device number.
    IdentityMismatch { reason: String },
    /// The address is not registered.
    NotFound { reason: String },
    /// The server asked for a slower pace: too many failed sign-ins, too many
    /// directory lookups, or the recipient's queue is full. Back off and
    /// retry.
    RateLimited { reason: String },
    /// The server could not process the request; nothing was applied.
    ServerFailure { reason: String },
    /// The persisted state was refused: altered, older than the last send,
    /// or its secure-storage key is wrong. Whatever else a `SecureStore`
    /// implementation raises surfaces as this case, with its reason. Do not
    /// delete the blob.
    State { reason: String },
    /// The platform's secure store could not be reached: a Keychain before
    /// first unlock, a Keystore that needs the user. Nothing was refused;
    /// retry after unlock and keep the blob. A `SecureStore` implementation
    /// throws this case for exactly that, and the client passes it through.
    StoreUnavailable { reason: String },
    /// This head does not run on this platform (the TypeScript head in a
    /// browser). Not retryable. Swift and Kotlin never raise it; it is here
    /// so every head carries the same kinds.
    UnsupportedPlatform { reason: String },
    /// The caller's own input was wrong: a malformed address or config, a
    /// message over the size limit.
    InvalidArgument { reason: String },
    /// A protocol or cryptographic failure, or a bug: worth reporting.
    Internal { reason: String },
}

impl ClientError {
    fn reason(&self) -> &str {
        match self {
            ClientError::Network { reason }
            | ClientError::Discovery { reason }
            | ClientError::UnknownTenant { reason }
            | ClientError::UsernameTaken { reason }
            | ClientError::InvalidUsername { reason }
            | ClientError::WeakPassword { reason }
            | ClientError::SignUpRefused { reason }
            | ClientError::SignInRefused { reason }
            | ClientError::IdentityMismatch { reason }
            | ClientError::NotFound { reason }
            | ClientError::RateLimited { reason }
            | ClientError::ServerFailure { reason }
            | ClientError::State { reason }
            | ClientError::StoreUnavailable { reason }
            | ClientError::UnsupportedPlatform { reason }
            | ClientError::InvalidArgument { reason }
            | ClientError::Internal { reason } => reason,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason())
    }
}

impl From<tacenta_client::Error> for ClientError {
    fn from(e: tacenta_client::Error) -> ClientError {
        use tacenta_client::ErrorKind as K;
        let reason = e.to_string();
        match e.kind() {
            K::Network => ClientError::Network { reason },
            K::Discovery => ClientError::Discovery { reason },
            K::UnknownTenant => ClientError::UnknownTenant { reason },
            K::UsernameTaken => ClientError::UsernameTaken { reason },
            K::InvalidUsername => ClientError::InvalidUsername { reason },
            K::WeakPassword => ClientError::WeakPassword { reason },
            K::SignUpRefused => ClientError::SignUpRefused { reason },
            K::SignInRefused => ClientError::SignInRefused { reason },
            K::IdentityMismatch => ClientError::IdentityMismatch { reason },
            K::NotFound => ClientError::NotFound { reason },
            K::RateLimited => ClientError::RateLimited { reason },
            K::ServerFailure => ClientError::ServerFailure { reason },
            K::State => ClientError::State { reason },
            K::StoreUnavailable => ClientError::StoreUnavailable { reason },
            K::UnsupportedPlatform => ClientError::UnsupportedPlatform { reason },
            K::InvalidArgument => ClientError::InvalidArgument { reason },
            // ErrorKind is non-exhaustive: a kind this crate does not know
            // yet is still an error, reported as a bug until it is mapped.
            K::Internal | _ => ClientError::Internal { reason },
        }
    }
}

/// A foreign `SecureStore` that raised something other than a
/// `ClientError` (a Kotlin `GeneralSecurityException`, say). Without this,
/// UniFFI would panic in the Rust frame and the app would not get a
/// catchable error at all.
impl From<uniffi::UnexpectedUniFFICallbackError> for ClientError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> ClientError {
        ClientError::State {
            reason: format!("secure storage raised an unexpected error: {}", e.reason),
        }
    }
}

/// Platform secure storage that holds the wrapping key for **sealed** state
/// (decision 0078, anchor B). Implemented on the foreign side — iOS/macOS
/// Keychain, Android Keystore — so the key lives where an attacker who can
/// rewrite the state file cannot reach it. That separation is the whole of what
/// sealing is worth: without it, an attacker who rewrites the blob rewrites the
/// key too and the authenticator proves nothing.
///
/// The implementation must return the **same 32-byte key across restarts** for a
/// given install (a changed key makes every restore look like tampering) and
/// must keep it unreadable to a file-rewriter. It is called on the SDK's own
/// threads, from inside a `send`, a `receive` or a restore, so it must not
/// touch the UI, wait on the app's threads, or call back into any `Tenant`
/// or `Client` method; do the storage work and return. See
/// `bindings/swift` and `bindings/android` for a Keychain and a Keystore
/// implementation.
#[uniffi::export(with_foreign)]
pub trait SecureStore: Send + Sync {
    /// Return the 32-byte wrapping key, creating and persisting it on first use.
    /// Never fall back to a key kept beside the state. A store that exists but cannot be reached
    /// yet (a Keychain before first unlock, a Keystore that needs the user)
    /// throws `StoreUnavailable`, which the client passes through as that
    /// kind, so the app retries after the unlock; anything else is `State`.
    fn wrap_key(&self) -> Result<Vec<u8>, ClientError>;

    /// Read the highest rollback counter this store has committed (0 if never).
    /// Read-only; used on restore to detect a same-generation rollback. Must be
    /// rollback-resistant to a file-rewriter (kept in secure storage) and must
    /// survive restarts.
    fn rollback_counter(&self) -> Result<u64, ClientError>;

    /// Atomically increment and persist the rollback counter, returning the new
    /// value. Never decreases. Called on **every `send` and every
    /// ratchet-advancing receive** (one advance each); each saved state binds
    /// the current value. Because it tracks ratchet
    /// advances, a restore of any state older than the latest send presents a
    /// lower counter and is caught. Committing here is a per-message secure-storage
    /// write, so keep it fast.
    fn bump_rollback_counter(&self) -> Result<u64, ClientError>;
}

/// Adapts a foreign [`SecureStore`] to the core client's
/// [`tacenta_client::SecureStore`], validating that the foreign side returned a
/// 32-byte key.
struct FfiKeyStore(Arc<dyn SecureStore>);

/// What the foreign store raised, as the core distinguishes it: a store
/// that is not reachable keeps its own kind.
fn store_error(e: ClientError) -> CoreSecureStoreError {
    match e {
        ClientError::StoreUnavailable { reason } => CoreSecureStoreError::Unavailable(reason),
        other => CoreSecureStoreError::Backend(other.to_string()),
    }
}

impl CoreSecureStore for FfiKeyStore {
    fn wrap_key(&self) -> Result<[u8; 32], CoreSecureStoreError> {
        // The foreign store may block (a Keychain prompt, a Keystore that
        // wants the user); `block_in_place` hands this worker's queue to the
        // other so the rest of the process keeps moving.
        let bytes = tokio::task::block_in_place(|| self.0.wrap_key()).map_err(store_error)?;
        bytes.as_slice().try_into().map_err(|_| {
            CoreSecureStoreError::Backend(format!(
                "secure storage returned a {}-byte key, not 32",
                bytes.len()
            ))
        })
    }

    fn rollback_counter(&self) -> Result<u64, CoreSecureStoreError> {
        tokio::task::block_in_place(|| self.0.rollback_counter()).map_err(store_error)
    }

    fn bump_rollback_counter(&self) -> Result<u64, CoreSecureStoreError> {
        tokio::task::block_in_place(|| self.0.bump_rollback_counter()).map_err(store_error)
    }
}

/// Where a client's state is saved (decision 0157): the client calls `save`
/// with the full sealed state at sign-in and whenever it changes, and `load`
/// once, at sign-in. `save` returns only once the bytes are durable; throw to
/// refuse the operation the save was for. `load` returns what was saved
/// last, or nil if nothing was; throw if it cannot tell, which stops the
/// sign-in rather than start a new identity over the saved one. The bytes
/// are encrypted and authenticated under the secure store's key (decision
/// 0167); keep them private all the same. Called on the SDK's own threads: do not touch the UI or
/// call back into a `Client`. `fileStateSink` is ready made.
#[uniffi::export(with_foreign)]
pub trait StateSink: Send + Sync {
    /// Save `state` durably, replacing what was saved before.
    fn save(&self, state: Vec<u8>) -> Result<(), ClientError>;
    /// What was saved last, or nil if nothing has been.
    fn load(&self) -> Result<Option<Vec<u8>>, ClientError>;
}

/// The core's file sink, offered to the app as a [`StateSink`].
struct FileSink(tacenta_client::FileStateSink);

impl StateSink for FileSink {
    fn save(&self, state: Vec<u8>) -> Result<(), ClientError> {
        use tacenta_client::StateSink as _;
        self.0
            .save(&state)
            .map_err(|reason| ClientError::State { reason })
    }

    fn load(&self) -> Result<Option<Vec<u8>>, ClientError> {
        use tacenta_client::StateSink as _;
        self.0
            .load()
            .map_err(|reason| ClientError::State { reason })
    }
}

/// A [`StateSink`] that keeps the state in one file at `path`, readable by
/// its owner only and written atomically. The directory must exist; put the
/// file in the app's private storage.
#[uniffi::export]
pub fn file_state_sink(path: String) -> Arc<dyn StateSink> {
    Arc::new(FileSink(tacenta_client::FileStateSink::new(path)))
}

/// Adapts a foreign [`StateSink`] to the core client's.
struct FfiStateSink(Arc<dyn StateSink>);

impl tacenta_client::StateSink for FfiStateSink {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        // The foreign save may block on storage: hand this worker's queue to
        // the other meanwhile.
        tokio::task::block_in_place(|| self.0.save(state.to_vec())).map_err(|e| e.to_string())
    }

    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        tokio::task::block_in_place(|| self.0.load()).map_err(|e| e.to_string())
    }
}

/// How a signed-in client keeps its state: where it is saved, and the
/// secure store it is sealed under (the Keychain on Apple platforms, the
/// Keystore on Android). Without one, nothing is kept and the next sign-in
/// is a new device identity, which suits a bot or a test, not a person.
#[derive(uniffi::Object)]
pub struct KeepState {
    inner: CoreKeepState,
}

#[uniffi::export]
impl KeepState {
    #[uniffi::constructor]
    pub fn new(sink: Arc<dyn StateSink>, store: Arc<dyn SecureStore>) -> Arc<KeepState> {
        Arc::new(KeepState {
            inner: CoreKeepState {
                sink: Arc::new(FfiStateSink(sink)),
                store: Arc::new(FfiKeyStore(store)),
            },
        })
    }
}

/// The runtime the SDK's work runs on: process-wide, two workers. Every
/// exported call spawns its work here and awaits the task, so an app with a
/// handle and several clients has one small thread pool, the app's own
/// threads only ever poll a join handle, and the foreign `SecureStore`
/// callbacks run on these threads. Two workers: the calls on one client
/// take turns anyway, so more would only park threads.
fn runtime() -> Result<&'static tokio::runtime::Runtime, ClientError> {
    static RUNTIME: std::sync::OnceLock<Result<tokio::runtime::Runtime, String>> =
        std::sync::OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("tacenta")
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| internal(e.clone()))
}

/// Run `work` on the SDK's runtime and await its result. Dropping this
/// future (the app cancelled the call) detaches from the task, which runs
/// to completion on its own.
async fn on_runtime<T, W>(work: W) -> Result<T, ClientError>
where
    T: Send + 'static,
    W: Future<Output = Result<T, ClientError>> + Send + 'static,
{
    runtime()?
        .spawn(work)
        .await
        // A fixed string: a panic's payload is the one thing that could put
        // a secret in an error, and it stays on this side of the boundary.
        .unwrap_or_else(|_| Err(internal("the SDK's task failed")))
}

/// An error of this crate's own making (a runtime that would not build, a
/// task that panicked): a bug, so `Internal`.
fn internal(reason: impl Into<String>) -> ClientError {
    ClientError::Internal {
        reason: reason.into(),
    }
}

/// One tenant on one server, from its API key: signs users up and in.
#[derive(uniffi::Object)]
pub struct Tenant {
    inner: CoreTenant,
}

#[uniffi::export]
impl Tenant {
    /// Connect with the tenant's API key to hosted Tacenta, or to the
    /// self-hosted server named by `server`, or to a development server on
    /// this machine (`localhost:4780`).
    #[uniffi::constructor(default(server = "tacenta.com"))]
    pub async fn connect(api_key: String, server: String) -> Result<Arc<Tenant>, ClientError> {
        let inner = on_runtime(async move {
            CoreTenant::connect_to(&api_key, &server)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(Arc::new(Tenant { inner }))
    }

    /// Create a user in this tenant.
    pub async fn sign_up(&self, username: String, password: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .sign_up(&username, &password)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// Sign a user in on this device, keeping its state as `keep` says.
    #[uniffi::method(default(keep = None))]
    pub async fn sign_in(
        &self,
        username: String,
        password: String,
        keep: Option<Arc<KeepState>>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let client = on_runtime(async move {
            inner
                .sign_in(&username, &password, keep)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(Arc::new(Client {
            inner: client,
            inflight: Arc::new(Mutex::new(None)),
        }))
    }
}

/// One user signed in on one device.
#[derive(uniffi::Object)]
pub struct Client {
    inner: CoreClient,
    /// The one `Messages.next` in flight, across every stream of this
    /// client. A caller that is cancelled drops its clone; the item lands
    /// here and the next call returns it, whichever stream makes that call,
    /// so a stream replaced after a cancelled wait loses nothing.
    inflight: Arc<Mutex<Option<Next>>>,
}

/// Released by the app: a receive still waiting ends, so a client the app
/// let go of does not live on and take the device's mail.
impl Drop for Client {
    fn drop(&mut self) {
        let inner = self.inner.clone();
        if let Ok(rt) = runtime() {
            rt.spawn(async move { inner.shutdown().await });
        }
    }
}

#[uniffi::export]
impl Client {
    /// This device's address.
    pub fn address(&self) -> Address {
        address_of(self.inner.address())
    }

    /// Look a username up in this tenant: its address, or nil.
    pub async fn find(&self, username: String) -> Result<Option<Address>, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            let found = inner.find(&username).await.map_err(ClientError::from)?;
            Ok(found.as_ref().map(address_of))
        })
        .await
    }

    /// Send `content` to `to`. Content that breaks a rule is refused with
    /// `InvalidArgument` and nothing is sent. Kept and resent until the
    /// recipient's device confirms it: once this returns, do not send it
    /// again, even after a network failure. Returns the message's id, which
    /// `Incoming.Delivered` names when it arrives (decision 0166). Refused
    /// with `RateLimited` while too many sent messages await their receipts.
    pub async fn send(&self, to: Address, content: Content) -> Result<String, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .send(&core_address(to), CoreContent::from(content))
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// Change this user's password (decision 0169). Ask the person for their
    /// current password as well as the new one. Every other session ends.
    /// A wrong `current` is `SignInRefused` (`RateLimited` after too many), a
    /// weak `new` is `WeakPassword`. This device carries on as it was. If it
    /// fails with a network error the server may have made the change: the
    /// device then tries the new password if the old one is refused when it
    /// signs itself in again, and trying the change again is
    /// `SignInRefused` if it went through.
    pub async fn change_password(&self, current: String, new: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .change_password(&current, &new)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// What arrives, one at a time, in order. Swift iterates it with
    /// `for try await`, Kotlin collects `asFlow()`. It holds the client, so a
    /// loop over it keeps the client alive. Run one loop per client; a send
    /// goes through while it waits.
    pub fn messages(self: Arc<Self>) -> Arc<Messages> {
        Arc::new(Messages {
            inner: Arc::new(Mutex::new(self.inner.messages())),
            client: self,
        })
    }

    /// Stop: a wait in `Messages.next` ends with nil, and later calls are
    /// refused. Returns once nothing more can be taken from the server.
    pub async fn shutdown(&self) {
        let inner = self.inner.clone();
        let _ = on_runtime(async move {
            inner.shutdown().await;
            Ok(())
        })
        .await;
    }
}

type Next = Shared<Pin<Box<dyn Future<Output = Result<Option<Incoming>, ClientError>> + Send>>>;

/// What arrives at a [`Client`], from `Client.messages`.
#[derive(uniffi::Object)]
pub struct Messages {
    inner: Arc<Mutex<CoreMessages>>,
    /// Holds the client, and with it the wait in flight (`Client::inflight`).
    client: Arc<Client>,
}

#[uniffi::export]
impl Messages {
    /// The next thing to arrive, waiting for it; nil once the client is shut
    /// down.
    pub async fn next(&self) -> Result<Option<Incoming>, ClientError> {
        loop {
            if let Some(item) = self.take_next().await? {
                return item;
            }
        }
    }
}

impl Messages {
    /// Wait for the wait in flight (starting one if none is), then take its
    /// result: `Some` for the one caller that finds it still in the slot,
    /// `None` for one that another caller beat to it, which waits again. So
    /// each item goes to one caller, even with two streams waiting at once.
    /// The end (shut down) is given to every caller.
    async fn take_next(
        &self,
    ) -> Result<Option<Result<Option<Incoming>, ClientError>>, ClientError> {
        let pending = {
            let mut slot = self.client.inflight.lock().await;
            match slot.as_ref() {
                Some(pending) => pending.clone(),
                None => {
                    let inner = self.inner.clone();
                    let task = runtime()?.spawn(async move {
                        match inner.lock().await.next().await {
                            None => Ok(None),
                            Some(Ok(item)) => Ok(Some(Incoming::from(item))),
                            Some(Err(e)) => Err(ClientError::from(e)),
                        }
                    });
                    let joined: Pin<Box<dyn Future<Output = _> + Send>> = Box::pin(async move {
                        task.await
                            .unwrap_or_else(|_| Err(internal("the SDK's task failed")))
                    });
                    let pending: Next = joined.shared();
                    *slot = Some(pending.clone());
                    pending
                }
            }
        };
        let item = pending.clone().await;
        if matches!(item, Ok(None)) {
            return Ok(Some(item));
        }
        // Delivered: the next call starts a fresh wait.
        let mut slot = self.client.inflight.lock().await;
        if slot.as_ref().is_some_and(|p| p.ptr_eq(&pending)) {
            *slot = None;
            return Ok(Some(item));
        }
        Ok(None)
    }
}

/// What the cross-language harness needs beyond the app surface: built
/// only with the `harness` feature, never in a release.
#[cfg(feature = "harness")]
#[uniffi::export]
impl Client {
    /// How many sent messages the recipients have not yet confirmed.
    pub async fn awaiting_receipt(&self) -> u32 {
        let inner = self.inner.clone();
        on_runtime(async move {
            let n = inner.engine().lock().await.unconfirmed_sends();
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        })
        .await
        .unwrap_or(0)
    }
}
