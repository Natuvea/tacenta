//! Foreign-language bindings for the Tacenta client, via UniFFI.
//!
//! This exposes the [`tacenta_client`] app surface to Swift and Kotlin, and
//! nothing else: a [`Tenant`] (`connect`, `signUp`, `signIn`) and the
//! [`Client`] it signs in (`address`, `find`, `send`, `messages`, `pause`,
//! `resume`, `shutdown`). Each object wraps the Rust one of the same name, so
//! a call does the same thing in every language.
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

/// What arrives, in order.
///
/// - `Message`: someone wrote to you.
/// - `Sent`: you wrote it on your other device.
/// - `Delivered`: it arrived.
///
/// People are named as `tenant/name` everywhere here, the same as
/// `contacts().list()` gives and `send` takes. Within one delivery,
/// `Unreadable` notices come first, then messages and sent items in the
/// order they arrived, then the `Delivered` notices.
///
/// The message's fields sit on the case itself rather than in a `Message`
/// record: UniFFI's Kotlin nests each case as a class inside `Incoming`, and
/// a case named `Message` holding a record named `Message` does not compile.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum Incoming {
    /// Someone wrote to you: a message, decrypted.
    Message {
        /// Who wrote it, `tenant/name`. To answer, send to this.
        from: String,
        content: Content,
        /// Stable across redelivery: a message handed over again after a
        /// crash has the same id, so an app that stores by id stores it
        /// once. It is this device's own id for it, not the one `send` gave
        /// the sender.
        id: String,
    },
    /// You wrote it on your other device: on the computer, what you sent
    /// from the phone, and the other way round. Show it in `to`'s chat as
    /// your own message, with no alert.
    ///
    /// `id` is what `send` returned on that device, and an item may be given
    /// again, so store it by id. It does not say that the friend has the
    /// message: only the device that sent it is told that.
    Sent {
        to: String,
        content: Content,
        id: String,
    },
    /// It arrived: a message this device sent is on one of `to`'s devices.
    /// `id` is what `send` returned.
    ///
    /// It comes once for each device the friend has, and again if the app
    /// restarts before it asks for the next item, so mark the message by id.
    /// Until this, the message is on its way, and the server keeps it until
    /// the friend's device takes it.
    Delivered { to: String, id: String },
    /// A message from `from` arrived and could not be read: its content is
    /// lost to this device, for instance after an older backup was
    /// restored. Given once per device it came from, until a message from
    /// there reads again.
    ///
    /// If `from` is this user, some messages they sent from their other
    /// device may be missing here, and it is given again when more may be.
    /// Show one line that says so ("may be": it can also be something the
    /// two devices tell each other), and open no chat with oneself.
    Unreadable { from: String },
    /// This device's sessions were discarded at sign-in: its saved state
    /// was found older than one already seen, by the secure store's counter
    /// or by a record this device signed that the server showed;
    /// the server cannot cause it by itself. Contacts' next messages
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
                from: m.from,
                content: m.content.into(),
                id: m.id,
            },
            CoreIncoming::Sent { to, content, id } => Incoming::Sent {
                to,
                content: content.into(),
                id,
            },
            CoreIncoming::Delivered { to, id } => Incoming::Delivered { to, id },
            CoreIncoming::Unreadable { from } => Incoming::Unreadable { from },
            CoreIncoming::SessionsReset => Incoming::SessionsReset,
        }
    }
}

/// What a message carries. Each case holds its fields directly, as `Incoming`
/// does, so no case shadows a record of its name.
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

/// Anything that can go wrong, as one case per kind an app can branch on: the
/// same kinds as in every other language. Swift sees an enum with a `reason`
/// on each case; Kotlin a sealed exception class with one subclass per kind.
/// The `reason` is for a log line, except that `DeviceNotSecureEnough` has a
/// short code: one of `DeviceNotSecureEnoughReason` on a phone, and on a Mac
/// one of those `touchIdStore` names. A case may be added, so switch with a
/// default.
#[derive(Debug, Clone, uniffi::Error)]
pub enum ClientError {
    /// The network failed. Try again.
    Network { reason: String },
    /// The SDK could not get the server's details. Check the server
    /// name and the connection.
    Discovery { reason: String },
    /// This API key is wrong or was revoked. Use a current key.
    UnknownTenant { reason: String },
    /// Someone in this tenant already has that username. Ask for
    /// another.
    UsernameTaken { reason: String },
    /// The server does not allow that username. Ask for another: 3 to
    /// 32 letters, digits, '.', '_' or '-'.
    InvalidUsername { reason: String },
    /// The password is too weak. Ask for a stronger one.
    WeakPassword { reason: String },
    /// Sign-up was refused: it is closed, or the username is reserved.
    SignUpRefused { reason: String },
    /// Sign-in was refused, or the session ended. On a phone, the
    /// account may be on a new phone now. The error does not say which
    /// detail was wrong, on purpose. With the 13 words or a password
    /// change, it can also mean the API key was revoked.
    SignInRefused { reason: String },
    /// This account was deleted, and nobody can use its username again.
    /// If this phone asked for it, the SDK has wiped what it saved here:
    /// clear the account from your app. If not, the SDK has changed
    /// nothing: say that the account was deleted, and let the person
    /// clear it. Never clear it by yourself, as this is only the
    /// server's word.
    AccountDeleted { reason: String },
    /// This address belongs to a different device, or the saved state
    /// belongs to another person or device.
    IdentityMismatch { reason: String },
    /// Nobody is registered at this address.
    NotFound { reason: String },
    /// Too many requests, or too many messages are still on their way.
    /// If `send` gave this, the message was not sent. Wait, then try
    /// again.
    RateLimited { reason: String },
    /// The server failed. Try again. `signUp` may have made the
    /// account already: go on with `resumeSignUp`. For a password
    /// change, see `Devices.changePassword`.
    ServerFailure { reason: String },
    /// The saved state could not be saved, or was refused: it was
    /// changed, it is too old, or its key is wrong. Do not delete it.
    /// If you wrote your own store or sink, look at the error it
    /// threw.
    State { reason: String },
    /// The device's secure storage is locked or can't be reached, or
    /// the person cancelled. Try again, and keep the saved state.
    StoreUnavailable { reason: String },
    /// This person has not been checked. Nothing was sent. Scan their
    /// code or check on a call.
    NotChecked { reason: String },
    /// Only the person's phone can do this, or this computer was
    /// signed out. Nothing changed. Use the phone.
    NeedsPhone { reason: String },
    /// This device can't keep the key safe the way it is now. The
    /// reason says why, so your app can say what to turn on or
    /// install.
    DeviceNotSecureEnough { reason: String },
    /// The faces or fingers on this device changed, or its screen lock
    /// was turned off, so its key no longer works. On a phone, the 13
    /// words bring the account back. On a computer, add it again from
    /// the phone.
    DeviceLockChanged { reason: String },
    /// The TypeScript SDK does not run in a browser or a browser
    /// extension, because keys can't be kept safe there. Use Node.
    UnsupportedPlatform { reason: String },
    /// Something your app passed in was wrong: a badly written name, a
    /// message that is too long, or a scanned code that is old or of
    /// another kind. Or the call can't be made now, for example after
    /// `shutdown`.
    InvalidArgument { reason: String },
    /// Something went wrong that should not happen, in the SDK or in
    /// the server's answer. Please report it.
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
            | ClientError::AccountDeleted { reason }
            | ClientError::IdentityMismatch { reason }
            | ClientError::NotFound { reason }
            | ClientError::RateLimited { reason }
            | ClientError::ServerFailure { reason }
            | ClientError::State { reason }
            | ClientError::StoreUnavailable { reason }
            | ClientError::NotChecked { reason }
            | ClientError::NeedsPhone { reason }
            | ClientError::DeviceNotSecureEnough { reason }
            | ClientError::DeviceLockChanged { reason }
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
        // An app picks its words from this kind's reason (no chip is not
        // the same as no finger set up), so it is the bare code.
        if let tacenta_client::Error::DeviceNotSecureEnough(code) = e {
            return ClientError::DeviceNotSecureEnough { reason: code };
        }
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
            K::AccountDeleted => ClientError::AccountDeleted { reason },
            K::IdentityMismatch => ClientError::IdentityMismatch { reason },
            K::NotFound => ClientError::NotFound { reason },
            K::RateLimited => ClientError::RateLimited { reason },
            K::ServerFailure => ClientError::ServerFailure { reason },
            K::State => ClientError::State { reason },
            K::StoreUnavailable => ClientError::StoreUnavailable { reason },
            K::NotChecked => ClientError::NotChecked { reason },
            K::NeedsPhone => ClientError::NeedsPhone { reason },
            K::DeviceNotSecureEnough => ClientError::DeviceNotSecureEnough { reason },
            K::DeviceLockChanged => ClientError::DeviceLockChanged { reason },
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

/// Platform secure storage that holds the wrapping key for **sealed** state.
/// Implemented on the foreign side — iOS/macOS Keychain, Android Keystore — so
/// the key lives where an attacker who can rewrite the state file cannot reach
/// it. That separation is the whole of what sealing is worth: without it, an
/// attacker who rewrites the state rewrites the key too and the authenticator
/// proves nothing.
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
    /// kind, so the app retries after the unlock. `DeviceNotSecureEnough` and
    /// `DeviceLockChanged` pass through too; anything else is `State`.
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
        ClientError::DeviceNotSecureEnough { reason } => {
            CoreSecureStoreError::DeviceNotSecureEnough(reason)
        }
        ClientError::DeviceLockChanged { .. } => CoreSecureStoreError::DeviceLockChanged,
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

/// Where a client's state is saved: the client calls `save` with the full
/// sealed state at sign-in and whenever it changes, and `load` once, at
/// sign-in. `save` returns only once the bytes are durable; throw to refuse
/// the operation the save was for. `load` returns what was saved last, or nil
/// if nothing was; throw if it cannot tell, which stops the sign-in rather
/// than start a new identity over the saved one. The bytes are encrypted and
/// authenticated under the secure store's key; keep them private all the same.
/// Called on the SDK's own threads: do not touch the UI or call back into a
/// `Client`. `fileStateSink` is ready made.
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

/// A store the core provides, offered to the app as a [`SecureStore`].
struct CoreStore(Box<dyn CoreSecureStore + Send + Sync>);

/// What a core store refused, as the app's error: a store that cannot be
/// reached and a chip that cannot hold the key keep their own kinds.
fn client_store_error(e: CoreSecureStoreError) -> ClientError {
    match e {
        CoreSecureStoreError::Unavailable(reason) => ClientError::StoreUnavailable { reason },
        CoreSecureStoreError::DeviceNotSecureEnough(reason) => {
            ClientError::DeviceNotSecureEnough { reason }
        }
        CoreSecureStoreError::DeviceLockChanged => ClientError::DeviceLockChanged {
            reason: e.to_string(),
        },
        CoreSecureStoreError::InvalidArgument(why) => {
            ClientError::InvalidArgument { reason: why.into() }
        }
        other => ClientError::State {
            reason: other.to_string(),
        },
    }
}

impl SecureStore for CoreStore {
    fn wrap_key(&self) -> Result<Vec<u8>, ClientError> {
        self.0
            .wrap_key()
            .map(|key| key.to_vec())
            .map_err(client_store_error)
    }

    fn rollback_counter(&self) -> Result<u64, ClientError> {
        self.0.rollback_counter().map_err(client_store_error)
    }

    fn bump_rollback_counter(&self) -> Result<u64, ClientError> {
        self.0.bump_rollback_counter().map_err(client_store_error)
    }
}

/// A Mac computer's store: the key that seals the state is kept by the Mac's
/// Secure Enclave and used only with a finger on Touch ID; the counter is a
/// login-keychain item under `service` (letters, digits, `.` and `-`). The
/// key's record is kept in `dir`, made owner-only if missing. Nothing touches
/// the Secure Enclave until the key is first asked for; then the finger is
/// asked for, and again at each sign-in.
///
/// On any other platform this throws `DeviceNotSecureEnough`
/// `unsupportedSystem`. A Mac that can't make the key (no Secure Enclave, no
/// Touch ID or no finger enrolled) throws `DeviceNotSecureEnough` when the key
/// is first asked for: with nothing kept yet, sign in without a `KeepState`
/// and tell the person this computer keeps nothing. A key that can't be used
/// now (a cancelled prompt, a lockout after failed matches) is
/// `StoreUnavailable` with the reason, and the kept state stays. If the
/// fingers on this Mac changed since the key was made, it is
/// `DeviceLockChanged`: the phone adds this computer again. A computer never
/// keeps its state under a plain keychain key: `KeychainSecureStore` is a
/// phone's store.
#[uniffi::export]
pub fn touch_id_store(dir: String, service: String) -> Result<Arc<dyn SecureStore>, ClientError> {
    let store = tacenta_client::TouchIdStore::new(std::path::Path::new(&dir), &service)
        .map_err(client_store_error)?;
    Ok(Arc::new(CoreStore(Box::new(store))))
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

    /// Whether the SDK wiped what is kept here: the account was deleted from
    /// this phone or moved to another, or this computer signed out. For an
    /// app that stopped just after `Devices.deleteAccount` and must know,
    /// when it starts again, whether to clear its own chats.
    pub fn is_wiped(&self) -> Result<bool, ClientError> {
        self.inner.is_wiped().map_err(ClientError::from)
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
    /// this machine (`localhost:4780`). A wrong key is noticed at the first
    /// sign-up, or when a computer signs in.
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

    /// Create a user whose phone is this device: signs the first device list
    /// with `accountKey` (one face or finger), publishes it and returns the
    /// client. No words are shown: the phone keeps them until the person backs
    /// them up (`Devices.profile`).
    pub async fn sign_up(
        &self,
        username: String,
        password: String,
        keep: Option<Arc<KeepState>>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let key: Arc<dyn tacenta_client::AccountSigner> = Arc::new(FfiAccountSigner(account_key));
        let client = on_runtime(async move {
            inner
                .sign_up(&username, &password, keep, key)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(client_of(client))
    }

    /// Carry on a phone's sign-up after the app stopped part way:
    /// finishes the first list (publishes a saved one, or signs one
    /// never signed) and returns the client; once published, a plain
    /// sign-in.
    pub async fn resume_sign_up(
        &self,
        username: String,
        password: String,
        keep: Option<Arc<KeepState>>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let key: Arc<dyn tacenta_client::AccountSigner> = Arc::new(FfiAccountSigner(account_key));
        let client = on_runtime(async move {
            inner
                .resume_sign_up(&username, &password, keep, key)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(client_of(client))
    }

    /// Sign a computer in for its phone to add: `link` with the code to show,
    /// or `ready` with the client if the phone added it before (a kept state).
    pub async fn sign_in_computer(
        &self,
        username: String,
        password: String,
        keep: Option<Arc<KeepState>>,
    ) -> Result<ComputerSignIn, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let signed = on_runtime(async move {
            inner
                .sign_in_computer(&username, &password, keep)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(match signed {
            tacenta_client::ComputerSignIn::Ready(client) => ComputerSignIn::Ready {
                client: client_of(client),
            },
            tacenta_client::ComputerSignIn::Link(link) => ComputerSignIn::Link {
                link: Arc::new(ComputerLink {
                    inner: Arc::new(link),
                }),
            },
        })
    }

    /// "I have a new phone": the username and the 13 secret words typed on
    /// this phone bind it, with no password, and the returned `PhoneMove`
    /// gives the code for the old phone to scan at "Move to a new phone".
    /// Words that are not 13, not on the list, or fail their check are refused
    /// as `invalidArgument` with nothing sent.
    pub async fn move_to_this_phone(
        &self,
        username: String,
        words: Vec<String>,
        keep: Option<Arc<KeepState>>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Arc<PhoneMove>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let key: Arc<dyn tacenta_client::AccountSigner> = Arc::new(FfiAccountSigner(account_key));
        let moving = on_runtime(async move {
            inner
                .move_to_this_phone(&username, &words, keep, key)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(Arc::new(PhoneMove {
            inner: Arc::new(moving),
        }))
    }

    /// "I have a new phone", the old phone lost: bind this phone by the
    /// username and the 13 secret words, sign a first list naming only it with
    /// `account_key` (one face or finger), and move the account here with the
    /// words. Friends are told and check again; this phone starts with nobody
    /// checked. If the app stopped during a move or a recovery, call `signIn`
    /// first. If `keep` already holds this account under `account_key`, and
    /// these are its current words, that phone is signed in, with its friends,
    /// and nobody is told anything; if the server refuses it, what `keep` held
    /// is replaced.
    /// Words that are not 13, not on the list, or fail their check
    /// are refused as `invalidArgument` with nothing sent.
    pub async fn recover_on_this_phone(
        &self,
        username: String,
        words: Vec<String>,
        keep: Option<Arc<KeepState>>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let key: Arc<dyn tacenta_client::AccountSigner> = Arc::new(FfiAccountSigner(account_key));
        let client = on_runtime(async move {
            inner
                .recover_on_this_phone(&username, &words, keep, key)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(client_of(client))
    }

    /// Sign a phone in again from what it kept, with no password: the phone
    /// its account's list names. Refused as `signInRefused` if it is not, or if
    /// what it kept is from before its sign-up was finished (`resumeSignUp`
    /// finishes it) or from version 1.
    ///
    /// `accountDeleted` if the account was deleted. If this phone had asked
    /// for it and the answer never came, `keep` is wiped first
    /// (`KeepState.isWiped`); if not, nothing kept here changes. If the phone
    /// had asked and the server could not say whether the account was deleted,
    /// this is `network` or `serverFailure`: sign in again later.
    pub async fn sign_in(
        &self,
        username: String,
        keep: Arc<KeepState>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.inner.clone();
        let client = on_runtime(async move {
            inner
                .sign_in(&username, keep)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(client_of(client))
    }

    /// For the other account an app keeps on this phone, which has no client
    /// open: as `Devices.appOpened`, from what `keep` holds. Nothing else
    /// happens: it takes no messages, and changes neither what is kept nor the
    /// store's counter. `signInRefused` if `keep` holds no phone the account's
    /// list names.
    pub async fn app_opened(
        &self,
        username: String,
        keep: Arc<KeepState>,
    ) -> Result<bool, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .app_opened(&username, &keep.inner)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// For the other account an app keeps on this phone: as
    /// `Devices.deletionNoticeShown`, in the way `appOpened` does it.
    pub async fn deletion_notice_shown(
        &self,
        username: String,
        keep: Arc<KeepState>,
    ) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .deletion_notice_shown(&username, &keep.inner)
                .await
                .map_err(ClientError::from)
        })
        .await
    }
}

/// Accounts with no phone, for the harness and the bindings' own tests:
/// no shipped build makes or reaches one.
#[cfg(feature = "harness")]
#[uniffi::export]
impl Tenant {
    /// Create a user with no phone, which no shipped build can.
    pub async fn sign_up_without_phone(
        &self,
        username: String,
        password: String,
    ) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .sign_up_without_phone(&username, &password)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// Sign a user with no phone in on this device, keeping its state as
    /// `keep` says.
    #[uniffi::method(default(keep = None))]
    pub async fn sign_in_without_phone(
        &self,
        username: String,
        password: String,
        keep: Option<Arc<KeepState>>,
    ) -> Result<Arc<Client>, ClientError> {
        let inner = self.inner.clone();
        let keep = keep.map(|k| k.inner.clone());
        let client = on_runtime(async move {
            inner
                .sign_in_without_phone(&username, &password, keep)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(client_of(client))
    }
}

/// What only an account with no phone uses, for tests.
#[cfg(feature = "harness")]
#[uniffi::export]
impl Client {
    /// Look a username up in this tenant: the person, as `send` takes them,
    /// or nil. People are looked up by `contacts.check`.
    pub async fn find(&self, username: String) -> Result<Option<String>, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.find(&username).await.map_err(ClientError::from) }).await
    }

    /// Change the password of a user with no phone. Ask the person for their
    /// current password as well as the new one. Every other session ends. A
    /// wrong `current` is `SignInRefused` (`RateLimited` after too many), a
    /// weak `new` is `WeakPassword`. This device carries on as it was. If it
    /// fails with a network error the server may have made the change: the
    /// device then tries the new password if the old one is refused when it
    /// signs itself in again, and trying the change again is `SignInRefused`
    /// if it went through.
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
}

fn client_of(inner: CoreClient) -> Arc<Client> {
    Arc::new(Client {
        inner,
        inflight: Arc::new(Mutex::new(None)),
    })
}

/// The account key: a P-256 key in the phone's security chip, used only after
/// the owner's face or finger. `bindings/swift` and `bindings/android`
/// implement it over the Secure Enclave and StrongBox. Called on the SDK's own
/// threads; the prompt may block.
#[uniffi::export(with_foreign)]
pub trait AccountSigner: Send + Sync {
    /// The public key, 33 bytes, compressed.
    fn public_key(&self) -> Vec<u8>;
    /// An ECDSA P-256 SHA-256 signature over `message`, X9.62 DER, as the chip
    /// returns it. Throw `DeviceLockChanged` if the key ended because the
    /// faces, fingers or screen lock changed, and `DeviceNotSecureEnough` if
    /// the phone can't keep one the way it is now: the call that asked fails
    /// with that kind. Throw anything else if the person cancels or the chip
    /// is busy: the call fails with `storeUnavailable`, and the person can try
    /// again. Nothing changes either way.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, ClientError>;
}

/// A foreign [`AccountSigner`] as the client signs with one.
struct FfiAccountSigner(Arc<dyn AccountSigner>);

impl tacenta_client::AccountSigner for FfiAccountSigner {
    fn public_key(&self) -> Vec<u8> {
        tokio::task::block_in_place(|| self.0.public_key())
    }
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, tacenta_client::SignError> {
        use tacenta_client::SignError;
        tokio::task::block_in_place(|| self.0.sign(message.to_vec())).map_err(|e| match e {
            ClientError::DeviceNotSecureEnough { reason } => {
                SignError::DeviceNotSecureEnough(reason)
            }
            ClientError::DeviceLockChanged { .. } => SignError::DeviceLockChanged,
            other => SignError::Declined(other.to_string()),
        })
    }
}

/// The client's account signer handed to the foreign side, for the harness.
#[cfg(feature = "harness")]
struct CoreAccountSigner(tacenta_client::SoftwareAccountSigner);

#[cfg(feature = "harness")]
impl AccountSigner for CoreAccountSigner {
    fn public_key(&self) -> Vec<u8> {
        tacenta_client::AccountSigner::public_key(&self.0)
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        tacenta_client::AccountSigner::sign(&self.0, &message).map_err(|e| ClientError::Internal {
            reason: e.to_string(),
        })
    }
}

/// An account key held in memory, from a 32-byte scalar: for the
/// cross-language harness only, never in a release.
#[cfg(feature = "harness")]
#[uniffi::export]
pub fn software_account_signer(scalar: Vec<u8>) -> Result<Arc<dyn AccountSigner>, ClientError> {
    let scalar: [u8; 32] = scalar
        .try_into()
        .map_err(|_| ClientError::InvalidArgument {
            reason: "a scalar is 32 bytes".into(),
        })?;
    let key = tacenta_client::SoftwareAccountSigner::from_scalar(&scalar).ok_or(
        ClientError::InvalidArgument {
            reason: "not a P-256 scalar".into(),
        },
    )?;
    Ok(Arc::new(CoreAccountSigner(key)))
}

/// Where a computer's sign-in stands (`Tenant.sign_in_computer`).
#[derive(uniffi::Enum)]
pub enum ComputerSignIn {
    /// The phone added this computer earlier: ready to use.
    Ready { client: Arc<Client> },
    /// Show the link's code for the phone to scan.
    Link { link: Arc<ComputerLink> },
}

/// A computer waiting for its phone.
#[derive(uniffi::Object)]
pub struct ComputerLink {
    inner: Arc<tacenta_client::ComputerLink>,
}

#[uniffi::export]
impl ComputerLink {
    /// The code to show as a QR code. Good for one use and five minutes.
    pub fn code(&self) -> String {
        self.inner.code()
    }

    /// A new code, after five minutes or after the link stopped; after a
    /// stop, refused for a minute or two.
    pub async fn new_code(&self) -> Result<String, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.new_code().await.map_err(ClientError::from) }).await
    }

    /// The six numbers to show once the phone has scanned the code; none
    /// before.
    pub async fn numbers(&self) -> Result<Option<String>, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.numbers().await.map_err(ClientError::from) }).await
    }

    /// The signed-in client once the phone has added this computer; none
    /// while it has not. Refused as `InvalidArgument` once the phone stopped
    /// the link (the numbers did not match twice), or its time is over:
    /// start again with a new sign-in, or a new code within ten minutes of
    /// signing in.
    pub async fn finish(&self) -> Result<Option<Arc<Client>>, ClientError> {
        let inner = self.inner.clone();
        let done =
            on_runtime(async move { inner.finish().await.map_err(ClientError::from) }).await?;
        Ok(done.map(client_of))
    }
}

/// A new phone taking the account over, from `Tenant.move_to_this_phone`.
#[derive(uniffi::Object)]
pub struct PhoneMove {
    inner: Arc<tacenta_client::PhoneMove>,
}

#[uniffi::export]
impl PhoneMove {
    /// The code to show as a QR code, for the old phone to scan. Good for
    /// one use and five minutes.
    pub fn code(&self) -> String {
        self.inner.code()
    }

    /// A new code, after five minutes or after the link stopped; after a
    /// stop, refused for a minute or two.
    pub async fn new_code(&self) -> Result<String, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.new_code().await.map_err(ClientError::from) }).await
    }

    /// The six numbers to show once the old phone has scanned the code;
    /// none before.
    pub async fn numbers(&self) -> Result<Option<String>, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.numbers().await.map_err(ClientError::from) }).await
    }

    /// Carry the move on: none while it waits. Signs this phone's list once
    /// the old phone scanned the code (one face or finger), and returns the
    /// signed-in client once the old phone approved, and again if asked
    /// again. Refused as `InvalidArgument` once the old phone stopped the
    /// link (the numbers did not match twice), or its time is over: start
    /// again.
    pub async fn finish(&self) -> Result<Option<Arc<Client>>, ClientError> {
        let inner = self.inner.clone();
        let done =
            on_runtime(async move { inner.finish().await.map_err(ClientError::from) }).await?;
        Ok(done.map(client_of))
    }

    /// The person leaves the move, or starts it again: whatever is under way
    /// ends within seconds, and nothing is published after this returns.
    /// Then call `Tenant.sign_in` with what was kept: the move may have been
    /// published just before. Does nothing once `finish` gave the client.
    pub async fn stop(&self) {
        let inner = self.inner.clone();
        let _ = on_runtime(async move {
            inner.stop().await;
            Ok(())
        })
        .await;
    }
}

/// This account's devices: the phone and its computer.
#[derive(uniffi::Object)]
pub struct Devices {
    inner: Arc<tacenta_client::Devices>,
}

#[uniffi::export]
impl Devices {
    /// Add the computer whose code the person scanned. Once the computer
    /// answers (while messages are received), `PendingLink.ready` is true
    /// and the person types the numbers it shows into `PendingLink.confirm`.
    pub async fn add(&self, code: String) -> Result<Arc<PendingLink>, ClientError> {
        let inner = self.inner.clone();
        let pending =
            on_runtime(async move { inner.add(&code).await.map_err(ClientError::from) }).await?;
        Ok(Arc::new(PendingLink {
            inner: Arc::new(pending),
        }))
    }

    /// On the old phone, at "Move to a new phone": take the code the new
    /// phone shows. Once it answers, `PendingLink.ready` is true and the
    /// person types the numbers it shows into `PendingLink.confirm`, whose
    /// `linked` means this phone approved the move. A computer's code is
    /// refused here, as a phone's is at `add`.
    pub async fn move_to(&self, code: String) -> Result<Arc<PendingLink>, ClientError> {
        let inner = self.inner.clone();
        let pending =
            on_runtime(async move { inner.move_to(&code).await.map_err(ClientError::from) })
                .await?;
        Ok(Arc::new(PendingLink {
            inner: Arc::new(pending),
        }))
    }

    /// What the Devices screen shows, in one read: on the phone, its computer,
    /// whether to ask to keep the computer signed in, and whether the words
    /// are backed up; on a computer, its state (`removed` once the phone
    /// removed it, when it has signed out here); on either, whether push is
    /// on. `moved` on an old phone the account moved away from, which then
    /// wiped itself and shut down ("This phone isn't your account any more.").
    pub async fn profile(&self) -> Result<Profile, ClientError> {
        let inner = self.inner.clone();
        let p = on_runtime(async move { inner.profile().await.map_err(ClientError::from) }).await?;
        Ok(Profile {
            moved: p.moved,
            computer: p.computer.as_ref().map(address_of),
            computer_state: p.computer_state.map(|s| match s {
                tacenta_client::ComputerState::SignedIn => ComputerState::SignedIn,
                tacenta_client::ComputerState::EndingSoon => ComputerState::EndingSoon,
                tacenta_client::ComputerState::Removed => ComputerState::Removed,
                tacenta_client::ComputerState::SignedOutHere => ComputerState::SignedOutHere,
                // Signed out, and any state added later: never shown as signed in.
                _ => ComputerState::SignedOut,
            }),
            renewal_due: p.renewal_due,
            backup: match p.backup {
                tacenta_client::BackupState::Due => BackupState::Due,
                tacenta_client::BackupState::Ready => BackupState::Ready,
                _ => BackupState::BackedUp,
            },
            push: p.push,
        })
    }

    /// On the phone: keep the computer signed in for 14 days from today,
    /// signed with `account_key`.
    pub async fn keep_signed_in(
        &self,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        on_runtime(async move { inner.keep_signed_in(&key).await.map_err(ClientError::from) }).await
    }

    /// On the phone: remove the computer, signed with `account_key`.
    pub async fn remove(&self, account_key: Arc<dyn AccountSigner>) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        on_runtime(async move { inner.remove(&key).await.map_err(ClientError::from) }).await
    }

    /// On a computer: sign out here; nothing of the account stays on it,
    /// and the client shuts down.
    pub async fn sign_out(&self) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.sign_out().await.map_err(ClientError::from) }).await
    }

    /// On the phone: show the secret words to back them up, once
    /// `account_key` has signed (one face or finger). Then show
    /// `Backup.words` and have them typed back into `Backup.confirm`.
    /// `InvalidArgument` if backed up already; on a computer `NeedsPhone`.
    pub async fn back_up(
        &self,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Arc<Backup>, ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        let backup =
            on_runtime(async move { inner.back_up(&key).await.map_err(ClientError::from) }).await?;
        Ok(Arc::new(Backup {
            inner: Arc::new(backup),
        }))
    }

    /// On the phone: set the password a computer signs in with, signed by
    /// `account_key` (one face or finger), with the password now ("Change
    /// password") or the 13 secret words as typed ("Forgot password?"). The
    /// computer, if there is one, is signed out by the same request, as by
    /// `remove`, with the same one face or finger; `true` if there was one. A
    /// refusal changes nothing; after `Network` or `ServerFailure` the
    /// password may be new and the computer still signed in: ask again, with
    /// the new password as the one now if the old one is refused. A wrong
    /// current password is `SignInRefused` (`RateLimited` after too many), and
    /// so is a phone the account is no longer on; words that are not this account's card, or used before the words are
    /// backed up, are `InvalidArgument`; a weak `new` is `WeakPassword`; on a
    /// computer `NeedsPhone`.
    pub async fn change_password(
        &self,
        account_key: Arc<dyn AccountSigner>,
        with: PasswordWith,
        new: String,
    ) -> Result<bool, ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        let with = match with {
            PasswordWith::Current { password } => tacenta_client::PasswordWith::Current(password),
            PasswordWith::Words { words } => tacenta_client::PasswordWith::Words(words),
        };
        on_runtime(async move {
            inner
                .change_password(&key, &with, &new)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// On the phone, in Settings, "Make a new secret words card": `old` is the
    /// old card's 13 words as typed. Then show `NewWords.words` and have them
    /// typed back into `NewWords.confirm`. Needs the old card ("You can make a
    /// new secret words card only with the old one."); other words are refused
    /// as `InvalidArgument`, and on a computer `NeedsPhone`.
    pub async fn new_words(&self, old: Vec<String>) -> Result<Arc<NewWords>, ClientError> {
        let inner = self.inner.clone();
        let pending =
            on_runtime(async move { inner.new_words(&old).await.map_err(ClientError::from) })
                .await?;
        Ok(Arc::new(NewWords {
            inner: Arc::new(pending),
        }))
    }

    /// On the phone: delete this account, for good and at once: the username,
    /// which nobody can use again, the devices, the messages waiting. `with`
    /// says how the person proves it is them. Ask them to confirm first.
    ///
    /// Once this returns, what this phone kept is wiped and this client has
    /// stopped: clear the app's own chats, pictures and settings of the
    /// account. If there is a computer, it stops working too.
    ///
    /// A wrong password is `SignInRefused`; so is a phone the account is no
    /// longer on, and a server that does not let accounts be deleted, for the
    /// server refuses all of them in the same words (`RateLimited` after too
    /// many passwords, counted with sign-in). Words that are not 13, have a
    /// word not on the list, or are not this account's card are
    /// `InvalidArgument`, as is using them before the words are backed up; an
    /// account key that does not sign says why, as everywhere
    /// (`StoreUnavailable` if the person cancelled, `DeviceLockChanged` if
    /// their faces or fingers changed: ask for the password or the words
    /// then); on a computer, `NeedsPhone`. After any of these the account is
    /// as it was.
    ///
    /// After `Network`, `ServerFailure` or `State` the account may be deleted:
    /// this does not ask again by itself. The next `Tenant.signIn` says: it
    /// signs in if the account is there, and is `AccountDeleted`, with what
    /// this phone kept wiped, if it is not. A client left running finds out as
    /// it connects again, and gives `AccountDeleted` from `Messages.next` once.
    pub async fn delete_account(&self, with: DeleteWith) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        let with = match with {
            DeleteWith::AccountKey { key } => {
                tacenta_client::DeleteWith::AccountKey(Arc::new(FfiAccountSigner(key)))
            }
            DeleteWith::Current { password } => tacenta_client::DeleteWith::Current(password),
            DeleteWith::Words { words } => tacenta_client::DeleteWith::Words(words),
        };
        on_runtime(async move { inner.delete_account(&with).await.map_err(ClientError::from) })
            .await
    }

    /// On the phone, each time a person opens the app (not when the app is
    /// woken in the background): tell the server so. It stops a request to
    /// delete this account that somebody made on the web page with the
    /// password. `true` if the person must be told: "Someone who knows your
    /// password asked to delete this account. Opening the app stopped it."
    /// Then call `deletionNoticeShown`; until then it is `true` each time.
    ///
    /// Only an answer means that the server has it. After an error, ask again,
    /// at the latest when the app is next opened. A server from before this is
    /// `Network`; on a computer, `NeedsPhone`. For another account kept on
    /// this phone, `Tenant.appOpened`.
    pub async fn app_opened(&self) -> Result<bool, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.app_opened().await.map_err(ClientError::from) }).await
    }

    /// On the phone: the person has seen the notice `appOpened` asked for. If
    /// this fails, the notice is asked for again.
    pub async fn deletion_notice_shown(&self) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .deletion_notice_shown()
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// On the phone, for an app woken in the background: whether somebody
    /// asked, on the web page, to delete this account. It does not count as
    /// opening the app, so it stops nothing: if one is waiting, show an alert
    /// that asks the person to open the app.
    pub async fn deletion_state(&self) -> Result<DeletionState, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.deletion_state().await.map_err(ClientError::from) })
            .await
            .map(DeletionState::from)
    }
}

/// A new secret words card, waiting for the person to write the words down
/// and type them back. Nothing changes until then.
#[derive(uniffi::Object)]
pub struct NewWords {
    inner: Arc<tacenta_client::NewWords>,
}

#[uniffi::export]
impl NewWords {
    /// The 13 new words, in order, for the person to write down.
    pub fn words(&self) -> Vec<String> {
        self.inner.words()
    }

    /// The new words as typed back. If they match, the phone signs the next
    /// list with the new card in it, with `account_key` (one face or
    /// finger), and the old card signs the change; from then on only the
    /// new words move the account. If not, `InvalidArgument` and nothing
    /// changes. After a network failure, trying again finishes the same
    /// card.
    pub async fn confirm(
        &self,
        typed: Vec<String>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        on_runtime(async move { inner.confirm(&typed, &key).await.map_err(ClientError::from) })
            .await
    }
}

/// Where a computer the phone added stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ComputerState {
    /// Signed in.
    SignedIn,
    /// "Open the app on your phone to stay signed in here."
    EndingSoon,
    /// "This computer is signed out. Open the app on your phone to sign it
    /// back in."
    SignedOut,
    /// "This computer was signed out by your phone."
    Removed,
    /// Signed out here by the person.
    SignedOutHere,
}

/// How typing a computer's numbers on the phone came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LinkOutcome {
    /// They matched: the computer is added.
    Linked,
    /// They did not: let the person type them once more.
    TryAgain,
    /// They did not, twice, or they were typed too late: the link is over.
    Stopped,
}

/// A computer being added, from `Devices.add`.
#[derive(uniffi::Object)]
pub struct PendingLink {
    inner: Arc<tacenta_client::PendingLink>,
}

#[uniffi::export]
impl PendingLink {
    /// Whether the numbers can be typed: the computer has answered, or the
    /// link's time is over and typing any six digits says so.
    pub async fn ready(&self) -> Result<bool, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.ready().await.map_err(ClientError::from) }).await
    }

    /// The numbers the computer shows, as typed; a match signs the new
    /// list with `account_key`.
    pub async fn confirm(
        &self,
        typed: String,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<LinkOutcome, ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        on_runtime(async move {
            match inner
                .confirm(&typed, &key)
                .await
                .map_err(ClientError::from)?
            {
                tacenta_client::LinkOutcome::Linked => Ok(LinkOutcome::Linked),
                tacenta_client::LinkOutcome::TryAgain => Ok(LinkOutcome::TryAgain),
                _ => Ok(LinkOutcome::Stopped),
            }
        })
        .await
    }
}

/// The secret words this phone kept since sign-up, to write down and type
/// back, from `Devices.back_up`.
#[derive(uniffi::Object)]
pub struct Backup {
    inner: Arc<tacenta_client::Backup>,
}

#[uniffi::export]
impl Backup {
    /// The 13 words, in order, for the person to write down.
    pub fn words(&self) -> Vec<String> {
        self.inner.words()
    }

    /// The words as typed back (each word or its first four letters). If
    /// they match, the phone forgets them and the account is backed up; if
    /// not, `InvalidArgument` and nothing changes.
    pub async fn confirm(&self, typed: Vec<String>) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.confirm(&typed).await.map_err(ClientError::from) }).await
    }
}

/// Where the backup of the phone's secret words stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum BackupState {
    /// Backed up, or nothing to back up (a computer).
    BackedUp,
    /// The words are still only on this phone: offer "Back up now".
    Ready,
    /// As `Ready`, with a checked friend to lose: show "Back up your
    /// account" until it is done.
    Due,
}

/// Checking people, from `Client.contacts`.
#[derive(uniffi::Object)]
pub struct ContactChecks {
    inner: Arc<tacenta_client::ContactChecks>,
}

#[uniffi::export]
impl ContactChecks {
    /// Start checking `username`: show `PendingCheck.code` for them to scan,
    /// and scan theirs. Both people must check each other.
    pub async fn check(&self, username: String) -> Result<Arc<PendingCheck>, ClientError> {
        let inner = self.inner.clone();
        let pending =
            on_runtime(async move { inner.check(&username).await.map_err(ClientError::from) })
                .await?;
        Ok(Arc::new(PendingCheck {
            inner: Arc::new(pending),
        }))
    }

    /// Everyone checked, in order, with how, where (as the person said)
    /// and the day.
    pub async fn list(&self) -> Result<Vec<Checked>, ClientError> {
        let inner = self.inner.clone();
        let all = on_runtime(async move { inner.list().await.map_err(ClientError::from) }).await?;
        Ok(all
            .into_iter()
            .map(|c| Checked {
                user: c.user,
                by: c.by.map(|b| match b {
                    tacenta_client::CheckedBy::Call => CheckedBy::Call,
                    _ => CheckedBy::Scan,
                }),
                met: c.met.map(Met::from),
                on: c.on,
                held: c.held,
                blocked: c.blocked,
            })
            .collect())
    }

    /// Block `username`, whom this phone's person checked. Nothing they
    /// send is opened or shown any more, nothing is sent to them, and a
    /// message still on its way to them is not tried again. They are not
    /// told: to them it looks as if this phone were off. The phone's
    /// computer stops too, once it next hears from the phone. `list` shows
    /// them as `blocked`.
    pub async fn block(&self, username: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.block(&username).await.map_err(ClientError::from) }).await
    }

    /// Undo `block`: they are checked as they were, with no new scan. What
    /// they sent meanwhile is lost, but for a message their phone is still
    /// trying to send.
    pub async fn unblock(&self, username: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.unblock(&username).await.map_err(ClientError::from) }).await
    }

    /// Forget `username`, whom this phone's person checked, blocked or not.
    /// Nothing they send is opened any more, and to talk again both people
    /// check each other again. They are not told. The phone's computer
    /// forgets them too, once it next hears from the phone.
    pub async fn remove(&self, username: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.remove(&username).await.map_err(ClientError::from) }).await
    }

    /// Start checking `username` on a video call: both people start within
    /// 10 minutes, then `CallCheck.numbers` gives six numbers for one to
    /// read aloud and the other to type into `CallCheck.confirm`. Refused
    /// for someone whose call check did not match: scan codes instead.
    pub async fn check_by_call(&self, username: String) -> Result<Arc<CallCheck>, ClientError> {
        let inner = self.inner.clone();
        let check = on_runtime(async move {
            inner
                .check_by_call(&username)
                .await
                .map_err(ClientError::from)
        })
        .await?;
        Ok(Arc::new(CallCheck {
            inner: Arc::new(check),
        }))
    }
}

/// A checked person, from `ContactChecks.list`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Checked {
    /// `tenant/username`.
    pub user: String,
    /// How they were last checked; none for a check kept before notes.
    pub by: Option<CheckedBy>,
    /// Where, as the person said.
    pub met: Option<Met>,
    /// The day, `YYYY-MM-DD` (UTC).
    pub on: Option<String>,
    /// They moved to a new phone with their secret words alone: nothing
    /// goes to them, and what is sent waits, until a person checks them
    /// again ("Sam has a new phone").
    pub held: bool,
    /// This phone's person blocked them, with `ContactChecks.block`.
    pub blocked: bool,
}

/// How a person was checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CheckedBy {
    /// Codes scanned.
    Scan,
    /// Six numbers read out on a video call.
    Call,
}

/// Where the two people were when checking, as the person said: a note.
/// What `Devices.profile` reads.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Profile {
    /// On an old phone: the account moved away, and the client stopped.
    pub moved: bool,
    /// On the phone: the computer its list names.
    pub computer: Option<Address>,
    /// On a computer: whether it is signed in. None on a phone.
    pub computer_state: Option<ComputerState>,
    /// On the phone: ask to keep the computer signed in.
    pub renewal_due: bool,
    /// Whether the secret words are backed up.
    pub backup: BackupState,
    /// Whether this device gave a push token the server took.
    pub push: bool,
}

/// What a new password is set with, in `Devices.change_password`.
/// No `Debug`: it holds a password or the words.
#[derive(Clone, uniffi::Enum)]
pub enum PasswordWith {
    /// The password now.
    Current { password: String },
    /// The 13 secret words, as typed.
    Words { words: Vec<String> },
}

/// How a person proves that they want their account deleted, in
/// `Devices.delete_account`. No `Debug`: it holds a password or the words.
#[derive(Clone, uniffi::Enum)]
pub enum DeleteWith {
    /// One face or finger: the account key this phone signed up with.
    AccountKey { key: Arc<dyn AccountSigner> },
    /// The password now.
    Current { password: String },
    /// The 13 secret words, as typed.
    Words { words: Vec<String> },
}

/// Whether somebody asked on the web page to delete the account, from
/// `Devices.deletion_state`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeletionState {
    /// Nobody did.
    None,
    /// Somebody did, and unless a person opens the app before `due`
    /// (`YYYY-MM-DD`, UTC), the account is deleted that day.
    Waiting { due: String },
    /// A person opened the app and so stopped it. They have yet to be told
    /// (`Devices.app_opened`).
    Stopped,
}

impl From<tacenta_client::DeletionState> for DeletionState {
    fn from(state: tacenta_client::DeletionState) -> Self {
        match state {
            tacenta_client::DeletionState::None => DeletionState::None,
            tacenta_client::DeletionState::Waiting { due } => DeletionState::Waiting { due },
            tacenta_client::DeletionState::Stopped => DeletionState::Stopped,
        }
    }
}

/// Whose push service wakes the phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PushPlatform {
    /// Apple's (APNs): the device token as hex.
    Apple,
    /// Google's (Firebase Cloud Messaging): the registration token.
    Google,
}

/// The phone's push token, as its platform gave it to the app.
/// No `Debug`: the token stays out of logs.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PushToken {
    pub platform: PushPlatform,
    pub token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Met {
    /// Together.
    InPerson,
    /// On a video call.
    Video,
}

impl From<tacenta_client::Met> for Met {
    fn from(m: tacenta_client::Met) -> Self {
        match m {
            tacenta_client::Met::Video => Met::Video,
            _ => Met::InPerson,
        }
    }
}

impl From<Met> for tacenta_client::Met {
    fn from(m: Met) -> Self {
        match m {
            Met::InPerson => tacenta_client::Met::InPerson,
            Met::Video => tacenta_client::Met::Video,
        }
    }
}

/// How a call check's typed numbers came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CallOutcome {
    /// They matched: the person is checked.
    Checked,
    /// They did not: let the person type them once more.
    TryAgain,
    /// They did not, twice: "Something is wrong with this call. Meet up and
    /// scan codes instead."
    NoMatch,
}

/// A call check in progress, from `ContactChecks.check_by_call`.
#[derive(uniffi::Object)]
pub struct CallCheck {
    inner: Arc<tacenta_client::CallCheck>,
}

#[uniffi::export]
impl CallCheck {
    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> String {
        self.inner.user().to_owned()
    }

    /// The six numbers to read aloud, once both phones have swapped what
    /// they need (while messages are received); none before.
    pub async fn numbers(&self) -> Result<Option<String>, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.numbers().await.map_err(ClientError::from) }).await
    }

    /// The numbers the other person read aloud, as typed.
    pub async fn confirm(&self, typed: String) -> Result<CallOutcome, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            match inner.confirm(&typed).await.map_err(ClientError::from)? {
                tacenta_client::CallOutcome::Checked => Ok(CallOutcome::Checked),
                tacenta_client::CallOutcome::TryAgain => Ok(CallOutcome::TryAgain),
                _ => Ok(CallOutcome::NoMatch),
            }
        })
        .await
    }
}

/// Something to tell the person, from `Client.alerts`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Alert {
    /// Names it for `Client.acknowledge_alert`.
    pub id: String,
    /// `listUpdateMissed`: `user`'s devices changed and the change could not
    /// be fetched. `computerAdded`: `user` added a computer ("Sam added a
    /// computer. Not Sam? Tell Sam."). `newPhone`: `user` moved to a new
    /// phone with their secret words alone ("Sam has a new phone. Scan
    /// codes with Sam next time you're together, or on a video call.").
    /// A kind may be added: treat others as the first.
    pub kind: String,
    /// Who it is about, `tenant/username`.
    pub user: String,
}

/// A check in progress: this user's code to show, and the other person's
/// once scanned. Nothing is kept until `confirm`.
#[derive(uniffi::Object)]
pub struct PendingCheck {
    inner: Arc<tacenta_client::PendingCheck>,
}

#[uniffi::export]
impl PendingCheck {
    /// This user's code, for the other person to scan.
    pub fn code(&self) -> String {
        self.inner.code().to_owned()
    }

    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> String {
        self.inner.user().to_owned()
    }

    /// The other person's code as the camera read it. Refused with the
    /// reason ("this code is for acme/bob") if it is not theirs.
    pub async fn scan(&self, text: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.scan(&text).await.map_err(ClientError::from) }).await
    }

    /// The person confirmed it is them, and said whether they were
    /// together or on a video call: keep it. Refused before a scan.
    pub async fn confirm(&self, met: Met) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move { inner.confirm(met.into()).await.map_err(ClientError::from) }).await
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
    /// This device's address: who is signed in (`user`), and on which of
    /// their devices.
    pub fn address(&self) -> Address {
        address_of(self.inner.address())
    }

    /// Send a message to a person.
    ///
    /// `to` is a person, not a device: a name such as `bob`, or `acme/bob`
    /// as `contacts().list()` gives it. To answer a message, send to its
    /// `from`. It goes to every device they have, and this user's own other
    /// device shows it too, as `Incoming.Sent`. A device's address
    /// (`acme/bob/1`) is refused with `InvalidArgument`, and so is this
    /// user's own name.
    ///
    /// Someone not checked is refused with `NotChecked`, and someone who has
    /// deleted their account with `NotFound`. On a computer, the friends the
    /// phone checked arrive while messages are read, so start reading
    /// `messages()` before the first send.
    ///
    /// Content that breaks a rule is refused with `InvalidArgument` and
    /// nothing is sent.
    ///
    /// Returns the message's id. `Incoming.Delivered` names it when it
    /// arrives. The message is kept and sent again until then: once this
    /// returns, do not send it again, even after a network failure. If the
    /// person has a new phone and must be checked again, the message is kept
    /// and goes once they are checked: `contacts().list()` shows them as
    /// `held`.
    ///
    /// Refused with `RateLimited` while too many sent messages await their
    /// receipts, or if one of the person's devices must be looked up after
    /// too many lookups in an hour; nothing is sent, so retry later.
    pub async fn send(&self, to: String, content: Content) -> Result<String, ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .send(to, CoreContent::from(content))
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

    /// What to tell the person, oldest first, until each is acknowledged:
    /// `listUpdateMissed` ("We couldn't get Sam's latest update"),
    /// `computerAdded` ("Sam added a computer. Not Sam? Tell Sam.") or
    /// `newPhone` ("Sam has a new phone.").
    pub async fn alerts(&self) -> Result<Vec<Alert>, ClientError> {
        let inner = self.inner.clone();
        let alerts =
            on_runtime(async move { inner.alerts().await.map_err(ClientError::from) }).await?;
        Ok(alerts
            .into_iter()
            .map(|a| Alert {
                id: a.id,
                kind: a.kind,
                user: a.user,
            })
            .collect())
    }

    /// The person saw alert `id`: it is not returned again.
    pub async fn acknowledge_alert(&self, id: String) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .acknowledge_alert(&id)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// On the phone: wake this app through Apple's or Google's push service
    /// when a message waits and the app is closed; `None` stops it. The wake
    /// says only that something waits: not who from, not how many, not what.
    /// Give the token at each start. `InvalidArgument` on a computer, for a
    /// token that is not one, or where the server has no push service for the
    /// platform. `SignInRefused` if the account is on a new phone now, and
    /// `NeedsPhone` on a computer the phone removed. After `Network` or
    /// `RateLimited`, try again later. `None` is accepted from any device.
    pub async fn set_push(&self, push: Option<PushToken>) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .set_push(push.map(|p| tacenta_client::PushToken {
                    platform: match p.platform {
                        PushPlatform::Apple => tacenta_client::PushPlatform::Apple,
                        PushPlatform::Google => tacenta_client::PushPlatform::Google,
                    },
                    token: p.token,
                }))
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// The people this user has checked.
    pub fn contacts(&self) -> Arc<ContactChecks> {
        Arc::new(ContactChecks {
            inner: Arc::new(self.inner.contacts()),
        })
    }

    /// This account's devices: the phone and its computer.
    pub fn devices(&self) -> Arc<Devices> {
        Arc::new(Devices {
            inner: Arc::new(self.inner.devices()),
        })
    }

    /// The app went to the background: close the connection, so the server
    /// counts this phone as gone and wakes it by push for its next message.
    /// The client stays, and with it every step the person has not finished
    /// (a check, the words, a computer or a new phone being added). Until
    /// `resume`, a wait in `Messages.next` goes on, quietly, and a call that
    /// needs the server may fail as `Network`. A message is kept, and goes
    /// then, if `send` returned its id. The first message to a friend after
    /// the app starts, or to a device they just added, may need the server:
    /// that send may fail, and then nothing is kept. A request has 5 seconds
    /// to end, and then fails too. Returns once the connection is closed.
    pub async fn pause(&self) {
        let inner = self.inner.clone();
        let _ = on_runtime(async move {
            inner.pause().await;
            Ok(())
        })
        .await;
    }

    /// The app is back, or was woken by push: connect again, and take what
    /// came meanwhile. Does nothing unless paused.
    pub async fn resume(&self) {
        let inner = self.inner.clone();
        let _ = on_runtime(async move {
            inner.resume().await;
            Ok(())
        })
        .await;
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
    /// down. After `AccountDeleted`, nil follows if this phone had asked for
    /// it; a device that had not may go on asking, so stop at that error.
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
    /// Publish this phone's list again at the next version, signed by
    /// `account_key`, with the same devices, so a contact's copy falls
    /// behind.
    pub async fn publish_next_list(
        &self,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        let key = FfiAccountSigner(account_key);
        on_runtime(async move {
            inner
                .publish_next_list(&key)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

    /// Move this client's clock for the contact rules on by `minutes`; it
    /// then stands still.
    pub async fn advance_clock(&self, minutes: u64) -> Result<(), ClientError> {
        let inner = self.inner.clone();
        on_runtime(async move {
            inner
                .advance_clock(minutes)
                .await
                .map_err(ClientError::from)
        })
        .await
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    /// A core store's refusals keep their kinds across the binding: an app
    /// retries `StoreUnavailable`, explains `DeviceNotSecureEnough`, and never
    /// deletes the saved state over `State`.
    #[test]
    fn a_core_stores_refusals_keep_their_kinds() {
        assert!(matches!(
            client_store_error(CoreSecureStoreError::Unavailable("fingerLocked".into())),
            ClientError::StoreUnavailable { reason } if reason == "fingerLocked"
        ));
        assert!(matches!(
            client_store_error(CoreSecureStoreError::DeviceNotSecureEnough("noTouchId".into())),
            ClientError::DeviceNotSecureEnough { reason } if reason == "noTouchId"
        ));
        assert!(matches!(
            client_store_error(CoreSecureStoreError::DeviceLockChanged),
            ClientError::DeviceLockChanged { .. }
        ));
        assert!(matches!(
            store_error(ClientError::DeviceLockChanged { reason: "".into() }),
            CoreSecureStoreError::DeviceLockChanged
        ));
        assert!(matches!(
            client_store_error(CoreSecureStoreError::Backend("bad file".into())),
            ClientError::State { reason } if reason.contains("bad file")
        ));
        assert!(matches!(
            client_store_error(CoreSecureStoreError::InvalidArgument("a bad PIN")),
            ClientError::InvalidArgument { reason } if reason == "a bad PIN"
        ));
    }
}
