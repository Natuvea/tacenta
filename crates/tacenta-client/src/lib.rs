//! The Tacenta client.
//!
//! An app uses a small surface (decision 0157). A [`Tenant`] connects with
//! the tenant's API key, signs users up, and signs a user in; the
//! [`Client`] it returns finds people, sends, yields what arrives, and shuts
//! down. State is kept as
//! [`KeepState`] says, sealed; delivery, resends, reconnects and recovery
//! from an older state happen inside.
//!
//! ```no_run
//! # async fn f() -> Result<(), tacenta_client::Error> {
//! use std::sync::Arc;
//! use tacenta_client::{FileStateSink, Incoming, KeepState, OsKeychainStore, Tenant};
//! let tenant = Tenant::connect("tct_your_api_key").await?;
//! tenant.sign_up("alice", "correct horse").await?;
//! let keep = KeepState {
//!     sink: Arc::new(FileStateSink::new("alice.state")),
//!     store: Arc::new(OsKeychainStore::new("com.example.alice")?),
//! };
//! let alice = tenant.sign_in("alice", "correct horse", Some(keep)).await?;
//! if let Some(bob) = alice.find("bob").await? {
//!     alice.send(&bob, "hello").await?;
//! }
//! let mut messages = alice.messages();
//! while let Some(item) = messages.next().await {
//!     match item? {
//!         Incoming::Message(m) => println!("{}: {:?}", m.from, m.content),
//!         Incoming::Unreadable { from } => println!("a message from {from} could not be read"),
//!         Incoming::SessionsReset => println!("this device's conversations were reset"),
//!         _ => {}
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! Everything else this crate exports is the engine under those calls, for
//! the other heads' bindings and for tests, and is hidden from the
//! documentation.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use rand::TryRngCore as _;
// Of the imports here, only `DefaultProvider` names a provider, and only as the
// default type parameter -- so a caller writing `Client` gets open-tacenta's
// provider. Nothing else in this file names a provider's concrete types, which
// is what makes it a client of the seam rather than of any one provider.
use tacenta_core::crypto::{Address as PeerAddress, CryptoProvider, DefaultProvider, Failure};
use tacenta_core::persist::{SealError, seal, unseal};
use tacenta_relay::{Request, Response, decode_response, encode_request};
use tacenta_transport::{Connection, DirConnection};
use tacenta_wire::{Envelope, Kind};

mod secure_store;

mod delivery;
pub use secure_store::{SecureStore, SecureStoreError};
// Through the system's keychain tools: native targets only.
#[cfg(not(target_arch = "wasm32"))]
mod os_keychain;
#[cfg(not(target_arch = "wasm32"))]
pub use os_keychain::OsKeychainStore;
mod dial;
use dial::Dialer;
#[doc(hidden)]
pub use dial::{ByteStream, Connecting, Connector};
mod tenant;
#[doc(hidden)]
pub use tacenta_discovery::{ServiceDocument, Tls, WELL_KNOWN_PATH};
#[doc(hidden)]
pub use tenant::{Endpoints, TenantHandle};
mod content;
mod facade;
pub use content::{Content, Location, PaymentRequest};
/// The frame body for `content`, or why it cannot be sent (decision 0159).
/// For the Node head, which drives the engine itself.
#[doc(hidden)]
pub fn encode_content(content: &Content) -> std::result::Result<Vec<u8>, &'static str> {
    content::encode(content)
}
/// Read a frame body; anything that breaks a rule is `Unsupported`.
#[doc(hidden)]
pub fn decode_content(body: &[u8]) -> Content {
    content::decode(body)
}
pub use facade::{Address, Client, Incoming, KeepState, Message, Messages, Tenant};

#[doc(hidden)]
pub use tacenta_accounts::{AccountResponse, SignupReason};
#[doc(hidden)]
pub use tacenta_directory::DirResponse;
#[doc(hidden)]
pub use tacenta_relay::DeviceAddr;
#[doc(hidden)]
pub use tacenta_transport::{ClientTls, ProvisionOutcome};

/// Where to reach a Tacenta server, and who to connect as.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct Config {
    /// The directory service address.
    pub directory: SocketAddr,
    /// The relay server address.
    pub relay: SocketAddr,
    /// This client's user identifier.
    pub user: String,
    /// This client's device number.
    pub device: u8,
}

/// Where to reach a server's account endpoints, plus the credentials to sign
/// in with. Used by the account flow ([`Client::sign_in`]) — sign in, then
/// provision this device under the account's handle — in contrast to
/// [`Config`], which registers a device directly under a raw handle (the
/// pre-account path).
#[derive(Clone)]
#[doc(hidden)]
pub struct AccountConfig {
    /// The directory service address (peer lookups).
    pub directory: SocketAddr,
    /// The relay server address.
    pub relay: SocketAddr,
    /// The account service address (sign in).
    pub accounts: SocketAddr,
    /// The provisioning service address (bind this device).
    pub provisioning: SocketAddr,
    /// The tenant API key that scopes the account operations.
    pub api_key: String,
    /// The user's username (their per-tenant handle).
    pub identifier: String,
    /// The user's password.
    pub password: String,
    /// This client's device number.
    pub device: u8,
}

/// Redacts the two secrets: a config in a log line or a crash breadcrumb
/// must not carry the password or the API key.
impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("directory", &self.directory)
            .field("relay", &self.relay)
            .field("accounts", &self.accounts)
            .field("provisioning", &self.provisioning)
            .field("api_key", &"<redacted>")
            .field("identifier", &self.identifier)
            .field("password", &"<redacted>")
            .field("device", &self.device)
            .finish()
    }
}

/// The most bytes one `send` accepts: the relay's per-message envelope
/// limit less room for the envelope's own header and the ciphertext's
/// overhead. Larger is refused as [`ErrorKind::InvalidArgument`] before any
/// ratchet step, on every head.
#[doc(hidden)]
pub const MAX_MESSAGE_BYTES: usize = tacenta_relay::MAX_ENVELOPE_BYTES - 1024;

/// The signal a client pings when mail may be waiting; see
/// [`Client::mail`]. Cheap to clone and hold apart from the client.
#[derive(Clone)]
#[doc(hidden)]
pub struct MailSignal(Arc<tokio::sync::Notify>);

impl MailSignal {
    /// Wait until the relay has pushed since the last wait (or one permit
    /// was stored by a push that landed earlier), or a connection ended.
    pub async fn wait(&self) {
        self.0.notified().await;
    }
}

/// What the last sign-in or connect found, read with
/// [`restore_outcome`](Client::restore_outcome): whether the sessions a
/// restored state carried are in use, or were discarded because the state
/// was older than one already seen. The same three values on every head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum RestoreOutcome {
    /// No sessions were restored: a fresh identity, or one restored from
    /// an identity alone.
    Fresh,
    /// The state's sessions resumed as they were.
    Resumed,
    /// The state was older than one already seen (caught by the secure
    /// store's counter or by the directory), so its sessions were discarded
    /// and the identity kept: conversations re-establish on next contact
    /// (decision 0078, 3b).
    ///
    /// **Save a new state at once and replace the old one.** Starting again
    /// from the old blob is detected again and recovers again each time. On
    /// a client signed in through an account, a `checkpoint` that reports
    /// this asks for a new sign-in from the saved state; until then `send`,
    /// `drain` and `receive` refuse with `Error::Directory(RolledBack)`,
    /// except that messages decrypted before the verdict and not yet
    /// returned are returned by the next `drain` first.
    SessionsDiscarded,
}

impl RestoreOutcome {
    /// The outcome's name as the heads that carry a string spell it:
    /// `"fresh"`, `"resumed"`, `"sessionsDiscarded"`.
    pub fn as_str(self) -> &'static str {
        match self {
            RestoreOutcome::Fresh => "fresh",
            RestoreOutcome::Resumed => "resumed",
            RestoreOutcome::SessionsDiscarded => "sessionsDiscarded",
        }
    }
}

/// A decrypted inbound message and the device that sent it.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct Received {
    pub from: DeviceAddr,
    pub plaintext: Vec<u8>,
    /// A stable id for this message: 32 hex digits, keyed by this device's
    /// identity, over its sender and ciphertext (decision 0153). A message
    /// handed over again after a crash carries the same id, so an app that
    /// stores messages by id stores each exactly once. Only this device can
    /// compute it: the relay, which holds the ciphertext, cannot match an
    /// app's stored id to the traffic it carried.
    pub id: String,
}

/// A sent message's id as an app sees it: 32 lowercase hex digits.
fn id_hex(id: &delivery::MsgId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// The key a device's message ids are made under: SHA-256 over a label and
/// the device's exported identity, which holds its private key. The same
/// identity gives the same key after any restore; nobody without the
/// identity can compute it.
fn message_id_key(identity: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(b"tacenta message id key v1\0");
    h.update(identity);
    zeroize::Zeroizing::new(h.finalize().into())
}

/// The stable id of a message: HMAC-SHA-256 under the device's id key over
/// the sender and the ciphertext, first 16 bytes in hex. Redelivery and a
/// retried send carry the same ciphertext, so the same id; the relay, which
/// holds the ciphertext but not the key, cannot compute it.
fn message_id(key: &[u8; 32], from: &DeviceAddr, ciphertext: &[u8]) -> String {
    use hmac::Mac as _;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    mac.update((from.user.len() as u32).to_be_bytes().as_slice());
    mac.update(from.user.as_bytes());
    mac.update(&from.device.to_be_bytes());
    mac.update(ciphertext);
    mac.finalize().into_bytes()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The inbox section of a v7, v8 or v9 state: the batch handed over but not yet
/// confirmed by the caller asking again (decision 0153). `u32` count, then
/// for each `lp(user) || device (u32) || lp(id) || lp(plaintext)`.
fn encode_inbox(inbox: &[Received]) -> Vec<u8> {
    let mut out = (inbox.len() as u32).to_be_bytes().to_vec();
    for m in inbox {
        put_lp(&mut out, m.from.user.as_bytes());
        out.extend_from_slice(&m.from.device.to_be_bytes());
        put_lp(&mut out, m.id.as_bytes());
        put_lp(&mut out, &m.plaintext);
    }
    out
}

/// The associated data of a sealed state's encrypted inbox: constant, so
/// self-delimiting as `tacenta_boundary::aead` requires.
const INBOX_AD: &[u8] = b"tacenta sealed state inbox v1";

/// The encryption and MAC keys of a sealed state's inbox: HKDF-SHA-256 of the
/// secure store's wrapping key under their own label, so they are independent
/// of the authenticator the same key makes (decision 0153).
fn inbox_keys(wrap_key: &[u8; 32]) -> zeroize::Zeroizing<[u8; 64]> {
    zeroize::Zeroizing::new(tacenta_kdf::hkdf_sha256::<64>(
        &[],
        wrap_key,
        b"tacenta sealed state inbox keys v1",
    ))
}

fn split_keys(keys: &[u8; 64]) -> (&[u8; 32], &[u8; 32]) {
    let (enc, mac) = keys.split_at(32);
    (
        enc.try_into().expect("32 bytes"),
        mac.try_into().expect("32 bytes"),
    )
}

/// Encrypt `plain` under `keys` (encryption key, then MAC key): `iv (16) ||
/// ciphertext || tag (32)`, AES-256-CBC then HMAC-SHA-256 (open-tacenta's
/// `tacenta_boundary::aead`), with a fresh IV each time. `ad` is constant
/// per use, so self-delimiting as that module requires.
fn encrypt_under(keys: &[u8; 64], ad: &[u8], plain: &[u8]) -> Vec<u8> {
    use rand::TryRngCore as _;
    let (enc, mac) = split_keys(keys);
    let mut iv = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut iv)
        .expect("the operating system's random source");
    let mut out = iv.to_vec();
    out.extend_from_slice(&tacenta_boundary::aead::encrypt(enc, mac, &iv, plain, ad));
    out
}

/// Decrypt what [`encrypt_under`] made; `None` if it does not authenticate.
fn decrypt_under(keys: &[u8; 64], ad: &[u8], sealed: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let (iv, rest) = sealed.split_at_checked(16)?;
    let (enc, mac) = split_keys(keys);
    tacenta_boundary::aead::decrypt(enc, mac, iv.try_into().ok()?, rest, ad)
        .ok()
        .map(zeroize::Zeroizing::new)
}

/// Encrypt an encoded inbox for a sealed state. A v8 state then holds no
/// message text, only keys; a v9 state encrypts the keys too.
fn encrypt_inbox(wrap_key: &[u8; 32], inbox: &[u8]) -> Vec<u8> {
    encrypt_under(&inbox_keys(wrap_key), INBOX_AD, inbox)
}

/// Decrypt a sealed state's inbox; `None` if it does not authenticate.
fn decrypt_inbox(wrap_key: &[u8; 32], sealed: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    decrypt_under(&inbox_keys(wrap_key), INBOX_AD, sealed)
}

/// The associated data of a v9 state's encrypted part.
const STATE_AD: &[u8] = b"tacenta sealed state v9";

/// The associated data of an encrypted pending identity.
const PENDING_AD: &[u8] = b"tacenta pending identity v2";

/// The encryption and MAC keys of a sealed state's contents and of a
/// pending identity: HKDF-SHA-256 of the secure store's wrapping key under
/// their own label, independent of the inbox keys and of the authenticator
/// the same key makes. The two uses are kept apart by their associated data.
fn state_keys(wrap_key: &[u8; 32]) -> zeroize::Zeroizing<[u8; 64]> {
    zeroize::Zeroizing::new(tacenta_kdf::hkdf_sha256::<64>(
        &[],
        wrap_key,
        b"tacenta sealed state keys v1",
    ))
}

/// Read an inbox section, and the delivery record that follows it when
/// present (decision 0156); `None` on anything malformed. Panic-free.
fn decode_inbox(b: &[u8]) -> Option<(Vec<Received>, delivery::Delivery)> {
    let (count, mut rest) = b.split_at_checked(4)?;
    let count = u32::from_be_bytes(count.try_into().ok()?);
    let mut out = Vec::new();
    for _ in 0..count {
        let (user, r) = take_lp(rest)?;
        let (device, r) = r.split_at_checked(4)?;
        let (id, r) = take_lp(r)?;
        let (plaintext, r) = take_lp(r)?;
        out.push(Received {
            from: DeviceAddr::new(
                std::str::from_utf8(user).ok()?.to_owned(),
                u32::from_be_bytes(device.try_into().ok()?),
            ),
            plaintext: plaintext.to_vec(),
            id: std::str::from_utf8(id).ok()?.to_owned(),
        });
        rest = r;
    }
    if rest.is_empty() {
        return Some((out, delivery::Delivery::default()));
    }
    Some((out, delivery::Delivery::decode(rest)?))
}

/// Where the app saves this client's state (decision 0153). The client calls
/// [`save`](StateSink::save) with the full state, sealed when a secure store
/// is attached, at the moments it must be durable:
///
/// - when the sink is set;
/// - at the start of the poll after a batch was handed over, before that
///   batch is acknowledged (asking again says the batch is stored);
/// - in every send, before the message is transmitted;
/// - after a rotation.
///
/// Return only once the bytes are durable. An error refuses the operation
/// the save was for. Called from the client's own task, never concurrently
/// for one client.
pub trait StateSink: Send + Sync {
    /// Save `state` durably, replacing what was saved before.
    fn save(&self, state: &[u8]) -> std::result::Result<(), String>;
    /// What was saved last, or `None` if nothing has been. Called once, at
    /// sign-in. An error is not "nothing saved": treating it so would start
    /// a new identity and overwrite the saved one.
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, String>;
}

/// A [`StateSink`] that keeps the state in one file, written atomically:
/// a temporary file, fsync, rename, then fsync of the directory (decision
/// 0077), through [`tacenta_core::persist::write_atomically`]. The file is
/// readable by its owner only (Unix mode 0600) from the moment it exists, and
/// a file saved over is replaced by an owner-only one. The temporary file has
/// a fresh name each time and is never opened through a link. The bytes carry
/// secrets: put it in the app's private storage too.
pub struct FileStateSink {
    path: std::path::PathBuf,
}

impl FileStateSink {
    /// Save to `path`. The directory must exist.
    pub fn new(path: impl Into<std::path::PathBuf>) -> FileStateSink {
        FileStateSink { path: path.into() }
    }
}

impl StateSink for FileStateSink {
    fn save(&self, state: &[u8]) -> std::result::Result<(), String> {
        tacenta_core::persist::write_atomically(&self.path, state).map_err(|e| e.to_string())
    }

    fn load(&self) -> std::result::Result<Option<Vec<u8>>, String> {
        match std::fs::read(&self.path) {
            Ok(state) => Ok(Some(state)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// A message that reached this device and could not be decrypted, so its
/// content is lost to this device (decision 0152). Taken with
/// [`Client::undecryptable`]. A copy of a message this state already
/// decrypted, handed over again by the relay, is not reported, and a sender
/// already reported is not reported again until one of their messages
/// decrypts (decision 0156).
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct Undecryptable {
    /// The device the relay says sent it.
    pub from: DeviceAddr,
    /// Why it would not decrypt.
    pub reason: UndecryptableReason,
}

/// Why a message would not decrypt. A reason may be added: match with a
/// default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum UndecryptableReason {
    /// No session with the sender: it was discarded (a restore caught as
    /// older, `SessionsDiscarded`), or this device never had one. The sender
    /// should start again with this device.
    NoSession,
    /// It did not decrypt under the session held with the sender: corrupt,
    /// forged, a first contact against prekeys this device no longer holds,
    /// or a state that has fallen behind the sender's.
    Undecryptable,
    /// Anything else, such as a sender address that does not parse.
    Other,
}

impl UndecryptableReason {
    /// The stable name every head uses for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            UndecryptableReason::NoSession => "noSession",
            UndecryptableReason::Undecryptable => "undecryptable",
            UndecryptableReason::Other => "other",
        }
    }
}

/// A resolved contact: another user's addressable handle. Produced by
/// [`Client::find`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct Contact {
    /// The addressable device — the handle (e.g. `acme/bob`) and device number.
    pub address: DeviceAddr,
}

impl Contact {
    /// The contact's handle, e.g. `acme/bob`.
    pub fn handle(&self) -> &str {
        &self.address.user
    }
}

/// A client-local contact list. It lives on the device and is **never sent to
/// the server**, so the server never learns a user's contact graph — the
/// metadata-privacy choice for an end-to-end-encrypted messenger. Serialize
/// with [`to_bytes`](Contacts::to_bytes) to persist it across restarts; a
/// user's contacts do not sync across their devices without doing that
/// deliberately.
#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct Contacts {
    entries: Vec<Contact>,
}

impl Contacts {
    /// An empty contact list.
    pub fn new() -> Contacts {
        Contacts::default()
    }

    /// Add a contact, ignoring a duplicate (by address).
    pub fn add(&mut self, contact: Contact) {
        if !self.entries.iter().any(|c| c.address == contact.address) {
            self.entries.push(contact);
        }
    }

    /// Remove every contact with this handle.
    pub fn remove(&mut self, handle: &str) {
        self.entries.retain(|c| c.address.user != handle);
    }

    /// The contact with this handle, if any.
    pub fn get(&self, handle: &str) -> Option<&Contact> {
        self.entries.iter().find(|c| c.address.user == handle)
    }

    /// Every contact.
    pub fn all(&self) -> &[Contact] {
        &self.entries
    }

    /// Serialize the list to bytes, to persist on the device.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for contact in &self.entries {
            let handle = contact.address.user.as_bytes();
            out.extend_from_slice(&(handle.len() as u32).to_be_bytes());
            out.extend_from_slice(handle);
            out.extend_from_slice(&contact.address.device.to_be_bytes());
        }
        out
    }

    /// Reconstruct a list from [`to_bytes`](Contacts::to_bytes); `None` on any
    /// malformation.
    pub fn from_bytes(bytes: &[u8]) -> Option<Contacts> {
        let mut rest = bytes;
        let count = take_u32(&mut rest)?;
        // Never sized from the bytes: a rewritten count would ask for the
        // world before a byte was checked.
        let mut entries = Vec::new();
        for _ in 0..count {
            let len = take_u32(&mut rest)? as usize;
            let (handle, r) = rest.split_at_checked(len)?;
            rest = r;
            let user = String::from_utf8(handle.to_vec()).ok()?;
            let device = take_u32(&mut rest)?;
            entries.push(Contact {
                address: DeviceAddr::new(user, device),
            });
        }
        rest.is_empty().then_some(Contacts { entries })
    }
}

/// Read a big-endian u32 from the front of `bytes`, advancing it.
fn take_u32(bytes: &mut &[u8]) -> Option<u32> {
    let (head, rest) = bytes.split_at_checked(4)?;
    *bytes = rest;
    Some(u32::from_be_bytes(head.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(handle: &str, device: u32) -> Contact {
        Contact {
            address: DeviceAddr::new(handle, device),
        }
    }

    #[test]
    fn contacts_dedup_remove_and_round_trip() {
        let mut contacts = Contacts::new();
        contacts.add(contact("acme/bob", 1));
        contacts.add(contact("acme/bob", 1)); // duplicate: ignored
        contacts.add(contact("acme/carol", 2));
        assert_eq!(contacts.all().len(), 2);
        assert_eq!(contacts.get("acme/bob"), Some(&contact("acme/bob", 1)));
        assert_eq!(contacts.get("acme/nobody"), None);

        // Round-trip through the serialized form.
        let restored = Contacts::from_bytes(&contacts.to_bytes()).unwrap();
        assert_eq!(restored.all(), contacts.all());

        contacts.remove("acme/bob");
        assert_eq!(contacts.all().len(), 1);
        assert!(contacts.get("acme/bob").is_none());
    }

    /// The session-state split parser is hand-rolled and reached with attacker-
    /// influenced bytes on restore; no byte string may panic it. `split_state`
    /// is private, so this lives in the crate rather than the fuzz integration
    /// test.
    #[test]
    fn a_blob_without_a_provider_restores_as_legacy() {
        // What every blob written before the provider was recorded is, because
        // nothing else could have written one.
        let identity = [0xaa_u8; 36];
        let sessions = [0xbb_u8; 8];
        let mut blob = (identity.len() as u32).to_be_bytes().to_vec();
        blob.extend_from_slice(&identity);
        blob.extend_from_slice(&sessions);

        let split = split_state(&blob).expect("legacy blob parses");
        assert_eq!(split.provider, SessionProvider::Legacy);
        assert_eq!(split.identity, identity);
        assert_eq!(split.sessions, sessions);
        assert_eq!(split.prekeys, None, "a legacy blob carries no prekeys");
    }

    #[test]
    fn a_tagged_blob_round_trips_either_provider() {
        for provider in [SessionProvider::Legacy, SessionProvider::OpenTacenta] {
            let identity = [0xcc_u8; 36];
            let sessions = [0xdd_u8; 4];
            let mut blob = vec![STATE_TAGGED, STATE_VERSION_2, provider.to_byte()];
            blob.extend_from_slice(&(identity.len() as u32).to_be_bytes());
            blob.extend_from_slice(&identity);
            blob.extend_from_slice(&sessions);

            let split = split_state(&blob).expect("tagged blob parses");
            assert_eq!(split.provider, provider);
            assert_eq!(split.identity, identity);
            assert_eq!(split.sessions, sessions);
            assert_eq!(split.prekeys, None, "a v2 blob carries no prekeys");
        }
    }

    #[test]
    fn a_v3_blob_carries_a_framed_sessions_and_a_prekeys_section() {
        let identity = [0xce_u8; 36];
        let sessions = [0xdf_u8; 5];
        let prekeys = [0xa1_u8; 9];
        let mut blob = vec![
            STATE_TAGGED,
            STATE_VERSION_3,
            SessionProvider::OpenTacenta.to_byte(),
        ];
        put_lp(&mut blob, &identity);
        put_lp(&mut blob, &sessions);
        put_lp(&mut blob, &prekeys);

        let split = split_state(&blob).expect("v3 blob parses");
        assert_eq!(split.provider, SessionProvider::OpenTacenta);
        assert_eq!(split.identity, identity);
        assert_eq!(split.sessions, sessions);
        assert_eq!(
            split.prekeys,
            Some(&prekeys[..]),
            "v3 carries the prekeys section"
        );

        // Trailing bytes after the prekeys section are refused, so a v3 blob is
        // exactly its three framed parts and nothing smuggled after them.
        blob.push(0x00);
        assert!(split_state(&blob).is_err(), "trailing bytes are refused");
    }

    #[test]
    fn the_two_shapes_cannot_be_confused() {
        // A legacy blob starts with the high byte of a u32 identity length. An
        // identity is a registration id and a serialized key, so that length is
        // far below 2^24 and the byte is zero. The tag is 0xff, so no legacy
        // blob can be read as tagged and no tagged blob as legacy.
        assert_ne!(STATE_TAGGED, 0x00);
        let identity = [0x11_u8; 36];
        let mut legacy = (identity.len() as u32).to_be_bytes().to_vec();
        legacy.extend_from_slice(&identity);
        assert_eq!(legacy[0], 0x00);
    }

    #[test]
    fn an_unknown_version_or_provider_is_refused() {
        let body = {
            let identity = [0x22_u8; 36];
            let mut b = (identity.len() as u32).to_be_bytes().to_vec();
            b.extend_from_slice(&identity);
            b
        };
        let mut bad_version = vec![STATE_TAGGED, 0x0a, SessionProvider::Legacy.to_byte()];
        bad_version.extend_from_slice(&body);
        assert!(split_state(&bad_version).is_err());

        let mut bad_provider = vec![STATE_TAGGED, STATE_VERSION_2, 0x7f];
        bad_provider.extend_from_slice(&body);
        assert!(split_state(&bad_provider).is_err());
    }

    #[test]
    fn split_state_is_panic_free() {
        let _ = split_state(&[]);
        for a in 0u16..=255 {
            let _ = split_state(&[a as u8]);
            for b in 0u16..=255 {
                let _ = split_state(&[a as u8, b as u8]);
            }
        }
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        for _ in 0..50_000 {
            let len = (next() as usize) % 128;
            let input: Vec<u8> = (0..len).map(|_| next()).collect();
            let _ = split_state(&input);
        }
    }

    struct FixedKeyStore {
        key: [u8; 32],
        counter: std::sync::atomic::AtomicU64,
    }
    impl FixedKeyStore {
        fn new(key: [u8; 32]) -> Self {
            Self {
                key,
                counter: std::sync::atomic::AtomicU64::new(0),
            }
        }
    }
    impl SecureStore for FixedKeyStore {
        fn wrap_key(&self) -> std::result::Result<[u8; 32], SecureStoreError> {
            Ok(self.key)
        }
        fn rollback_counter(&self) -> std::result::Result<u64, SecureStoreError> {
            Ok(self.counter.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn bump_rollback_counter(&self) -> std::result::Result<u64, SecureStoreError> {
            Ok(self
                .counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1)
        }
    }

    /// The sealed (v5) and unsealed (v4) formats do not cross-parse, which is
    /// what makes a downgrade attack a non-starter: an attacker cannot strip the
    /// seal off a v5 blob and feed the remainder to the unsealed parser as a
    /// forged-generation v4 blob, nor route a v4 blob through the sealed path.
    #[test]
    fn sealed_and_unsealed_formats_do_not_cross_parse() {
        let store = FixedKeyStore::new([0x5a; 32]);
        let key = store.wrap_key().unwrap();

        // A minimal v3 body to seal.
        let body = {
            let mut b = vec![
                STATE_TAGGED,
                STATE_VERSION_3,
                SessionProvider::Legacy.to_byte(),
            ];
            put_lp(&mut b, &[0x11; 36]); // identity
            put_lp(&mut b, &[]); // sessions
            put_lp(&mut b, &[]); // prekeys
            b
        };
        // The sealed body is the v3 body followed by the 8-byte rollback counter.
        let mut inner = body.clone();
        inner.extend_from_slice(&0u64.to_be_bytes());
        let mut sealed = vec![STATE_TAGGED, STATE_VERSION_5];
        sealed.extend_from_slice(&seal(&key, 7, &inner));

        // The sealed path opens it, recovers the authenticated generation, and
        // strips the counter back off to hand the v3 body to the parser.
        let opened = open_sealed(&store, &sealed).unwrap();
        assert_eq!(opened.generation, 7);
        assert_eq!(*opened.body, body);
        assert!(!opened.stale, "counter 0 against a store at 0 is fresh");
        assert!(opened.bound.is_none(), "a v5 blob binds no address");

        // A v6 blob leads with the address it was sealed for, and refuses
        // another; the body and counter follow as in v5.
        let mut bound = Vec::new();
        put_lp(&mut bound, b"acme/bob");
        bound.extend_from_slice(&1u32.to_be_bytes());
        bound.extend_from_slice(&inner);
        let mut sealed6 = vec![STATE_TAGGED, STATE_VERSION_6];
        sealed6.extend_from_slice(&seal(&key, 7, &bound));
        let opened = open_sealed(&store, &sealed6).unwrap();
        assert_eq!(*opened.body, body);
        assert_eq!(opened.bound, Some(DeviceAddr::new("acme/bob", 1)));
        assert!(
            opened
                .expect_address(&DeviceAddr::new("acme/bob", 1))
                .is_ok()
        );
        assert!(opened.expect_user("bob", 1).is_ok());
        assert!(matches!(
            opened.expect_address(&DeviceAddr::new("acme/carol", 1)),
            Err(Error::StateMismatch { .. })
        ));
        assert!(matches!(
            opened.expect_user("bob", 2),
            Err(Error::StateMismatch { .. })
        ));
        assert!(matches!(
            opened.expect_user("carol", 1),
            Err(Error::StateMismatch { .. })
        ));

        // The *unsealed* parser refuses a v5 blob rather than misreading it.
        assert!(
            split_state(&sealed).is_err(),
            "v5 must not parse as unsealed"
        );

        // And the sealed path refuses a v4 (unsealed) blob.
        let mut v4 = body.clone();
        v4[1] = STATE_VERSION_4;
        v4.extend_from_slice(&7u64.to_be_bytes());
        assert!(
            open_sealed(&store, &v4).is_err(),
            "v4 must not open as sealed"
        );
    }

    /// A pending identity holds the private key encrypted: the sealed bytes
    /// do not contain it, and it opens to the same key. One written before
    /// encryption (0x40) still opens.
    #[test]
    fn a_pending_identity_is_encrypted_and_the_older_form_still_opens() {
        let store = FixedKeyStore::new([0x5a; 32]);
        let identity = [0x11_u8; 36];
        let sealed = seal_pending_identity(&store, "acme/bob", 1, &identity).unwrap();
        assert!(is_pending_identity(&sealed));
        assert!(
            !sealed.windows(8).any(|w| w == &identity[..8]),
            "the identity is in the clear"
        );
        let opened = open_pending_identity(&store, &sealed, "acme/bob", 1).unwrap();
        assert_eq!(*opened, identity);

        // The form written before this change.
        let key = store.wrap_key().unwrap();
        let mut payload = Vec::new();
        put_lp(&mut payload, b"acme/bob");
        payload.extend_from_slice(&1u32.to_be_bytes());
        put_lp(&mut payload, &identity);
        payload.extend_from_slice(&0u64.to_be_bytes());
        let mut old = vec![STATE_TAGGED, STATE_PENDING_IDENTITY];
        old.extend_from_slice(&seal(&key, 0, &payload));
        assert!(is_pending_identity(&old));
        let opened = open_pending_identity(&store, &old, "acme/bob", 1).unwrap();
        assert_eq!(*opened, identity);

        // Under another key it does not open.
        let other = FixedKeyStore::new([0x5b; 32]);
        assert!(open_pending_identity(&other, &sealed, "acme/bob", 1).is_err());
    }

    /// A v8 state, written before the state was encrypted, still opens.
    #[test]
    fn a_v8_state_still_opens() {
        let store = FixedKeyStore::new([0x5a; 32]);
        let key = store.wrap_key().unwrap();
        let body = {
            let mut b = vec![
                STATE_TAGGED,
                STATE_VERSION_3,
                SessionProvider::Legacy.to_byte(),
            ];
            put_lp(&mut b, &[0x11; 36]);
            put_lp(&mut b, &[]);
            put_lp(&mut b, &[]);
            b
        };
        let mut payload = Vec::new();
        put_lp(&mut payload, b"acme/bob");
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&body);
        let inbox = encrypt_inbox(&key, &encode_inbox(&[]));
        payload.extend_from_slice(&inbox);
        payload.extend_from_slice(&(inbox.len() as u32).to_be_bytes());
        payload.extend_from_slice(&3u64.to_be_bytes());
        payload.extend_from_slice(&5u64.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes());
        let mut v8 = vec![STATE_TAGGED, STATE_VERSION_8];
        v8.extend_from_slice(&seal(&key, 2, &payload));
        let opened = open_sealed(&store, &v8).unwrap();
        assert_eq!(*opened.body, body);
        assert_eq!(opened.handed, Some((3, 5)));
        assert_eq!(opened.bound, Some(DeviceAddr::new("acme/bob", 1)));
        assert_eq!(opened.generation, 2);
    }

    /// The authenticated generation cannot be forged: altering it in the sealed
    /// bytes makes the restore fail closed (the crate-level counterpart of the
    /// end-to-end `a_forged_sealed_generation_is_refused`).
    #[test]
    fn a_forged_generation_in_a_sealed_blob_is_refused() {
        let store = FixedKeyStore::new([0x5a; 32]);
        let key = store.wrap_key().unwrap();
        let body = vec![
            STATE_TAGGED,
            STATE_VERSION_3,
            SessionProvider::Legacy.to_byte(),
        ];
        let mut sealed = vec![STATE_TAGGED, STATE_VERSION_5];
        sealed.extend_from_slice(&seal(&key, 1, &body));

        // Forge the generation (bytes 3..11: after TAGGED, V5, SEAL_VERSION).
        sealed[3..11].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            open_sealed(&store, &sealed),
            Err(Error::SecureStore(_))
        ));
    }

    /// Decision 0078 3b rule 1, the v5 form: a sealed account state that
    /// names no address is witnessed only after provisioning. When that
    /// witness reports it older, the restored prekeys are dropped and a new
    /// store is provisioned with the same sign-in, before anything decrypts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_v5_account_state_found_older_after_provisioning_provisions_a_new_store() {
        use std::net::{IpAddr, Ipv4Addr};
        let server = tacenta_server::Server::bind(&tacenta_server::Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            database_url: None,
            data_dir: None,
            tls: None,
            snapshot_interval: None,
            relay_max_total_bytes: None,
            registration_max_per_hour: None,
            registration_policy: None,
            close_tenant_lookup: false,
            max_connections: None,
            user_signups_per_tenant_hour: None,
        })
        .await
        .unwrap();
        let directory = server.directory_addr().unwrap();
        let relay = server.relay_addr().unwrap();
        let accounts = server.accounts_addr().unwrap();
        let provisioning = server.provisioning_addr().unwrap();
        tokio::spawn(server.serve());
        let mut admin = tacenta_transport::AccountConnection::connect(accounts)
            .await
            .unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for user in ["alice", "bob", "carol"] {
            DefaultClient::sign_up(accounts, &api_key, user, "hunter2!!")
                .await
                .unwrap();
        }
        let cfg = |who: &str| AccountConfig {
            directory,
            relay,
            accounts,
            provisioning,
            api_key: api_key.clone(),
            identifier: who.into(),
            password: "hunter2!!".into(),
            device: 1,
        };
        // A tenant handle is looked up as a signed-in user of the tenant.
        let observer = DefaultClient::sign_in(&cfg("carol")).await.unwrap();
        let lookup = || async {
            let mut dir = DirConnection::connect(directory).await.unwrap();
            let sign = |ch: &[u8]| {
                observer
                    .party
                    .sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            };
            match dir
                .lookup_as(&DeviceAddr::new("acme/bob", 1), &observer.me, sign)
                .await
                .unwrap()
            {
                DirResponse::Found { bundle, .. } => bundle,
                other => panic!("lookup: {other:?}"),
            }
        };

        let store = Arc::new(FixedKeyStore::new([0x5a; 32]));
        let mut bob = DefaultClient::sign_in(&cfg("bob")).await.unwrap();
        bob.attach_secure_store(store.clone()).unwrap();
        let before = lookup().await;
        let v6 = bob.export_state_sealed().await.unwrap();
        let counter = store.rollback_counter().unwrap();
        drop(bob);
        // The same state as a v5 seal: no address, `v3 body || counter`.
        let opened = open_sealed(&*store, &v6).unwrap();
        let mut payload = opened.body.to_vec();
        payload.extend_from_slice(&counter.to_be_bytes());
        let mut v5 = vec![STATE_TAGGED, STATE_VERSION_5];
        v5.extend_from_slice(&seal(&[0x5a; 32], opened.generation, &payload));
        let restored_prekeys = split_state(&opened.body).unwrap().prekeys.unwrap().to_vec();

        // Another copy of the state moves the directory's generation on.
        let _alice = DefaultClient::sign_in(&cfg("alice")).await.unwrap();
        let copy = Arc::new(FixedKeyStore::new([0x5a; 32]));
        copy.counter
            .store(counter, std::sync::atomic::Ordering::SeqCst);
        let mut first = DefaultClient::sign_in_with_state_sealed(&cfg("bob"), &v6, copy)
            .await
            .unwrap();
        first
            .send(&DeviceAddr::new("acme/alice", 1), b"b-1")
            .await
            .unwrap();
        assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
        let shown = first.state_generation;
        drop(first);

        let again = Arc::new(FixedKeyStore::new([0x5a; 32]));
        again
            .counter
            .store(counter, std::sync::atomic::Ordering::SeqCst);
        let bob = DefaultClient::sign_in_with_state_sealed(&cfg("bob"), &v5, again)
            .await
            .unwrap();
        assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
        // Past the copy's record, so the two copies are told apart (0163).
        assert!(shown > opened.generation);
        assert_eq!(bob.state_generation, shown + 1);
        assert_ne!(
            bob.party.export_prekeys().unwrap().to_vec(),
            restored_prekeys,
            "the restored prekey store is no longer held"
        );
        assert_ne!(lookup().await, before, "a new store was provisioned");
    }

    /// Decision 0161, the retry path. A republish whose deposit the directory
    /// applied but whose answer never arrived is retried: the retry registers
    /// again and deposits again, which replaces the pool. The directory may
    /// have handed out part of the first deposit in between, so the retry must
    /// offer none of it.
    ///
    /// The directory here is the real one behind a proxy that, once armed,
    /// forwards the next deposit, waits for the directory to answer it, and
    /// closes the connection instead of passing the answer on: to the client
    /// the deposit failed with an I/O error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_republish_retried_after_an_applied_deposit_offers_new_keys_only() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn read(s: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
            let len = s.read_u32().await.ok()? as usize;
            let mut frame = vec![0; len];
            s.read_exact(&mut frame).await.ok()?;
            Some(frame)
        }
        async fn write(s: &mut tokio::net::TcpStream, frame: &[u8]) -> Option<()> {
            s.write_u32(frame.len() as u32).await.ok()?;
            s.write_all(frame).await.ok()
        }
        fn ids(bundle: &[u8]) -> (u32, u32) {
            let w = open_tacenta::serialization::decode_bundle(bundle).expect("a bundle");
            (w.one_time_prekey_id, w.kem_prekey_id)
        }

        let server = tacenta_server::Server::bind(&tacenta_server::Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            database_url: None,
            data_dir: None,
            tls: None,
            snapshot_interval: None,
            relay_max_total_bytes: None,
            registration_max_per_hour: None,
            registration_policy: None,
            close_tenant_lookup: true,
            max_connections: None,
            user_signups_per_tenant_hour: None,
        })
        .await
        .unwrap();
        let upstream = server.directory_addr().unwrap();
        let relay = server.relay_addr().unwrap();
        let state = server.directory_for_test();
        tokio::spawn(server.serve());

        let armed = Arc::new(AtomicBool::new(false));
        let proxy = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let directory = proxy.local_addr().unwrap();
        let trip = armed.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = proxy.accept().await {
                let trip = trip.clone();
                tokio::spawn(async move {
                    let mut dir = tokio::net::TcpStream::connect(upstream).await.unwrap();
                    let challenge = read(&mut dir).await.unwrap();
                    write(&mut client, &challenge).await.unwrap();
                    while let Some(request) = read(&mut client).await {
                        let deposit = matches!(
                            tacenta_directory::decode_dir_request(&request),
                            Some(tacenta_directory::DirRequest::DepositPrekeys { .. })
                        );
                        write(&mut dir, &request).await.unwrap();
                        let answer = read(&mut dir).await.unwrap();
                        if deposit && trip.swap(false, Ordering::SeqCst) {
                            return; // applied, and the answer is lost
                        }
                        write(&mut client, &answer).await.unwrap();
                    }
                });
            }
        });

        let me = DeviceAddr::new("+bob", 1);
        let mut bob = DefaultClient::connect(&Config {
            directory,
            relay,
            user: "+bob".into(),
            device: 1,
        })
        .await
        .unwrap();

        // The republish a rotation or a rollback verdict leaves pending.
        armed.store(true, Ordering::SeqCst);
        bob.republish_pending = true;
        assert!(
            bob.republish().await.is_err(),
            "the deposit's answer was lost"
        );
        assert!(bob.republish_pending, "and the republish stays pending");
        assert!(!armed.load(Ordering::SeqCst), "the proxy tripped");

        // The directory applied the deposit, and hands one of it to Alice.
        let alice = {
            let mut dir = state.lock().unwrap();
            assert_eq!(dir.pool_depth(&me), 32, "the deposit was applied");
            ids(&dir.take_bundle(&me).unwrap())
        };

        // The retry: redial, register, deposit (which replaces the pool).
        bob.reconnect().await.unwrap();
        assert!(!bob.republish_pending);
        let mut dir = state.lock().unwrap();
        let mut pool = Vec::new();
        while dir.pool_depth(&me) > 0 {
            pool.push(ids(&dir.take_bundle(&me).unwrap()));
        }
        assert_eq!(pool.len(), 32, "the retry deposits a full pool");
        assert!(
            pool.iter().all(|(c, k)| *c != alice.0 && *k != alice.1),
            "the retry deposited Alice's one-time keys {alice:?} again"
        );
    }
}

/// What can go wrong talking to a Tacenta server. [`Error::kind`] is the
/// contract an app branches on; the variants carry the detail, including
/// the server's own reply where there was one, and may grow (the enum is
/// non-exhaustive).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A network or transport error.
    Io(std::io::Error),
    /// The relay refused a send, returning this outcome.
    Relay(RelayRefusal),
    /// Too many sent messages are still being resent while they wait for
    /// their receipts; none is dropped to make room (decision 0166).
    OutboxFull,
    /// The caller's own input was wrong: a device number the protocol cannot
    /// carry, a message over the size limit, a call the client's shape does
    /// not support. Fix the call, not the network.
    InvalidArgument(&'static str),
    /// The directory refused an operation, returning this outcome.
    Directory(DirResponse),
    /// The account service refused an operation (a refused signup or
    /// sign-in), returning this outcome.
    Account(AccountResponse),
    /// Provisioning was refused (bad session, failed possession, or the
    /// handle is bound to a different key), returning this outcome.
    Provision(ProvisionOutcome),
    /// A cryptographic operation failed.
    Crypto(String),
    /// The server sent an unexpected or malformed response.
    Protocol(&'static str),
    /// The persisted-state authenticator was refused, or the secure-storage key
    /// behind it was unavailable (decision 0078, anchor B). A refused
    /// authenticator on a restore means the state file was altered — including
    /// the deliberate forgery the rollback finding is about, which is now caught rather than
    /// resumed.
    SecureStore(String),
    /// The platform's secure store could not be reached: a Keychain before
    /// first unlock, a Keystore that needs the user. Nothing was refused;
    /// retry after unlock, and keep the blob.
    StoreUnavailable(String),
    /// A sealed state that belongs to another user or device was offered
    /// for this one, and refused before its identity could be registered
    /// under an address it was never bound to.
    StateMismatch {
        /// The address the state was sealed for.
        state: DeviceAddr,
        /// The address it was offered to.
        client: DeviceAddr,
    },
    /// The server's service document could not be fetched or read, so the
    /// tenant handle does not know where the services are (decision 0090).
    Discovery(String),
    /// The recipient's published identity key is not one this client
    /// accepts for that address, given the sessions it holds. Nothing was
    /// sent.
    UnexpectedIdentity(DeviceAddr),
    /// The app's [`StateSink`] could not save the state (decision 0153).
    /// The operation it was saving for did not happen: a batch was not
    /// acknowledged, a message was not sent. Retry once storage works.
    StateSink(String),
}

/// A secure store's failure as the client reports it: a store that is
/// not reachable is its own kind, so an app can wait for the unlock
/// rather than treat it as tampering.
impl From<SecureStoreError> for Error {
    fn from(e: SecureStoreError) -> Error {
        store_err(e)
    }
}

pub(crate) fn store_err(e: SecureStoreError) -> Error {
    match e {
        SecureStoreError::Unavailable(reason) => Error::StoreUnavailable(reason),
        SecureStoreError::Backend(reason) => Error::SecureStore(reason),
    }
}

/// Why the relay refused a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RelayRefusal {
    /// The message is over the relay's per-message size limit. Permanent:
    /// a smaller message, not a retry.
    TooLarge,
    /// The recipient's queue is at its count or byte budget. Transient:
    /// retry after it drains.
    QueueFull,
    /// The recipient's device is not registered.
    UnknownRecipient,
}

/// What an app can branch on: the kind of an [`Error`], the same set on
/// every head (decision 0090). The message
/// carries the detail; the kind is the contract. Non-exhaustive: a kind may
/// be added, so match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The network or the transport failed, including a reconnect that ran
    /// out of patience. Retry later.
    Network,
    /// The server's service document could not be fetched or read, so the
    /// handle does not know where the services are.
    Discovery,
    /// The API key selects no tenant.
    UnknownTenant,
    /// The username is already taken in this tenant.
    UsernameTaken,
    /// The username is not one the server accepts.
    InvalidUsername,
    /// The password is too weak.
    WeakPassword,
    /// A sign-up was refused for another reason: registration is closed,
    /// the handle is reserved, or (for a tenant) the email is taken or
    /// invalid.
    SignUpRefused,
    /// The credentials were refused, or the session they opened has expired.
    /// Coarse by design: it does not say whether the account exists.
    SignInRefused,
    /// The address is bound to a different device identity than the one
    /// presented (trust on first use). Resume from the saved state that
    /// holds the bound identity, or use another device number.
    IdentityMismatch,
    /// The address is not registered: the recipient's device is gone, or
    /// never was.
    NotFound,
    /// The server asked for a slower pace: too many failed sign-ins, too many
    /// directory lookups, or the recipient's queue is full. Back off and
    /// retry.
    RateLimited,
    /// The server could not process the request; nothing was applied. Retry.
    ServerFailure,
    /// The persisted state was refused: altered, older than the last send,
    /// or its authenticator did not verify.
    State,
    /// The platform's secure store could not be reached (a Keychain before
    /// first unlock, a Keystore that needs the user). Retry after unlock;
    /// keep the blob.
    StoreUnavailable,
    /// This head does not run on this platform: the TypeScript head in a
    /// browser or a browser extension, where neither keys nor the rollback
    /// counter can be kept safe (decision 0150). Not retryable. No native
    /// head raises it.
    UnsupportedPlatform,
    /// The caller's own input was wrong: a malformed address, a message
    /// over the size limit. Fix the call, not the network.
    InvalidArgument,
    /// A protocol or cryptographic failure, or an unexpected server reply:
    /// a bug on one side or the other, worth reporting.
    Internal,
}

impl ErrorKind {
    /// The kind's name as the heads that carry a string spell it (the
    /// TypeScript `kind`, and the manifest's `typescript` column):
    /// `"network"`, `"signInRefused"`, ...
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Network => "network",
            ErrorKind::Discovery => "discovery",
            ErrorKind::UnknownTenant => "unknownTenant",
            ErrorKind::UsernameTaken => "usernameTaken",
            ErrorKind::InvalidUsername => "invalidUsername",
            ErrorKind::WeakPassword => "weakPassword",
            ErrorKind::SignUpRefused => "signUpRefused",
            ErrorKind::SignInRefused => "signInRefused",
            ErrorKind::IdentityMismatch => "identityMismatch",
            ErrorKind::NotFound => "notFound",
            ErrorKind::RateLimited => "rateLimited",
            ErrorKind::ServerFailure => "serverFailure",
            ErrorKind::State => "state",
            ErrorKind::StoreUnavailable => "storeUnavailable",
            ErrorKind::UnsupportedPlatform => "unsupportedPlatform",
            ErrorKind::InvalidArgument => "invalidArgument",
            ErrorKind::Internal => "internal",
        }
    }
}

impl Error {
    /// The kind of this error, for an app to branch on.
    pub fn kind(&self) -> ErrorKind {
        match self {
            // The relay refused the identity itself (rotated away, or never
            // bound): not the network's fault, and not fixed by retrying.
            Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                ErrorKind::IdentityMismatch
            }
            Error::Io(e) if tacenta_transport::is_rate_limited(e) => ErrorKind::RateLimited,
            Error::Io(_) => ErrorKind::Network,
            Error::InvalidArgument(_) => ErrorKind::InvalidArgument,
            Error::Discovery(_) => ErrorKind::Discovery,
            Error::Relay(RelayRefusal::TooLarge) => ErrorKind::InvalidArgument,
            Error::Relay(RelayRefusal::QueueFull) => ErrorKind::RateLimited,
            Error::OutboxFull => ErrorKind::RateLimited,
            Error::Relay(RelayRefusal::UnknownRecipient) => ErrorKind::NotFound,
            Error::Account(response) => match response {
                AccountResponse::UnknownTenant => ErrorKind::UnknownTenant,
                AccountResponse::SignupRefused { reason } => match reason {
                    SignupReason::UsernameTaken => ErrorKind::UsernameTaken,
                    SignupReason::InvalidUsername => ErrorKind::InvalidUsername,
                    SignupReason::WeakPassword => ErrorKind::WeakPassword,
                    SignupReason::EmailTaken | SignupReason::InvalidEmail => {
                        ErrorKind::SignUpRefused
                    }
                },
                AccountResponse::SignInRefused => ErrorKind::SignInRefused,
                AccountResponse::RateLimited => ErrorKind::RateLimited,
                AccountResponse::ServerError => ErrorKind::ServerFailure,
                _ => ErrorKind::Internal,
            },
            Error::Directory(response) => match response {
                DirResponse::Rejected
                | DirResponse::DepositRejected
                | DirResponse::Unauthorized => ErrorKind::IdentityMismatch,
                DirResponse::NotFound | DirResponse::Unregistered => ErrorKind::NotFound,
                DirResponse::RateLimited => ErrorKind::RateLimited,
                DirResponse::RegistrationClosed | DirResponse::ReservedHandle => {
                    ErrorKind::SignUpRefused
                }
                DirResponse::RolledBack => ErrorKind::State,
                _ => ErrorKind::Internal,
            },
            Error::Provision(outcome) => match outcome {
                ProvisionOutcome::Rejected => ErrorKind::IdentityMismatch,
                ProvisionOutcome::BadSession => ErrorKind::SignInRefused,
                ProvisionOutcome::ServerError => ErrorKind::ServerFailure,
                _ => ErrorKind::Internal,
            },
            Error::SecureStore(_) => ErrorKind::State,
            Error::StateSink(_) => ErrorKind::State,
            Error::StoreUnavailable(_) => ErrorKind::StoreUnavailable,
            Error::StateMismatch { .. } | Error::UnexpectedIdentity(_) => {
                ErrorKind::IdentityMismatch
            }
            Error::Crypto(_) | Error::Protocol(_) => ErrorKind::Internal,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "transport error: {e}"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Relay(RelayRefusal::TooLarge) => {
                write!(f, "message exceeds the relay's per-message size limit")
            }
            Error::Relay(RelayRefusal::QueueFull) => {
                write!(f, "recipient's queue is full; retry after it drains")
            }
            Error::OutboxFull => write!(
                f,
                "too many sent messages are still waiting for their receipts; retry after some arrive"
            ),
            Error::Relay(RelayRefusal::UnknownRecipient) => {
                write!(f, "recipient is not registered")
            }
            Error::Directory(o) => write!(f, "directory refused the request: {o:?}"),
            Error::Account(o) => write!(f, "account service refused the request: {o:?}"),
            Error::Provision(o) => write!(f, "provisioning refused: {o:?}"),
            Error::Crypto(e) => write!(f, "crypto error: {e}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::SecureStore(e) => write!(f, "persisted-state authentication error: {e}"),
            Error::StateSink(e) => write!(f, "the state could not be saved: {e}"),
            Error::StoreUnavailable(e) => write!(f, "secure storage is not available: {e}"),
            Error::StateMismatch { state, client } => write!(
                f,
                "the sealed state belongs to {}/{}, not {}/{}",
                state.user, state.device, client.user, client.device
            ),
            Error::Discovery(e) => write!(f, "service discovery failed: {e}"),
            Error::UnexpectedIdentity(to) => write!(
                f,
                "the identity key published for {}/{} is not one this client accepts for it",
                to.user, to.device
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e)
    }
}

/// A convenience alias for results from this crate.
pub type Result<T> = std::result::Result<T, Error>;

fn crypto(e: impl std::fmt::Debug) -> Error {
    Error::Crypto(format!("{e:?}"))
}

/// The crypto-layer address for a routing address (device numbers are u8 at
/// the crypto layer; the relay carries them as u32).
///
/// `Address` rather than libsignal's `ProtocolAddress`: this client is written
/// against the provider seam, so it must not name either provider's types.
fn peer_address(addr: &DeviceAddr) -> Result<PeerAddress> {
    let device =
        u8::try_from(addr.device).map_err(|_| Error::InvalidArgument("device id out of range"))?;
    Ok(PeerAddress::new(&addr.user, device))
}

/// The routing address for a crypto-layer peer address (the inverse of
/// [`peer_address`]).
fn device_addr(peer: &PeerAddress) -> DeviceAddr {
    DeviceAddr::new(peer.user.clone(), u32::from(peer.device))
}

// There was a `const THIS_PROVIDER: SessionProvider` here, described as "a
// constant rather than a choice, because a client compiles
// against one provider", and it said it would become a runtime value later.
//
// That step could not have arrived while it was a constant. The provider a
// session was established under is a property of `P`, and a constant would have
// written the wrong tag into a blob held by a client running the other one:
// exactly the wrong answer, in the field whose only job is to say which
// provider's session a blob holds. It is `SessionProvider::of::<P>()` now.

/// Which implementation established the sessions in a state blob.
///
/// A session cannot be carried between them: the two derive keys under
/// different labels, so one provider's session is unreadable by the other. A
/// client restoring state has to know which it is holding before it can decide
/// whether to continue the session or drop it and establish again. That is what
/// this records.
///
/// It lives in the state envelope rather than inside a provider's own session
/// blob, because the question it answers is which blob to hand to which
/// provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[doc(hidden)]
pub enum SessionProvider {
    /// The provider used before this field existed; the default a pre-tag blob
    /// restores as.
    Legacy,
    /// open-tacenta, behind the `open-provider` feature.
    OpenTacenta,
}

impl SessionProvider {
    /// The byte this provider is written as in the state envelope.
    pub fn to_byte(self) -> u8 {
        match self {
            SessionProvider::Legacy => 0x01,
            SessionProvider::OpenTacenta => 0x02,
        }
    }

    /// Which provider `P` is.
    ///
    /// Keyed off `CryptoProvider::NAME`, which is the only thing the seam
    /// exposes about a provider's identity. An unrecognised name is a provider
    /// this envelope has no byte for, and saying so is better than picking one:
    /// a wrong tag here makes a client continue a session it cannot read.
    fn of<P: CryptoProvider>() -> SessionProvider {
        match P::NAME {
            "open-tacenta" => SessionProvider::OpenTacenta,
            other => panic!("no state-envelope tag for crypto provider {other:?}"),
        }
    }

    fn from_byte(b: u8) -> Option<SessionProvider> {
        match b {
            0x01 => Some(SessionProvider::Legacy),
            0x02 => Some(SessionProvider::OpenTacenta),
            _ => None,
        }
    }
}

/// Marks a state blob that carries a version and a provider.
///
/// A blob written before this existed begins with the high byte of a `u32`
/// identity length. An identity is a registration id and a serialized key, so
/// that length is far below 2^24 and the byte is always zero. `0xff` therefore
/// cannot be the start of an older blob, which is what makes the two
/// distinguishable without guessing.
const STATE_TAGGED: u8 = 0xff;

/// The v2 version byte: identity and sessions, no prekeys. Written until
/// 2026-08-14; still read.
const STATE_VERSION_2: u8 = 0x02;

/// The v3 version byte: identity, sessions **and the published prekey store**,
/// so a restored device can decrypt a first-contact message a new peer sent to
/// a published one-time prekey while it was offline. v2's tail-encoded sessions
/// cannot carry a section after them, so v3 length-frames the sessions and
/// appends a prekeys section.
const STATE_VERSION_3: u8 = 0x03;

/// The v4 version byte: v3 plus a trailing `u64` **persisted-state generation**,
/// the anti-rollback counter of decision 0078. Carried so a restore knows which
/// generation to present to the directory; a directory that has since witnessed
/// a higher one reports the restore as a rollback.
const STATE_VERSION_4: u8 = 0x04;

/// The v5 marker: a **sealed** state (decision 0078, anchor B). The two bytes
/// `STATE_TAGGED, STATE_VERSION_5` are followed by a `tacenta_core::persist`
/// seal whose authenticated payload is a v3 body and whose bound counter is the
/// persisted-state generation. Unlike v4 — which appends the generation as an
/// unauthenticated plaintext `u64` a file-rewriter can forge (internal audit) — the generation here lives *inside* the authenticator, so it cannot be
/// forged without the secure-storage key. This is the format the sealed
/// export/restore pair uses — the rollback-resistant one, which refuses a forged
/// state and, via the per-send `SecureStore` counter, any state older than the
/// latest send (closing the rollback gap against a file-rewriter given a rollback-resistant
/// store, 0078); v4 remains for the unsealed path, which makes no rollback claim.
const STATE_VERSION_5: u8 = 0x05;

/// The v6 marker: v5 with **the address the state was sealed for** under
/// the authenticator, ahead of the body: `lp(user) || device (u32 BE) ||
/// v3 body || counter`. A restore for another user or device is refused
/// before that identity is registered under the wrong address, where
/// trust-on-first-use would have made it permanent (boundary review). Written by every sealed export; v5 is still read, unbound.
const STATE_VERSION_6: u8 = 0x06;

/// The v7 version byte: v4 plus **the relay range of the last batch handed
/// over**, two `u64`s after the generation (decision 0152). A ciphertext the
/// relay hands over again from inside that range is a duplicate of one this
/// state already decrypted; any other that will not decrypt is reported.
const STATE_VERSION_7: u8 = 0x07;

/// The v8 marker: v6 with the same range under the authenticator, between the
/// body and the counter: `lp(user) || device || v3 body || from || to ||
/// counter`. Written by every sealed export; v5 and v6 are still read.
const STATE_VERSION_8: u8 = 0x08;

/// The v9 marker: v8 with everything but the counter **encrypted** as well as
/// authenticated: the seal is over `iv || aead(lp(user) || device || v3 body
/// || inbox || len || from || to) || counter`, under [`state_keys`]. A copy
/// of the file alone then holds no key, no contact and no message: reading
/// it needs the secure store's wrapping key (the keychain or keystore), as
/// altering it already did. Written by every sealed export; v5, v6 and v8
/// are still read.
const STATE_VERSION_9: u8 = 0x09;

/// The marker of a **pending identity**: a device identity sealed before it
/// is bound at the server, so a sign-in whose first full save fails can be
/// retried under the same key, which the server's trust on first use would
/// otherwise refuse. `STATE_TAGGED, STATE_PENDING_IDENTITY`, then a seal over
/// `lp(username) || device (u32 BE) || lp(identity) || counter`. It names the
/// username and device it was made for, like v6, so it is never bound under
/// another; it holds no sessions or prekeys. Replaced by the full state as
/// soon as the device is bound. Outside the version sequence on purpose.
/// Still read; no longer written.
const STATE_PENDING_IDENTITY: u8 = 0x40;

/// The marker of an **encrypted** pending identity: as
/// [`STATE_PENDING_IDENTITY`], but the identity's `lp` is encrypted under
/// [`state_keys`] (`iv || aead(identity)`), so a copy of the file alone does
/// not hold the private key. Written by every new sign-in.
const STATE_PENDING_IDENTITY_ENCRYPTED: u8 = 0x41;

/// Whether `state` is a pending identity rather than a full state.
pub(crate) fn is_pending_identity(state: &[u8]) -> bool {
    state.starts_with(&[STATE_TAGGED, STATE_PENDING_IDENTITY])
        || state.starts_with(&[STATE_TAGGED, STATE_PENDING_IDENTITY_ENCRYPTED])
}

/// Seal `identity`, for `username` on `device`, as a pending identity.
pub(crate) fn seal_pending_identity(
    store: &dyn SecureStore,
    username: &str,
    device: u32,
    identity: &[u8],
) -> Result<Vec<u8>> {
    let key = zeroize::Zeroizing::new(store.wrap_key().map_err(store_err)?);
    let counter = store.rollback_counter().map_err(store_err)?;
    let mut payload = zeroize::Zeroizing::new(Vec::new());
    put_lp(&mut payload, username.as_bytes());
    payload.extend_from_slice(&device.to_be_bytes());
    put_lp(
        &mut payload,
        &encrypt_under(&state_keys(&key), PENDING_AD, identity),
    );
    payload.extend_from_slice(&counter.to_be_bytes());
    let mut out = vec![STATE_TAGGED, STATE_PENDING_IDENTITY_ENCRYPTED];
    out.extend_from_slice(&seal(&key, 0, &payload));
    Ok(out)
}

/// Open a pending identity sealed for `username` on `device`. Refused if it
/// was altered, made for another user or device, or is older than the
/// store's counter: once the device has sent or received, a pending identity
/// is stale, and a copy of it put back is caught here.
pub(crate) fn open_pending_identity(
    store: &dyn SecureStore,
    state: &[u8],
    username: &str,
    device: u32,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let (encrypted, sealed) = match state {
        [STATE_TAGGED, STATE_PENDING_IDENTITY, sealed @ ..] => (false, sealed),
        [STATE_TAGGED, STATE_PENDING_IDENTITY_ENCRYPTED, sealed @ ..] => (true, sealed),
        _ => return Err(Error::SecureStore("not a pending identity".into())),
    };
    let key = zeroize::Zeroizing::new(store.wrap_key().map_err(store_err)?);
    let opened = unseal(&key, sealed).map_err(|_| {
        Error::SecureStore("pending identity does not open: altered, or the key is wrong".into())
    })?;
    let bad = || Error::SecureStore("pending identity is malformed".into());
    let (user, rest) = take_lp(&opened.payload).ok_or_else(bad)?;
    let (dev, rest) = rest.split_at_checked(4).ok_or_else(bad)?;
    let (identity, rest) = take_lp(rest).ok_or_else(bad)?;
    let counter: [u8; 8] = rest.try_into().map_err(|_| bad())?;
    let made_for = DeviceAddr::new(
        String::from_utf8_lossy(user).into_owned(),
        u32::from_be_bytes(dev.try_into().expect("4 bytes")),
    );
    if made_for.user != username || made_for.device != device {
        return Err(Error::StateMismatch {
            state: made_for,
            client: DeviceAddr::new(username, device),
        });
    }
    if u64::from_be_bytes(counter) < store.rollback_counter().map_err(store_err)? {
        return Err(Error::SecureStore(
            "pending identity is older than this device's latest state".into(),
        ));
    }
    if encrypted {
        decrypt_under(&state_keys(&key), PENDING_AD, identity).ok_or_else(bad)
    } else {
        Ok(zeroize::Zeroizing::new(identity.to_vec()))
    }
}

/// The parts of an [`export_state`](Client::export_state) blob. `prekeys` is
/// `None` for a v2 or legacy blob that never carried them; `Some` (possibly
/// empty) for v3 and v4. `generation` is 0 for anything before v4.
struct SplitState<'a> {
    provider: SessionProvider,
    identity: &'a [u8],
    sessions: &'a [u8],
    prekeys: Option<&'a [u8]>,
    generation: u64,
    /// The relay range of the last batch handed over (v7 and v8), or `None`
    /// for a blob written before it was recorded.
    handed: Option<(u64, u64)>,
    /// The batch handed over but not confirmed (v7 and v8; decision 0153):
    /// handed over again by the restored client.
    inbox: Vec<Received>,
    /// The outbox and the record of what was decrypted (decision 0156).
    delivery: delivery::Delivery,
}

/// A big-endian `u32` length prefix, then the block.
fn put_lp(out: &mut Vec<u8>, block: &[u8]) {
    out.extend_from_slice(&(block.len() as u32).to_be_bytes());
    out.extend_from_slice(block);
}

/// Read a `u32`-length-prefixed block, returning it and the rest. `None` on any
/// truncation — this runs over untrusted bytes and must not panic.
fn take_lp(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = b.split_at_checked(4)?;
    let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
    rest.split_at_checked(len)
}

/// Split an [`export_state`](Client::export_state) blob into its parts.
///
/// Three shapes are accepted, and accepting the older two is the point — a new
/// client must restore a state an older one wrote. A legacy blob (no tag)
/// restores as [`SessionProvider::Legacy`], which is what it is: nothing else
/// could have written one. A v3 blob written by a newer client cannot be read
/// here only if this *is* the newer client; an *older* client meeting a v3 blob
/// fails closed with "unknown state blob version" rather than restoring it
/// wrong.
///
/// Panic-free over arbitrary bytes: every field is bounds-checked, never
/// indexed.
fn split_state(state: &[u8]) -> Result<SplitState<'_>> {
    let trunc = || Error::Protocol("state blob truncated");
    match state.split_first() {
        Some((&STATE_TAGGED, rest)) => {
            let (&version, rest) = rest.split_first().ok_or_else(trunc)?;
            let (&tag, rest) = rest.split_first().ok_or_else(trunc)?;
            let provider = SessionProvider::from_byte(tag)
                .ok_or(Error::Protocol("unknown session provider"))?;
            match version {
                STATE_VERSION_2 => {
                    let (identity, sessions) = take_lp(rest).ok_or_else(trunc)?;
                    Ok(SplitState {
                        provider,
                        identity,
                        sessions,
                        prekeys: None,
                        generation: 0,
                        handed: None,
                        inbox: Vec::new(),
                        delivery: Default::default(),
                    })
                }
                STATE_VERSION_3 => {
                    let (identity, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (sessions, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (prekeys, rest) = take_lp(rest).ok_or_else(trunc)?;
                    if !rest.is_empty() {
                        return Err(Error::Protocol("state blob has trailing bytes"));
                    }
                    Ok(SplitState {
                        provider,
                        identity,
                        sessions,
                        prekeys: Some(prekeys),
                        generation: 0,
                        handed: None,
                        inbox: Vec::new(),
                        delivery: Default::default(),
                    })
                }
                STATE_VERSION_4 => {
                    let (identity, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (sessions, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (prekeys, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (gen_bytes, rest) = rest.split_at_checked(8).ok_or_else(trunc)?;
                    if !rest.is_empty() {
                        return Err(Error::Protocol("state blob has trailing bytes"));
                    }
                    Ok(SplitState {
                        provider,
                        identity,
                        sessions,
                        prekeys: Some(prekeys),
                        generation: u64::from_be_bytes(gen_bytes.try_into().expect("8 bytes")),
                        handed: None,
                        inbox: Vec::new(),
                        delivery: Default::default(),
                    })
                }
                STATE_VERSION_7 => {
                    let (identity, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (sessions, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (prekeys, rest) = take_lp(rest).ok_or_else(trunc)?;
                    let (tail, rest) = rest.split_at_checked(24).ok_or_else(trunc)?;
                    let (inbox, rest) = take_lp(rest).ok_or_else(trunc)?;
                    if !rest.is_empty() {
                        return Err(Error::Protocol("state blob has trailing bytes"));
                    }
                    let (inbox, delivery) =
                        decode_inbox(inbox).ok_or(Error::Protocol("state blob inbox malformed"))?;
                    let word =
                        |i: usize| u64::from_be_bytes(tail[i..i + 8].try_into().expect("8 bytes"));
                    Ok(SplitState {
                        provider,
                        identity,
                        sessions,
                        prekeys: Some(prekeys),
                        generation: word(0),
                        handed: Some((word(8), word(16))),
                        inbox,
                        delivery,
                    })
                }
                _ => Err(Error::Protocol("unknown state blob version")),
            }
        }
        // No tag: a pre-provider blob. Identity length-prefixed, sessions the
        // tail, no prekeys.
        _ => {
            let (identity, sessions) = take_lp(state).ok_or_else(trunc)?;
            Ok(SplitState {
                provider: SessionProvider::Legacy,
                identity,
                sessions,
                prekeys: None,
                generation: 0,
                handed: None,
                inbox: Vec::new(),
                delivery: Default::default(),
            })
        }
    }
}

/// Restore a split blob's prekey store into `party` **before it publishes its
/// bundle**.
///
/// The ordering is the whole point, and it is why this is a free function
/// called at the restore sites rather than a method run after connect.
/// `publish_bundle` reuses an existing store rather than minting a fresh one, so
/// importing first means the client republishes the *restored* bundle: the
/// directory and the party agree on one prekey set, the message a new peer
/// queued against it still decrypts, and a first contact made *after* the
/// restore uses that same republished set. Importing after connect would leave
/// the party holding old prekeys while the directory advertised new ones —
/// fixing the queued message by breaking the next one.
///
/// A no-op unless the blob carried a non-empty prekeys section written by this
/// same provider; a cross-provider or v2 blob simply re-establishes on first
/// send, as it did before.
fn restore_prekeys_into<P: CryptoProvider>(party: &mut P, split: &SplitState<'_>) -> Result<()> {
    if split.provider != SessionProvider::of::<P>() {
        return Ok(());
    }
    if let Some(prekeys) = split.prekeys.filter(|p| !p.is_empty()) {
        party.import_prekeys(prekeys).map_err(crypto)?;
    }
    Ok(())
}

/// Verify and open a sealed state blob (decision 0078, anchor B), returning the
/// unsealed v3-shaped body and its **authenticated** generation.
///
/// **A refused authenticator is the rollback forgery being caught, not a soft
/// error.** The attacker the rollback finding is about rewrites the state file to present old
/// sessions under a high generation; without the secure-storage key they cannot
/// produce a matching authenticator, so `unseal` refuses and the restore fails
/// closed rather than resuming the rolled-back state. That is the whole point of
/// sealing, and it is why the sealed restore paths surface this as an error
/// instead of falling back to the unsealed parse.
///
/// Returns the v3 body, the authenticated `state_generation`, and whether the
/// store's rollback counter reports this state as **stale** — a value the store
/// has already moved past, i.e. a same-generation rollback the directory witness
/// cannot see. The caller discards sessions on a stale verdict, exactly as it
/// does on a directory `RolledBack`.
/// A sealed state, opened: the v3 body, its authenticated generation,
/// whether the store's counter reports it stale, and the address it was
/// sealed for (`None` for a v5 blob, written before the address was bound).
struct Opened {
    body: zeroize::Zeroizing<Vec<u8>>,
    generation: u64,
    stale: bool,
    bound: Option<DeviceAddr>,
    /// The relay range of the last batch handed over (v8 only).
    handed: Option<(u64, u64)>,
    /// The batch handed over but not confirmed (v8 only).
    inbox: Vec<Received>,
    /// The outbox and the record of what was decrypted (v8 only).
    delivery: delivery::Delivery,
}

impl Opened {
    /// Refuse a state sealed for another address. Exact.
    fn expect_address(&self, client: &DeviceAddr) -> Result<()> {
        match &self.bound {
            Some(state) if state != client => Err(Error::StateMismatch {
                state: state.clone(),
                client: client.clone(),
            }),
            _ => Ok(()),
        }
    }

    /// The same check before a sign-in, when only the username and device
    /// are known and the tenant prefix is not: the bound user must be that
    /// username, bare or under a tenant. The exact check follows sign-in.
    fn expect_user(&self, identifier: &str, device: u32) -> Result<()> {
        match &self.bound {
            Some(state)
                if state.device != device
                    || !(state.user == identifier
                        || state.user.ends_with(&format!("/{identifier}"))) =>
            {
                Err(Error::StateMismatch {
                    state: state.clone(),
                    client: DeviceAddr::new(identifier, device),
                })
            }
            _ => Ok(()),
        }
    }
}

fn open_sealed(store: &dyn SecureStore, state: &[u8]) -> Result<Opened> {
    let rest = match state.split_first() {
        Some((&STATE_TAGGED, rest)) => rest,
        _ => return Err(Error::SecureStore("not a sealed state blob".into())),
    };
    let (&version, sealed) = rest
        .split_first()
        .ok_or(Error::Protocol("state blob truncated"))?;
    if !matches!(
        version,
        STATE_VERSION_5 | STATE_VERSION_6 | STATE_VERSION_8 | STATE_VERSION_9
    ) {
        return Err(Error::SecureStore("not a sealed state blob".into()));
    }
    let key = zeroize::Zeroizing::new(store.wrap_key().map_err(store_err)?);
    let opened = unseal(&key, sealed).map_err(|e| match e {
        SealError::BadAuthenticator => Error::SecureStore(
            "state authenticator does not match: the file was altered or the key is wrong".into(),
        ),
        SealError::TooShort => Error::SecureStore("sealed state is truncated".into()),
        SealError::UnknownVersion => Error::SecureStore("sealed state envelope version".into()),
    })?;
    // The sealed body is `v3 body || rollback counter (8 bytes)`; both are under
    // the authenticator, so the counter cannot be edited without breaking it.
    let split_at = opened
        .payload
        .len()
        .checked_sub(8)
        .ok_or(Error::SecureStore(
            "sealed state missing its rollback counter".into(),
        ))?;
    let (body, counter_bytes) = opened.payload.split_at(split_at);
    let counter = u64::from_be_bytes(counter_bytes.try_into().expect("8 bytes"));
    // v9 encrypts the rest; once decrypted it reads as v8.
    let decrypted;
    let mut body = if version == STATE_VERSION_9 {
        decrypted = decrypt_under(&state_keys(&key), STATE_AD, body)
            .ok_or_else(|| Error::SecureStore("sealed state does not decrypt".into()))?;
        &decrypted[..]
    } else {
        body
    };
    // v8 carries, before the counter and under the same authenticator, the
    // batch handed over but not confirmed, its length, and the relay range of
    // the last batch handed over.
    let (handed, inbox, delivery) = if matches!(version, STATE_VERSION_8 | STATE_VERSION_9) {
        let short = || Error::SecureStore("sealed state missing its handed-over range".into());
        let at = body.len().checked_sub(20).ok_or_else(short)?;
        let (rest, tail) = body.split_at(at);
        let len = u32::from_be_bytes(tail[..4].try_into().expect("4 bytes")) as usize;
        let range = (
            u64::from_be_bytes(tail[4..12].try_into().expect("8 bytes")),
            u64::from_be_bytes(tail[12..].try_into().expect("8 bytes")),
        );
        let at = rest.len().checked_sub(len).ok_or_else(short)?;
        let (rest, inbox) = rest.split_at(at);
        body = rest;
        let (inbox, delivery) = decrypt_inbox(&key, inbox)
            .and_then(|plain| decode_inbox(&plain))
            .ok_or_else(|| Error::SecureStore("sealed state inbox does not open".into()))?;
        (Some(range), inbox, delivery)
    } else {
        (None, Vec::new(), delivery::Delivery::default())
    };
    // v6, v8 and v9 lead with the address the state was sealed for.
    let bound = if matches!(version, STATE_VERSION_6 | STATE_VERSION_8 | STATE_VERSION_9) {
        let truncated = || Error::SecureStore("sealed state missing its address".into());
        let (len, rest) = body.split_at_checked(4).ok_or_else(truncated)?;
        let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
        let (user, rest) = rest.split_at_checked(len).ok_or_else(truncated)?;
        let (device, rest) = rest.split_at_checked(4).ok_or_else(truncated)?;
        let user = std::str::from_utf8(user)
            .map_err(|_| truncated())?
            .to_owned();
        body = rest;
        Some(DeviceAddr::new(
            user,
            u32::from_be_bytes(device.try_into().expect("4 bytes")),
        ))
    } else {
        None
    };
    let mut highest = store.rollback_counter().map_err(store_err)?;
    // Older than the newest state this device sealed: a same-generation rollback.
    // Equal is fresh — restoring the latest sealed state is ordinary recovery.
    let stale = counter < highest;
    // Ahead of the store: sealed after a receive whose bump had not been made
    // when the process ended. Raise the store to it, so this state does not
    // stay fresh after the next send. A gap of more than one comes only from
    // a store reset underneath; it is raised too, within a bound.
    let mut steps = 0;
    while highest < counter && steps < MAX_RAISE {
        highest = store.bump_rollback_counter().map_err(store_err)?;
        steps += 1;
    }
    Ok(Opened {
        body: zeroize::Zeroizing::new(body.to_vec()),
        generation: opened.generation,
        stale,
        bound,
        handed,
        inbox,
        delivery,
    })
}

/// The most bumps a sealed restore makes to bring the store up to the state.
const MAX_RAISE: u32 = 64;

/// Which constructor family built a client: it decides how a client
/// republishes its prekeys after a later rollback verdict (decision 0078, 3b
/// rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    /// `connect*`: the client registers its own bundle with the directory.
    Directory,
    /// `sign_in*`: the bundle is provisioned through an account session.
    Account,
}

/// What witnessing a generation reported (decisions 0078 and 0163).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Witnessed {
    /// At or ahead of the directory's highest record for this device.
    Fresh,
    /// Proved older: the directory showed this device's own record for
    /// `generation`, which is above the generation presented. Only a copy of
    /// this device can have signed it.
    Older { generation: u64 },
    /// The directory said "older" without a record that proves it. Not older:
    /// nothing changes, and the claim is only counted.
    Unproven(DirResponse),
    /// No verdict: the device is not registered, the possession check failed,
    /// or (`None`) the directory does not know the request.
    NoVerdict(Option<DirResponse>),
}

impl Witnessed {
    /// The generation a proved older verdict showed.
    fn older(&self) -> Option<u64> {
        match self {
            Witnessed::Older { generation } => Some(*generation),
            _ => None,
        }
    }
}

/// Witness `generation` for `me` with this device's signed record of it
/// (decision 0163).
///
/// Sends `WitnessRecord`, which must be the first request on `directory`'s
/// connection. An `Older` answer counts only if its record verifies under
/// this device's own identity key, for `me`, at a generation above the one
/// presented; any other "older" answer is [`Witnessed::Unproven`]. A directory
/// that predates the request closes the connection without a response: that
/// is no verdict, never "older", and `directory` is dialed again so the caller
/// can go on using it. Any other failure is an error.
async fn witness_generation<P: CryptoProvider>(
    party: &P,
    me: &DeviceAddr,
    generation: u64,
    directory: &mut DirConnection,
    dialer: &Dialer,
    addr: SocketAddr,
) -> Result<Witnessed> {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let record = party.sign_generation_record(&me.user, me.device, generation, &mut rng);
    let sign = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
    match directory.witness_record(me, generation, record, sign).await {
        Ok(DirResponse::Fresh) => Ok(Witnessed::Fresh),
        Ok(DirResponse::Older {
            generation: shown,
            record,
        }) if proves_older(party, me, generation, shown, &record) => {
            Ok(Witnessed::Older { generation: shown })
        }
        Ok(other @ (DirResponse::Unregistered | DirResponse::PossessionFailed)) => {
            Ok(Witnessed::NoVerdict(Some(other)))
        }
        Ok(other) => Ok(Witnessed::Unproven(other)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            *directory = dialer.directory(addr).await?;
            Ok(Witnessed::NoVerdict(None))
        }
        Err(e) => Err(e.into()),
    }
}

/// Whether `record` proves that a copy of this device reached `shown`, a
/// generation above the `presented` one (decision 0163): it must verify
/// under this device's own identity key, over the generation record for this
/// exact address.
fn proves_older<P: CryptoProvider>(
    party: &P,
    me: &DeviceAddr,
    presented: u64,
    shown: u64,
    record: &[u8],
) -> bool {
    shown > presented
        && P::verify_challenge(
            &party.identity_key(),
            &tacenta_core::crypto::generation_record(&me.user, me.device, shown),
            record,
        )
}

/// Where a client dials its services — retained so the connections can be
/// re-established after a drop without asking the caller to reconfigure.
/// (`Endpoints` without qualification is the SDK's public type, in `tenant`.)
struct Dialed {
    directory: SocketAddr,
    relay: SocketAddr,
    dialer: Dialer,
}

/// The client this build establishes sessions with.
///
/// **This alias is where the product's provider choice lives.** `Client` on its
/// own defaults to the same
/// thing, but Rust does not apply a default type parameter when inferring an
/// associated function call, so `Client::connect(..)` cannot tell which
/// provider it is for. Callers write `DefaultClient::connect(..)` instead.
///
/// Naming it here rather than making callers write the provider at every call
/// site is what makes the provider choice one edit rather than a sweep: a
/// caller says "the default", not which provider it is.
///
/// **It said `Client<Party>` until that day, and that was the bug the flip
/// found.** Naming the concrete provider here rather than
/// `crypto::DefaultProvider` meant the client kept signing as libsignal after
/// the server had moved to verifying as open-tacenta, and every provisioning
/// attempt failed its possession check. Two halves of one deployment have to
/// move together, which `CryptoProvider::verify_challenge` says in its own
/// documentation; the seam was there and this alias was routing around it.
#[doc(hidden)]
pub type DefaultClient = Engine<DefaultProvider>;

/// A connected client: an identity, a directory connection, an
/// authenticated relay connection, and the peers it has open sessions with.
///
/// Generic over the crypto provider, defaulting to open-tacenta's provider so that every
/// existing caller keeps working by writing `Client` and nothing else.
///
/// **The default is the point, and so is the parameter.** Before this the
/// client held libsignal's concrete `Party`, so a feature flag swapped the
/// whole binary and the two providers could not both be live. The migration
/// assumes otherwise: flipping the default for new sessions while
/// existing ones continue, and draining them, both need two providers running
/// at once. That was not possible and nothing said so.
#[doc(hidden)]
pub struct Engine<P: CryptoProvider = DefaultProvider> {
    party: P,
    directory: DirConnection,
    relay: Connection,
    /// Pinged by every relay connection this client makes (across
    /// reconnects) on a push and when the connection ends; what
    /// [`mail`](Client::mail) hands out.
    mail: Arc<tokio::sync::Notify>,
    me: DeviceAddr,
    sessions: HashSet<DeviceAddr>,
    endpoints: Dialed,
    /// Which implementation established this client's sessions. Recorded so a
    /// restored blob says what it holds rather than leaving a caller to assume.
    session_provider: SessionProvider,
    /// This client's persisted-state generation, the *coarse* anti-rollback
    /// counter of decision 0078. Advances on a session-affecting event (a new
    /// session), travels in the exported blob, and is presented to the directory
    /// by [`checkpoint`](Client::checkpoint). Not every message moves it — that
    /// is decision 2's trade.
    state_generation: u64,
    /// The secure-storage store, once [`attach_secure_store`](Client::attach_secure_store)
    /// (or a sealed restore) has provided it. When present, **rollback protection
    /// is on**: every send and every ratchet-advancing receive commits a
    /// monotonic counter to it (a receive's with the next poll or send,
    /// decision 0151) (the fine-grained freshness marker that closes the
    /// per-send window the external review left open), and a sealed export binds that counter's
    /// current value. When absent, the client behaves as before — no per-send
    /// commits, and only the unsealed / coarse paths are available.
    secure_store: Option<Arc<dyn SecureStore + Send + Sync>>,
    /// What the constructor found; see [`RestoreOutcome`].
    restore: RestoreOutcome,
    /// The highest rollback counter this client has seen from its store,
    /// so a bump that does not advance past it (a store that was reset or
    /// replaced under the client) is refused rather than trusted. Zero
    /// until a store is attached.
    counter_seen: std::sync::atomic::AtomicU64,
    /// Which constructor family built this client (decision 0078, 3b).
    origin: Origin,
    /// The prekey store changed and its bundle is not registered yet: a later
    /// rollback verdict dropped the prekeys, or a poll rotated the last-resort
    /// key (decision 0160). Retried on reconnect, send, drain and checkpoint.
    republish_pending: bool,
    /// A later rollback verdict on an account client: the application must
    /// save its state and sign in again; until then send and drain refuse
    /// (after `drain` has returned anything already held in `undelivered`).
    sign_in_required: bool,
    /// How many times the directory said this device's state was older
    /// without a record that proves it (decision 0163). Such a claim changes
    /// nothing; this count is the only trace of it, for diagnostics. In
    /// memory only.
    unproven_older: u32,
    /// The directory lacked `LookupAs`; plain `Lookup` is used until the
    /// directory answers one with `Unauthorized`, which only one that knows
    /// `LookupAs` does.
    legacy_lookup: bool,
    /// The outbox, the record of what was decrypted, and the receipts owed
    /// (decision 0156). Saved with the inbox.
    delivery: delivery::Delivery,
    /// Senders reported unreadable and not read since (decision 0156): a
    /// further message from one, or a receipt, or a resend, is not reported
    /// again until one of theirs decrypts. In memory only.
    unreadable_from: HashSet<DeviceAddr>,
    /// The host saves the state itself (the WebAssembly head, whose saves
    /// are promises): the poll leaves receipts to
    /// [`send_receipts_saving`](Self::send_receipts_saving), so that each is
    /// saved before it goes out like any other send.
    host_saves: bool,
    /// The acknowledgement owed for the last batch handed to the caller:
    /// sent at the start of the next poll, not before the batch is returned,
    /// so the relay keeps the ciphertexts until the caller has had the chance
    /// to save. A caller that dies first is restored from its last saved
    /// state, whose ratchet is still before them, and is handed them again.
    /// Held in memory only: a client that never polls again leaves them on
    /// the relay, which is the point.
    ack_due: Option<u64>,
    /// A receive advanced the ratchet and the secure-storage counter has not
    /// been bumped for it yet: it is bumped with the next poll or send, and a
    /// sealed export taken meanwhile binds the value it will reach. Bumping at
    /// once would make the state saved before the receive look rolled back,
    /// and a caller that died before saving would then lose the batch to the
    /// discarded sessions (decision 0078, as amended for deferred
    /// acknowledgement).
    receive_advance_due: bool,
    /// The relay range `[from, to)` of the last batch handed to the caller,
    /// saved in the state (decision 0152). A ciphertext from inside it that
    /// will not decrypt is a redelivered duplicate; any other is reported in
    /// `undecryptable`. Empty (0, 0) when nothing is known, so every failure
    /// is reported.
    handed: (u64, u64),
    /// The batch last handed to the caller, until the caller asks again (its
    /// statement that the batch is stored). Saved in the state, so a client
    /// restored from a state saved meanwhile hands it over again (decision
    /// 0153).
    unconfirmed: Vec<Received>,
    /// Where the app saves the state, if it gave one (decision 0153).
    state_sink: Option<Arc<dyn StateSink>>,
    /// A batch was handed over since the last save: the next poll saves
    /// through the sink before it acknowledges the batch.
    save_due: bool,
    /// Messages that arrived and could not be decrypted, not yet taken by the
    /// caller with [`undecryptable`](Client::undecryptable). In memory only.
    undecryptable: Vec<Undecryptable>,
    /// Messages this client has decrypted but not yet handed to the caller.
    /// Decrypting consumes the message key, so a ciphertext the relay
    /// redelivers after a failed acknowledgement can never decrypt again: the
    /// plaintext from the first decrypt is the only copy. It is held here,
    /// across a failed acknowledgement and the reconnect that follows, until a
    /// poll returns it. Held in memory only: it does not survive the process.
    undelivered: Vec<Received>,
}

impl<P: CryptoProvider> Engine<P> {
    /// Generate a fresh identity, publish it to the directory, and
    /// authenticate to the relay — leaving a client ready to send and
    /// receive. This is first-run enrolment: the identity is new every call,
    /// so re-running it for an address that is already bound to a different
    /// key is refused by trust-on-first-use. To keep an identity across
    /// restarts, save [`export_identity`](Client::export_identity) and
    /// reconnect with [`connect_with_identity`](Client::connect_with_identity).
    pub async fn connect(config: &Config) -> Result<Self> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let party = P::generate(&config.user, config.device, &mut rng).map_err(crypto)?;
        Self::connect_with_party(config, party, &Dialer::tcp(None)).await
    }

    /// Like [`connect`](Client::connect), but over TLS to a server presenting
    /// `server_name` (e.g. the hosted `tacenta.com`). `tls` decides which
    /// certificate to trust — [`ClientTls::web_pki`] for a public CA.
    pub async fn connect_tls(config: &Config, server_name: &str, tls: &ClientTls) -> Result<Self> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let party = P::generate(&config.user, config.device, &mut rng).map_err(crypto)?;
        Self::connect_with_party(config, party, &Dialer::tcp(Some((server_name, tls)))).await
    }

    /// Reconnect under a previously saved identity (from
    /// [`export_identity`](Client::export_identity)): the client presents the
    /// same identity key, so the directory refreshes the existing binding
    /// rather than rejecting a new key for the address, and peers keep the
    /// same identity key for it. The session and prekey store starts empty —
    /// prekeys are re-published and peer sessions re-establish on next use.
    pub async fn connect_with_identity(config: &Config, identity: &[u8]) -> Result<Self> {
        let party = P::from_identity(&config.user, config.device, identity).map_err(crypto)?;
        Self::connect_with_party(config, party, &Dialer::tcp(None)).await
    }

    /// Reconnect under a full saved state (from
    /// [`export_state`](Client::export_state)): the same identity *and* the
    /// live ratchet sessions, so open conversations resume mid-ratchet — a
    /// message a peer sent while this device was down still decrypts. The
    /// stronger sibling of
    /// [`connect_with_identity`](Client::connect_with_identity), which keeps
    /// only the identity and re-establishes sessions from scratch.
    pub async fn connect_with_state(config: &Config, state: &[u8]) -> Result<Self> {
        let split = split_state(state)?;
        let mut party =
            P::from_identity(&config.user, config.device, split.identity).map_err(crypto)?;
        restore_prekeys_into(&mut party, &split)?;
        let mut client = Self::connect_with_party(config, party, &Dialer::tcp(None)).await?;
        client
            .restore_sessions(split.provider, split.sessions)
            .await?;
        client.restore = RestoreOutcome::Resumed;
        client.state_generation = split.generation;
        client.handed = split.handed.unwrap_or_default();
        client.undelivered = split.inbox.clone();
        client.delivery = split.delivery.clone();
        // Anchor A (0078) is deliberately NOT auto-invoked here. Its detection
        // is defeatable by a file-rewriter, so this unsealed default path
        // makes no rollback claim and adds no exposure; `checkpoint` is public
        // for a deployment that opts into detection-only. The real control is
        // anchor B (an authenticated generation plus a per-send `SecureStore`
        // counter) — built, and living on the *sealed* path
        // (`connect_with_state_sealed` and siblings), not here.
        Ok(client)
    }

    /// Like [`connect_with_state`](Client::connect_with_state), but over TLS to
    /// a server presenting `server_name`.
    pub async fn connect_with_state_tls(
        config: &Config,
        server_name: &str,
        tls: &ClientTls,
        state: &[u8],
    ) -> Result<Self> {
        let split = split_state(state)?;
        let mut party =
            P::from_identity(&config.user, config.device, split.identity).map_err(crypto)?;
        restore_prekeys_into(&mut party, &split)?;
        let mut client =
            Self::connect_with_party(config, party, &Dialer::tcp(Some((server_name, tls)))).await?;
        client
            .restore_sessions(split.provider, split.sessions)
            .await?;
        client.restore = RestoreOutcome::Resumed;
        client.state_generation = split.generation;
        client.handed = split.handed.unwrap_or_default();
        client.undelivered = split.inbox.clone();
        client.delivery = split.delivery.clone();
        // Anchor A (0078) is deliberately NOT auto-invoked here. Its detection
        // is defeatable by a file-rewriter, so this unsealed default path
        // makes no rollback claim and adds no exposure; `checkpoint` is public
        // for a deployment that opts into detection-only. The real control is
        // anchor B (an authenticated generation plus a per-send `SecureStore`
        // counter) — built, and living on the *sealed* path
        // (`connect_with_state_sealed` and siblings), not here.
        Ok(client)
    }

    /// Reconnect under a **sealed** full state (from
    /// [`export_state_sealed`](Client::export_state_sealed)) — decision 0078's
    /// anchor B, the rollback-resistant restore path. Attaches `store` (per-send
    /// commits resume), refuses a forged state, and catches a state older than
    /// the latest send via the counter — closing the rollback gap against a file-rewriter
    /// given a rollback-resistant store.
    ///
    /// Two things happen that the unsealed
    /// [`connect_with_state`](Client::connect_with_state) does not do. First,
    /// the state's authenticator is verified under a key from `store`; a state a
    /// file-rewriter forged (old sessions, high generation) has no matching
    /// authenticator and is **refused** here rather than resumed, which is the
    /// forged-generation gap closed. Second, because the generation that survives that check
    /// is authenticated, presenting it to the directory is a real freshness
    /// control: a genuine *older* sealed state — a legitimate backup restore,
    /// or an untouched old file — authenticates but is caught as older.
    ///
    /// **Order (decision 0078, 3b).** The counter verdict and the directory's
    /// witness are both reached before anything is registered or deposited. A
    /// state found older keeps its identity and nothing else: its sessions and
    /// its prekey store are not taken, a new store is published and the
    /// directory's one-time pool is replaced, and the outcome is
    /// [`RestoreOutcome::SessionsDiscarded`] — save a new state then. A
    /// directory that cannot be reached fails the restore; it was needed to
    /// connect anyway. If the directory gives no verdict (the device is not
    /// registered there, or the possession check fails), the restored store
    /// is published and the witness runs again afterwards, as a later
    /// verdict.
    ///
    /// **The directory must prove "older" (decision 0163).** It counts only
    /// with this device's own signed record of a higher generation; an older
    /// verdict without one changes nothing, and a directory that does not
    /// know the signed witness gives no verdict.
    ///
    /// This form dials without TLS, so the directory's answer is not
    /// authenticated on the way: it can be hidden, so a copy of this device
    /// goes unseen. A forged "older" is ignored like any other without a
    /// record. Only the counter verdict is local; use
    /// [`connect_with_state_sealed_tls`](Client::connect_with_state_sealed_tls)
    /// where the network is not trusted.
    pub async fn connect_with_state_sealed(
        config: &Config,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
    ) -> Result<Self> {
        Self::restore_sealed(config, state, store, &Dialer::tcp(None)).await
    }

    /// Like [`connect_with_state_sealed`](Client::connect_with_state_sealed),
    /// but over TLS to a server presenting `server_name`.
    pub async fn connect_with_state_sealed_tls(
        config: &Config,
        server_name: &str,
        tls: &ClientTls,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
    ) -> Result<Self> {
        Self::restore_sealed(config, state, store, &Dialer::tcp(Some((server_name, tls)))).await
    }

    /// The sealed connect-path restore, in decision 0078 3b's order: open the
    /// seal (counter verdict), dial the directory and witness first (directory
    /// verdict), and only then publish.
    async fn restore_sealed(
        config: &Config,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
        dialer: &Dialer,
    ) -> Result<Self> {
        let opened = open_sealed(&*store, state)?;
        let me = DeviceAddr::new(config.user.clone(), u32::from(config.device));
        opened.expect_address(&me)?;
        let mut split = split_state(&opened.body)?;
        split.handed = opened.handed;
        split.inbox = opened.inbox.clone();
        split.delivery = opened.delivery.clone();
        let mut party =
            P::from_identity(&config.user, config.device, split.identity).map_err(crypto)?;
        let mut directory = dialer.directory(config.directory).await?;
        let verdict = witness_generation(
            &party,
            &me,
            opened.generation,
            &mut directory,
            dialer,
            config.directory,
        )
        .await?;
        let older = opened.stale || verdict.older().is_some();
        if !older {
            restore_prekeys_into(&mut party, &split)?;
        }
        // Not older: the restored store is used as before. Older: the
        // party holds no store, so this publishes a new one and replaces the
        // directory's pool with it.
        let mut client = Self::connect_on(config, party, dialer, directory).await?;
        client
            .adopt_restore(older, &verdict, opened.generation, &split)
            .await?;
        // Hold the store for the restored client's life: per-send commits are on
        // from here, so a future rollback is caught at send granularity.
        client.attach_secure_store(store)?;
        if matches!(verdict, Witnessed::NoVerdict(Some(_))) {
            // No verdict before registering: witness again now. An older
            // answer here is handled as a later one (`checkpoint`).
            let _ = client.checkpoint().await;
        }
        Ok(client)
    }

    /// Finish a restore once the verdicts are in: resume the sessions of a
    /// state that is not older, or record the outcome and adopt a generation
    /// past the record the directory showed for one that is.
    async fn adopt_restore(
        &mut self,
        older: bool,
        verdict: &Witnessed,
        generation: u64,
        split: &SplitState<'_>,
    ) -> Result<()> {
        self.handed = split.handed.unwrap_or_default();
        self.undelivered = split.inbox.clone();
        self.delivery = split.delivery.clone();
        if matches!(verdict, Witnessed::Unproven(_)) {
            self.unproven_older += 1;
        }
        if older {
            self.restore = RestoreOutcome::SessionsDiscarded;
            // Past the generation the record showed, so that this copy and
            // the one that signed it are told apart from here on (0163).
            self.state_generation = verdict
                .older()
                .map_or(generation, |shown| shown.saturating_add(1).max(generation));
        } else {
            self.restore_sessions(split.provider, split.sessions)
                .await?;
            self.restore = RestoreOutcome::Resumed;
            self.state_generation = generation;
        }
        Ok(())
    }

    /// Restore serialized sessions into the party's store and rebuild this
    /// client's record of who it has an open session with.
    ///
    /// Sessions established under a different provider are dropped rather than
    /// restored. The two providers derive keys under different labels, so such
    /// a session cannot be carried across, and anything that appeared to would
    /// be a bug worth more than the convenience. The conversation re-establishes
    /// on the next send, which is what a peer reinstalling already does.
    async fn restore_sessions(&mut self, provider: SessionProvider, sessions: &[u8]) -> Result<()> {
        if provider != SessionProvider::of::<P>() {
            return Ok(());
        }
        let restored = self.party.import_sessions(sessions).await.map_err(crypto)?;
        for peer in &restored {
            self.sessions.insert(device_addr(peer));
        }
        Ok(())
    }

    /// Offer the directory a batch of one-time bundles, best-effort.
    ///
    /// See the call site for why a failure here is not a connection failure.
    ///
    /// Returns whether the pool now holds this batch (`true` also when the
    /// provider has no one-time prekeys to offer).
    async fn deposit_prekeys(
        party: &mut P,
        directory: &mut DirConnection,
        me: &DeviceAddr,
    ) -> bool {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let Ok(batch) = party.publish_one_time_batch(&mut rng).await else {
            return false;
        };
        if batch.is_empty() {
            return true;
        }
        let identity = party.identity_key();
        matches!(
            directory
                .deposit_prekeys(me, identity, batch, |ch| {
                    party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
                })
                .await,
            Ok(DirResponse::Deposited(_))
        )
    }

    /// Publish `party`'s bundle to the directory and authenticate it to the
    /// relay. Shared by [`connect`](Client::connect) (fresh identity) and
    /// [`connect_with_identity`](Client::connect_with_identity) (saved one).
    async fn connect_with_party(config: &Config, party: P, dialer: &Dialer) -> Result<Self> {
        let directory = dialer.directory(config.directory).await?;
        Self::connect_on(config, party, dialer, directory).await
    }

    /// [`connect_with_party`](Client::connect_with_party) on a directory
    /// connection the caller already dialed (a sealed restore witnesses on it
    /// first).
    async fn connect_on(
        config: &Config,
        mut party: P,
        dialer: &Dialer,
        mut directory: DirConnection,
    ) -> Result<Self> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let me = DeviceAddr::new(config.user.clone(), u32::from(config.device));

        // Publish identity + prekey bundle to the directory.
        let bundle_bytes = party.publish_bundle(&mut rng).await.map_err(crypto)?;
        let identity = party.identity_key();
        let outcome = directory
            .register(&me, identity, bundle_bytes, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        if !matches!(outcome, DirResponse::Registered | DirResponse::Refreshed) {
            return Err(Error::Directory(outcome));
        }

        // Stock the one-time bundle pool the directory dispenses from
        // (decision 0074). A deposit replaces the pool, and registering a new
        // bundle empties it (decision 0165), so this has to follow the
        // registration rather than precede it.
        //
        // **Not fatal if it fails, and that is a deliberate asymmetry.**
        // Without a pool the directory serves the multi-use bundle to
        // everyone, which is sound -- the signed prekey and the KEM
        // last-resort key are multi-use by design -- and costs only the extra
        // forward secrecy a one-time key would have added. Refusing to
        // connect over it would trade a working session for a stronger one
        // that is not available, which is the wrong way round. A provider
        // with no one-time prekeys returns an empty batch and skips the round
        // trip entirely.
        //
        // The batch holds only keys never offered before (decision 0161), so
        // the store has new keys to save whether or not the deposit landed.
        let _ = Self::deposit_prekeys(&mut party, &mut directory, &me).await;

        // Authenticate to the relay; it verifies against the directory.
        let sign = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
        let mail = Arc::new(tokio::sync::Notify::new());
        let relay = dialer.relay(config.relay, &me, sign, mail.clone()).await?;

        Ok(Self {
            party,
            directory,
            relay,
            mail,
            me,
            sessions: HashSet::new(),
            session_provider: SessionProvider::of::<P>(),
            state_generation: 0,
            secure_store: None,
            restore: RestoreOutcome::Fresh,
            counter_seen: std::sync::atomic::AtomicU64::new(0),
            undelivered: Vec::new(),
            endpoints: Dialed {
                directory: config.directory,
                relay: config.relay,
                dialer: dialer.clone(),
            },
            origin: Origin::Directory,
            republish_pending: false,
            sign_in_required: false,
            unproven_older: 0,
            legacy_lookup: false,
            delivery: delivery::Delivery::default(),
            unreadable_from: HashSet::new(),
            host_saves: false,
            ack_due: None,
            receive_advance_due: false,
            handed: (0, 0),
            undecryptable: Vec::new(),
            unconfirmed: Vec::new(),
            state_sink: None,
            save_due: true,
        })
    }

    /// This client's own address.
    pub fn address(&self) -> &DeviceAddr {
        &self.me
    }

    /// Serialize this client's identity secret so it can be persisted and
    /// reused across restarts via
    /// [`connect_with_identity`](Client::connect_with_identity). The bytes
    /// carry a private key — store them as a secret, at rest as carefully as
    /// any other key material.
    pub fn export_identity(&self) -> Vec<u8> {
        self.party.export_identity()
    }

    /// Serialize this client's full resumable state — its identity, its live
    /// ratchet sessions with every peer it has an open conversation with, **and
    /// its published prekey store** — so a process restart resumes conversations
    /// mid-ratchet instead of re-establishing them, and can still decrypt a
    /// *first-contact* message a new peer sent while this device was down.
    /// Re-establishing loses any message a peer sent while this device was down;
    /// persisting the sessions keeps live conversations decryptable, and
    /// persisting the prekeys keeps first contact decryptable — a message a new
    /// peer sent to a published one-time prekey is encrypted to that prekey, and
    /// its private half lives only in the prekey store. Restore with
    /// [`connect_with_state`](Client::connect_with_state) or
    /// [`sign_in_with_state`](Client::sign_in_with_state).
    ///
    /// The bytes carry the identity private key, session secrets and prekey
    /// private halves — store them as a secret, encrypted at rest. Supersedes
    /// [`export_identity`](Client::export_identity), which keeps only the
    /// identity.
    ///
    /// Messages decrypted but not yet returned by [`receive`](Client::receive)
    /// or [`drain`](Client::drain) (held after a failed or cancelled poll) are
    /// not in the blob, and the ratchet it records is already past them: a
    /// state saved then, and restored after the process exits, cannot recover
    /// them. Save after a call that returned the messages and they were stored;
    /// the relay keeps a batch until the call after that (decision 0151).
    pub async fn export_state(&self) -> Result<Vec<u8>> {
        self.export_plain(false).await
    }

    /// The unsealed state; `unconfirmed` says whether its inbox carries the
    /// batch handed over and not yet confirmed (a sink's save) or not (the
    /// app's own export, which says it has stored what it was handed).
    async fn export_plain(&self, unconfirmed: bool) -> Result<Vec<u8>> {
        // A v3-shaped body, then the generation appended as a plaintext `u64`.
        // That plaintext tail is precisely what a file-rewriter forges,
        // which is why this path makes no rollback claim; `export_state_sealed`
        // binds the same generation inside an authenticator instead.
        let mut out = self.export_body_v3().await?;
        out[1] = STATE_VERSION_7;
        out.extend_from_slice(&self.state_generation.to_be_bytes());
        out.extend_from_slice(&self.handed.0.to_be_bytes());
        out.extend_from_slice(&self.handed.1.to_be_bytes());
        put_lp(&mut out, &self.inbox(unconfirmed));
        Ok(out)
    }

    /// Build the v3-shaped state body — `STATE_TAGGED, STATE_VERSION_3,
    /// provider`, then length-prefixed identity, sessions and prekeys.
    ///
    /// Shared by [`export_state`](Client::export_state) (which overwrites the
    /// version byte to v4 and appends a plaintext generation) and
    /// [`export_state_sealed`](Client::export_state_sealed) (which seals this
    /// body under a secure-storage key). Keeping one builder means the two paths
    /// cannot drift in what they carry.
    async fn export_body_v3(&self) -> Result<Vec<u8>> {
        let peers: Vec<PeerAddress> = self
            .sessions
            .iter()
            .filter_map(|addr| peer_address(addr).ok())
            .collect();
        let identity = self.party.export_identity();
        let sessions = self.party.export_sessions(&peers).await.map_err(crypto)?;
        // Empty when `publish_bundle` was never called; the section is still
        // written so the format is uniform, and an empty one is skipped on
        // restore.
        let prekeys = self.party.export_prekeys().unwrap_or_default();
        let mut out = vec![
            STATE_TAGGED,
            STATE_VERSION_3,
            self.session_provider.to_byte(),
        ];
        put_lp(&mut out, &identity);
        put_lp(&mut out, &sessions);
        put_lp(&mut out, &prekeys);
        Ok(out)
    }

    /// Export a **sealed** full state — decision 0078's anchor B, the
    /// rollback-resistant path: against an attacker who can rewrite the state
    /// file it refuses a forged generation and, via the per-send store counter,
    /// any state older than the latest send — closing the rollback gap against a
    /// file-rewriter given a rollback-resistant store.
    ///
    /// The bytes carry the same identity, sessions and prekeys as
    /// [`export_state`](Client::export_state), but the persisted-state
    /// generation is bound *inside* an authenticator keyed by the attached
    /// [`SecureStore`] rather than appended in plaintext, and the store's
    /// **rollback counter** is bound alongside it. An attacker who rewrites the
    /// file cannot forge either without the secure-storage key. Restore with
    /// [`connect_with_state_sealed`](Client::connect_with_state_sealed) or
    /// [`sign_in_with_state_sealed`](Client::sign_in_with_state_sealed).
    ///
    /// **Requires a store attached** ([`attach_secure_store`](Client::attach_secure_store),
    /// or a sealed restore, which attaches it). The counter it binds is the
    /// *current* value — send and receive advance it, so it already reflects this
    /// state's ratchet position; export does not bump it. That is what makes a
    /// restore of a state older than the latest send caught, not just an older
    /// *export* (the per-send window the external review flagged).
    ///
    /// The seal authenticates but does **not** encrypt: the bytes carry secrets
    /// and must be stored encrypted at rest. What the seal adds is freshness — the
    /// property the rollback finding is about — not confidentiality.
    ///
    /// **Save it after every send and every receive, and keep only the latest.**
    /// A restore of a state saved before the last send is detected as older
    /// (the counter has moved), and then the restored sessions and prekeys are
    /// both replaced (decision 0078, 3b): a first contact a new peer had sent
    /// against the old prekeys does not open, and that peer has to start
    /// again.
    ///
    /// Messages decrypted but not yet returned by [`receive`](Client::receive)
    /// or [`drain`](Client::drain) (held after a failed or cancelled poll) are
    /// not in the blob, and the ratchet it records is already past them: a
    /// state saved then, and restored after the process exits, cannot recover
    /// them. Save after a call that returned the messages and they were stored;
    /// the relay keeps a batch until the call after that (decision 0151).
    pub async fn export_state_sealed(&self) -> Result<Vec<u8>> {
        self.export_sealed(false).await
    }

    /// The sealed state; `unconfirmed` as for `export_plain`.
    async fn export_sealed(&self, unconfirmed: bool) -> Result<Vec<u8>> {
        let store = self.secure_store.as_ref().ok_or_else(|| {
            Error::SecureStore(
                "no secure store attached; call attach_secure_store before exporting sealed state"
                    .into(),
            )
        })?;
        let key = zeroize::Zeroizing::new(store.wrap_key().map_err(store_err)?);
        // Bind the counter's *current* value — send/receive advanced it, so it
        // already reflects this state's ratchet position. Reading, not bumping,
        // is what closes the per-send window: a restore of any state older than
        // the latest send presents a counter below the store's high-water mark.
        // A receive's advance not yet bumped is bound as if it were: the state
        // is already past that receive, and the bump follows with the next poll
        // or send (`receive_advance_due`).
        let counter =
            store.rollback_counter().map_err(store_err)? + u64::from(self.receive_advance_due);
        let mut inner = zeroize::Zeroizing::new(Vec::new());
        put_lp(&mut inner, self.me.user.as_bytes());
        inner.extend_from_slice(&self.me.device.to_be_bytes());
        inner.extend_from_slice(&zeroize::Zeroizing::new(self.export_body_v3().await?));
        let inbox = encrypt_inbox(&key, &zeroize::Zeroizing::new(self.inbox(unconfirmed)));
        inner.extend_from_slice(&inbox);
        inner.extend_from_slice(&(inbox.len() as u32).to_be_bytes());
        inner.extend_from_slice(&self.handed.0.to_be_bytes());
        inner.extend_from_slice(&self.handed.1.to_be_bytes());
        // All of it is encrypted, not only authenticated; the counter stays
        // outside the encryption, under the authenticator.
        let mut payload = encrypt_under(&state_keys(&key), STATE_AD, &inner);
        payload.extend_from_slice(&counter.to_be_bytes());
        let sealed = seal(&key, self.state_generation, &payload);
        let mut out = Vec::with_capacity(2 + sealed.len());
        out.push(STATE_TAGGED);
        out.push(STATE_VERSION_9);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Present this client's persisted-state generation to the directory
    /// (decision 0078), and act on a rollback.
    ///
    /// The client sends its signed record of the generation (decision 0163).
    /// The directory keeps the highest record and answers `Fresh`, or shows
    /// the higher record it holds. Only a record that verifies under this
    /// device's own identity key, for its own address and a higher generation,
    /// counts as a rollback, and `checkpoint` then returns `RolledBack`. An
    /// older verdict without such a record changes nothing and returns an
    /// `Error::Protocol`; so does a directory that does not know the signed
    /// witness. On a rollback (decision 3b, rule 3) the client discards
    /// every session, including those opened since the restore, then drops
    /// its prekey store, then adopts the generation after the record's, and
    /// then republishes: a client from `connect*` registers a new bundle and
    /// one-time pool (if registering or depositing fails, the prekeys stay
    /// dropped and the republish is retried on `send` and `drain`, and on
    /// `reconnect` and the next `checkpoint`, which return its error); a
    /// client from `sign_in*` must be signed in again from a newly saved
    /// state, and refuses `send`, `drain` and
    /// `receive` with `Error::Directory(DirResponse::RolledBack)` until then.
    /// Messages decrypted before the verdict stay delivered.
    ///
    /// **Opt-in on the unsealed paths, and detection-only there.** The
    /// generation an unsealed state presents is unauthenticated in the state
    /// file and a file-rewriter forges it, so calling it
    /// defends only against a legitimate backup restore or a naive whole-file
    /// replay, and it exposes the anchor-poisoning DoS. The sealed
    /// restores witness by themselves. Each call dials a new directory
    /// connection and keeps it. Returns the verdict; a network error is
    /// surfaced, the rollback is not an error.
    pub async fn checkpoint(&mut self) -> Result<DirResponse> {
        let mut directory = self
            .endpoints
            .dialer
            .directory(self.endpoints.directory)
            .await?;
        let verdict = witness_generation(
            &self.party,
            &self.me,
            self.state_generation,
            &mut directory,
            &self.endpoints.dialer,
            self.endpoints.directory,
        )
        .await?;
        self.directory = directory;
        match verdict {
            Witnessed::Fresh => {
                // A pending republish is retried; its failure is reported.
                self.republish().await?;
                Ok(DirResponse::Fresh)
            }
            Witnessed::Older { generation } => {
                self.recover_after_rollback(generation.saturating_add(1))
                    .await;
                Ok(DirResponse::RolledBack)
            }
            Witnessed::Unproven(_) => {
                self.unproven_older += 1;
                Err(Error::Protocol(
                    "an older verdict without a valid record was ignored",
                ))
            }
            Witnessed::NoVerdict(Some(response)) => Ok(response),
            Witnessed::NoVerdict(None) => Err(Error::Protocol(
                "the directory does not witness signed generations",
            )),
        }
    }

    /// How many times the directory said this device's state was older
    /// without a record that proves it (decision 0163). Such a claim changes
    /// nothing, and this count is all that is kept of it: for diagnostics and
    /// tests, not for the user.
    #[doc(hidden)]
    pub fn unproven_older_verdicts(&self) -> u32 {
        self.unproven_older
    }

    /// Decision 0078, 3b rule 3, in its order: sessions, then prekeys, then
    /// the generation, then republishing. The removal comes before any
    /// network step, so a failure after it leaves the prekeys dropped.
    async fn recover_after_rollback(&mut self, highest: u64) {
        self.discard_sessions();
        self.party.discard_prekeys();
        self.state_generation = self.state_generation.max(highest);
        match self.origin {
            Origin::Directory => {
                self.republish_pending = true;
                let _ = self.republish().await;
            }
            // The directory refuses to register an account handle outside
            // provisioning, and that stays; a new sign-in provisions.
            Origin::Account => self.sign_in_required = true,
        }
    }

    /// Register a bundle from the new prekey store, which empties the
    /// directory's pool, then deposit one-time bundles from that store. A
    /// no-op unless a later rollback verdict or a last-resort rotation left
    /// this pending.
    async fn republish(&mut self) -> Result<()> {
        if !self.republish_pending {
            return Ok(());
        }
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let bundle = self.party.publish_bundle(&mut rng).await.map_err(crypto)?;
        let identity = self.party.identity_key();
        let party = &self.party;
        let outcome = self
            .directory
            .register(&self.me, identity, bundle, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        if !matches!(outcome, DirResponse::Registered | DirResponse::Refreshed) {
            return Err(Error::Directory(outcome));
        }
        // Until the pool holds a batch from the new store the multi-use bundle
        // is served; a failed deposit keeps this pending, and the retry
        // registers again and deposits again (which replaces the pool). The
        // retry offers new keys only (decision 0161): the directory may have
        // applied the failed deposit and handed some of it out.
        let deposited = Self::deposit_prekeys(&mut self.party, &mut self.directory, &self.me).await;
        self.save_due = true;
        if !deposited {
            return Err(Error::Protocol("the one-time prekeys were not deposited"));
        }
        self.republish_pending = false;
        Ok(())
    }

    /// Refuse traffic on an account client that must sign in again
    /// (decision 0078, 3b rule 3).
    fn ensure_signed_in(&self) -> Result<()> {
        if self.sign_in_required {
            return Err(Error::Directory(DirResponse::RolledBack));
        }
        Ok(())
    }

    /// Discard every session while keeping the identity — decision 0078's
    /// decision 3. Taken on every detected rollback; a later verdict also
    /// drops the prekey store (`recover_after_rollback`).
    fn discard_sessions(&mut self) {
        self.party.clear_sessions();
        self.sessions.clear();
        self.restore = RestoreOutcome::SessionsDiscarded;
    }

    /// What the constructor found: whether restored sessions are in use or
    /// were discarded as a rollback. Read it after any sign-in or connect;
    /// a rollback the directory catches later (`checkpoint`) moves it too.
    pub fn restore_outcome(&self) -> RestoreOutcome {
        self.restore
    }

    /// Turn on **per-send rollback protection** (decision 0078, closing the external review's
    /// per-send window): hold `store` for the client's life so every send and
    /// every ratchet-advancing receive commits the freshness counter to it (a
    /// receive's with the next poll or send, decision 0151), and a sealed
    /// export binds that counter's current value.
    ///
    /// Call this once, before sending, on a freshly [`connect`](Client::connect)ed
    /// or [`sign_in`](Client::sign_in)ed client; a sealed restore
    /// ([`connect_with_state_sealed`](Client::connect_with_state_sealed)) attaches
    /// the store itself. Attaching the same store the platform holds for
    /// [`export_state_sealed`](Client::export_state_sealed) is what makes the
    /// counter monotone across restarts.
    ///
    /// One store per client: a second attach is refused as
    /// [`Error::InvalidArgument`], since re-rooting the counter mid-life
    /// would let a state older than the last send pass. The store's
    /// current counter is read on attach and every later bump must exceed
    /// it, so a store reset underneath the client fails the next send.
    pub fn attach_secure_store(&mut self, store: Arc<dyn SecureStore + Send + Sync>) -> Result<()> {
        if self.secure_store.is_some() {
            return Err(Error::InvalidArgument(
                "a secure store is already attached; a client takes one store for its life",
            ));
        }
        let seen = store.rollback_counter().map_err(store_err)?;
        self.counter_seen
            .store(seen, std::sync::atomic::Ordering::SeqCst);
        self.secure_store = Some(store);
        Ok(())
    }

    /// Commit one ratchet advance to the secure-storage counter, if a store is
    /// attached. Called on every send and every ratchet-advancing receive: it is
    /// the fine-grained freshness marker that closes the per-send window a
    /// per-export counter left open.
    ///
    /// **On send, a secure-storage error fails the operation, deliberately.**
    /// If the advance cannot be recorded, a later restore could not tell that
    /// the ratchet had moved, so the safe choice is to refuse the send rather
    /// than proceed with an un-recorded advance.
    ///
    /// **On receive, the error is ignored.** The receive's commit is made with
    /// the next poll or send (decision 0151), after the messages were handed
    /// over, so refusing could not return them; it is best-effort. An
    /// un-recorded receive leaves a receive-side replay window after a restore,
    /// as does the wait for the next poll or send itself. A client that cannot tolerate
    /// the send-side dependency should not attach a store (and gets no rollback
    /// claim).
    /// Bump the counter for a receive's advance still owed, best-effort as
    /// every receive commit is: the messages were already handed over.
    fn settle_receive_advance(&mut self) {
        if std::mem::take(&mut self.receive_advance_due) {
            let _ = self.commit_ratchet_advance();
        }
    }

    fn commit_ratchet_advance(&self) -> Result<()> {
        if let Some(store) = &self.secure_store {
            let advanced = store.bump_rollback_counter().map_err(store_err)?;
            let seen = self.counter_seen.load(std::sync::atomic::Ordering::SeqCst);
            // Monotone or nothing: a counter that did not move past what
            // this client has seen is a store reset or replaced under it,
            // and a send recorded against it would be unprotected.
            if advanced <= seen {
                return Err(Error::SecureStore(format!(
                    "the secure store's rollback counter did not advance ({advanced} after {seen})"
                )));
            }
            self.counter_seen
                .store(advanced, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// Whether this client currently holds an open session with `peer` — a
    /// conversation it can resume without a fresh handshake. Goes to `false`
    /// for every peer after a rollback [`checkpoint`](Client::checkpoint)
    /// discards the sessions.
    pub fn has_open_session(&self, peer: &DeviceAddr) -> bool {
        self.sessions.contains(peer)
    }

    /// Re-establish the directory and relay connections, re-authenticating
    /// with this client's identity. Sessions live in memory and survive, so
    /// conversations continue where they left off. [`send`](Client::send) and
    /// [`receive`](Client::receive) call this themselves (with bounded
    /// backoff) when they find the connection gone; it is public for a caller
    /// that wants to reconnect eagerly.
    ///
    /// After a later rollback verdict whose republish did not complete
    /// (decision 0078, 3b rule 3), this also retries the republish, and its
    /// failure is this call's error; the connections are re-established
    /// either way.
    pub async fn reconnect(&mut self) -> Result<()> {
        self.redial().await?;
        self.republish().await
    }

    /// Re-establish both connections, nothing else.
    async fn redial(&mut self) -> Result<()> {
        let dialer = &self.endpoints.dialer;
        let directory = dialer.directory(self.endpoints.directory).await?;
        let party = &self.party;
        let sign = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
        let relay = dialer
            .relay(self.endpoints.relay, &self.me, sign, self.mail.clone())
            .await?;
        self.directory = directory;
        self.relay = relay;
        Ok(())
    }

    /// [`reconnect`](Client::reconnect) with bounded patience: an immediate
    /// attempt, then 1s/2s/4s/8s backoff — enough to ride out a server
    /// restart, bounded so a dead server surfaces as an error, not a hang.
    /// Traffic waits on the connections only; a pending republish is retried
    /// after them, best-effort (`reconnect` and `checkpoint` report it).
    async fn reconnect_with_patience(&mut self) -> Result<()> {
        let outcome = self.redial_with_patience().await;
        if outcome.is_ok() {
            let _ = self.republish().await;
        }
        outcome
    }

    async fn redial_with_patience(&mut self) -> Result<()> {
        let mut delay = std::time::Duration::from_secs(1);
        let mut outcome = self.redial().await;
        for _ in 0..4 {
            if outcome.is_ok() {
                break;
            }
            // Half to one-and-a-half times the step: a fleet cut off by one
            // restart does not come back in lockstep.
            let jitter: u8 = rand::Rng::random(&mut rand::rngs::OsRng.unwrap_err());
            sleep(delay.mul_f64(0.5 + f64::from(jitter) / 255.0)).await;
            delay *= 2;
            outcome = self.redial().await;
        }
        outcome
    }

    /// Look `to` up as this client, so a tenant's directory answers it
    /// (`LookupAs`, within this client's tenant only). A directory that
    /// predates `LookupAs` closes the connection: the client dials again and
    /// uses plain `Lookup`, and goes back to `LookupAs` once a `Lookup` is
    /// answered `Unauthorized`, which only a newer directory does. So an end
    /// of stream from the network, mistaken for an older directory, costs one
    /// extra round trip and never a contact reported missing.
    async fn lookup_peer(&mut self, to: &DeviceAddr) -> Result<DirResponse> {
        for _ in 0..2 {
            if !self.legacy_lookup {
                let party = &self.party;
                let sign =
                    |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
                match self.directory.lookup_as(to, &self.me, sign).await {
                    Ok(response) => return Ok(response),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        self.legacy_lookup = true;
                        let dialer = &self.endpoints.dialer;
                        self.directory = dialer.directory(self.endpoints.directory).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            match self.directory.lookup(to).await? {
                DirResponse::Unauthorized => self.legacy_lookup = false,
                other => return Ok(other),
            }
        }
        Err(Error::Protocol("the directory refused both lookups"))
    }

    /// Send the receipts owed, each peer's ids in one framed receipt, saved
    /// like any send before it goes out. A refusal drops it: the sender
    /// resends, and the receipt is owed again.
    async fn send_receipts(&mut self) -> Result<()> {
        let sink = self.state_sink.clone();
        self.send_receipts_with(sink.map(|sink| {
            move |state: Vec<u8>| {
                let sink = sink.clone();
                async move { sink.save(&state).map_err(Error::StateSink) }
            }
        }))
        .await
    }

    /// Leave receipts to [`send_receipts_saving`](Self::send_receipts_saving):
    /// for a host that saves the state itself.
    #[doc(hidden)]
    pub fn host_saves(&mut self) {
        self.host_saves = true;
    }

    /// Send the receipts owed, each after `save` has the state past it: the
    /// host's half of [`host_saves`](Self::host_saves). Call it where the
    /// poll would, at the start of the next receive.
    #[doc(hidden)]
    pub async fn send_receipts_saving<F, Fut>(&mut self, save: F) -> Result<()>
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.send_receipts_with(Some(save)).await
    }

    async fn send_receipts_with<F, Fut>(&mut self, save: Option<F>) -> Result<()>
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        for (to, ids) in self.delivery.take_receipts() {
            let receipt = delivery::receipt(&ids);
            let once = save.as_ref().map(|save| move |state: Vec<u8>| save(state));
            match self.send_inner(&to, &receipt, false, once).await {
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(Error::StateSink(e)) => return Err(Error::StateSink(e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Resend what is due from the outbox: the same ciphertext, so the
    /// ratchet does not advance and the relay stores a copy still waiting
    /// once (decision 0155). One the relay refuses outright is dropped.
    async fn resend_due(&mut self) -> Result<()> {
        for (to, ciphertext) in self.delivery.due() {
            let request = encode_request(&Request::Send {
                to: to.clone(),
                envelope: Envelope {
                    kind: Kind::Dm,
                    payload: ciphertext.clone(),
                },
            });
            let answer = decode_response(&self.relay.request(&request).await?);
            if matches!(
                answer,
                Some(Response::TooLarge | Response::UnknownRecipient)
            ) {
                self.delivery
                    .outbox
                    .retain(|p| !(p.to == to && p.ciphertext == ciphertext));
            }
        }
        Ok(())
    }

    /// Messages sent and not yet confirmed. Each is resent with later polls,
    /// and kept in the saved state until its receipt arrives.
    pub fn unconfirmed_sends(&self) -> usize {
        self.delivery.unconfirmed()
    }

    /// Fetch and decode `to`'s published prekey bundle from the directory.
    /// A peer's published bundle, as bytes.
    ///
    /// Bytes rather than a decoded bundle: the seam takes a serialized bundle,
    /// so decoding it here would mean naming a provider's type to hand it
    /// straight back. Whether the bytes are a bundle at all is the provider's
    /// question, and it answers it in `establish_session`.
    async fn fetch_bundle(&mut self, to: &DeviceAddr) -> Result<Vec<u8>> {
        match self.lookup_peer(to).await? {
            DirResponse::Found { bundle, .. } => Ok(bundle),
            // Too many lookups (decision 0160): transient, and not a statement
            // that the recipient is unknown.
            DirResponse::RateLimited => Err(Error::Directory(DirResponse::RateLimited)),
            _ => Err(Error::Relay(RelayRefusal::UnknownRecipient)),
        }
    }

    /// Encrypt and send `message` to `to`, opening a session (via a
    /// directory lookup of the recipient's bundle) on first contact.
    ///
    /// If the connection is found dead, a bounded reconnect runs and the
    /// same ciphertext is retried once — the retry re-sends, it does not
    /// re-encrypt, so the ratchet advances exactly once per call. In the
    /// rare case where the first attempt landed before the connection
    /// died, the duplicate is dropped by the recipient (a replayed
    /// ciphertext cannot decrypt twice).
    ///
    /// The message carries an id inside the encryption and is kept until
    /// the recipient's receipt arrives (decision 0156): resent with later
    /// polls, and after a restore. A network failure after it is kept
    /// returns `Ok`, since it will be resent; do not send it again.
    /// [`unconfirmed_sends`](Client::unconfirmed_sends) counts what waits.
    pub async fn send(&mut self, to: &DeviceAddr, message: &[u8]) -> Result<String> {
        let sink = self.state_sink.clone();
        let sent = self
            .send_inner(
                to,
                message,
                true,
                sink.map(|sink| {
                    move |state: Vec<u8>| async move { sink.save(&state).map_err(Error::StateSink) }
                }),
            )
            .await;
        self.wake_receive();
        sent.map(|id| id.map(|id| id_hex(&id)).unwrap_or_default())
    }

    /// [`send`](Client::send), saving through `save` where a sink is called
    /// (decision 0153). For a head whose sink is asynchronous (the
    /// TypeScript head); an app sets a [`StateSink`] instead.
    #[doc(hidden)]
    pub async fn send_saving<F, Fut>(
        &mut self,
        to: &DeviceAddr,
        message: &[u8],
        save: F,
    ) -> Result<String>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let sent = self.send_inner(to, message, true, Some(save)).await;
        self.wake_receive();
        sent.map(|id| id.map(|id| id_hex(&id)).unwrap_or_default())
    }

    /// Ping [`mail`](Client::mail) after an app's send. A receive already
    /// waiting decided before the send whether a message awaits its receipt,
    /// and so whether to wake on the resend timer; without this ping it
    /// would wait for other traffic before resending a message whose receipt
    /// was lost (decision 0156). Not after a receipt, which `drain` sends
    /// and which leaves nothing to resend.
    fn wake_receive(&self) {
        self.mail.notify_one();
    }

    /// `frame`: whether `message` is the app's, framed for a peer that
    /// understands it. A receipt is already framed and passes `false`.
    async fn send_inner<F, Fut>(
        &mut self,
        to: &DeviceAddr,
        message: &[u8],
        frame: bool,
        save: Option<F>,
    ) -> Result<Option<delivery::MsgId>>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        // Before any ratchet step or store commit: a message the relay would
        // refuse is the caller's mistake, and costs nothing here.
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::InvalidArgument(
                "message exceeds the relay's per-message size limit",
            ));
        }
        // Backpressure (decision 0166): a message still being resent is
        // never dropped to make room, so a full outbox refuses the send here,
        // before anything advances.
        if frame && !self.delivery.has_room(to) {
            return Err(Error::OutboxFull);
        }
        self.ensure_signed_in()?;
        let _ = self.republish().await;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let peer = peer_address(to)?;
        if !self.sessions.contains(to) {
            let peer_bundle = match self.fetch_bundle(to).await {
                Err(Error::Io(_)) => {
                    self.reconnect_with_patience().await?;
                    self.fetch_bundle(to).await?
                }
                other => other?,
            };
            self.party
                .establish_session(&peer, &peer_bundle, &mut rng)
                .await
                .map_err(|e| match P::classify(&e) {
                    Failure::UnexpectedIdentity => Error::UnexpectedIdentity(to.clone()),
                    _ => crypto(e),
                })?;
            if self.sessions.insert(to.clone()) {
                // A new session is a session-affecting event (0078, decision 2).
                self.state_generation = self.state_generation.saturating_add(1);
            }
        }
        let frame_id: Option<delivery::MsgId> = frame.then(|| {
            let mut id = [0u8; 16];
            rng.try_fill_bytes(&mut id)
                .expect("the operating system's random source");
            id
        });
        let plaintext = match &frame_id {
            Some(id) => delivery::message(id, message),
            None => message.to_vec(),
        };
        let framed = self
            .party
            .encrypt(&peer, &plaintext, &mut rng)
            .await
            .map_err(crypto)?;
        // Kept before it is saved or sent, so a save holds it and a failure
        // from here on leaves it to be resent (decision 0156).
        if let Some(id) = frame_id {
            self.delivery.keep(to.clone(), id, framed.clone());
        }
        // The sending ratchet advanced; record it in secure storage before the
        // message goes out, so a restore of any state older than this send is
        // caught (the per-send window). No-op unless a store is attached.
        // A receive's advance still owed is recorded first, so the state saved
        // after that receive is older than this send too.
        self.settle_receive_advance();
        // The app's save, when it gave a sink: the state past this message is
        // durable before the message can be seen (decision 0153). A failure
        // sends nothing, now or later: the message leaves the outbox too, so
        // no resend delivers a message whose send was reported as failed.
        if let Err(e) = self.make_send_durable(save).await {
            if let Some(id) = &frame_id {
                self.delivery.forget(to, id);
            }
            return Err(e);
        }
        let request = encode_request(&Request::Send {
            to: to.clone(),
            envelope: Envelope {
                kind: Kind::Dm,
                payload: framed,
            },
        });
        let sent = match self.relay.request(&request).await {
            Err(_) => match self.reconnect_with_patience().await {
                Ok(()) => self.relay.request(&request).await.map_err(Error::from),
                Err(e) => Err(e),
            },
            Ok(resp) => Ok(resp),
        };
        let resp = match sent {
            Ok(resp) => resp,
            // Kept in the outbox, and resent until the peer confirms it.
            Err(Error::Io(_)) if frame_id.is_some() => return Ok(frame_id),
            Err(e) => return Err(e),
        };
        let answer = decode_response(&resp);
        // Refused outright: never queued, so not kept either.
        if let Some(id) = &frame_id
            && !matches!(answer, Some(Response::Ok))
        {
            self.delivery.forget(to, id);
        }
        match answer {
            Some(Response::Ok) => Ok(frame_id),
            // Permanent: the message is over the relay's per-message size limit
            // Distinct from backpressure so a caller does not retry it.
            Some(Response::TooLarge) => Err(Error::Relay(RelayRefusal::TooLarge)),
            // Transient: the recipient's queue is at its count or byte budget.
            Some(Response::QueueFull) => Err(Error::Relay(RelayRefusal::QueueFull)),
            Some(Response::UnknownRecipient) => Err(Error::Relay(RelayRefusal::UnknownRecipient)),
            _ => Err(Error::Protocol("send was not accepted")),
        }
    }

    /// Record a send's ratchet advance in secure storage, then save through
    /// `save` if given. Either failing fails the send.
    async fn make_send_durable<F, Fut>(&mut self, save: Option<F>) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.commit_ratchet_advance()?;
        if let Some(save) = save {
            let state = self.state_for_sink().await?;
            save(state).await?;
            self.saved();
        }
        Ok(())
    }

    /// Wait for the next non-empty batch of mail, decrypting every pending
    /// message and returning each with its sender. The batch is acknowledged
    /// to the relay with the next call, not this one (decision 0151): store
    /// the messages and save the state before calling again. An app that dies
    /// first, restored from its last save, is handed the batch again.
    /// Because the relay attributes messages, this works even for a
    /// first-contact message from a peer this client has never talked to.
    ///
    /// The relay is polled *before* waiting, so everything queued while this
    /// client was offline is drained immediately — a reconnecting client
    /// gets its backlog without waiting for the next push. If the connection
    /// is found dead, a bounded reconnect (immediate, then 1s/2s/4s/8s) runs
    /// before giving up.
    ///
    /// A message that cannot be decrypted is acknowledged past rather than
    /// returned: retrying it can never succeed, and refusing to advance would
    /// wedge the queue behind one poison message forever. It is reported in
    /// [`undecryptable`](Client::undecryptable), unless it is a copy of one
    /// this state already decrypted, handed over again (decision 0152).
    ///
    /// Decrypted messages a failed or cancelled call did not return are held
    /// by the client, in memory only, and the next successful call returns
    /// them first, oldest first. Cancelling while a poll's request is being
    /// written ends the connection, and the next call reconnects; cancelling
    /// once it has been written leaves the connection in step. After a later
    /// rollback verdict on an account client, the next call returns any held
    /// messages once and the calls after it refuse until a new sign-in.
    pub async fn receive(&mut self) -> Result<Vec<Received>> {
        loop {
            let batch = self.drain().await?;
            if !batch.is_empty() {
                return Ok(batch);
            }
            // Nothing pending: wait for the server's push, then poll again.
            // The wait is on the mail signal rather than the connection, so
            // a head that holds this client behind a lock can do the same
            // wait without the lock (see [`mail`](Client::mail)); a dead
            // connection pings the signal too, and the next poll reconnects.
            self.mail.notified().await;
        }
    }

    /// Save this client's state through `sink` from now on, at the moments it
    /// must be durable (decision 0153; see [`StateSink`]). Saves once now: an
    /// error leaves the sink unset. Opt-in: without a sink, saving is the
    /// app's, as before.
    pub async fn set_state_sink(&mut self, sink: Arc<dyn StateSink>) -> Result<()> {
        let state = self.state_for_sink().await?;
        sink.save(&state).map_err(Error::StateSink)?;
        self.state_sink = Some(sink);
        self.saved();
        Ok(())
    }

    /// The bytes a sink saves: the sealed state when a secure store is
    /// attached, otherwise the plain one.
    #[doc(hidden)]
    pub async fn state_for_sink(&self) -> Result<Vec<u8>> {
        if self.secure_store.is_some() {
            self.export_sealed(true).await
        } else {
            self.export_plain(true).await
        }
    }

    /// Whether a batch was handed over since the state was last saved: a head
    /// with an asynchronous sink saves before its next `drain` and then calls
    /// [`state_saved`](Client::state_saved).
    #[doc(hidden)]
    pub fn save_due(&self) -> bool {
        self.save_due
    }

    /// The caller has asked again, so the batch last handed over is stored:
    /// drop it from the saved inbox. A head with an asynchronous sink calls
    /// this before its pre-poll save, as `drain` does for itself.
    #[doc(hidden)]
    pub fn confirm_handed(&mut self) {
        self.unconfirmed.clear();
        self.release_notices();
    }

    /// The delivered notices last handed over are had: drop them from the
    /// saved state, which is then owed a save (decision 0166).
    fn release_notices(&mut self) {
        if self.delivery.release_notices() {
            self.save_due = true;
        }
    }

    /// A head with an asynchronous sink has saved the state.
    #[doc(hidden)]
    pub fn state_saved(&mut self) {
        self.saved();
    }

    /// A save was made. A batch handed over and not yet confirmed is still
    /// in it, so the save before that batch's acknowledgement is still owed
    /// (decision 0153); only a save made after the caller asked again
    /// settles it.
    fn saved(&mut self) {
        self.save_due = !self.unconfirmed.is_empty() || self.delivery.has_handed_notices();
    }

    /// Whether a send to `to` would be kept, or refused with
    /// [`Error::OutboxFull`] (decision 0166). For a head that commits
    /// anything before it sends, so a refusal commits nothing.
    #[doc(hidden)]
    pub fn has_room_for(&self, to: &DeviceAddr) -> bool {
        self.delivery.has_room(to)
    }

    /// Take the reports of messages that arrived and could not be decrypted
    /// since the last call (decision 0152): each one's content is lost to this
    /// device. Call it after each [`receive`](Client::receive) or
    /// [`drain`](Client::drain); a report from a batch that held no message is
    /// waiting here too. Kept in memory only: reports not taken before the
    /// process ends are not given again.
    pub fn undecryptable(&mut self) -> Vec<Undecryptable> {
        std::mem::take(&mut self.undecryptable)
    }

    /// Keep at most `max` sent messages waiting, for a test of the outbox's
    /// backpressure (decision 0166) without sending thousands. Not saved.
    #[doc(hidden)]
    pub fn limit_outbox(&mut self, max: usize) {
        self.delivery.cap = Some(max);
    }

    /// The sent messages whose receipts arrived since the last call, as the
    /// recipient and the id [`send`](Client::send) returned, oldest first
    /// (decision 0166). Each is given once, and again after a restore of a
    /// state saved before the next poll, so an app that marks a message
    /// delivered by id does so idempotently.
    pub fn delivered(&mut self) -> Vec<(DeviceAddr, String)> {
        self.delivery
            .take_notices()
            .into_iter()
            .map(|(to, id)| (to, id_hex(&id)))
            .collect()
    }

    /// The signal that says mail may be waiting: pinged on every push from
    /// the relay, across reconnects, when a connection ends, and after a
    /// send (so a waiting receive decides again whether to resend). A caller
    /// that shares this client behind a lock waits on this outside the lock
    /// and then calls [`drain`](Client::drain), so another task can `send`
    /// meanwhile; [`receive`](Client::receive) is that loop for a caller
    /// holding the client itself. It is also pinged when a poll fails with
    /// decrypted messages still held, so such a caller should not treat an
    /// error from `drain` as a reason to retry at once in a loop: back off,
    /// or stop. The signal keeps one permit, so a push
    /// that lands between a poll and the wait is not missed.
    pub fn mail(&self) -> MailSignal {
        MailSignal(self.mail.clone())
    }

    /// Inbound messages as a stream, one at a time in the order the relay
    /// delivered them: [`receive`](Client::receive) flattened, for a caller
    /// that wants each message as it arrives rather than batches. The
    /// stream borrows the client while it is polled, so a task that also
    /// sends keeps the client behind a lock and does what the FFI and
    /// browser heads do: wait on [`mail`](Client::mail) outside the lock
    /// and [`drain`](Client::drain) inside it. An error is yielded once
    /// and ends the stream; calling again starts another. The stream is
    /// not `Unpin`: pin it (`std::pin::pin!`) before calling `next`.
    /// Consume the stream to completion: dropping it part-way through a batch
    /// discards the messages of that batch not yet yielded.
    pub fn inbound(&mut self) -> impl futures_util::Stream<Item = Result<Received>> + '_ {
        futures_util::stream::try_unfold(
            (self, std::collections::VecDeque::new()),
            |(client, mut buffered)| async move {
                loop {
                    if let Some(message) = buffered.pop_front() {
                        return Ok(Some((message, (client, buffered))));
                    }
                    buffered.extend(client.receive().await?);
                }
            },
        )
    }

    /// A single non-blocking poll: whatever is queued for this device right now,
    /// or an empty batch if nothing is pending. Unlike [`receive`](Self::receive)
    /// it never waits for the server's push — the caller drives the cadence.
    ///
    /// This exists for a loop that must also do something else between checks
    /// for mail (read the keyboard, redraw a UI): `receive` would park in its
    /// wait and starve that work. Cancelling `receive` on a timer is safe but
    /// wasteful: a cancel that lands while a request is being written costs a
    /// reconnect. `drain` returns promptly either way, so the caller decides
    /// when to poll again.
    pub async fn drain(&mut self) -> Result<Vec<Received>> {
        // Messages decrypted before a later rollback verdict are already
        // plaintext, and their only copy (see `undelivered`): hand them over
        // once before refusing, or signing in again would lose them.
        if self.sign_in_required && !self.undelivered.is_empty() {
            return Ok(self.hand_over());
        }
        self.ensure_signed_in()?;
        let _ = self.republish().await;
        // The batch handed over last is stored (the caller asked again): it
        // leaves the saved inbox, and the state past it is saved before the
        // poll acknowledges it (decision 0153). So do the delivered notices
        // handed over with it (decision 0166).
        self.unconfirmed.clear();
        self.release_notices();
        if self.save_due
            && let Some(sink) = self.state_sink.clone()
        {
            let state = self.state_for_sink().await?;
            sink.save(&state).map_err(Error::StateSink)?;
            self.saved();
        }
        let batch = match self.poll_batch().await {
            Ok(batch) => batch,
            Err(Error::Io(_)) => {
                self.reconnect_with_patience().await?;
                self.poll_batch().await?
            }
            Err(e) => return Err(e),
        };
        // A last-resort key this poll rotated is published now rather than
        // with the next call (decision 0160). Best-effort, like the republish
        // above: it stays pending and is retried.
        let _ = self.republish().await;
        Ok(batch)
    }

    /// One poll: acknowledge the batch the caller was last handed, fetch
    /// whatever the relay holds for this device, decrypt what decrypts, and
    /// return it, owing its acknowledgement to the next poll (decision 0151).
    /// Empty if nothing was pending (or the whole batch was poison, which is
    /// acknowledged at once).
    ///
    /// Each decrypted message is moved into `undelivered` as soon as it
    /// decrypts and returned (with anything held from an earlier failed or
    /// cancelled poll, oldest first) at the end of the poll, so a failure or
    /// cancellation part-way never drops a plaintext.
    ///
    /// On an error with messages held, the mail signal is pinged, so a caller
    /// that waits on [`mail`](Client::mail) before polling again is woken
    /// for them rather than left waiting for a push that may never come.
    async fn poll_batch(&mut self) -> Result<Vec<Received>> {
        let result = self.poll_batch_once().await;
        if result.is_err() && !self.undelivered.is_empty() {
            self.mail.notify_one();
        }
        result
    }

    async fn poll_batch_once(&mut self) -> Result<Vec<Received>> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        // The caller has had the last batch since it was returned: record its
        // advance, then release it on the relay. A refused acknowledgement (the
        // relay already applied it before a lost response, or lost its queue)
        // is dropped, not retried: the poll below redelivers whatever the relay
        // still holds, and what this state already decrypted does not decrypt
        // again.
        self.settle_receive_advance();
        self.unconfirmed.clear();
        self.release_notices();
        if let Some(up_to) = self.ack_due {
            let ack = encode_request(&Request::Ack {
                device: self.me.clone(),
                up_to,
            });
            let answer = decode_response(&self.relay.request(&ack).await?);
            if !matches!(answer, Some(Response::Acked { .. })) {
                return Err(Error::Protocol("acknowledgement was not accepted"));
            }
            self.ack_due = None;
        }
        // The batch is stored, so its receipts are owed now; and whatever
        // this client sent that is not confirmed and due goes again
        // (decision 0156).
        self.delivery.polls = self.delivery.polls.saturating_add(1);
        if !self.host_saves {
            self.send_receipts().await?;
        }
        self.resend_due().await?;
        let poll = encode_request(&Request::Poll {
            device: self.me.clone(),
        });
        let Some(Response::Delivered { from, messages }) =
            decode_response(&self.relay.request(&poll).await?)
        else {
            return Err(Error::Protocol("expected a delivery"));
        };

        // Each decrypted message goes straight into `undelivered`: decrypting
        // consumed its key, so from that moment the plaintext exists nowhere
        // else, and a cancellation at a later await must not drop it.
        // A ciphertext from inside the range last handed over is one this
        // state already decrypted, handed over again (its acknowledgement was
        // owed when the process ended, or lost): not a loss. Any other that
        // will not decrypt is reported (decision 0152).
        let (handed_from, handed_to) = self.handed;
        let mut failed = 0usize;
        let id_key = message_id_key(&zeroize::Zeroizing::new(self.party.export_identity()));
        let mut decrypted_any = false;
        for (i, message) in messages.iter().enumerate() {
            let position = from + i as u64;
            let duplicate = (handed_from..handed_to).contains(&position);
            // A copy of a ciphertext this state already decrypted (a resend
            // whose first copy arrived): dropped, not reported, and its
            // receipt owed again (decision 0156).
            let cid = message_id(&id_key, &message.from, &message.envelope.payload);
            if self.delivery.seen_before(&cid) {
                failed += 1;
                continue;
            }
            let peer = match peer_address(&message.from) {
                Ok(peer) => peer,
                Err(_) => {
                    failed += 1;
                    if !duplicate && self.unreadable_from.insert(message.from.clone()) {
                        self.undecryptable.push(Undecryptable {
                            from: message.from.clone(),
                            reason: UndecryptableReason::Other,
                        });
                    }
                    // Reported once: a resent copy is dropped (decision 0156).
                    self.delivery.saw(cid, None);
                    continue;
                }
            };
            let plaintext = match self
                .party
                .decrypt(&peer, &message.envelope.payload, &mut rng)
                .await
            {
                Ok(plaintext) => plaintext,
                Err(e) => {
                    failed += 1;
                    // Once per sender until one of theirs reads again: a
                    // receipt cannot be told from a message here, and must
                    // not count as a second loss (decision 0156).
                    if !duplicate && self.unreadable_from.insert(message.from.clone()) {
                        self.undecryptable.push(Undecryptable {
                            from: message.from.clone(),
                            reason: match P::classify(&e) {
                                Failure::NoSession => UndecryptableReason::NoSession,
                                Failure::Undecryptable => UndecryptableReason::Undecryptable,
                                _ => UndecryptableReason::Other,
                            },
                        });
                    }
                    // Reported once: the sender, never confirmed, resends the
                    // same ciphertext, and a copy is dropped (decision 0156).
                    self.delivery.saw(cid, None);
                    continue;
                }
            };
            decrypted_any = true;
            self.unreadable_from.remove(&message.from);
            if self.sessions.insert(message.from.clone()) {
                // First contact from a new peer establishes a session — a
                // session-affecting event (0078, decision 2).
                self.state_generation = self.state_generation.saturating_add(1);
            }
            let from_peer = &message.from;
            match delivery::parse(&plaintext) {
                delivery::Frame::Raw(_) => {
                    self.delivery.saw(cid.clone(), None);
                    self.undelivered.push(Received {
                        from: from_peer.clone(),
                        plaintext,
                        id: cid,
                    });
                }
                delivery::Frame::Message { id, body } => {
                    let body = body.to_vec();
                    self.delivery
                        .saw(cid.clone(), Some((from_peer.clone(), id)));
                    self.delivery.owe_receipt(from_peer.clone(), id);
                    self.undelivered.push(Received {
                        from: from_peer.clone(),
                        plaintext: body,
                        id: cid,
                    });
                }
                delivery::Frame::Receipt(ids) => {
                    self.delivery.saw(cid, None);
                    if self.delivery.confirm(from_peer, &ids) {
                        self.save_due = true;
                    }
                }
                // A type this client does not know: never shown as text.
                delivery::Frame::Unknown => {
                    self.delivery.saw(cid, None);
                }
            }
        }

        // A last-resort key near the end of its handshake budget is replaced
        // here, or first contacts would be refused once it ran out; the new
        // key goes into the next save and is published by the next republish
        // (decision 0160).
        if self.party.rotate_spent_last_resort(&mut rng) {
            self.save_due = true;
            self.republish_pending = true;
        }

        // The receiving ratchet advanced for each decrypted message. The
        // counter is bumped for it with the next poll or send, not now (see
        // `receive_advance_due`). Anything held counts, not only this poll's
        // messages: a poll cancelled after a decrypt never reached here.
        if !self.undelivered.is_empty() || decrypted_any {
            self.receive_advance_due = true;
            self.save_due = true;
        }

        if !messages.is_empty() {
            let up_to = from + messages.len() as u64;
            if failed < messages.len() {
                // Something in this batch decrypted: this range is now handed
                // over, and its ciphertexts will not decrypt again here.
                self.handed = (from, up_to);
            }
            if self.undelivered.is_empty() && !decrypted_any {
                // Nothing to hand over (the batch was ciphertexts this state had
                // already decrypted, or poison): release it now, since no
                // later poll may come to do it. A batch that decrypted (only
                // receipts, say) waits for the state past it to be saved.
                let ack = encode_request(&Request::Ack {
                    device: self.me.clone(),
                    up_to,
                });
                match decode_response(&self.relay.request(&ack).await?) {
                    Some(Response::Acked { .. }) => {}
                    _ => return Err(Error::Protocol("acknowledgement was not accepted")),
                }
            } else {
                self.ack_due = Some(up_to);
            }
        }
        Ok(self.hand_over())
    }

    /// Hand the held messages to the caller. They stay in the saved inbox
    /// until the caller asks again (decision 0153).
    fn hand_over(&mut self) -> Vec<Received> {
        let batch = std::mem::take(&mut self.undelivered);
        self.unconfirmed.extend(batch.iter().cloned());
        batch
    }

    /// The saved inbox: what decrypted and was not yet handed over, which
    /// exists nowhere else; for a sink's save, first what was handed over and
    /// not yet confirmed, since the app may not have stored it. An app's own
    /// export says it has (decision 0153).
    fn inbox(&self, unconfirmed: bool) -> Vec<u8> {
        let handed: &[Received] = if unconfirmed { &self.unconfirmed } else { &[] };
        let held: Vec<Received> = handed
            .iter()
            .chain(self.undelivered.iter())
            .cloned()
            .collect();
        let mut out = encode_inbox(&held);
        self.delivery.encode(&mut out, unconfirmed);
        out
    }

    /// Re-key this client's identity: generate a fresh identity, rotate the
    /// directory binding to it — authorized by the current key (decision
    /// record 0024) — and adopt it.
    ///
    /// Rotation invalidates existing peer sessions: the new identity has an
    /// empty store, so the next [`send`](Client::send) to each peer opens a
    /// fresh session under the new key. The SDK does not yet show peers a
    /// key change or offer key verification. The live relay connection, authenticated under
    /// the old key when the client connected, stays valid for its lifetime.
    pub async fn rotate(&mut self) -> Result<()> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let device =
            u8::try_from(self.me.device).map_err(|_| Error::Protocol("device id out of range"))?;
        let mut next = P::generate(&self.me.user, device, &mut rng).map_err(crypto)?;
        let new_bundle = next.publish_bundle(&mut rng).await.map_err(crypto)?;
        let new_identity = next.identity_key();

        // Possession is proved by the new key; the change is authorized by
        // the currently bound key. Disjoint borrows: the directory (mut), the
        // address, and the current key are separate fields of `self`.
        let current = &self.party;
        let outcome = self
            .directory
            .rotate(
                &self.me,
                new_identity,
                new_bundle,
                |ch| next.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err()),
                |stmt| current.sign_challenge(stmt, &mut rand::rngs::OsRng.unwrap_err()),
            )
            .await?;
        if outcome != DirResponse::Rotated {
            return Err(Error::Directory(outcome));
        }
        self.party = next;
        self.sessions.clear();
        // The new identity is bound now: save it (decision 0153). If the save
        // fails, the next poll or send saves again before going on.
        self.save_due = true;
        if let Some(sink) = self.state_sink.clone() {
            let state = self.state_for_sink().await?;
            sink.save(&state).map_err(Error::StateSink)?;
            self.saved();
        }
        Ok(())
    }

    /// The delivered-to-all watermark across `devices`: how many messages the
    /// relay has confirmed delivered to *every* one of them (decision record
    /// 0026) — the minimum of their per-device delivered counts. Every
    /// address must belong to this client's user; the relay refuses a query
    /// that spans another user's devices.
    pub async fn delivered_watermark(&mut self, devices: &[DeviceAddr]) -> Result<u64> {
        let request = encode_request(&Request::Delivered {
            devices: devices.to_vec(),
        });
        match decode_response(&self.relay.request(&request).await?) {
            Some(Response::DeliveredCount { count }) => Ok(count),
            _ => Err(Error::Protocol("expected a delivered count")),
        }
    }

    /// Resolve `username` within this client's own tenant to a [`Contact`], or
    /// `None` if no such user is registered. The username is combined with the
    /// client's tenant — read from its own handle `"<tenant>/<user>"` — so it
    /// finds users in the same tenant; exact resolution only, no enumeration.
    /// Errs if this client is not operating under a tenant handle (the
    /// pre-account path). Resolves the primary device (device 1); multi-device
    /// resolution is later work.
    pub async fn find(&mut self, username: &str) -> Result<Option<Contact>> {
        let tenant = self
            .me
            .user
            .split_once('/')
            .map(|(tenant, _)| tenant)
            .ok_or(Error::InvalidArgument(
                "client is not under a tenant handle",
            ))?;
        let address = DeviceAddr::new(format!("{tenant}/{username}"), 1);
        match self.lookup_peer(&address).await? {
            DirResponse::Found { .. } => Ok(Some(Contact { address })),
            DirResponse::NotFound => Ok(None),
            other => Err(Error::Directory(other)),
        }
    }

    /// Sign up a new user under a tenant. A control-plane action: it creates
    /// the account but does not connect — call [`sign_in`](Client::sign_in)
    /// afterwards for a connected client. `api_key` scopes it to the tenant.
    pub async fn sign_up(
        accounts: SocketAddr,
        api_key: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        Self::sign_up_trusting(accounts, &Dialer::tcp(None), api_key, username, password).await
    }

    /// Like [`sign_up`](Client::sign_up), but over TLS to a server presenting
    /// `server_name` (the hosted path).
    pub async fn sign_up_tls(
        accounts: SocketAddr,
        server_name: &str,
        tls: &ClientTls,
        api_key: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        Self::sign_up_trusting(
            accounts,
            &Dialer::tcp(Some((server_name, tls))),
            api_key,
            username,
            password,
        )
        .await
    }

    /// [`sign_up`](Client::sign_up) and [`sign_up_tls`](Client::sign_up_tls)
    /// in one: `trust` is `None` for plaintext, or the server name and the
    /// trust to check its certificate against. The tenant handle calls this.
    pub(crate) async fn sign_up_trusting(
        accounts: SocketAddr,
        dialer: &Dialer,
        api_key: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        let mut conn = dialer.accounts(accounts).await?;
        match conn.sign_up_user(api_key, username, password).await? {
            AccountResponse::UserCreated { .. } => Ok(()),
            // A success-shaped reply where a refusal was expected carries
            // things (a token, a key) that must not reach an error string.
            AccountResponse::TenantCreated { .. } | AccountResponse::SignedIn { .. } => {
                Err(Error::Protocol("unexpected account response"))
            }
            other => Err(Error::Account(other)),
        }
    }

    /// Change a user's password (decision 0169). A wrong `current` is
    /// refused as sign-in refuses it (`SignInRefused`, or `RateLimited` after
    /// too many), a weak `new` as signup does (`WeakPassword`).
    pub(crate) async fn change_password_trusting(
        accounts: SocketAddr,
        dialer: &Dialer,
        api_key: &str,
        username: &str,
        current: &str,
        new: &str,
    ) -> Result<()> {
        let mut conn = dialer.accounts(accounts).await?;
        match conn
            .change_password(api_key, username, current, new)
            .await?
        {
            AccountResponse::PasswordChanged => Ok(()),
            AccountResponse::TenantCreated { .. } | AccountResponse::SignedIn { .. } => {
                Err(Error::Protocol("unexpected account response"))
            }
            other => Err(Error::Account(other)),
        }
    }

    /// Sign in and provision a fresh device identity, returning a client that
    /// sends and receives under the account's handle (e.g. `acme/alice`).
    ///
    /// Save [`export_identity`](Client::export_identity) and reconnect with
    /// [`sign_in_with_identity`](Client::sign_in_with_identity) on later runs,
    /// so the device keeps the same key: re-provisioning a *new* key for an
    /// already-bound handle is refused by trust-on-first-use.
    pub async fn sign_in(config: &AccountConfig) -> Result<Self> {
        Self::sign_in_trusting(config, &Dialer::tcp(None)).await
    }

    /// Like [`sign_in`](Client::sign_in), but over TLS to a server presenting
    /// `server_name` (the hosted path). `tls` decides the trust —
    /// [`ClientTls::web_pki`] for a public CA such as Let's Encrypt.
    pub async fn sign_in_tls(
        config: &AccountConfig,
        server_name: &str,
        tls: &ClientTls,
    ) -> Result<Self> {
        Self::sign_in_trusting(config, &Dialer::tcp(Some((server_name, tls)))).await
    }

    /// [`sign_in`](Client::sign_in) and [`sign_in_tls`](Client::sign_in_tls)
    /// in one, keyed on `trust`.
    pub(crate) async fn sign_in_trusting(config: &AccountConfig, dialer: &Dialer) -> Result<Self> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let party = P::generate(&config.identifier, config.device, &mut rng).map_err(crypto)?;
        Self::sign_in_with_party(config, party, dialer).await
    }

    /// A new device identity for `identifier` on `device`, exported, not yet
    /// bound anywhere.
    pub(crate) fn fresh_identity(identifier: &str, device: u8) -> Result<Vec<u8>> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let party = P::generate(identifier, device, &mut rng).map_err(crypto)?;
        Ok(party.export_identity())
    }

    /// [`sign_in_with_identity`](Client::sign_in_with_identity) over `dialer`.
    pub(crate) async fn sign_in_with_identity_trusting(
        config: &AccountConfig,
        dialer: &Dialer,
        identity: &[u8],
    ) -> Result<Self> {
        let party =
            P::from_identity(&config.identifier, config.device, identity).map_err(crypto)?;
        Self::sign_in_with_party(config, party, dialer).await
    }

    /// Sign in and provision under a saved device identity (from
    /// [`export_identity`](Client::export_identity)), keeping the same bound
    /// key across restarts.
    pub async fn sign_in_with_identity(config: &AccountConfig, identity: &[u8]) -> Result<Self> {
        let party =
            P::from_identity(&config.identifier, config.device, identity).map_err(crypto)?;
        Self::sign_in_with_party(config, party, &Dialer::tcp(None)).await
    }

    /// Sign in under a full saved state (from
    /// [`export_state`](Client::export_state)): the same device identity *and*
    /// its live ratchet sessions, so conversations resume mid-ratchet across a
    /// process restart. The account-path sibling of
    /// [`connect_with_state`](Client::connect_with_state).
    pub async fn sign_in_with_state(config: &AccountConfig, state: &[u8]) -> Result<Self> {
        Self::sign_in_with_state_trusting(config, &Dialer::tcp(None), state).await
    }

    /// Like [`sign_in_with_state`](Client::sign_in_with_state), but over TLS to
    /// a server presenting `server_name` (the hosted path).
    pub async fn sign_in_with_state_tls(
        config: &AccountConfig,
        server_name: &str,
        tls: &ClientTls,
        state: &[u8],
    ) -> Result<Self> {
        Self::sign_in_with_state_trusting(config, &Dialer::tcp(Some((server_name, tls))), state)
            .await
    }

    /// [`sign_in_with_state`](Client::sign_in_with_state) and its TLS sibling
    /// in one, keyed on `trust`.
    pub(crate) async fn sign_in_with_state_trusting(
        config: &AccountConfig,
        dialer: &Dialer,
        state: &[u8],
    ) -> Result<Self> {
        let split = split_state(state)?;
        let mut party =
            P::from_identity(&config.identifier, config.device, split.identity).map_err(crypto)?;
        restore_prekeys_into(&mut party, &split)?;
        let mut client = Self::sign_in_with_party(config, party, dialer).await?;
        client
            .restore_sessions(split.provider, split.sessions)
            .await?;
        client.restore = RestoreOutcome::Resumed;
        client.state_generation = split.generation;
        client.handed = split.handed.unwrap_or_default();
        client.undelivered = split.inbox.clone();
        client.delivery = split.delivery.clone();
        // Anchor A (0078) is deliberately NOT auto-invoked here. Its detection
        // is defeatable by a file-rewriter, so this unsealed default path
        // makes no rollback claim and adds no exposure; `checkpoint` is public
        // for a deployment that opts into detection-only. The real control is
        // anchor B (an authenticated generation plus a per-send `SecureStore`
        // counter) — built, and living on the *sealed* path
        // (`connect_with_state_sealed` and siblings), not here.
        Ok(client)
    }

    /// Sign in under a **sealed** full state (from
    /// [`export_state_sealed`](Client::export_state_sealed)) — the account-path
    /// sibling of
    /// [`connect_with_state_sealed`](Client::connect_with_state_sealed), and the
    /// rollback-resistant sign-in path (decision 0078, anchor B). Attaches
    /// `store`; a forged state is refused, any state older than the latest send
    /// is caught by the store counter, and the generation is witnessed to the
    /// directory — closing the rollback gap against a file-rewriter given a
    /// rollback-resistant store.
    ///
    /// Decision 0078 3b's order and outcomes apply as for the connect path.
    /// This form dials without TLS, so the directory's answer is not
    /// authenticated on the way; the `_tls` form is for an untrusted network.
    pub async fn sign_in_with_state_sealed(
        config: &AccountConfig,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
    ) -> Result<Self> {
        Self::sign_in_with_state_sealed_trusting(config, &Dialer::tcp(None), state, store).await
    }

    /// Like [`sign_in_with_state_sealed`](Client::sign_in_with_state_sealed),
    /// but over TLS to a server presenting `server_name` (the hosted path).
    pub async fn sign_in_with_state_sealed_tls(
        config: &AccountConfig,
        server_name: &str,
        tls: &ClientTls,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
    ) -> Result<Self> {
        Self::sign_in_with_state_sealed_trusting(
            config,
            &Dialer::tcp(Some((server_name, tls))),
            state,
            store,
        )
        .await
    }

    /// [`sign_in_with_state_sealed`](Client::sign_in_with_state_sealed) and
    /// its TLS sibling in one, keyed on the dialer. The tenant handle calls
    /// this.
    ///
    /// Decision 0078 3b's order on the account path: open the seal (counter
    /// verdict), sign in for a token, dial the directory and witness the
    /// address the state was sealed for (directory verdict), and only then
    /// provision. A v5 state names no address, so it is witnessed after
    /// provisioning; an older answer then drops the prekeys and provisions
    /// again with the same token, before anything is decrypted.
    pub(crate) async fn sign_in_with_state_sealed_trusting(
        config: &AccountConfig,
        dialer: &Dialer,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
    ) -> Result<Self> {
        let opened = open_sealed(&*store, state)?;
        // Before sign-in only the username and device are known; the exact
        // address (with its tenant) is checked once the server has said it.
        opened.expect_user(&config.identifier, u32::from(config.device))?;
        let mut split = split_state(&opened.body)?;
        split.handed = opened.handed;
        split.inbox = opened.inbox.clone();
        split.delivery = opened.delivery.clone();
        let mut party =
            P::from_identity(&config.identifier, config.device, split.identity).map_err(crypto)?;
        let token = Self::account_token(config, dialer).await?;
        let mut directory = dialer.directory(config.directory).await?;
        let mut verdict = match &opened.bound {
            Some(bound) => {
                witness_generation(
                    &party,
                    bound,
                    opened.generation,
                    &mut directory,
                    dialer,
                    config.directory,
                )
                .await?
            }
            None => Witnessed::NoVerdict(Some(DirResponse::Unregistered)),
        };
        let mut older = opened.stale || verdict.older().is_some();
        if !older {
            restore_prekeys_into(&mut party, &split)?;
        }
        let mut me = Self::provision(config, &mut party, dialer, &token).await?;
        if matches!(verdict, Witnessed::NoVerdict(Some(_))) {
            // A new connection, so the witness is its first request (a
            // directory that predates it closes the connection on it).
            directory = dialer.directory(config.directory).await?;
            let late = witness_generation(
                &party,
                &me,
                opened.generation,
                &mut directory,
                dialer,
                config.directory,
            )
            .await?;
            if late.older().is_some() && !older {
                // The restored store was provisioned before the answer came:
                // drop it and provision a new one with the same token. Nothing
                // has been decrypted yet.
                party.discard_prekeys();
                older = true;
                me = Self::provision(config, &mut party, dialer, &token).await?;
            }
            verdict = late;
        }
        opened.expect_address(&me)?;
        let mut client = Self::account_client(config, party, dialer, directory, me).await?;
        client
            .adopt_restore(older, &verdict, opened.generation, &split)
            .await?;
        // Hold the store for the restored client's life (per-send commits
        // on).
        client.attach_secure_store(store)?;
        Ok(client)
    }

    /// Sign in for a session token, provision `party`'s identity into the
    /// directory under the account's handle, then connect the directory and
    /// authenticate to the relay as that handle. Shared by
    /// [`sign_in`](Client::sign_in) and
    /// [`sign_in_with_identity`](Client::sign_in_with_identity).
    async fn sign_in_with_party(
        config: &AccountConfig,
        mut party: P,
        dialer: &Dialer,
    ) -> Result<Self> {
        let token = Self::account_token(config, dialer).await?;
        let me = Self::provision(config, &mut party, dialer, &token).await?;
        let mut directory = dialer.directory(config.directory).await?;
        // Stock the one-time pool at enrollment, as `connect` does, so the
        // first contacts get one-time keys. Best-effort, for the reason given
        // there. Not on a sign-in from saved state: each deposit keeps only
        // the newest `RETIRED_KEPT` keys already offered, so depositing at
        // every launch would drop a key whose first message is still queued
        // after two launches (decision 0161).
        let _ = Self::deposit_prekeys(&mut party, &mut directory, &me).await;
        Self::account_client(config, party, dialer, directory, me).await
    }

    /// Sign in for a session token.
    async fn account_token(
        config: &AccountConfig,
        dialer: &Dialer,
    ) -> Result<zeroize::Zeroizing<String>> {
        let mut accounts = dialer.accounts(config.accounts).await?;
        match accounts
            .sign_in(&config.api_key, &config.identifier, &config.password)
            .await?
        {
            AccountResponse::SignedIn { token, .. } => Ok(zeroize::Zeroizing::new(token)),
            AccountResponse::TenantCreated { .. } | AccountResponse::UserCreated { .. } => {
                Err(Error::Protocol("unexpected account response"))
            }
            other => Err(Error::Account(other)),
        }
    }

    /// Publish `party`'s bundle and provision this device's identity under
    /// the account handle, returning the device's address.
    async fn provision(
        config: &AccountConfig,
        party: &mut P,
        dialer: &Dialer,
        token: &str,
    ) -> Result<DeviceAddr> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let bundle_bytes = party.publish_bundle(&mut rng).await.map_err(crypto)?;
        let identity = party.identity_key();
        let mut provisioning = dialer.provisioning(config.provisioning).await?;
        let handle = match provisioning
            .provision(
                token,
                u32::from(config.device),
                identity,
                bundle_bytes,
                |ch| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err()),
            )
            .await?
        {
            ProvisionOutcome::Provisioned { handle } => handle,
            other => return Err(Error::Provision(other)),
        };
        Ok(DeviceAddr::new(handle, u32::from(config.device)))
    }

    /// Authenticate to the relay as the provisioned handle and build the
    /// client around `directory` (peer lookups).
    async fn account_client(
        config: &AccountConfig,
        party: P,
        dialer: &Dialer,
        directory: DirConnection,
        me: DeviceAddr,
    ) -> Result<Self> {
        let sign = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
        let mail = Arc::new(tokio::sync::Notify::new());
        let relay = dialer.relay(config.relay, &me, sign, mail.clone()).await?;

        Ok(Self {
            party,
            directory,
            relay,
            mail,
            me,
            sessions: HashSet::new(),
            session_provider: SessionProvider::of::<P>(),
            state_generation: 0,
            secure_store: None,
            restore: RestoreOutcome::Fresh,
            counter_seen: std::sync::atomic::AtomicU64::new(0),
            undelivered: Vec::new(),
            endpoints: Dialed {
                directory: config.directory,
                relay: config.relay,
                dialer: dialer.clone(),
            },
            origin: Origin::Account,
            republish_pending: false,
            sign_in_required: false,
            unproven_older: 0,
            legacy_lookup: false,
            delivery: delivery::Delivery::default(),
            unreadable_from: HashSet::new(),
            host_saves: false,
            ack_due: None,
            receive_advance_due: false,
            handed: (0, 0),
            undecryptable: Vec::new(),
            unconfirmed: Vec::new(),
            state_sink: None,
            save_due: false,
        })
    }
}

/// Sleep on the runtime this target has: tokio's timer natively, the
/// browser's in wasm.
async fn sleep(d: std::time::Duration) {
    #[cfg(not(target_arch = "wasm32"))]
    tokio::time::sleep(d).await;
    #[cfg(target_arch = "wasm32")]
    gloo_timers::future::sleep(d).await;
}

#[cfg(test)]
mod message_id_tests {
    use super::*;

    /// The id is stable for one device, differs between devices, and is not
    /// a hash anyone holding the sender and ciphertext can compute.
    #[test]
    fn a_message_id_is_keyed_to_the_device() {
        use sha2::Digest as _;
        let from = DeviceAddr::new("+alice", 1);
        let ciphertext = b"the relay holds these bytes";
        let bob = message_id_key(b"bob's identity");
        let carol = message_id_key(b"carol's identity");
        let id = message_id(&bob, &from, ciphertext);
        assert_eq!(id.len(), 32);
        assert_eq!(id, message_id(&bob, &from, ciphertext), "stable");
        assert_ne!(id, message_id(&carol, &from, ciphertext), "per device");
        assert_ne!(
            id,
            message_id(&bob, &DeviceAddr::new("+alice", 2), ciphertext),
            "per sender"
        );
        // What the relay could compute without the key.
        let mut h = sha2::Sha256::new();
        h.update((from.user.len() as u32).to_be_bytes());
        h.update(from.user.as_bytes());
        h.update(from.device.to_be_bytes());
        h.update(ciphertext);
        let unkeyed: String = h.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(id, unkeyed);
    }
}

#[cfg(all(test, unix, not(target_arch = "wasm32")))]
#[path = "file_state_sink_owner_only_tests.rs"]
mod file_state_sink_owner_only_tests;
