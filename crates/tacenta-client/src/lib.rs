//! The Tacenta client.
//!
//! An app uses a small surface (decision 0157). A [`Tenant`] connects with
//! the tenant's API key, signs users up, and signs a user in; the
//! [`Client`] it returns sends to the people the phone checked, yields what
//! arrives, and shuts down. Every account is a phone's (decision 0162): the
//! phone signs up with its account key ([`Tenant::sign_up`]), and a computer
//! signs in for the phone to add. State is kept as [`KeepState`] says,
//! sealed; delivery, resends, reconnects and recovery from an older state
//! happen inside.
//!
//! ```no_run
//! # async fn f() -> Result<(), tacenta_client::Error> {
//! use std::sync::Arc;
//! use tacenta_client::{
//!     ComputerSignIn, FileStateSink, Incoming, KeepState, Tenant, TpmStore,
//! };
//! let tenant = Tenant::connect("tct_your_api_key").await?;
//! // Sealed under a key in this computer's TPM chip, opened with a PIN the
//! // chip limits guesses on (Linux and Windows).
//! let keep = KeepState {
//!     sink: Arc::new(FileStateSink::new("alice/state")),
//!     store: Arc::new(TpmStore::new("alice/chip".as_ref(), "com.example.alice", "20261221")?),
//! };
//! let alice = match tenant.sign_in_computer("alice", "her computer password", Some(keep)).await? {
//!     ComputerSignIn::Ready(client) => client,
//!     ComputerSignIn::Link(link) => {
//!         println!("scan this with your phone: {}", link.code());
//!         loop {
//!             if let Some(client) = link.finish().await? {
//!                 break client;
//!             }
//!             // show link.numbers() for the person to compare, then wait
//!         }
//!     }
//! };
//! if let Some(bob) = alice.contacts().list().await?.into_iter().next() {
//!     alice.send(&bob.user, "hello").await?;
//! }
//! let mut messages = alice.messages();
//! while let Some(item) = messages.next().await {
//!     match item? {
//!         // Someone wrote to you.
//!         Incoming::Message(m) => println!("{}: {:?}", m.from, m.content),
//!         // You wrote it on your other device.
//!         Incoming::Sent { to, content, .. } => println!("you to {to}: {content:?}"),
//!         // It arrived.
//!         Incoming::Delivered { to, id } => println!("message {id} reached {to}"),
//!         Incoming::Unreadable { from } => println!("a message from {from} could not be read"),
//!         Incoming::SessionsReset => println!("this device's conversations were reset"),
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! Everything else this crate exports is the engine under those calls, for
//! the other heads' bindings and for tests, and is hidden from the
//! documentation.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use rand::TryRngCore as _;
// Of the imports here, only `DefaultProvider` names a provider, and only as the
// default type parameter -- so a caller writing `Client` gets open-tacenta's
// provider. Nothing else in this file names a provider's concrete types, which
// is what makes it a client of the seam rather than of any one provider.
use tacenta_core::crypto::{Address as PeerAddress, CryptoProvider, DefaultProvider, Failure};
use tacenta_core::persist::{SealError, seal, unseal};
use tacenta_relay::{Request, Response, StoredMessage, decode_response, encode_request};
use tacenta_wire::{Envelope, Kind};

mod secure_store;

mod delivery;
pub use secure_store::{SecureStore, SecureStoreError};
// A store's counter, through the system's keychain tools: computers only.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod os_keychain;
// A computer's key in its security chip (decision 0162, increment 8): the
// TPM on Linux and Windows, the Secure Enclave on a Mac.
#[cfg(not(target_arch = "wasm32"))]
mod mac_store;
#[cfg(not(target_arch = "wasm32"))]
mod tpm_store;
#[cfg(not(target_arch = "wasm32"))]
pub use mac_store::TouchIdStore;
#[cfg(not(target_arch = "wasm32"))]
pub use tpm_store::{TpmStore, tpm_shortest_pin, valid_pin};
mod dial;
use dial::Dialer;
mod directory;
#[doc(hidden)]
pub use dial::{ByteStream, Connecting, Connector};
use directory::Directory;
mod tenant;
#[doc(hidden)]
pub use tacenta_discovery::{ServiceDocument, Tls, WELL_KNOWN_PATH};
#[doc(hidden)]
pub use tenant::{Endpoints, TenantHandle};
mod contact_rules;
pub use contact_rules::{CheckedBy, Met};
mod backup;
mod content;
mod deletion;
mod facade;
mod list_frame;
mod moving;
pub use backup::BackupState;
mod new_card;
mod password;
pub use content::{Content, Location, PaymentRequest};
use password::within_limit;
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
#[cfg(feature = "test-signer")]
#[doc(hidden)]
pub use facade::SoftwareAccountSigner;
pub use facade::{
    AccountSigner, Alert, Backup, CallCheck, ComputerLink, ComputerSignIn, ContactChecks,
    DeleteWith, DeletionState, Devices, NewWords, PasswordWith, PendingCheck, PendingLink,
    PhoneMove, Profile,
};
pub use facade::{Address, Client, Incoming, KeepState, Message, Messages, Tenant};
#[doc(hidden)]
pub use tacenta_devicelist::LinkError;
#[doc(hidden)]
pub use tacenta_devicelist::SignError;
#[doc(hidden)]
pub use tacenta_devicelist::{CodeError, RecoveryKey, RecoveryWords, SignedList, WordsError};

#[doc(hidden)]
pub use tacenta_accounts::{AccountResponse, SignupReason};
#[doc(hidden)]
pub use tacenta_directory::DirResponse;
#[doc(hidden)]
pub use tacenta_relay::DeviceAddr;
pub use tacenta_relay::{Platform as PushPlatform, PushToken};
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
    /// This client's device number, or `0` for a fresh sign-in to have the
    /// server assign one never used under the account before (decision 0162,
    /// G1); the client's [`address`](Client::address) then carries it.
    pub device: u8,
}

/// How a sign-in proves itself to the provisioning service (decision 0162).
pub(crate) enum SignInBy {
    /// A session from the username and password.
    Password,
    /// A phone the account's list names, coming back as the number it is
    /// bound as: `tenant/username`. No password (increment 12).
    Phone(String),
    /// A new phone, by the recovery key the secret words make (increments
    /// 12 and 14): the server checks it against the card the username's
    /// list names, so no account id is needed.
    Words {
        key: Arc<tacenta_devicelist::RecoveryKey>,
    },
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
/// overhead. The largest overhead is a first message's handshake, about
/// 1.9 KiB (its ML-KEM ciphertext alone is 1088 bytes); 4 KiB leaves room
/// for that and for what decision 0162 adds outside the encryption. Larger
/// is refused as [`ErrorKind::InvalidArgument`] before any ratchet step, on
/// every head; `tests/message_size.rs` sends one at the limit both ways.
#[doc(hidden)]
pub const MAX_MESSAGE_BYTES: usize = tacenta_relay::MAX_ENVELOPE_BYTES - ENVELOPE_RESERVE;

/// What encryption, padding and an attached list may add to a message.
const ENVELOPE_RESERVE: usize = 4096;

/// How long closing the connection waits for copies still to go.
const CLOSE_COPIES_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// A contact's list is fetched at most this often, whatever their messages
/// claim (decision 0162, increment 6).
const FETCH_EVERY_MINUTES: u64 = 60;

/// What starts a call check's message in an envelope's payload (decision
/// 0162, path B): never a core message's 0x01, nor a list frame's "MD1".
const CALL_PREFIX: &[u8; 3] = b"CK1";

/// How long after a person starts a call check its messages are taken.
const CALL_WINDOW_MINUTES: u64 = 10;

/// What starts a link message in an envelope's payload (decision 0162,
/// increment 9). The server carries nothing else for a device its account's
/// list does not name.
const LINK_PREFIX: &[u8; 3] = b"LK1";

/// Whole minutes on the clock before a new device makes a new code after
/// its phone stopped a link: between one and two minutes (decision 0162).
const LINK_STOP_WAIT_MINUTES: u64 = 2;

/// A linked computer's age, by its own clock against the list naming it,
/// at which it tells the person to open the app on the phone (12 days),
/// and at which it stops sending (13 days: a day's margin for contacts'
/// clocks, which stop at 14).
const COMPUTER_WARNS_MINUTES: u64 = 12 * 24 * 60;
const COMPUTER_STOPS_MINUTES: u64 = 13 * 24 * 60;

/// Where a linked computer stands, from [`TacentaClient::computer_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum ComputerState {
    /// Signed in.
    SignedIn,
    /// 12 days since the phone last signed its list: "Open the app on your
    /// phone to stay signed in here."
    EndingSoon,
    /// 13 days: "This computer is signed out. Open the app on your phone
    /// to sign it back in." Sends are refused.
    SignedOut,
    /// The phone removed this computer, or linked another in its place:
    /// "This computer was signed out by your phone." Its state is gone; it
    /// can be added again as a new computer.
    Removed,
    /// The person signed this computer out here. Its state is gone.
    SignedOutHere,
}

/// From this long after the phone's list was dated, the phone asks to keep
/// its computer signed in: "Stay signed in on [name]?" (decision 0162,
/// increment 11). Renewing then keeps the computer for 14 days more.
const RENEW_ASK_MINUTES: u64 = 7 * 24 * 60;

/// A list's date is kept to the day (decision 0172).
const LIST_DATE_MINUTES: u64 = 24 * 60;

/// How often a computer asks the directory whether its list still names it.
const LISTED_CHECK_MINUTES: u64 = 1;

/// How a typed link code ended, from [`TacentaClient::confirm_link`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum LinkOutcome {
    /// The numbers matched and the new list naming the computer is stored.
    Linked,
    /// They did not match: let the person type them once more.
    TryAgain,
    /// They did not match twice, or were typed too late: the link is over
    /// on this phone, and the new device is told if it can still be reached.
    Stopped,
}

/// The phone linking a computer (decision 0162, increment 9).
struct PhoneSideLink {
    link: tacenta_devicelist::PhoneLink,
    /// What this phone sent to start it, to send again as it was.
    hello: tacenta_devicelist::LinkMessage,
    /// The device being linked: the computer, or the new phone.
    computer: DeviceAddr,
    started: u64,
    /// On a `phone` link: the new phone's sealed proposal, opened only
    /// once the numbers match (increment 12).
    sealed_in: Option<Vec<u8>>,
}

/// This device waiting to be linked by its phone.
struct DeviceSideLink {
    link: tacenta_devicelist::NewDeviceLink,
    /// The phone whose hello was taken.
    phone: Option<DeviceAddr>,
    /// How often [`TacentaClient::finish_link`] was asked since then.
    asked: u32,
}

/// A device waiting to be linked fetches the account's list each time it is
/// asked this often, and then every [`LINK_ASKS_EVERY`]th time. Apps ask each
/// second for up to ten minutes, and the directory allows the whole account,
/// its phone included, a limited number of lookups an hour.
const LINK_ASKS_AT_ONCE: u32 = 60;
const LINK_ASKS_EVERY: u32 = 5;

/// How a call check ended, from [`TacentaClient::confirm_call_check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum CallOutcome {
    /// The numbers matched: the person is checked.
    Checked,
    /// They did not match: let the person type them once more.
    TryAgain,
    /// They did not match twice: "Something is wrong with this call. Meet
    /// up and scan codes instead." Only scanning works for this person now.
    NoMatch,
}

/// A checked person, from [`TacentaClient::checked`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct Checked {
    /// `tenant/username`.
    pub user: String,
    /// How they were last checked; `None` for a check kept before notes.
    pub by: Option<CheckedBy>,
    /// Where, as the person said.
    pub met: Option<Met>,
    /// The day, `YYYY-MM-DD` (UTC).
    pub on: Option<String>,
    /// They moved to a new phone with their secret words alone: nothing is
    /// sent to them, and nothing new from them is shown, until a person
    /// checks them again; what is sent meanwhile waits (increment 13).
    pub held: bool,
    /// This phone's person blocked them (decision 0176).
    pub blocked: bool,
}

/// `YYYY-MM-DD` for a count of days since 1970-01-01 (the civil-from-days
/// calculation, proleptic Gregorian).
fn civil_date(days: u32) -> String {
    let z = i64::from(days) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A call check this phone's person started (decision 0162, path B).
#[derive(Debug)]
struct PendingCall {
    check: tacenta_devicelist::CallCheck,
    started: u64,
    tries: u8,
}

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
    /// Set on a copy of a message this person sent from their other device:
    /// the friend it went to (`tenant/username`). Nobody wrote it to this
    /// device, and `id` is then the one `send` returned on the other device.
    pub sent_to: Option<String>,
}

/// A sent message's id as an app sees it: 32 lowercase hex digits.
fn id_hex(id: &delivery::MsgId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether a relay connection seals what it stores for this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Records {
    /// Not asked on this connection yet.
    Unasked,
    /// The server took this device's records key: polls come sealed.
    Sealed,
    /// The server does not seal (it refused the key, or is older and closed
    /// the connection on the request): polls come plain, as before.
    Plain,
}

/// A sealed item opened under this device's records key, as the message and
/// sender it holds; `None` if it does not open or does not read.
fn open_stored(key: &tacenta_core::records::RecordsKey, sealed: &[u8]) -> Option<StoredMessage> {
    let item = tacenta_core::records::open_from(key, sealed)?;
    let (user, device, envelope) = tacenta_core::records::decode_item(&item)?;
    Some(StoredMessage {
        from: DeviceAddr::new(user, device),
        envelope: tacenta_wire::decode(envelope)?,
    })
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

/// Whether `typed` (each word, or its first four letters) is `words`, the
/// words made for `account` (decision 0162). `InvalidArgument` if not.
#[doc(hidden)]
pub fn confirm_words(
    account: &[u8; tacenta_devicelist::ACCOUNT_LEN],
    words: &tacenta_devicelist::RecoveryWords,
    typed: &[String],
) -> Result<()> {
    let parsed = tacenta_devicelist::RecoveryWords::parse(account, typed)
        .map_err(|_| Error::InvalidArgument("these are not the words shown"))?;
    if parsed.words() != words.words() {
        return Err(Error::InvalidArgument("these are not the words shown"));
    }
    Ok(())
}

/// The handle a person means by `typed` when `me` (`tenant/user`) checks
/// them: trimmed and lowercased, as the account service stores usernames,
/// and in `me`'s tenant unless it names one. So "Bob", " bob" and
/// "ACME/bob" are all `acme/bob`.
#[doc(hidden)]
pub fn contact_handle(me: &str, typed: &str) -> String {
    let typed = typed.trim().to_lowercase();
    match (typed.contains('/'), me.split_once('/')) {
        (false, Some((tenant, _))) => format!("{tenant}/{typed}"),
        _ => typed,
    }
}

/// The person a message goes to, as an app names them: `bob`, or
/// `acme/bob` as `contacts.list` and [`Message::from`] give it. The engine
/// finds their devices itself, so the number here stands for no device of
/// theirs. A device's address (`acme/bob/1`) is refused: a message goes to
/// a person, never to one of their devices. So is this account's own name:
/// `me` is that name, or the address of one of its devices.
#[doc(hidden)]
pub fn person_to_send_to(me: &str, typed: &str) -> Result<DeviceAddr> {
    let user = contact_handle(me, typed);
    if !tacenta_devicelist::valid_user(&user) {
        return Err(Error::InvalidArgument(
            "send takes a person, such as bob or acme/bob, not a device's address",
        ));
    }
    let own = me
        .strip_prefix(user.as_str())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if own {
        return Err(Error::InvalidArgument(
            "send takes another person: this name is your own",
        ));
    }
    Ok(DeviceAddr::new(user, 1))
}

/// An [`AccountSigner`] as the device-list code signs with one.
struct ChipSigner<'a>(&'a dyn AccountSigner);

impl tacenta_devicelist::Signer for ChipSigner<'_> {
    fn public(&self) -> [u8; tacenta_devicelist::KEY_LEN] {
        // A key of another length names no key: the list then does not
        // encode, which is refused before the chip is asked to sign.
        self.0
            .public_key()
            .try_into()
            .unwrap_or([0; tacenta_devicelist::KEY_LEN])
    }
    fn sign(
        &self,
        label: tacenta_devicelist::Label,
        body: &[u8],
    ) -> std::result::Result<[u8; tacenta_devicelist::SIG_LEN], tacenta_devicelist::SignError> {
        let der = self.0.sign(&label.message(body))?;
        tacenta_devicelist::signature_from_der(&der).ok_or_else(|| {
            tacenta_devicelist::SignError::Malformed("the signature is not X9.62 DER".to_owned())
        })
    }
}

/// The associated data of a v10 state's encrypted part: its own, so a v10
/// state cannot be opened as v9. The v9 reader would also refuse the
/// contacts left over at the end of the body; this keeps that from resting
/// on the parser, and no test tells the two apart.
const STATE_AD_V10: &[u8] = b"tacenta sealed state v10";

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
            sent_to: None,
        });
        rest = r;
    }
    if rest.is_empty() {
        return Some((out, delivery::Delivery::default()));
    }
    let (delivery, sent) = delivery::Delivery::decode(rest, count)?;
    for (at, user) in sent {
        out.get_mut(at as usize)?.sent_to = Some(user);
    }
    Some((out, delivery))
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

/// What a relay could do to a frame on the way, for tests of what reaches
/// the recipient (decision 0162, increment 6). Not in shipped builds.
#[cfg(feature = "test-signer")]
#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct FrameTamper {
    /// The directory gives no number for this phone's computer.
    pub hide_computer_number: bool,
    /// Refuse this many sends of the records, as a full queue would.
    pub refuse_records: u32,
    /// Drop the attached list.
    pub strip_list: bool,
    /// Claim this version of the sender's list instead.
    pub claim_version: Option<u64>,
    /// Attach this list instead of the sender's own.
    pub attach: Option<tacenta_devicelist::SignedList>,
    /// Change the value in this device's call-check reveals, as a server
    /// in the middle that chose it late would.
    pub break_reveal: bool,
    /// On a new phone: have the key with this secret, not the card, sign
    /// the handover in the proposal, as someone without the words would
    /// (increment 12).
    pub move_card: Option<[u8; 32]>,
    /// On a new phone: leave the computer out of the proposed list.
    pub move_drop_computer: bool,
    /// Once: the directory takes this phone's next published list, and its
    /// answer never comes back.
    pub lose_answer: bool,
    /// Attach this handover with the list.
    pub attach_handover: Option<tacenta_devicelist::Handover>,
}

/// Records a phone's computer could not be sent.
#[derive(Clone, Copy)]
struct RecordsRefused {
    /// The computer, and the digest of the records.
    of: (u32, [u8; 32]),
    tries: u32,
    due: u64,
}

/// Something to tell the person once, until the app acknowledges it
/// (decision 0162).
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct EngineAlert {
    /// Names this alert for [`TacentaClient::acknowledge_alert`]; the app
    /// sees it as [`Alert`].
    pub id: u64,
    /// What happened.
    pub kind: AlertKind,
}

/// What an [`EngineAlert`] is about. A kind may be added: match with a default.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum AlertKind {
    /// A message from `user` said their list changed, and the directory
    /// would not give the change: "We couldn't get Sam's latest update."
    /// Until it arrives, messages from a device that change added are not
    /// read.
    ListUpdateMissed {
        /// `tenant/username`.
        user: String,
    },
    /// `user`'s list now names a computer it did not before: "Sam added a
    /// computer. Not Sam? Tell Sam." (decision 0162, increment 10).
    ComputerAdded {
        /// `tenant/username`.
        user: String,
    },
    /// `user` moved their account to a new phone with their secret words
    /// alone, and is held until a person checks them again: "Sam has a new
    /// phone. Scan codes with Sam next time you're together, or on a video
    /// call." (decision 0162, increment 13).
    NewPhone {
        /// `tenant/username`.
        user: String,
    },
}

impl AlertKind {
    /// Whom it is about.
    fn user(&self) -> &str {
        match self {
            AlertKind::ListUpdateMissed { user }
            | AlertKind::ComputerAdded { user }
            | AlertKind::NewPhone { user } => user,
        }
    }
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
    /// Anything else: a sender address that does not parse, or, from this
    /// person's own account, a message they sent from their other device
    /// that did not reach this one or could not be shown here.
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
        let mut bad_version = vec![STATE_TAGGED, 0x0b, SessionProvider::Legacy.to_byte()];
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

    /// What production v1.15.1 saved of messages and deliveries still reads:
    /// these bytes were made by that version, each with one message handed
    /// over. The first has two sent and not confirmed; the second one that
    /// is delivered, not yet told.
    #[test]
    fn an_inbox_saved_by_v1_15_1_still_reads() {
        for (saved, waiting) in [
            (include_str!("../tests/data/inbox-v1.15.1.hex"), 2),
            (include_str!("../tests/data/inbox-v1.15.1-delivered.hex"), 0),
        ] {
            let saved: String = saved.split_whitespace().collect();
            let saved = hex::decode(saved).unwrap();
            let (messages, delivery) = decode_inbox(&saved).expect("reads");
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].plaintext, b"handed over");
            assert_eq!(messages[0].sent_to, None);
            assert_eq!(delivery.unconfirmed(), waiting);
            assert!(delivery.copies.is_empty() && !delivery.owes_session());
            // With nothing of copies in it, it is saved again as it was.
            let mut again = encode_inbox(&messages);
            delivery.encode(&mut again, true, &[]);
            assert_eq!(again, saved);
        }
    }

    /// A person is written to by name, and nobody writes to themselves,
    /// whether the caller knows itself by name or by a device's address.
    #[test]
    fn send_takes_another_person() {
        for me in ["acme/alice", "acme/alice/2"] {
            for own in ["alice", "Alice ", "acme/alice"] {
                let refused = person_to_send_to(me, own).unwrap_err();
                assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{me} {own}");
            }
            for other in ["bob", "acme/bob", "alic", "alice2"] {
                assert!(person_to_send_to(me, other).is_ok(), "{me} {other}");
            }
            // The same name in another tenant is another person.
            assert!(person_to_send_to(me, "other/alice").is_ok());
        }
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
            open_tenant_signup: true,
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
            let mut dir = tacenta_transport::DirConnection::connect(directory)
                .await
                .unwrap();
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
        assert!(bob.state_generation > shown);
        // The directory knows that number: the same copy started again at once
        // is past it too.
        let once_more = Arc::new(FixedKeyStore::new([0x5a; 32]));
        once_more
            .counter
            .store(counter, std::sync::atomic::Ordering::SeqCst);
        let taken = bob.state_generation;
        drop(bob);
        let bob = DefaultClient::sign_in_with_state_sealed(&cfg("bob"), &v5, once_more)
            .await
            .unwrap();
        assert!(bob.state_generation >= taken + (1 << 20));
        // By the clock, so the same copy started again later is past this one
        // too; by a step when the clock says too little.
        let mut bob = bob;
        bob.set_contact_clock(Some(30_000_000));
        let first = bob.past_older(5);
        bob.set_contact_clock(Some(30_000_001));
        assert_eq!(bob.past_older(5), first + 32);
        assert_eq!(bob.past_older(first), first + (1 << 20));
        assert!(
            u32::try_from(first + (1 << 30)).is_ok(),
            "room for centuries"
        );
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
            open_tenant_signup: true,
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
    /// With checked contacts on (decision 0162): nobody has checked this
    /// account, or it is held after a recovery until a person checks again.
    /// Nothing was sent. On a computer, checks made on the phone arrive
    /// while messages are read.
    NotChecked(String),
    /// A change only the account's phone makes, tried on its computer
    /// (decision 0162): checking someone, or linking a device. Nothing
    /// changed; do it on the phone, which copies it here.
    NeedsPhone,
    /// This device can't keep the key safe the way it is now. Nothing
    /// changed. On a phone the reason is `no-secure-hardware` (no security
    /// chip) or `no-strong-biometrics` (no strong face or finger set up). On
    /// a computer it is one that [`TpmStore`] or [`TouchIdStore`] documents.
    DeviceNotSecureEnough(String),
    /// The faces or fingers on this device changed since its key was made,
    /// or its screen lock was turned off, so the key no longer works.
    DeviceLockChanged,
    /// A scanned check code was not taken (decision 0162): another kind of
    /// code, not a code, not signed by its account, for another server, or
    /// for someone other than the person being checked. Nothing changed.
    Check(tacenta_devicelist::CodeError),
    /// A step of linking a device was refused (decision 0162, increment 9):
    /// another kind of code, a code for another account or server, an old
    /// or used code, or a link that stopped.
    Link(tacenta_devicelist::LinkError),
    /// The account was deleted, and its name is kept so that nobody can take
    /// it (decision 0177). The server says so only to a device that was one of
    /// the account's own.
    AccountDeleted,
    /// The app's [`StateSink`] could not save the state (decision 0153).
    /// The operation it was saving for did not happen: a batch was not
    /// acknowledged, a message was not sent. Retry once storage works.
    StateSink(String),
}

/// What needs the person unblocked first (decision 0176).
const BLOCKED: Error = Error::InvalidArgument("this person is blocked: unblock them first");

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
        SecureStoreError::DeviceNotSecureEnough(reason) => Error::DeviceNotSecureEnough(reason),
        SecureStoreError::DeviceLockChanged => Error::DeviceLockChanged,
        SecureStoreError::InvalidArgument(why) => Error::InvalidArgument(why),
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
    /// The network failed. Try again.
    Network,
    /// The SDK could not get the server's details. Check the server
    /// name and the connection.
    Discovery,
    /// This API key is wrong or was revoked. Use a current key.
    UnknownTenant,
    /// Someone in this tenant already has that username. Ask for
    /// another.
    UsernameTaken,
    /// The server does not allow that username. Ask for another: 3 to
    /// 32 letters, digits, '.', '_' or '-'.
    InvalidUsername,
    /// The password is too weak. Ask for a stronger one.
    WeakPassword,
    /// Sign-up was refused: it is closed, or the username is reserved.
    SignUpRefused,
    /// Sign-in was refused, or the session ended. On a phone, the
    /// account may be on a new phone now. The error does not say which
    /// detail was wrong, on purpose. With the 13 words or a password
    /// change, it can also mean the API key was revoked.
    SignInRefused,
    /// This account was deleted, and nobody can use its username again.
    /// If this phone asked for it, the SDK has wiped what it saved here:
    /// clear the account from your app. If not, the SDK has changed
    /// nothing: say that the account was deleted, and let the person
    /// clear it. Never clear it by yourself, as this is only the
    /// server's word.
    AccountDeleted,
    /// This address belongs to a different device, or the saved state
    /// belongs to another person or device.
    IdentityMismatch,
    /// Nobody is registered at this address.
    NotFound,
    /// Too many requests, or too many messages are still on their way.
    /// If `send` gave this, the message was not sent. Wait, then try
    /// again.
    RateLimited,
    /// The server failed. Try again. `signUp` may have made the
    /// account already: go on with `resumeSignUp`. For a password
    /// change, see `Devices.changePassword`.
    ServerFailure,
    /// The saved state could not be saved, or was refused: it was
    /// changed, it is too old, or its key is wrong. Do not delete it.
    /// If you wrote your own store or sink, look at the error it
    /// threw.
    State,
    /// The device's secure storage is locked or can't be reached, or
    /// the person cancelled. Try again, and keep the saved state.
    StoreUnavailable,
    /// This person has not been checked. Nothing was sent. Scan their
    /// code or check on a call.
    NotChecked,
    /// Only the person's phone can do this, or this computer was
    /// signed out. Nothing changed. Use the phone.
    NeedsPhone,
    /// This device can't keep the key safe the way it is now. The
    /// reason says why, so your app can say what to turn on or
    /// install.
    DeviceNotSecureEnough,
    /// The faces or fingers on this device changed, or its screen lock
    /// was turned off, so its key no longer works. On a phone, the 13
    /// words bring the account back. On a computer, add it again from
    /// the phone.
    DeviceLockChanged,
    /// The TypeScript SDK does not run in a browser or a browser
    /// extension, because keys can't be kept safe there. Use Node.
    UnsupportedPlatform,
    /// Something your app passed in was wrong: a badly written name, a
    /// message that is too long, or a scanned code that is old or of
    /// another kind. Or the call can't be made now, for example after
    /// `shutdown`.
    InvalidArgument,
    /// Something went wrong that should not happen, in the SDK or in
    /// the server's answer. Please report it.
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
            ErrorKind::AccountDeleted => "accountDeleted",
            ErrorKind::IdentityMismatch => "identityMismatch",
            ErrorKind::NotFound => "notFound",
            ErrorKind::RateLimited => "rateLimited",
            ErrorKind::ServerFailure => "serverFailure",
            ErrorKind::State => "state",
            ErrorKind::StoreUnavailable => "storeUnavailable",
            ErrorKind::NotChecked => "notChecked",
            ErrorKind::NeedsPhone => "needsPhone",
            ErrorKind::DeviceNotSecureEnough => "deviceNotSecureEnough",
            ErrorKind::DeviceLockChanged => "deviceLockChanged",
            ErrorKind::UnsupportedPlatform => "unsupportedPlatform",
            ErrorKind::InvalidArgument => "invalidArgument",
            ErrorKind::Internal => "internal",
        }
    }
}

/// A server's refusal in words, for a message people may print.
fn refused(kind: ErrorKind, answer: &dyn std::fmt::Debug) -> String {
    let words = match kind {
        ErrorKind::UnknownTenant => "this API key is wrong or was revoked",
        ErrorKind::UsernameTaken => "someone already has that username",
        ErrorKind::InvalidUsername => "a username is 3 to 32 letters, digits, '.', '_' or '-'",
        ErrorKind::WeakPassword => "the password is too weak",
        ErrorKind::SignUpRefused => "sign-up is closed, or the username is reserved",
        ErrorKind::SignInRefused => "sign-in was refused, or the session ended",
        ErrorKind::IdentityMismatch => "this address belongs to a different device",
        ErrorKind::NotFound => "nobody is registered at this address",
        ErrorKind::RateLimited => "too many requests: wait, then try again",
        ErrorKind::ServerFailure => "the server failed: try again",
        ErrorKind::NeedsPhone => "only the person's phone can do this",
        _ => "the server refused",
    };
    format!("{words} ({answer:?})")
}

/// The directory's refusal of a first list for an account that has one under
/// another account id: the account's phone is another.
const LIST_OF_ANOTHER_PHONE: u8 = 1;
/// The directory's refusal of a list signed by a key that is not the
/// account's any more: it moved to a new phone.
const LIST_OF_A_PAST_KEY: u8 = 6;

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
            // A code the user scanned is an input; its own kinds come with the
            // surface rows.
            Error::Check(_) | Error::Link(_) => ErrorKind::InvalidArgument,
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
                AccountResponse::NeedsPhone => ErrorKind::NeedsPhone,
                _ => ErrorKind::Internal,
            },
            Error::Directory(response) => match response {
                DirResponse::Rejected
                | DirResponse::DepositRejected
                | DirResponse::Unauthorized => ErrorKind::IdentityMismatch,
                DirResponse::NotFound => ErrorKind::NotFound,
                // The device that asked is not one the directory knows any
                // more: a phone after its account moved.
                DirResponse::Unregistered | DirResponse::ListRefused(LIST_OF_A_PAST_KEY) => {
                    ErrorKind::SignInRefused
                }
                DirResponse::ListRefused(LIST_OF_ANOTHER_PHONE) => ErrorKind::InvalidArgument,
                DirResponse::RateLimited => ErrorKind::RateLimited,
                DirResponse::RegistrationClosed | DirResponse::ReservedHandle => {
                    ErrorKind::SignUpRefused
                }
                DirResponse::RolledBack => ErrorKind::State,
                _ => ErrorKind::Internal,
            },
            Error::Provision(outcome) => match outcome {
                ProvisionOutcome::Rejected => ErrorKind::IdentityMismatch,
                ProvisionOutcome::BadSession | ProvisionOutcome::WrongPassword => {
                    ErrorKind::SignInRefused
                }
                ProvisionOutcome::RateLimited => ErrorKind::RateLimited,
                ProvisionOutcome::WeakPassword => ErrorKind::WeakPassword,
                ProvisionOutcome::ServerError => ErrorKind::ServerFailure,
                _ => ErrorKind::Internal,
            },
            Error::SecureStore(_) => ErrorKind::State,
            Error::StateSink(_) => ErrorKind::State,
            Error::StoreUnavailable(_) => ErrorKind::StoreUnavailable,
            Error::StateMismatch { .. } | Error::UnexpectedIdentity(_) => {
                ErrorKind::IdentityMismatch
            }
            Error::NotChecked(_) => ErrorKind::NotChecked,
            Error::NeedsPhone => ErrorKind::NeedsPhone,
            Error::AccountDeleted => ErrorKind::AccountDeleted,
            Error::DeviceNotSecureEnough(_) => ErrorKind::DeviceNotSecureEnough,
            Error::DeviceLockChanged => ErrorKind::DeviceLockChanged,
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
            Error::Directory(DirResponse::ListRefused(LIST_OF_ANOTHER_PHONE)) => f.write_str(
                "this account already has a phone: use moveToThisPhone or recoverOnThisPhone",
            ),
            Error::Directory(
                DirResponse::Unregistered | DirResponse::ListRefused(LIST_OF_A_PAST_KEY),
            ) => f.write_str(
                "this device is not one of the account's any more: \
                 the account may be on a new phone now",
            ),
            Error::Directory(o) => f.write_str(&refused(self.kind(), o)),
            Error::Account(o) => f.write_str(&refused(self.kind(), o)),
            Error::Provision(o) => f.write_str(&refused(self.kind(), o)),
            Error::Crypto(e) => write!(f, "crypto error: {e}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::SecureStore(e) => write!(f, "the saved state or its key was refused: {e}"),
            Error::StateSink(e) => write!(f, "the state could not be saved: {e}"),
            Error::StoreUnavailable(e) => write!(f, "secure storage is not available: {e}"),
            Error::StateMismatch { state, client } if state.user == client.user => write!(
                f,
                "the saved state belongs to another device of {}",
                state.user
            ),
            Error::StateMismatch { state, client } => write!(
                f,
                "the saved state belongs to {}, not {}",
                state.user, client.user
            ),
            Error::Discovery(e) => write!(f, "service discovery failed: {e}"),
            Error::NeedsPhone => f.write_str("do this on your phone"),
            Error::AccountDeleted => f.write_str("this account was deleted"),
            Error::NotChecked(user) => write!(
                f,
                "{user} is not checked on this device: scan their code or check on a call"
            ),
            Error::DeviceNotSecureEnough(reason) => {
                write!(
                    f,
                    "this device can't keep the key safe the way it is now: {reason}"
                )
            }
            Error::DeviceLockChanged => f.write_str(
                "the faces or fingers on this device changed, or its screen lock was turned off, \
                 so its key no longer works",
            ),
            Error::Check(e) => write!(f, "{e}"),
            Error::Link(e) => write!(f, "{e}"),
            Error::UnexpectedIdentity(to) => write!(
                f,
                "the server's key for {} is not one they are known by here",
                to.user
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

/// The v10 marker: v9 with the checked contacts (decision 0162) inside the
/// encrypted part, just before the inbox: `iv || aead(lp(user) || device ||
/// v3 body || contacts || len u32 || inbox || len u32 || from || to) ||
/// counter`, under its own associated data ([`STATE_AD_V10`]), so it cannot
/// be read as a v9 state without its contacts, which would turn the rules
/// off. Written only with the checked-contact rules on, which v10 itself
/// records; a client that predates it refuses it.
const STATE_VERSION_10: u8 = 0x0a;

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

/// The marker of a **signed-out computer** (decision 0162, increment 11):
/// what a computer saves over its state when it signs out or finds its
/// phone removed it. It holds nothing; a sign-in that loads it starts as a
/// new device. Outside the version sequence on purpose.
const STATE_SIGNED_OUT: u8 = 0x42;

/// What a signed-out computer leaves in its sink.
const SIGNED_OUT_STATE: [u8; 2] = [STATE_TAGGED, STATE_SIGNED_OUT];

/// Whether `state` is what a signed-out computer left.
pub(crate) fn is_signed_out_state(state: &[u8]) -> bool {
    state == SIGNED_OUT_STATE
}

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
    let same = |a: &str, b: &str| a.trim().to_lowercase() == b.trim().to_lowercase();
    if !same(&made_for.user, username) || made_for.device != device {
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
    /// The checked contacts, with the rules on (v10 only).
    contacts: Option<contact_rules::Contacts>,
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
    /// username, as the server takes it (trimmed and lowercased), bare or
    /// under a tenant. The exact check follows sign-in.
    fn expect_user(&self, identifier: &str, device: u32) -> Result<()> {
        let identifier = identifier.trim().to_lowercase();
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

/// How a phone is told that its account is on another phone now.
fn moved_away() -> Error {
    Error::Directory(DirResponse::Unregistered)
}

/// The rollback count a sealed state under `key` carries; `None` for any
/// other state. For a host that keeps the counter itself.
#[doc(hidden)]
pub fn sealed_count(key: &[u8; 32], state: &[u8]) -> Option<u64> {
    let [STATE_TAGGED, _, sealed @ ..] = state else {
        return None;
    };
    let opened = unseal(key, sealed).ok()?;
    opened.payload.last_chunk().map(|c| u64::from_be_bytes(*c))
}

/// Whether `state` is that of a phone whose own list names this account key
/// and this card. A state that does not open is not; a store that fails is an
/// error, since what is kept may be the account.
pub(crate) fn kept_phone_is(
    store: &dyn SecureStore,
    state: &[u8],
    recovery: &tacenta_devicelist::RecoveryKey,
    key: &dyn AccountSigner,
) -> Result<bool> {
    use tacenta_devicelist::Signer as _;
    let opened = open_sealed(&KeyOnly::of(store)?, state).ok();
    let own = opened.and_then(|o| o.contacts?.own);
    Ok(own.is_some_and(|own| {
        key.public_key() == own.body.account_key && own.body.recovery == recovery.public()
    }))
}

/// A store's key alone, to read a state without judging or changing anything:
/// how old the state is does not matter to who reads it so, and this store's
/// counter is past any state's and is never raised.
pub(crate) struct KeyOnly(zeroize::Zeroizing<[u8; 32]>);

impl KeyOnly {
    /// Fails only as the store does, so that a later failure to open is the
    /// state's.
    pub(crate) fn of(store: &dyn SecureStore) -> Result<KeyOnly> {
        Ok(KeyOnly(zeroize::Zeroizing::new(store.wrap_key()?)))
    }
}

impl SecureStore for KeyOnly {
    fn wrap_key(&self) -> std::result::Result<[u8; 32], SecureStoreError> {
        Ok(*self.0)
    }
    fn rollback_counter(&self) -> std::result::Result<u64, SecureStoreError> {
        Ok(u64::MAX)
    }
    fn bump_rollback_counter(&self) -> std::result::Result<u64, SecureStoreError> {
        Ok(u64::MAX)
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
        STATE_VERSION_5 | STATE_VERSION_6 | STATE_VERSION_8 | STATE_VERSION_9 | STATE_VERSION_10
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
    let mut body = if matches!(version, STATE_VERSION_9 | STATE_VERSION_10) {
        let ad = if version == STATE_VERSION_10 {
            STATE_AD_V10
        } else {
            STATE_AD
        };
        decrypted = decrypt_under(&state_keys(&key), ad, body)
            .ok_or_else(|| Error::SecureStore("sealed state does not decrypt".into()))?;
        &decrypted[..]
    } else {
        body
    };
    // v8 carries, before the counter and under the same authenticator, the
    // batch handed over but not confirmed, its length, and the relay range of
    // the last batch handed over.
    let (handed, inbox, delivery) = if matches!(
        version,
        STATE_VERSION_8 | STATE_VERSION_9 | STATE_VERSION_10
    ) {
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
    // v10 carries the checked contacts just before the inbox, inside the
    // encrypted part.
    let contacts = if version == STATE_VERSION_10 {
        let short = || Error::SecureStore("sealed state missing its contacts".into());
        let at = body.len().checked_sub(4).ok_or_else(short)?;
        let (rest, len) = body.split_at(at);
        let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
        let at = rest.len().checked_sub(len).ok_or_else(short)?;
        let (rest, plain) = rest.split_at(at);
        body = rest;
        let contacts = contact_rules::Contacts::decode(plain)
            .ok_or_else(|| Error::SecureStore("sealed state contacts do not read".into()))?;
        Some(contacts)
    } else {
        None
    };
    // v6, v8 and v9 lead with the address the state was sealed for.
    let bound = if matches!(
        version,
        STATE_VERSION_6 | STATE_VERSION_8 | STATE_VERSION_9 | STATE_VERSION_10
    ) {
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
        contacts,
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
/// Sends `WitnessRecord`, which must be the first question to `directory`,
/// over a new connection. An `Older` answer counts only if its record verifies under
/// this device's own identity key, for `me`, at a generation above the one
/// presented; any other "older" answer is [`Witnessed::Unproven`]. A directory
/// that predates the request closes the connection without a response: that
/// is no verdict, never "older". Any other failure is an error.
async fn witness_generation<P: CryptoProvider>(
    party: &P,
    me: &DeviceAddr,
    generation: u64,
    directory: &mut Directory,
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
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Witnessed::NoVerdict(None)),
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
    relay: SocketAddr,
    /// `None` for a client that has no account (`connect*`).
    provisioning: Option<SocketAddr>,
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

/// A connected client: an identity, a way to ask the directory, an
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
    directory: Directory,
    relay: dial::Relay,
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
    /// The checked contacts, with the rules on (decision 0162); `None` with
    /// them off, as every head runs until the switch-over release. Saved
    /// encrypted in the sealed state (v10).
    contacts: Option<contact_rules::Contacts>,
    /// A fixed clock for the contacts, in minutes, for tests; `None` reads
    /// the system clock.
    contact_clock: Option<u64>,
    /// Senders reported unreadable and not read since (decision 0156): a
    /// further message from one, or a receipt, or a resend, is not reported
    /// again until one of theirs decrypts. In memory only.
    unreadable_from: HashSet<DeviceAddr>,
    /// Alerts not yet acknowledged, and the next id (decision 0162). In
    /// memory: a missed update is alerted again with the next message that
    /// claims it.
    alerts: Vec<EngineAlert>,
    next_alert: u64,
    #[cfg(feature = "test-signer")]
    tamper: FrameTamper,
    /// Call checks in progress, by `tenant/username`, and replies to send
    /// after the poll. In memory: a check outlives no restart.
    calls: HashMap<String, PendingCall>,
    call_replies: Vec<(String, tacenta_devicelist::CallMessage)>,
    /// A link in progress, on the phone or on the new device, and replies
    /// to send after the poll. In memory: a link outlives no restart.
    phone_link: Option<PhoneSideLink>,
    device_link: Option<DeviceSideLink>,
    /// On the new device: the minute the phone last stopped a link. A new
    /// code waits at least a minute after it (decision 0162), so the six
    /// numbers cannot be tried quickly over and over.
    link_stopped_at: Option<u64>,
    link_replies: Vec<(DeviceAddr, tacenta_devicelist::LinkMessage)>,
    /// On a phone: the digest of the records last sent to its computer, and
    /// to which. In memory: after a restart they are sent once more.
    records_sent: Option<(u32, [u8; 32])>,
    /// On a phone: the records its computer could not be sent, how many
    /// times they were tried, and the poll to try them again at.
    records_refused: Option<RecordsRefused>,
    /// Per contact, the device number each listed device is bound under,
    /// for the list version it was fetched for (decision 0162, increment
    /// 10). In memory: fetched again after a restart or a list change.
    device_numbers: HashMap<String, (u64, Vec<(u32, tacenta_core::crypto::IdentityEc)>)>,
    /// Per person, the minute their list was last fetched because the
    /// relay refused a send to every device of theirs (increment 13). In
    /// memory.
    refused_fetched_at: HashMap<String, u64>,
    /// A computer that signed out, or whose phone removed it: it saves only
    /// [`SIGNED_OUT_STATE`] and sends nothing (decision 0162, increment 11).
    signed_out: bool,
    /// The sign-out was the phone's: "This computer was signed out by your
    /// phone."
    removed_by_phone: bool,
    /// The new phone's side of a move, while it runs (increment 12). In
    /// memory: it holds the recovery key.
    move_in: Option<moving::MoveIn>,
    /// The old phone, after it approved a move: the new account key it
    /// waits to see published. In memory.
    moving_out: Option<[u8; tacenta_devicelist::KEY_LEN]>,
    /// The account moved to another phone and this one wiped itself
    /// ("This phone isn't your account any more.").
    moved_away: bool,
    /// The account was deleted, as this phone's person asked, and this one
    /// wiped itself (decision 0177).
    wiped: bool,
    /// When this phone last asked the directory whether its account moved,
    /// by the contact clock. In memory: once more after each start.
    moved_checked_at: Option<u64>,
    /// When a computer last asked the directory whether its list still
    /// names it, by the contact clock.
    listed_checked_at: Option<u64>,
    /// When the server last took a new session for this person's other
    /// device, the old one being broken, by the contact clock. In memory.
    healed_at: Option<u64>,
    /// When a contact's list was last fetched because a computer it names
    /// had lapsed, by the contact clock.
    lapse_fetched_at: HashMap<String, u64>,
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
    /// How many times the secure-storage counter must still be bumped for
    /// ratchet advances already made; a sealed export taken meanwhile binds
    /// the value it will reach. The state is saved first and the counter
    /// bumped after, never the other way round: a counter ahead of the saved
    /// state makes that state look rolled back, and the next start then drops
    /// every session. A receive's is bumped with the next poll or send
    /// (decision 0078, as amended for deferred acknowledgement), a send's
    /// once its state is saved and before the message goes.
    advances_due: u64,
    /// The store refused the last advance asked of it. It may have been made
    /// all the same, so [`settle_advances`](Self::settle_advances) looks
    /// before it asks again.
    advance_refused: bool,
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
    /// The push token this phone gave, sent again each time the relay
    /// connection is made again (decision 0162, increment 16). In memory
    /// only: the app gives it at each start.
    push: Option<PushToken>,
    /// Whether this relay connection stores what waits for this device
    /// sealed to its records key (metadata protection, M1): asked once per
    /// connection, before its first poll.
    records: Records,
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
        let mut directory = Directory::new(dialer, config.directory);
        let verdict = witness_generation(&party, &me, opened.generation, &mut directory).await?;
        let older = opened.stale || verdict.older().is_some();
        if !older {
            restore_prekeys_into(&mut party, &split)?;
        }
        // Not older: the restored store is used as before. Older: the
        // party holds no store, so this publishes a new one and replaces the
        // directory's pool with it.
        let mut client = Self::connect_on(config, party, dialer, directory).await?;
        client.contacts = opened.contacts.clone();
        client
            .adopt_restore(older, &verdict, opened.generation, &split)
            .await?;
        // Hold the store for the restored client's life: per-send commits are on
        // from here, so a future rollback is caught at send granularity.
        client.attach_secure_store(store)?;
        if older || matches!(verdict, Witnessed::NoVerdict(Some(_))) {
            // Older: the directory learns the new number, so the same copy
            // starts past it next time. No verdict before registering:
            // witness again now; an older answer here is handled as a later
            // one (`checkpoint`).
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
            self.sessions_dropped();
            // Past the generation the record showed, so that this copy and
            // the one that signed it are told apart from here on (0163).
            self.state_generation =
                self.past_older(generation.max(verdict.older().unwrap_or_default()));
        } else {
            self.restore_sessions(split.provider, split.sessions)
                .await?;
            self.restore = RestoreOutcome::Resumed;
            self.state_generation = generation;
        }
        Ok(())
    }

    /// A generation past every one this device had after an older copy of its
    /// state, `shown` being the highest it knows of: how many followed was
    /// lost with them, and its computer takes only records numbered higher
    /// than the last (decision 0176). By the clock, and always by a step
    /// larger than any device gets through. The same copy started once more
    /// is past the first time too: a restore tells the directory its new
    /// number, or, if that failed, the clock went on (unless the step was
    /// the larger).
    fn past_older(&self, shown: u64) -> u64 {
        const STEP: u64 = 1 << 20;
        const PER_MINUTE: u64 = 32;
        self.contact_minutes()
            .saturating_mul(PER_MINUTE)
            .max(shown.saturating_add(STEP))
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
    async fn deposit_prekeys(party: &mut P, directory: &mut Directory, me: &DeviceAddr) -> bool {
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
        let directory = Directory::new(dialer, config.directory);
        Self::connect_on(config, party, dialer, directory).await
    }

    /// [`connect_with_party`](Client::connect_with_party) on the directory
    /// the caller already asked (a sealed restore witnesses first).
    async fn connect_on(
        config: &Config,
        mut party: P,
        dialer: &Dialer,
        mut directory: Directory,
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
                relay: config.relay,
                provisioning: None,
                dialer: dialer.clone(),
            },
            origin: Origin::Directory,
            republish_pending: false,
            sign_in_required: false,
            unproven_older: 0,
            legacy_lookup: false,
            delivery: delivery::Delivery::default(),
            contacts: None,
            contact_clock: None,
            unreadable_from: HashSet::new(),
            alerts: Vec::new(),
            next_alert: 1,
            #[cfg(feature = "test-signer")]
            tamper: FrameTamper::default(),
            calls: HashMap::new(),
            call_replies: Vec::new(),
            phone_link: None,
            device_link: None,
            link_stopped_at: None,
            link_replies: Vec::new(),
            records_sent: None,
            records_refused: None,
            device_numbers: HashMap::new(),
            refused_fetched_at: HashMap::new(),
            signed_out: false,
            removed_by_phone: false,
            move_in: None,
            moving_out: None,
            moved_away: false,
            wiped: false,
            moved_checked_at: None,
            listed_checked_at: None,
            healed_at: None,
            lapse_fetched_at: HashMap::new(),
            host_saves: false,
            ack_due: None,
            advances_due: 0,
            advance_refused: false,
            handed: (0, 0),
            undecryptable: Vec::new(),
            unconfirmed: Vec::new(),
            state_sink: None,
            save_due: true,
            push: None,
            records: Records::Unasked,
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
        // Who a person checked is kept only sealed and encrypted.
        if self.contacts.is_some() {
            return Err(Error::InvalidArgument(
                "checked contacts are kept only in the sealed state",
            ));
        }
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
        let mut counter = store.rollback_counter().map_err(store_err)?;
        // An advance the store refused but made is still among those due:
        // not counted twice.
        if self.advance_refused {
            counter = self.counter_seen.load(std::sync::atomic::Ordering::SeqCst);
        }
        self.seal_state(&key, counter, unconfirmed).await
    }

    /// The sealed state under `key`, for a store whose counter is `counter`.
    async fn seal_state(&self, key: &[u8; 32], counter: u64, unconfirmed: bool) -> Result<Vec<u8>> {
        // Nothing that was signed out or wiped is sealed again, whoever asks.
        if self.signed_out {
            return Ok(SIGNED_OUT_STATE.to_vec());
        }
        // Bind the counter's *current* value — send/receive advanced it, so it
        // already reflects this state's ratchet position. Reading, not bumping,
        // is what closes the per-send window: a restore of any state older than
        // the latest send presents a counter below the store's high-water mark.
        // An advance not yet bumped is bound as if it were: the state is
        // already past it, and the bump follows (`advances_due`).
        let counter = counter.saturating_add(self.advances_due);
        let mut inner = zeroize::Zeroizing::new(Vec::new());
        put_lp(&mut inner, self.me.user.as_bytes());
        inner.extend_from_slice(&self.me.device.to_be_bytes());
        inner.extend_from_slice(&zeroize::Zeroizing::new(self.export_body_v3().await?));
        // v10: the checked contacts, just before the inbox.
        if let Some(contacts) = &self.contacts {
            let plain = zeroize::Zeroizing::new(
                contacts
                    .encode()
                    .ok_or(Error::Protocol("a checked contact does not encode"))?,
            );
            inner.extend_from_slice(&plain);
            inner.extend_from_slice(&(plain.len() as u32).to_be_bytes());
        }
        let inbox = encrypt_inbox(key, &zeroize::Zeroizing::new(self.inbox(unconfirmed)));
        inner.extend_from_slice(&inbox);
        inner.extend_from_slice(&(inbox.len() as u32).to_be_bytes());
        inner.extend_from_slice(&self.handed.0.to_be_bytes());
        inner.extend_from_slice(&self.handed.1.to_be_bytes());
        // All of it is encrypted, not only authenticated; the counter stays
        // outside the encryption, under the authenticator.
        let (version, ad) = if self.contacts.is_some() {
            (STATE_VERSION_10, STATE_AD_V10)
        } else {
            (STATE_VERSION_9, STATE_AD)
        };
        let mut payload = encrypt_under(&state_keys(key), ad, &inner);
        payload.extend_from_slice(&counter.to_be_bytes());
        let sealed = seal(key, self.state_generation, &payload);
        let mut out = Vec::with_capacity(2 + sealed.len());
        out.push(STATE_TAGGED);
        out.push(version);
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
        self.directory.hang_up();
        let verdict = witness_generation(
            &self.party,
            &self.me,
            self.state_generation,
            &mut self.directory,
        )
        .await?;
        match verdict {
            Witnessed::Fresh => {
                // A pending republish is retried; its failure is reported.
                self.republish().await?;
                Ok(DirResponse::Fresh)
            }
            Witnessed::Older { generation } => {
                self.recover_after_rollback(self.past_older(generation))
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

    /// Turn the checked-contact rules on (decision 0162): from now on this
    /// client sends only to accounts a person has checked, opens sessions
    /// only under the keys their lists name, and drops unread any message
    /// from another key. For good: the saved state carries it (v10), and
    /// only one thing turns it off: a first list the directory refuses
    /// while nobody is checked yet, which leaves the device as if it had
    /// never signed up as a phone. A phone does not sign in with such a
    /// state; finishing the sign-up, a move or a recovery turns the rules on.
    #[doc(hidden)]
    pub fn require_checked_contacts(&mut self) {
        if self.contacts.is_none() {
            self.contacts = Some(contact_rules::Contacts::default());
            self.save_due = true;
        }
    }

    /// This device's identity in the device-list form: the key a list
    /// names for it (decision 0162).
    #[doc(hidden)]
    pub fn identity_ec(&self) -> tacenta_core::crypto::IdentityEc {
        self.party.identity_ec()
    }

    /// This device's prekey store as it would be saved, for tests that a
    /// dropped message touched no key.
    #[doc(hidden)]
    pub fn prekey_store_bytes(&self) -> Option<Vec<u8>> {
        self.party.export_prekeys()
    }

    /// Whether the checked-contact rules are on.
    #[doc(hidden)]
    pub fn checks_contacts(&self) -> bool {
        self.contacts.is_some()
    }

    /// [`check_contact`](Self::check_contact), noting how and where, as
    /// the person said, with today's date. The note is shown, never
    /// trusted.
    #[doc(hidden)]
    pub fn check_contact_as(
        &mut self,
        list: tacenta_devicelist::SignedList,
        by: CheckedBy,
        met: Met,
    ) -> Result<()> {
        let user = list.body.user.clone();
        let day = u32::try_from(self.contact_minutes() / (24 * 60)).unwrap_or(u32::MAX);
        self.check_contact(list)?;
        if let Some(contacts) = self.contacts.as_mut() {
            contacts
                .notes
                .insert(user, contact_rules::CheckNote { by, met, day });
        }
        Ok(())
    }

    /// Record a person's check of `list` (decision 0162): the contact is
    /// created, or adopts `list` if already held. Refused with the rules
    /// off, and for a list the contact rules refuse (nothing changes then).
    /// A sealed save follows with the next send or poll.
    #[doc(hidden)]
    pub fn check_contact(&mut self, list: tacenta_devicelist::SignedList) -> Result<()> {
        self.refuse_on_computer()?;
        let clk = self.contact_minutes();
        let contacts = self
            .contacts
            .as_mut()
            .ok_or(Error::InvalidArgument("checked contacts are not on"))?;
        let user = list.body.user.clone();
        if contacts.is_blocked(&user) {
            return Err(BLOCKED);
        }
        contacts
            .check(list, clk)
            .map_err(|_| Error::InvalidArgument("the list was refused"))?;
        // A check (while call checks are barred, only a scan can make one)
        // starts this person's call-check runs again from none.
        contacts.call_runs.remove(&user);
        // The next poll passes the change on to the computer; a check by
        // scanning brings no mail, so a waiting receive is woken for it.
        self.mail.notify_one();
        // A device whose key the list no longer names gets nothing more:
        // what waits for its receipt leaves the outbox, since no receipt
        // from it will be read.
        let current = contacts.current(&user, clk).unwrap_or_default();
        let party = &self.party;
        let unlisted = |to: &DeviceAddr| {
            to.user == user
                && peer_address(to)
                    .ok()
                    .and_then(|peer| party.session_identity_ec(&peer))
                    .is_some_and(|key| !current.contains(&key))
        };
        self.delivery.outbox.retain(|p| !unlisted(&p.to));
        // The numbers were for the devices the earlier list named; a list
        // after a recovery may be at the same version under a new key.
        self.device_numbers.remove(&user);
        // Who this device trusts is session-affecting state (0078): a
        // restore from before the check is an older state.
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        Ok(())
    }

    /// Block a checked person, or undo it (decision 0176). Blocked, they
    /// are treated as nobody checked: what they send is dropped unopened,
    /// a send to them is refused, and what was still on its way to them is
    /// let go. They are not told. Only on the phone; its computer gets
    /// records without them.
    #[doc(hidden)]
    pub fn set_blocked(&mut self, user: &str, on: bool) -> Result<()> {
        self.refuse_on_computer()?;
        let contacts = self
            .contacts
            .as_mut()
            .ok_or_else(|| Error::NotChecked(user.to_owned()))?;
        if contacts.contact(user).is_none() {
            return Err(Error::NotChecked(user.to_owned()));
        }
        if contacts.is_blocked(user) == on {
            return Ok(());
        }
        if on {
            contacts.block(user);
            self.let_go_of(user);
        } else {
            contacts.unblock(user);
        }
        self.contacts_changed();
        Ok(())
    }

    /// Forget a checked person, blocked or not (decision 0176): as if
    /// nobody had checked them, until a person does again. What was on its
    /// way to them is let go. They are not told. Only on the phone; its
    /// computer gets records without them. Someone not checked is as they
    /// should be: a removal whose save failed can be asked for again.
    #[doc(hidden)]
    pub fn forget_contact(&mut self, user: &str) -> Result<()> {
        self.refuse_on_computer()?;
        if !self.contacts.as_mut().is_some_and(|c| c.forget(user)) {
            return Ok(());
        }
        self.let_go_of(user);
        let copy = |m: &Received| m.sent_to.as_deref() == Some(user);
        self.undelivered.retain(|m| !copy(m));
        self.unconfirmed.retain(|m| !copy(m));
        self.alerts.retain(|a| a.kind.user() != user);
        self.contacts_changed();
        Ok(())
    }

    /// Nothing more goes to `user`, and nothing of theirs is handed over.
    fn let_go_of(&mut self, user: &str) {
        self.calls.remove(user);
        self.call_replies.retain(|(to, _)| to != user);
        self.delivery.outbox.retain(|p| p.to.user != user);
        self.undelivered.retain(|m| m.from.user != user);
        // Handed over already, but still in the saved state.
        self.unconfirmed.retain(|m| m.from.user != user);
        self.undecryptable.retain(|u| u.from.user != user);
    }

    /// Whether what `user` sent before may still be handed over: with the
    /// rules on, only while they are checked and not blocked.
    pub(crate) fn hears(&self, user: &str) -> bool {
        user == self.me.user
            || self
                .contacts
                .as_ref()
                .is_none_or(|c| c.contact(user).is_some() && !c.is_blocked(user))
    }

    /// Whether a copy of what this person wrote to `user` elsewhere may
    /// still be handed over: not on the phone once `user` was removed.
    pub(crate) fn keeps_copies(&self, user: &str) -> bool {
        self.is_linked_computer()
            || self
                .contacts
                .as_ref()
                .is_none_or(|c| c.contact(user).is_some())
    }

    /// As for a check: a restore from before this is an older state, and
    /// the next poll passes the change on to the computer.
    fn contacts_changed(&mut self) {
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.mail.notify_one();
    }

    /// The contact held for `user` (`tenant/username`), if checked.
    #[doc(hidden)]
    pub fn checked_contact(&self, user: &str) -> Option<&tacenta_devicelist::Contact> {
        self.contacts.as_ref()?.contact(user)
    }

    /// New secret words for a new account, and the account id they belong
    /// to (decision 0162, sign-up). Nothing is kept: the app shows the words,
    /// has the user type them back ([`RecoveryWords::parse`] and compare),
    /// then calls [`publish_first_list`](Self::publish_first_list).
    ///
    /// [`RecoveryWords::parse`]: tacenta_devicelist::RecoveryWords::parse
    #[doc(hidden)]
    pub fn new_account_words(
        &self,
    ) -> (
        [u8; tacenta_devicelist::ACCOUNT_LEN],
        tacenta_devicelist::RecoveryWords,
    ) {
        use rand::RngCore as _;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut seed = [0u8; tacenta_devicelist::SEED_LEN];
        rng.fill_bytes(&mut seed);
        // The account id is made from the seed, so the words alone name the
        // account on a new phone (increment 12).
        let words = tacenta_devicelist::RecoveryWords::new_account(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        (words.account(), words)
    }

    /// Sign this phone's first device list with `signer` (the account key)
    /// and publish it (decision 0162, sign-up): version 1, this device as
    /// the phone, `words`' recovery key, for the server `deployment` names
    /// ([`tacenta_devicelist::deployment_id`]). The list is made this
    /// device's own, with the checked-contact rules on
    /// ([`prepare_first_list`](Self::prepare_first_list)), then saved and
    /// published ([`finish_first_list`](Self::finish_first_list)). Refused if this
    /// device already has a list; a list the signer did not sign as its key
    /// says changes nothing, and a failed save publishes nothing.
    #[doc(hidden)]
    pub async fn publish_first_list(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        words: &tacenta_devicelist::RecoveryWords,
        signer: &(dyn tacenta_devicelist::Signer + Sync),
    ) -> Result<()> {
        self.prepare_first_list(deployment, account, words, signer)?;
        self.finish_first_list().await
    }

    /// The first half of [`publish_first_list`](Self::publish_first_list):
    /// sign the list and hold it as this device's own, not yet published
    /// and not yet saved. From here the rules are on, and until
    /// [`finish_first_list`](Self::finish_first_list) succeeds this device
    /// shows no code, so it can neither check nor be checked. That call
    /// saves before it publishes; a caller that keeps state some other way
    /// saves in between.
    #[doc(hidden)]
    pub fn prepare_first_list(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        words: &tacenta_devicelist::RecoveryWords,
        signer: &(dyn tacenta_devicelist::Signer + Sync),
    ) -> Result<()> {
        use tacenta_devicelist::{
            Device, Label, ListBody, Role, SignError, SignedList, Signer as _,
        };
        self.ensure_signed_in()?;
        if self.contacts.as_ref().is_some_and(|c| c.own.is_some()) {
            return Err(Error::InvalidArgument("this account already has a list"));
        }
        let body = ListBody {
            deployment,
            account,
            user: self.me.user.clone(),
            version: 1,
            issued: self.list_date(),
            account_key: signer.public(),
            recovery: words.recovery_key().public(),
            devices: vec![Device {
                ident: self.party.identity_ec(),
                role: Role::Phone,
            }],
        };
        let bytes = body
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        // Nothing has changed yet whichever way the chip refuses. Declined
        // (a cancelled prompt) can be tried again; no key, or an answer that
        // is not a signature, cannot.
        let sig = signer.sign(Label::List, &bytes).map_err(|e| match e {
            SignError::Declined(_) => Error::StoreUnavailable(e.to_string()),
            SignError::DeviceNotSecureEnough(reason) => Error::DeviceNotSecureEnough(reason),
            SignError::DeviceLockChanged => Error::DeviceLockChanged,
            SignError::Malformed(_) => Error::Crypto(e.to_string()),
        })?;
        let list = SignedList { body, sig };
        if !list.self_signed() || !list.body.shaped() {
            return Err(Error::Crypto(
                "the account key did not sign the list as its key says".into(),
            ));
        }
        self.require_checked_contacts();
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.own = Some(list);
            contacts.own_stored = false;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        Ok(())
    }

    /// Publish the list [`prepare_first_list`](Self::prepare_first_list)
    /// saved, or adopt the directory's copy if it already holds this very
    /// list (the device stopped after publishing, before saving that it
    /// had), then save. Fetched by the account id the saved list names. Does
    /// nothing if the list is already known to be stored; refused if there
    /// is no list.
    #[doc(hidden)]
    pub async fn finish_first_list(&mut self) -> Result<()> {
        use tacenta_devicelist::{Publish, Published};
        self.ensure_signed_in()?;
        let (list, stored) = match self.contacts.as_ref() {
            Some(c) => match &c.own {
                Some(list) => (list.clone(), c.own_stored),
                None => return Err(Error::InvalidArgument("there is no list to publish")),
            },
            None => return Err(Error::InvalidArgument("there is no list to publish")),
        };
        if stored {
            return Ok(());
        }
        // Saved before it is published: a device that stops after
        // publishing must find the account id it fetches the list by.
        self.save_now().await?;
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &list.body.account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        match found {
            DirResponse::List { record } => {
                let held = Published::decode(&record)
                    .map_err(|_| Error::Protocol("the directory's list does not read"))?;
                if *held.current() != list {
                    return Err(Error::Directory(DirResponse::List { record }));
                }
            }
            DirResponse::NotFound => {
                let publish = Publish::List(list)
                    .encode()
                    .ok_or(Error::InvalidArgument("the list does not encode"))?;
                let party = &self.party;
                let outcome = self
                    .directory
                    .publish_list(&self.me, publish, |ch| {
                        party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
                    })
                    .await?;
                if let DirResponse::ListRefused(_) = outcome {
                    // Refused for good (the handle has another account,
                    // say): drop the list, and the rules too if nobody was
                    // checked, as if this device had never signed up as a
                    // phone. Kept, it would leave a device that can neither
                    // be checked nor send. A server that refuses can deny
                    // the sign-up, which it can anyway; it gains nothing. A
                    // phone checks nobody before its list is stored, so the
                    // kept words (increment 14b) go with the rules.
                    if let Some(contacts) = self.contacts.as_mut() {
                        contacts.own = None;
                        contacts.own_stored = false;
                        if contacts.users().next().is_none() {
                            self.contacts = None;
                        }
                    }
                    self.state_generation = self.state_generation.saturating_add(1);
                    self.save_due = true;
                    let _ = self.save_now().await;
                    return Err(Error::Directory(outcome));
                }
                if outcome != DirResponse::ListStored {
                    return Err(Error::Directory(outcome));
                }
            }
            other => return Err(Error::Directory(other)),
        }
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.own_stored = true;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        // Saved now, not with the next poll; if this save fails, the next
        // finish adopts the directory's copy.
        self.save_now().await
    }

    /// Whether this device saved a first list it has not yet seen stored:
    /// a sign-up to finish with [`finish_first_list`](Self::finish_first_list).
    #[doc(hidden)]
    pub fn first_list_pending(&self) -> bool {
        self.contacts
            .as_ref()
            .is_some_and(|c| c.own.is_some() && !c.own_stored)
    }

    /// Save to the app's sink now if anything is due, rather than with the
    /// next send or poll: for a change the person made (a check, the first
    /// list) that should not wait. A failed save is reported; what changed
    /// stays in memory and goes with the next save.
    #[doc(hidden)]
    pub async fn save_now(&mut self) -> Result<()> {
        if self.save_due
            && let Some(sink) = self.state_sink.clone()
        {
            let state = self.state_for_sink().await?;
            sink.save(&state).map_err(Error::StateSink)?;
            self.saved();
        }
        Ok(())
    }

    /// The sign-up's last step as an app calls it, any number of times:
    /// [`begin_first_list_by`](Self::begin_first_list_by), then
    /// [`finish_first_list`](Self::finish_first_list), which saves before
    /// it publishes. A second call after success does nothing, so a retry
    /// after an error, or a second tap, never meets "already has a list".
    #[doc(hidden)]
    pub async fn publish_first_list_by(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        words: &tacenta_devicelist::RecoveryWords,
        key: &dyn AccountSigner,
    ) -> Result<()> {
        self.begin_first_list_by(deployment, account, words, key)?;
        self.finish_first_list().await
    }

    /// Sign the first list with the phone's account key as the app holds
    /// it (a chip that signs whole messages in DER) and hold it, unsaved
    /// ([`prepare_first_list`](Self::prepare_first_list)). If this device
    /// already has a list, signs nothing, and only checks `key` is the one
    /// that list names. Every head's sign-up and resume go through this.
    #[doc(hidden)]
    pub fn begin_first_list_by(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        words: &tacenta_devicelist::RecoveryWords,
        key: &dyn AccountSigner,
    ) -> Result<()> {
        if self.first_list_key().is_some() {
            return self.check_first_list_key(key);
        }
        self.prepare_first_list(deployment, account, words, &ChipSigner(key))
    }

    /// Sign and publish this device's list again at the next version, with
    /// the same devices and keys, then keep it (saved). Linking and removing
    /// a computer will publish lists this way; until then it is how a
    /// contact's copy falls behind in tests and the harness. Refused if the
    /// first list is not yet stored, or `key` is not the one it names.
    #[doc(hidden)]
    pub async fn publish_next_list_by(&mut self, key: &dyn AccountSigner) -> Result<()> {
        self.ensure_signed_in()?;
        let Some(held) = self
            .contacts
            .as_ref()
            .and_then(|c| c.own.clone().filter(|_| c.own_stored))
        else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        self.check_first_list_key(key)?;
        let mut body = held.body.clone();
        body.version = body
            .version
            .checked_add(1)
            .ok_or(Error::InvalidArgument("the list's version is at its end"))?;
        body.issued = self.list_date().max(held.body.issued);
        self.publish_list_body_by(key, body).await
    }

    /// Sign `body` with the account key and publish it as the next list,
    /// then keep it (saved). The caller made `body` from the stored list.
    async fn publish_list_body_by(
        &mut self,
        key: &dyn AccountSigner,
        body: tacenta_devicelist::ListBody,
    ) -> Result<()> {
        let (list, publish) = Self::sign_list(key, body)?;
        let party = &self.party;
        let outcome = self
            .directory
            .publish_list(&self.me, publish, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        #[cfg(feature = "test-signer")]
        self.lose_answer()?;
        if outcome != DirResponse::ListStored {
            // Refused as stale after an earlier answer was lost: that list
            // is taken up, and if it says the same, this is done.
            let _ = self.catch_up_own_list().await;
            let done = self.own_list().is_some_and(|own| {
                let mut same = list.body.clone();
                same.issued = own.body.issued;
                own.body == same
            });
            return if done {
                self.save_now().await
            } else {
                Err(Error::Directory(outcome))
            };
        }
        self.keep_own_list(list).await
    }

    /// `body` signed by `key` (one face or finger), and its publication.
    pub(crate) fn sign_list(
        key: &dyn AccountSigner,
        body: tacenta_devicelist::ListBody,
    ) -> Result<(tacenta_devicelist::SignedList, Vec<u8>)> {
        use tacenta_devicelist::{Label, Publish, SignError, SignedList, Signer as _};
        let bytes = body
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        let sig = ChipSigner(key)
            .sign(Label::List, &bytes)
            .map_err(|e| match e {
                SignError::Declined(_) => Error::StoreUnavailable(e.to_string()),
                SignError::DeviceNotSecureEnough(reason) => Error::DeviceNotSecureEnough(reason),
                SignError::DeviceLockChanged => Error::DeviceLockChanged,
                SignError::Malformed(_) => Error::Crypto(e.to_string()),
            })?;
        let list = SignedList { body, sig };
        if !list.self_signed() {
            return Err(Error::Crypto(
                "the account key did not sign the list as its key says".into(),
            ));
        }
        let publish = Publish::List(list.clone())
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        Ok((list, publish))
    }

    /// Keep `list`, which the directory holds, as this phone's own (saved).
    pub(crate) async fn keep_own_list(
        &mut self,
        list: tacenta_devicelist::SignedList,
    ) -> Result<()> {
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.own = Some(list);
            contacts.own_stored = true;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        // As after a check: the computer gets this list with the records,
        // from the next poll.
        self.mail.notify_one();
        self.save_now().await
    }

    /// The account key this device's list names, published or not.
    fn first_list_key(&self) -> Option<[u8; tacenta_devicelist::KEY_LEN]> {
        Some(self.contacts.as_ref()?.own.as_ref()?.body.account_key)
    }

    /// Refused if this device has a list and `key` is not the key it names:
    /// a phone whose chip key changed cannot sign its lists any more, and
    /// only the recovery words move the account to a new key.
    #[doc(hidden)]
    pub fn check_first_list_key(&self, key: &dyn AccountSigner) -> Result<()> {
        match self.first_list_key() {
            Some(held) if key.public_key() != held => Err(Error::InvalidArgument(
                "this is not the account key this phone signed up with",
            )),
            _ => Ok(()),
        }
    }

    /// This device's own device list, once the directory holds it.
    #[doc(hidden)]
    pub fn own_list(&self) -> Option<&tacenta_devicelist::SignedList> {
        let contacts = self.contacts.as_ref()?;
        contacts.own.as_ref().filter(|_| contacts.own_stored)
    }

    /// The code this phone shows so a friend can check it (path A): its own
    /// list, `TACENTA-VERIFY:` and base45. `None` before the list exists.
    #[doc(hidden)]
    pub fn verify_code(&self) -> Option<String> {
        tacenta_devicelist::verify_code(self.own_list()?)
    }

    /// Check `user` (`tenant/username`) by scanning their code, `text`
    /// (decision 0162, path A). The code must be a check code, signed by the
    /// account key it names, for this server and for `user`; then the
    /// contact is held as [`check_contact`](Self::check_contact) says. Only
    /// once this device has its own list, and never for its own account.
    /// The other person must scan this device's code too before they can
    /// talk: until then they cannot send here, and what this device sends
    /// them is held off unread. A refused code changes nothing. Held in
    /// memory only; the facade's `confirm` saves it at once
    /// ([`save_now`](Self::save_now)).
    #[doc(hidden)]
    pub fn check_by_scan(&mut self, text: &str, user: &str) -> Result<()> {
        let list = self.read_check_code(text, user)?;
        self.check_contact_as(list, CheckedBy::Scan, Met::InPerson)
    }

    /// The list in `user`'s scanned check code, read as
    /// [`check_by_scan`](Self::check_by_scan) reads it, without holding it:
    /// for an app that shows who it is before the person confirms.
    #[doc(hidden)]
    pub fn read_check_code(
        &self,
        text: &str,
        user: &str,
    ) -> Result<tacenta_devicelist::SignedList> {
        self.refuse_on_computer()?;
        let own = self.own_list().ok_or(Error::InvalidArgument(
            "this account has no device list yet",
        ))?;
        if own.body.user == user {
            return Err(Error::InvalidArgument("this is your own account"));
        }
        tacenta_devicelist::read_verify_code(text, &own.body.deployment, user).map_err(Error::Check)
    }

    /// Every checked account, `tenant/username`, in order.
    #[doc(hidden)]
    pub fn checked_users(&self) -> Vec<String> {
        self.contacts
            .as_ref()
            .map_or_else(Vec::new, |c| c.users().cloned().collect())
    }

    /// Every checked account in order, with how, where and the day it was
    /// last checked (`None` for a check kept before notes were). Shown
    /// only.
    #[doc(hidden)]
    pub fn checked(&self) -> Vec<Checked> {
        let Some(c) = self.contacts.as_ref() else {
            return Vec::new();
        };
        c.users()
            .map(|user| {
                let note = c.notes.get(user);
                Checked {
                    user: user.clone(),
                    by: note.map(|n| n.by),
                    met: note.map(|n| n.met),
                    on: note.map(|n| civil_date(n.day)),
                    held: c.is_held(user),
                    blocked: c.is_blocked(user),
                }
            })
            .collect()
    }

    /// The version of `user`'s list this device holds, if they are checked.
    #[doc(hidden)]
    pub fn held_list_version(&self, user: &str) -> Option<u64> {
        self.contacts.as_ref()?.held_version(user)
    }

    /// Contacts' lists fetched because a message claimed a newer one. In
    /// memory.
    #[doc(hidden)]
    pub fn list_fetches(&self) -> u64 {
        self.contacts.as_ref().map_or(0, |c| c.fetches)
    }

    /// Whether this device's next message to `user` carries its list: it
    /// has one, and `user` has not said they hold it. `None` with the rules
    /// off.
    #[doc(hidden)]
    pub fn attaches_list_to(&self, user: &str) -> Option<bool> {
        let contacts = self.contacts.as_ref()?;
        Some(contacts.own.as_ref().is_some_and(|own| {
            contacts
                .their_view
                .get(user)
                .is_none_or(|held| *held < own.body.version)
        }))
    }

    /// The card (recovery key) this device holds for the checked `user`:
    /// whose words it would take a recovery or a handover from (tests).
    #[doc(hidden)]
    pub fn held_card(&self, user: &str) -> Option<[u8; tacenta_devicelist::KEY_LEN]> {
        Some(self.contacts.as_ref()?.contact(user)?.held().body.recovery)
    }

    /// Change what this device's frames carry, as a relay could on the way
    /// (tests only): see [`FrameTamper`].
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub fn tamper_frames(&mut self, tamper: FrameTamper) {
        self.tamper = tamper;
    }

    /// The connection lost after a publication, before its answer.
    #[cfg(feature = "test-signer")]
    pub(crate) fn lose_answer(&mut self) -> Result<()> {
        if std::mem::take(&mut self.tamper.lose_answer) {
            return Err(Error::Io(std::io::ErrorKind::ConnectionReset.into()));
        }
        Ok(())
    }

    /// Send this device's records to `to` as a phone sends them to its
    /// computer, with `own` (anyone's list, copied) as the own list (tests
    /// only): a contact posing as the phone.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn send_records_for_tests(
        &mut self,
        to: &DeviceAddr,
        own: tacenta_devicelist::SignedList,
    ) -> Result<()> {
        let mut forged = self
            .contacts
            .clone()
            .ok_or(Error::InvalidArgument("no records"))?;
        forged.own = Some(own);
        forged.own_stored = true;
        let records = forged
            .records(self.records_number())
            .ok_or(Error::InvalidArgument("no records"))?;
        let save = None::<fn(Vec<u8>) -> std::future::Ready<Result<()>>>;
        self.send_unkept(to, delivery::records(&records), save)
            .await
    }

    /// The sizes of the ciphertexts waiting in the outbox, oldest first, as
    /// the relay was given them (tests of padding only).
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub fn outbox_sizes(&self) -> Vec<usize> {
        self.delivery
            .outbox
            .iter()
            .map(|p| p.ciphertext.len())
            .collect()
    }

    /// The copies waiting for this person's other device, oldest first, as
    /// they go to the server (tests only).
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub fn waiting_copies(&self) -> Vec<Vec<u8>> {
        self.delivery
            .copies
            .iter()
            .map(|c| c.bytes.clone())
            .collect()
    }

    /// Send `to` the plaintext `frame` as it is, encrypted, as a changed
    /// client could (tests only).
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn send_frame_for_tests(&mut self, to: &DeviceAddr, frame: &[u8]) -> Result<()> {
        let save = None::<fn(Vec<u8>) -> std::future::Ready<Result<()>>>;
        self.send_unkept(to, frame.to_vec(), save).await
    }

    /// Messages dropped unread for coming from a key no checked list names.
    /// In memory only.
    #[doc(hidden)]
    pub fn dropped_unchecked(&self) -> u64 {
        self.contacts.as_ref().map_or(0, |c| c.dropped)
    }

    /// Fix the contacts' clock at `minutes`, or back to the system clock.
    #[doc(hidden)]
    pub fn set_contact_clock(&mut self, minutes: Option<u64>) {
        self.contact_clock = minutes;
    }

    /// Move the contact clock on by `minutes` from where it is now; it then
    /// stands still. For tests and the harness.
    #[doc(hidden)]
    pub fn advance_contact_clock(&mut self, minutes: u64) {
        self.contact_clock = Some(self.contact_minutes().saturating_add(minutes));
    }

    fn contact_minutes(&self) -> u64 {
        self.contact_clock
            .unwrap_or_else(contact_rules::minutes_now)
    }

    /// The date this device's lists carry: the start of the day, in the
    /// contact clock's minutes (decision 0172). A list is kept by the server
    /// and seen by every contact, so it says the day someone added, kept or
    /// removed a computer, moved or made a new card, not the minute. The
    /// lapse (14 days) and the reminders count from it, so they may come up
    /// to a day sooner.
    pub(crate) fn list_date(&self) -> u64 {
        self.contact_minutes() / LIST_DATE_MINUTES * LIST_DATE_MINUTES
    }

    /// `core` in the frame lists travel in, for `user`, with the rules on;
    /// `core` as it is with them off. This device's list goes along unless
    /// `user` said they hold it.
    fn wrap_for(&self, user: &str, core: Vec<u8>) -> Result<Vec<u8>> {
        let Some(contacts) = &self.contacts else {
            return Ok(core);
        };
        let own = contacts.own.as_ref();
        let frame = list_frame::Frame {
            sender_version: own.map_or(0, |l| l.body.version),
            held_of_recipient: contacts.held_version(user).unwrap_or(0),
            list: own
                .filter(|_| self.attaches_list_to(user) == Some(true))
                .cloned(),
            // Until `user` holds the list, the handover that moved the
            // account to it goes with it (increment 12).
            handover: contacts
                .handover_for_own()
                .filter(|_| self.attaches_list_to(user) == Some(true))
                .cloned(),
            core,
        };
        #[cfg(feature = "test-signer")]
        let frame = {
            let mut frame = frame;
            if self.tamper.strip_list {
                frame.list = None;
            }
            if let Some(claim) = self.tamper.claim_version {
                frame.sender_version = claim;
            }
            if let Some(list) = &self.tamper.attach {
                frame.list = Some(list.clone());
            }
            if let Some(h) = &self.tamper.attach_handover {
                frame.handover = Some(h.clone());
            }
            frame
        };
        // MAX_MESSAGE_BYTES leaves room for the frame with its list.
        frame
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))
    }

    /// The core ciphertext in `payload` from `user`, taking what its frame
    /// carries. A payload that is not a frame is the ciphertext itself, with
    /// nothing claimed: a core message starts with its version byte 0x01,
    /// never the frame's "M". That is no weaker than requiring the frame,
    /// since the relay can rewrite the versions in one anyway; either way
    /// the listing check that follows still decides what is read. A frame
    /// from someone nobody checked, or read with the rules off, gives its
    /// ciphertext only.
    fn unframe(&mut self, user: &str, payload: &[u8]) -> Vec<u8> {
        let clk = self.contact_minutes();
        let Some(frame) = list_frame::Frame::decode(payload) else {
            return payload.to_vec();
        };
        // A computer whose phone moved: the new phone's messages carry the
        // handover; only the held keys decide whether it is taken.
        if user == self.me.user
            && self.is_linked_computer()
            && let (Some(list), Some(h)) = (&frame.list, &frame.handover)
        {
            self.follow_handover(list.clone(), h);
        }
        let Some(contacts) = self.contacts.as_mut() else {
            return frame.core;
        };
        if contacts.held_version(user).is_none() {
            return frame.core;
        }
        contacts
            .their_view
            .insert(user.to_owned(), frame.held_of_recipient);
        let before = contacts.computers(user);
        if let Some(list) = frame.list
            && let Ok(true) = contacts.take_attached(user, list, frame.handover.as_ref(), clk)
        {
            self.state_generation = self.state_generation.saturating_add(1);
            self.save_due = true;
            self.note_added_computer(user, &before);
        }
        // Only a fetch clears a claim: a resend arriving late with an older
        // version must not cancel a newer one.
        if let Some(contacts) = self.contacts.as_mut()
            && frame.sender_version > contacts.held_version(user).unwrap_or(0)
        {
            let claim = contacts.claimed.entry(user.to_owned()).or_insert(0);
            *claim = (*claim).max(frame.sender_version);
        }
        frame.core
    }

    /// If `user`'s held list names a computer that has lapsed here, fetch
    /// their list (at most once an hour), so a renewal the phone published
    /// without a message to this device still counts. No alert: a computer
    /// nobody renewed lapses as it should.
    async fn fetch_if_computer_lapsed(&mut self, user: &str) {
        let clk = self.contact_minutes();
        let Some(c) = self.contacts.as_ref() else {
            return;
        };
        let current = c.current(user, clk).unwrap_or_default();
        let lapsed = c.computers(user).iter().any(|k| !current.contains(k));
        let due = self
            .lapse_fetched_at
            .get(user)
            .is_none_or(|at| clk.saturating_sub(*at) >= FETCH_EVERY_MINUTES);
        let Some(account) = c.contact(user).map(|h| h.held().body.account) else {
            return;
        };
        if !lapsed || !due {
            return;
        }
        let _ = self.fetch_and_replay(user, account, clk).await;
        self.lapse_fetched_at.insert(user.to_owned(), clk);
    }

    /// Fetch `user`'s list for `account` and replay it: whether anything
    /// newer was taken. An error is no answer, which says nothing about them.
    async fn fetch_and_replay(
        &mut self,
        user: &str,
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        clk: u64,
    ) -> Result<bool> {
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(user, &account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        if found == DirResponse::RateLimited {
            return Err(Error::Directory(found));
        }
        let Some(c) = self.contacts.as_mut() else {
            return Ok(false);
        };
        let before = c.computers(user);
        let was_held = c.is_held(user);
        let DirResponse::List { record } = found else {
            return Ok(false);
        };
        let Ok(published) = tacenta_devicelist::Published::decode(&record) else {
            return Ok(false);
        };
        let moved = c.replay(user, &published, clk);
        let now_held = c.is_held(user);
        if now_held && !was_held {
            // A recovery the held recovery key signed (increment 13). What
            // waits for the old devices' receipts leaves the outbox when a
            // person checks the new list.
            self.alert(AlertKind::NewPhone {
                user: user.to_owned(),
            });
        }
        if moved || now_held != was_held {
            self.state_generation = self.state_generation.saturating_add(1);
            self.save_due = true;
            self.note_added_computer(user, &before);
            return Ok(true);
        }
        Ok(false)
    }

    /// For each contact whose messages claimed a newer list than the one
    /// held, at most once an hour each: fetch it from the directory and
    /// replay it. If it is still behind the claim after that (the fetch
    /// failed, or the directory gave an older list), alert the person.
    /// Never fails the poll: a lost fetch is the alert, and the next
    /// contact's then waits for the next poll.
    async fn fetch_claimed(&mut self) {
        let clk = self.contact_minutes();
        let due: Vec<(String, u64, [u8; tacenta_devicelist::ACCOUNT_LEN])> = match &self.contacts {
            None => return,
            Some(c) => c
                .claimed
                .iter()
                .filter(|(user, _)| {
                    c.fetched_at
                        .get(*user)
                        .is_none_or(|at| clk.saturating_sub(*at) >= FETCH_EVERY_MINUTES)
                })
                .filter_map(|(user, claim)| {
                    Some((user.clone(), *claim, c.contact(user)?.held().body.account))
                })
                .collect(),
        };
        for (user, claim, account) in due {
            let answered = self.fetch_and_replay(&user, account, clk).await.is_ok();
            // Counted once it is over: a poll dropped meanwhile asks again.
            let Some(c) = self.contacts.as_mut() else {
                return;
            };
            c.fetched_at.insert(user.clone(), clk);
            c.fetches = c.fetches.saturating_add(1);
            c.claimed.remove(&user);
            if c.held_version(&user).unwrap_or(0) < claim {
                self.alert(AlertKind::ListUpdateMissed { user });
            }
            if !answered {
                return;
            }
        }
    }

    /// Start checking `user` (`tenant/username`) on a video call: both
    /// people start within 10 minutes, then each phone shows six numbers
    /// ([`call_check_code`](Self::call_check_code)) for one to read aloud and
    /// the other to type ([`confirm_call_check`](Self::confirm_call_check)).
    /// Needs this phone's list published. Refused for this phone's own user,
    /// and for someone only scanning works for: a call check with them did
    /// not match, or ran [`contact_rules::MAX_CALL_RUNS`] times without a
    /// match since they were last checked (scan codes instead).
    ///
    /// Starting again replaces a check in progress. Each start, finished or
    /// not, counts as a run: a server in the middle that quietly stops the
    /// checks it would lose gets no more chances than that.
    #[doc(hidden)]
    pub async fn start_call_check(&mut self, user: &str) -> Result<()> {
        use rand::TryRngCore as _;
        self.ensure_signed_in()?;
        self.refuse_on_computer()?;
        if self.contacts.as_ref().is_some_and(|c| c.is_blocked(user)) {
            return Err(BLOCKED);
        }
        if self.only_scanning(user) {
            return Err(Error::InvalidArgument(
                "a call check with this person did not work: scan codes instead",
            ));
        }
        let Some(own) = self
            .contacts
            .as_ref()
            .and_then(|c| c.own.clone().filter(|_| c.own_stored))
        else {
            return Err(Error::InvalidArgument(
                "this account has no device list yet",
            ));
        };
        let mut nonce = [0u8; tacenta_devicelist::NONCE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto("the operating system's random source failed".into()))?;
        let deployment = own.body.deployment;
        let (check, first) = tacenta_devicelist::CallCheck::start(deployment, own, user, nonce)
            .ok_or(Error::InvalidArgument("you cannot check yourself"))?;
        let sent = self.send_call(user, &first).await;
        self.or_signed_out(sent).await?;
        // The initiator's run is its open, counted once it is sent (a check
        // whose open was refused is not kept, so it gives nobody a chance);
        // the responder counts each open it answers.
        self.count_call_runs(user, check.runs());
        let started = self.contact_minutes();
        self.calls.insert(
            user.to_owned(),
            PendingCall {
                check,
                started,
                tries: 0,
            },
        );
        Ok(())
    }

    /// The six numbers to read aloud for the call check with `user`, once
    /// both phones have swapped what they need; `None` before.
    #[doc(hidden)]
    pub fn call_check_code(&self, user: &str) -> Option<String> {
        let pending = self.calls.get(user)?;
        pending.check.code().map(tacenta_devicelist::show_code)
    }

    /// The numbers this person heard from `user`, typed. A match checks
    /// `user`, as a scan would. A first mismatch may be typed again; a
    /// second ends the check, and from then on only scanning works for
    /// `user`.
    #[doc(hidden)]
    pub fn confirm_call_check(&mut self, user: &str, typed: &str) -> Result<CallOutcome> {
        self.refuse_on_computer()?;
        let Some(pending) = self.calls.get_mut(user) else {
            return Err(Error::InvalidArgument(
                "no call check with this person is running",
            ));
        };
        let matched = match pending.check.matches(typed) {
            Ok(m) => m,
            Err(tacenta_devicelist::CallError::NotSixDigits) => {
                return Err(Error::InvalidArgument("type the six numbers you heard"));
            }
            Err(_) => {
                return Err(Error::InvalidArgument(
                    "the numbers are not ready yet: wait for both phones",
                ));
            }
        };
        if matched {
            let list = pending
                .check
                .their_list()
                .cloned()
                .ok_or(Error::Protocol("a matched check has the other list"))?;
            self.check_contact_as(list, CheckedBy::Call, Met::Video)?;
            self.calls.remove(user);
            return Ok(CallOutcome::Checked);
        }
        pending.tries += 1;
        if pending.tries < 2 {
            return Ok(CallOutcome::TryAgain);
        }
        self.calls.remove(user);
        self.lock_to_scanning(user);
        Ok(CallOutcome::NoMatch)
    }

    /// Whether only scanning works for `user`: their call-check runs are
    /// used up.
    fn only_scanning(&self, user: &str) -> bool {
        self.contacts.as_ref().is_some_and(|c| {
            c.call_runs.get(user).copied().unwrap_or(0) >= contact_rules::MAX_CALL_RUNS
        })
    }

    /// Count `runs` more call-check runs with `user`, up to the most, kept
    /// with the next save.
    fn count_call_runs(&mut self, user: &str, runs: u32) {
        let Some(contacts) = self.contacts.as_mut() else {
            return;
        };
        if runs == 0 {
            return;
        }
        let now = contacts.call_runs.get(user).copied().unwrap_or(0);
        let next = u32::from(now)
            .saturating_add(runs)
            .min(u32::from(contact_rules::MAX_CALL_RUNS)) as u8;
        if next == now {
            return;
        }
        contacts.call_runs.insert(user.to_owned(), next);
        while contacts.call_runs.len() > contact_rules::MAX_CALL_PEOPLE as usize {
            contacts.call_runs.pop_first();
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
    }

    /// Only scanning works for `user` from now on, kept with the next save.
    fn lock_to_scanning(&mut self, user: &str) {
        self.count_call_runs(user, u32::from(contact_rules::MAX_CALL_RUNS));
    }

    /// A call check's message from `user`. Taken only while this person is
    /// checking `user` and within 10 minutes of starting; anything else is
    /// dropped unread. A message out of order (a repeat, or one for an
    /// earlier run) is ignored. A new open (the other person started again)
    /// is a new run: counted, and answered only while runs are left. A list
    /// that is not `user`'s, or a reveal that breaks its commitment, ends
    /// the check; the broken commitment is someone in the middle, so only
    /// scanning works for `user` after it.
    fn take_call(&mut self, user: &str, bytes: &[u8]) {
        use tacenta_devicelist::{CallError, CallMessage};
        let now = self.contact_minutes();
        let Some(pending) = self.calls.get_mut(user) else {
            return;
        };
        if now.saturating_sub(pending.started) > CALL_WINDOW_MINUTES {
            self.calls.remove(user);
            return;
        }
        let Some(msg) = CallMessage::decode(bytes) else {
            return;
        };
        let before = pending.check.runs();
        let received = pending.check.receive(msg);
        let new_runs = pending.check.runs().saturating_sub(before);
        if new_runs > 0 {
            if self.only_scanning(user) {
                self.calls.remove(user);
                return;
            }
            self.count_call_runs(user, new_runs);
        }
        match received {
            Ok(Some(reply)) => self.call_replies.push((user.to_owned(), reply)),
            Ok(None) | Err(CallError::OutOfOrder) => {}
            Err(CallError::CommitmentBroken) => {
                self.calls.remove(user);
                self.lock_to_scanning(user);
            }
            Err(_) => {
                self.calls.remove(user);
            }
        }
    }

    /// Send the replies a poll's call messages called for. A reply that
    /// cannot be sent ends nothing: the other phone's next ready or the
    /// person starting again recovers it.
    async fn send_call_replies(&mut self) {
        while let Some((user, msg)) = self.call_replies.first().cloned() {
            let _ = self.send_call(&user, &msg).await;
            self.call_replies.remove(0);
        }
    }

    /// A call check's message to `user`'s phone, outside any session.
    async fn send_call(&mut self, user: &str, msg: &tacenta_devicelist::CallMessage) -> Result<()> {
        #[cfg(feature = "test-signer")]
        let changed;
        #[cfg(feature = "test-signer")]
        let msg = match msg {
            tacenta_devicelist::CallMessage::Reveal { r_a, r_b } if self.tamper.break_reveal => {
                let mut r_a = *r_a;
                r_a[0] ^= 1;
                changed = tacenta_devicelist::CallMessage::Reveal { r_a, r_b: *r_b };
                &changed
            }
            m => m,
        };
        let mut payload = CALL_PREFIX.to_vec();
        payload.extend(
            msg.encode()
                .ok_or(Error::InvalidArgument("the list does not encode"))?,
        );
        let request = encode_request(&Request::Send {
            to: DeviceAddr::new(user, 1),
            envelope: Envelope {
                kind: Kind::Dm,
                payload,
            },
        });
        match decode_response(&self.relay.request(&request).await?) {
            Some(Response::Ok) => Ok(()),
            Some(Response::TooLarge) => Err(Error::Relay(RelayRefusal::TooLarge)),
            Some(Response::QueueFull) => Err(Error::Relay(RelayRefusal::QueueFull)),
            Some(Response::UnknownRecipient) => Err(Error::Relay(RelayRefusal::UnknownRecipient)),
            _ => Err(Error::Protocol("send was not accepted")),
        }
    }

    /// The phone: start linking the computer whose code the person scanned
    /// (decision 0162, increment 9). Needs this phone's list stored. The
    /// code must be a computer's link code for this account on this server
    /// ([`Error::Link`] otherwise, nothing sent). The computer's identity is
    /// the server's answer for the device the code names; the code's HMAC
    /// makes a wrong answer fail on the computer. Starting again replaces a
    /// link in progress.
    #[doc(hidden)]
    pub async fn start_link(&mut self, code: &str) -> Result<()> {
        let started = self
            .start_link_kind(code, tacenta_devicelist::LinkKind::Computer)
            .await;
        self.or_signed_out(started).await
    }

    /// The phone: start moving the account to the new phone whose `phone`
    /// code the person scanned at "Move to a new phone" (increment 12). As
    /// [`start_link`](Self::start_link) otherwise; a computer's code is
    /// refused here, as a new phone's is there.
    #[doc(hidden)]
    pub async fn start_move(&mut self, code: &str) -> Result<()> {
        let started = self
            .start_link_kind(code, tacenta_devicelist::LinkKind::Phone)
            .await;
        self.or_signed_out(started).await
    }

    async fn start_link_kind(
        &mut self,
        code: &str,
        kind: tacenta_devicelist::LinkKind,
    ) -> Result<()> {
        use rand::TryRngCore as _;
        use tacenta_devicelist::{PhoneLink, read_link_code};
        self.ensure_signed_in()?;
        self.refuse_on_computer()?;
        // A computer or a new phone needs the words written down first.
        self.refuse_before_backup()?;
        // The list to sign at the end follows the one held now, so it must
        // be the newest: one this phone published but did not keep, too.
        let _ = self.catch_up_own_list().await;
        let Some(own) = self
            .contacts
            .as_ref()
            .and_then(|c| c.own.clone().filter(|_| c.own_stored))
        else {
            return Err(Error::InvalidArgument(
                "this account has no device list yet",
            ));
        };
        let code = read_link_code(code.trim(), kind, &own.body.deployment, &own.body.user)
            .map_err(Error::Link)?;
        let computer = DeviceAddr::new(&own.body.user, code.device);
        if computer == self.me {
            return Err(Error::InvalidArgument("this is this phone's own code"));
        }
        // The code of the link under way, scanned again: go on with that
        // link. The other device answers one scan of a code, so a new link
        // on it would wait for ever; the tries and the time stay as they are.
        // Only the very same code: one of the other kind would have the
        // person approve something else than the screen says.
        if let Some(p) = self
            .phone_link
            .as_ref()
            .filter(|p| p.link.is_of(&code) && !p.link.stopped())
        {
            if p.link.ready_to_type() {
                return Ok(());
            }
            // The hello may not have arrived. The same one again: the other
            // device takes no other, and gives it the same answer.
            let hello = p.hello.clone();
            return self.send_link(&computer, &hello).await;
        }
        let identity = match self.lookup_peer(&computer).await? {
            DirResponse::Found { identity, .. } => identity,
            other => return Err(Error::Directory(other)),
        };
        let ident: [u8; 32] = identity
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("the directory's identity is not a key"))?;
        let mut listed = [0x05; tacenta_devicelist::IDENT_LEN];
        listed[1..].copy_from_slice(&ident);
        let mut r_p = [0u8; tacenta_devicelist::LINK_NONCE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut r_p)
            .map_err(|_| Error::Crypto("the operating system's random source failed".into()))?;
        let (link, hello) = PhoneLink::start(code, &own, listed, r_p).map_err(Error::Link)?;
        // Kept before it is sent: if the send fails, the hello may have
        // arrived all the same.
        self.phone_link = Some(PhoneSideLink {
            link,
            hello: hello.clone(),
            computer: computer.clone(),
            started: self.contact_minutes(),
            sealed_in: None,
        });
        self.send_link(&computer, &hello).await
    }

    /// The phone: whether the computer answered and the person can type
    /// the numbers it shows. Also true once the link's time is over, so that
    /// typing says so instead of the person waiting for ever.
    #[doc(hidden)]
    pub fn link_ready(&self) -> bool {
        // A new phone's proposal must be in first: the old phone opens it
        // as soon as the numbers match.
        self.phone_link.as_ref().is_some_and(|l| {
            self.link_is_late(l)
                || (l.link.ready_to_type()
                    && (l.link.kind() == tacenta_devicelist::LinkKind::Computer
                        || l.sealed_in.is_some()))
        })
    }

    /// The phone: whether `link`'s time is over by this phone's clock.
    fn link_is_late(&self, link: &PhoneSideLink) -> bool {
        self.contact_minutes().saturating_sub(link.started) > tacenta_devicelist::LINK_WAIT_MINUTES
    }

    /// The phone: the computer its own list names, for the line the phone
    /// always shows ("Your computer"); `None` on a computer or with none.
    /// Its number is 0 until the directory gives it: a computer on the list
    /// is shown whatever the server says.
    #[doc(hidden)]
    pub fn linked_computer(&self) -> Option<DeviceAddr> {
        if self.is_linked_computer() {
            return None;
        }
        let names_one = self
            .own_list()?
            .body
            .devices
            .iter()
            .any(|d| d.role == tacenta_devicelist::Role::Computer);
        let device = self.contacts.as_ref()?.own_computer.unwrap_or(0);
        names_one.then(|| DeviceAddr::new(&self.me.user, device))
    }

    /// The phone: whether to show "Stay signed in on [name]?", a week after
    /// its list was last dated, while it lists a computer (decision 0162,
    /// increment 11).
    #[doc(hidden)]
    pub fn renewal_due(&self) -> bool {
        self.linked_computer().is_some()
            && self.own_list().is_some_and(|l| {
                self.contact_minutes().saturating_sub(l.body.issued) >= RENEW_ASK_MINUTES
            })
    }

    /// The phone: keep its computer signed in for 14 days from today, by
    /// signing the same list again at the next version, dated today, with the
    /// account key. Contacts take it from the phone's or the computer's
    /// next message, or fetch it when the computer lapses at them.
    #[doc(hidden)]
    pub async fn keep_computer_signed_in(&mut self, key: &dyn AccountSigner) -> Result<()> {
        self.refuse_on_computer()?;
        if self.linked_computer().is_none() {
            return Err(Error::InvalidArgument(
                "there is no computer to keep signed in",
            ));
        }
        self.publish_next_list_by(key).await
    }

    /// The phone: remove its computer, by signing the next list without
    /// it. Each contact stops talking with the computer as soon as it takes
    /// that list; the server stops relaying for it at once; the computer
    /// signs itself out when it sees the list.
    #[doc(hidden)]
    pub async fn remove_computer(&mut self, key: &dyn AccountSigner) -> Result<()> {
        use tacenta_devicelist::Role;
        self.ensure_signed_in()?;
        self.refuse_on_computer()?;
        let Some(held) = self
            .contacts
            .as_ref()
            .and_then(|c| c.own.clone().filter(|_| c.own_stored))
        else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        if !held.body.devices.iter().any(|d| d.role == Role::Computer) {
            return Err(Error::InvalidArgument("there is no computer to remove"));
        }
        self.check_first_list_key(key)?;
        let body = self.without_computer(&held.body)?;
        self.publish_list_body_by(key, body).await?;
        self.computer_gone().await
    }

    /// The list that follows `held` with its computer taken off.
    pub(crate) fn without_computer(
        &self,
        held: &tacenta_devicelist::ListBody,
    ) -> Result<tacenta_devicelist::ListBody> {
        let mut body = held.clone();
        body.devices
            .retain(|d| d.role != tacenta_devicelist::Role::Computer);
        body.version = body
            .version
            .checked_add(1)
            .ok_or(Error::InvalidArgument("the list's version is at its end"))?;
        body.issued = self.list_date().max(held.issued);
        Ok(body)
    }

    /// The directory holds a list without the computer: forget it here.
    pub(crate) async fn computer_gone(&mut self) -> Result<()> {
        if let Some(c) = self.contacts.as_mut() {
            c.own_computer = None;
        }
        self.delivery.no_copies();
        self.forget_records_sent();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await
    }

    /// A computer: ask the directory, at most once a minute, whether its
    /// account's list still names it. A newer list under the same account
    /// key that does not signs it out, as its phone's doing.
    #[doc(hidden)]
    pub async fn check_still_listed(&mut self) -> Result<()> {
        if !self.is_linked_computer() || self.signed_out {
            return Ok(());
        }
        let clk = self.contact_minutes();
        if self
            .listed_checked_at
            .is_some_and(|at| clk.saturating_sub(at) < LISTED_CHECK_MINUTES)
        {
            return Ok(());
        }
        let Some(own) = self.own_list().cloned() else {
            return Ok(());
        };
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &own.body.account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await;
        // Counted once it is over: a poll dropped meanwhile asks again.
        self.listed_checked_at = Some(clk);
        let record = match found? {
            DirResponse::List { record } => record,
            DirResponse::RateLimited => return Err(Error::Directory(DirResponse::RateLimited)),
            _ => return Ok(()),
        };
        let Ok(published) = tacenta_devicelist::Published::decode(&record) else {
            return Ok(());
        };
        let newest = published.current();
        let me = self.party.identity_ec();
        // The phone moved: follow its handover from the record, if the held
        // keys accept it and it keeps this computer (increment 12).
        if newest.body.account_key != own.body.account_key {
            for step in published.log() {
                if let tacenta_devicelist::Step::Handover(l, h) = step
                    && self.follow_handover(l.clone(), h)
                {
                    return self.save_now().await;
                }
            }
        }
        // The words moved the account to a new phone, the old one lost
        // (increment 13): a recovery the held card signed lists only the
        // new phone, so this computer is signed out, as by its phone.
        if newest.body.account_key != own.body.account_key
            && let Ok(mut contact) = tacenta_devicelist::Contact::of_check(own.clone(), clk)
        {
            published.replay(&mut contact, clk);
            if contact.pending().is_some() && moving::moved_from(&contact, &own, &me) {
                self.removed_by_phone = true;
                return self.sign_out_computer().await;
            }
        }
        // A new card (increment 14): taken only through the contact rules,
        // so only with the old card's signature, and only while the list
        // still names this computer under the held account key. The phone's
        // records never change the card.
        if newest.body.recovery != own.body.recovery
            && newest.body.account_key == own.body.account_key
            && let Ok(mut contact) = tacenta_devicelist::Contact::of_check(own.clone(), clk)
        {
            published.replay(&mut contact, clk);
            let taken = contact.held();
            if taken.body.recovery != own.body.recovery
                && taken.body.version > own.body.version
                && taken
                    .body
                    .devices
                    .iter()
                    .any(|d| d.ident == me && d.role == tacenta_devicelist::Role::Computer)
            {
                if let Some(c) = self.contacts.as_mut() {
                    c.own = Some(taken.clone());
                }
                self.state_generation = self.state_generation.saturating_add(1);
                self.save_due = true;
                return self.save_now().await;
            }
        }
        // Only the held account key speaks for the phone; a list the server
        // made up, or an older one, changes nothing.
        if newest.body.account != own.body.account
            || newest.body.account_key != own.body.account_key
            || newest.body.version <= own.body.version
            || !newest.self_signed()
            || newest.body.devices.iter().any(|d| d.ident == me)
        {
            return Ok(());
        }
        self.removed_by_phone = true;
        self.sign_out_computer().await
    }

    /// A computer: sign out here. What it saved is replaced by an empty
    /// marker, so nothing of the account stays on it, and it sends nothing
    /// more; signing in again makes it a new computer for the phone to add.
    /// Refused on a phone, which is the account (`needsPhone` is the
    /// computer's; a phone is told to remove its computer instead).
    #[doc(hidden)]
    pub async fn sign_out_computer(&mut self) -> Result<()> {
        if !self.is_linked_computer() {
            return Err(Error::InvalidArgument(
                "only a computer signs out: the phone is the account",
            ));
        }
        self.signed_out = true;
        self.delivery.no_copies();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await
    }

    /// The phone: the numbers the computer shows, as the person typed them.
    /// A match signs, with `key`, the next list with the computer in it (in
    /// place of any other computer) and publishes it. A first mismatch may
    /// be typed again; a second stops the link on both devices, as typing
    /// once the phone's ten minutes are over does: the new device may have
    /// given up by then.
    #[doc(hidden)]
    pub async fn confirm_link(
        &mut self,
        typed: &str,
        key: &dyn AccountSigner,
    ) -> Result<LinkOutcome> {
        use tacenta_devicelist::Typed;
        if !self.link_ready() {
            return Err(Error::InvalidArgument(
                "no link is waiting for numbers: wait for the computer",
            ));
        }
        self.check_first_list_key(key)?;
        // The list to sign must follow the newest one, and the answer to a
        // change of it (a new card, say) may have been lost. An earlier try
        // with the right numbers may have published this very list and then
        // failed (its answer lost, or the save): finish it, however late.
        if let Some(pending) = self.phone_link.as_ref()
            && pending.link.kind() == tacenta_devicelist::LinkKind::Computer
        {
            let (device, ident) = (pending.computer.device, pending.link.linked());
            let matched = pending.link.matched();
            self.catch_up_own_list().await?;
            if matched && self.own_list().and_then(moving::computer_in) == Some(ident) {
                self.computer_added(device).await;
                return Ok(LinkOutcome::Linked);
            }
        }
        if self
            .phone_link
            .as_ref()
            .is_some_and(|p| self.link_is_late(p))
            && let Some(late) = self.phone_link.take()
        {
            let link_id = late.link.link_id();
            let stop = tacenta_devicelist::LinkMessage::Stop { link_id };
            let _ = self.send_link(&late.computer, &stop).await;
            return Ok(LinkOutcome::Stopped);
        }
        let Some(own) = self.own_list().map(|l| l.body.clone()) else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        let issued = self.list_date().max(own.issued);
        let Some(pending) = self.phone_link.as_mut() else {
            return Err(Error::InvalidArgument("no link is running"));
        };
        match pending.link.typed(typed).map_err(Error::Link)? {
            Typed::Matched if pending.link.kind() == tacenta_devicelist::LinkKind::Phone => {
                self.approve_move(key).await?;
                Ok(LinkOutcome::Linked)
            }
            Typed::Matched => {
                let body = pending
                    .link
                    .next_list(&own, issued)
                    .ok_or(Error::InvalidArgument("the list's version is at its end"))?;
                let device = pending.computer.device;
                self.publish_list_body_by(key, body).await?;
                self.computer_added(device).await;
                Ok(LinkOutcome::Linked)
            }
            Typed::TryAgain => Ok(LinkOutcome::TryAgain),
            Typed::Stopped(stop) => {
                let to = pending.computer.clone();
                self.phone_link = None;
                let _ = self.send_link(&to, &stop).await;
                Ok(LinkOutcome::Stopped)
            }
        }
    }

    /// The phone: its published list names the computer `device`, so the
    /// link is done.
    async fn computer_added(&mut self, device: u32) {
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.own_computer = Some(device);
        }
        self.forget_records_sent();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        let _ = self.save_now().await;
        // The records go now; a failure here leaves them due, and the next
        // poll sends them.
        let _ = self.send_records_if_due().await;
        // Last: a call dropped before this, made again, says "linked".
        self.phone_link = None;
    }

    /// The new device: start waiting to be linked, on the server
    /// `deployment` names, and return the code to show. Good for one use
    /// and five minutes; a new call makes a new code.
    #[doc(hidden)]
    pub fn begin_link(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
    ) -> Result<String> {
        self.begin_link_kind(deployment, tacenta_devicelist::LinkKind::Computer)
    }

    /// [`begin_link`](Self::begin_link) for a device of `kind`: a computer,
    /// or a new phone moving the account (increment 12).
    fn begin_link_kind(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        kind: tacenta_devicelist::LinkKind,
    ) -> Result<String> {
        use rand::TryRngCore as _;
        use tacenta_devicelist::NewDeviceLink;
        self.ensure_signed_in()?;
        if self.own_list().is_some() {
            return Err(Error::InvalidArgument("this device is already on a list"));
        }
        if let Some(at) = self.link_stopped_at
            && self.contact_minutes().saturating_sub(at) < LINK_STOP_WAIT_MINUTES
        {
            return Err(Error::Link(tacenta_devicelist::LinkError::Stopped));
        }
        let mut link_id = [0u8; tacenta_devicelist::LINK_ID_LEN];
        let mut r_c = [0u8; tacenta_devicelist::LINK_NONCE_LEN];
        let mut secret = [0u8; tacenta_devicelist::LINK_NONCE_LEN];
        for b in [&mut link_id[..], &mut r_c, &mut secret] {
            rand::rngs::OsRng
                .try_fill_bytes(b)
                .map_err(|_| Error::Crypto("the operating system's random source failed".into()))?;
        }
        let link = NewDeviceLink::new(
            kind,
            deployment,
            &self.me.user,
            self.me.device,
            self.party.identity_ec(),
            link_id,
            r_c,
            secret,
            self.contact_minutes(),
        );
        zeroize::Zeroize::zeroize(&mut secret);
        zeroize::Zeroize::zeroize(&mut r_c);
        let link = link.ok_or(Error::InvalidArgument(
            "this account's name cannot be linked",
        ))?;
        let code = link.code().ok_or(Error::InvalidArgument(
            "this account's name cannot be linked",
        ))?;
        self.device_link = Some(DeviceSideLink {
            link,
            phone: None,
            asked: 0,
        });
        // From here this device reads only link messages, which are taken
        // before any decryption: with the rules on and no checked contact,
        // every other message is dropped unread, whatever the server
        // delivers. The server's rule that only the phone may reach an
        // unlisted device is defence in depth, not the guard.
        self.require_checked_contacts();
        Ok(code)
    }

    /// The new device: the six numbers to show once the phone's hello is
    /// in; `None` before, and once the link stopped or the code expired.
    #[doc(hidden)]
    pub fn link_digits(&self) -> Option<String> {
        let digits = self.device_link.as_ref()?.link.digits()?;
        Some(tacenta_devicelist::show_code(digits))
    }

    /// The new device: whether the phone has added it. Fetches this
    /// account's list by the account id the phone's hello named, and takes
    /// it only if it is signed by the account key the hello named and shows
    /// that phone adding this device; then this device holds that list as
    /// its own, saved. `false` while the phone has not yet scanned the code
    /// or published the list; `true` again once added (a poll may have
    /// taken the list first); refused as `invalidArgument` if no link was
    /// begun, the phone stopped it, or its time is over.
    #[doc(hidden)]
    pub async fn finish_link(&mut self) -> Result<bool> {
        use tacenta_devicelist::Published;
        self.ensure_signed_in()?;
        let now = self.contact_minutes();
        let Some(link) = self.device_link.as_mut() else {
            if self.is_linked_computer() {
                self.save_now().await?;
                return Ok(true);
            }
            return Err(Error::InvalidArgument(
                "this device is not waiting to be linked",
            ));
        };
        // A computer polls this from the moment it shows its code: waiting
        // is not an error until nothing more can come of the link.
        let not_added = match link.link.ended(now) {
            Some(why) => Err(Error::Link(why)),
            None => Ok(false),
        };
        let Some(account) = link.link.account() else {
            return not_added;
        };
        // Always at the end, so that a computer added just in time is not
        // told that it was not.
        link.asked = link.asked.saturating_add(1);
        if link.asked > LINK_ASKS_AT_ONCE
            && !link.asked.is_multiple_of(LINK_ASKS_EVERY)
            && not_added.is_ok()
        {
            return not_added;
        }
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        let record = match found {
            DirResponse::List { record } => record,
            // Asked too often: that says nothing about the link.
            DirResponse::NotFound | DirResponse::RateLimited => return not_added,
            other => return Err(Error::Directory(other)),
        };
        let Ok(held) = Published::decode(&record) else {
            return not_added;
        };
        let list = held.current().clone();
        let Some(pending) = self.device_link.as_ref() else {
            return Ok(false);
        };
        if pending.link.accept_list(&list).is_err() {
            return not_added;
        }
        self.device_link = None;
        self.require_checked_contacts();
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.own = Some(list);
            contacts.own_stored = true;
            // Linked anew: the phone may be another one, that counts afresh.
            contacts.own_computer = None;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await?;
        Ok(true)
    }

    /// Whether this device is the computer its own account's list names.
    #[doc(hidden)]
    pub fn is_linked_computer(&self) -> bool {
        self.listed_as(tacenta_devicelist::Role::Computer)
    }

    /// Whether this device is the phone its own account's list names. True
    /// of a new phone from just before its move is published: `finish_move`
    /// says whether the move is done.
    #[doc(hidden)]
    pub fn is_listed_phone(&self) -> bool {
        self.listed_as(tacenta_devicelist::Role::Phone)
    }

    /// Whether this device is done waiting to be added, as either: a poll
    /// for a link message would take the app's own messages from it.
    #[doc(hidden)]
    pub fn is_on_a_list(&self) -> bool {
        self.is_linked_computer() || self.is_listed_phone()
    }

    fn listed_as(&self, role: tacenta_devicelist::Role) -> bool {
        let me = self.party.identity_ec();
        self.own_list().is_some_and(|l| {
            l.body
                .devices
                .iter()
                .any(|d| d.ident == me && d.role == role)
        })
    }

    /// [`Error::NeedsPhone`] on a linked computer: changes to the records
    /// are the phone's alone, and reach the computer as a copy.
    fn refuse_on_computer(&self) -> Result<()> {
        if self.is_linked_computer() {
            return Err(Error::NeedsPhone);
        }
        Ok(())
    }

    /// On a phone with a linked computer: send it the records if they
    /// changed since they were last sent to it. Saved like a receipt
    /// before it goes out. Not resent by the outbox: the next change, or the
    /// next restart, sends the whole of them again; one refused is tried again. A host that saves the
    /// state itself sends them with
    /// [`send_records_saving`](Self::send_records_saving) instead.
    async fn send_records_if_due(&mut self) -> Result<()> {
        if self.host_saves {
            return Ok(());
        }
        let sink = self.state_sink.clone();
        self.send_records_with(sink.map(|sink| {
            move |state: Vec<u8>| {
                let sink = sink.clone();
                async move { sink.save(&state).map_err(Error::StateSink) }
            }
        }))
        .await
    }

    /// The records, if due, each after `save` has the state past them: the
    /// host's half of [`host_saves`](Self::host_saves), called where it
    /// sends the receipts.
    #[doc(hidden)]
    pub async fn send_records_saving<F, Fut>(&mut self, save: F) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.send_records_with(Some(save)).await
    }

    /// The computer or what it should have changed: send the records anew.
    fn forget_records_sent(&mut self) {
        self.records_sent = None;
        self.records_refused = None;
    }

    /// On a phone: its computer's number, and the records to send it with
    /// their digest, unless they went to it already.
    fn records_due(&self) -> Option<(u32, [u8; 32], Vec<u8>)> {
        use sha2::Digest as _;
        if self.is_linked_computer() {
            return None;
        }
        let contacts = self.contacts.as_ref().filter(|c| c.own_stored)?;
        let device = contacts.own_computer?;
        // The number goes up with much that is not in the records.
        let digest: [u8; 32] = sha2::Sha256::digest(contacts.records(0)?).into();
        if self.records_sent == Some((device, digest)) {
            return None;
        }
        Some((device, digest, contacts.records(self.records_number())?))
    }

    /// The number the records go out under (decision 0176): a block or a
    /// removal raises it, a restart keeps it, and an older copy of the state
    /// starts past it ([`past_older`](Self::past_older)).
    pub(crate) fn records_number(&self) -> u32 {
        u32::try_from(self.state_generation).unwrap_or(u32::MAX)
    }

    async fn send_records_with<F, Fut>(&mut self, save: Option<F>) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let Some((device, digest, records)) = self.records_due() else {
            self.records_refused = None;
            return Ok(());
        };
        // Each try encrypts again, and the computer can skip only so many
        // lost messages: refused ones wait longer each time.
        let tries = match self.records_refused {
            Some(r) if r.of == (device, digest) => {
                if self.delivery.polls < r.due {
                    return Ok(());
                }
                r.tries
            }
            _ => 0,
        };
        self.records_refused = Some(RecordsRefused {
            of: (device, digest),
            tries: tries.saturating_add(1),
            due: self.delivery.polls + delivery::backoff(tries.saturating_add(1)),
        });
        #[cfg(feature = "test-signer")]
        if self.tamper.refuse_records > 0 {
            self.tamper.refuse_records -= 1;
            return Err(Error::Relay(RelayRefusal::UnknownRecipient));
        }
        let to = DeviceAddr::new(&self.me.user, device);
        let sent = self
            .send_unkept(&to, delivery::records(&records), save)
            .await;
        // This phone's own rules refused (the computer lapsed, say): trying
        // again by the timer would not change that.
        if matches!(
            sent,
            Err(Error::NotChecked(_) | Error::UnexpectedIdentity(_))
        ) && let Some(r) = self.records_refused.as_mut()
        {
            r.tries = delivery::RESENDS_MAX;
        }
        sent?;
        self.records_refused = None;
        self.records_sent = Some((device, digest));
        Ok(())
    }

    /// A link message from `from`. The phone takes it only from the
    /// computer it is linking (`confirm_link` minds the time); the new device
    /// only from its own account. Anything else is dropped unread.
    fn take_link(&mut self, from: &DeviceAddr, bytes: &[u8]) {
        use tacenta_devicelist::{LinkError, LinkMessage};
        let Some(msg) = LinkMessage::decode(bytes) else {
            return;
        };
        let now = self.contact_minutes();
        if let Some(pending) = self.phone_link.as_mut()
            && pending.computer == *from
        {
            if let LinkMessage::Sealed { link_id, sealed } = msg {
                // Kept unopened until the numbers match; only the newest.
                if link_id == pending.link.link_id()
                    && pending.link.kind() == tacenta_devicelist::LinkKind::Phone
                {
                    pending.sealed_in = Some(sealed);
                }
                return;
            }
            // One that does not fit changes nothing: with no good answer,
            // the link ends by its time, and the person is told.
            let _ = pending.link.receive(msg);
            return;
        }
        if from.user != self.me.user || *from == self.me {
            return;
        }
        let Some(pending) = self.device_link.as_mut() else {
            return;
        };
        if pending.phone.as_ref().is_some_and(|p| p != from) {
            return;
        }
        if let LinkMessage::Sealed { link_id, sealed } = msg {
            // The old phone's approval, from the phone whose hello was
            // taken; opened by `finish_move`.
            if link_id == pending.link.link_id()
                && pending.phone.as_ref() == Some(from)
                && let Some(m) = self.move_in.as_mut()
            {
                m.approval = Some(sealed);
            }
            return;
        }
        let stop = matches!(msg, LinkMessage::Stop { .. });
        match pending.link.receive(msg, now) {
            Ok(Some(reply)) => {
                pending.phone = Some(from.clone());
                self.link_replies.push((from.clone(), reply));
            }
            Ok(None) if stop => self.link_stopped_at = Some(now),
            Ok(None) => {}
            // A forged or stale hello changes nothing; the code lives on.
            Err(LinkError::MacMismatch | LinkError::OutOfOrder | LinkError::Used) => {}
            Err(_) => self.device_link = None,
        }
    }

    /// Send the replies a poll's link messages called for. One that cannot
    /// be sent ends nothing: the phone sends its hello again when the code is
    /// scanned again, and the same hello gets the same reveal. Each is kept
    /// until it was tried, so a poll dropped here loses none.
    async fn send_link_replies(&mut self) {
        while let Some((to, msg)) = self.link_replies.first().cloned() {
            let _ = self.send_link(&to, &msg).await;
            self.link_replies.remove(0);
        }
    }

    /// A link message to `to`, outside any session.
    async fn send_link(
        &mut self,
        to: &DeviceAddr,
        msg: &tacenta_devicelist::LinkMessage,
    ) -> Result<()> {
        let mut payload = LINK_PREFIX.to_vec();
        payload.extend(msg.encode());
        let request = encode_request(&Request::Send {
            to: to.clone(),
            envelope: Envelope {
                kind: Kind::Dm,
                payload,
            },
        });
        let answer = match self.relay.request(&request).await {
            // The connection was closed before this went out, as after a
            // pause: open it again, so the person need not approve twice.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                self.redial().await?;
                self.relay.request(&request).await?
            }
            answer => answer?,
        };
        match decode_response(&answer) {
            Some(Response::Ok) => Ok(()),
            Some(Response::TooLarge) => Err(Error::Relay(RelayRefusal::TooLarge)),
            Some(Response::QueueFull) => Err(Error::Relay(RelayRefusal::QueueFull)),
            Some(Response::UnknownRecipient) => Err(Error::Relay(RelayRefusal::UnknownRecipient)),
            _ => Err(Error::Protocol("send was not accepted")),
        }
    }

    /// Adds an alert, unless the same one is waiting already.
    /// Alert the person if `user`'s held list now names a computer that
    /// `before` did not: added, not renewed or kept.
    fn note_added_computer(&mut self, user: &str, before: &[tacenta_core::crypto::IdentityEc]) {
        let now = self
            .contacts
            .as_ref()
            .map(|c| c.computers(user))
            .unwrap_or_default();
        if now.iter().any(|c| !before.contains(c)) {
            self.alert(AlertKind::ComputerAdded {
                user: user.to_owned(),
            });
        }
    }

    fn alert(&mut self, kind: AlertKind) {
        if self.alerts.iter().any(|a| a.kind == kind) {
            return;
        }
        let id = self.next_alert;
        self.next_alert = self.next_alert.saturating_add(1);
        self.alerts.push(EngineAlert { id, kind });
    }

    /// Alerts the person has not yet seen acknowledged, oldest first. One
    /// about a blocked person waits until they are unblocked.
    #[doc(hidden)]
    pub fn alerts(&self) -> Vec<EngineAlert> {
        let blocked = |user| self.contacts.as_ref().is_some_and(|c| c.is_blocked(user));
        let shown = self.alerts.iter().filter(|a| !blocked(a.kind.user()));
        shown.cloned().collect()
    }

    /// The app showed alert `id`: it is not returned again.
    #[doc(hidden)]
    pub fn acknowledge_alert(&mut self, id: u64) {
        self.alerts.retain(|a| a.id != id);
    }

    /// With the rules on, whether a message from `from` is one to decrypt:
    /// the key it would be decrypted under is one `from`'s checked list
    /// names now. Always true with the rules off.
    fn sender_is_listed(&self, from: &DeviceAddr, peer: &PeerAddress, framed: &[u8]) -> bool {
        let Some(contacts) = &self.contacts else {
            return true;
        };
        self.party
            .sender_identity_ec(peer, framed)
            .is_some_and(|key| contacts.accepts(&from.user, &key, self.contact_minutes()))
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
        if self.wiped {
            return Err(Error::AccountDeleted);
        }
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
        self.sessions_dropped();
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

    /// Bump the counter for every advance still owed.
    fn settle_advances(&mut self) -> Result<()> {
        let settled = self.try_settle_advances();
        self.advance_refused = settled.is_err();
        settled
    }

    /// Before anything new is encrypted: an advance the store refused comes
    /// first. Refused sends must not add up, as a restart raises the store by
    /// a few steps only.
    fn settle_refused_advance(&mut self) -> Result<()> {
        match self.advance_refused {
            true => self.settle_advances(),
            false => Ok(()),
        }
    }

    fn try_settle_advances(&mut self) -> Result<()> {
        if self.advance_refused
            && let Some(store) = &self.secure_store
        {
            // A store can write its counter and then fail, as when it locks
            // before it reads it back.
            let held = store.rollback_counter().map_err(store_err)?;
            let seen = self.counter_seen.load(std::sync::atomic::Ordering::SeqCst);
            if held > seen {
                self.counter_seen
                    .store(held, std::sync::atomic::Ordering::SeqCst);
                self.advances_due = self.advances_due.saturating_sub(held - seen);
            }
        }
        while self.advances_due > 0 {
            self.commit_ratchet_advance()?;
            self.advances_due -= 1;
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

    /// Re-establish the relay connection, re-authenticating with this
    /// client's identity, and ask the directory over a new one from now on.
    /// Sessions live in memory and survive, so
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

    /// Re-establish the relay connection, nothing else. The one to the
    /// directory is let go too, as the network most likely took both; the
    /// next question makes it anew.
    ///
    /// Refused because the account is deleted, it says that, and first wipes
    /// this phone if its person asked for it (decision 0177).
    async fn redial(&mut self) -> Result<()> {
        self.directory.hang_up();
        let dialer = &self.endpoints.dialer;
        let party = &self.party;
        let sign = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
        let made = dialer
            .relay(self.endpoints.relay, &self.me, sign, self.mail.clone())
            .await;
        self.relay = match made {
            Ok(relay) => relay,
            Err(refused) => return Err(Box::pin(self.why_refused(refused.into())).await),
        };
        self.records = Records::Unasked;
        // A server that restarted may have lost the token since its last
        // snapshot; giving it again costs one round trip. Best-effort: a
        // refusal or a failure here does not stop the reconnect.
        if let Some(push) = self.push.clone() {
            let _ = self.send_push(Some(push)).await;
        }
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
        let mut outcome = self.redial().await;
        for delay in retry_delays() {
            if matches!(outcome, Ok(()) | Err(Error::AccountDeleted))
                || !self.endpoints.dialer.wait(delay).await
            {
                break;
            }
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
            match self.send_unkept(&to, receipt, once).await {
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(Error::StateSink(e)) => return Err(Error::StateSink(e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Resend what is due from the outbox: the same ciphertext, so the
    /// ratchet does not advance and the relay stores a copy still waiting
    /// once (decision 0155). One the relay refuses outright is dropped. After
    /// one that failed, polls leave the others until one has fetched.
    async fn resend_due(&mut self) -> Result<()> {
        if self.delivery.resend_failed {
            return Ok(());
        }
        while let Some((to, id, ciphertext)) = self.delivery.next_due() {
            let request = encode_request(&Request::Send {
                to: to.clone(),
                envelope: Envelope {
                    kind: Kind::Dm,
                    payload: ciphertext,
                },
            });
            // Set first, so it also stands when a pause cuts the request.
            self.delivery.resend_failed = true;
            let answer = match self.relay.request(&request).await {
                Ok(answer) => decode_response(&answer),
                Err(e) => {
                    // Paused.
                    if e.kind() == std::io::ErrorKind::NotConnected {
                        self.delivery.not_tried(&to, &id);
                    }
                    return Err(e.into());
                }
            };
            self.delivery.resend_failed = false;
            if matches!(
                answer,
                Some(Response::TooLarge | Response::UnknownRecipient)
            ) {
                self.delivery.forget(&to, &id);
            } else {
                let taken = matches!(answer, Some(Response::Ok));
                self.delivery.answered(&to, &id, taken);
            }
        }
        Ok(())
    }

    /// Give the relay what waits for `to` and never got there, oldest first,
    /// before the newer message `new`. An `Io` error if one gets no answer:
    /// what is newer waits too, or it would overtake it.
    async fn send_unsent(&mut self, to: &DeviceAddr, new: &delivery::MsgId) -> Result<()> {
        while let Some((id, ciphertext)) = self.delivery.next_unsent(to, new) {
            let again = self.delivery.resend_failed;
            let mut sent = false;
            match self.transmit_seen(to, ciphertext, &mut sent).await {
                Ok(()) => self.delivery.answered(to, &id, true),
                Err(Error::Relay(RelayRefusal::TooLarge | RelayRefusal::UnknownRecipient)) => {
                    self.delivery.forget(to, &id);
                }
                Err(Error::Relay(_) | Error::Protocol(_)) => {
                    self.delivery.answered(to, &id, false);
                }
                Err(e) => {
                    if !sent || again {
                        self.delivery.not_tried(to, &id);
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Messages sent and not yet confirmed. Each is resent with later polls,
    /// and kept in the saved state until its receipt arrives.
    pub fn unconfirmed_sends(&self) -> usize {
        self.delivery.unconfirmed()
    }

    /// Whether something waits to be sent again, so a device with no mail
    /// polls by a timer: a message not confirmed, or the records its
    /// computer could not be sent. After the last quick try the records wait
    /// for the next poll that comes anyway.
    /// Copies for the other device count too, but not once the server has had
    /// no room for them many times, or while the records must go first.
    #[doc(hidden)]
    pub fn resends_wait(&self) -> bool {
        self.unconfirmed_sends() > 0
            || (!self.delivery.copies.is_empty()
                && self.delivery.copies_tries < delivery::RESENDS_MAX
                && self.records_refused.is_none()
                && !self.is_signed_out())
            || self
                .records_refused
                .is_some_and(|r| r.tries < delivery::RESENDS_MAX)
    }

    /// `to`'s published prekey bundle, fetched from the directory, as bytes.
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
            .send_to_all(to, message, None, || {
                sink.clone().map(|sink| {
                    move |state: Vec<u8>| async move { sink.save(&state).map_err(Error::StateSink) }
                })
            })
            .await;
        self.wake_receive();
        sent.map(|id| id_hex(&id))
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
        F: Fn(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let sent = self.send_to_all(to, message, None, || Some(&save)).await;
        self.wake_receive();
        sent.map(|id| id_hex(&id))
    }

    /// An app's message to `to`'s person, under one id: with checked
    /// contacts, to every device their list names and that is signed in at
    /// this device's clock, each kept and confirmed on its own (decision
    /// 0162, increment 10, G3); otherwise to `to` alone. It is kept for all
    /// of them, and saved with what `save` gives, before it goes to any. A
    /// device whose send fails is left out; the
    /// send fails only if every device's did, with the first device's
    /// error. But a session that is missing and cannot be opened now, for
    /// want of a network or after too many lookups, fails the send before
    /// anything is kept: the person would be told "sent", and that device
    /// never get it. On a computer signed out by its lapse, refused as
    /// [`NeedsPhone`](ErrorKind::NeedsPhone) before anything is sent.
    ///
    /// To a person held after a recovery the message is kept, under its
    /// id, and sent once a person checks them again (increment 13). A send
    /// the relay refuses because no device of theirs is listed any more
    /// fetches their list first (at most once a minute): a recovery there
    /// holds them, and the message is kept the same way; a move to a new
    /// phone sends it there. `id` is the id a kept message was given; `None`
    /// makes a new one.
    async fn send_to_all<F, Fut, S>(
        &mut self,
        to: &DeviceAddr,
        message: &[u8],
        id: Option<delivery::MsgId>,
        save: S,
    ) -> Result<delivery::MsgId>
    where
        S: Fn() -> Option<F>,
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        if self.wiped {
            return Err(Error::AccountDeleted);
        }
        if self.moved_away {
            return Err(moved_away());
        }
        if let Some(deleted) = self.wipe_again().await {
            return Err(deleted);
        }
        if self.is_signed_out() {
            return Err(Error::NeedsPhone);
        }
        if self
            .contacts
            .as_ref()
            .is_some_and(|c| c.is_blocked(&to.user))
        {
            return Err(BLOCKED);
        }
        // A kept message being sent is never kept a second time: it stays
        // where it is until it goes.
        let resending = id.is_some();
        let id = match id {
            Some(id) => id,
            None => {
                let mut id = [0u8; 16];
                rand::rngs::OsRng.try_fill_bytes(&mut id).map_err(|_| {
                    Error::Crypto("the operating system's random source failed".into())
                })?;
                id
            }
        };
        if self.contacts.as_ref().is_some_and(|c| c.is_held(&to.user)) {
            if resending {
                return Err(Error::NotChecked(to.user.clone()));
            }
            return self.keep_for_held(to, message, id, &save).await;
        }
        let mut sent = self
            .send_to_devices(to, message, id, resending, &save)
            .await;
        // Refused for every device: the server knows none of them, or the
        // one asked for is not what the held list names. The list may have
        // moved on; only the held keys decide whether it did.
        if matches!(
            sent,
            Err(Error::Relay(RelayRefusal::UnknownRecipient) | Error::UnexpectedIdentity(_))
        ) {
            match self.refetch_refused(&to.user).await {
                Ok(true) if self.contacts.as_ref().is_some_and(|c| c.is_held(&to.user)) => {
                    if !resending {
                        return self.keep_for_held(to, message, id, &save).await;
                    }
                }
                // They have a new phone: it goes there.
                Ok(true) => {
                    sent = self
                        .send_to_devices(to, message, id, resending, &save)
                        .await;
                }
                Ok(false) => {}
                // Nobody could be asked, so this may still be them on a new
                // phone: no warning about who they are.
                Err(e) if matches!(sent, Err(Error::UnexpectedIdentity(_))) => return Err(e),
                Err(_) => {}
            }
        }
        if !resending {
            sent = self.or_signed_out(sent).await;
        }
        sent.map(|()| id)
    }

    /// `answer`, unless the server refused this device rather than what it
    /// asked for. The relay refuses a device its account no longer lists in
    /// the same words as a person nobody knows, and a new password from one
    /// in the same words as a wrong key; the directory does the same for a
    /// device whose account is deleted. If it cannot be asked which it was,
    /// that is the answer, so nobody is told for good that a friend is not
    /// there.
    async fn or_signed_out<T>(&mut self, answer: Result<T>) -> Result<T> {
        if matches!(
            answer,
            Err(Error::Relay(RelayRefusal::UnknownRecipient)
                | Error::Provision(ProvisionOutcome::BadSession))
        ) {
            if let Some(unasked) = self.refuse_if_signed_out().await? {
                return Err(unasked);
            }
            self.refuse_if_deleted().await?;
        }
        answer
    }

    /// Refuse, saying why, if this device is not one of its account's any
    /// more. The account's signed record says: asked now, also if it was
    /// asked a moment ago. `Ok(Some(_))`, an error to try again after, if it
    /// could not be asked: no network, or too many lookups.
    async fn refuse_if_signed_out(&mut self) -> Result<Option<Error>> {
        self.moved_checked_at = None;
        self.listed_checked_at = None;
        let asked = [self.check_moved().await, self.check_still_listed().await];
        if self.moved_away {
            return Err(moved_away());
        }
        if let Some(deleted) = self.wipe_again().await {
            return Err(deleted);
        }
        if self.signed_out {
            return Err(Error::NeedsPhone);
        }
        Ok(asked.into_iter().find_map(|asked| match asked {
            Err(e @ (Error::Io(_) | Error::Directory(DirResponse::RateLimited))) => Some(e),
            _ => None,
        }))
    }

    /// `message`, under `id`, to each device of `to`'s person.
    async fn send_to_devices<F, Fut, S>(
        &mut self,
        to: &DeviceAddr,
        message: &[u8],
        id: delivery::MsgId,
        resending: bool,
        save: &S,
    ) -> Result<()>
    where
        S: Fn() -> Option<F>,
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let targets = self.recipients(to).await?;
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::InvalidArgument(
                "message exceeds the relay's per-message size limit",
            ));
        }
        // Backpressure (decision 0166) for every device before any is sent.
        if targets.iter().any(|t| !self.delivery.has_room(t)) {
            return Err(Error::OutboxFull);
        }
        // Once for all of them: refused in between, only some would get it.
        self.settle_refused_advance()?;
        // Every session before anything is kept for any device.
        let mut first_error = None;
        let mut open = Vec::new();
        for target in targets {
            match self.open_session(&target).await {
                Ok(()) => open.push(target),
                Err(e @ (Error::Io(_) | Error::Directory(DirResponse::RateLimited))) => {
                    return Err(e);
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        let frame = self.padded(
            delivery::message(&id, message),
            // Room for what the copy to this person's other device adds,
            // made or not, so both are of one size.
            delivery::sent_extra(&to.user),
        );
        let mut ready = Vec::new();
        for target in open {
            match self.encrypt_for(&target, &frame).await {
                Ok(sealed) => ready.push((target, sealed)),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        if ready.is_empty() {
            return Err(first_error.unwrap_or_else(|| Error::NotChecked(to.user.clone())));
        }
        // The key to save again without this message if it does not go: the
        // store may lock before then.
        let key = match &self.secure_store {
            Some(store) => Some(zeroize::Zeroizing::new(
                store.wrap_key().map_err(store_err)?,
            )),
            None => None,
        };
        let copy = self.own_copy(&to.user, id, message).await;
        // Kept for every device at once, with the copy, and no longer for a
        // held person: whatever stops this from here on, all of them get it
        // (decision 0156), and no start finds it in two places.
        for (target, sealed) in &ready {
            self.delivery.keep(target.clone(), id, sealed.clone());
        }
        if let Some(c) = self.contacts.as_mut() {
            c.stop_waiting(&to.user, id);
        }
        let copied = copy.is_some();
        if let Some(copy) = copy {
            self.delivery.keep_copy(copy);
        }
        // The app's save, when it gave a sink: the state past this message is
        // durable before the message can be seen (decision 0153).
        if let Err(e) = self.make_send_durable(save()).await {
            for (target, _) in ready.drain(..) {
                self.delivery.forget(&target, &id);
            }
            first_error.get_or_insert(e);
        }
        let mut any = false;
        for (target, sealed) in ready {
            let sent = match self.send_unsent(&target, &id).await {
                Ok(()) => self.transmit(&target, sealed).await,
                Err(e) => Err(e),
            };
            match sent {
                Ok(()) => {
                    self.delivery.answered(&target, &id, true);
                    any = true;
                }
                // Without an answer it goes again until the peer confirms it.
                Err(Error::Io(_)) => any = true,
                // Refused outright: never queued, so not kept either. The
                // state saved before still holds it.
                Err(e) => {
                    self.delivery.forget(&target, &id);
                    self.save_due = true;
                    first_error.get_or_insert(e);
                }
            }
        }
        if any {
            return Ok(());
        }
        // Nobody gets it: neither does the other device, and a message kept
        // for a held person waits there again.
        if copied {
            self.delivery.take_back_copy(&id);
        }
        if resending && let Some(c) = self.contacts.as_mut() {
            c.wait_again(&to.user, id, message);
        }
        // A message refused after it was saved leaves the saved state too
        // before the app hears of it, or a restart would send it. The store
        // is not asked: it may be what refused, and its counter is known. A
        // save that fails here is made with the next poll.
        if self.save_due
            && !self.sign_in_required
            && !self.signed_out
            && let Some(save) = save()
        {
            let seen = self.counter_seen.load(std::sync::atomic::Ordering::SeqCst);
            let state = match &key {
                Some(key) => self.seal_state(key, seen, true).await,
                None => self.export_plain(true).await,
            };
            if let Ok(state) = state
                && save(state).await.is_ok()
            {
                self.saved();
            }
        }
        Err(first_error.unwrap_or_else(|| Error::NotChecked(to.user.clone())))
    }

    /// What sending `message` to `user` owes this person's other device: a
    /// copy, encrypted and ready to go. `None` if there is no other device,
    /// or the message is to this person's own account. A copy that cannot
    /// be made never stops the send.
    async fn own_copy(
        &mut self,
        user: &str,
        id: delivery::MsgId,
        message: &[u8],
    ) -> Option<delivery::OwnCopy> {
        self.own_other_key()?;
        if user == self.me.user {
            return None;
        }
        Some(match self.make_copy(user, id, message).await {
            Some(copy) => delivery::OwnCopy::Made(copy),
            None => delivery::OwnCopy::Skipped,
        })
    }

    async fn make_copy(
        &mut self,
        user: &str,
        id: delivery::MsgId,
        message: &[u8],
    ) -> Option<delivery::WaitingCopy> {
        // Not for a computer whose days are over: it gets nothing more until
        // its phone keeps it signed in.
        let key = self.own_other_key()?;
        if !self.is_own_other(&key) {
            return None;
        }
        let frame = delivery::sent(self.delivery.next_copy()?, &id, user, message)?;
        let plaintext = delivery::pad(&frame);
        // Before encrypting, so that a full queue does not use up the keys
        // the other device can skip.
        if plaintext.len() > delivery::PAD_MAX
            || !self
                .delivery
                .has_copy_room(plaintext.len() + ENVELOPE_RESERVE)
        {
            return None;
        }
        // With no session it waits as it is, and a poll opens one: this
        // send must not wait for the directory.
        let mut copy = delivery::WaitingCopy {
            device: None,
            id,
            bytes: plaintext,
        };
        // Nor on the old session, once a new one is owed: that goes after
        // what was made on the old, and before this.
        if let Some(to) = self
            .own_other()
            .filter(|to| self.sessions.contains(to) && self.is_own_other_at(to))
            .filter(|_| !self.delivery.copies.iter().any(|c| c.device.is_none()))
            && let Ok(sealed) = self.encrypt_for(&to, &copy.bytes).await
        {
            copy.device = Some(to.device);
            copy.bytes = sealed;
        }
        Some(copy)
    }

    /// `plaintext` as it goes to `to`, on the session held with it: once made
    /// it is kept, so a resend is the same bytes (decision 0155).
    async fn encrypt_for(&mut self, to: &DeviceAddr, plaintext: &[u8]) -> Result<Vec<u8>> {
        let peer = peer_address(to)?;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sealed = self.party.encrypt(&peer, plaintext, &mut rng).await;
        // To a checked contact, in the frame lists travel in.
        self.wrap_for(&to.user, sealed.map_err(crypto)?)
    }

    /// `frame` as it is encrypted, with room for `extra` bytes. To a checked
    /// contact, padded, so the size says little about what is inside
    /// (metadata protection, M2). Only there: a checked contact runs a client
    /// that reads padded frames, which an older one would show as text.
    /// Messages, receipts and records alike; never text a test's raw peer
    /// sent unframed.
    fn padded(&self, frame: Vec<u8>, extra: usize) -> Vec<u8> {
        match self.contacts.is_some() && frame.starts_with(&delivery::MAGIC) {
            true => delivery::pad_with(&frame, extra),
            false => frame,
        }
    }

    /// The key of this person's other device, if this one's own list names
    /// one. Copies are for that key from here on.
    fn own_other_key(&mut self) -> Option<tacenta_core::crypto::IdentityEc> {
        let me = self.party.identity_ec();
        let key = self.contacts.as_ref()?.other_device(&me)?.ident;
        self.delivery.copies_for(&key);
        Some(key)
    }

    /// Where this person's other device is: on a phone the number of the
    /// computer it linked, otherwise where that device was last heard from.
    /// What goes there goes only under the key the own list names.
    fn own_other(&mut self) -> Option<DeviceAddr> {
        let key = self.own_other_key()?;
        let linked = self.contacts.as_ref()?.own_computer;
        let linked = linked.filter(|_| !self.is_linked_computer());
        let device = linked.or_else(|| self.delivery.heard_at(&key))?;
        Some(DeviceAddr::new(&self.me.user, device))
    }

    /// Encrypt what waits for the other device and could not be encrypted
    /// when it was made, opening a session if there is none. It goes with the
    /// next poll, before which it is saved: encrypted a second time after a
    /// crash, it would be shown twice.
    async fn encrypt_copies(&mut self) {
        if self.delivery.copies.iter().all(|c| c.device.is_some())
            || self.is_signed_out()
            || self.delivery.polls < self.delivery.copies_due
            // The records open the session themselves, and go first.
            || self.records_due().is_some()
        {
            return;
        }
        let to = self.own_other();
        let renew = self.delivery.session_to_open();
        let opened = match &to {
            None => false,
            Some(to) => self.open_session_as(to, renew).await.is_ok(),
        };
        let Some(to) = to.filter(|_| opened) else {
            self.delivery.copies_wait();
            return;
        };
        self.advances_due = self.advances_due.max(1);
        self.save_due = true;
        self.delivery.copies_tries = 0;
        self.delivery.copies_due = self.delivery.polls.saturating_add(1);
        for at in 0..self.delivery.copies.len() {
            let copy = &self.delivery.copies[at];
            if copy.device.is_some() {
                continue;
            }
            let plaintext = copy.bytes.clone();
            let Ok(bytes) = self.encrypt_for(&to, &plaintext).await else {
                self.delivery.copies_wait();
                return;
            };
            let copy = &mut self.delivery.copies[at];
            copy.device = Some(to.device);
            copy.bytes = bytes;
        }
        self.mail.notify_one();
    }

    /// Send the copies waiting for this person's other device, oldest
    /// first: those of one poll, and only once the device has the records,
    /// which tell it who the friends are. Never fails: a copy that does not
    /// go stays for a later poll.
    async fn send_copies(&mut self) {
        if self.delivery.copies.is_empty()
            || self.is_signed_out()
            || self.delivery.polls < self.delivery.copies_due
            || self.records_due().is_some()
        {
            return;
        }
        for _ in 0..delivery::COPIES_PER_POLL {
            let Some(copy) = self.delivery.copies.front() else {
                return;
            };
            // Not encrypted yet: nothing may go before it.
            let Some(device) = copy.device else {
                return;
            };
            let to = DeviceAddr::new(&self.me.user, device);
            let opens_session = copy.id == delivery::NEW_SESSION;
            // Asked again for each: the device may have been removed since.
            if self.is_own_other_at(&to) {
                let request = encode_request(&Request::Send {
                    to,
                    envelope: Envelope {
                        kind: Kind::Dm,
                        payload: copy.bytes.clone(),
                    },
                });
                let Ok(answer) = self.relay.request(&request).await else {
                    return;
                };
                let gone = match decode_response(&answer) {
                    Some(Response::Ok) => {
                        if opens_session {
                            self.healed_at = Some(self.contact_minutes());
                        }
                        true
                    }
                    // A copy is given up then, a new session never.
                    Some(Response::TooLarge | Response::UnknownRecipient) => !opens_session,
                    _ => false,
                };
                if !gone {
                    // No room there. The same bytes go again later, before
                    // any newer copy, so they arrive in order.
                    self.delivery.copies_wait();
                    return;
                }
            }
            self.delivery.copies.pop_front();
            self.delivery.copies_tries = 0;
            self.save_due = true;
        }
        if !self.delivery.copies.is_empty() {
            self.mail.notify_one();
        }
    }

    /// Whether the session held with `at` is with this person's other device.
    fn is_own_other_at(&self, at: &DeviceAddr) -> bool {
        at.user == self.me.user
            && self
                .session_key(at)
                .is_some_and(|key| self.is_own_other(&key))
    }

    /// Whether `key` is this person's other device, signed in now.
    fn is_own_other(&self, key: &tacenta_core::crypto::IdentityEc) -> bool {
        let me = self.party.identity_ec();
        self.contacts
            .as_ref()
            .is_some_and(|c| c.is_other_device(&me, key, self.contact_minutes()))
    }

    /// What this person's other device sent from `from` does not open here:
    /// the session with it is lost or broken. Owe it a new one. At most once
    /// an hour, counted from when the server took the last one, since the
    /// server can cause this at will. Only for the address that device is
    /// at: a message from any other number would use up the hour.
    fn heal_own_session(&mut self, from: &DeviceAddr) {
        if self.own_other().as_ref() != Some(from) || self.delivery.owes_session() {
            return;
        }
        let clk = self.contact_minutes();
        if self
            .healed_at
            .is_some_and(|at| clk.saturating_sub(at) < FETCH_EVERY_MINUTES)
        {
            return;
        }
        // The old one stays until then: it may be sound, and copies made on
        // it before the other device hears of the new one still open.
        self.delivery.owe_session();
        self.save_due = true;
    }

    /// The sessions were dropped, the one with this person's other device
    /// with them. Owe it a new one, before a copy from it is lost, and number
    /// the copies made here anew.
    fn sessions_dropped(&mut self) {
        self.delivery.restart_run();
        if self.own_other_key().is_some() {
            self.delivery.owe_session();
            self.save_due = true;
        }
    }

    /// Something this person sent from their other device, `from`, is
    /// missing here. Told once, however many are missing in a batch.
    fn copy_missing(&mut self, from: &DeviceAddr) {
        if !self.undecryptable.iter().any(|u| u.from == *from) {
            self.undecryptable.push(Undecryptable {
                from: from.clone(),
                reason: UndecryptableReason::Other,
            });
        }
    }

    /// Whether this device sends nothing any more: signed out, or a computer
    /// past the day it stops.
    fn is_signed_out(&self) -> bool {
        self.signed_out || self.computer_state() == Some(ComputerState::SignedOut)
    }

    /// Keep `message` for `to`'s held person under `id`, and save it as
    /// the send would have (increment 13). Refused as
    /// [`RateLimited`](ErrorKind::RateLimited) past
    /// [`contact_rules::WAITING_KEPT`].
    async fn keep_for_held<F, Fut, S>(
        &mut self,
        to: &DeviceAddr,
        message: &[u8],
        id: delivery::MsgId,
        save: &S,
    ) -> Result<delivery::MsgId>
    where
        S: Fn() -> Option<F>,
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::InvalidArgument(
                "message exceeds the relay's per-message size limit",
            ));
        }
        let Some(c) = self.contacts.as_mut() else {
            return Err(Error::NotChecked(to.user.clone()));
        };
        if !c.wait(&to.user, id, message) {
            return Err(Error::OutboxFull);
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        if let Some(save) = save() {
            let saved = match self.state_for_sink().await {
                Ok(state) => save(state).await,
                Err(e) => Err(e),
            };
            if let Err(e) = saved {
                // Reported as not sent, so not kept (decision 0164).
                if let Some(c) = self.contacts.as_mut() {
                    c.stop_waiting(&to.user, id);
                }
                return Err(e);
            }
            self.saved();
        }
        Ok(id)
    }

    /// A send to `user` refused for every device (by the relay, or at the
    /// key check against the held list): fetch their list and replay it, at
    /// most once a minute each. Whether it moved on; an error if the
    /// directory did not say. The device numbers are fetched again with the
    /// next send.
    async fn refetch_refused(&mut self, user: &str) -> Result<bool> {
        let clk = self.contact_minutes();
        let due = self
            .refused_fetched_at
            .get(user)
            .is_none_or(|at| clk.saturating_sub(*at) >= LISTED_CHECK_MINUTES);
        let Some(account) = self
            .contacts
            .as_ref()
            .and_then(|c| c.contact(user))
            .map(|h| h.held().body.account)
        else {
            return Ok(false);
        };
        if !due {
            return Ok(false);
        }
        self.device_numbers.remove(user);
        let moved = self.fetch_and_replay(user, account, clk).await?;
        self.refused_fetched_at.insert(user.to_owned(), clk);
        Ok(moved)
    }

    /// Send what was kept for each person no longer held: a person checked
    /// them again, or a handover arrived (increment 13). Each goes under
    /// the id the app was given, oldest first; one that fails stays kept,
    /// with those after it, for the next poll. Each is saved before it goes,
    /// like any send. Runs with each poll and after a check is confirmed.
    #[doc(hidden)]
    pub async fn send_waiting(&mut self) {
        let sink = self.state_sink.clone();
        self.send_waiting_with(|| {
            sink.clone().map(|sink| {
                move |state: Vec<u8>| async move { sink.save(&state).map_err(Error::StateSink) }
            })
        })
        .await;
    }

    /// The same for a host that saves the state itself
    /// ([`host_saves`](Self::host_saves)), through `save`.
    #[doc(hidden)]
    pub async fn send_waiting_saving<F, Fut>(&mut self, save: F)
    where
        F: Fn(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.send_waiting_with(|| Some(&save)).await;
    }

    async fn send_waiting_with<F, Fut, S>(&mut self, save: S)
    where
        S: Fn() -> Option<F>,
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let ready: Vec<String> = match &self.contacts {
            None => return,
            Some(c) => c
                .waiting
                .iter()
                .filter(|(user, w)| !w.is_empty() && !c.is_held(user) && c.contact(user).is_some())
                .map(|(user, _)| user.clone())
                .collect(),
        };
        let mut any = false;
        for user in ready {
            while let Some(next) = self
                .contacts
                .as_ref()
                .and_then(|c| c.waiting.get(&user))
                .and_then(|w| w.first().cloned())
            {
                // The device numbers come from the directory for the list
                // held now; this address is used only if it gives none.
                let to = DeviceAddr::new(&user, 1);
                let sent = self
                    .send_to_all(&to, &next.message, Some(next.id), &save)
                    .await;
                if sent.is_err() {
                    break;
                }
                self.state_generation = self.state_generation.saturating_add(1);
                self.save_due = true;
                any = true;
            }
        }
        // As after a send: their copies, and their receipts, need a poll.
        if any {
            self.wake_receive();
        }
    }

    /// The devices an app's message to `to` goes to: `to` alone without
    /// checked contacts; otherwise each device `to`'s person's list names
    /// that is signed in at this device's clock, by the numbers the
    /// directory gives for them (fetched once per list version). The
    /// directory is not trusted for this: each device's session is checked
    /// against the list, so a wrong number only fails that device's send.
    /// If the directory gives none, `to` alone, under the same check. If it
    /// cannot be reached or refuses for too many lookups, that failure,
    /// unless the numbers known already are enough: without an answer `to`
    /// is a guess, and somebody with a new phone is not at it.
    ///
    /// What stays: a directory that gives numbers for fewer devices than the
    /// list names leaves the others out, and the sender is not told.
    async fn recipients(&mut self, to: &DeviceAddr) -> Result<Vec<DeviceAddr>> {
        self.fetch_if_computer_lapsed(&to.user).await;
        let clk = self.contact_minutes();
        let Some(contacts) = &self.contacts else {
            return Ok(vec![to.clone()]);
        };
        let current = contacts
            .current(&to.user, clk)
            .filter(|keys| !keys.is_empty())
            .ok_or_else(|| Error::NotChecked(to.user.clone()))?;
        let Some((account, version)) = contacts.account_of(&to.user) else {
            return Ok(vec![to.clone()]);
        };
        if self
            .device_numbers
            .get(&to.user)
            .is_none_or(|(v, _)| *v != version)
        {
            let asked = self.ask_device_numbers(&to.user, account, version).await;
            if let Err(e) = asked
                && self.known_devices(&to.user, &current).len() < current.len()
            {
                self.reconnect_after(e).await?;
                self.ask_device_numbers(&to.user, account, version).await?;
            }
        }
        let known = self.known_devices(&to.user, &current);
        Ok(match known.is_empty() {
            true => vec![to.clone()],
            false => known,
        })
    }

    /// A question to the directory failed with `e`: make the connections
    /// anew, to ask once more. Not if it only took too long, which it would
    /// again.
    async fn reconnect_after(&mut self, e: Error) -> Result<()> {
        match e {
            Error::Io(io) if io.kind() != std::io::ErrorKind::TimedOut => {
                self.reconnect_with_patience().await
            }
            e => Err(e),
        }
    }

    /// Fetch the numbers of `user`'s devices for their list's `version`.
    /// Fails only if the directory cannot be reached, or refuses for too
    /// many lookups.
    async fn ask_device_numbers(
        &mut self,
        user: &str,
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        version: u64,
    ) -> Result<()> {
        let party = &self.party;
        let answer = self
            .directory
            .fetch_devices(user, &account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        if answer == DirResponse::RateLimited {
            return Err(Error::Directory(answer));
        }
        if let DirResponse::Devices { devices } = answer {
            let numbers = devices
                .into_iter()
                .filter_map(|(d, identity)| {
                    let key: [u8; 32] = identity.try_into().ok()?;
                    let mut ec = [0u8; 33];
                    ec[0] = 0x05;
                    ec[1..].copy_from_slice(&key);
                    Some((d, ec))
                })
                .collect();
            self.device_numbers
                .insert(user.to_owned(), (version, numbers));
        }
        Ok(())
    }

    /// The devices of `user` with the keys `current` whose numbers are
    /// known: the directory gave them, or else a session with that key is
    /// held there.
    fn known_devices(
        &self,
        user: &str,
        current: &[tacenta_core::crypto::IdentityEc],
    ) -> Vec<DeviceAddr> {
        let numbers = self.device_numbers.get(user).map(|(_, n)| n.as_slice());
        let mut known: Vec<DeviceAddr> = Vec::new();
        for key in current {
            let mut at: Vec<DeviceAddr> = numbers
                .unwrap_or_default()
                .iter()
                .filter(|(_, ec)| ec == key)
                .map(|(d, _)| DeviceAddr::new(user, *d))
                .collect();
            if at.is_empty() {
                let held = self.sessions.iter().filter(|a| a.user == user);
                at.extend(
                    held.filter(|a| self.session_key(a).as_ref() == Some(key))
                        .cloned(),
                );
            }
            at.retain(|a| *a != self.me && !known.contains(a));
            known.append(&mut at);
        }
        known
    }

    /// The key of the device a session is held with at `at`.
    fn session_key(&self, at: &DeviceAddr) -> Option<tacenta_core::crypto::IdentityEc> {
        self.party.session_identity_ec(&peer_address(at).ok()?)
    }

    /// On a computer its phone linked: whether it is signed in, by its own
    /// clock against the list that names it (decision 0162). At 12 days the
    /// person is told to open the app on the phone; at 13 days the computer
    /// stops sending, a day before contacts stop at 14. `None` on a phone,
    /// or on a device no list names.
    #[doc(hidden)]
    pub fn computer_state(&self) -> Option<ComputerState> {
        if !self.is_linked_computer() {
            return None;
        }
        if self.signed_out {
            return Some(if self.removed_by_phone {
                ComputerState::Removed
            } else {
                ComputerState::SignedOutHere
            });
        }
        let issued = self.own_list()?.body.issued;
        let age = self.contact_minutes().saturating_sub(issued);
        Some(if age >= COMPUTER_STOPS_MINUTES {
            ComputerState::SignedOut
        } else if age >= COMPUTER_WARNS_MINUTES {
            ComputerState::EndingSoon
        } else {
            ComputerState::SignedIn
        })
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

    /// Open a session with `to` if there is none, with its keys from the
    /// directory. With checked contacts, only under a key their list names
    /// now; a session already open must be under one too.
    async fn open_session(&mut self, to: &DeviceAddr) -> Result<()> {
        self.open_session_as(to, false).await
    }

    /// The same; with `renew` a new session, also if there is one.
    async fn open_session_as(&mut self, to: &DeviceAddr, renew: bool) -> Result<()> {
        self.ensure_signed_in()?;
        let _ = self.republish().await;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let peer = peer_address(to)?;
        // With checked contacts: only to a checked account that is not held,
        // and only over a session under a key its list names now. A receipt
        // goes the same way: it answers a message decrypted under such a key.
        let listed = match &self.contacts {
            None => None,
            Some(contacts) => {
                let clk = self.contact_minutes();
                let current = contacts
                    .current(&to.user, clk)
                    .filter(|keys| !keys.is_empty())
                    .ok_or_else(|| Error::NotChecked(to.user.clone()))?;
                if let Some(held) = self.party.session_identity_ec(&peer)
                    && !current.contains(&held)
                {
                    return Err(Error::UnexpectedIdentity(to.clone()));
                }
                Some((current, contacts.retired(&to.user).to_vec()))
            }
        };
        if renew || !self.sessions.contains(to) {
            let peer_bundle = match self.fetch_bundle(to).await {
                Err(e @ Error::Io(_)) => {
                    self.reconnect_after(e).await?;
                    self.fetch_bundle(to).await?
                }
                other => other?,
            };
            let opened = match &listed {
                None => {
                    self.party
                        .establish_session(&peer, &peer_bundle, &mut rng)
                        .await
                }
                Some((current, retired)) => {
                    self.party
                        .establish_session_known(&peer, &peer_bundle, current, retired, &mut rng)
                        .await
                }
            };
            opened.map_err(|e| match P::classify(&e) {
                Failure::UnexpectedIdentity => Error::UnexpectedIdentity(to.clone()),
                _ => crypto(e),
            })?;
            self.sessions.insert(to.clone());
            // A new session is a session-affecting event (0078, decision 2).
            self.state_generation = self.state_generation.saturating_add(1);
        }
        Ok(())
    }

    /// Send `to` a frame that is not kept and not sent again: a receipt, or
    /// the records.
    async fn send_unkept<F, Fut>(
        &mut self,
        to: &DeviceAddr,
        frame: Vec<u8>,
        save: Option<F>,
    ) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        // Before any ratchet step or store commit: what the relay would
        // refuse costs nothing here.
        if frame.len() > MAX_MESSAGE_BYTES {
            return Err(Error::InvalidArgument(
                "message exceeds the relay's per-message size limit",
            ));
        }
        self.settle_refused_advance()?;
        self.open_session(to).await?;
        let frame = self.padded(frame, 0);
        let sealed = self.encrypt_for(to, &frame).await?;
        self.make_send_durable(save).await?;
        self.transmit(to, sealed).await
    }

    /// Give the relay `payload` for `to`. If the connection is gone, connect
    /// again and try once more. If that gets no answer, the next poll fetches
    /// before it sends anything again.
    async fn transmit(&mut self, to: &DeviceAddr, payload: Vec<u8>) -> Result<()> {
        self.transmit_seen(to, payload, &mut false).await
    }

    /// [`transmit`](Self::transmit), which says in `sent` whether a
    /// connection took the payload: if not, nothing was tried.
    async fn transmit_seen(
        &mut self,
        to: &DeviceAddr,
        payload: Vec<u8>,
        sent: &mut bool,
    ) -> Result<()> {
        let request = encode_request(&Request::Send {
            to: to.clone(),
            envelope: Envelope {
                kind: Kind::Dm,
                payload,
            },
        });
        let answer = match self.relay.request(&request).await {
            Ok(answer) => answer,
            Err(_) => {
                self.reconnect_with_patience().await?;
                *sent = true;
                // Set first, so it also stands when a pause cuts the request.
                let failed = std::mem::replace(&mut self.delivery.resend_failed, true);
                let answer = self.relay.request(&request).await?;
                self.delivery.resend_failed = failed;
                answer
            }
        };
        match decode_response(&answer) {
            Some(Response::Ok) => Ok(()),
            // Permanent: the message is over the relay's per-message size limit
            // Distinct from backpressure so a caller does not retry it.
            Some(Response::TooLarge) => Err(Error::Relay(RelayRefusal::TooLarge)),
            // Transient: the recipient's queue is at its count or byte budget.
            Some(Response::QueueFull) => Err(Error::Relay(RelayRefusal::QueueFull)),
            Some(Response::UnknownRecipient) => Err(Error::Relay(RelayRefusal::UnknownRecipient)),
            _ => Err(Error::Protocol("send was not accepted")),
        }
    }

    /// Save the state past a send through `save` if given, and record the
    /// send's ratchet advance in secure storage, so that a restore of any
    /// state older than this send is caught (the per-send window). A
    /// receive's advance still owed is recorded too, so the state saved after
    /// that receive is older than this send. Either failing fails the send. A
    /// save that fails leaves the counter where it was, so the state saved
    /// before is still good.
    async fn make_send_durable<F, Fut>(&mut self, save: Option<F>) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.advances_due += 1;
        // Until this is through, what is saved is not what is here.
        self.save_due = true;
        if let Some(save) = save {
            let state = self.state_for_sink().await;
            let saved = match state {
                Ok(state) => save(state).await,
                Err(e) => Err(e),
            };
            if let Err(e) = saved {
                // Nothing went out past the state saved before.
                self.advances_due = self.advances_due.saturating_sub(1);
                return Err(e);
            }
            self.saved();
        }
        let settled = self.settle_advances();
        // Saved with a message that will not go: save again without it.
        self.save_due |= settled.is_err();
        settled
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
        if self.signed_out {
            return Ok(SIGNED_OUT_STATE.to_vec());
        }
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
        self.drain_by(true).await
    }

    /// [`drain`](Self::drain) with one try to reconnect, for a caller that
    /// shares this client: it waits between tries without holding it.
    pub(crate) async fn drain_once(&mut self) -> Result<Vec<Received>> {
        self.drain_by(false).await
    }

    async fn drain_by(&mut self, patient: bool) -> Result<Vec<Received>> {
        // Held from a poll that did not end: already plaintext, and their
        // only copy (see `undelivered`). Handed over before anything else, so
        // that no slow network holds them back again, nor a later rollback
        // verdict, which would lose them.
        if !self.undelivered.is_empty() {
            self.unconfirmed.clear();
            self.release_notices();
            self.advances_due = self.advances_due.max(1);
            self.save_due = true;
            // Nothing was asked of the server: the next call does that.
            self.mail.notify_one();
            return Ok(self.hand_over());
        }
        self.ensure_signed_in()?;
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
        match self.poll_batch().await {
            Err(Error::Io(_)) => {
                if patient {
                    self.reconnect_with_patience().await?;
                } else {
                    self.redial().await?;
                }
                self.poll_batch().await
            }
            polled => polled,
        }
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
        let _ = self.settle_advances();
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
        self.register_records().await?;
        let poll = encode_request(&Request::Poll {
            device: self.me.clone(),
        });
        let fetched = self.relay.request(&poll).await?;
        self.delivery.resend_failed = false;
        // A message that will not open (`None`) keeps its place, so the
        // batch's positions and its acknowledgement stay right.
        let (from, messages): (u64, Vec<Option<StoredMessage>>) = match decode_response(&fetched) {
            Some(Response::Delivered { from, messages }) => {
                (from, messages.into_iter().map(Some).collect())
            }
            // Opened whatever this connection was told: the key is made
            // from the identity, so it is always at hand.
            Some(Response::DeliveredSealed { from, items }) => {
                let key = self.records_key();
                (
                    from,
                    items.iter().map(|item| open_stored(&key, item)).collect(),
                )
            }
            _ => return Err(Error::Protocol("expected a delivery")),
        };

        // Each decrypted message goes straight into `undelivered`: decrypting
        // consumed its key, so from that moment the plaintext exists nowhere
        // else, and a cancellation at a later await must not drop it.
        // A ciphertext from inside the range last handed over is one this
        // state already decrypted, handed over again (its acknowledgement was
        // owed when the process ended, or lost): not a loss. Any other that
        // will not decrypt is reported (decision 0152).
        // A device waiting for its phone that gets anything but a link
        // message from its own account: the phone has added it, since it
        // publishes the list before it sends the records. Take the list now,
        // checked as `finish_link` checks it, so the records below come from
        // a phone the list names and are read, not dropped and lost.
        if self.device_link.is_some()
            && messages.iter().flatten().any(|m| {
                m.from.user == self.me.user
                    && !m.envelope.payload.starts_with(LINK_PREFIX.as_slice())
            })
        {
            let _ = self.finish_link().await;
        }
        let (handed_from, handed_to) = self.handed;
        let mut failed = 0usize;
        let id_key = message_id_key(&zeroize::Zeroizing::new(self.party.export_identity()));
        let mut decrypted_any = false;
        // Something from this person's other device: it is there, so what
        // waits for it goes soon, however long the wait had become.
        if !messages.is_empty()
            && let Some(other) = self.own_other()
            && messages.iter().flatten().any(|m| m.from == other)
        {
            self.delivery.copies_soon();
        }
        for (i, message) in messages.iter().enumerate() {
            let position = from + i as u64;
            let duplicate = (handed_from..handed_to).contains(&position);
            // Sealed by the server and not opened under this device's key:
            // it says neither who sent it nor what it is. The sender, never
            // given a receipt, sends it again (decision 0156).
            let Some(message) = message else {
                failed += 1;
                continue;
            };
            // A copy of a ciphertext this state already decrypted (a resend
            // whose first copy arrived): dropped, not reported, and its
            // receipt owed again (decision 0156).
            let cid = message_id(&id_key, &message.from, &message.envelope.payload);
            if self.delivery.seen_before(&cid) {
                failed += 1;
                continue;
            }
            // A call check's message: never decrypted or shown, taken only
            // for a person this phone's person is checking (decision 0162).
            if let Some(call) = message
                .envelope
                .payload
                .strip_prefix(CALL_PREFIX.as_slice())
            {
                failed += 1;
                self.take_call(&message.from.user, call);
                continue;
            }
            // A link message: never decrypted or shown, taken only from this
            // account's own devices while a link runs (decision 0162).
            if let Some(link) = message
                .envelope
                .payload
                .strip_prefix(LINK_PREFIX.as_slice())
            {
                failed += 1;
                let from = message.from.clone();
                self.take_link(&from, link);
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
            // With checked contacts, a message from a key no checked list
            // names is dropped here, before any key is touched: not shown and
            // not reported (decision 0162). It is not remembered as seen, so
            // the sender's resend is read once this person checks them.
            let payload = self.unframe(&message.from.user, &message.envelope.payload);
            if !self.sender_is_listed(&message.from, &peer, &payload) {
                failed += 1;
                if let Some(contacts) = &mut self.contacts {
                    contacts.dropped = contacts.dropped.saturating_add(1);
                }
                // With no session its key cannot be told. From where this
                // person's other device is, it may be a copy: say so.
                if self.party.session_identity_ec(&peer).is_none()
                    && self.own_other().as_ref() == Some(&message.from)
                {
                    if !duplicate && self.unreadable_from.insert(message.from.clone()) {
                        self.copy_missing(&message.from);
                    }
                    self.heal_own_session(&message.from);
                }
                continue;
            }
            let plaintext = match self.party.decrypt(&peer, &payload, &mut rng).await {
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
                    if !duplicate {
                        self.heal_own_session(&message.from);
                    }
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
            if self.is_own_other_at(from_peer)
                && let Some(key) = self.party.session_identity_ec(&peer)
            {
                self.delivery.heard_from(&key, from_peer.device);
            }
            match delivery::parse(&plaintext) {
                delivery::Frame::Raw(_) => {
                    self.delivery.saw(cid.clone(), None);
                    self.undelivered.push(Received {
                        from: from_peer.clone(),
                        plaintext,
                        id: cid,
                        sent_to: None,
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
                        sent_to: None,
                    });
                }
                // What this person sent from their other device. Taken only
                // from the device this one's own list names, and only for a
                // friend checked here, so that no one, and not that device
                // either, can make up a conversation.
                delivery::Frame::Sent {
                    run,
                    number,
                    id,
                    user,
                    body,
                } => {
                    if !self.is_own_other_at(from_peer) {
                        self.delivery.saw(cid, None);
                        continue;
                    }
                    let checked = user != self.me.user
                        && self
                            .contacts
                            .as_ref()
                            .is_some_and(|c| c.contact(user).is_some());
                    // On the phone, someone not checked was removed while the
                    // copy was on its way: nothing is lost. The computer
                    // can't tell that from records that did not arrive.
                    let unknown = !checked && self.is_linked_computer();
                    if self.delivery.saw_copy(&run, number) || unknown {
                        self.copy_missing(from_peer);
                    }
                    if !checked {
                        self.delivery.saw(cid, None);
                        continue;
                    }
                    self.delivery.saw(cid, Some((from_peer.clone(), id)));
                    self.delivery.owe_receipt(from_peer.clone(), id);
                    self.undelivered.push(Received {
                        from: from_peer.clone(),
                        plaintext: body.to_vec(),
                        id: id_hex(&id),
                        sent_to: Some(user.to_owned()),
                    });
                }
                delivery::Frame::Receipt(ids) => {
                    self.delivery.saw(cid, None);
                    // The computer opened a new session, as it could not
                    // read the old one: the records may be lost with it.
                    if ids.contains(&delivery::NEW_SESSION) && self.is_own_other_at(from_peer) {
                        self.forget_records_sent();
                    }
                    if self.delivery.confirm(from_peer, &ids) {
                        self.save_due = true;
                    }
                }
                // The phone's records, taken only by its own computer from
                // the phone its own list names (decision 0162, P6).
                delivery::Frame::Records(bytes) => {
                    self.delivery.saw(cid, None);
                    if self.is_linked_computer() && self.is_own_other_at(from_peer) {
                        let me = self.party.identity_ec();
                        if let Some(contacts) = self.contacts.as_mut()
                            && contacts.adopt_records(bytes, &me)
                        {
                            // Someone the phone no longer names, blocked
                            // say, gets nothing more from here either.
                            let own = &self.me.user;
                            self.delivery.outbox.retain(|p| {
                                p.to.user == *own || contacts.contact(&p.to.user).is_some()
                            });
                            self.alerts
                                .retain(|a| contacts.contact(a.kind.user()).is_some());
                            self.state_generation = self.state_generation.saturating_add(1);
                            self.save_due = true;
                        }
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
        // `advances_due`). Anything held counts, not only this poll's
        // messages: a poll cancelled after a decrypt never reached here.
        if !self.undelivered.is_empty() || decrypted_any {
            self.advances_due = self.advances_due.max(1);
            self.save_due = true;
        }

        if !messages.is_empty() {
            // A poll hands over a page of a long queue at a time (the relay's
            // `POLL_PAGE_BYTES`). There may be more, and no push will come
            // for it, so a caller waiting on the mail signal polls again.
            self.mail.notify_one();
            let up_to = from + messages.len() as u64;
            if failed < messages.len() {
                // Something in this batch decrypted: this range is now handed
                // over, and its ciphertexts will not decrypt again here.
                self.handed = (from, up_to);
            }
            if self.undelivered.is_empty() && !decrypted_any && !self.delivery.owes_session() {
                // Nothing to hand over (the batch was ciphertexts this state had
                // already decrypted, or poison): release it now, since no
                // later poll may come to do it. A batch that decrypted (only
                // receipts, say) waits for the state past it to be saved, and
                // so does one that showed the session with the other device
                // is broken: stopped before that, it is handed over again.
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
        // A phone whose account moved away wipes itself (increment 12).
        if self.own_list().is_some() {
            let _ = self.check_moved().await;
        }
        // A computer its phone signed out signs itself out, also if the app
        // never asks (`Devices::profile`).
        let _ = self.check_still_listed().await;
        // What was read is handed over before anything else that needs the
        // network. The mail signal was pinged above, so the next poll does
        // the rest.
        if self.undelivered.is_empty() {
            // A last-resort key this poll rotated, or one still to be
            // published (decision 0160). Best-effort: it stays pending.
            let _ = self.republish().await;
            self.fetch_claimed().await;
            if !self.host_saves {
                self.send_waiting().await;
            }
            self.send_call_replies().await;
            self.send_link_replies().await;
            let _ = self.send_records_if_due().await;
            if messages.is_empty() {
                self.encrypt_copies().await;
                self.send_copies().await;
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
        let sent: delivery::SentTo = (0u32..)
            .zip(&held)
            .filter_map(|(at, m)| Some((at, m.sent_to.clone()?)))
            .collect();
        let mut out = encode_inbox(&held);
        self.delivery.encode(&mut out, unconfirmed, &sent);
        out
    }

    /// Re-key this client's identity: generate a fresh identity, rotate the
    /// directory binding to it — authorized by the current key (decision
    /// record 0024) — and adopt it.
    ///
    /// Rotation invalidates existing peer sessions: the new identity has an
    /// empty store, so the next [`send`](Client::send) to each peer opens a
    /// fresh session under the new key. The SDK does not yet show peers a
    /// key change or offer key verification. The server ends the relay
    /// connection made under the old key; the next send or poll finds it closed
    /// and connects again under the new one.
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

    /// On the phone: ask the server to wake this app through Apple's or
    /// Google's push service when a message waits and the app is closed
    /// (decision 0162, increment 16), or with `None`, to stop. The wake
    /// carries nothing: not who it is from, not how many, not what it says.
    /// `Ok(false)` if the server will not wake this device: it is not the
    /// phone its list names, the token is not one the platform gives, or
    /// the server has no push service for the platform. A device its account
    /// no longer has is told that instead, and if that could not be asked,
    /// the error says why. The token is given again on every reconnect, and a token not given again for 60 days is
    /// dropped, so the app gives it at each start. A connection found closed
    /// is made again once; a server that closes that one too, on the request,
    /// is one from before push. After a `None` that failed, no reconnect
    /// gives the old token again.
    pub async fn set_push(&mut self, push: Option<PushToken>) -> Result<bool> {
        if push.is_none() {
            // Before it is sent: connecting again gives the token this holds.
            self.push = None;
        }
        let accepted = match self.send_push(push.clone()).await {
            Err(Error::Io(_)) => {
                self.redial().await?;
                match self.send_push(push.clone()).await {
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
                    other => other?,
                }
            }
            other => other?,
        };
        self.push = if accepted { push } else { None };
        if !accepted && let Some(unasked) = self.refuse_if_signed_out().await? {
            return Err(unasked);
        }
        Ok(accepted)
    }

    /// This device's records key, made from its identity.
    fn records_key(&self) -> tacenta_core::records::RecordsKey {
        tacenta_core::records::RecordsKey::derive(&zeroize::Zeroizing::new(
            self.party.export_identity(),
        ))
    }

    /// Ask the server, once per connection, to seal what it stores for this
    /// device to its records key. The key is made from the identity, so
    /// nothing has to be saved before it is given. A server that refuses it
    /// stores plainly, as before; an older one closes the connection on the
    /// request. A connection can also end for any other reason just then
    /// (a server restarting), so the client dials again and asks once more;
    /// only a second close on a fresh connection is taken as an older
    /// server, and that connection stays plain (a server that lies about
    /// this was already able to read every sender live: the threat model's
    /// residual).
    async fn register_records(&mut self) -> Result<()> {
        if self.records != Records::Unasked {
            return Ok(());
        }
        let key = self.records_key().public();
        let request = encode_request(&Request::SetRecordsKey { key });
        for attempt in 0..2 {
            match self.relay.request(&request).await {
                Ok(answer) => {
                    return match decode_response(&answer) {
                        Some(Response::RecordsKeySet { accepted }) => {
                            self.records = if accepted {
                                Records::Sealed
                            } else {
                                Records::Plain
                            };
                            Ok(())
                        }
                        _ => Err(Error::Protocol("expected an answer to the records key")),
                    };
                }
                // Silence is not a close, and a request that never went out
                // says nothing of the server: asked again with the next poll.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Err(e.into());
                }
                Err(_) => {
                    self.redial().await?;
                    if attempt == 1 {
                        self.records = Records::Plain;
                    }
                }
            }
        }
        Ok(())
    }

    async fn send_push(&mut self, push: Option<PushToken>) -> Result<bool> {
        let request = encode_request(&Request::SetPush { push });
        match decode_response(&self.relay.request(&request).await?) {
            Some(Response::PushSet { accepted }) => Ok(accepted),
            _ => Err(Error::Protocol("expected an answer to the push token")),
        }
    }

    /// Close the relay connection, for a client that is stopping: the server
    /// then counts this device as gone, so a phone with push on is woken
    /// for its next message. A later call reconnects. Copies for the other
    /// device go first, for at most two seconds: an app is often closed right
    /// after a send.
    pub async fn close_relay(&mut self) {
        tokio::select! {
            () = self.send_copies() => {}
            () = sleep(CLOSE_COPIES_LIMIT) => {}
        }
        self.relay.close().await;
    }

    /// The switch every connection of this client is under.
    pub(crate) fn net(&self) -> dial::Net {
        self.endpoints.dialer.net.clone()
    }

    /// The push token this phone gave and the server took, if any.
    pub fn push(&self) -> Option<&PushToken> {
        self.push.as_ref()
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
        match within_limit(conn.sign_up_user(api_key, username, password)).await? {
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
        match within_limit(conn.change_password(api_key, username, current, new)).await? {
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
        Self::sign_in_with_party(config, party, dialer, &SignInBy::Password).await
    }

    /// Sign a new phone in by the recovery key the secret words make,
    /// under a new identity (decision 0162, increments 12 and 14): no
    /// password, a number the server assigns. For tests; an app moves an
    /// account in through the facade.
    #[doc(hidden)]
    pub async fn sign_in_by_words(
        config: &AccountConfig,
        key: Arc<tacenta_devicelist::RecoveryKey>,
    ) -> Result<Self> {
        let identity = Self::fresh_identity(&config.identifier, 0)?;
        Self::sign_in_by_words_trusting(config, &Dialer::tcp(None), &identity, key).await
    }

    /// Sign a new phone in under `identity` by the recovery key the secret
    /// words make (decision 0162, increments 12 and 14): no password, a
    /// number the server assigns.
    pub(crate) async fn sign_in_by_words_trusting(
        config: &AccountConfig,
        dialer: &Dialer,
        identity: &[u8],
        key: Arc<tacenta_devicelist::RecoveryKey>,
    ) -> Result<Self> {
        let party = P::from_identity(&config.identifier, 0, identity).map_err(crypto)?;
        Self::sign_in_with_party(config, party, dialer, &SignInBy::Words { key }).await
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
        Self::sign_in_with_party(config, party, dialer, &SignInBy::Password).await
    }

    /// Sign in and provision under a saved device identity (from
    /// [`export_identity`](Client::export_identity)), keeping the same bound
    /// key across restarts.
    pub async fn sign_in_with_identity(config: &AccountConfig, identity: &[u8]) -> Result<Self> {
        let party =
            P::from_identity(&config.identifier, config.device, identity).map_err(crypto)?;
        Self::sign_in_with_party(config, party, &Dialer::tcp(None), &SignInBy::Password).await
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
        let mut client =
            Self::sign_in_with_party(config, party, dialer, &SignInBy::Password).await?;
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
        Self::sign_in_sealed_by(config, dialer, state, store, false).await
    }

    /// [`sign_in_with_state_sealed_trusting`](Self::sign_in_with_state_sealed_trusting),
    /// or, with `as_phone`, with no password: bound again as the phone the
    /// account's list names (decision 0162, increment 12).
    pub(crate) async fn sign_in_sealed_by(
        config: &AccountConfig,
        dialer: &Dialer,
        state: &[u8],
        store: Arc<dyn SecureStore + Send + Sync>,
        as_phone: bool,
    ) -> Result<Self> {
        let opened = open_sealed(&*store, state)?;
        // A phone goes on only with the checked-contact rules on. A state
        // without them is from before its first list, or an older release's:
        // refused here, before the server is asked.
        if as_phone && opened.contacts.is_none() {
            return Err(Error::Account(AccountResponse::SignInRefused));
        }
        let by = match (&opened.bound, as_phone) {
            (_, false) => SignInBy::Password,
            (Some(bound), true) => SignInBy::Phone(bound.user.clone()),
            (None, true) => {
                return Err(Error::InvalidArgument(
                    "this saved state names no device: sign in with the password",
                ));
            }
        };
        // Device 0 asks for a new number only on a fresh sign-in (G1): a
        // saved state goes on under the number it is bound to. So does
        // device 1, the number a plain sign-in names: a phone whose number
        // the server assigned restores through it too. A number from 2 up
        // is the caller's own choice and must match.
        let bound_config;
        let config = match (config.device, &opened.bound) {
            (0 | 1, Some(bound)) => {
                bound_config = AccountConfig {
                    device: u8::try_from(bound.device)
                        .map_err(|_| Error::Protocol("a saved device number out of range"))?,
                    ..config.clone()
                };
                &bound_config
            }
            (0, None) => {
                return Err(Error::InvalidArgument(
                    "this saved state names no device number: sign in with it",
                ));
            }
            _ => config,
        };
        // Before sign-in only the username and device are known; the exact
        // address (with its tenant) is checked once the server has said it.
        opened.expect_user(&config.identifier, u32::from(config.device))?;
        let mut split = split_state(&opened.body)?;
        split.handed = opened.handed;
        split.inbox = opened.inbox.clone();
        split.delivery = opened.delivery.clone();
        let mut party =
            P::from_identity(&config.identifier, config.device, split.identity).map_err(crypto)?;
        let token = Self::account_token(config, dialer, &by).await?;
        let mut directory = Directory::new(dialer, config.directory);
        let mut verdict = match &opened.bound {
            Some(bound) => {
                witness_generation(&party, bound, opened.generation, &mut directory).await?
            }
            None => Witnessed::NoVerdict(Some(DirResponse::Unregistered)),
        };
        let mut older = opened.stale || verdict.older().is_some();
        if !older {
            restore_prekeys_into(&mut party, &split)?;
        }
        let mut me = Self::provision(
            config,
            &mut party,
            dialer,
            token.as_ref().map(|t| t.as_str()),
            &by,
        )
        .await?;
        if matches!(verdict, Witnessed::NoVerdict(Some(_))) {
            // A new connection, so the witness is its first question (a
            // directory that predates it closes the connection on it).
            directory.hang_up();
            let late = witness_generation(&party, &me, opened.generation, &mut directory).await?;
            if late.older().is_some() && !older {
                // The restored store was provisioned before the answer came:
                // drop it and provision a new one with the same token. Nothing
                // has been decrypted yet.
                party.discard_prekeys();
                older = true;
                me = Self::provision(
                    config,
                    &mut party,
                    dialer,
                    token.as_ref().map(|t| t.as_str()),
                    &by,
                )
                .await?;
            }
            verdict = late;
        }
        opened.expect_address(&me)?;
        let mut client = Self::account_client(config, party, dialer, directory, me).await?;
        client.contacts = opened.contacts.clone();
        // Signed in, so the account is there: whatever this phone asked, it
        // was not deleted (decision 0177).
        if let Some(contacts) = client.contacts.as_mut() {
            contacts.deleting = false;
        }
        client
            .adopt_restore(older, &verdict, opened.generation, &split)
            .await?;
        // Hold the store for the restored client's life (per-send commits
        // on).
        client.attach_secure_store(store)?;
        if older {
            // The directory learns the new number, so the same copy starts
            // past it next time.
            let _ = client.checkpoint().await;
        }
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
        by: &SignInBy,
    ) -> Result<Self> {
        let token = Self::account_token(config, dialer, by).await?;
        // Before anything is registered, so a try that fails here can simply
        // be made again.
        let mut directory = Directory::new(dialer, config.directory);
        directory.open().await?;
        let me = Self::provision(
            config,
            &mut party,
            dialer,
            token.as_ref().map(|t| t.as_str()),
            by,
        )
        .await?;
        // Stock the one-time pool at enrollment, as `connect` does, so the
        // first contacts get one-time keys. Best-effort, for the reason given
        // there. Not on a sign-in from saved state: each deposit keeps only
        // the newest `RETIRED_KEPT` keys already offered, so depositing at
        // every launch would drop a key whose first message is still queued
        // after two launches (decision 0161).
        let _ = Self::deposit_prekeys(&mut party, &mut directory, &me).await;
        Self::account_client(config, party, dialer, directory, me).await
    }

    /// Sign in for a session token; none unless `by` is the password.
    async fn account_token(
        config: &AccountConfig,
        dialer: &Dialer,
        by: &SignInBy,
    ) -> Result<Option<zeroize::Zeroizing<String>>> {
        if !matches!(by, SignInBy::Password) {
            return Ok(None);
        }
        let mut accounts = dialer.accounts(config.accounts).await?;
        let asked = accounts.sign_in(&config.api_key, &config.identifier, &config.password);
        match within_limit(asked).await? {
            AccountResponse::SignedIn { token, .. } => Ok(Some(zeroize::Zeroizing::new(token))),
            AccountResponse::TenantCreated { .. } | AccountResponse::UserCreated { .. } => {
                Err(Error::Protocol("unexpected account response"))
            }
            other => Err(Error::Account(other)),
        }
    }

    /// Publish `party`'s bundle and provision this device's identity under
    /// the account handle, returning the device's address: with the session
    /// `token`, or as `by` says.
    async fn provision(
        config: &AccountConfig,
        party: &mut P,
        dialer: &Dialer,
        token: Option<&str>,
        by: &SignInBy,
    ) -> Result<DeviceAddr> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let bundle_bytes = party.publish_bundle(&mut rng).await.map_err(crypto)?;
        let identity = party.identity_key();
        let mut provisioning = dialer.provisioning(config.provisioning).await?;
        let party = &*party;
        let possession = |ch: &[u8]| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err());
        let (asked, token) = match by {
            SignInBy::Password => {
                let token = token.ok_or(Error::Protocol("no session to provision with"))?;
                (u32::from(config.device), token)
            }
            SignInBy::Phone(_) => (u32::from(config.device), ""),
            SignInBy::Words { .. } => (0, ""),
        };
        let outcome = within_limit(async {
            match by {
                SignInBy::Password => {
                    provisioning
                        .provision(token, asked, identity, bundle_bytes, possession)
                        .await
                }
                SignInBy::Phone(user) => {
                    provisioning
                        .provision_phone(user, asked, identity, bundle_bytes, possession)
                        .await
                }
                SignInBy::Words { key } => {
                    use tacenta_devicelist::Signer as _;
                    let mut listed = [0x05; tacenta_devicelist::IDENT_LEN];
                    listed[1..].copy_from_slice(&identity);
                    let card = key.public();
                    let signed = |ch: &[u8]| {
                        tacenta_devicelist::provision_message(&card, ch, &listed)
                            .and_then(|m| key.sign(tacenta_devicelist::Label::Provision, &m).ok())
                            .map(|s| s.to_vec())
                            .unwrap_or_default()
                    };
                    provisioning
                        .provision_by_recovery(
                            &config.api_key,
                            &config.identifier,
                            identity,
                            bundle_bytes,
                            possession,
                            signed,
                        )
                        .await
                }
            }
        })
        .await;
        let outcome = outcome.map_err(|e| {
            // A server from before G1 closes the connection on an
            // assign request, and so does a network that loses the
            // answer; the client cannot tell them apart. Say both, as a
            // network failure to retry, and never fall back to a number
            // of this device's choosing. A retry under the same identity
            // gets the same number back; a kept state keeps the identity,
            // and without one each sign-in on device 0 is a new device.
            if asked == 0 {
                Error::Io(std::io::Error::new(
                    e.kind(),
                    "no answer to the request for a device number: the network \
                         failed, or the server is too old to assign one",
                ))
            } else {
                Error::Io(e)
            }
        })?;
        match (asked, outcome) {
            (1.., ProvisionOutcome::Provisioned { handle }) => Ok(DeviceAddr::new(handle, asked)),
            (0, ProvisionOutcome::Assigned { handle, device }) => {
                Ok(DeviceAddr::new(handle, device))
            }
            (_, ProvisionOutcome::Provisioned { .. } | ProvisionOutcome::Assigned { .. }) => {
                Err(Error::Protocol("unexpected provisioning answer"))
            }
            (_, other) => Err(Error::Provision(other)),
        }
    }

    /// Authenticate to the relay as the provisioned handle and build the
    /// client around `directory` (peer lookups).
    async fn account_client(
        config: &AccountConfig,
        party: P,
        dialer: &Dialer,
        directory: Directory,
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
                relay: config.relay,
                provisioning: Some(config.provisioning),
                dialer: dialer.clone(),
            },
            origin: Origin::Account,
            republish_pending: false,
            sign_in_required: false,
            unproven_older: 0,
            legacy_lookup: false,
            delivery: delivery::Delivery::default(),
            contacts: None,
            contact_clock: None,
            unreadable_from: HashSet::new(),
            alerts: Vec::new(),
            next_alert: 1,
            #[cfg(feature = "test-signer")]
            tamper: FrameTamper::default(),
            calls: HashMap::new(),
            call_replies: Vec::new(),
            phone_link: None,
            device_link: None,
            link_stopped_at: None,
            link_replies: Vec::new(),
            records_sent: None,
            records_refused: None,
            device_numbers: HashMap::new(),
            refused_fetched_at: HashMap::new(),
            signed_out: false,
            removed_by_phone: false,
            move_in: None,
            moving_out: None,
            moved_away: false,
            wiped: false,
            moved_checked_at: None,
            listed_checked_at: None,
            healed_at: None,
            lapse_fetched_at: HashMap::new(),
            host_saves: false,
            ack_due: None,
            advances_due: 0,
            advance_refused: false,
            handed: (0, 0),
            undecryptable: Vec::new(),
            unconfirmed: Vec::new(),
            state_sink: None,
            save_due: false,
            push: None,
            records: Records::Unasked,
        })
    }
}

/// How long to wait before each further try to connect: about 1, 2, 4 and
/// 8 seconds, each half to one-and-a-half times that, so a fleet cut off by
/// one restart does not come back in lockstep.
fn retry_delays() -> impl Iterator<Item = std::time::Duration> {
    [1, 2, 4, 8].into_iter().map(|secs| {
        let jitter: u8 = rand::Rng::random(&mut rand::rngs::OsRng.unwrap_err());
        std::time::Duration::from_secs(secs).mul_f64(0.5 + f64::from(jitter) / 255.0)
    })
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

#[cfg(test)]
mod civil_date_tests {
    #[test]
    fn days_become_dates() {
        assert_eq!(super::civil_date(0), "1970-01-01");
        assert_eq!(super::civil_date(59), "1970-03-01");
        assert_eq!(super::civil_date(11_016), "2000-02-29");
        assert_eq!(super::civil_date(20_437), "2025-12-15");
        assert_eq!(super::civil_date(20_802), "2026-12-15");
    }
}
