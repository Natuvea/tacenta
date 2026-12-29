//! The seam, as a trait.
//!
//! `tacenta-core::crypto` is the single place
//! this product names its cryptographic provider, and mapped every item of that
//! surface onto an `open-tacenta` counterpart. This is that surface written as a
//! trait, so more than one provider can implement it.
//!
//! Two properties fall out of writing it as a trait:
//!
//! - **Substitutability.** A provider can be replaced without the client above
//!   the seam changing, because the client is written against the trait.
//! - **A provider tag on persisted state.** Sessions established under one
//!   provider cannot be continued under another, because implementations derive
//!   keys under different labels; the state envelope records which provider a
//!   session belongs to (see `SessionProvider`).
//!
//! ## Why every boundary is bytes
//!
//! The surface was already almost byte-oriented before this trait existed:
//! ciphertext went in and out as framed bytes, bundles serialized, identities
//! exported. What remained were a few provider-specific types, turned into bytes
//! here.
//!
//! So the trait deals in bytes and primitives at every boundary. Implementations
//! do **not** produce the same bytes and are not expected to, so the contract is
//! stated as behaviour, not bytes: behaviour is what crosses this boundary.

use rand::{CryptoRng, Rng};

/// The prefix of every statement an identity key signs for its own purposes
/// rather than over a server's challenge (decision 0163).
/// [`CryptoProvider::sign_challenge`] refuses a challenge that begins with it.
pub const RESERVED_PREFIX: &[u8] = b"Tacenta:";

/// The label of a generation record (decision 0163). Ends in `0xff`, which no
/// UTF-8 text contains, so no other label is a prefix of it or extends it.
pub const GENERATION_RECORD_LABEL: &[u8] = b"Tacenta:directory:generation-record:v1\xff";

/// The label of a password statement (decision 0162, 26 Dec), ended as
/// [`GENERATION_RECORD_LABEL`] is.
pub const PASSWORD_STATEMENT_LABEL: &[u8] = b"Tacenta:account:password:v1\xff";

/// What the phone's identity key signs to set a new password when the same
/// request signs the computer out: `PASSWORD_STATEMENT_LABEL || message`,
/// where `message` names the account, the connection and the password
/// (`tacenta_devicelist::password_message`). A server, or someone between,
/// cannot obtain it by sending it as a challenge.
pub fn password_statement(message: &[u8]) -> Vec<u8> {
    [PASSWORD_STATEMENT_LABEL, message].concat()
}

/// The message a device signs to say that its state reached `generation`
/// at the directory address `user`/`device` (decision 0163):
/// `GENERATION_RECORD_LABEL || len(user) u32 || user || device u32 ||
/// generation u64`, integers big-endian.
///
/// The identity key signs it through tacenta-core's application signature,
/// so the bytes signed are this message under core's own label. Only a copy
/// of this device can make one, which is why a directory that shows a valid
/// record for a higher generation proves that the state presented is older.
pub fn generation_record(user: &str, device: u32, generation: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(GENERATION_RECORD_LABEL.len() + 4 + user.len() + 12);
    m.extend_from_slice(GENERATION_RECORD_LABEL);
    let len = u32::try_from(user.len()).expect("a handle fits u32");
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(user.as_bytes());
    m.extend_from_slice(&device.to_be_bytes());
    m.extend_from_slice(&generation.to_be_bytes());
    m
}

/// Bytes in a device identity in the device-list form (decision 0162):
/// EncodeEC, `0x05` then the 32-byte curve key.
pub const IDENTITY_EC_LEN: usize = 33;

/// A device identity in the device-list form.
pub type IdentityEc = [u8; IDENTITY_EC_LEN];

/// Where a party is: who, and which of their devices.
///
/// A pair rather than a provider's own address type, because it is the same
/// pair in both and neither has any business owning it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    pub user: String,
    pub device: u8,
}

impl Address {
    pub fn new(user: impl Into<String>, device: u8) -> Address {
        Address {
            user: user.into(),
            device,
        }
    }
}

/// One participant's cryptography: an identity, its prekeys, and its sessions.
///
/// Implementations are not required to interoperate, and the two we have do
/// not. What they are required to do is behave the same way: the same sequence
/// of calls produces the same plaintexts at the far end, and fails in the same
/// cases.
pub trait CryptoProvider: Sized {
    /// Whatever this provider fails with. Deliberately opaque: the oracle
    /// compares *whether* an operation failed and against a shared
    /// classification, not the provider's own error text.
    type Error: core::fmt::Debug;

    /// A name for this provider, for test output and for recording which one a
    /// session was established under.
    const NAME: &'static str;

    /// Classify a failure into terms both providers can be held to.
    ///
    /// On the trait rather than on the error type, because that is what lets a
    /// caller written against the seam compare two providers without naming
    /// either one's errors.
    fn classify(err: &Self::Error) -> Failure;

    /// Generate a fresh identity and an empty store.
    fn generate<R: Rng + CryptoRng>(
        user: &str,
        device: u8,
        csprng: &mut R,
    ) -> Result<Self, Self::Error>;

    /// Serialize the identity secret, so a client can reconnect as the same
    /// party rather than a new one. **Carries a private key.**
    fn export_identity(&self) -> Vec<u8>;

    /// Restore from [`export_identity`](Self::export_identity): the same identity, an empty store.
    fn from_identity(user: &str, device: u8, bytes: &[u8]) -> Result<Self, Self::Error>;

    /// This party's address.
    fn address(&self) -> Address;

    /// This party's public identity key, serialized. A server registers it; a
    /// peer trusts it through the session rather than through the server.
    fn identity_key(&self) -> Vec<u8>;

    /// Sign a transport challenge with the identity private key.
    ///
    /// **Refuses a challenge that begins with [`RESERVED_PREFIX`]** (decision
    /// 0163), returning an empty signature, which every verifier rejects.
    /// Statements this key signs for itself, such as a
    /// [`generation_record`], begin with that prefix, so a server cannot
    /// obtain one by choosing the challenge. An honest challenge is 32
    /// random bytes and begins with it with probability 2^-64.
    fn sign_challenge<R: Rng + CryptoRng>(&self, challenge: &[u8], csprng: &mut R) -> Vec<u8>;

    /// Sign this device's [`generation_record`] for the directory address
    /// `user`/`device` (decision 0163). The directory keeps the highest
    /// record and must show it to say that a state is older.
    ///
    /// Defaults to signing the record through
    /// [`sign_challenge`](Self::sign_challenge), which is right for a
    /// provider whose `sign_challenge` does not refuse [`RESERVED_PREFIX`].
    /// A provider that refuses it (as it should) overrides this; without the
    /// override the record is empty, the directory stores nothing, and a
    /// state is never proved older by the directory.
    fn sign_generation_record<R: Rng + CryptoRng>(
        &self,
        user: &str,
        device: u32,
        generation: u64,
        csprng: &mut R,
    ) -> Vec<u8> {
        self.sign_challenge(&generation_record(user, device, generation), csprng)
    }

    /// Sign the [`password_statement`] over `message`. Defaults, and is
    /// overridden, as [`sign_generation_record`](Self::sign_generation_record).
    fn sign_password_statement<R: Rng + CryptoRng>(
        &self,
        message: &[u8],
        csprng: &mut R,
    ) -> Vec<u8> {
        self.sign_challenge(&password_statement(message), csprng)
    }

    /// Verify a challenge signature against a serialized identity key.
    ///
    /// **The server side of the seam, and it was missed the first time.**
    /// The provider table lists what a `Party` does, and the server does not
    /// hold a `Party`: it holds identity bytes from the directory and asks
    /// whether they signed a challenge. That is this function, and it is why the
    /// trait has an associated function rather than only methods.
    ///
    /// It is the one place the two sides of a deployment must agree with each
    /// other rather than merely behave alike. A client signing under one
    /// provider and a server verifying under another will reject every
    /// connection, so the swap has to move both together.
    fn verify_challenge(identity: &[u8], challenge: &[u8], signature: &[u8]) -> bool;

    /// Publish a prekey bundle, serialized. The private halves stay here.
    fn publish_bundle<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>>;

    /// One published bundle per one-time prekey this party can offer, for a
    /// directory that dispenses them (decision 0074).
    ///
    /// **Each call is a deposit, and names only keys no earlier call named**
    /// (decision 0161), including calls made before the party's prekeys were
    /// saved and restored. The directory replaces its pool with each deposit,
    /// but the directory may already have handed out any key in it, and the
    /// key stays in the store until a first message naming it arrives; a key
    /// offered again could reach a second peer, whose first message would
    /// then be refused. A provider makes new keys so that the batch is a full
    /// pool, and keeps a bounded number of the earlier ones for first
    /// messages still on their way.
    ///
    /// **Defaults to empty, and that is the honest answer for a provider
    /// without one-time prekeys.** `Party` publishes none at all -- decision
    /// 0050 removed them because the directory served the same one to
    /// everybody, which is the very thing 0074 fixes -- so it has no batch to
    /// offer and the directory falls back to the multi-use bundle, exactly as
    /// it does today. A provider that has them overrides this.
    ///
    /// Separate from `publish_bundle` rather than replacing it: the multi-use
    /// bundle is still needed as the exhausted-pool fallback, so a caller
    /// wants both.
    fn publish_one_time_batch<R: Rng + CryptoRng>(
        &mut self,
        _csprng: &mut R,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, Self::Error>> {
        core::future::ready(Ok(Vec::new()))
    }

    /// Open a session toward `peer` from its published bundle.
    fn establish_session<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        bundle: &[u8],
        csprng: &mut R,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    /// This party's identity in the device-list form (decision 0162), the
    /// key a signed device list names for this device.
    fn identity_ec(&self) -> IdentityEc;

    /// The identity a published bundle names, in the device-list form, or
    /// `None` if `bundle` is not one this provider reads.
    fn bundle_identity_ec(bundle: &[u8]) -> Option<IdentityEc>;

    /// The identity of the session held for `peer`, in the device-list form,
    /// or `None` with no session held.
    fn session_identity_ec(&self, peer: &Address) -> Option<IdentityEc>;

    /// The identity `framed` from `peer` would be decrypted under, in the
    /// device-list form: the sender identity an initial message carries, or
    /// else the held session's (`None` for a message that is neither). A
    /// caller that drops a message whose identity it does not list, before
    /// [`decrypt`](Self::decrypt), leaves every key untouched.
    fn sender_identity_ec(&self, peer: &Address, framed: &[u8]) -> Option<IdentityEc>;

    /// Open a session toward `peer` from its bundle only if the bundle names
    /// one of `current` (decision 0162: the keys a checked contact's device
    /// list names). A key in `retired`, or any other, is refused, classified
    /// [`Failure::UnexpectedIdentity`], and no session state changes. Unlike
    /// [`establish_session`](Self::establish_session) this takes no key on
    /// first use: the caller says which keys it expects.
    fn establish_session_known<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        bundle: &[u8],
        current: &[IdentityEc],
        retired: &[IdentityEc],
        csprng: &mut R,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    /// Encrypt for `peer`, returning framed ciphertext ready to be an envelope
    /// payload.
    fn encrypt<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        plaintext: &[u8],
        csprng: &mut R,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>>;

    /// Decrypt framed ciphertext from `peer`.
    fn decrypt<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        framed: &[u8],
        csprng: &mut R,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>>;

    /// Serialize the live sessions with `peers`, so a client can resume a
    /// conversation mid-ratchet across a restart rather than re-establishing.
    ///
    /// **Carries session secrets**, and a peer with no stored session is
    /// skipped rather than being an error.
    ///
    /// On the trait because the client needs it and could not be written against
    /// the seam without it. That it was missing is worth a line: the trait was
    /// first shaped around what the conformance suite compares, and persistence
    /// is a thing a client does that the suite did not exercise, so nothing
    /// noticed until something tried to use the seam for its actual purpose.
    fn export_sessions(
        &self,
        peers: &[Address],
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>>;

    /// Restore sessions from [`export_sessions`], returning the peers restored
    /// so a caller can rebuild its own record of who it is talking to.
    ///
    /// Trust in the restored identities is inherited from when they were first
    /// established; importing does not re-verify them.
    ///
    /// [`export_sessions`]: CryptoProvider::export_sessions
    fn import_sessions(
        &mut self,
        bytes: &[u8],
    ) -> impl Future<Output = Result<Vec<Address>, Self::Error>>;

    /// This party's published prekey store, encoded for persistence, or `None`
    /// if there is nothing to export — neither `publish_bundle` nor
    /// `publish_one_time_batch` was ever called, or the provider does not
    /// model a prekey store.
    ///
    /// **This is the half of exported state that makes first contact
    /// survivable.** A message a *new* peer sends to a published one-time
    /// prekey while this device is offline is encrypted to that prekey; without
    /// its private half in the exported state, a restored device cannot decrypt
    /// it. [`export_sessions`] covers conversations already live and, by
    /// construction, cannot cover one that has not yet begun.
    ///
    /// Carries private key material, so the returned bytes are as sensitive as
    /// the session export. Synchronous because a prekey store is in memory; no
    /// store I/O is involved.
    ///
    /// [`export_sessions`]: CryptoProvider::export_sessions
    fn export_prekeys(&self) -> Option<Vec<u8>>;

    /// Restore a prekey store from [`export_prekeys`], replacing whatever this
    /// party currently holds.
    ///
    /// Reached only when a blob carries a prekeys section, which only a provider
    /// whose `export_prekeys` returned `Some` writes — so a provider that does
    /// not model prekeys is never asked to import them from its own output. The
    /// implementation is expected to reject bytes it would not itself produce,
    /// on the same reasoning as `import_sessions`: one untrusted blob feeds
    /// both halves, and guarding one is not guarding the file.
    ///
    /// [`export_prekeys`]: CryptoProvider::export_prekeys
    fn import_prekeys(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Discard every live session, keeping the identity and prekeys.
    ///
    /// Decision 0078's rollback response (decision 3): when the directory
    /// reports that a restored state is older than one already witnessed, its
    /// ratchets must not be resumed. The sessions are dropped and
    /// re-established fresh on the next message, so an attacker who rolled the
    /// state back gets a client that has forgotten the chain keys they wanted
    /// replayed — the identity survives, the sessions do not.
    fn clear_sessions(&mut self);

    /// Drop the whole prekey store: every one-time prekey, the current and
    /// previous signed prekey, the current and previous last-resort KEM key,
    /// and the record kept with them. The identity and the sessions stay. The
    /// next `publish_bundle` makes a new store.
    ///
    /// Decision 0078, decision 3b: the client calls this when a later witness
    /// reports that the state it restored is older than one already seen.
    /// **Required, with no default, on purpose.** A provider that kept its
    /// store here would leave the client holding the prekeys it was told to
    /// drop while it reported them dropped, so there is no safe default to
    /// inherit.
    fn discard_prekeys(&mut self);

    /// Replace the last-resort KEM key if its handshake budget is nearly
    /// spent, and say whether it did (decision 0160).
    ///
    /// A provider whose last-resort key accepts only a bounded number of
    /// first contacts refuses every later one once that bound is reached. The
    /// client calls this after each batch it decrypts and, on `true`, saves
    /// its state and publishes a bundle naming the new key. The retired key
    /// keeps decrypting for handshakes already made against it, as a rotation
    /// always allows.
    ///
    /// Defaults to `false`: a provider without such a bound has nothing to
    /// rotate for.
    fn rotate_spent_last_resort<R: Rng + CryptoRng>(&mut self, _csprng: &mut R) -> bool {
        false
    }
}

/// How an operation failed, in terms any provider can be held to.
///
/// Providers' own error types say different things in different words, and
/// neither is wrong. What the conformance suite can require is that they fail in
/// the same *cases*, so failures are classified into this before comparison.
///
/// Kept deliberately coarse. A finer classification would be asserting agreement
/// implementations were never built to have, and a suite that fails
/// for that reason teaches nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The ciphertext was not well-formed, or not for this session.
    Undecryptable,
    /// The bundle was rejected: a bad signature, or a field that will not parse.
    BadBundle,
    /// No session with that peer, where one was required.
    NoSession,
    /// The bundle's identity key is not one this party accepts for that
    /// peer, given the sessions it holds.
    UnexpectedIdentity,
    /// Anything else. Two providers landing here have not been shown to agree.
    Other,
}
