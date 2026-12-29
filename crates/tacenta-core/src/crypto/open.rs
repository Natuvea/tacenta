//! The open-tacenta-backed provider.
//!
//! The second implementation of the seam, and the one the swap is for. It holds
//! an identity, a prekey store, and the sessions this party has open, and
//! forwards each operation to `open-tacenta`.
//!
//! ## Where the two providers differ in shape
//!
//! libsignal keys sessions by peer inside a store it owns, and hands back
//! ciphertext. open-tacenta hands back `Session` values and lets the caller
//! decide where they live. So this adapter owns the map from peer to session
//! that the other provider keeps internally.
//!
//! The consequence shows up in `decrypt`. libsignal's takes any ciphertext and
//! works out whether it opens a session or continues one. Here the two are
//! different calls, and the wire format's own type byte is what chooses between
//! them: an initial message goes to `establish_responder`, which returns the
//! session *and* the first plaintext together, and anything else goes to the
//! session already held.
//!
//! ## The generator bridge, and why it needs a test
//!
//! This product is on `rand` 0.9. open-tacenta is on `rand_core` 0.6, and cannot
//! simply move: its curve dependencies, `x25519-dalek` and `ed25519-dalek`, take
//! generators through the older traits. Two versions of the same trait are two
//! different traits, so the generator has to be bridged.
//!
//! That bridge sits directly in front of key generation, which makes it the most
//! dangerous ten lines in this file. A bridge that returned a constant, or
//! silently truncated, would produce predictable keys and pass every functional
//! test in this repository, because every one of them only checks that
//! encryption round-trips. So there is a test below that seeds a deterministic
//! generator, draws bytes through the bridge and directly, and requires them to
//! be equal.

use super::provider::{Address, CryptoProvider, Failure, IdentityEc};
use open_tacenta::sessions::{
    self, Expectation, Identity, InitiatorError, PrekeyStore, PublishedBundle, Record, RetireError,
    Retired, Session, establish_initiator, establish_responder, retire_one_time_prekeys,
};
use open_tacenta::{primitives::dh, serialization};
use rand::{CryptoRng, Rng};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Bridges a `rand` 0.9 generator to the `rand_core` 0.6 traits open-tacenta's
/// curve dependencies require.
///
/// Every method forwards. Nothing here may transform, buffer, or reorder bytes:
/// see `the_bridge_passes_bytes_through_unchanged`.
struct RngBridge<'a, R>(&'a mut R);

impl<R: Rng> rand_core_06::RngCore for RngBridge<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

/// Sound only because the wrapped generator is itself cryptographic, which the
/// bound on every caller requires.
impl<R: Rng + CryptoRng> rand_core_06::CryptoRng for RngBridge<'_, R> {}

/// What this provider fails with.
#[derive(Debug)]
pub enum OpenError {
    /// A bundle would not decode, or was rejected.
    Bundle,
    /// A ciphertext would not decode, or would not decrypt.
    Message,
    /// No session with that peer, where one was required.
    NoSession,
    /// An identity blob was not the right shape.
    Identity,
    /// The provider was asked to establish before publishing prekeys.
    NoPrekeys,
    /// Bytes from `export_sessions`/`import_sessions` did not decode: an
    /// unrecognised session-persistence version, a truncated frame, or a
    /// peer name that was not valid UTF-8.
    Sessions,
    /// Bytes from `export_prekeys`/`import_prekeys` did not decode.
    Prekeys,
    /// A bundle's identity key is not one this party accepts for that peer,
    /// given the sessions it holds.
    UnexpectedIdentity,
    /// open-tacenta refused to retire old one-time prekeys
    /// (`retire_one_time_prekeys`). The prekey store is unchanged and no
    /// batch was offered.
    PrekeyRetirement,
}

/// A party backed by open-tacenta.
pub struct OpenParty {
    address: Address,
    identity: Identity,
    prekeys: Option<PrekeyStore>,
    sessions: BTreeMap<Address, Session>,
    /// Sessions a newer one replaced, per peer, newest first: at most
    /// `PREVIOUS_SESSIONS`, all under the peer's same identity key. When two
    /// parties open sessions with each other at once, each one's first
    /// message replaces the other's session, and each then sends under the
    /// session the other replaced. Trying these when the current session
    /// cannot decrypt, and promoting the one that can, brings both sides
    /// back to one session (Signal keeps previous states for the same
    /// reason). The cost is that their keys live until they age out.
    previous: BTreeMap<Address, Vec<Session>>,
    /// One-time prekey identifiers below this may already have been handed
    /// to the directory (decision 0161). `publish_one_time_batch` offers only
    /// bundles whose curve and KEM one-time identifiers are both at or above
    /// it, and then raises it to the store's `next_id`.
    ///
    /// Not a field of the saved state: it is the store's own `next_id` at
    /// the moment the store is restored, which is persisted already. Treating
    /// every key a restored store holds as possibly handed out is exact for a
    /// store saved after its last deposit, and only conservative for one
    /// saved between generating keys and depositing them.
    deposited_below: u32,
}

/// How many replaced sessions are kept per peer. One covers a single
/// crossing; a few cover a crossing repeated before either side heard back.
const PREVIOUS_SESSIONS: usize = 4;

/// How many one-time prekeys a published bundle draws from.
///
/// The store hands out one curve and one KEM one-time key per bundle and
/// deletes them on use, so this is how many first contacts a party can take
/// before falling back to the last-resort key.
const ONE_TIME_PREKEYS: usize = 32;

/// Top up when fewer than this many one-time prekeys of either kind remain.
///
/// A low-water mark rather than a top-up to the brim on every publish, so that
/// a party publishing frequently does not generate keys it will never hand out
/// -- each KEM key pair costs a signature and sits in the persisted store.
///
/// **Why replenish at all.** Without it a party takes exactly
/// `ONE_TIME_PREKEYS` first contacts with one-time forward secrecy and then
/// falls back to the reusable last-resort key for every peer after that. That
/// path is the weaker one twice over: no one-time forward secrecy, and it is
/// the path open-tacenta has to guard with a *bounded* replay record, because
/// a reusable key cannot refuse a replay by being deleted. Keeping the store
/// stocked is what keeps that bound generous.
const REPLENISH_BELOW: usize = 8;

/// How many one-time prekeys of each kind from earlier deposits a store keeps
/// (decision 0161): the newest, by identifier.
///
/// The directory replaces its pool with each deposit, so every deposit
/// retires the pool before it, and the directory may have handed out any of
/// it. A retired key is kept only so that a first message made from one of
/// those bundles, still queued at the relay, opens. One full pool covers
/// every bundle the replaced pool held, even if the directory handed out all
/// of them, and the client reads the relay right after each deposit (connect
/// is followed by the first poll; a republish runs at the start of `drain`,
/// before its poll), so a queued first message is normally read after one
/// deposit. Past the cap the oldest are deleted, and a first message naming
/// one is refused and reported as undecryptable. Without a cap the store
/// would grow by a pool on every connect; with it the saved store is at most
/// two pools, about 315 KB against 160 KB for one.
const RETIRED_KEPT: usize = ONE_TIME_PREKEYS;

/// Rotate the last-resort KEM key once this few handshakes remain in its
/// budget (decision 0160).
///
/// open-tacenta accepts at most 1024 last-resort handshakes per key and then
/// refuses new ones under it, without evicting (fail-closed). Rotating at a
/// quarter left, rather than at zero, gives the bundle naming the new key time
/// to reach the directory while the old key still accepts first contacts made
/// from bundles fetched before it, and the retired key keeps that remainder as
/// its own budget for one more rotation.
const ROTATE_LAST_RESORT_AT: usize = 256;

impl OpenParty {
    /// Every peer this party currently holds a session with. For a caller
    /// that wants to export all of them through `export_sessions` rather
    /// than a named subset -- a durable store has no other way to learn
    /// the full address book, since `sessions` itself is private.
    pub fn known_peers(&self) -> Vec<Address> {
        self.sessions.keys().cloned().collect()
    }

    /// This party's prekey store, encoded for persistence. `None` if neither
    /// `publish_bundle` nor `publish_one_time_batch` has been called, since
    /// either creates the store and there is nothing to export before that.
    pub fn export_prekeys(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.prekeys.as_ref().map(PrekeyStore::to_bytes)
    }

    /// Restore a prekey store from `export_prekeys`, replacing whatever
    /// this party currently holds (if anything).
    /// **Refuses a spelling `export_prekeys` would not produce**, the same way
    /// `Session::import` does, and for the same reason: `DurableOpenParty`
    /// feeds both from one untrusted `state.bin`, and guarding one half of a
    /// file's contents is not guarding the file.
    ///
    /// **This is symmetry and defence in depth, not a fix for a demonstrated
    /// defect.** A sampled sweep over 128 positions of a real prekey blob found
    /// no byte string that decoded and re-encoded differently -- unlike the
    /// session format, where the same sweep found 32. The check is here because
    /// the entry point is unguarded, a future optional field would reacquire
    /// the defect silently, and an auditor should not have to ask why one half
    /// of a file is checked and the other is not. The test below keeps the
    /// property true rather than merely observed.
    /// **An older format upgrades rather than being refused**, and getting that
    /// wrong is how this check was first written. `PrekeyStore::from_bytes`
    /// accepts v1 and v2; `to_bytes` only ever writes v2. So a v1 store decodes
    /// correctly and re-encodes to *different bytes* by design, and a plain
    /// re-encode-and-compare rejected every store written before the
    /// last-resort fingerprints existed. Found by internal audit the same day,
    /// before it reached anyone.
    ///
    /// The property that survives is idempotence: whatever the input version,
    /// the *upgraded* encoding must be canonical in the current format. A blob
    /// that re-encodes, decodes and re-encodes to something else again is
    /// refused however it was spelled going in.
    pub fn import_prekeys(&mut self, bytes: &[u8]) -> Result<(), OpenError> {
        let store = PrekeyStore::from_bytes(bytes).map_err(|_| OpenError::Prekeys)?;
        let reencoded = store.to_bytes();

        if reencoded.as_slice() != bytes {
            // Either a non-canonical spelling of the current format, or a
            // legitimate upgrade from an older one. Distinguish them by asking
            // whether the re-encoding is a fixed point: an upgrade is, and a
            // decoder that silently dropped or reordered something is not.
            let again = PrekeyStore::from_bytes(&reencoded)
                .map_err(|_| OpenError::Prekeys)?
                .to_bytes();
            if again.as_slice() != reencoded.as_slice() {
                return Err(OpenError::Prekeys);
            }
        }

        // Every one-time key in a restored store may have been deposited
        // before it was saved (decision 0161).
        self.deposited_below = store.next_id();
        self.prekeys = Some(store);
        Ok(())
    }

    fn bundle_from_wire(w: &serialization::WireBundle) -> PublishedBundle {
        PublishedBundle {
            bundle: sessions::PreKeyBundle {
                identity_key: dh::PublicKeyBytes::from_bytes(w.identity_key),
                signed_prekey: dh::PublicKeyBytes::from_bytes(w.signed_prekey),
                signed_prekey_signature: w.signed_prekey_signature,
                kem_prekey: w.kem_prekey.clone(),
                kem_prekey_signature: w.kem_prekey_signature,
                one_time_prekey: w.one_time_prekey.map(dh::PublicKeyBytes::from_bytes),
            },
            signed_prekey_id: w.signed_prekey_id,
            one_time_prekey_id: w.one_time_prekey_id,
            kem_prekey_id: w.kem_prekey_id,
        }
    }
}

impl OpenParty {
    /// The body of `publish_one_time_batch`, with the retirement call passed
    /// in so that a test can make it refuse (`a_refused_retirement_fails_the_batch`).
    fn one_time_batch<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        retire: impl FnOnce(&mut PrekeyStore, u32, usize) -> Result<Retired, RetireError>,
    ) -> Result<Vec<Vec<u8>>, OpenError> {
        // Prekeys are created on first publish, so a caller that asks for a
        // batch before ever publishing gets one rather than an empty vector
        // and a silent loss of forward secrecy.
        if self.prekeys.is_none() {
            self.prekeys = Some(
                self.identity
                    .create_prekeys(ONE_TIME_PREKEYS, &mut RngBridge(csprng)),
            );
        }
        // Decision 0161: offer only keys never offered before. The store keeps
        // a one-time key until a handshake naming it arrives, so a key the
        // directory handed out and whose first message is still queued is
        // still here; offering it again would hand it to a second peer, whose
        // first message would then be refused. Older keys stay, up to
        // `RETIRED_KEPT`, for the messages still queued; new ones are made so
        // that the batch is a full pool.
        let below = self.deposited_below;
        let fresh = |id: u32| id >= below;
        let mut store = self.prekeys.take().expect("just created");
        // open-tacenta's own call (key-deletion.md, Prekeys at rest). A
        // refusal is returned, not ignored: carrying on would publish a batch
        // while retired keys pile up past `RETIRED_KEPT`, and the deletion
        // the cap promises would stop without anyone being told. The store
        // comes back unchanged and the batch is not offered; the caller's
        // deposit then reports that the pool does not hold it.
        if retire(&mut store, below, RETIRED_KEPT).is_err() {
            // open-tacenta leaves the store unchanged when it refuses.
            self.prekeys = Some(store);
            return Err(OpenError::PrekeyRetirement);
        }
        let batch = store.publish_one_time_batch();
        let offered = batch
            .iter()
            .filter(|p| fresh(p.one_time_prekey_id) && fresh(p.kem_prekey_id))
            .count();
        if offered < ONE_TIME_PREKEYS {
            store.replenish(
                &self.identity,
                ONE_TIME_PREKEYS - offered,
                &mut RngBridge(csprng),
            );
        }
        // Raised before the batch leaves: a deposit the directory applied but
        // reported as failed must not be offered again on the retry.
        self.deposited_below = store.next_id();
        let out = store
            .publish_one_time_batch()
            .into_iter()
            .filter(|p| fresh(p.one_time_prekey_id) && fresh(p.kem_prekey_id))
            .map(|published| {
                Ok(serialization::encode_bundle(&serialization::WireBundle {
                    identity_key: *published.bundle.identity_key.as_bytes(),
                    signed_prekey: *published.bundle.signed_prekey.as_bytes(),
                    signed_prekey_signature: published.bundle.signed_prekey_signature,
                    kem_prekey: published.bundle.kem_prekey.clone(),
                    kem_prekey_signature: published.bundle.kem_prekey_signature,
                    one_time_prekey: published.bundle.one_time_prekey.map(|k| *k.as_bytes()),
                    signed_prekey_id: published.signed_prekey_id,
                    one_time_prekey_id: published.one_time_prekey_id,
                    kem_prekey_id: published.kem_prekey_id,
                }))
            })
            .collect();
        self.prekeys = Some(store);
        out
    }
}

impl CryptoProvider for OpenParty {
    type Error = OpenError;

    const NAME: &'static str = "open-tacenta";

    fn classify(err: &OpenError) -> Failure {
        match err {
            OpenError::Bundle => Failure::BadBundle,
            OpenError::Message => Failure::Undecryptable,
            OpenError::NoSession => Failure::NoSession,
            OpenError::UnexpectedIdentity => Failure::UnexpectedIdentity,
            OpenError::Identity
            | OpenError::NoPrekeys
            | OpenError::Sessions
            | OpenError::Prekeys
            | OpenError::PrekeyRetirement => Failure::Other,
        }
    }

    fn generate<R: Rng + CryptoRng>(
        user: &str,
        device: u8,
        csprng: &mut R,
    ) -> Result<OpenParty, OpenError> {
        Ok(OpenParty {
            address: Address::new(user, device),
            identity: Identity::generate(&mut RngBridge(csprng)),
            prekeys: None,
            sessions: BTreeMap::new(),
            previous: BTreeMap::new(),
            deposited_below: 0,
        })
    }

    fn export_identity(&self) -> Vec<u8> {
        self.identity.export().to_vec()
    }

    fn from_identity(user: &str, device: u8, bytes: &[u8]) -> Result<OpenParty, OpenError> {
        let secret: [u8; 32] = bytes.try_into().map_err(|_| OpenError::Identity)?;
        Ok(OpenParty {
            address: Address::new(user, device),
            identity: Identity::from_secret(secret),
            prekeys: None,
            sessions: BTreeMap::new(),
            previous: BTreeMap::new(),
            deposited_below: 0,
        })
    }

    fn address(&self) -> Address {
        self.address.clone()
    }

    fn identity_key(&self) -> Vec<u8> {
        self.identity.public().as_bytes().to_vec()
    }

    fn sign_challenge<R: Rng + CryptoRng>(&self, challenge: &[u8], csprng: &mut R) -> Vec<u8> {
        // A challenge that could be one of this key's own statements is not
        // signed (decision 0163).
        if challenge.starts_with(super::provider::RESERVED_PREFIX) {
            return Vec::new();
        }
        self.identity
            .sign_message(challenge, &mut RngBridge(csprng))
            .to_vec()
    }

    fn sign_generation_record<R: Rng + CryptoRng>(
        &self,
        user: &str,
        device: u32,
        generation: u64,
        csprng: &mut R,
    ) -> Vec<u8> {
        let record = super::provider::generation_record(user, device, generation);
        self.identity
            .sign_message(&record, &mut RngBridge(csprng))
            .to_vec()
    }

    fn sign_password_statement<R: Rng + CryptoRng>(
        &self,
        message: &[u8],
        csprng: &mut R,
    ) -> Vec<u8> {
        self.identity
            .sign_message(
                &super::provider::password_statement(message),
                &mut RngBridge(csprng),
            )
            .to_vec()
    }

    fn verify_challenge(identity: &[u8], challenge: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = <[u8; 32]>::try_from(identity) else {
            return false;
        };
        let Ok(sig) = <[u8; 64]>::try_from(signature) else {
            return false;
        };
        sessions::verify_under_identity(&dh::PublicKeyBytes::from_bytes(key), challenge, &sig)
    }

    async fn publish_bundle<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
    ) -> Result<Vec<u8>, OpenError> {
        // Prekeys are created once and republished. Creating them afresh on
        // every publish would strand every session opened against the previous
        // set, because the private halves would be gone.
        if self.prekeys.is_none() {
            self.prekeys = Some(
                self.identity
                    .create_prekeys(ONE_TIME_PREKEYS, &mut RngBridge(csprng)),
            );
        }
        // Top up rather than recreate, for the same reason: `replenish`
        // continues the store's identifier sequence, so the keys already handed
        // out keep working and no identifier is ever issued twice.
        let store = self.prekeys.as_mut().expect("just created");
        let (curve_left, kem_left) = store.one_time_remaining();
        let fewest = curve_left.min(kem_left);
        if fewest < REPLENISH_BELOW {
            store.replenish(
                &self.identity,
                ONE_TIME_PREKEYS - fewest,
                &mut RngBridge(csprng),
            );
        }
        let published = store.publish_multi_use();
        Ok(serialization::encode_bundle(&serialization::WireBundle {
            identity_key: *published.bundle.identity_key.as_bytes(),
            signed_prekey: *published.bundle.signed_prekey.as_bytes(),
            signed_prekey_signature: published.bundle.signed_prekey_signature,
            kem_prekey: published.bundle.kem_prekey.clone(),
            kem_prekey_signature: published.bundle.kem_prekey_signature,
            one_time_prekey: published.bundle.one_time_prekey.map(|k| *k.as_bytes()),
            signed_prekey_id: published.signed_prekey_id,
            one_time_prekey_id: published.one_time_prekey_id,
            kem_prekey_id: published.kem_prekey_id,
        }))
    }

    async fn publish_one_time_batch<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
    ) -> Result<Vec<Vec<u8>>, OpenError> {
        self.one_time_batch(csprng, retire_one_time_prekeys)
    }

    async fn establish_session<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        bundle: &[u8],
        csprng: &mut R,
    ) -> Result<(), OpenError> {
        let wire = serialization::decode_bundle(bundle).map_err(|_| OpenError::Bundle)?;
        let published = Self::bundle_from_wire(&wire);
        // The expectation (core #267) states this party's records honestly.
        // Its only records are the peer identity keys of the sessions it
        // holds, one current key each; it keeps no retired keys. A peer it
        // holds a session for is *known*; any other peer is *first contact*
        // with every record, so a bundle whose key is already another
        // contact's is refused rather than opened under a second address.
        let records: Vec<Record> = self
            .sessions
            .iter()
            .filter(|(address, _)| *address != peer)
            .map(|(_, held)| Record::new(vec![held.peer_identity()], Vec::new()))
            .collect();
        let held = self
            .sessions
            .get(peer)
            .map(|held| Record::new(vec![held.peer_identity()], Vec::new()));
        let expectation = match &held {
            Some(record) => Expectation::known(record),
            None => Expectation::first_contact(&records),
        };
        let session = establish_initiator(
            &self.identity,
            &published,
            &expectation,
            &mut RngBridge(csprng),
        )
        .map_err(|e| match e {
            InitiatorError::UnexpectedIdentity | InitiatorError::RetiredIdentity => {
                OpenError::UnexpectedIdentity
            }
            _ => OpenError::Bundle,
        })?;
        self.replace_session(peer, session);
        Ok(())
    }

    fn identity_ec(&self) -> IdentityEc {
        ec_form(self.identity.public().as_bytes())
    }

    fn bundle_identity_ec(bundle: &[u8]) -> Option<IdentityEc> {
        serialization::decode_bundle(bundle)
            .ok()
            .map(|wire| ec_form(&wire.identity_key))
    }

    fn session_identity_ec(&self, peer: &Address) -> Option<IdentityEc> {
        self.sessions
            .get(peer)
            .map(|held| ec_form(held.peer_identity().as_bytes()))
    }

    fn sender_identity_ec(&self, peer: &Address, framed: &[u8]) -> Option<IdentityEc> {
        match serialization::message_type(framed)? {
            // The key the initial message names is the one `decrypt` opens it
            // under, whether as a repeat on a held session or as a new one.
            serialization::MessageType::Initial => serialization::decode_initial(framed)
                .ok()?
                .identity
                .try_into()
                .ok(),
            serialization::MessageType::Ratchet => self.session_identity_ec(peer),
        }
    }

    async fn establish_session_known<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        bundle: &[u8],
        current: &[IdentityEc],
        retired: &[IdentityEc],
        csprng: &mut R,
    ) -> Result<(), OpenError> {
        let wire = serialization::decode_bundle(bundle).map_err(|_| OpenError::Bundle)?;
        let published = Self::bundle_from_wire(&wire);
        // The record is the caller's, and it decides: core opens the bundle
        // only under a key in `current` (core #267, *known*). A key the list
        // form cannot carry is left out, so an empty record is refused.
        let keys = |set: &[IdentityEc]| -> Vec<dh::PublicKeyBytes> {
            set.iter().filter_map(raw_key).collect()
        };
        let record = Record::new(keys(current), keys(retired));
        if record.current.is_empty() {
            return Err(OpenError::UnexpectedIdentity);
        }
        let session = establish_initiator(
            &self.identity,
            &published,
            &Expectation::known(&record),
            &mut RngBridge(csprng),
        )
        .map_err(|e| match e {
            InitiatorError::UnexpectedIdentity | InitiatorError::RetiredIdentity => {
                OpenError::UnexpectedIdentity
            }
            _ => OpenError::Bundle,
        })?;
        self.replace_session(peer, session);
        Ok(())
    }

    async fn encrypt<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        plaintext: &[u8],
        csprng: &mut R,
    ) -> Result<Vec<u8>, OpenError> {
        let session = self.sessions.get_mut(peer).ok_or(OpenError::NoSession)?;
        session
            .encrypt(plaintext, &mut RngBridge(csprng))
            .map_err(|_| OpenError::Message)
    }

    // A peer with no stored session is skipped, matching `Party::export_sessions`
    // (crypto.rs). Unlike that one, there is no separate identity to carry
    // alongside each session: `Session::export` already includes the peer's
    // identity public key, so this format is one field simpler.
    async fn export_sessions(&self, peers: &[Address]) -> Result<Vec<u8>, OpenError> {
        fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        let mut out = Vec::new();
        let mut count: u32 = 0;
        let mut body = Vec::new();
        for peer in peers {
            let Some(session) = self.sessions.get(peer) else {
                continue;
            };
            put_bytes(&mut body, peer.user.as_bytes());
            body.push(peer.device);
            put_bytes(&mut body, &session.export());
            count += 1;
        }
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&body);
        // Then the replaced sessions (see `previous`), per peer: so a
        // crossing still heals after a restart.
        let mut kept_count: u32 = 0;
        let mut kept_body = Vec::new();
        for peer in peers {
            let Some(kept) = self.previous.get(peer) else {
                continue;
            };
            put_bytes(&mut kept_body, peer.user.as_bytes());
            kept_body.push(peer.device);
            kept_body.extend_from_slice(&(kept.len() as u32).to_be_bytes());
            for session in kept {
                put_bytes(&mut kept_body, &session.export());
            }
            kept_count += 1;
        }
        // Written only when there is one: a blob without the section is
        // the format released clients read, so a rollback keeps every
        // state that holds no replaced session.
        if kept_count > 0 {
            out.extend_from_slice(&kept_count.to_be_bytes());
            out.extend_from_slice(&kept_body);
        }
        Ok(out)
    }

    async fn import_sessions(&mut self, bytes: &[u8]) -> Result<Vec<Address>, OpenError> {
        fn take_u32(b: &[u8]) -> Option<(u32, &[u8])> {
            let (h, r) = b.split_at_checked(4)?;
            Some((u32::from_be_bytes(h.try_into().ok()?), r))
        }
        fn take_bytes(b: &[u8]) -> Option<(&[u8], &[u8])> {
            let (len, r) = take_u32(b)?;
            r.split_at_checked(len as usize)
        }

        let (count, mut rest) = take_u32(bytes).ok_or(OpenError::Sessions)?;
        // Never sized from the blob: a rewritten count would ask for the
        // world before a byte was checked.
        let mut restored = Vec::new();
        for _ in 0..count {
            let (name, r) = take_bytes(rest).ok_or(OpenError::Sessions)?;
            let (&device, r) = r.split_first().ok_or(OpenError::Sessions)?;
            let (session_bytes, r) = take_bytes(r).ok_or(OpenError::Sessions)?;
            rest = r;

            let name = std::str::from_utf8(name).map_err(|_| OpenError::Sessions)?;
            let session = Session::import(session_bytes).map_err(|_| OpenError::Sessions)?;
            let peer = Address::new(name.to_owned(), device);
            self.sessions.insert(peer.clone(), session);
            restored.push(peer);
        }
        // The replaced sessions follow; a blob without that section (an
        // empty one, say) has none.
        let (kept_count, mut rest) = if rest.is_empty() {
            (0, rest)
        } else {
            take_u32(rest).ok_or(OpenError::Sessions)?
        };
        for _ in 0..kept_count {
            let (name, r) = take_bytes(rest).ok_or(OpenError::Sessions)?;
            let (&device, r) = r.split_first().ok_or(OpenError::Sessions)?;
            let (n, mut r) = take_u32(r).ok_or(OpenError::Sessions)?;
            let name = std::str::from_utf8(name).map_err(|_| OpenError::Sessions)?;
            let peer = Address::new(name.to_owned(), device);
            // Kept only beside a current session, and never more than the
            // limit: a rewritten blob cannot make the party hold more.
            // And only under the current session's identity key, as
            // `replace_session` keeps them.
            let identity = match self.sessions.get(&peer) {
                Some(current) if n as usize <= PREVIOUS_SESSIONS => current.peer_identity(),
                _ => return Err(OpenError::Sessions),
            };
            let mut kept = Vec::new();
            for _ in 0..n {
                let (session_bytes, next) = take_bytes(r).ok_or(OpenError::Sessions)?;
                r = next;
                let session = Session::import(session_bytes).map_err(|_| OpenError::Sessions)?;
                if session.peer_identity() != identity {
                    return Err(OpenError::Sessions);
                }
                kept.push(session);
            }
            rest = r;
            self.previous.insert(peer, kept);
        }
        if !rest.is_empty() {
            return Err(OpenError::Sessions);
        }
        Ok(restored)
    }

    // The trait's prekey persistence forwards to the inherent methods above,
    // which carry the canonicity guard and the v1-upgrade handling an internal
    // audit added. `OpenParty::` is the inherent one; `self.` in a
    // generic context resolves to the trait, so the qualification is what keeps
    // this a forward rather than a recursion.
    fn export_prekeys(&self) -> Option<Vec<u8>> {
        OpenParty::export_prekeys(self).map(|z| z.to_vec())
    }

    fn import_prekeys(&mut self, bytes: &[u8]) -> Result<(), OpenError> {
        OpenParty::import_prekeys(self, bytes)
    }

    fn clear_sessions(&mut self) {
        self.sessions.clear();
        self.previous.clear();
    }

    fn discard_prekeys(&mut self) {
        // Dropping the store wipes its secrets: the curve halves are zeroized
        // on drop and the KEM pairs erase themselves.
        self.prekeys = None;
        // A new store numbers from the start again, and none of it has been
        // deposited.
        self.deposited_below = 0;
    }

    fn rotate_spent_last_resort<R: Rng + CryptoRng>(&mut self, csprng: &mut R) -> bool {
        let Some(store) = self.prekeys.as_mut() else {
            return false;
        };
        if store.last_resort_record_remaining() > ROTATE_LAST_RESORT_AT {
            return false;
        }
        // Only the KEM key carries a budget; the signed prekey is left alone.
        let before = store.last_resort_record_remaining();
        store.rotate_kem(&self.identity, &mut RngBridge(csprng));
        // `rotate_kem` refuses quietly (a foreign identity, or the identifier
        // space at its end); report a rotation only when the budget moved.
        store.last_resort_record_remaining() != before
    }

    async fn decrypt<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        framed: &[u8],
        csprng: &mut R,
    ) -> Result<Vec<u8>, OpenError> {
        // The wire format says which of the two calls this is. libsignal works
        // that out internally; here it is the caller's job, and the type byte is
        // what makes it possible without guessing.
        // An initial message is not on its own a request to open a session. An
        // initiator repeats it on every message until it hears back, which the
        // Double Ratchet specification recommends so that a lost or reordered
        // first message does not strand the conversation, and a repeat arrives
        // typed exactly like the original. So offer it to an existing session
        // first: that session accepts only the repeat that established it and
        // refuses anything else, which makes falling through to establishment
        // both safe and necessary.
        if let Some(serialization::MessageType::Initial) = serialization::message_type(framed)
            && let Some(plaintext) = self.decrypt_held(peer, framed, csprng)
        {
            return Ok(plaintext);
        }
        match serialization::message_type(framed) {
            Some(serialization::MessageType::Initial) => {
                let prekeys = self.prekeys.as_mut().ok_or(OpenError::NoPrekeys)?;
                let (session, plaintext) =
                    establish_responder(&self.identity, prekeys, framed, &mut RngBridge(csprng))
                        .map_err(|_| OpenError::Message)?;
                // A new session may replace the one held for `peer` only if it
                // was established under the same identity key. `peer` is the
                // transport's label, not something the message proves, so a
                // session under any other key is refused and the held session
                // is left exactly as it was. With no session held, this is
                // first contact and the key is taken as it arrives.
                if let Some(held) = self.sessions.get(peer)
                    && held.peer_identity() != session.peer_identity()
                {
                    return Err(OpenError::Message);
                }
                self.replace_session(peer, session);
                Ok(plaintext)
            }
            Some(serialization::MessageType::Ratchet) => {
                if !self.sessions.contains_key(peer) {
                    return Err(OpenError::NoSession);
                }
                self.decrypt_held(peer, framed, csprng)
                    .ok_or(OpenError::Message)
            }
            None => Err(OpenError::Message),
        }
    }
}

/// A 32-byte curve key in the device-list form, `0x05 || key`.
fn ec_form(key: &[u8; 32]) -> IdentityEc {
    let mut out = [0u8; 33];
    out[0] = 0x05;
    out[1..].copy_from_slice(key);
    out
}

/// The curve key of a device-list identity, or `None` without the `0x05`.
fn raw_key(ec: &IdentityEc) -> Option<dh::PublicKeyBytes> {
    let (&tag, key) = ec.split_first()?;
    (tag == 0x05).then(|| dh::PublicKeyBytes::from_bytes(key.try_into().expect("32 bytes")))
}

impl OpenParty {
    /// Hold `session` as the current one for `peer`, keeping the one it
    /// replaces (see `previous`).
    fn replace_session(&mut self, peer: &Address, session: Session) {
        if let Some(old) = self.sessions.insert(peer.clone(), session) {
            let kept = self.previous.entry(peer.clone()).or_default();
            kept.insert(0, old);
            kept.truncate(PREVIOUS_SESSIONS);
        }
    }

    /// Decrypt under the current session for `peer`, or else under a
    /// replaced one, which then becomes current. A session that cannot
    /// decrypt is left unchanged (the core decrypts against a copy), so
    /// trying each costs nothing but time.
    fn decrypt_held<R: Rng + CryptoRng>(
        &mut self,
        peer: &Address,
        framed: &[u8],
        csprng: &mut R,
    ) -> Option<Vec<u8>> {
        if let Some(session) = self.sessions.get_mut(peer)
            && let Ok(plaintext) = session.decrypt(framed, &mut RngBridge(csprng))
        {
            return Some(plaintext);
        }
        let kept = self.previous.get_mut(peer)?;
        let (index, plaintext) = kept.iter_mut().enumerate().find_map(|(i, session)| {
            session
                .decrypt(framed, &mut RngBridge(csprng))
                .ok()
                .map(|p| (i, p))
        })?;
        let promoted = kept.remove(index);
        if kept.is_empty() {
            self.previous.remove(peer);
        }
        self.replace_session(peer, promoted);
        Some(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::TryRngCore;
    use rand_core_06::RngCore as _;

    /// Decision 0163: a challenge that begins with the reserved prefix is not
    /// signed, so a server cannot obtain a generation record by sending one as
    /// its challenge; the record itself is signed through its own call and
    /// verifies under the identity key, for its own address and generation
    /// only.
    #[test]
    fn a_challenge_shaped_like_a_record_is_not_signed() {
        use super::super::provider::generation_record;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let bob = OpenParty::generate("acme/bob", 1, &mut rng).unwrap();
        let key = bob.identity_key();
        let record = generation_record("acme/bob", 1, 1 << 40);

        assert!(bob.sign_challenge(&record, &mut rng).is_empty());
        assert!(bob.sign_challenge(b"Tacenta:anything", &mut rng).is_empty());
        let challenge = [0x42u8; 32];
        let sig = bob.sign_challenge(&challenge, &mut rng);
        assert!(OpenParty::verify_challenge(&key, &challenge, &sig));

        // Nor a new password's statement, which only its own call signs.
        let statement = crate::crypto::password_statement(b"a password message");
        assert!(bob.sign_challenge(&statement, &mut rng).is_empty());
        let sig = bob.sign_password_statement(b"a password message", &mut rng);
        assert!(OpenParty::verify_challenge(&key, &statement, &sig));
        assert!(!OpenParty::verify_challenge(
            &key,
            b"a password message",
            &sig
        ));

        let sig = bob.sign_generation_record("acme/bob", 1, 1 << 40, &mut rng);
        assert!(OpenParty::verify_challenge(&key, &record, &sig));
        for other in [
            generation_record("acme/bob", 2, 1 << 40),
            generation_record("acme/bo", 1, 1 << 40),
            generation_record("acme/bob", 1, (1 << 40) + 1),
        ] {
            assert!(!OpenParty::verify_challenge(&key, &other, &sig));
        }
    }

    /// The bridge passes bytes through unchanged.
    ///
    /// This is the test that makes the bridge safe to put in front of key
    /// generation. A bridge that returned zeros, or repeated a block, or
    /// truncated, would produce predictable keys and pass every other test in
    /// this repository, because the others only check that encryption
    /// round-trips and it would still do that.
    ///
    /// Two identically seeded generators: one drawn from directly, one through
    /// the bridge. The sequences must match exactly.
    #[test]
    fn the_bridge_passes_bytes_through_unchanged() {
        const SEED: [u8; 32] = [0x5a; 32];

        let mut direct = rand_chacha::ChaCha20Rng::from_seed(SEED);
        let mut expected = [0u8; 256];
        rand::RngCore::fill_bytes(&mut direct, &mut expected);

        let mut source = rand_chacha::ChaCha20Rng::from_seed(SEED);
        let mut got = [0u8; 256];
        RngBridge(&mut source).fill_bytes(&mut got);

        assert_eq!(got, expected, "the bridge altered the byte stream");

        // The word-sized draws too, since key generation uses whichever the
        // underlying crate reaches for.
        let mut a = rand_chacha::ChaCha20Rng::from_seed(SEED);
        let mut b = rand_chacha::ChaCha20Rng::from_seed(SEED);
        assert_eq!(
            rand::RngCore::next_u32(&mut a),
            RngBridge(&mut b).next_u32()
        );
        assert_eq!(
            rand::RngCore::next_u64(&mut a),
            RngBridge(&mut b).next_u64()
        );
    }

    /// Two parties generated from the same generator do not share an identity,
    /// which a bridge returning a constant would break.
    #[test]
    fn generated_identities_differ() {
        let mut csprng = rand::rngs::OsRng.unwrap_err();
        let a = OpenParty::generate("alice", 1, &mut csprng).expect("generate");
        let b = OpenParty::generate("bob", 1, &mut csprng).expect("generate");
        assert_ne!(a.identity_key(), b.identity_key());
        assert_ne!(a.identity_key(), vec![0u8; 32]);
    }

    /// The whole seam, against the same suite libsignal passes.
    #[test]
    fn open_tacenta_meets_the_provider_conformance_suite() {
        let mut csprng = rand::rngs::OsRng.unwrap_err();
        super::super::conformance::full_suite::<OpenParty, _>(&mut csprng);
    }

    /// Replenishment refills the pool a dispensing directory draws from.
    ///
    /// **What this asserts changed with decision 0074, and the change is the
    /// point.** It used to check that repeated `publish_bundle` calls handed
    /// out distinct one-time KEM prekeys. They no longer do, deliberately:
    /// `publish_bundle` returns the *multi-use* bundle, which is served to
    /// everybody and therefore must not carry a one-time key at all. That was
    /// decision 0050's position and it is right for a bundle fetched more than
    /// once.
    ///
    /// One-time prekeys now come from `publish_one_time_batch`, which the
    /// directory dispenses one at a time. So what replenishment has to restore
    /// is the *batch*, and that is what this checks.
    #[test]
    fn replenishment_refills_the_one_time_batch() {
        let mut csprng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut csprng).expect("generate");

        let first = now(CryptoProvider::publish_one_time_batch(
            &mut bob,
            &mut csprng,
        ))
        .expect("batch");
        assert_eq!(first.len(), ONE_TIME_PREKEYS);

        // Every bundle in the batch names a different one-time KEM prekey.
        let mut ids: Vec<u32> = first
            .iter()
            .map(|b| {
                serialization::decode_bundle(b)
                    .expect("our own bundle decodes")
                    .kem_prekey_id
            })
            .collect();
        let before = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), before, "a one-time prekey was published twice");

        // The multi-use bundle is the fallback and carries no one-time prekey,
        // which is why it may be served repeatedly.
        let fallback = now(CryptoProvider::publish_bundle(&mut bob, &mut csprng)).expect("publish");
        let decoded = serialization::decode_bundle(&fallback).expect("decodes");
        assert!(
            decoded.one_time_prekey.is_none(),
            "the multi-use bundle must not carry a one-time prekey"
        );

        // Drain the pool through real sessions, then confirm replenishment on
        // the next publish restores a full batch.
        for (round, bundle) in first.into_iter().enumerate() {
            let mut alice =
                OpenParty::generate(&format!("a{round}"), 1, &mut csprng).expect("generate");
            let bob_addr = Address::new("bob", 1);
            now(CryptoProvider::establish_session(
                &mut alice,
                &bob_addr,
                &bundle,
                &mut csprng,
            ))
            .unwrap_or_else(|e| panic!("round {round}: {e:?}"));
            let framed = now(CryptoProvider::encrypt(
                &mut alice,
                &bob_addr,
                b"hi",
                &mut csprng,
            ))
            .expect("encrypt");
            now(CryptoProvider::decrypt(
                &mut bob,
                &Address::new(format!("a{round}"), 1),
                &framed,
                &mut csprng,
            ))
            .unwrap_or_else(|e| panic!("round {round} decrypt: {e:?}"));
        }

        // Publishing tops the store back up past the low-water mark.
        now(CryptoProvider::publish_bundle(&mut bob, &mut csprng)).expect("publish");
        let refilled = now(CryptoProvider::publish_one_time_batch(
            &mut bob,
            &mut csprng,
        ))
        .expect("batch");
        assert!(
            refilled.len() >= ONE_TIME_PREKEYS - REPLENISH_BELOW,
            "the pool was not replenished: {} left",
            refilled.len()
        );
    }

    /// The in-memory session map never awaits, so drive a future to its
    /// value directly rather than pulling in an executor.
    fn now<T>(fut: impl std::future::Future<Output = T>) -> T {
        use futures_util::FutureExt;
        fut.now_or_never()
            .expect("in-memory session future did not complete synchronously")
    }

    /// A party's sessions survive an export/import round trip through a
    /// fresh store built from the same identity: the resumed party decrypts
    /// a message sent to the *pre-export* session and keeps ratcheting.
    /// Mirrors `Party::sessions_survive_export_import` (crypto.rs) so the two
    /// providers' persistence behavior can be compared by eye.
    #[test]
    fn sessions_survive_export_import() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");

        let bob_bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        now(alice.establish_session(&bob.address(), &bob_bundle, &mut rng)).unwrap();

        // Establish and advance the ratchet both ways.
        let m1 = now(alice.encrypt(&bob.address(), b"hi", &mut rng)).unwrap();
        assert_eq!(
            now(bob.decrypt(&alice.address(), &m1, &mut rng)).unwrap(),
            b"hi"
        );
        let m2 = now(bob.encrypt(&alice.address(), b"hey", &mut rng)).unwrap();
        assert_eq!(
            now(alice.decrypt(&bob.address(), &m2, &mut rng)).unwrap(),
            b"hey"
        );

        // Bob exports his identity + session with Alice, then a brand-new
        // Bob is rebuilt from the identity and the sessions imported.
        let identity = bob.export_identity();
        let alice_addr = alice.address();
        let sessions = now(bob.export_sessions(std::slice::from_ref(&alice_addr))).unwrap();
        let mut bob2 = OpenParty::from_identity("bob", 1, &identity).unwrap();
        let restored = now(bob2.import_sessions(&sessions)).unwrap();
        assert_eq!(restored, vec![alice_addr.clone()]);

        // Alice sends to the pre-export session; the resumed Bob decrypts it
        // and the conversation keeps going.
        let m3 = now(alice.encrypt(&bob2.address(), b"still there?", &mut rng)).unwrap();
        assert_eq!(
            now(bob2.decrypt(&alice_addr, &m3, &mut rng)).unwrap(),
            b"still there?"
        );
        let m4 = now(bob2.encrypt(&alice_addr, b"still here", &mut rng)).unwrap();
        assert_eq!(
            now(alice.decrypt(&bob2.address(), &m4, &mut rng)).unwrap(),
            b"still here"
        );

        // Truncated session bytes are rejected, not half-applied.
        let mut fresh = OpenParty::from_identity("bob", 1, &identity).unwrap();
        assert!(now(fresh.import_sessions(&sessions[..sessions.len() - 1])).is_err());
    }

    /// Both parties open a session with each other at once. Each one's
    /// first message replaces the other's session, so each then sends under
    /// a session the other has replaced. The replaced session is kept and
    /// tried, so nothing is lost, both converge on one session, and that
    /// survives an export and import.
    #[test]
    fn a_crossed_first_contact_converges() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let (a, b) = (alice.address(), bob.address());
        let alice_bundle = now(alice.publish_bundle(&mut rng)).unwrap();
        let bob_bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        now(alice.establish_session(&b, &bob_bundle, &mut rng)).unwrap();
        now(bob.establish_session(&a, &alice_bundle, &mut rng)).unwrap();
        let to_bob = now(alice.encrypt(&b, b"from alice", &mut rng)).unwrap();
        let to_alice = now(bob.encrypt(&a, b"from bob", &mut rng)).unwrap();
        // Each first message replaces the receiver's own session.
        assert_eq!(
            now(bob.decrypt(&a, &to_bob, &mut rng)).unwrap(),
            b"from alice"
        );
        assert_eq!(
            now(alice.decrypt(&b, &to_alice, &mut rng)).unwrap(),
            b"from bob"
        );
        // Alice's next goes under the session Bob opened, which Bob's own
        // replaced; Bob's under the one Alice opened, likewise.
        let to_bob = now(alice.encrypt(&b, b"second", &mut rng)).unwrap();
        let to_alice = now(bob.encrypt(&a, b"second back", &mut rng)).unwrap();
        assert_eq!(now(bob.decrypt(&a, &to_bob, &mut rng)).unwrap(), b"second");
        assert_eq!(
            now(alice.decrypt(&b, &to_alice, &mut rng)).unwrap(),
            b"second back"
        );
        // Through a restart, a few more rounds each way.
        let identity = bob.export_identity();
        let blob = now(bob.export_sessions(std::slice::from_ref(&a))).unwrap();
        let mut bob = OpenParty::from_identity("bob", 1, &identity).unwrap();
        now(bob.import_sessions(&blob)).unwrap();
        for i in 0..3u8 {
            let m = now(alice.encrypt(&b, &[i], &mut rng)).unwrap();
            assert_eq!(now(bob.decrypt(&a, &m, &mut rng)).unwrap(), [i]);
            let m = now(bob.encrypt(&a, &[i, i], &mut rng)).unwrap();
            assert_eq!(now(alice.decrypt(&b, &m, &mut rng)).unwrap(), [i, i]);
        }
        // Control: without the kept sessions it does not converge.
        let mut forgetful = OpenParty::from_identity("bob", 1, &identity).unwrap();
        now(forgetful.import_sessions(&blob)).unwrap();
        forgetful.previous.clear();
        let mut carol = OpenParty::generate("carol", 1, &mut rng).unwrap();
        let mut dave = OpenParty::generate("dave", 1, &mut rng).unwrap();
        let (c, d) = (carol.address(), dave.address());
        let cb = now(carol.publish_bundle(&mut rng)).unwrap();
        let db = now(dave.publish_bundle(&mut rng)).unwrap();
        now(carol.establish_session(&d, &db, &mut rng)).unwrap();
        now(dave.establish_session(&c, &cb, &mut rng)).unwrap();
        let to_dave = now(carol.encrypt(&d, b"x", &mut rng)).unwrap();
        let to_carol = now(dave.encrypt(&c, b"y", &mut rng)).unwrap();
        now(dave.decrypt(&c, &to_dave, &mut rng)).unwrap();
        now(carol.decrypt(&d, &to_carol, &mut rng)).unwrap();
        dave.previous.clear();
        let m = now(carol.encrypt(&d, b"z", &mut rng)).unwrap();
        assert!(now(dave.decrypt(&c, &m, &mut rng)).is_err());
        drop(forgetful);
    }

    /// With replaced sessions kept for a peer, an initial message under a
    /// different identity, labelled as that peer's, is still refused, and
    /// changes nothing: the current session, the kept ones, and the export
    /// are as they were, and the peer's next message still reads.
    #[test]
    fn kept_sessions_do_not_let_another_identity_in() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).unwrap();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).unwrap();
        let (a, b) = (alice.address(), bob.address());
        let alice_bundle = now(alice.publish_bundle(&mut rng)).unwrap();
        let bob_bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        // A crossing, so bob keeps a replaced session for alice.
        now(alice.establish_session(&b, &bob_bundle, &mut rng)).unwrap();
        now(bob.establish_session(&a, &alice_bundle, &mut rng)).unwrap();
        let to_bob = now(alice.encrypt(&b, b"from alice", &mut rng)).unwrap();
        let to_alice = now(bob.encrypt(&a, b"from bob", &mut rng)).unwrap();
        now(bob.decrypt(&a, &to_bob, &mut rng)).unwrap();
        now(alice.decrypt(&b, &to_alice, &mut rng)).unwrap();
        assert!(
            bob.previous.get(&a).is_some_and(|kept| !kept.is_empty()),
            "the crossing left no kept session; the test proves nothing"
        );
        let before = now(bob.export_sessions(std::slice::from_ref(&a))).unwrap();

        // Mallory's own first message to bob, presented as alice's.
        let mut mallory = OpenParty::generate("mallory", 1, &mut rng).unwrap();
        let fresh = now(bob.publish_bundle(&mut rng)).unwrap();
        now(mallory.establish_session(&b, &fresh, &mut rng)).unwrap();
        let forged = now(mallory.encrypt(&b, b"it's alice, new phone", &mut rng)).unwrap();
        assert!(now(bob.decrypt(&a, &forged, &mut rng)).is_err());
        assert_eq!(
            now(bob.export_sessions(std::slice::from_ref(&a))).unwrap(),
            before,
            "a refused message changed bob's sessions for alice"
        );
        // Alice still reaches bob, and bob alice.
        let m = now(alice.encrypt(&b, b"still me", &mut rng)).unwrap();
        assert_eq!(now(bob.decrypt(&a, &m, &mut rng)).unwrap(), b"still me");
        let m = now(bob.encrypt(&a, b"hello", &mut rng)).unwrap();
        assert_eq!(now(alice.decrypt(&b, &m, &mut rng)).unwrap(), b"hello");
    }

    /// Kept sessions in an imported blob must sit beside a current session
    /// under the same identity, and within the limit.
    #[test]
    fn kept_sessions_are_checked_on_import() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).unwrap();
        let identity = bob.export_identity();
        let mut session_for = |name: &str| {
            let mut peer = OpenParty::generate(name, 1, &mut rng).unwrap();
            let bundle = now(bob.publish_bundle(&mut rng)).unwrap();
            now(peer.establish_session(&bob.address(), &bundle, &mut rng)).unwrap();
            let m = now(peer.encrypt(&bob.address(), b"hi", &mut rng)).unwrap();
            now(bob.decrypt(&peer.address(), &m, &mut rng)).unwrap();
            peer.address()
        };
        let alice = session_for("alice");
        let mallory = session_for("mallory");
        let current = |party: &OpenParty, who: &Address| party.sessions.get(who).unwrap().export();
        let blob = |current_bytes: &[u8], kept: &[Vec<u8>]| {
            let mut out = 1u32.to_be_bytes().to_vec();
            let put = |out: &mut Vec<u8>, b: &[u8]| {
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            };
            put(&mut out, b"alice");
            out.push(1);
            put(&mut out, current_bytes);
            out.extend_from_slice(&1u32.to_be_bytes());
            put(&mut out, b"alice");
            out.push(1);
            out.extend_from_slice(&(kept.len() as u32).to_be_bytes());
            for k in kept {
                put(&mut out, k);
            }
            out
        };
        let alice_now = current(&bob, &alice);
        let mallory_now = current(&bob, &mallory);
        let fresh = || OpenParty::from_identity("bob", 1, &identity).unwrap();
        assert!(now(fresh().import_sessions(&blob(&alice_now, &[alice_now.to_vec()]))).is_ok());
        assert!(
            now(fresh().import_sessions(&blob(&alice_now, &[mallory_now.to_vec()]))).is_err(),
            "a kept session under another identity must be refused"
        );
        let too_many = vec![alice_now.to_vec(); PREVIOUS_SESSIONS + 1];
        assert!(now(fresh().import_sessions(&blob(&alice_now, &too_many))).is_err());
    }

    /// With no replaced session held, the export is the earlier format
    /// exactly (one that released clients read), so a rollback keeps it.
    #[test]
    fn an_export_without_kept_sessions_is_the_earlier_format() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).unwrap();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).unwrap();
        let bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        now(alice.establish_session(&bob.address(), &bundle, &mut rng)).unwrap();
        let blob = now(alice.export_sessions(&[bob.address()])).unwrap();
        let session = alice.sessions.get(&bob.address()).unwrap().export();
        let mut earlier = 1u32.to_be_bytes().to_vec();
        earlier.extend_from_slice(&3u32.to_be_bytes());
        earlier.extend_from_slice(b"bob");
        earlier.push(1);
        earlier.extend_from_slice(&(session.len() as u32).to_be_bytes());
        earlier.extend_from_slice(&session);
        assert_eq!(blob, earlier);
    }

    /// A peer named in `export_sessions` with no open session is skipped
    /// rather than erroring -- the caller may ask for more peers than it has
    /// live sessions with.
    #[test]
    fn export_sessions_skips_a_peer_with_no_session() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let stranger = Address::new("stranger", 1);
        let bytes = now(alice.export_sessions(std::slice::from_ref(&stranger))).unwrap();
        let mut fresh = OpenParty::generate("alice2", 1, &mut rng).expect("generate");
        let restored = now(fresh.import_sessions(&bytes)).unwrap();
        assert!(restored.is_empty());
    }

    /// `known_peers` names every session, for a durable store that has no
    /// other way to learn a party's full address book.
    #[test]
    fn known_peers_names_every_session() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        assert!(alice.known_peers().is_empty());

        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        now(alice.establish_session(&bob.address(), &bundle, &mut rng)).unwrap();

        assert_eq!(alice.known_peers(), vec![bob.address()]);
    }

    /// A prekey store survives an export/import round trip and keeps
    /// answering first contacts afterward.
    ///
    /// Restored alongside the *same* identity the prekeys were signed
    /// under (`from_identity`, not a fresh `generate`) -- a durable store
    /// restores both together, and a prekey store signed under one
    /// identity is meaningless paired with a different one.
    #[test]
    fn prekeys_survive_export_import() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        assert!(alice.export_prekeys().is_none(), "no prekeys published yet");

        now(alice.publish_bundle(&mut rng)).unwrap();
        let prekey_bytes = alice.export_prekeys().expect("prekeys published");
        let identity = alice.export_identity();

        let mut restored = OpenParty::from_identity("alice", 1, &identity).unwrap();
        restored.import_prekeys(&prekey_bytes).unwrap();

        // A bundle from the restored prekeys still lets a peer establish and
        // deliver a first message.
        let bundle = now(restored.publish_bundle(&mut rng)).unwrap();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        now(bob.establish_session(&restored.address(), &bundle, &mut rng)).unwrap();
        let m = now(bob.encrypt(&restored.address(), b"hi", &mut rng)).unwrap();
        assert_eq!(
            now(restored.decrypt(&bob.address(), &m, &mut rng)).unwrap(),
            b"hi"
        );
    }

    /// **The same class as the import-boundary finding, on the other half of the same file.**
    ///
    /// `Session::import` refuses a byte string that is not the encoding of what
    /// it decodes to. `import_prekeys` did not, and `DurableOpenParty::open`
    /// feeds both from the same untrusted `state.bin`: sessions through the
    /// guarded path, prekeys through this one. Guarding one half of a file's
    /// contents is not guarding the file.
    ///
    /// **Sampled rather than exhaustive, on purpose.** A prekey blob carries 32
    /// one-time keys, and a fresh party per byte meant an ML-KEM keygen per
    /// byte -- the first version of this test ran for ten minutes and was
    /// killed. One party is reused (import replaces the store wholesale) and
    /// the positions are spread across the blob. A sample that finds the defect
    /// is worth more than an exhaustive sweep nobody will run.
    #[test]
    fn import_prekeys_refuses_a_non_canonical_spelling() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        now(alice.publish_bundle(&mut rng)).unwrap();
        let clean = alice.export_prekeys().unwrap().to_vec();

        let mut fresh = OpenParty::generate("alice2", 1, &mut rng).expect("generate");
        let step = (clean.len() / 128).max(1);

        let mut non_canonical = 0usize;
        let mut accepted = 0usize;

        for i in (0..clean.len()).step_by(step) {
            let mut dirty = clean.clone();
            dirty[i] ^= 0xFF;
            if fresh.import_prekeys(&dirty).is_ok() {
                let back = fresh.export_prekeys().expect("imported, so it exports");
                if back.as_slice() != dirty.as_slice() {
                    non_canonical += 1;
                } else {
                    accepted += 1;
                }
            }
        }

        assert_eq!(
            non_canonical, 0,
            "{non_canonical} sampled byte strings decoded and re-encoded to \
             something else; every accepted spelling must be the encoding of \
             what it decodes to ({accepted} accepted and canonical)"
        );
    }

    /// **A v1 prekey store must still upgrade.** `from_bytes` accepts v1, v2
    /// and v3; `to_bytes` only ever writes the current version. So a v1 blob
    /// decodes fine and re-encodes as the current version, which the
    /// canonicity check added on 2026-08-06 then refuses -- breaking upgrade
    /// for every store written before the last-resort fingerprints existed.
    #[test]
    fn a_v1_prekey_store_still_imports() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        now(alice.publish_bundle(&mut rng)).unwrap();
        let current = alice.export_prekeys().unwrap().to_vec();

        // A fresh current-format store has no replay entries and nothing
        // retired. Strip the v5-only legacy-blocked count when the provider
        // exposes v5; v4 already has the shape v1 needs. v1 predates the
        // replay record and retired-prekey fields, so remove that six-byte
        // tail before lowering the version byte. Keeping the v4/v5 branch
        // makes this migration test valid while the private release moves
        // between the two reviewed public core formats.
        let mut v1 = current.clone();
        if v1[0] == 0x05 {
            let blocked_at = v1.len() - 2 - 4;
            v1.drain(blocked_at..blocked_at + 4);
        }
        assert_eq!(&v1[v1.len() - 6..], &[0, 0, 0, 0, 0x00, 0x00]);
        v1[0] = 0x01;
        v1.truncate(v1.len() - 6);

        let mut fresh = OpenParty::generate("alice2", 1, &mut rng).expect("generate");
        assert!(
            fresh.import_prekeys(&v1).is_ok(),
            "a v1 store must upgrade, not be refused as non-canonical"
        );
    }

    /// Alice and bob with an established conversation in both directions:
    /// alice initiated from bob's bundle, and has read a ratchet message
    /// from him.
    fn established(rng: &mut impl rand::CryptoRng) -> (OpenParty, OpenParty) {
        let mut alice = OpenParty::generate("alice", 1, rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, rng).expect("generate");
        let (alice_addr, bob_addr) = (alice.address(), bob.address());
        let bundle = now(bob.publish_bundle(rng)).unwrap();
        now(alice.establish_session(&bob_addr, &bundle, rng)).unwrap();
        let m1 = now(alice.encrypt(&bob_addr, b"hi bob", rng)).unwrap();
        assert_eq!(now(bob.decrypt(&alice_addr, &m1, rng)).unwrap(), b"hi bob");
        let r1 = now(bob.encrypt(&alice_addr, b"hi alice", rng)).unwrap();
        assert_eq!(
            serialization::message_type(&r1),
            Some(serialization::MessageType::Ratchet)
        );
        assert_eq!(
            now(alice.decrypt(&bob_addr, &r1, rng)).unwrap(),
            b"hi alice"
        );
        (alice, bob)
    }

    /// An initial message under another identity key, delivered under the
    /// address of a peer alice already holds a session with, from a party
    /// that took alice's published bundle as anyone can.
    fn initial_under_another_key(
        alice: &mut OpenParty,
        rng: &mut impl rand::CryptoRng,
    ) -> (OpenParty, Vec<u8>) {
        let mut other = OpenParty::generate("other", 1, rng).expect("generate");
        let bundle = now(alice.publish_bundle(rng)).unwrap();
        now(other.establish_session(&alice.address(), &bundle, rng)).unwrap();
        let framed = now(other.encrypt(&alice.address(), b"new device, same me", rng)).unwrap();
        assert_eq!(
            serialization::message_type(&framed),
            Some(serialization::MessageType::Initial)
        );
        (other, framed)
    }

    /// **An initial message under a different identity key does not replace
    /// a live session.** The relay's sender label is all that ties it to
    /// `bob`, so it is refused, nothing is delivered, and bob's session is
    /// the one that stays: same peer key, same exported state, and the
    /// conversation continues both ways afterwards.
    #[test]
    fn an_initial_message_under_another_key_does_not_replace_a_live_session() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let (mut alice, mut bob) = established(&mut rng);
        let (alice_addr, bob_addr) = (alice.address(), bob.address());
        let bob_key = bob.identity_key();
        let (mut other, framed) = initial_under_another_key(&mut alice, &mut rng);
        assert_ne!(other.identity_key(), bob_key);

        let before = alice.sessions[&bob_addr].export();
        assert!(
            now(alice.decrypt(&bob_addr, &framed, &mut rng)).is_err(),
            "an initial message under another key was accepted under bob's address"
        );
        assert_eq!(alice.known_peers(), vec![bob_addr.clone()]);
        assert_eq!(
            alice.sessions[&bob_addr]
                .peer_identity()
                .as_bytes()
                .to_vec(),
            bob_key
        );
        assert_eq!(
            alice.sessions[&bob_addr].export().as_slice(),
            before.as_slice(),
            "the refused message changed bob's session"
        );

        // A repeat of the same message is also refused, here by the core's
        // last-resort replay record rather than by the identity check.
        assert!(now(alice.decrypt(&bob_addr, &framed, &mut rng)).is_err());

        // The conversation with bob is intact in both directions, and the
        // other party cannot read what alice sends to bob.
        let to_bob = now(alice.encrypt(&bob_addr, b"the secret", &mut rng)).unwrap();
        assert!(now(other.decrypt(&alice_addr, &to_bob, &mut rng)).is_err());
        assert_eq!(
            now(bob.decrypt(&alice_addr, &to_bob, &mut rng)).unwrap(),
            b"the secret"
        );
        let from_bob = now(bob.encrypt(&alice_addr, b"still me", &mut rng)).unwrap();
        assert_eq!(
            now(alice.decrypt(&bob_addr, &from_bob, &mut rng)).unwrap(),
            b"still me"
        );
    }

    /// The same holds before bob has ever answered: alice's session is her
    /// own initiator session, and an initial message under another key
    /// labelled `bob` still does not replace it.
    #[test]
    fn an_initial_message_under_another_key_does_not_replace_an_unanswered_session() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let bob_addr = bob.address();
        let bundle = now(bob.publish_bundle(&mut rng)).unwrap();
        now(alice.establish_session(&bob_addr, &bundle, &mut rng)).unwrap();

        let (_other, framed) = initial_under_another_key(&mut alice, &mut rng);
        assert!(now(alice.decrypt(&bob_addr, &framed, &mut rng)).is_err());
        assert_eq!(
            alice.sessions[&bob_addr]
                .peer_identity()
                .as_bytes()
                .to_vec(),
            bob.identity_key()
        );
        let m = now(alice.encrypt(&bob_addr, b"hello", &mut rng)).unwrap();
        assert_eq!(
            now(bob.decrypt(&alice.address(), &m, &mut rng)).unwrap(),
            b"hello"
        );
    }

    /// **The same identity re-establishing still replaces.** A peer that
    /// lost its sessions but kept its identity (restored from the identity
    /// alone, or after a rollback discarded its sessions) opens a new
    /// session under the same key, and that must keep working: it is the
    /// only way such a peer reaches alice again.
    #[test]
    fn the_same_identity_re_establishing_replaces_the_session() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let (mut alice, bob) = established(&mut rng);
        let bob_addr = bob.address();
        let identity = bob.export_identity();
        let mut bob2 = OpenParty::from_identity("bob", 1, &identity).unwrap();
        let bundle = now(alice.publish_bundle(&mut rng)).unwrap();
        now(bob2.establish_session(&alice.address(), &bundle, &mut rng)).unwrap();
        let framed = now(bob2.encrypt(&alice.address(), b"back again", &mut rng)).unwrap();
        assert_eq!(
            now(alice.decrypt(&bob_addr, &framed, &mut rng)).unwrap(),
            b"back again"
        );
        let reply = now(alice.encrypt(&bob_addr, b"welcome back", &mut rng)).unwrap();
        assert_eq!(
            now(bob2.decrypt(&alice.address(), &reply, &mut rng)).unwrap(),
            b"welcome back"
        );
    }

    /// First contact is unchanged: with no session for `bob`, an initial
    /// message under any key opens one (trust on first use, the documented
    /// limit).
    #[test]
    fn first_contact_takes_the_key_that_arrives() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let (other, framed) = initial_under_another_key(&mut alice, &mut rng);
        let bob_addr = Address::new("bob", 1);
        assert_eq!(
            now(alice.decrypt(&bob_addr, &framed, &mut rng)).unwrap(),
            b"new device, same me"
        );
        assert_eq!(
            alice.sessions[&bob_addr]
                .peer_identity()
                .as_bytes()
                .to_vec(),
            other.identity_key()
        );
    }

    /// Decision 0162: a session opened to a checked contact takes only a key
    /// the contact's list names. A bundle under any other key (a server's
    /// substitute) or under a retired one is refused as an unexpected
    /// identity, and the party's sessions are byte-identical afterwards; the
    /// listed key opens, and the far end reads the message.
    #[test]
    fn a_known_session_takes_only_a_listed_key() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let mut mallory = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let carol = OpenParty::generate("carol", 1, &mut rng).expect("generate");
        let bob_addr = Address::new("bob", 1);
        let carol_addr = Address::new("carol", 1);
        let real = now(bob.publish_bundle(&mut rng)).expect("publish");
        let substitute = now(mallory.publish_bundle(&mut rng)).expect("publish");
        let listed = [bob.identity_ec()];
        assert_eq!(
            OpenParty::bundle_identity_ec(&real),
            Some(bob.identity_ec())
        );

        // A held session with someone else, so "unchanged" covers it too.
        let mut carol = carol;
        let carols = now(carol.publish_bundle(&mut rng)).expect("publish");
        now(alice.establish_session_known(
            &carol_addr,
            &carols,
            &[carol.identity_ec()],
            &[],
            &mut rng,
        ))
        .expect("carol is listed");
        let peers = [bob_addr.clone(), carol_addr.clone()];
        let before = now(alice.export_sessions(&peers)).unwrap();

        for (bundle, current, retired) in [
            (&substitute, &listed[..], &[][..]),
            (&real, &[][..], &[][..]),
            (&real, &[mallory.identity_ec()][..], &listed[..]),
        ] {
            let refused =
                now(alice.establish_session_known(&bob_addr, bundle, current, retired, &mut rng));
            assert!(
                matches!(refused, Err(OpenError::UnexpectedIdentity)),
                "{refused:?}"
            );
            assert_eq!(now(alice.export_sessions(&peers)).unwrap(), before);
            assert_eq!(alice.session_identity_ec(&bob_addr), None);
        }

        now(alice.establish_session_known(&bob_addr, &real, &listed, &[], &mut rng))
            .expect("the listed key opens");
        assert_eq!(
            alice.session_identity_ec(&bob_addr),
            Some(bob.identity_ec())
        );
        let framed = now(alice.encrypt(&bob_addr, b"checked", &mut rng)).unwrap();
        let alice_addr = Address::new("alice", 1);
        assert_eq!(
            bob.sender_identity_ec(&alice_addr, &framed),
            Some(alice.identity_ec()),
            "an initial message names its sender"
        );
        assert_eq!(
            now(bob.decrypt(&alice_addr, &framed, &mut rng)).unwrap(),
            b"checked"
        );
        let reply = now(bob.encrypt(&alice_addr, b"ok", &mut rng)).unwrap();
        assert_eq!(
            alice.sender_identity_ec(&bob_addr, &reply),
            Some(bob.identity_ec()),
            "a ratchet message is read under the held session"
        );
        assert_eq!(alice.sender_identity_ec(&carol_addr, b"\x00junk"), None);
    }

    /// Decision 0162: the identity an initial message names passes the
    /// engine's list check, so a message that names a listed key it does not
    /// hold must fail inside core and spend nothing. Carol's first message to
    /// Bob, rewritten to name Alice's key: it is reported under Alice's key,
    /// does not decrypt, and Bob's prekey store and sessions are
    /// byte-identical afterwards; Carol's own message still opens.
    #[test]
    fn an_initial_message_naming_a_key_it_does_not_hold_spends_nothing() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let mut carol = OpenParty::generate("carol", 1, &mut rng).expect("generate");
        let bundle = now(bob.publish_bundle(&mut rng)).expect("publish");
        let bob_addr = Address::new("bob", 1);
        now(carol.establish_session(&bob_addr, &bundle, &mut rng)).unwrap();
        let framed = now(carol.encrypt(&bob_addr, b"from carol", &mut rng)).unwrap();
        let mut forged = framed.clone();
        let named = alice.identity_ec();
        forged[2..2 + named.len()].copy_from_slice(&named);
        let from = Address::new("alice", 1);
        assert_eq!(bob.sender_identity_ec(&from, &forged), Some(named));

        let prekeys = bob.export_prekeys();
        let sessions = now(bob.export_sessions(std::slice::from_ref(&from))).unwrap();
        assert!(now(bob.decrypt(&from, &forged, &mut rng)).is_err());
        assert_eq!(bob.export_prekeys(), prekeys, "no prekey spent");
        assert_eq!(
            now(bob.export_sessions(std::slice::from_ref(&from))).unwrap(),
            sessions
        );
        assert_eq!(bob.session_identity_ec(&from), None);

        let carol_addr = Address::new("carol", 1);
        assert_eq!(
            now(bob.decrypt(&carol_addr, &framed, &mut rng)).unwrap(),
            b"from carol"
        );
    }

    #[test]
    fn import_prekeys_rejects_a_truncated_buffer() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
        now(alice.publish_bundle(&mut rng)).unwrap();
        let bytes = alice.export_prekeys().unwrap();

        let mut fresh = OpenParty::generate("alice2", 1, &mut rng).expect("generate");
        assert!(fresh.import_prekeys(&bytes[..bytes.len() - 1]).is_err());
    }

    /// `discard_prekeys` drops every key the store held: one-time, current
    /// and previous signed and last-resort keys (decision 0078, 3b). A party
    /// restored from the same exported store, without the discard, still
    /// opens a session from each of the same bundles, so the test can tell
    /// the two apart.
    #[test]
    fn discarded_prekeys_open_no_session_and_a_new_store_does() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let older = now(bob.publish_bundle(&mut rng)).expect("publish");
        // Retire the current signed and last-resort keys once, so the store
        // holds a previous of each, then publish the bundle naming the new
        // current ones.
        {
            let store = bob.prekeys.as_mut().expect("store");
            store.rotate_signed_prekey(&bob.identity, &mut RngBridge(&mut rng));
            store.rotate_kem(&bob.identity, &mut RngBridge(&mut rng));
        }
        let current = now(bob.publish_bundle(&mut rng)).expect("publish");
        assert_ne!(older, current, "the rotation changed the bundle");
        let batch = now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch");
        let exported = CryptoProvider::export_prekeys(&bob).expect("exported");
        let mut bundles = vec![older, current];
        bundles.extend(batch.into_iter().take(3));

        let identity = bob.export_identity();
        let restored = || {
            let mut p = OpenParty::from_identity("bob", 1, &identity).expect("identity");
            p.import_prekeys(&exported).expect("import");
            p
        };
        let bob_addr = Address::new("bob", 1);
        let alice_addr = Address::new("alice", 1);
        let opens = |party: &mut OpenParty, bundle: &[u8]| -> bool {
            let mut rng = rand::rngs::OsRng.unwrap_err();
            let mut alice = OpenParty::generate("alice", 1, &mut rng).expect("generate");
            now(alice.establish_session(&bob_addr, bundle, &mut rng)).expect("establish");
            let framed = now(alice.encrypt(&bob_addr, b"hi", &mut rng)).expect("encrypt");
            now(party.decrypt(&alice_addr, &framed, &mut rng)).is_ok()
        };

        for bundle in &bundles {
            // Control: the restored store, kept, opens a session from it.
            assert!(
                opens(&mut restored(), bundle),
                "control: the kept store accepts"
            );
            // Discarded, then a new store published: refused.
            let mut dropped = restored();
            dropped.discard_prekeys();
            let fresh = now(dropped.publish_bundle(&mut rng)).expect("publish");
            assert!(
                !opens(&mut dropped, bundle),
                "a discarded key still opened a session"
            );
            // And the new store itself works.
            assert!(
                opens(&mut dropped, &fresh),
                "the new store accepts its own bundle"
            );
        }
    }

    /// The one-time identifiers (curve, KEM) a dispensed bundle names.
    fn one_time_ids(bundle: &[u8]) -> (u32, u32) {
        let w = serialization::decode_bundle(bundle).expect("our own bundle decodes");
        (w.one_time_prekey_id, w.kem_prekey_id)
    }

    /// Whether `party` opens a first contact a new peer makes from `bundle`.
    /// Each call is a different peer, under its own address.
    fn first_contact_opens(party: &mut OpenParty, bundle: &[u8]) -> bool {
        static PEERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let name = format!(
            "peer-{}",
            PEERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let me = party.address.clone();
        let mut peer = OpenParty::generate(&name, 1, &mut rng).expect("generate");
        now(peer.establish_session(&me, bundle, &mut rng)).expect("establish");
        let framed = now(peer.encrypt(&me, b"hi", &mut rng)).expect("encrypt");
        now(party.decrypt(&Address::new(name, 1), &framed, &mut rng)).is_ok()
    }

    /// Decision 0161: a batch never names a one-time key an earlier batch
    /// named, whether the party lived on in memory (a republish retried after
    /// a deposit the directory applied) or was restored from its saved store
    /// (a reconnect), and each batch is a full pool.
    #[test]
    fn a_deposited_one_time_key_is_not_offered_again() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        now(bob.publish_bundle(&mut rng)).expect("publish");
        let first = now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch");
        let second =
            now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch");

        let exported = CryptoProvider::export_prekeys(&bob).expect("exported");
        let mut restored =
            OpenParty::from_identity("bob", 1, &bob.export_identity()).expect("identity");
        restored.import_prekeys(&exported).expect("import");
        now(restored.publish_bundle(&mut rng)).expect("publish");
        let third = now(CryptoProvider::publish_one_time_batch(
            &mut restored,
            &mut rng,
        ))
        .expect("batch");

        let mut seen = std::collections::BTreeSet::new();
        for batch in [&first, &second, &third] {
            assert_eq!(batch.len(), ONE_TIME_PREKEYS, "each batch is a full pool");
            for bundle in batch {
                let (curve, kem) = one_time_ids(bundle);
                assert!(
                    seen.insert(curve),
                    "one-time curve key {curve} offered twice"
                );
                assert!(seen.insert(kem), "one-time KEM key {kem} offered twice");
            }
        }

        // The keys the previous batch named are still held for the first
        // messages made from them; the batch before that is past the cap.
        assert!(!first_contact_opens(&mut restored, &first[0]));
        assert!(first_contact_opens(&mut restored, &second[0]));
        assert!(first_contact_opens(&mut restored, &third[0]));
    }

    /// Decision 0161: keys from earlier deposits are kept up to
    /// `RETIRED_KEPT` of each kind, newest first, so the store does not grow
    /// with every deposit, and what is left still restores.
    #[test]
    fn retired_keys_are_capped() {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        let mut batches = Vec::new();
        for _ in 0..5 {
            batches.push(
                now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch"),
            );
        }
        // Before the last batch was made, the store held four earlier
        // batches: 128 retired pairs, cut to the newest `RETIRED_KEPT`.
        let (curve, kem) = bob.prekeys.as_ref().expect("store").one_time_remaining();
        assert_eq!(curve, ONE_TIME_PREKEYS + RETIRED_KEPT);
        assert_eq!(kem, ONE_TIME_PREKEYS + RETIRED_KEPT);

        let exported = CryptoProvider::export_prekeys(&bob).expect("exported");
        let restored = || {
            let mut p = OpenParty::from_identity("bob", 1, &bob.export_identity()).expect("id");
            p.import_prekeys(&exported).expect("the cut store restores");
            p
        };
        // The batch before the last is kept; the three before it were
        // deleted, and a first contact from them is refused.
        for (i, batch) in batches.iter().enumerate() {
            let kept = i >= 3;
            for bundle in [&batch[0], &batch[ONE_TIME_PREKEYS - 1]] {
                assert_eq!(
                    first_contact_opens(&mut restored(), bundle),
                    kept,
                    "batch {i}: kept {kept}"
                );
            }
        }
    }

    /// A refused retirement is not ignored: the batch fails with
    /// `PrekeyRetirement`, the party keeps its store unchanged, and nothing is
    /// marked as deposited, so the caller's deposit reports that the pool does
    /// not hold it. A store `PrekeyStore` produces never makes open-tacenta
    /// refuse, so the batch's own body is run with a retirement call that
    /// does; dropping the refusal anywhere in that body fails this test.
    #[test]
    fn a_refused_retirement_fails_the_batch() {
        use open_tacenta::sessions::RetireError;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch");
        let before = CryptoProvider::export_prekeys(&bob).expect("exported");
        let below = bob.deposited_below;

        for refusal in [RetireError::UnsupportedEncoding, RetireError::Inconsistent] {
            let out = bob.one_time_batch(&mut rng, |_, _, _| Err(refusal));
            assert!(matches!(out, Err(OpenError::PrekeyRetirement)), "{out:?}");
            assert_eq!(
                CryptoProvider::export_prekeys(&bob).expect("the store is kept"),
                before,
                "the store is unchanged"
            );
            assert_eq!(bob.deposited_below, below, "nothing marked as deposited");
        }

        // The same body with open-tacenta's call offers a full fresh batch.
        let batch = bob
            .one_time_batch(&mut rng, retire_one_time_prekeys)
            .expect("batch");
        assert_eq!(batch.len(), ONE_TIME_PREKEYS);
        assert!(bob.deposited_below > below);
    }

    /// The deletion leaves nothing to do, and touches nothing, while the
    /// retired keys are within the cap, and cuts to `keep` past it.
    #[test]
    fn within_the_cap_nothing_is_deleted() {
        use open_tacenta::sessions::Retired;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut bob = OpenParty::generate("bob", 1, &mut rng).expect("generate");
        now(CryptoProvider::publish_one_time_batch(&mut bob, &mut rng)).expect("batch");
        let store = bob.prekeys.as_mut().expect("store");
        let below = store.next_id();
        let before = store.to_bytes();
        assert_eq!(
            retire_one_time_prekeys(store, below, RETIRED_KEPT),
            Ok(Retired::default())
        );
        assert_eq!(store.to_bytes(), before);
        let cut = ONE_TIME_PREKEYS - 3;
        assert_eq!(
            retire_one_time_prekeys(store, below, 3),
            Ok(Retired {
                curve: cut,
                kem: cut
            })
        );
        assert_eq!(store.one_time_remaining(), (3, 3));
        PrekeyStore::from_bytes(&store.to_bytes()).expect("the cut store restores");
    }
}
