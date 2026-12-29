//! The records seal (metadata protection, M1 v4): what the server stores for
//! a waiting message, sealed to the recipient device's records key, so the
//! server's records hold no sender.
//!
//! This is storage encryption for the relay, like the saved-state seal of
//! decision 0167, not part of the messaging protocol: the pinned core and
//! its specification do not change. It uses the core's primitives at the
//! pin: X25519 (`tacenta_boundary::dh`), HKDF-SHA256 (`tacenta_kdf`) and
//! AES-256-CBC then HMAC-SHA256 (`tacenta_boundary::aead`).
//!
//! **Seal.** `0x01 | eph_pub (32) | ct`. `eph` is a fresh X25519 key;
//! `shared = X25519(eph, rpub)`, refused if not contributory;
//! `enc_key | mac_key | iv = HKDF-SHA256(salt SALT, ikm shared,
//! info eph_pub | rpub)`; `ct = AEAD(enc_key, mac_key, iv, item, ad = rpub)`.
//! Each seal has its own key, so an IV from the KDF is never reused; the
//! associated data is a fixed 32 bytes, so self-delimiting as the AEAD
//! requires.
//!
//! **Item.** `u8 len | sender user, zero-padded to USER_FIELD | u32 device |
//! envelope`: the sender field has one length whatever the name, so the
//! item's size says nothing about who sent it.

use tacenta_boundary::dh::{PrivateKey, PublicKeyBytes, is_prime_order_public};
use zeroize::Zeroizing;

/// The first byte of a seal.
pub const VERSION: u8 = 1;
const SALT: &[u8] = b"tacenta records seal v1";
/// Bytes a seal adds to its item: version, ephemeral key, CBC padding (at
/// most a block) and tag.
pub const OVERHEAD: usize = 1 + 32 + 16 + 32;
/// The sender field: a user is a tenant and a username of at most 32
/// ASCII characters each, and a slash.
pub const USER_FIELD: usize = 72;
/// Bytes before the envelope in an item: the sender field, the device and
/// the envelope's length.
pub const ITEM_HEAD: usize = 1 + USER_FIELD + 4 + 4;
/// The smallest item: everything up to a short message looks alike.
pub const ITEM_MIN: usize = 512;

/// The size an item with an envelope of `n` bytes is padded to: the next
/// power of two, at least [`ITEM_MIN`], at most the item for the largest
/// envelope, `max_envelope`.
pub fn item_len(n: usize, max_envelope: usize) -> usize {
    let len = ITEM_HEAD + n;
    len.max(ITEM_MIN)
        .next_power_of_two()
        .min(ITEM_HEAD + max_envelope)
        .max(len)
}

/// A device's records key. Made once; the public half goes to the relay.
pub struct RecordsKey(PrivateKey);

impl RecordsKey {
    /// A new key, from the operating system's random source.
    pub fn generate() -> RecordsKey {
        RecordsKey(fresh())
    }

    /// The records key of the device whose exported identity (which holds
    /// its private key) is `identity`: HKDF-SHA256 under its own label, so
    /// the same identity gives the same key after any restore, nothing new
    /// has to be saved, and the key gives nothing back about the identity.
    pub fn derive(identity: &[u8]) -> RecordsKey {
        let bytes = Zeroizing::new(tacenta_kdf::hkdf_sha256::<32>(
            b"tacenta records key v1",
            identity,
            b"x25519",
        ));
        RecordsKey(PrivateKey::from_bytes(*bytes))
    }

    /// A key restored from its bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> RecordsKey {
        RecordsKey(PrivateKey::from_bytes(bytes))
    }

    /// Its bytes, to save.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.to_bytes()
    }

    /// The public half.
    pub fn public(&self) -> [u8; 32] {
        *self.0.public_key().as_bytes()
    }
}

/// Whether the relay should take `key` as a records key: one canonical
/// spelling of a point of prime order, so no seal to it is weak.
pub fn acceptable(key: &[u8; 32]) -> bool {
    is_prime_order_public(&PublicKeyBytes::from_bytes(*key))
}

/// A fresh X25519 key from the operating system's random source (X25519
/// clamps the bytes on use).
fn fresh() -> PrivateKey {
    use rand::TryRngCore as _;
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut *bytes)
        .expect("the operating system's random source");
    PrivateKey::from_bytes(*bytes)
}

fn keys(shared: &[u8; 32], eph: &[u8; 32], rpub: &[u8; 32]) -> Zeroizing<[u8; 80]> {
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(eph);
    info[32..].copy_from_slice(rpub);
    Zeroizing::new(tacenta_kdf::hkdf_sha256::<80>(SALT, shared, &info))
}

fn split(k: &[u8; 80]) -> (&[u8; 32], &[u8; 32], &[u8; 16]) {
    (
        k[..32].try_into().expect("32"),
        k[32..64].try_into().expect("32"),
        k[64..].try_into().expect("16"),
    )
}

/// `item` sealed to `rpub`. `None` if `rpub` gives no contributory
/// agreement (the relay refuses such a key when it is registered).
pub fn seal_to(rpub: &[u8; 32], item: &[u8]) -> Option<Vec<u8>> {
    let eph = fresh();
    let eph_pub = *eph.public_key().as_bytes();
    let shared = Zeroizing::new(eph.agree(&PublicKeyBytes::from_bytes(*rpub))?);
    let k = keys(&shared, &eph_pub, rpub);
    let (enc, mac, iv) = split(&k);
    let mut out = Vec::with_capacity(OVERHEAD + item.len());
    out.push(VERSION);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&tacenta_boundary::aead::encrypt(enc, mac, iv, item, rpub));
    Some(out)
}

/// Open what [`seal_to`] sealed to `key`. `None` for anything else: another
/// version, another key, a changed byte, a short input.
pub fn open_from(key: &RecordsKey, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (&version, rest) = sealed.split_first()?;
    if version != VERSION {
        return None;
    }
    let (eph_pub, ct) = rest.split_first_chunk::<32>()?;
    let rpub = key.public();
    let shared = Zeroizing::new(key.0.agree(&PublicKeyBytes::from_bytes(*eph_pub))?);
    let k = keys(&shared, eph_pub, &rpub);
    let (enc, mac, iv) = split(&k);
    tacenta_boundary::aead::decrypt(enc, mac, iv, ct, &rpub)
        .ok()
        .map(Zeroizing::new)
}

/// The server's resend tag for a message from `user`'s device `device`:
/// HMAC-SHA256 under `key`, a random key the server makes at start and
/// never stores, so a tag marks a resend while it runs and nothing kept
/// lets anyone test a guessed sender against it.
pub fn dedupe_tag(key: &[u8; 32], user: &str, device: u32, envelope: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + user.len() + 4 + envelope.len());
    data.push(user.len().min(255) as u8);
    data.extend_from_slice(user.as_bytes());
    data.extend_from_slice(&device.to_be_bytes());
    data.extend_from_slice(envelope);
    tacenta_kdf::hmac_sha256(key, &data)
}

/// A fresh random key, from the operating system's random source (for
/// [`dedupe_tag`]).
pub fn random_key() -> Zeroizing<[u8; 32]> {
    use rand::TryRngCore as _;
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut *bytes)
        .expect("the operating system's random source");
    bytes
}

/// The item for a message from `user`'s device `device`, padded with zeros
/// to [`item_len`], so its size says nothing of the sender and little of the
/// message (whatever the envelope carries outside its own padding).
/// `None` if `user` does not fit the field (no account name is that long).
pub fn encode_item(
    user: &str,
    device: u32,
    envelope: &[u8],
    max_envelope: usize,
) -> Option<Vec<u8>> {
    let name = user.as_bytes();
    if name.len() > USER_FIELD {
        return None;
    }
    let total = item_len(envelope.len(), max_envelope);
    let mut out = Vec::with_capacity(total);
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.resize(1 + USER_FIELD, 0);
    out.extend_from_slice(&device.to_be_bytes());
    out.extend_from_slice(&u32::try_from(envelope.len()).ok()?.to_be_bytes());
    out.extend_from_slice(envelope);
    out.resize(total, 0);
    Some(out)
}

/// The sender and envelope in an item: `(user, device, envelope)`. `None`
/// for a malformed one (a length past the field, padding that is not zero,
/// a name that is not text, a short input).
pub fn decode_item(item: &[u8]) -> Option<(String, u32, &[u8])> {
    let (&len, rest) = item.split_first()?;
    let len = usize::from(len);
    let (field, rest) = rest.split_first_chunk::<USER_FIELD>()?;
    if len > USER_FIELD || field[len..].iter().any(|&b| b != 0) {
        return None;
    }
    let user = std::str::from_utf8(&field[..len]).ok()?.to_owned();
    let (device, rest) = rest.split_first_chunk::<4>()?;
    let (n, rest) = rest.split_first_chunk::<4>()?;
    let n = u32::from_be_bytes(*n) as usize;
    if n > rest.len() || rest[n..].iter().any(|&b| b != 0) {
        return None;
    }
    Some((user, u32::from_be_bytes(*device), &rest[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 1 << 20;

    #[test]
    fn a_derived_key_is_the_same_for_one_identity_and_differs_for_another() {
        let a = RecordsKey::derive(b"identity one");
        assert_eq!(a.public(), RecordsKey::derive(b"identity one").public());
        assert_ne!(a.public(), RecordsKey::derive(b"identity two").public());
        assert!(acceptable(&a.public()));
        let item = encode_item("acme/alice", 1, b"envelope", MAX).unwrap();
        let sealed = seal_to(&a.public(), &item).unwrap();
        assert!(open_from(&RecordsKey::derive(b"identity one"), &sealed).is_some());
    }

    /// The sizes are the format: a change here is a new version.
    #[test]
    fn the_layout_is_fixed() {
        assert_eq!((OVERHEAD, USER_FIELD, ITEM_HEAD), (81, 72, 81));
    }

    #[test]
    fn a_saved_key_opens_what_was_sealed_to_it() {
        let key = RecordsKey::generate();
        let sealed = seal_to(&key.public(), b"item").unwrap();
        let again = RecordsKey::from_bytes(*key.to_bytes());
        assert_eq!(&**open_from(&again, &sealed).unwrap(), b"item");
    }

    /// The tag marks a resend: the same message gives the same tag, and any
    /// other sender, device, envelope or server run another, with no part
    /// able to slide into the next.
    #[test]
    fn a_resend_tag_binds_every_part() {
        let key = [7; 32];
        let tag = dedupe_tag(&key, "acme/alice", 1, b"envelope");
        assert_eq!(tag, dedupe_tag(&key, "acme/alice", 1, b"envelope"));
        for other in [
            dedupe_tag(&[8; 32], "acme/alice", 1, b"envelope"),
            dedupe_tag(&key, "acme/alicf", 1, b"envelope"),
            dedupe_tag(&key, "acme/alice", 2, b"envelope"),
            dedupe_tag(&key, "acme/alice", 1, b"envelopf"),
            dedupe_tag(&key, "acme/alic", 1, b"envelope"),
        ] {
            assert_ne!(tag, other);
        }
        assert_ne!(*random_key(), *random_key());
    }

    /// The longest name and the fullest item fit; one byte more does not.
    #[test]
    fn an_item_is_bounded_exactly() {
        let name = "a".repeat(USER_FIELD);
        // No padding at all: the envelope runs to the item's end.
        let full = vec![9; ITEM_MIN - ITEM_HEAD];
        let item = encode_item(&name, 1, &full, MAX).unwrap();
        assert_eq!(item.len(), ITEM_MIN);
        assert_eq!(decode_item(&item).unwrap(), (name.clone(), 1, &full[..]));
        assert!(encode_item(&(name + "a"), 1, &full, MAX).is_none());
    }

    #[test]
    fn a_seal_opens_only_under_its_key() {
        let bob = RecordsKey::generate();
        let carol = RecordsKey::generate();
        let item = encode_item("acme/alice", 1, b"envelope bytes", MAX).unwrap();
        let sealed = seal_to(&bob.public(), &item).unwrap();
        assert_eq!(&**open_from(&bob, &sealed).unwrap(), &item[..]);
        assert!(open_from(&carol, &sealed).is_none(), "another key");
        // Every changed byte is refused, and every prefix, without a panic.
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open_from(&bob, &bad).is_none(), "byte {i}");
        }
        for n in 0..sealed.len() {
            assert!(open_from(&bob, &sealed[..n]).is_none(), "prefix {n}");
        }
        // Two seals of one item differ (a fresh key each time).
        assert_ne!(sealed, seal_to(&bob.public(), &item).unwrap());
        // The overhead is as stated.
        assert!(sealed.len() <= item.len() + OVERHEAD);
    }

    #[test]
    fn the_sender_field_is_one_size_and_has_one_encoding() {
        let short = encode_item("a/abc", 1, b"e", MAX).unwrap();
        let long = encode_item(
            &format!("{}/{}", "t".repeat(32), "u".repeat(32)),
            7,
            b"e",
            MAX,
        )
        .unwrap();
        assert_eq!(short.len(), long.len());
        assert_eq!(short.len(), ITEM_MIN);
        assert_eq!(
            decode_item(&short),
            Some(("a/abc".to_owned(), 1, &b"e"[..]))
        );
        assert_eq!(decode_item(&long).unwrap().1, 7);
        assert!(encode_item(&"x".repeat(USER_FIELD + 1), 1, b"e", MAX).is_none());
        let mut dirty = short.clone();
        dirty[1 + 10] = 1;
        assert!(decode_item(&dirty).is_none(), "nonzero padding");
        let mut past = short.clone();
        past[0] = (USER_FIELD + 1) as u8;
        assert!(decode_item(&past).is_none(), "length past the field");
        for n in 0..ITEM_HEAD {
            assert!(decode_item(&short[..n]).is_none(), "prefix {n}");
        }
        let mut tail = short.clone();
        *tail.last_mut().unwrap() = 1;
        assert!(decode_item(&tail).is_none(), "nonzero item padding");
        let mut long_len = short.clone();
        long_len[ITEM_HEAD - 4..ITEM_HEAD].copy_from_slice(&(ITEM_MIN as u32).to_be_bytes());
        assert!(
            decode_item(&long_len).is_none(),
            "envelope length past the end"
        );
    }

    #[test]
    fn items_pad_to_powers_of_two_within_the_limit() {
        let e = |n| encode_item("a/abc", 1, &vec![9; n], MAX).unwrap();
        assert_eq!(e(0).len(), 512);
        assert_eq!(e(512 - ITEM_HEAD).len(), 512);
        assert_eq!(e(512 - ITEM_HEAD + 1).len(), 1024);
        assert_eq!(e(MAX).len(), ITEM_HEAD + MAX, "the largest is not doubled");
        assert_eq!(e(MAX / 2 + 1).len(), 1 << 20, "the 1 MiB bucket");
        assert_eq!(e(MAX - 10).len(), ITEM_HEAD + MAX, "past it, the cap");
        assert_eq!(decode_item(&e(300)).unwrap().2, &vec![9; 300][..]);
    }

    #[test]
    fn weak_keys_are_not_taken() {
        assert!(acceptable(&RecordsKey::generate().public()));
        assert!(!acceptable(&[0u8; 32]), "zero");
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!acceptable(&one), "low order");
        assert!(seal_to(&[0u8; 32], b"x").is_none());
    }
}
