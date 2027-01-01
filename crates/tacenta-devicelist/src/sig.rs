//! P-256 ECDSA signatures over labelled messages.
//!
//! A signed message is a label, a `0xff` terminator, then the encoded body.
//! No label is a prefix of another and none contains `0xff`, so a signature
//! made under one label is never valid under another (the convention core
//! uses for identity-key signatures). Signatures are 64 bytes `r || s` with
//! `s` in the lower half of the order; a high-`s` signature is refused, so a
//! signature has exactly one valid encoding. Public keys are 33-byte
//! compressed points; anything else, including an invalid point, is refused.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};

/// Bytes in a signature: `r || s`.
pub const SIG_LEN: usize = 64;

/// What a signature is for. Each has its own prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    /// A device list, by the account key.
    List,
    /// A handover to a new account key, by the old account key and by the
    /// recovery key.
    Handover,
    /// A recovery to a new account key, by the recovery key alone.
    Recover,
    /// A list that changes the recovery key, by the old recovery key.
    Rotate,
    /// A new phone's binding on the server, by the recovery key, over
    /// [`provision_message`].
    Provision,
    /// A fresh challenge, by the account key, before the phone shows the
    /// secret words it kept since sign-up (increment 14b): it takes one
    /// face or finger. Checked on the phone and thrown away; nothing else
    /// takes it.
    ShowWords,
    /// A new password, over [`password_message`] (increment 15): by the
    /// account key to change it, by the account key and the recovery key
    /// to set it when it is forgotten. With a computer on the list the
    /// account key signs the next list instead, and the phone's identity
    /// key this message (tacenta-core's `password_statement`).
    Password,
    /// Deleting the account, over [`delete_message`] (decision 0177): by the
    /// account key, or by the recovery key on a phone that has lost it.
    Delete,
}

impl Label {
    fn prefix(self) -> &'static [u8] {
        match self {
            Label::List => b"tacenta:device-list:list:v1\xff",
            Label::Handover => b"tacenta:device-list:handover:v1\xff",
            Label::Recover => b"tacenta:device-list:recover:v1\xff",
            Label::Rotate => b"tacenta:device-list:rotate:v1\xff",
            Label::Provision => b"tacenta:device-list:provision:v1\xff",
            Label::ShowWords => b"tacenta:device-list:show-words:v1\xff",
            Label::Password => b"tacenta:device-list:password:v1\xff",
            Label::Delete => b"tacenta:device-list:delete:v1\xff",
        }
    }

    /// The bytes that are signed: the label's prefix, then `body`.
    pub fn message(self, body: &[u8]) -> Vec<u8> {
        let prefix = self.prefix();
        let mut m = Vec::with_capacity(prefix.len() + body.len());
        m.extend_from_slice(prefix);
        m.extend_from_slice(body);
        m
    }
}

/// What the recovery key signs, under [`Label::Provision`], to bind a new
/// phone with no password (increment 12): the recovery key's own public
/// key, the server's challenge for this connection, and the new phone's
/// identity, each length-prefixed. The key makes it good for one card (the
/// server checks it against the list the username's account holds), the
/// challenge for one connection, the identity for one device. The words
/// name the key, not the account: after a new card (increment 14) the words
/// no longer make the account id, and the new phone learns it from its list.
/// `None` if a part is longer than 255 bytes.
pub fn provision_message(
    recovery: &[u8; crate::KEY_LEN],
    challenge: &[u8],
    identity: &[u8],
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for part in [&recovery[..], challenge, identity] {
        out.push(u8::try_from(part.len()).ok()?);
        out.extend_from_slice(part);
    }
    Some(out)
}

/// What the account key (and, for a forgotten password, the recovery key)
/// signs under [`Label::Password`] to set `user`'s password (increment 15);
/// with a computer on the list the phone's identity key signs it in the
/// account key's place, under a label of its own:
/// the list's deployment and account, the user, the connection's challenge
/// from the server and SHA-256 of the challenge then the new password. The
/// challenge makes it good for one connection; the hash names the password
/// without putting it in what is signed. `None` if the user or the challenge
/// is longer than 255 bytes.
pub fn password_message(
    deployment: &[u8; crate::DEPLOYMENT_LEN],
    account: &[u8; crate::ACCOUNT_LEN],
    user: &str,
    challenge: &[u8],
    new_password: &str,
) -> Option<Vec<u8>> {
    use sha2::Digest as _;
    let mut out = Vec::new();
    out.extend_from_slice(deployment);
    out.extend_from_slice(account);
    for part in [user.as_bytes(), challenge] {
        out.push(u8::try_from(part.len()).ok()?);
        out.extend_from_slice(part);
    }
    let mut hash = sha2::Sha256::new();
    hash.update(challenge);
    hash.update(new_password.as_bytes());
    out.extend_from_slice(&hash.finalize());
    Some(out)
}

/// What the account key or the recovery key signs under [`Label::Delete`] to
/// delete `user`'s account (decision 0177): the list's deployment and
/// account, the user and the connection's challenge from the server. The
/// challenge makes it good for one connection, and the label for nothing but
/// deleting. `None` if the user or the challenge is longer than 255 bytes.
pub fn delete_message(
    deployment: &[u8; crate::DEPLOYMENT_LEN],
    account: &[u8; crate::ACCOUNT_LEN],
    user: &str,
    challenge: &[u8],
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(deployment);
    out.extend_from_slice(account);
    for part in [user.as_bytes(), challenge] {
        out.push(u8::try_from(part.len()).ok()?);
        out.extend_from_slice(part);
    }
    Some(out)
}

/// Whether `sig` is a valid low-`s` signature by the compressed public key
/// `key` over `body` under `label`.
pub fn verify(key: &[u8], label: Label, body: &[u8], sig: &[u8]) -> bool {
    if key.len() != crate::KEY_LEN || !matches!(key[0], 0x02 | 0x03) || sig.len() != SIG_LEN {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig) else {
        return false;
    };
    if sig.normalize_s() != sig {
        // A high-s signature: valid ECDSA, but not the one encoding we accept.
        return false;
    }
    vk.verify(&label.message(body), &sig).is_ok()
}

/// Whether `key` is a valid compressed P-256 public key.
pub(crate) fn valid_key(key: &[u8; crate::KEY_LEN]) -> bool {
    matches!(key[0], 0x02 | 0x03) && VerifyingKey::from_sec1_bytes(key).is_ok()
}

/// Something that holds a P-256 key and signs with it: the account key in a
/// phone's security chip, used after the owner's face or finger, or the
/// recovery key made from the secret words.
pub trait Signer {
    /// The compressed public key.
    fn public(&self) -> [u8; crate::KEY_LEN];
    /// A low-`s` signature over `body` under `label`.
    fn sign(&self, label: Label, body: &[u8]) -> Result<[u8; SIG_LEN], SignError>;
}

/// Why a [`Signer`] did not sign. They ask different things of the
/// person, so they stay apart up to the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The person cancelled the prompt, or the chip was busy. Nothing
    /// changed; asking again can work.
    Declined(String),
    /// The phone can't keep an account key the way it is now: no security
    /// chip, or no strong face or finger set up.
    DeviceNotSecureEnough(String),
    /// The faces or fingers on the phone changed since the key was made, or
    /// its screen lock was turned off: the key never signs again. Only the
    /// recovery words move the account to a new key.
    DeviceLockChanged,
    /// The chip answered with something that is not a signature. A fault,
    /// not something the person can fix.
    Malformed(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Declined(e) => write!(f, "the account key did not sign: {e}"),
            SignError::DeviceNotSecureEnough(e) => write!(f, "no account key on this phone: {e}"),
            SignError::DeviceLockChanged => {
                f.write_str("the account key ended: the phone's lock changed")
            }
            SignError::Malformed(e) => {
                write!(f, "the account key's answer is not a signature: {e}")
            }
        }
    }
}

impl std::error::Error for SignError {}

/// A signature as a phone's security chip returns it, an X9.62 DER
/// sequence, in the form lists carry: 64 bytes `r||s`, low `s`. `None` if it
/// is not DER. Whether it verifies is checked where it is used.
pub fn signature_from_der(der: &[u8]) -> Option<[u8; SIG_LEN]> {
    let sig = Signature::from_der(der).ok()?;
    let mut out = [0u8; SIG_LEN];
    out.copy_from_slice(&sig.normalize_s().to_bytes());
    Some(out)
}

/// The 33-byte compressed form of a public key.
pub(crate) fn compressed(vk: &VerifyingKey) -> [u8; crate::KEY_LEN] {
    let point = vk.to_sec1_point(true);
    let mut out = [0u8; crate::KEY_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

/// A deterministic (RFC 6979) low-`s` signature over `body` under `label`.
pub(crate) fn sign_low_s(
    key: &p256::ecdsa::SigningKey,
    label: Label,
    body: &[u8],
) -> [u8; SIG_LEN] {
    use p256::ecdsa::signature::Signer as _;
    let sig: Signature = key.sign(&label.message(body));
    let mut out = [0u8; SIG_LEN];
    out.copy_from_slice(&sig.normalize_s().to_bytes());
    out
}

/// An account key held in memory. For tests and the harness only: a shipped
/// build has no such key (decision 0162).
#[cfg(feature = "test-signer")]
pub struct SoftwareAccountKey(p256::ecdsa::SigningKey);

#[cfg(feature = "test-signer")]
impl SoftwareAccountKey {
    /// The key whose secret scalar is `scalar` (big-endian), or `None` if it
    /// is zero or not below the group order.
    pub fn from_scalar(scalar: &[u8; 32]) -> Option<Self> {
        p256::ecdsa::SigningKey::from_bytes(scalar.into())
            .ok()
            .map(Self)
    }

    /// A signature over a whole `message` (a label's message, as a chip is
    /// handed it), DER-encoded and with `s` as signing left it, high or low,
    /// as a chip returns one.
    pub fn sign_message_der(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        use p256::ecdsa::signature::Signer as _;
        let sig: Signature = self.0.sign(message);
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

#[cfg(feature = "test-signer")]
impl Signer for SoftwareAccountKey {
    fn public(&self) -> [u8; crate::KEY_LEN] {
        compressed(self.0.verifying_key())
    }

    fn sign(&self, label: Label, body: &[u8]) -> Result<[u8; SIG_LEN], SignError> {
        Ok(sign_low_s(&self.0, label, body))
    }
}

#[cfg(all(test, feature = "test-signer"))]
mod tests {
    use super::*;

    fn key() -> SoftwareAccountKey {
        SoftwareAccountKey::from_scalar(&[7u8; 32]).unwrap()
    }

    #[test]
    fn a_signature_verifies_only_under_its_label_key_and_body() {
        let k = key();
        let sig = k.sign(Label::List, b"body").unwrap();
        assert!(verify(&k.public(), Label::List, b"body", &sig));
        assert!(!verify(&k.public(), Label::Rotate, b"body", &sig));
        assert!(!verify(&k.public(), Label::List, b"bodx", &sig));
        let other = SoftwareAccountKey::from_scalar(&[8u8; 32]).unwrap();
        assert!(!verify(&other.public(), Label::List, b"body", &sig));
    }

    #[test]
    fn a_high_s_signature_is_refused() {
        let k = key();
        let sig = k.sign(Label::List, b"body").unwrap();
        let parsed = Signature::from_slice(&sig).unwrap();
        // The same signature with s replaced by n - s: still valid ECDSA.
        let (r, s) = parsed.split_scalars();
        let high = Signature::from_scalars(r, -*s).unwrap();
        assert!(
            VerifyingKey::from_sec1_bytes(&k.public())
                .unwrap()
                .verify(&Label::List.message(b"body"), &high)
                .is_ok()
        );
        assert!(!verify(&k.public(), Label::List, b"body", &high.to_bytes()));
    }

    #[test]
    fn bad_keys_and_lengths_are_refused() {
        let k = key();
        let sig = k.sign(Label::List, b"body").unwrap();
        let mut bad = k.public();
        bad[0] = 0x04;
        assert!(!verify(&bad, Label::List, b"body", &sig));
        // An x with no point on the curve: refused, not decoded.
        let off_curve = (0u8..=255)
            .map(|x| {
                let mut k = [0u8; 33];
                k[0] = 0x02;
                k[32] = x;
                k
            })
            .find(|k| !valid_key(k))
            .unwrap();
        assert!(!verify(&off_curve, Label::List, b"body", &sig));
        assert!(!verify(&k.public()[..32], Label::List, b"body", &sig));
        assert!(!verify(&k.public(), Label::List, b"body", &sig[..63]));
    }

    /// One key, one encoding: the same key uncompressed (65 bytes) or with no
    /// bytes at all is refused, though its signature holds under the
    /// compressed form.
    #[test]
    fn a_key_in_another_encoding_is_refused() {
        let k = key();
        let sig = k.sign(Label::List, b"body").unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&k.public()).unwrap();
        let uncompressed = vk.to_sec1_point(false);
        assert_eq!(uncompressed.as_bytes().len(), 65);
        assert!(!verify(uncompressed.as_bytes(), Label::List, b"body", &sig));
        assert!(!verify(&[], Label::List, b"body", &sig));
    }

    /// The password message names every part, and the password only by
    /// its hash with the challenge.
    #[test]
    fn a_password_message_binds_every_part() {
        let m = |d: u8, a: u8, u: &str, c: &[u8], p: &str| {
            password_message(&[d; 32], &[a; 16], u, c, p).unwrap()
        };
        let base = m(1, 2, "acme/alice", b"challenge", "new horse");
        assert_eq!(base.len(), 32 + 16 + 1 + 10 + 1 + 9 + 32);
        for other in [
            m(9, 2, "acme/alice", b"challenge", "new horse"),
            m(1, 9, "acme/alice", b"challenge", "new horse"),
            m(1, 2, "acme/alicf", b"challenge", "new horse"),
            m(1, 2, "acme/alice", b"challengf", "new horse"),
            m(1, 2, "acme/alice", b"challenge", "new horsf"),
        ] {
            assert_ne!(other, base);
        }
        assert!(!base.windows(9).any(|w| w == b"new horse"));
        assert!(password_message(&[0; 32], &[0; 16], &"u".repeat(256), b"c", "p").is_none());
    }

    #[test]
    fn a_delete_message_binds_every_part() {
        let m = |d: u8, a: u8, u: &str, c: &[u8]| delete_message(&[d; 32], &[a; 16], u, c).unwrap();
        let base = m(1, 2, "acme/alice", b"challenge");
        assert_eq!(base.len(), 32 + 16 + 1 + 10 + 1 + 9);
        for other in [
            m(9, 2, "acme/alice", b"challenge"),
            m(1, 9, "acme/alice", b"challenge"),
            m(1, 2, "acme/alicf", b"challenge"),
            m(1, 2, "acme/alice", b"challengf"),
            // Each part has its length, so no byte moves between them.
            m(1, 2, "acme/alicec", b"hallenge"),
        ] {
            assert_ne!(other, base);
        }
        assert!(delete_message(&[0; 32], &[0; 16], &"u".repeat(256), b"c").is_none());
        assert!(delete_message(&[0; 32], &[0; 16], "u", &[0; 256]).is_none());
    }

    /// A signature made for one purpose is good for no other, over the very
    /// same bytes.
    #[test]
    fn a_signature_for_one_purpose_passes_for_no_other() {
        let k = key();
        let body = delete_message(&[1; 32], &[2; 16], "acme/alice", b"challenge").unwrap();
        for made in ALL_LABELS {
            let sig = k.sign(made, &body).unwrap();
            for asked in ALL_LABELS {
                assert_eq!(
                    verify(&k.public(), asked, &body, &sig),
                    made == asked,
                    "{made:?} as {asked:?}"
                );
            }
        }
    }

    const ALL_LABELS: [Label; 8] = [
        Label::List,
        Label::Handover,
        Label::Recover,
        Label::Rotate,
        Label::Provision,
        Label::ShowWords,
        Label::Password,
        Label::Delete,
    ];

    #[test]
    fn no_label_prefix_is_a_prefix_of_another() {
        for a in ALL_LABELS {
            for b in ALL_LABELS {
                if a != b {
                    assert!(!b.prefix().starts_with(a.prefix()));
                }
            }
            assert_eq!(a.prefix().iter().filter(|&&x| x == 0xff).count(), 1);
            assert_eq!(*a.prefix().last().unwrap(), 0xff);
        }
    }

    /// Each part is length-prefixed, so moving bytes between the card's
    /// key, the challenge and the identity gives another message.
    #[test]
    fn a_provision_message_binds_card_challenge_and_identity() {
        let a = [2; crate::KEY_LEN];
        let m = provision_message(&a, &[1, 2], &[3; 33]).unwrap();
        assert_eq!(m[0], 33);
        assert_ne!(
            provision_message(&a, &[1], &[2, 3]),
            provision_message(&a, &[1, 2], &[3])
        );
        assert_ne!(
            provision_message(&a, &[1], &[3]),
            provision_message(&[4; crate::KEY_LEN], &[1], &[3])
        );
        assert_eq!(provision_message(&a, &[0; 256], &[3; 33]), None);
        let k = key();
        let sig = k.sign(Label::Provision, &m).unwrap();
        assert!(verify(&k.public(), Label::Provision, &m, &sig));
        assert!(!verify(&k.public(), Label::Recover, &m, &sig));
    }
}
