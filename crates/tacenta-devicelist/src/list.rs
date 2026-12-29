//! The device list and the handover and recovery that change its key, with
//! their one canonical encoding.
//!
//! Every encoding starts with a format byte (`1`), and decoding is strict:
//! exact lengths, no trailing bytes, known roles only, valid P-256 keys, a
//! username of the agreed form. So two different byte strings never decode
//! to the same value, and a signature covers exactly one meaning.
//!
//! List body:
//! `1 | deployment 32 | account 16 | user (len u8, bytes) | version u64 |
//!  issued u64 | account key 33 | recovery key 33 |
//!  devices (count u8, then role u8 and identity 33 each)`.
//! Numbers are big-endian. `issued` is the UTC minute the phone signed. A
//! device identity is the 33-byte EncodeEC form of its X25519 identity key
//! (`0x05` then 32 bytes). The list's shape (one phone, at most one
//! computer) is not part of decoding: it is a contact's check, so a contact
//! can refuse a wrongly shaped list by name.

use sha2::{Digest, Sha256};

/// Bytes in the deployment identifier (from the service document).
pub const DEPLOYMENT_LEN: usize = 32;
/// Bytes in the account identifier, made at sign-up.
pub const ACCOUNT_LEN: usize = 16;
/// Bytes in a compressed P-256 public key.
pub const KEY_LEN: usize = 33;
/// Bytes in a device identity (EncodeEC of an X25519 key).
pub const IDENT_LEN: usize = 33;
/// The most devices an encoded list may carry. A well-shaped list has two at
/// most; the bound only keeps decoding small.
pub const MAX_DEVICES: usize = 8;

const FORMAT: u8 = 1;

/// A device's role in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The phone: holds the account key, never lapses.
    Phone,
    /// The computer: linked by the phone, lapses 14 days after the list.
    Computer,
}

/// A server's deployment id, which every list on it names: the SHA-256 of
/// `tacenta:deployment:v1`, `0xff` and the server name in its service
/// document (decision 0162). Contacts compare it, so a list can name only the
/// server it was signed for.
pub fn deployment_id(server_name: &str) -> [u8; DEPLOYMENT_LEN] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"tacenta:deployment:v1\xff");
    h.update(server_name.as_bytes());
    h.finalize().into()
}

/// One listed device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Its identity key, EncodeEC form.
    pub ident: [u8; IDENT_LEN],
    /// Phone or computer.
    pub role: Role,
}

/// What the account key signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListBody {
    pub deployment: [u8; DEPLOYMENT_LEN],
    pub account: [u8; ACCOUNT_LEN],
    /// `tenant/username`, each part 3 to 32 characters.
    pub user: String,
    /// One more for every list this account key signs; counted per key.
    pub version: u64,
    /// The UTC minute the phone signed: also the computer's renewal time.
    pub issued: u64,
    pub account_key: [u8; KEY_LEN],
    pub recovery: [u8; KEY_LEN],
    pub devices: Vec<Device>,
}

/// A list and the account key's signature over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedList {
    pub body: ListBody,
    pub sig: [u8; crate::SIG_LEN],
}

/// A move to a new account key with the old phone and the words: signed by
/// the old account key and by the recovery key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverBody {
    pub deployment: [u8; DEPLOYMENT_LEN],
    pub account: [u8; ACCOUNT_LEN],
    pub user: String,
    pub old_key: [u8; KEY_LEN],
    pub new_key: [u8; KEY_LEN],
    /// SHA-256 of the new list's encoded body.
    pub new_list: [u8; 32],
}

/// A handover and its two signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handover {
    pub body: HandoverBody,
    /// By the old account key.
    pub acc_sig: [u8; crate::SIG_LEN],
    /// By the recovery key.
    pub rec_sig: [u8; crate::SIG_LEN],
}

/// A move to a new account key with the words alone: signed by the recovery
/// key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverBody {
    pub deployment: [u8; DEPLOYMENT_LEN],
    pub account: [u8; ACCOUNT_LEN],
    pub user: String,
    pub old_key: [u8; KEY_LEN],
    /// SHA-256 of the new list's encoded body.
    pub new_list: [u8; 32],
}

/// A recovery and its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recover {
    pub body: RecoverBody,
    pub sig: [u8; crate::SIG_LEN],
}

/// Why bytes did not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Too short, or bytes left over.
    Length,
    /// Not format 1.
    Format,
    /// The username is not `tenant/username` with parts of 3 to 32 characters.
    User,
    /// An account or recovery key is not a valid compressed P-256 point.
    Key,
    /// A role byte that is neither phone nor computer.
    Role,
    /// A device identity that is not EncodeEC X25519 (`0x05` first).
    Ident,
    /// More than [`MAX_DEVICES`] devices.
    TooManyDevices,
}

/// Whether `user` is `tenant/username` with each part 3 to 32 characters,
/// no `/` inside a part, and at most 255 bytes in all (its length is one
/// byte when encoded).
pub fn valid_user(user: &str) -> bool {
    if user.len() > usize::from(u8::MAX) {
        return false;
    }
    let mut parts = user.split('/');
    let (Some(t), Some(u), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let ok = |p: &str| (3..=32).contains(&p.chars().count());
    ok(t) && ok(u)
}

fn put_user(out: &mut Vec<u8>, user: &str) {
    // Validated before encoding: at most 255 bytes.
    out.push(user.len() as u8);
    out.extend_from_slice(user.as_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError::Length);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn user(&mut self) -> Result<String, DecodeError> {
        let n = self.u8()? as usize;
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| DecodeError::User)?;
        if !valid_user(s) {
            return Err(DecodeError::User);
        }
        Ok(s.to_owned())
    }
    fn key(&mut self) -> Result<[u8; KEY_LEN], DecodeError> {
        let k = self.arr()?;
        if !crate::sig::valid_key(&k) {
            return Err(DecodeError::Key);
        }
        Ok(k)
    }
    fn start(&mut self) -> Result<(), DecodeError> {
        if self.u8()? != FORMAT {
            return Err(DecodeError::Format);
        }
        Ok(())
    }
    fn end(&self) -> Result<(), DecodeError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Length)
        }
    }
}

impl ListBody {
    /// The canonical encoding, or `None` if a field cannot be encoded (a bad
    /// username or key, a bad identity, too many devices).
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !valid_user(&self.user)
            || !crate::sig::valid_key(&self.account_key)
            || !crate::sig::valid_key(&self.recovery)
            || self.devices.len() > MAX_DEVICES
            || self.devices.iter().any(|d| d.ident[0] != 0x05)
        {
            return None;
        }
        let mut out = vec![FORMAT];
        out.extend_from_slice(&self.deployment);
        out.extend_from_slice(&self.account);
        put_user(&mut out, &self.user);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.issued.to_be_bytes());
        out.extend_from_slice(&self.account_key);
        out.extend_from_slice(&self.recovery);
        out.push(self.devices.len() as u8);
        for d in &self.devices {
            out.push(match d.role {
                Role::Phone => 1,
                Role::Computer => 2,
            });
            out.extend_from_slice(&d.ident);
        }
        Some(out)
    }

    /// Decode exactly one list body.
    pub fn decode(bytes: &[u8]) -> Result<ListBody, DecodeError> {
        let mut r = Reader(bytes);
        r.start()?;
        let deployment = r.arr()?;
        let account = r.arr()?;
        let user = r.user()?;
        let version = r.u64()?;
        let issued = r.u64()?;
        let account_key = r.key()?;
        let recovery = r.key()?;
        let n = r.u8()? as usize;
        if n > MAX_DEVICES {
            return Err(DecodeError::TooManyDevices);
        }
        let mut devices = Vec::with_capacity(n);
        for _ in 0..n {
            let role = match r.u8()? {
                1 => Role::Phone,
                2 => Role::Computer,
                _ => return Err(DecodeError::Role),
            };
            let ident: [u8; IDENT_LEN] = r.arr()?;
            if ident[0] != 0x05 {
                return Err(DecodeError::Ident);
            }
            devices.push(Device { ident, role });
        }
        r.end()?;
        Ok(ListBody {
            deployment,
            account,
            user,
            version,
            issued,
            account_key,
            recovery,
            devices,
        })
    }

    /// SHA-256 of the encoding, as a handover or recovery names it.
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.encode().map(|b| Sha256::digest(b).into())
    }

    pub(crate) fn phones(&self) -> impl Iterator<Item = &[u8; IDENT_LEN]> {
        self.devices
            .iter()
            .filter(|d| d.role == Role::Phone)
            .map(|d| &d.ident)
    }

    pub(crate) fn computers(&self) -> impl Iterator<Item = &[u8; IDENT_LEN]> {
        self.devices
            .iter()
            .filter(|d| d.role == Role::Computer)
            .map(|d| &d.ident)
    }

    /// Exactly one phone and at most one computer.
    pub fn shaped(&self) -> bool {
        self.phones().count() == 1 && self.computers().count() <= 1
    }
}

impl SignedList {
    /// Whether the account key the list names signed it. Anyone can make
    /// such a list; this says only that it is internally consistent.
    pub fn self_signed(&self) -> bool {
        self.signed_by(&self.body.account_key)
    }

    /// Whether `key` signed this list under the list label.
    pub fn signed_by(&self, key: &[u8; KEY_LEN]) -> bool {
        self.body
            .encode()
            .is_some_and(|b| crate::verify(key, crate::Label::List, &b, &self.sig))
    }
}

impl HandoverBody {
    /// The canonical encoding:
    /// `1 | deployment | account | user | old key | new key | new list digest`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !valid_user(&self.user) {
            return None;
        }
        let mut out = vec![FORMAT];
        out.extend_from_slice(&self.deployment);
        out.extend_from_slice(&self.account);
        put_user(&mut out, &self.user);
        out.extend_from_slice(&self.old_key);
        out.extend_from_slice(&self.new_key);
        out.extend_from_slice(&self.new_list);
        Some(out)
    }

    /// Decode exactly one handover body.
    pub fn decode(bytes: &[u8]) -> Result<HandoverBody, DecodeError> {
        let mut r = Reader(bytes);
        r.start()?;
        let body = HandoverBody {
            deployment: r.arr()?,
            account: r.arr()?,
            user: r.user()?,
            old_key: r.key()?,
            new_key: r.key()?,
            new_list: r.arr()?,
        };
        r.end()?;
        Ok(body)
    }
}

impl RecoverBody {
    /// The canonical encoding:
    /// `1 | deployment | account | user | old key | new list digest`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !valid_user(&self.user) {
            return None;
        }
        let mut out = vec![FORMAT];
        out.extend_from_slice(&self.deployment);
        out.extend_from_slice(&self.account);
        put_user(&mut out, &self.user);
        out.extend_from_slice(&self.old_key);
        out.extend_from_slice(&self.new_list);
        Some(out)
    }

    /// Decode exactly one recovery body.
    pub fn decode(bytes: &[u8]) -> Result<RecoverBody, DecodeError> {
        let mut r = Reader(bytes);
        r.start()?;
        let body = RecoverBody {
            deployment: r.arr()?,
            account: r.arr()?,
            user: r.user()?,
            old_key: r.key()?,
            new_list: r.arr()?,
        };
        r.end()?;
        Ok(body)
    }
}

#[cfg(all(test, feature = "test-signer"))]
mod tests {
    use super::*;
    use crate::{Signer, SoftwareAccountKey};

    fn key(b: u8) -> [u8; KEY_LEN] {
        SoftwareAccountKey::from_scalar(&[b; 32]).unwrap().public()
    }

    fn ident(b: u8) -> [u8; IDENT_LEN] {
        let mut i = [b; IDENT_LEN];
        i[0] = 0x05;
        i
    }

    fn body() -> ListBody {
        ListBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sam".to_owned() + "my",
            version: 3,
            issued: 29_000_000,
            account_key: key(7),
            recovery: key(8),
            devices: vec![
                Device {
                    ident: ident(9),
                    role: Role::Phone,
                },
                Device {
                    ident: ident(10),
                    role: Role::Computer,
                },
            ],
        }
    }

    /// 32 characters a part is allowed, but not past 255 bytes in all: a
    /// name of four-byte characters would otherwise wrap its one-byte
    /// length and encode as another list.
    #[test]
    fn a_user_past_255_bytes_is_refused() {
        let mut b = body();
        b.user = format!("{}/{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(ListBody::decode(&b.encode().unwrap()).unwrap(), b);
        b.user = format!("{}/{}", "\u{1F600}".repeat(32), "\u{1F600}".repeat(32));
        assert_eq!(b.user.len(), 257);
        assert!(b.encode().is_none());
        b.user = format!(
            "{}/{}",
            "\u{1F600}".repeat(32),
            "\u{1F600}".repeat(31) + "a"
        );
        assert!(b.user.len() <= 255);
        assert_eq!(ListBody::decode(&b.encode().unwrap()).unwrap(), b);
        // Exactly 255 is the longest there is.
        b.user = format!(
            "{}/{}",
            "\u{1F600}".repeat(32),
            "\u{1F600}".repeat(31) + "\u{e9}"
        );
        assert_eq!(b.user.len(), 255);
        assert_eq!(ListBody::decode(&b.encode().unwrap()).unwrap(), b);
    }

    #[test]
    fn a_list_round_trips_and_every_byte_matters() {
        let b = body();
        let enc = b.encode().unwrap();
        assert_eq!(ListBody::decode(&enc).unwrap(), b);
        // Every single-byte change either fails to decode or decodes to a
        // different body: no two encodings share a meaning.
        for i in 0..enc.len() {
            let mut m = enc.clone();
            m[i] ^= 0x01;
            if let Ok(d) = ListBody::decode(&m) {
                assert_ne!(d, b, "byte {i}");
            }
        }
        let mut longer = enc.clone();
        longer.push(0);
        assert_eq!(ListBody::decode(&longer), Err(DecodeError::Length));
        assert_eq!(
            ListBody::decode(&enc[..enc.len() - 1]),
            Err(DecodeError::Length)
        );
    }

    #[test]
    fn bad_fields_do_not_encode_or_decode() {
        let mut b = body();
        b.user = "ab/sammy".into();
        assert!(b.encode().is_none());
        let mut b = body();
        b.user = "acme/sam/my".into();
        assert!(b.encode().is_none());
        let mut b = body();
        b.account_key[0] = 0x04;
        assert!(b.encode().is_none());
        let mut b = body();
        b.devices[0].ident[0] = 0x06;
        assert!(b.encode().is_none());

        let enc = body().encode().unwrap();
        let mut m = enc.clone();
        m[0] = 2;
        assert_eq!(ListBody::decode(&m), Err(DecodeError::Format));
        let role_at = enc.len() - 2 * (1 + IDENT_LEN);
        let mut m = enc.clone();
        m[role_at] = 3;
        assert_eq!(ListBody::decode(&m), Err(DecodeError::Role));
    }

    /// Each field alone is enough to refuse a list, and the device count is
    /// bounded both ways.
    #[test]
    fn a_bad_recovery_key_or_too_many_devices_is_refused() {
        let mut b = body();
        b.recovery[0] = 0x04;
        assert!(b.encode().is_none());

        let with = |n: usize| {
            let mut b = body();
            b.devices = vec![b.devices[0].clone(); n];
            b
        };
        let full = with(MAX_DEVICES);
        let enc = full.encode().unwrap();
        assert_eq!(ListBody::decode(&enc).unwrap(), full);
        assert!(with(MAX_DEVICES + 1).encode().is_none());
        assert!(with(MAX_DEVICES + 2).encode().is_none());
        // The same count on the wire, with the devices to go with it.
        for extra in [1, 2] {
            let mut m = enc.clone();
            let count_at = enc.len() - MAX_DEVICES * (1 + IDENT_LEN) - 1;
            assert_eq!(usize::from(m[count_at]), MAX_DEVICES);
            m[count_at] += extra;
            for _ in 0..extra {
                m.extend_from_slice(&enc[enc.len() - (1 + IDENT_LEN)..]);
            }
            assert_eq!(ListBody::decode(&m), Err(DecodeError::TooManyDevices));
        }
    }

    #[test]
    fn shape_is_one_phone_and_at_most_one_computer() {
        let mut b = body();
        assert!(b.shaped());
        b.devices.pop();
        assert!(b.shaped());
        b.devices.push(Device {
            ident: ident(11),
            role: Role::Phone,
        });
        assert!(!b.shaped());
        let mut b = body();
        b.devices.push(Device {
            ident: ident(12),
            role: Role::Computer,
        });
        assert!(!b.shaped());
        let mut b = body();
        b.devices.clear();
        assert!(!b.shaped());
    }

    #[test]
    fn a_signed_list_checks_its_signer() {
        let k = SoftwareAccountKey::from_scalar(&[7; 32]).unwrap();
        let b = body();
        let sig = k.sign(crate::Label::List, &b.encode().unwrap()).unwrap();
        let l = SignedList { body: b, sig };
        assert!(l.self_signed());
        assert!(!l.signed_by(&key(8)));
        let mut changed = l.clone();
        changed.body.version += 1;
        assert!(!changed.self_signed());
    }

    #[test]
    fn handover_and_recover_round_trip() {
        let h = HandoverBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sammy".into(),
            old_key: key(7),
            new_key: key(9),
            new_list: body().digest().unwrap(),
        };
        assert_eq!(HandoverBody::decode(&h.encode().unwrap()).unwrap(), h);
        let r = RecoverBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sammy".into(),
            old_key: key(7),
            new_list: body().digest().unwrap(),
        };
        assert_eq!(RecoverBody::decode(&r.encode().unwrap()).unwrap(), r);
    }

    #[test]
    fn the_deployment_id_is_the_labelled_hash_of_the_server_name() {
        let want = "035f55f1f5820c0bda5e6f55d6430f6e566420cb3c88257165da43a8306a5743";
        let got: String = deployment_id("tacenta.com")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, want);
        assert_ne!(deployment_id("tacenta.com"), deployment_id("tacenta.co"));
    }
}
