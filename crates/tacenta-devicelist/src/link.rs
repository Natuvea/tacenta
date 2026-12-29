//! Linking a computer to the phone by a code on its screen (decision 0162,
//! increment 9).
//!
//! The computer signs in with the username and password, which binds it to
//! the account unlisted: the server lets it talk only to its own phone,
//! only with link messages, for ten minutes. It then shows a code:
//! `TACENTA-LINK:` and, in base45, the kind of link, the server, the user,
//! its device number, a link id, a commitment `C` to a random `r_c`, and a
//! random secret `s`. The code is good for one use and five minutes.
//!
//! 1. The phone scans the code and sends [`LinkMessage::Hello`]: its
//!    account id, account key, identity and a random `r_p`, under an HMAC
//!    keyed from `s` over the transcript, which names both identities.
//! 2. The computer checks the HMAC, and only then reveals `r_c`
//!    ([`LinkMessage::Reveal`]); the phone checks it opens `C`.
//! 3. The computer shows six digits made from the transcript, `r_c` and
//!    `r_p`; the person types them on the phone. One retype is allowed for
//!    a slip; a second miss stops the link ([`LinkMessage::Stop`]).
//! 4. The phone signs the next list with the computer in it.
//! 5. The computer takes the account key only once it finds itself in its
//!    own account's list, signed by that key ([`NewDeviceLink::accept_list`]).
//!
//! What each step stops:
//! - Without `s` nobody makes a hello the computer accepts, and a hello for
//!   another device is refused by the device the code is on, because the
//!   HMAC covers both identities. So a server cannot put its own device or
//!   its own phone in the middle.
//! - Someone who saw the code but not the screen afterwards (a photo of the
//!   code, a code copied onto a fake page) cannot finish: the digits appear
//!   on the device that made the code, and `r_c` is fixed before `r_p` is
//!   seen, so the digits cannot be steered (one guess in a million, then
//!   one more).
//! - The code links only a device already signed in with the account's
//!   password: the server refuses to carry link messages for any other.
//!
//! The messages are not sealed, as with the call check: nothing in them is
//! secret from the server once `s` stays on the screen, and the order and
//! the HMAC, not secrecy, are what hold.
//!
//! Moving to a new phone (increment 12) needs more than the list: the old
//! phone's records, and the handover both phones sign. Those travel as
//! [`LinkMessage::Sealed`], encrypted by the caller under a key both sides
//! derive from `s` and the transcript with `r_c` and `r_p`
//! ([`NewDeviceLink::seal_key`], [`PhoneLink::seal_key`]). The server never
//! sees `s`, so it cannot read them or make one either side accepts. Only a
//! phone link has the key, and the old phone only once the digits matched.
//!
//! Pure, like the rest of the crate: the random values and the clock (in
//! minutes) are passed in.

use hkdf::Hkdf;
use hkdf::hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

use crate::code::{ANY_PREFIX, base45_decode, base45_encode};
use crate::list::valid_user;
use crate::{ACCOUNT_LEN, DEPLOYMENT_LEN, Device, IDENT_LEN, KEY_LEN, ListBody, Role, SignedList};

/// What every link code starts with.
pub const LINK_PREFIX: &str = "TACENTA-LINK:";

/// Bytes in each random value and in the secret.
pub const LINK_NONCE_LEN: usize = 32;

/// Bytes in a link id.
pub const LINK_ID_LEN: usize = 16;

/// Minutes a code can be used for.
pub const LINK_CODE_MINUTES: u64 = 5;

/// How long the phone waits for the new device after scanning its code: the
/// server's window for an unlisted device.
pub const LINK_WAIT_MINUTES: u64 = 10;

const VERSION: u8 = 1;
const HELLO: u8 = 1;
const REVEAL: u8 = 2;
const STOP: u8 = 3;
const SEALED: u8 = 4;

/// The most a sealed link message carries: the relay's own limit.
pub const MAX_SEALED: usize = 1 << 20;

/// Bytes in the key a phone link seals with (encryption, then MAC).
pub const SEAL_KEY_LEN: usize = 64;

/// What kind of device a code links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    /// "Add computer".
    Computer,
    /// "Move to a new phone".
    Phone,
}

impl LinkKind {
    fn byte(self) -> u8 {
        match self {
            LinkKind::Computer => 1,
            LinkKind::Phone => 2,
        }
    }

    fn from_byte(b: u8) -> Option<LinkKind> {
        match b {
            1 => Some(LinkKind::Computer),
            2 => Some(LinkKind::Phone),
            _ => None,
        }
    }
}

/// What a link code holds.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkCode {
    pub kind: LinkKind,
    pub deployment: [u8; DEPLOYMENT_LEN],
    /// `tenant/username` the new device signed in as.
    pub user: String,
    /// The new device's number under the user.
    pub device: u32,
    pub link_id: [u8; LINK_ID_LEN],
    /// `SHA-256("link-commit" || r_c)`.
    pub commitment: [u8; 32],
    secret: [u8; LINK_NONCE_LEN],
}

impl core::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkCode")
            .field("kind", &self.kind)
            .field("user", &self.user)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Drop for LinkCode {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl LinkCode {
    fn bytes(&self) -> Option<Vec<u8>> {
        if !valid_user(&self.user) {
            return None;
        }
        let mut out = vec![VERSION, self.kind.byte()];
        out.extend_from_slice(&self.deployment);
        out.push(u8::try_from(self.user.len()).ok()?);
        out.extend_from_slice(self.user.as_bytes());
        out.extend_from_slice(&self.device.to_be_bytes());
        out.extend_from_slice(&self.link_id);
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.secret);
        Some(out)
    }

    fn from_bytes(bytes: &[u8]) -> Option<LinkCode> {
        let mut r = bytes;
        if take::<1>(&mut r)? != [VERSION] {
            return None;
        }
        let kind = LinkKind::from_byte(take::<1>(&mut r)?[0])?;
        let deployment = take(&mut r)?;
        let n = usize::from(take::<1>(&mut r)?[0]);
        if r.len() < n {
            return None;
        }
        let user = core::str::from_utf8(&r[..n]).ok()?.to_owned();
        r = &r[n..];
        if !valid_user(&user) {
            return None;
        }
        let code = LinkCode {
            kind,
            deployment,
            user,
            device: u32::from_be_bytes(take(&mut r)?),
            link_id: take(&mut r)?,
            commitment: take(&mut r)?,
            secret: take(&mut r)?,
        };
        r.is_empty().then_some(code)
    }
}

/// The code in `text`, if it is a link code of `kind` for the server
/// `deployment` names and the user `user` (this phone's own): a phone links
/// only devices of its own account, on its own server.
pub fn read_link_code(
    text: &str,
    kind: LinkKind,
    deployment: &[u8; DEPLOYMENT_LEN],
    user: &str,
) -> Result<LinkCode, LinkError> {
    let Some(rest) = text.strip_prefix(LINK_PREFIX) else {
        return Err(if text.starts_with(ANY_PREFIX) {
            LinkError::WrongCodeType
        } else {
            LinkError::Malformed
        });
    };
    let code = base45_decode(rest)
        .and_then(|b| LinkCode::from_bytes(&b))
        .ok_or(LinkError::Malformed)?;
    if code.kind != kind {
        return Err(LinkError::WrongCodeType);
    }
    if code.deployment != *deployment {
        return Err(LinkError::OtherServer);
    }
    if code.user != user {
        return Err(LinkError::WrongUser(code.user.clone()));
    }
    Ok(code)
}

fn take<const N: usize>(r: &mut &[u8]) -> Option<[u8; N]> {
    if r.len() < N {
        return None;
    }
    let (head, rest) = r.split_at(N);
    *r = rest;
    head.try_into().ok()
}

/// One message of a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkMessage {
    /// Phone to new device, after the scan.
    Hello {
        link_id: [u8; LINK_ID_LEN],
        account: [u8; ACCOUNT_LEN],
        account_key: [u8; KEY_LEN],
        phone: [u8; IDENT_LEN],
        r_p: [u8; LINK_NONCE_LEN],
        mac: [u8; 32],
    },
    /// New device to phone, once the hello's HMAC holds.
    Reveal {
        link_id: [u8; LINK_ID_LEN],
        r_c: [u8; LINK_NONCE_LEN],
    },
    /// Either way: the link stopped (the digits did not match twice).
    Stop { link_id: [u8; LINK_ID_LEN] },
    /// Either way, on a phone link once it is keyed: bytes the caller
    /// sealed under the link's key. Neither side's state machine takes it.
    Sealed {
        link_id: [u8; LINK_ID_LEN],
        sealed: Vec<u8>,
    },
}

impl LinkMessage {
    /// The bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            LinkMessage::Hello {
                link_id,
                account,
                account_key,
                phone,
                r_p,
                mac,
            } => {
                out.push(HELLO);
                for part in [&link_id[..], account, account_key, phone, r_p, mac] {
                    out.extend_from_slice(part);
                }
            }
            LinkMessage::Reveal { link_id, r_c } => {
                out.push(REVEAL);
                out.extend_from_slice(link_id);
                out.extend_from_slice(r_c);
            }
            LinkMessage::Stop { link_id } => {
                out.push(STOP);
                out.extend_from_slice(link_id);
            }
            LinkMessage::Sealed { link_id, sealed } => {
                out.push(SEALED);
                out.extend_from_slice(link_id);
                out.extend_from_slice(sealed);
            }
        }
        out
    }

    /// The message in `bytes`, or `None`: exact lengths, nothing after.
    pub fn decode(bytes: &[u8]) -> Option<LinkMessage> {
        let (&kind, mut r) = bytes.split_first()?;
        let msg = match kind {
            HELLO => LinkMessage::Hello {
                link_id: take(&mut r)?,
                account: take(&mut r)?,
                account_key: take(&mut r)?,
                phone: take(&mut r)?,
                r_p: take(&mut r)?,
                mac: take(&mut r)?,
            },
            REVEAL => LinkMessage::Reveal {
                link_id: take(&mut r)?,
                r_c: take(&mut r)?,
            },
            STOP => LinkMessage::Stop {
                link_id: take(&mut r)?,
            },
            SEALED => {
                let link_id = take(&mut r)?;
                if r.is_empty() || r.len() > MAX_SEALED {
                    return None;
                }
                let sealed = r.to_vec();
                r = &[];
                LinkMessage::Sealed { link_id, sealed }
            }
            _ => return None,
        };
        r.is_empty().then_some(msg)
    }

    /// The link it belongs to.
    pub fn link_id(&self) -> &[u8; LINK_ID_LEN] {
        match self {
            LinkMessage::Hello { link_id, .. }
            | LinkMessage::Reveal { link_id, .. }
            | LinkMessage::Stop { link_id }
            | LinkMessage::Sealed { link_id, .. } => link_id,
        }
    }
}

/// What `r_c` commits to: `SHA-256("link-commit" || r_c)`.
pub fn link_commitment(r_c: &[u8; LINK_NONCE_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"link-commit");
    h.update(r_c);
    h.finalize().into()
}

/// Everything both sides agree on before the random values: the code's
/// public part, the account and both identities.
struct Transcript(Vec<u8>);

impl Transcript {
    fn new(
        code: &LinkCode,
        account: &[u8; ACCOUNT_LEN],
        account_key: &[u8; KEY_LEN],
        phone: &[u8; IDENT_LEN],
        device: &[u8; IDENT_LEN],
    ) -> Option<Transcript> {
        let mut t = b"tacenta:link:v1".to_vec();
        t.push(VERSION);
        t.push(code.kind.byte());
        t.extend_from_slice(&code.deployment);
        t.push(u8::try_from(code.user.len()).ok()?);
        t.extend_from_slice(code.user.as_bytes());
        t.extend_from_slice(&code.device.to_be_bytes());
        t.extend_from_slice(&code.link_id);
        t.extend_from_slice(&code.commitment);
        t.extend_from_slice(account);
        t.extend_from_slice(account_key);
        t.extend_from_slice(phone);
        t.extend_from_slice(device);
        Some(Transcript(t))
    }

    /// `HMAC-SHA-256(HKDF-SHA-256(s, info "tacenta:link-mac:v1"), T || r_p)`.
    fn mac(&self, secret: &[u8; LINK_NONCE_LEN], r_p: &[u8; LINK_NONCE_LEN]) -> Hmac<Sha256> {
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, secret)
            .expand(b"tacenta:link-mac:v1", &mut key)
            .expect("32 bytes is a valid HKDF-SHA-256 length");
        let mut m = <Hmac<Sha256>>::new_from_slice(&key).expect("HMAC takes any key length");
        key.zeroize();
        m.update(&self.0);
        m.update(r_p);
        m
    }

    /// The key a phone link seals with: HKDF-SHA-256 of `s`, salted with
    /// `SHA-256("link-seal" || T || r_c || r_p)`, info
    /// `"tacenta:link-seal:v1"`, 64 bytes.
    fn seal_key(
        &self,
        secret: &[u8; LINK_NONCE_LEN],
        r_c: &[u8; LINK_NONCE_LEN],
        r_p: &[u8; LINK_NONCE_LEN],
    ) -> [u8; SEAL_KEY_LEN] {
        let mut h = Sha256::new();
        h.update(b"link-seal");
        h.update(&self.0);
        h.update(r_c);
        h.update(r_p);
        let salt: [u8; 32] = h.finalize().into();
        let mut key = [0u8; SEAL_KEY_LEN];
        Hkdf::<Sha256>::new(Some(&salt), secret)
            .expand(b"tacenta:link-seal:v1", &mut key)
            .expect("64 bytes is a valid HKDF-SHA-256 length");
        key
    }

    /// The six digits: the first 8 bytes, big-endian, of
    /// `SHA-256("link-sas" || T || r_c || r_p)`, modulo 10^6.
    fn digits(&self, r_c: &[u8; LINK_NONCE_LEN], r_p: &[u8; LINK_NONCE_LEN]) -> u32 {
        let mut h = Sha256::new();
        h.update(b"link-sas");
        h.update(&self.0);
        h.update(r_c);
        h.update(r_p);
        let d: [u8; 32] = h.finalize().into();
        let mut first = [0u8; 8];
        first.copy_from_slice(&d[..8]);
        (u64::from_be_bytes(first) % 1_000_000) as u32
    }
}

/// Why a link step was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Another kind of code: a friend's code, or a code for the other kind
    /// of link.
    WrongCodeType,
    /// Not a code this app can read.
    Malformed,
    /// A code for an account on another server.
    OtherServer,
    /// A code for someone else: the user named in it.
    WrongUser(String),
    /// The code is more than five minutes old.
    Expired,
    /// The code has been used.
    Used,
    /// A hello not made with this code's secret, or for another device.
    MacMismatch,
    /// The revealed value does not open the code's commitment.
    CommitmentBroken,
    /// A message for another link, or out of order.
    OutOfOrder,
    /// The typed digits are not six digits.
    NotSixDigits,
    /// The link stopped.
    Stopped,
    /// A list that does not show this device added by this account.
    NotListed,
}

impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LinkError::WrongCodeType => f.write_str("this is a different kind of code"),
            LinkError::Malformed => f.write_str("this is not a code this app can read"),
            LinkError::OtherServer => f.write_str("this code is for someone on another server"),
            LinkError::WrongUser(user) => write!(f, "this code is for {user}"),
            LinkError::Expired => f.write_str("this code is too old; make a new one"),
            LinkError::Used => f.write_str("this code has been used; make a new one"),
            LinkError::MacMismatch | LinkError::CommitmentBroken => {
                f.write_str("something is wrong with this code")
            }
            LinkError::OutOfOrder => f.write_str("the link's messages came out of order"),
            LinkError::NotSixDigits => f.write_str("type the six numbers on your computer"),
            LinkError::Stopped => f.write_str("the link stopped; try again in a minute"),
            LinkError::NotListed => f.write_str("your phone has not added this device"),
        }
    }
}

impl std::error::Error for LinkError {}

/// The new device's side of a link.
pub struct NewDeviceLink {
    code: LinkCode,
    own: [u8; IDENT_LEN],
    r_c: [u8; LINK_NONCE_LEN],
    made: u64,
    state: DeviceState,
}

enum DeviceState {
    Waiting,
    Revealed {
        /// To tell the same hello again from another one.
        hello: Box<LinkMessage>,
        account: [u8; ACCOUNT_LEN],
        account_key: [u8; KEY_LEN],
        phone: [u8; IDENT_LEN],
        digits: u32,
        /// Only on a phone link.
        seal: Option<Box<[u8; SEAL_KEY_LEN]>>,
    },
    Stopped,
}

impl NewDeviceLink {
    /// Start a link for this device (`own` identity, number `device` under
    /// `user`, on the server `deployment` names), made at minute `now`,
    /// with fresh random `link_id`, `r_c` and `secret`. `None` if `user` is
    /// not `tenant/username`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: LinkKind,
        deployment: [u8; DEPLOYMENT_LEN],
        user: &str,
        device: u32,
        own: [u8; IDENT_LEN],
        link_id: [u8; LINK_ID_LEN],
        r_c: [u8; LINK_NONCE_LEN],
        secret: [u8; LINK_NONCE_LEN],
        now: u64,
    ) -> Option<NewDeviceLink> {
        valid_user(user).then(|| NewDeviceLink {
            code: LinkCode {
                kind,
                deployment,
                user: user.to_owned(),
                device,
                link_id,
                commitment: link_commitment(&r_c),
                secret,
            },
            own,
            r_c,
            made: now,
            state: DeviceState::Waiting,
        })
    }

    /// The code to show, while it can still be used.
    pub fn code(&self) -> Option<String> {
        matches!(self.state, DeviceState::Waiting)
            .then(|| self.code.bytes())
            .flatten()
            .map(|b| format!("{LINK_PREFIX}{}", base45_encode(&b)))
    }

    /// The link's id, for a [`LinkMessage::Sealed`].
    pub fn link_id(&self) -> [u8; LINK_ID_LEN] {
        self.code.link_id
    }

    /// Whether the code is past its five minutes at minute `now`.
    pub fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.made) >= LINK_CODE_MINUTES
    }

    /// Take the phone's message at minute `now`; a reply to send may come
    /// back. A hello that fails its HMAC changes nothing: the code stays
    /// usable for the phone it was shown to.
    pub fn receive(
        &mut self,
        msg: LinkMessage,
        now: u64,
    ) -> Result<Option<LinkMessage>, LinkError> {
        if msg.link_id() != &self.code.link_id {
            return Err(LinkError::OutOfOrder);
        }
        match (&self.state, msg) {
            (DeviceState::Stopped, _) => Err(LinkError::Stopped),
            (_, LinkMessage::Stop { .. }) => {
                self.forget();
                self.state = DeviceState::Stopped;
                Ok(None)
            }
            // The same hello again (its reveal was lost): the same reveal.
            (DeviceState::Revealed { hello, .. }, msg) if **hello == msg => {
                Ok(Some(LinkMessage::Reveal {
                    link_id: self.code.link_id,
                    r_c: self.r_c,
                }))
            }
            (DeviceState::Revealed { .. }, LinkMessage::Hello { .. }) => Err(LinkError::Used),
            (
                DeviceState::Waiting,
                ref hello @ LinkMessage::Hello {
                    account,
                    account_key,
                    phone,
                    r_p,
                    mac,
                    ..
                },
            ) => {
                if self.expired(now) {
                    return Err(LinkError::Expired);
                }
                let t = Transcript::new(&self.code, &account, &account_key, &phone, &self.own)
                    .ok_or(LinkError::Malformed)?;
                t.mac(&self.code.secret, &r_p)
                    .verify_slice(&mac)
                    .map_err(|_| LinkError::MacMismatch)?;
                let digits = t.digits(&self.r_c, &r_p);
                let seal = (self.code.kind == LinkKind::Phone)
                    .then(|| Box::new(t.seal_key(&self.code.secret, &self.r_c, &r_p)));
                self.code.secret.zeroize();
                self.state = DeviceState::Revealed {
                    hello: Box::new(hello.clone()),
                    account,
                    account_key,
                    phone,
                    digits,
                    seal,
                };
                Ok(Some(LinkMessage::Reveal {
                    link_id: self.code.link_id,
                    r_c: self.r_c,
                }))
            }
            _ => Err(LinkError::OutOfOrder),
        }
    }

    /// Why nothing more can come of this link at minute `now`, if nothing
    /// can: the phone stopped it, nobody scanned the code in its five
    /// minutes, or the ten minutes the phone then waits are over too. A stop
    /// can be lost on the way, or kept back by the server, so a new device
    /// also ends its wait by its own clock.
    pub fn ended(&self, now: u64) -> Option<LinkError> {
        let late = match self.state {
            DeviceState::Stopped => return Some(LinkError::Stopped),
            DeviceState::Waiting => self.expired(now),
            DeviceState::Revealed { .. } => {
                now.saturating_sub(self.made) > LINK_CODE_MINUTES + LINK_WAIT_MINUTES
            }
        };
        late.then_some(LinkError::Expired)
    }

    /// The account id the phone's hello named, to fetch the list by.
    pub fn account(&self) -> Option<[u8; ACCOUNT_LEN]> {
        match self.state {
            DeviceState::Revealed { account, .. } => Some(account),
            _ => None,
        }
    }

    /// On a phone link, once the old phone's hello is in: the key to seal
    /// and open [`LinkMessage::Sealed`] with.
    pub fn seal_key(&self) -> Option<[u8; SEAL_KEY_LEN]> {
        match &self.state {
            DeviceState::Revealed { seal, .. } => seal.as_deref().copied(),
            _ => None,
        }
    }

    /// The old phone's account key and identity, from its hello.
    pub fn phone(&self) -> Option<([u8; KEY_LEN], [u8; IDENT_LEN])> {
        match self.state {
            DeviceState::Revealed {
                account_key, phone, ..
            } => Some((account_key, phone)),
            _ => None,
        }
    }

    /// The six digits to show, once the phone's hello is in.
    pub fn digits(&self) -> Option<u32> {
        match self.state {
            DeviceState::Revealed { digits, .. } => Some(digits),
            _ => None,
        }
    }

    /// Whether `list`, fetched from the server for this device's account,
    /// shows the phone that linked it adding it: signed by the account key
    /// the hello named, for this server, account and user, with that phone
    /// and with this device in the role the code was for. The account key
    /// to keep comes back. Anything else is [`LinkError::NotListed`]: keep
    /// waiting, or stop.
    pub fn accept_list(&self, list: &SignedList) -> Result<[u8; KEY_LEN], LinkError> {
        let DeviceState::Revealed {
            account,
            account_key,
            phone,
            ..
        } = &self.state
        else {
            return Err(LinkError::OutOfOrder);
        };
        let b = &list.body;
        let role = match self.code.kind {
            LinkKind::Computer => Role::Computer,
            LinkKind::Phone => Role::Phone,
        };
        let ok = list.signed_by(account_key)
            && b.account_key == *account_key
            && b.deployment == self.code.deployment
            && b.account == *account
            && b.user == self.code.user
            && b.shaped()
            && b.devices
                .iter()
                .any(|d| d.ident == self.own && d.role == role)
            && (role == Role::Phone
                || b.devices
                    .iter()
                    .any(|d| d.ident == *phone && d.role == Role::Phone));
        if ok {
            Ok(*account_key)
        } else {
            Err(LinkError::NotListed)
        }
    }

    fn forget(&mut self) {
        self.code.secret.zeroize();
        self.r_c.zeroize();
        if let DeviceState::Revealed {
            seal: Some(seal), ..
        } = &mut self.state
        {
            seal.zeroize();
        }
    }
}

impl Drop for NewDeviceLink {
    fn drop(&mut self) {
        self.forget();
    }
}

/// What typing the digits on the phone came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Typed {
    /// They match: sign the next list ([`PhoneLink::next_list`]).
    Matched,
    /// They do not; one more try.
    TryAgain,
    /// They did not match twice: the link stopped. Send this message.
    Stopped(LinkMessage),
}

/// The phone's side of linking a computer.
pub struct PhoneLink {
    code: LinkCode,
    computer: [u8; IDENT_LEN],
    transcript: Transcript,
    r_p: [u8; LINK_NONCE_LEN],
    state: PhoneState,
}

enum PhoneState {
    Sent,
    Typing {
        digits: u32,
        misses: u8,
        seal: Option<Box<[u8; SEAL_KEY_LEN]>>,
    },
    /// Kept, so the same digits typed again (the list's signing failed and
    /// the person tries again) match again.
    Matched {
        digits: u32,
        seal: Option<Box<[u8; SEAL_KEY_LEN]>>,
    },
    Stopped,
}

impl PhoneLink {
    /// Start linking the computer (or, for a [`LinkKind::Phone`] code, the
    /// new phone) the scanned `code` names, whose identity the server gave
    /// as `computer`, under this phone's current list `own`, with a fresh
    /// random `r_p`. The hello to send comes back. Refused if the code is
    /// not for a device of this phone's own account on its server, or `own`
    /// does not name exactly one phone.
    pub fn start(
        code: LinkCode,
        own: &SignedList,
        computer: [u8; IDENT_LEN],
        r_p: [u8; LINK_NONCE_LEN],
    ) -> Result<(PhoneLink, LinkMessage), LinkError> {
        let b = &own.body;
        if code.deployment != b.deployment {
            return Err(LinkError::OtherServer);
        }
        if code.user != b.user {
            return Err(LinkError::WrongUser(code.user.clone()));
        }
        let mut phones = b.devices.iter().filter(|d| d.role == Role::Phone);
        let (Some(phone), None) = (phones.next(), phones.next()) else {
            return Err(LinkError::NotListed);
        };
        let phone = phone.ident;
        let t = Transcript::new(&code, &b.account, &b.account_key, &phone, &computer)
            .ok_or(LinkError::Malformed)?;
        let mac = t.mac(&code.secret, &r_p).finalize().into_bytes().into();
        let hello = LinkMessage::Hello {
            link_id: code.link_id,
            account: b.account,
            account_key: b.account_key,
            phone,
            r_p,
            mac,
        };
        Ok((
            PhoneLink {
                code,
                computer,
                transcript: t,
                r_p,
                state: PhoneState::Sent,
            },
            hello,
        ))
    }

    /// Take the computer's message.
    pub fn receive(&mut self, msg: LinkMessage) -> Result<(), LinkError> {
        if msg.link_id() != &self.code.link_id {
            return Err(LinkError::OutOfOrder);
        }
        match (&self.state, msg) {
            (PhoneState::Stopped, _) => Err(LinkError::Stopped),
            (_, LinkMessage::Stop { .. }) => {
                self.state = PhoneState::Stopped;
                Ok(())
            }
            (PhoneState::Sent, LinkMessage::Reveal { r_c, .. }) => {
                if link_commitment(&r_c) != self.code.commitment {
                    return Err(LinkError::CommitmentBroken);
                }
                let seal = (self.code.kind == LinkKind::Phone).then(|| {
                    Box::new(self.transcript.seal_key(&self.code.secret, &r_c, &self.r_p))
                });
                self.state = PhoneState::Typing {
                    digits: self.transcript.digits(&r_c, &self.r_p),
                    misses: 0,
                    seal,
                };
                Ok(())
            }
            _ => Err(LinkError::OutOfOrder),
        }
    }

    /// Whether the computer's reveal is in and the person can type.
    pub fn ready_to_type(&self) -> bool {
        matches!(
            self.state,
            PhoneState::Typing { .. } | PhoneState::Matched { .. }
        )
    }

    /// Whether the person typed the right numbers already.
    pub fn matched(&self) -> bool {
        matches!(self.state, PhoneState::Matched { .. })
    }

    /// Whether the link is over: two misses, or the other device's stop.
    pub fn stopped(&self) -> bool {
        matches!(self.state, PhoneState::Stopped)
    }

    /// The person typed `typed`. Spaces and hyphens are ignored; anything
    /// but six ASCII digits is [`LinkError::NotSixDigits`] and is not a try.
    pub fn typed(&mut self, typed: &str) -> Result<Typed, LinkError> {
        let (digits, misses, seal) = match &mut self.state {
            PhoneState::Typing {
                digits,
                misses,
                seal,
            } => (*digits, *misses, seal.take()),
            PhoneState::Matched { digits, seal } => (*digits, 1, seal.take()),
            PhoneState::Stopped => return Err(LinkError::Stopped),
            PhoneState::Sent => return Err(LinkError::OutOfOrder),
        };
        let t: String = typed.chars().filter(|c| *c != ' ' && *c != '-').collect();
        let was_matched = matches!(self.state, PhoneState::Matched { .. });
        if t.len() != 6 || !t.bytes().all(|b| b.is_ascii_digit()) {
            self.state = if was_matched {
                PhoneState::Matched { digits, seal }
            } else {
                PhoneState::Typing {
                    digits,
                    misses,
                    seal,
                }
            };
            return Err(LinkError::NotSixDigits);
        }
        if t == format!("{digits:06}") {
            self.state = PhoneState::Matched { digits, seal };
            return Ok(Typed::Matched);
        }
        if was_matched {
            self.state = PhoneState::Matched { digits, seal };
            return Ok(Typed::TryAgain);
        }
        if misses == 0 {
            self.state = PhoneState::Typing {
                digits,
                misses: 1,
                seal,
            };
            return Ok(Typed::TryAgain);
        }
        if let Some(mut seal) = seal {
            seal.zeroize();
        }
        self.state = PhoneState::Stopped;
        Ok(Typed::Stopped(LinkMessage::Stop {
            link_id: self.code.link_id,
        }))
    }

    /// The link's id, for a [`LinkMessage::Sealed`].
    pub fn link_id(&self) -> [u8; LINK_ID_LEN] {
        self.code.link_id
    }

    /// Whether this link was started from `code`, the whole of it.
    pub fn is_of(&self, code: &LinkCode) -> bool {
        self.code == *code
    }

    /// What kind of device the code links.
    pub fn kind(&self) -> LinkKind {
        self.code.kind
    }

    /// The identity of the device being linked, as the server gave it.
    pub fn linked(&self) -> [u8; IDENT_LEN] {
        self.computer
    }

    /// On a phone link, once the digits matched: the key to seal and open
    /// [`LinkMessage::Sealed`] with.
    pub fn seal_key(&self) -> Option<[u8; SEAL_KEY_LEN]> {
        match &self.state {
            PhoneState::Matched { seal, .. } => seal.as_deref().copied(),
            _ => None,
        }
    }

    /// The list to sign once the digits matched, on a computer link: `own`,
    /// one version on, issued at `issued` (the UTC minute), with this
    /// computer in place of any other. `own` is the list the phone holds
    /// now, not the one at the scan: it may have a new recovery key since.
    /// `None` on a phone link, where the new phone signs its own list.
    pub fn next_list(&self, own: &ListBody, issued: u64) -> Option<ListBody> {
        if !matches!(self.state, PhoneState::Matched { .. }) || self.code.kind != LinkKind::Computer
        {
            return None;
        }
        let mut next = own.clone();
        next.version = next.version.checked_add(1)?;
        next.issued = issued;
        next.devices.retain(|d| d.role == Role::Phone);
        next.devices.push(Device {
            ident: self.computer,
            role: Role::Computer,
        });
        (next.shaped() && next.encode().is_some()).then_some(next)
    }
}

impl Drop for PhoneLink {
    fn drop(&mut self) {
        self.r_p.zeroize();
        if let PhoneState::Typing {
            seal: Some(seal), ..
        }
        | PhoneState::Matched {
            seal: Some(seal), ..
        } = &mut self.state
        {
            seal.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Label, Signer, SoftwareAccountKey};

    const D: [u8; DEPLOYMENT_LEN] = [1; DEPLOYMENT_LEN];
    const USER: &str = "acme/sammy";
    const COMPUTER: [u8; IDENT_LEN] = ident(7);
    const OLD_COMPUTER: [u8; IDENT_LEN] = ident(8);
    const PHONE: [u8; IDENT_LEN] = ident(5);

    const fn ident(n: u8) -> [u8; IDENT_LEN] {
        let mut i = [n; IDENT_LEN];
        i[0] = 0x05;
        i
    }

    fn key(n: u8) -> SoftwareAccountKey {
        SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
    }

    fn sign(body: ListBody, n: u8) -> SignedList {
        let sig = key(n).sign(Label::List, &body.encode().unwrap()).unwrap();
        SignedList { body, sig }
    }

    fn own(computer: Option<[u8; IDENT_LEN]>) -> SignedList {
        let mut devices = vec![Device {
            ident: PHONE,
            role: Role::Phone,
        }];
        if let Some(c) = computer {
            devices.push(Device {
                ident: c,
                role: Role::Computer,
            });
        }
        sign(
            ListBody {
                deployment: D,
                account: [2; ACCOUNT_LEN],
                user: USER.into(),
                version: 3,
                issued: 100,
                account_key: key(10).public(),
                recovery: key(20).public(),
                devices,
            },
            10,
        )
    }

    fn device(kind: LinkKind, now: u64) -> NewDeviceLink {
        NewDeviceLink::new(kind, D, USER, 4, COMPUTER, [3; 16], [9; 32], [6; 32], now).unwrap()
    }

    /// The computer's code read on the phone and the hello it sends.
    fn scanned(dev: &NewDeviceLink, computer: [u8; IDENT_LEN]) -> (PhoneLink, LinkMessage) {
        let code = read_link_code(&dev.code().unwrap(), LinkKind::Computer, &D, USER).unwrap();
        assert_eq!(code.device, 4);
        PhoneLink::start(code, &own(None), computer, [11; 32]).unwrap()
    }

    /// Through to the digits; both sides' digits come back.
    fn to_digits() -> (NewDeviceLink, PhoneLink) {
        let mut dev = device(LinkKind::Computer, 1000);
        let (mut phone, hello) = scanned(&dev, COMPUTER);
        let hello = LinkMessage::decode(&hello.encode()).unwrap();
        let reveal = dev.receive(hello, 1004).unwrap().unwrap();
        assert!(dev.code().is_none(), "one use");
        phone
            .receive(LinkMessage::decode(&reveal.encode()).unwrap())
            .unwrap();
        assert!(phone.ready_to_type());
        (dev, phone)
    }

    fn shown(dev: &NewDeviceLink) -> String {
        format!("{:06}", dev.digits().unwrap())
    }

    #[test]
    fn a_link_runs_to_the_list_and_the_computer_takes_the_key_from_it() {
        let (dev, mut phone) = to_digits();
        assert_eq!(phone.typed(&shown(&dev)).unwrap(), Typed::Matched);
        // Typed again, say after the chip declined to sign: still a match.
        assert_eq!(phone.typed(&shown(&dev)).unwrap(), Typed::Matched);
        let next = phone.next_list(&own(None).body, 200).unwrap();
        assert_eq!(next.version, 4);
        assert_eq!(next.issued, 200);
        let list = sign(next, 10);
        assert_eq!(dev.accept_list(&list), Ok(key(10).public()));
    }

    #[test]
    fn the_new_computer_takes_the_place_of_the_old_one() {
        let mut dev = device(LinkKind::Computer, 0);
        let code = read_link_code(&dev.code().unwrap(), LinkKind::Computer, &D, USER).unwrap();
        let (mut phone, hello) =
            PhoneLink::start(code, &own(Some(OLD_COMPUTER)), COMPUTER, [11; 32]).unwrap();
        let reveal = dev.receive(hello, 0).unwrap().unwrap();
        phone.receive(reveal).unwrap();
        phone.typed(&shown(&dev)).unwrap();
        let next = phone.next_list(&own(Some(OLD_COMPUTER)).body, 1).unwrap();
        let computers: Vec<_> = next
            .devices
            .iter()
            .filter(|d| d.role == Role::Computer)
            .collect();
        assert_eq!(computers.len(), 1);
        assert_eq!(computers[0].ident, COMPUTER);
    }

    #[test]
    fn the_computer_ignores_a_list_that_does_not_show_its_own_phone_adding_it() {
        let (dev, mut phone) = to_digits();
        phone.typed(&shown(&dev)).unwrap();
        let good = phone.next_list(&own(None).body, 200).unwrap();
        let cases: Vec<(&str, SignedList)> = vec![
            ("another key", sign(good.clone(), 11)),
            ("names another key", {
                let mut b = good.clone();
                b.account_key = key(11).public();
                sign(b, 11)
            }),
            ("another account", {
                let mut b = good.clone();
                b.account = [9; ACCOUNT_LEN];
                sign(b, 10)
            }),
            ("another server", {
                let mut b = good.clone();
                b.deployment = [9; DEPLOYMENT_LEN];
                sign(b, 10)
            }),
            ("another user", {
                let mut b = good.clone();
                b.user = "acme/tommy".into();
                sign(b, 10)
            }),
            ("without it", sign(own(Some(OLD_COMPUTER)).body, 10)),
            ("as a phone", {
                let mut b = good.clone();
                b.devices = vec![Device {
                    ident: COMPUTER,
                    role: Role::Phone,
                }];
                sign(b, 10)
            }),
            ("another phone", {
                let mut b = good.clone();
                b.devices[0].ident = ident(6);
                sign(b, 10)
            }),
        ];
        for (why, list) in cases {
            assert_eq!(dev.accept_list(&list), Err(LinkError::NotListed), "{why}");
        }
        assert!(dev.accept_list(&sign(good, 10)).is_ok());
    }

    #[test]
    fn a_new_phone_takes_a_list_only_with_itself_as_the_phone() {
        // The phone kind's hello comes from the old phone, made here by hand
        // (the old phone's side is the handover, a later increment).
        let mut dev = device(LinkKind::Phone, 0);
        let code = read_link_code(&dev.code().unwrap(), LinkKind::Phone, &D, USER).unwrap();
        let old = own(None);
        let t = Transcript::new(
            &code,
            &[2; ACCOUNT_LEN],
            &key(10).public(),
            &PHONE,
            &COMPUTER,
        )
        .unwrap();
        let hello = LinkMessage::Hello {
            link_id: code.link_id,
            account: [2; ACCOUNT_LEN],
            account_key: key(10).public(),
            phone: PHONE,
            r_p: [11; 32],
            mac: t
                .mac(&code.secret, &[11; 32])
                .finalize()
                .into_bytes()
                .into(),
        };
        dev.receive(hello, 0).unwrap();
        let mut body = old.body.clone();
        body.version += 1;
        body.devices = vec![
            Device {
                ident: PHONE,
                role: Role::Phone,
            },
            Device {
                ident: COMPUTER,
                role: Role::Computer,
            },
        ];
        assert_eq!(
            dev.accept_list(&sign(body.clone(), 10)),
            Err(LinkError::NotListed)
        );
        body.devices = vec![Device {
            ident: COMPUTER,
            role: Role::Phone,
        }];
        assert!(dev.accept_list(&sign(body, 10)).is_ok());
    }

    #[test]
    fn a_hello_without_the_secret_or_for_another_device_is_refused_and_the_code_lives_on() {
        let mut dev = device(LinkKind::Computer, 0);
        // The server put its own device's identity in: the computer the
        // code is on refuses.
        let (_, for_another) = scanned(&dev, ident(9));
        assert_eq!(dev.receive(for_another, 0), Err(LinkError::MacMismatch));
        // Each field the HMAC covers, changed.
        let (_, hello) = scanned(&dev, COMPUTER);
        let LinkMessage::Hello {
            link_id,
            account,
            account_key,
            phone,
            r_p,
            mac,
        } = hello.clone()
        else {
            unreachable!()
        };
        let flip = |n: usize| {
            let mut bytes = hello.encode();
            bytes[n] ^= 1;
            LinkMessage::decode(&bytes).unwrap()
        };
        let offsets = [
            1 + LINK_ID_LEN,
            1 + LINK_ID_LEN + ACCOUNT_LEN,
            1 + LINK_ID_LEN + ACCOUNT_LEN + KEY_LEN,
            1 + LINK_ID_LEN + ACCOUNT_LEN + KEY_LEN + IDENT_LEN,
            1 + LINK_ID_LEN + ACCOUNT_LEN + KEY_LEN + IDENT_LEN + LINK_NONCE_LEN,
        ];
        for n in offsets {
            assert_eq!(
                dev.receive(flip(n), 0),
                Err(LinkError::MacMismatch),
                "byte {n}"
            );
        }
        let _ = (link_id, account, account_key, phone, r_p, mac);
        assert!(dev.code().is_some(), "still usable");
        assert!(dev.receive(hello, 0).is_ok());
    }

    #[test]
    fn a_code_lasts_five_minutes_and_one_use() {
        let mut dev = device(LinkKind::Computer, 1000);
        let (_, hello) = scanned(&dev, COMPUTER);
        assert!(!dev.expired(1004));
        assert_eq!(dev.receive(hello.clone(), 1005), Err(LinkError::Expired));
        let mut dev = device(LinkKind::Computer, 1000);
        let text = dev.code().unwrap();
        let (_, hello) = scanned(&dev, COMPUTER);
        let reveal = dev.receive(hello.clone(), 1004).unwrap();
        // The same hello again gets the same reveal; any other is refused.
        assert_eq!(dev.receive(hello, 1004).unwrap(), reveal);
        // A second scan of the same code, with its own r_p: a good HMAC,
        // but the code is spent.
        let code = read_link_code(&text, LinkKind::Computer, &D, USER).unwrap();
        let (_, other) = PhoneLink::start(code, &own(None), COMPUTER, [12; 32]).unwrap();
        assert_eq!(dev.receive(other, 1004), Err(LinkError::Used));
    }

    #[test]
    fn a_new_device_stops_waiting_by_its_own_clock() {
        // Not scanned: over with the code.
        let mut dev = device(LinkKind::Computer, 1000);
        assert_eq!(dev.ended(1004), None);
        assert_eq!(dev.ended(1005), Some(LinkError::Expired));
        // Scanned at the last minute: the phone may add it until 1014.
        let (_, hello) = scanned(&dev, COMPUTER);
        dev.receive(hello, 1004).unwrap();
        assert_eq!(dev.ended(1005), None);
        assert_eq!(dev.ended(1015), None);
        assert_eq!(dev.ended(1016), Some(LinkError::Expired));
        // Stopped: over at once.
        let link_id = dev.link_id();
        dev.receive(LinkMessage::Stop { link_id }, 1005).unwrap();
        assert_eq!(dev.ended(1005), Some(LinkError::Stopped));
    }

    #[test]
    fn a_reveal_that_does_not_open_the_commitment_is_refused() {
        let mut dev = device(LinkKind::Computer, 0);
        let (mut phone, hello) = scanned(&dev, COMPUTER);
        let Some(LinkMessage::Reveal { link_id, mut r_c }) = dev.receive(hello, 0).unwrap() else {
            unreachable!()
        };
        r_c[0] ^= 1;
        assert_eq!(
            phone.receive(LinkMessage::Reveal { link_id, r_c }),
            Err(LinkError::CommitmentBroken)
        );
        assert!(!phone.ready_to_type());
    }

    #[test]
    fn one_retype_then_the_link_stops_on_both_sides() {
        let (mut dev, mut phone) = to_digits();
        let right = shown(&dev);
        let wrong = format!("{:06}", (dev.digits().unwrap() + 1) % 1_000_000);
        assert_eq!(phone.typed("12345"), Err(LinkError::NotSixDigits));
        assert_eq!(phone.typed("12a456"), Err(LinkError::NotSixDigits));
        assert_eq!(phone.typed(&wrong).unwrap(), Typed::TryAgain);
        assert_eq!(
            phone
                .typed(&format!("{}-{}", &right[..3], &right[3..]))
                .unwrap(),
            Typed::Matched
        );

        let (mut dev2, mut phone2) = to_digits();
        let wrong = format!("{:06}", (dev2.digits().unwrap() + 1) % 1_000_000);
        assert_eq!(phone2.typed(&wrong).unwrap(), Typed::TryAgain);
        let Typed::Stopped(stop) = phone2.typed(&wrong).unwrap() else {
            panic!("expected a stop")
        };
        assert_eq!(phone2.typed(&shown(&dev2)), Err(LinkError::Stopped));
        assert_eq!(phone2.next_list(&own(None).body, 1), None);
        assert_eq!(dev2.receive(stop, 0), Ok(None));
        assert_eq!(dev2.digits(), None);
        assert!(dev2.code().is_none());
        // And the first pair, untouched by the second, still links.
        assert!(phone.next_list(&own(None).body, 1).is_some());
        let _ = &mut dev;
    }

    #[test]
    fn each_scanner_takes_only_its_own_kind_of_code() {
        let computer = device(LinkKind::Computer, 0).code().unwrap();
        let phone = device(LinkKind::Phone, 0).code().unwrap();
        assert_eq!(
            read_link_code(&computer, LinkKind::Phone, &D, USER).unwrap_err(),
            LinkError::WrongCodeType
        );
        assert_eq!(
            read_link_code(&phone, LinkKind::Computer, &D, USER).unwrap_err(),
            LinkError::WrongCodeType
        );
        assert_eq!(
            read_link_code("TACENTA-VERIFY:ABC", LinkKind::Computer, &D, USER).unwrap_err(),
            LinkError::WrongCodeType
        );
        assert_eq!(
            crate::read_verify_code(&computer, &D, USER).unwrap_err(),
            crate::CodeError::WrongCodeType
        );
        assert_eq!(
            read_link_code("hello", LinkKind::Computer, &D, USER).unwrap_err(),
            LinkError::Malformed
        );
        // A phone-kind code starts a phone link, which never gives a list
        // adding a computer: the new phone signs its own.
        let code = read_link_code(&phone, LinkKind::Phone, &D, USER).unwrap();
        let (link, _) = PhoneLink::start(code, &own(None), COMPUTER, [1; 32]).unwrap();
        assert_eq!(link.kind(), LinkKind::Phone);
        assert_eq!(link.next_list(&own(None).body, 5), None);
    }

    #[test]
    fn a_code_for_another_server_or_user_is_refused() {
        let code = device(LinkKind::Computer, 0).code().unwrap();
        assert_eq!(
            read_link_code(&code, LinkKind::Computer, &[2; DEPLOYMENT_LEN], USER).unwrap_err(),
            LinkError::OtherServer
        );
        assert_eq!(
            read_link_code(&code, LinkKind::Computer, &D, "acme/tommy").unwrap_err(),
            LinkError::WrongUser(USER.into())
        );
    }

    #[test]
    fn codes_and_messages_are_read_strictly() {
        let dev = device(LinkKind::Computer, 0);
        let bytes = dev.code.bytes().unwrap();
        assert!(LinkCode::from_bytes(&bytes).is_some());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(LinkCode::from_bytes(&longer).is_none());
        assert!(LinkCode::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        let mut v2 = bytes.clone();
        v2[0] = 2;
        assert!(LinkCode::from_bytes(&v2).is_none());
        let mut kind = bytes;
        kind[1] = 3;
        assert!(LinkCode::from_bytes(&kind).is_none());
        let (_, hello) = scanned(&dev, COMPUTER);
        let mut b = hello.encode();
        b.push(0);
        assert!(LinkMessage::decode(&b).is_none());
        assert!(LinkMessage::decode(&[STOP; 1]).is_none());
        assert!(LinkMessage::decode(&[9; 17]).is_none());
        let stop = LinkMessage::Stop { link_id: [3; 16] };
        assert_eq!(LinkMessage::decode(&stop.encode()), Some(stop));
    }

    /// A code comes from a camera and a message from the server: cut off
    /// anywhere, or with a length that runs past the end, it is refused.
    #[test]
    fn a_cut_code_or_message_is_refused_not_a_panic() {
        let dev = device(LinkKind::Computer, 0);
        let bytes = dev.code.bytes().unwrap();
        for n in 0..bytes.len() {
            assert!(LinkCode::from_bytes(&bytes[..n]).is_none(), "code {n}");
        }
        let mut long_name = bytes.clone();
        long_name[2 + DEPLOYMENT_LEN] = 0xff;
        assert!(LinkCode::from_bytes(&long_name).is_none());
        let (_, hello) = scanned(&dev, COMPUTER);
        let hello = hello.encode();
        for n in 0..hello.len() {
            assert!(LinkMessage::decode(&hello[..n]).is_none(), "hello {n}");
        }
        let longest = LinkMessage::Sealed {
            link_id: [3; LINK_ID_LEN],
            sealed: vec![1; MAX_SEALED],
        };
        assert_eq!(LinkMessage::decode(&longest.encode()), Some(longest));
    }

    /// A stop from the other side ends the link for good, on either side and
    /// at any point: nothing after it is taken, and no list comes of it.
    #[test]
    fn a_stop_from_the_other_side_ends_the_link() {
        let stop = LinkMessage::Stop { link_id: [3; 16] };
        let mut dev = device(LinkKind::Computer, 1000);
        let (mut phone, hello) = scanned(&dev, COMPUTER);
        let reveal = dev.receive(hello.clone(), 1000).unwrap().unwrap();
        phone.receive(stop.clone()).unwrap();
        assert_eq!(phone.receive(reveal), Err(LinkError::Stopped));
        assert_eq!(phone.receive(stop.clone()), Err(LinkError::Stopped));
        assert!(!phone.ready_to_type());
        assert_eq!(phone.typed(&shown(&dev)), Err(LinkError::Stopped));

        // After the digits matched, before the list is signed.
        let (mut dev, mut phone) = to_digits();
        phone.typed(&shown(&dev)).unwrap();
        assert!(phone.next_list(&own(None).body, 1).is_some());
        phone.receive(stop.clone()).unwrap();
        assert_eq!(phone.next_list(&own(None).body, 1), None);

        assert_eq!(dev.account(), Some([2; ACCOUNT_LEN]));
        assert_eq!(dev.ended(1005), None);
        assert_eq!(dev.receive(stop.clone(), 1005), Ok(None));
        assert_eq!(dev.ended(1005), Some(LinkError::Stopped));
        assert_eq!(dev.receive(stop, 1005), Err(LinkError::Stopped));
        assert_eq!(dev.receive(hello, 1005), Err(LinkError::Stopped));
        assert_eq!((dev.account(), dev.digits()), (None, None));
    }

    #[test]
    fn a_message_for_another_link_is_ignored() {
        let (mut dev, mut phone) = to_digits();
        let other = LinkMessage::Stop { link_id: [4; 16] };
        assert_eq!(dev.receive(other.clone(), 0), Err(LinkError::OutOfOrder));
        assert_eq!(phone.receive(other), Err(LinkError::OutOfOrder));
        assert!(dev.digits().is_some() && phone.ready_to_type());
    }

    /// Known answers from the independent reference
    /// `tests/reference/link.py` (hashlib and hmac only), for the fixture
    /// above, so a second implementation can check itself against them.
    #[test]
    fn the_constructions_match_the_reference() {
        assert_eq!(
            hex(&link_commitment(&[9; 32])),
            "9722ff9cb1bfa6d53a26b2ab7c10bbb075d05e2d276aae2f50377958b1136cec"
        );
        let dev = device(LinkKind::Computer, 0);
        let (_, hello) = scanned(&dev, COMPUTER);
        let LinkMessage::Hello { mac, .. } = hello else {
            unreachable!()
        };
        assert_eq!(
            hex(&mac),
            "43e6321b5af964f2d2d6d529a2280fc2945636b951e164ba7b0ef82f95975068"
        );
        let (dev, phone) = to_digits();
        assert_eq!(dev.digits(), Some(385_835));
        assert_eq!(phone_digits(&phone), 385_835);
    }

    fn phone_digits(p: &PhoneLink) -> u32 {
        match p.state {
            PhoneState::Typing { digits, .. } => digits,
            _ => unreachable!(),
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Increment 12: a phone link keys both sides alike, once the digits
    /// matched on the old phone; a computer link is never keyed.
    #[test]
    fn a_phone_link_gives_both_phones_one_seal_key_after_the_digits() {
        let mut dev = device(LinkKind::Phone, 1000);
        let code = read_link_code(&dev.code().unwrap(), LinkKind::Phone, &D, USER).unwrap();
        let (mut phone, hello) = PhoneLink::start(code, &own(None), COMPUTER, [11; 32]).unwrap();
        assert_eq!(phone.kind(), LinkKind::Phone);
        assert_eq!(phone.linked(), COMPUTER);
        assert_eq!((phone.link_id(), dev.link_id()), ([3; 16], [3; 16]));
        let reveal = dev.receive(hello, 1001).unwrap().unwrap();
        let new_key = dev.seal_key().expect("keyed once the hello is in");
        phone.receive(reveal).unwrap();
        assert_eq!(phone.seal_key(), None, "not before the digits");
        let wrong = (dev.digits().unwrap() + 1) % 1_000_000;
        assert_eq!(
            phone.typed(&format!("{wrong:06}")).unwrap(),
            Typed::TryAgain
        );
        assert_eq!(phone.seal_key(), None);
        assert_eq!(phone.typed("12345").unwrap_err(), LinkError::NotSixDigits);
        assert_eq!(phone.typed(&shown(&dev)).unwrap(), Typed::Matched);
        assert_eq!(phone.seal_key(), Some(new_key));
        assert_eq!(
            phone.next_list(&own(None).body, 5),
            None,
            "the new phone signs its own list"
        );
        assert_eq!(dev.phone().map(|(_, ident)| ident), Some(PHONE));
        // Another link's key differs.
        let mut other = NewDeviceLink::new(
            LinkKind::Phone,
            D,
            USER,
            4,
            COMPUTER,
            [3; 16],
            [9; 32],
            [7; 32],
            1000,
        )
        .unwrap();
        let code = read_link_code(&other.code().unwrap(), LinkKind::Phone, &D, USER).unwrap();
        let (_, hello) = PhoneLink::start(code, &own(None), COMPUTER, [11; 32]).unwrap();
        other.receive(hello, 1001).unwrap();
        assert_ne!(other.seal_key(), Some(new_key));
    }

    #[test]
    fn a_computer_link_is_never_keyed() {
        let (dev, mut phone) = to_digits();
        assert_eq!(dev.seal_key(), None);
        assert_eq!(phone.typed(&shown(&dev)).unwrap(), Typed::Matched);
        assert_eq!(phone.seal_key(), None);
    }

    #[test]
    fn a_sealed_message_reads_back_and_is_bounded() {
        let m = LinkMessage::Sealed {
            link_id: [3; LINK_ID_LEN],
            sealed: vec![1, 2, 3],
        };
        assert_eq!(LinkMessage::decode(&m.encode()), Some(m));
        let empty = LinkMessage::Sealed {
            link_id: [3; LINK_ID_LEN],
            sealed: vec![],
        };
        assert_eq!(LinkMessage::decode(&empty.encode()), None);
        let big = LinkMessage::Sealed {
            link_id: [3; LINK_ID_LEN],
            sealed: vec![0; MAX_SEALED + 1],
        };
        assert_eq!(LinkMessage::decode(&big.encode()), None);
        // Neither side's state machine takes one.
        let (mut dev, mut phone) = to_digits();
        let sealed = LinkMessage::Sealed {
            link_id: [3; LINK_ID_LEN],
            sealed: vec![1],
        };
        assert_eq!(
            phone.receive(sealed.clone()).unwrap_err(),
            LinkError::OutOfOrder
        );
        assert_eq!(
            dev.receive(sealed, 1001).unwrap_err(),
            LinkError::OutOfOrder
        );
    }
}
