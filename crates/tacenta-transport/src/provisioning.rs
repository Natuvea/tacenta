//! A TCP transport for device provisioning: a signed-in client binds its
//! device's identity into the directory under its account's messaging handle.
//!
//! Provisioning is the bridge between the account layer and the directory. It
//! needs three things no single crate owns — a valid session (accounts),
//! proof the device holds its identity key (crypto), and the directory write —
//! so the transport defines a [`Provisioner`] trait and delegates all of it to
//! an implementor (the server), staying crypto- and account-free itself.
//!
//! On connect the server issues one challenge, exactly as the directory does;
//! the client signs it with the device identity key as proof of possession. A
//! request carries the session token that authorises the handle, so a client
//! can only provision a device under its own username.
//!
//! A new phone (decision 0162, increment 12) has no password: it carries no
//! session but [`ByRecovery`], the tenant's API key, the username and the
//! recovery key's signature over the account id, the challenge and the
//! device's identity. The server finds the user as a sign-in does and checks
//! the signature against the recovery key in the user's stored device list.
//!
//! A phone its account's list names comes back with no session either
//! ([`ProvisionRequest::by_phone`]): the password guards a computer's
//! sign-in and nothing else (decision 0162, §6). It may only refresh the
//! number it is already bound as.
//!
//! What a phone asks about its whole account (decision 0177) comes this way
//! too ([`AccountRequest`]): to delete it, that a person opened the app, how
//! its web request stands, whether it is gone. The account is named by its
//! handle, with no API key: a revoked one must not keep a person from
//! deleting.

use crate::{read_frame, write_frame};
// Arc appears only in the native-only serve functions.
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

/// A request to provision a device: bind `identity` + `bundle` into the
/// directory under the handle the `session_token` authorises. `possession_sig`
/// is the identity key's signature over the connection challenge.
///
/// With `assign`, the server picks the device number (decision 0162, G1):
/// one never bound under the handle before, answered in
/// [`ProvisionOutcome::Assigned`]. `device` is then 0. On the wire it is one
/// trailing byte, which a server from before it refuses as malformed, so
/// such a server binds nothing and answers nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionRequest {
    pub session_token: String,
    pub device: u32,
    pub identity: Vec<u8>,
    pub bundle: Vec<u8>,
    pub possession_sig: Vec<u8>,
    pub assign: bool,
    /// Instead of a session: the recovery key's word for a new phone. Only
    /// with `assign` and an empty `session_token`.
    pub by_recovery: Option<ByRecovery>,
    /// Instead of a session: the user (`tenant/username`) whose list names
    /// this identity as its phone, already bound as `device`. Only without
    /// `assign` or `by_recovery`, with an empty `session_token`.
    pub by_phone: Option<String>,
    /// Instead of binding: set the password of the user whose list names
    /// this identity as its phone, bound as `device` (increment 15). Only
    /// without `assign`, `by_recovery` or `by_phone`, with an empty
    /// `session_token` and `bundle`.
    pub set_password: Option<SetPassword>,
    /// Instead of binding: something about the whole account (decision
    /// 0177), from the device bound as `device`. Alone, as `set_password`
    /// is.
    pub account: Option<AccountRequest>,
}

/// What a device asks about its account (decision 0177), named by its
/// handle, `tenant/username`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRequest {
    pub user: String,
    pub ask: AccountAsk,
}

/// What an [`AccountRequest`] asks. All but the last are for the phone the
/// account's list names, and are answered to no other device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountAsk {
    /// Delete the account, with this proof beside the phone's own.
    Delete(DeletionProof),
    /// A person opened the app: stop a request made on the web page.
    Opened,
    /// The app has shown the notice of a stopped request.
    NoticeShown,
    /// How the web request stands. For an app woken in the background: it
    /// does not count as opening the app.
    DeletionState,
    /// Whether the account is gone, by a device that was one of its own.
    IsDeleted,
}

/// What a phone gives, beside its identity key, to delete its account.
#[derive(Clone, PartialEq, Eq)]
pub enum DeletionProof {
    /// The account key's signature under the `delete` label over
    /// `tacenta_devicelist::delete_message`.
    AccountKey(Vec<u8>),
    /// The recovery key's, over the same message.
    Recovery(Vec<u8>),
    /// The account's password.
    Password(String),
}

/// Redacts the password, and the signatures with it.
impl std::fmt::Debug for DeletionProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DeletionProof::AccountKey(_) => "AccountKey(<redacted>)",
            DeletionProof::Recovery(_) => "Recovery(<redacted>)",
            DeletionProof::Password(_) => "Password(<redacted>)",
        })
    }
}

/// A phone's request to set its user's password (increment 15): `username`
/// in the tenant `api_key` selects, `new_password`, and the signatures
/// under the `password` label over
/// `tacenta_devicelist::password_message`: by the account key when there is
/// no `list`, and by the recovery key when the password is forgotten (`current` empty).
/// With `current`, it must be the password now.
///
/// With `list`, a list publication without the account's computer, the
/// password is set and then the list stored: the account key's signature is
/// the one on that list, so the person approves once, and `sig` is the
/// phone's identity key's over the same message under its own label
/// (tacenta-core's `password_statement`), which ties the password to this
/// request. An account whose list names a computer must send one.
#[derive(Clone, PartialEq, Eq)]
pub struct SetPassword {
    pub api_key: String,
    pub username: String,
    pub new_password: String,
    pub current: Option<String>,
    pub sig: Vec<u8>,
    pub card_sig: Option<Vec<u8>>,
    pub list: Option<Vec<u8>>,
}

/// Redacts the API key and both passwords.
impl std::fmt::Debug for SetPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetPassword")
            .field("api_key", &"<redacted>")
            .field("username", &self.username)
            .field("by_card", &self.card_sig.is_some())
            .field("with_list", &self.list.is_some())
            .finish_non_exhaustive()
    }
}

/// A new phone's authority to be bound under `username` in the tenant
/// `api_key` selects: `sig`, the recovery key's signature under the
/// `provision` label over its own public key, the connection's challenge and
/// the device's identity in its 33-byte list form
/// (`tacenta_devicelist::provision_message`).
#[derive(Clone, PartialEq, Eq)]
pub struct ByRecovery {
    pub api_key: String,
    pub username: String,
    pub sig: Vec<u8>,
}

/// Redacts the API key.
impl std::fmt::Debug for ByRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByRecovery")
            .field("api_key", &"<redacted>")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// The outcome of a provisioning attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvisionOutcome {
    /// The device was bound; carries the directory handle it was bound under.
    Provisioned { handle: String },
    /// The device was bound under a number the server chose, never used
    /// under the handle before (decision 0162, G1). Only for an `assign`
    /// request.
    Assigned { handle: String, device: u32 },
    /// The session token was unknown (or expired).
    BadSession,
    /// The signature did not prove possession of the identity key.
    PossessionFailed,
    /// Trust on first use refused it: the handle is already bound to a
    /// different identity key.
    Rejected,
    /// The server could not process the request (a backend failure). Transient;
    /// nothing was bound. A password sent with a list may be set without the
    /// list being stored.
    ServerError,
    /// The password was set, and every session the user held ended
    /// (increment 15).
    PasswordSet,
    /// The current password was wrong; nothing changed.
    WrongPassword,
    /// Too many wrong passwords: the sign-in throttle; nothing changed.
    RateLimited,
    /// The new password is too weak, as at sign-up; nothing changed.
    WeakPassword,
    /// The account is deleted (decision 0177). To
    /// [`AccountAsk::IsDeleted`], the device's key was one of its own.
    Deleted,
    /// That the app was opened is stored. `stopped`: a web request was
    /// stopped, by this or before, and the app has yet to show the notice.
    AccountNotice { stopped: bool },
    /// That the notice was shown is stored.
    NoticeShown,
    /// How the account's web request stands.
    DeletionState(DeletionState),
}

/// Where a web request to delete the account stands (decision 0177).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletionState {
    /// There is none.
    None,
    /// It is waiting, and the account is deleted on `due`, a day since the
    /// Unix epoch.
    Waiting { due: u64 },
    /// It was stopped, and the app has yet to show the notice.
    Stopped,
}

/// Provides the two things the transport cannot: a fresh challenge, and the
/// account-authenticated, possession-verified directory write. The server
/// implements this (it alone holds the accounts store, the crypto, and the
/// directory); the transport calls it.
pub trait Provisioner: Send + Sync + 'static {
    /// A fresh, unpredictable challenge for one connection.
    fn challenge(&self) -> Vec<u8>;

    /// Validate the session, verify `request.possession_sig` over `challenge`,
    /// and bind the device into the directory under the session's handle. Async
    /// because a database-backed account store is async; the returned future is
    /// `Send` so a connection can be served on a spawned task.
    fn provision(
        &self,
        request: &ProvisionRequest,
        challenge: &[u8],
    ) -> impl std::future::Future<Output = ProvisionOutcome> + Send;
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn take_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (head, rest) = bytes.split_at_checked(4)?;
    Some((u32::from_be_bytes(head.try_into().ok()?), rest))
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, u32::try_from(bytes.len()).expect("field fits u32"));
    out.extend_from_slice(bytes);
}

fn take_bytes(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = take_u32(bytes)?;
    rest.split_at_checked(len as usize)
}

fn take_str(bytes: &[u8]) -> Option<(String, &[u8])> {
    let (b, rest) = take_bytes(bytes)?;
    Some((String::from_utf8(b.to_vec()).ok()?, rest))
}

/// Encode a provisioning request.
pub fn encode_provision_request(request: &ProvisionRequest) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, request.session_token.as_bytes());
    put_u32(&mut out, request.device);
    put_bytes(&mut out, &request.identity);
    put_bytes(&mut out, &request.bundle);
    put_bytes(&mut out, &request.possession_sig);
    if let Some(account) = &request.account {
        put_account_request(&mut out, account);
        return out;
    }
    match (&request.by_recovery, &request.by_phone, request.assign) {
        (Some(r), _, _) => {
            out.push(2);
            put_bytes(&mut out, r.api_key.as_bytes());
            put_bytes(&mut out, r.username.as_bytes());
            put_bytes(&mut out, &r.sig);
        }
        (None, Some(user), _) => {
            out.push(3);
            put_bytes(&mut out, user.as_bytes());
        }
        (None, None, true) => out.push(1),
        (None, None, false) => {
            if let Some(p) = &request.set_password {
                out.push(4);
                put_bytes(&mut out, p.api_key.as_bytes());
                put_bytes(&mut out, p.username.as_bytes());
                put_bytes(&mut out, p.new_password.as_bytes());
                put_bytes(&mut out, &p.sig);
                match &p.current {
                    Some(current) => {
                        out.push(1);
                        put_bytes(&mut out, current.as_bytes());
                    }
                    None => {
                        out.push(2);
                        put_bytes(&mut out, p.card_sig.as_deref().unwrap_or_default());
                    }
                }
                if let Some(list) = &p.list {
                    put_bytes(&mut out, list);
                }
            }
        }
    }
    out
}

/// The trailing part of a request about the account: its kind, the handle
/// and, to delete it, the proof's own kind and the proof.
fn put_account_request(out: &mut Vec<u8>, request: &AccountRequest) {
    out.push(match request.ask {
        AccountAsk::Delete(_) => 5,
        AccountAsk::Opened => 6,
        AccountAsk::NoticeShown => 7,
        AccountAsk::DeletionState => 8,
        AccountAsk::IsDeleted => 9,
    });
    put_bytes(out, request.user.as_bytes());
    if let AccountAsk::Delete(proof) = &request.ask {
        let (kind, proof) = match proof {
            DeletionProof::AccountKey(sig) => (1, sig.as_slice()),
            DeletionProof::Recovery(sig) => (2, sig.as_slice()),
            DeletionProof::Password(password) => (3, password.as_bytes()),
        };
        out.push(kind);
        put_bytes(out, proof);
    }
}

/// Reads what [`put_account_request`] writes, and nothing after it.
fn take_account_request(kind: u8, bytes: &[u8]) -> Option<AccountRequest> {
    let (user, rest) = take_str(bytes)?;
    let (ask, rest) = match kind {
        5 => {
            let (&proof, rest) = rest.split_first()?;
            let (value, rest) = take_bytes(rest)?;
            let proof = match proof {
                1 => DeletionProof::AccountKey(value.to_vec()),
                2 => DeletionProof::Recovery(value.to_vec()),
                3 => DeletionProof::Password(String::from_utf8(value.to_vec()).ok()?),
                _ => return None,
            };
            (AccountAsk::Delete(proof), rest)
        }
        6 => (AccountAsk::Opened, rest),
        7 => (AccountAsk::NoticeShown, rest),
        8 => (AccountAsk::DeletionState, rest),
        9 => (AccountAsk::IsDeleted, rest),
        _ => return None,
    };
    rest.is_empty().then_some(AccountRequest { user, ask })
}

/// Decode a provisioning request; `None` on any malformation.
pub fn decode_provision_request(bytes: &[u8]) -> Option<ProvisionRequest> {
    let (session_token, rest) = take_str(bytes)?;
    let (device, rest) = take_u32(rest)?;
    let (identity, rest) = take_bytes(rest)?;
    let (bundle, rest) = take_bytes(rest)?;
    let (possession_sig, rest) = take_bytes(rest)?;
    let mut set_password = None;
    let mut account = None;
    let (assign, by_recovery, by_phone) = match rest {
        [] => (false, None, None),
        [1] if device == 0 => (true, None, None),
        [4, more @ ..] if device != 0 && session_token.is_empty() && bundle.is_empty() => {
            let (api_key, more) = take_str(more)?;
            let (username, more) = take_str(more)?;
            let (new_password, more) = take_str(more)?;
            let (sig, more) = take_bytes(more)?;
            let (current, card_sig, more) = match more {
                [1, more @ ..] => {
                    let (current, more) = take_str(more)?;
                    (Some(current), None, more)
                }
                [2, more @ ..] => {
                    let (sig, more) = take_bytes(more)?;
                    (None, Some(sig.to_vec()), more)
                }
                _ => return None,
            };
            let list = match more {
                [] => None,
                more => {
                    let (list, more) = take_bytes(more)?;
                    if list.is_empty() || !more.is_empty() {
                        return None;
                    }
                    Some(list.to_vec())
                }
            };
            set_password = Some(SetPassword {
                api_key,
                username,
                new_password,
                current,
                sig: sig.to_vec(),
                card_sig,
                list,
            });
            (false, None, None)
        }
        [3, more @ ..] if device != 0 && session_token.is_empty() => {
            let (user, more) = take_str(more)?;
            if !more.is_empty() {
                return None;
            }
            (false, None, Some(user))
        }
        [kind @ 5..=9, more @ ..]
            if device != 0 && session_token.is_empty() && bundle.is_empty() =>
        {
            account = Some(take_account_request(*kind, more)?);
            (false, None, None)
        }
        [2, more @ ..] if device == 0 && session_token.is_empty() => {
            let (api_key, more) = take_str(more)?;
            let (username, more) = take_str(more)?;
            let (sig, more) = take_bytes(more)?;
            if !more.is_empty() {
                return None;
            }
            (
                true,
                Some(ByRecovery {
                    api_key,
                    username,
                    sig: sig.to_vec(),
                }),
                None,
            )
        }
        _ => return None,
    };
    Some(ProvisionRequest {
        session_token,
        device,
        identity: identity.to_vec(),
        bundle: bundle.to_vec(),
        possession_sig: possession_sig.to_vec(),
        assign,
        by_recovery,
        by_phone,
        set_password,
        account,
    })
}

/// Encode a provisioning outcome. Tags: 1 = Provisioned, 2 = BadSession,
/// 3 = PossessionFailed, 4 = Rejected, 5 = ServerError, 6 = Assigned,
/// 7 = PasswordSet, 8 = WrongPassword, 9 = RateLimited, 10 = WeakPassword,
/// 11 = Deleted, 12 = AccountNotice (then 0 or 1), 13 = NoticeShown,
/// 14 = DeletionState (then 0 = none, 1 = waiting and the day it is due as
/// eight bytes, 2 = stopped).
pub fn encode_provision_outcome(outcome: &ProvisionOutcome) -> Vec<u8> {
    let mut out = Vec::new();
    match outcome {
        ProvisionOutcome::Provisioned { handle } => {
            out.push(1);
            put_bytes(&mut out, handle.as_bytes());
        }
        ProvisionOutcome::BadSession => out.push(2),
        ProvisionOutcome::PossessionFailed => out.push(3),
        ProvisionOutcome::Rejected => out.push(4),
        ProvisionOutcome::ServerError => out.push(5),
        ProvisionOutcome::Assigned { handle, device } => {
            out.push(6);
            put_bytes(&mut out, handle.as_bytes());
            put_u32(&mut out, *device);
        }
        ProvisionOutcome::PasswordSet => out.push(7),
        ProvisionOutcome::WrongPassword => out.push(8),
        ProvisionOutcome::RateLimited => out.push(9),
        ProvisionOutcome::WeakPassword => out.push(10),
        ProvisionOutcome::Deleted => out.push(11),
        ProvisionOutcome::AccountNotice { stopped } => {
            out.push(12);
            out.push(u8::from(*stopped));
        }
        ProvisionOutcome::NoticeShown => out.push(13),
        ProvisionOutcome::DeletionState(state) => {
            out.push(14);
            match state {
                DeletionState::None => out.push(0),
                DeletionState::Waiting { due } => {
                    out.push(1);
                    out.extend_from_slice(&due.to_be_bytes());
                }
                DeletionState::Stopped => out.push(2),
            }
        }
    }
    out
}

/// Decode a provisioning outcome; `None` on any malformation.
pub fn decode_provision_outcome(bytes: &[u8]) -> Option<ProvisionOutcome> {
    let (tag, rest) = bytes.split_first()?;
    match tag {
        1 => {
            let (handle, rest) = take_str(rest)?;
            rest.is_empty()
                .then_some(ProvisionOutcome::Provisioned { handle })
        }
        2 => rest.is_empty().then_some(ProvisionOutcome::BadSession),
        3 => rest
            .is_empty()
            .then_some(ProvisionOutcome::PossessionFailed),
        4 => rest.is_empty().then_some(ProvisionOutcome::Rejected),
        5 => rest.is_empty().then_some(ProvisionOutcome::ServerError),
        6 => {
            let (handle, rest) = take_str(rest)?;
            let (device, rest) = take_u32(rest)?;
            (rest.is_empty() && device != 0)
                .then_some(ProvisionOutcome::Assigned { handle, device })
        }
        7 => rest.is_empty().then_some(ProvisionOutcome::PasswordSet),
        8 => rest.is_empty().then_some(ProvisionOutcome::WrongPassword),
        9 => rest.is_empty().then_some(ProvisionOutcome::RateLimited),
        10 => rest.is_empty().then_some(ProvisionOutcome::WeakPassword),
        11 => rest.is_empty().then_some(ProvisionOutcome::Deleted),
        12 => match rest {
            [stopped @ 0..=1] => Some(ProvisionOutcome::AccountNotice {
                stopped: *stopped == 1,
            }),
            _ => None,
        },
        13 => rest.is_empty().then_some(ProvisionOutcome::NoticeShown),
        14 => Some(ProvisionOutcome::DeletionState(match rest {
            [0] => DeletionState::None,
            [1, due @ ..] => DeletionState::Waiting {
                due: u64::from_be_bytes(due.try_into().ok()?),
            },
            [2] => DeletionState::Stopped,
            _ => return None,
        })),
        _ => None,
    }
}

/// Serve one provisioning connection: issue a challenge, then answer requests
/// until the client disconnects.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_provision_connection<S, P>(
    mut stream: S,
    provisioner: Arc<P>,
    idle: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: Provisioner,
{
    let challenge = provisioner.challenge();
    crate::write_frame_within(&mut stream, &challenge, idle).await?;
    loop {
        // A client that connects and falls silent is closed.
        let Some(frame) = crate::read_frame_within(&mut stream, idle).await? else {
            return Ok(());
        };
        let Some(request) = decode_provision_request(&frame) else {
            return Ok(());
        };
        let outcome = provisioner.provision(&request, &challenge).await;
        crate::write_frame_within(&mut stream, &encode_provision_outcome(&outcome), idle).await?;
    }
}

/// Accept provisioning connections forever, serving each against the shared
/// provisioner. Returns only on a fatal accept error.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_provisioning<P: Provisioner>(
    listener: TcpListener,
    provisioner: Arc<P>,
) -> std::io::Result<()> {
    serve_provisioning_with_limits(listener, provisioner, crate::ServeLimits::default()).await
}

/// [`serve_provisioning`] under explicit [`ServeLimits`](crate::ServeLimits).
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_provisioning_with_limits<P: Provisioner>(
    listener: TcpListener,
    provisioner: Arc<P>,
    limits: crate::ServeLimits,
) -> std::io::Result<()> {
    crate::accept_loop(listener, limits, move |stream, _peer| {
        let provisioner = provisioner.clone();
        async move {
            let _ = serve_provision_connection(stream, provisioner, limits.idle).await;
        }
    })
    .await
}

/// Like [`serve_provisioning`], but each connection is wrapped in TLS first.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_provisioning_tls<P: Provisioner>(
    listener: TcpListener,
    provisioner: Arc<P>,
    tls: crate::ServerTls,
) -> std::io::Result<()> {
    serve_provisioning_tls_with_limits(listener, provisioner, tls, crate::ServeLimits::default())
        .await
}

/// [`serve_provisioning_tls`] under explicit [`ServeLimits`](crate::ServeLimits).
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_provisioning_tls_with_limits<P: Provisioner>(
    listener: TcpListener,
    provisioner: Arc<P>,
    tls: crate::ServerTls,
    limits: crate::ServeLimits,
) -> std::io::Result<()> {
    crate::accept_loop(listener, limits, move |tcp, _peer| {
        let provisioner = provisioner.clone();
        let tls = tls.clone();
        async move {
            if let Some(stream) = tls.accept(tcp, limits.handshake).await {
                let _ = serve_provision_connection(stream, provisioner, limits.idle).await;
            }
        }
    })
    .await
}

/// A client connection to a provisioning server. The connection's challenge
/// (issued once, on connect) is what the device identity key signs.
pub struct ProvisionConnection {
    read: Box<dyn AsyncRead + Unpin + Send + Sync>,
    write: Box<dyn AsyncWrite + Unpin + Send + Sync>,
    challenge: Vec<u8>,
}

impl ProvisionConnection {
    /// Connect over TCP and receive the connection challenge.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(addr: impl ToSocketAddrs) -> std::io::Result<ProvisionConnection> {
        let stream = TcpStream::connect(addr).await?;
        ProvisionConnection::establish(stream).await
    }

    /// Connect over TLS to a server presenting `server_name`, then receive the
    /// connection challenge.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls: &crate::ClientTls,
    ) -> std::io::Result<ProvisionConnection> {
        let tcp = TcpStream::connect(addr).await?;
        let stream = tls.wrap(server_name, tcp).await?;
        ProvisionConnection::establish(stream).await
    }

    /// Receive the connection challenge over an already-connected `stream`.
    pub async fn establish<S>(mut stream: S) -> std::io::Result<ProvisionConnection>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let challenge = read_frame(&mut stream).await?.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no challenge")
        })?;
        let (read, write) = tokio::io::split(stream);
        Ok(ProvisionConnection {
            read: Box::new(read),
            write: Box::new(write),
            challenge,
        })
    }

    /// Provision `device` under the account the `session_token` authorises.
    /// `sign` signs the connection challenge with the device identity's
    /// private key (the caller owns the identity key and the signing crypto).
    pub async fn provision(
        &mut self,
        session_token: &str,
        device: u32,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let possession_sig = sign(&self.challenge);
        // Device 0 asks the server to assign one (decision 0162, G1).
        let request = ProvisionRequest {
            session_token: session_token.to_owned(),
            device,
            identity,
            bundle,
            possession_sig,
            assign: device == 0,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: None,
        };
        self.send(&request).await
    }

    /// Bind again, with no session, a phone the list of `user` names,
    /// already bound as `device` (a kept state signing in again).
    pub async fn provision_phone(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let request = ProvisionRequest {
            session_token: String::new(),
            device,
            identity,
            bundle,
            possession_sig: sign(&self.challenge),
            assign: false,
            by_recovery: None,
            by_phone: Some(user.to_owned()),
            set_password: None,
            account: None,
        };
        self.send(&request).await
    }

    /// Provision a new phone with no password (increment 12) as
    /// `username` in the tenant `api_key` selects: the server picks its
    /// number. `sign` makes the identity key's proof of possession over the
    /// challenge; `sign_recovery` the recovery key's signature, given the
    /// challenge.
    pub async fn provision_by_recovery(
        &mut self,
        api_key: &str,
        username: &str,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        sign_recovery: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let request = ProvisionRequest {
            session_token: String::new(),
            device: 0,
            identity,
            bundle,
            possession_sig: sign(&self.challenge),
            assign: true,
            by_recovery: Some(ByRecovery {
                api_key: api_key.to_owned(),
                username: username.to_owned(),
                sig: sign_recovery(&self.challenge),
            }),
            by_phone: None,
            set_password: None,
            account: None,
        };
        self.send(&request).await
    }

    /// The connection's challenge, for signatures made before a request.
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Set the password of `username` in the tenant `api_key` selects, from
    /// the phone its list names, bound as `device` (increment 15), with the
    /// signatures made over [`challenge`](Self::challenge): the identity
    /// key's proof of possession, the account key's and, for a forgotten
    /// password (`current` is `None`), the recovery key's. With `list`, the
    /// account key's signature is on it and `sig` is the identity key's
    /// ([`SetPassword`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn set_password(
        &mut self,
        api_key: &str,
        username: &str,
        device: u32,
        identity: Vec<u8>,
        new_password: &str,
        current: Option<&str>,
        possession_sig: Vec<u8>,
        sig: Vec<u8>,
        card_sig: Option<Vec<u8>>,
        list: Option<Vec<u8>>,
    ) -> std::io::Result<ProvisionOutcome> {
        let request = ProvisionRequest {
            session_token: String::new(),
            device,
            identity,
            bundle: Vec::new(),
            possession_sig,
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: Some(SetPassword {
                api_key: api_key.to_owned(),
                username: username.to_owned(),
                new_password: new_password.to_owned(),
                current: current.map(str::to_owned),
                sig,
                card_sig: if current.is_some() { None } else { card_sig },
                list,
            }),
            account: None,
        };
        self.send(&request).await
    }

    /// Delete the account `user` (`tenant/username`) from the phone its list
    /// names, bound as `device` (decision 0177). `possession_sig` is the
    /// identity key's signature over [`challenge`](Self::challenge), and
    /// `proof` what [`DeletionProof`] says. Every refusal but `RateLimited`
    /// and `ServerError` is `BadSession`. After `ServerError`, or no answer,
    /// the account may be gone: ask [`is_deleted`](Self::is_deleted).
    pub async fn delete_account(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
        proof: DeletionProof,
    ) -> std::io::Result<ProvisionOutcome> {
        let ask = AccountAsk::Delete(proof);
        self.ask(user, device, identity, possession_sig, ask).await
    }

    /// Say that a person opened the app on the phone of `user`
    /// (`AccountNotice`). Only that answer means that it is stored; without
    /// it, say it again.
    pub async fn opened(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let ask = AccountAsk::Opened;
        self.ask(user, device, identity, possession_sig, ask).await
    }

    /// Say that the app has shown the notice of a stopped web request
    /// (`NoticeShown`).
    pub async fn notice_shown(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let ask = AccountAsk::NoticeShown;
        self.ask(user, device, identity, possession_sig, ask).await
    }

    /// Ask how the web request to delete `user` stands
    /// (`DeletionState`), without counting as opening the app.
    pub async fn deletion_state(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let ask = AccountAsk::DeletionState;
        self.ask(user, device, identity, possession_sig, ask).await
    }

    /// Ask whether the account `user` is deleted: `Deleted` for a device
    /// that was one of its own, and `BadSession`, as for a name nobody has,
    /// for any other and for an account that is there.
    pub async fn is_deleted(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
    ) -> std::io::Result<ProvisionOutcome> {
        let ask = AccountAsk::IsDeleted;
        self.ask(user, device, identity, possession_sig, ask).await
    }

    async fn ask(
        &mut self,
        user: &str,
        device: u32,
        identity: Vec<u8>,
        possession_sig: Vec<u8>,
        ask: AccountAsk,
    ) -> std::io::Result<ProvisionOutcome> {
        let request = ProvisionRequest {
            session_token: String::new(),
            device,
            identity,
            bundle: Vec::new(),
            possession_sig,
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: Some(AccountRequest {
                user: user.to_owned(),
                ask,
            }),
        };
        self.send(&request).await
    }

    async fn send(&mut self, request: &ProvisionRequest) -> std::io::Result<ProvisionOutcome> {
        write_frame(&mut self.write, &encode_provision_request(request)).await?;
        let frame = read_frame(&mut self.read)
            .await?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no response"))?;
        decode_provision_outcome(&frame).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed response")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips() {
        let request = ProvisionRequest {
            session_token: "ses_abc".into(),
            device: 3,
            identity: vec![1, 2, 3],
            bundle: vec![4, 5],
            possession_sig: vec![6, 7, 8, 9],
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: None,
        };
        assert_eq!(
            decode_provision_request(&encode_provision_request(&request)),
            Some(request.clone()),
        );
        let assign = ProvisionRequest {
            device: 0,
            assign: true,
            ..request.clone()
        };
        let bytes = encode_provision_request(&assign);
        assert_eq!(bytes.last(), Some(&1));
        assert_eq!(decode_provision_request(&bytes), Some(assign));
    }

    /// The assign byte is the only thing that may follow, and only with
    /// device 0; anything else is malformed, as a server from before G1
    /// finds the byte itself.
    #[test]
    fn an_assign_request_is_exactly_one_byte_more_with_device_zero() {
        let plain = ProvisionRequest {
            session_token: "ses_abc".into(),
            device: 0,
            identity: vec![1],
            bundle: vec![2],
            possession_sig: vec![3],
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: None,
        };
        let mut bytes = encode_provision_request(&plain);
        for tail in [&[2u8][..], &[1, 1], &[0]] {
            let mut b = bytes.clone();
            b.extend_from_slice(tail);
            assert_eq!(decode_provision_request(&b), None, "{tail:?}");
        }
        let numbered = ProvisionRequest { device: 3, ..plain };
        bytes = encode_provision_request(&numbered);
        bytes.push(1);
        assert_eq!(
            decode_provision_request(&bytes),
            None,
            "a number and assign"
        );
    }

    /// A recovery request has no session, asks for a number, and carries
    /// the user and the signature; any other mix is malformed.
    #[test]
    fn a_recovery_request_round_trips_only_without_a_session_and_number() {
        let r = ProvisionRequest {
            session_token: String::new(),
            device: 0,
            identity: vec![1],
            bundle: vec![2],
            possession_sig: vec![3],
            assign: true,
            by_recovery: Some(ByRecovery {
                api_key: "tk_abc".into(),
                username: "sammy".into(),
                sig: vec![4; 64],
            }),
            by_phone: None,
            set_password: None,
            account: None,
        };
        let bytes = encode_provision_request(&r);
        assert_eq!(decode_provision_request(&bytes), Some(r.clone()));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode_provision_request(&longer), None);
        let with_session = ProvisionRequest {
            session_token: "ses_abc".into(),
            ..r.clone()
        };
        assert_eq!(
            decode_provision_request(&encode_provision_request(&with_session)),
            None
        );
        let numbered = ProvisionRequest { device: 3, ..r };
        assert_eq!(
            decode_provision_request(&encode_provision_request(&numbered)),
            None
        );
    }

    /// A phone's request has no session, keeps its number and names the
    /// user; any other mix is malformed.
    #[test]
    fn a_phone_request_round_trips_only_with_its_number_and_no_session() {
        let r = ProvisionRequest {
            session_token: String::new(),
            device: 2,
            identity: vec![1],
            bundle: vec![2],
            possession_sig: vec![3],
            assign: false,
            by_recovery: None,
            by_phone: Some("acme/sammy".into()),
            set_password: None,
            account: None,
        };
        let bytes = encode_provision_request(&r);
        assert_eq!(bytes.last(), Some(&b'y'));
        assert_eq!(decode_provision_request(&bytes), Some(r.clone()));
        for bad in [
            ProvisionRequest {
                session_token: "ses_abc".into(),
                ..r.clone()
            },
            ProvisionRequest {
                device: 0,
                ..r.clone()
            },
        ] {
            assert_eq!(
                decode_provision_request(&encode_provision_request(&bad)),
                None
            );
        }
    }

    /// A password request has no session, no bundle and a number; it
    /// round-trips as a change (with the current password) or as a reset
    /// (with the card's signature); any other mix is malformed.
    #[test]
    fn a_password_request_round_trips_as_a_change_or_a_reset() {
        let change = ProvisionRequest {
            session_token: String::new(),
            device: 2,
            identity: vec![1],
            bundle: Vec::new(),
            possession_sig: vec![3],
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: Some(SetPassword {
                api_key: "key".into(),
                username: "sammy".into(),
                new_password: "new horse".into(),
                current: Some("old horse".into()),
                sig: vec![4; 64],
                card_sig: None,
                list: None,
            }),
            account: None,
        };
        let reset = ProvisionRequest {
            set_password: Some(SetPassword {
                current: None,
                card_sig: Some(vec![5; 64]),
                ..change.set_password.clone().unwrap()
            }),
            ..change.clone()
        };
        let with_list = |r: &ProvisionRequest| ProvisionRequest {
            set_password: Some(SetPassword {
                list: Some(vec![6; 9]),
                ..r.set_password.clone().unwrap()
            }),
            ..r.clone()
        };
        let mut empty = encode_provision_request(&change);
        put_bytes(&mut empty, &[]);
        assert_eq!(decode_provision_request(&empty), None, "an empty list");
        for r in [&change, &reset, &with_list(&change), &with_list(&reset)] {
            let bytes = encode_provision_request(r);
            assert_eq!(decode_provision_request(&bytes).as_ref(), Some(r));
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(decode_provision_request(&longer), None);
            for bad in [
                ProvisionRequest {
                    session_token: "ses_abc".into(),
                    ..r.clone()
                },
                ProvisionRequest {
                    device: 0,
                    ..r.clone()
                },
                ProvisionRequest {
                    bundle: vec![9],
                    ..r.clone()
                },
            ] {
                assert_eq!(
                    decode_provision_request(&encode_provision_request(&bad)),
                    None
                );
            }
        }
        // Passwords never show in debug output.
        let shown = format!("{change:?}");
        assert!(
            !shown.contains("horse") && !shown.contains("key\""),
            "{shown}"
        );
    }

    /// The requests from before decision 0177, byte for byte: a server and
    /// a client on either side of it must agree on them.
    #[test]
    fn the_requests_from_before_encode_to_the_same_bytes() {
        let plain = ProvisionRequest {
            session_token: "ses".into(),
            device: 3,
            identity: vec![1, 2],
            bundle: vec![4],
            possession_sig: vec![6],
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: None,
        };
        const PLAIN: &[u8] =
            b"\0\0\0\x03ses\0\0\0\x03\0\0\0\x02\x01\x02\0\0\0\x01\x04\0\0\0\x01\x06";
        const ASSIGN: &[u8] =
            b"\0\0\0\x03ses\0\0\0\0\0\0\0\x02\x01\x02\0\0\0\x01\x04\0\0\0\x01\x06\x01";
        const BY_RECOVERY: &[u8] = b"\0\0\0\0\0\0\0\0\0\0\0\x02\x01\x02\0\0\0\x01\x04\0\0\0\x01\x06\x02\0\0\0\x02tk\0\0\0\x03sam\0\0\0\x01\x07";
        const BY_PHONE: &[u8] =
            b"\0\0\0\0\0\0\0\x03\0\0\0\x02\x01\x02\0\0\0\x01\x04\0\0\0\x01\x06\x03\0\0\0\x05a/sam";
        const CHANGE: &[u8] = b"\0\0\0\0\0\0\0\x03\0\0\0\x02\x01\x02\0\0\0\0\0\0\0\x01\x06\x04\0\0\0\x02tk\0\0\0\x03sam\0\0\0\x03new\0\0\0\x01\x07\x01\0\0\0\x03old";
        const RESET: &[u8] = b"\0\0\0\0\0\0\0\x03\0\0\0\x02\x01\x02\0\0\0\0\0\0\0\x01\x06\x04\0\0\0\x02tk\0\0\0\x03sam\0\0\0\x03new\0\0\0\x01\x07\x02\0\0\0\x01\x08\0\0\0\x01\x09";
        let nameless = ProvisionRequest {
            session_token: String::new(),
            ..plain.clone()
        };
        let password = |current: Option<&str>, card_sig, list| ProvisionRequest {
            bundle: Vec::new(),
            set_password: Some(SetPassword {
                api_key: "tk".into(),
                username: "sam".into(),
                new_password: "new".into(),
                current: current.map(str::to_owned),
                sig: vec![7],
                card_sig,
                list,
            }),
            ..nameless.clone()
        };
        for (request, bytes) in [
            (plain.clone(), PLAIN),
            (
                ProvisionRequest {
                    device: 0,
                    assign: true,
                    ..plain.clone()
                },
                ASSIGN,
            ),
            (
                ProvisionRequest {
                    device: 0,
                    assign: true,
                    by_recovery: Some(ByRecovery {
                        api_key: "tk".into(),
                        username: "sam".into(),
                        sig: vec![7],
                    }),
                    ..nameless.clone()
                },
                BY_RECOVERY,
            ),
            (
                ProvisionRequest {
                    by_phone: Some("a/sam".into()),
                    ..nameless.clone()
                },
                BY_PHONE,
            ),
            (password(Some("old"), None, None), CHANGE),
            (password(None, Some(vec![8]), Some(vec![9])), RESET),
        ] {
            assert_eq!(encode_provision_request(&request), bytes, "{request:?}");
            assert_eq!(decode_provision_request(bytes), Some(request));
        }
    }

    fn account_request(ask: AccountAsk) -> ProvisionRequest {
        ProvisionRequest {
            session_token: String::new(),
            device: 3,
            identity: vec![1, 2],
            bundle: Vec::new(),
            possession_sig: vec![6],
            assign: false,
            by_recovery: None,
            by_phone: None,
            set_password: None,
            account: Some(AccountRequest {
                user: "a/sam".into(),
                ask,
            }),
        }
    }

    /// Each request about the account, byte for byte, and nothing near it:
    /// no session, no bundle, a device number, and no byte more or less.
    #[test]
    fn an_account_request_is_its_exact_bytes_and_nothing_else() {
        // No session, device 3, the identity, no bundle, the signature.
        const HEAD: &[u8] = b"\0\0\0\0\0\0\0\x03\0\0\0\x02\x01\x02\0\0\0\0\0\0\0\x01\x06";
        let delete = |proof| AccountAsk::Delete(proof);
        for (ask, tail) in [
            (
                delete(DeletionProof::AccountKey(vec![8, 9])),
                &b"\x05\0\0\0\x05a/sam\x01\0\0\0\x02\x08\x09"[..],
            ),
            (
                delete(DeletionProof::Recovery(vec![8, 9])),
                b"\x05\0\0\0\x05a/sam\x02\0\0\0\x02\x08\x09",
            ),
            (
                delete(DeletionProof::Password("horse".into())),
                b"\x05\0\0\0\x05a/sam\x03\0\0\0\x05horse",
            ),
            (AccountAsk::Opened, b"\x06\0\0\0\x05a/sam"),
            (AccountAsk::NoticeShown, b"\x07\0\0\0\x05a/sam"),
            (AccountAsk::DeletionState, b"\x08\0\0\0\x05a/sam"),
            (AccountAsk::IsDeleted, b"\x09\0\0\0\x05a/sam"),
        ] {
            let request = account_request(ask);
            let bytes = encode_provision_request(&request);
            assert_eq!(bytes, [HEAD, tail].concat(), "{request:?}");
            assert_eq!(decode_provision_request(&bytes).as_ref(), Some(&request));
            let longer = [&bytes[..], &[0]].concat();
            assert_eq!(decode_provision_request(&longer), None, "a byte more");
            for cut in HEAD.len() + 1..bytes.len() {
                assert_eq!(decode_provision_request(&bytes[..cut]), None, "{cut}");
            }
            for bad in [
                ProvisionRequest {
                    session_token: "ses".into(),
                    ..request.clone()
                },
                ProvisionRequest {
                    device: 0,
                    ..request.clone()
                },
                ProvisionRequest {
                    bundle: vec![4],
                    ..request.clone()
                },
            ] {
                let bytes = encode_provision_request(&bad);
                assert_eq!(decode_provision_request(&bytes), None, "{bad:?}");
            }
        }
        for tail in [
            // A kind, and a proof, that there is not.
            &b"\x0a\0\0\0\x05a/sam"[..],
            b"\0\0\0\0\x05a/sam",
            b"\x05\0\0\0\x05a/sam\x04\0\0\0\x01\x08",
            b"\x05\0\0\0\x05a/sam\0\0\0\0\x01\x08",
            // A name and a password that are not text.
            b"\x06\0\0\0\x01\xff",
            b"\x05\0\0\0\x05a/sam\x03\0\0\0\x01\xff",
        ] {
            let bytes = [HEAD, tail].concat();
            assert_eq!(decode_provision_request(&bytes), None, "{tail:?}");
        }
    }

    #[test]
    fn a_deletion_proof_never_shows_in_debug_output() {
        for proof in [
            DeletionProof::AccountKey(vec![211; 64]),
            DeletionProof::Recovery(vec![211; 64]),
            DeletionProof::Password("horse".into()),
        ] {
            let shown = format!("{:?}", account_request(AccountAsk::Delete(proof)));
            assert!(shown.contains("a/sam"), "{shown}");
            assert!(
                !shown.contains("horse") && !shown.contains("211"),
                "{shown}"
            );
        }
    }

    #[test]
    fn the_outcomes_about_an_account_are_their_exact_bytes() {
        let state = ProvisionOutcome::DeletionState;
        for (outcome, bytes) in [
            (ProvisionOutcome::Deleted, &[11][..]),
            (ProvisionOutcome::AccountNotice { stopped: false }, &[12, 0]),
            (ProvisionOutcome::AccountNotice { stopped: true }, &[12, 1]),
            (ProvisionOutcome::NoticeShown, &[13]),
            (state(DeletionState::None), &[14, 0]),
            (
                state(DeletionState::Waiting { due: 0x4e51 }),
                &[14, 1, 0, 0, 0, 0, 0, 0, 0x4e, 0x51],
            ),
            (state(DeletionState::Stopped), &[14, 2]),
        ] {
            assert_eq!(encode_provision_outcome(&outcome), bytes);
            assert_eq!(decode_provision_outcome(bytes), Some(outcome));
            let longer = [bytes, &[0]].concat();
            assert_eq!(decode_provision_outcome(&longer), None, "{bytes:?}");
        }
        for bad in [
            &[12][..],
            &[12, 2],
            &[14],
            &[14, 1],
            &[14, 1, 0, 0, 0, 0, 0, 0, 1],
            &[14, 3],
            &[15],
        ] {
            assert_eq!(decode_provision_outcome(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn outcomes_round_trip() {
        for outcome in [
            ProvisionOutcome::PasswordSet,
            ProvisionOutcome::WrongPassword,
            ProvisionOutcome::RateLimited,
            ProvisionOutcome::WeakPassword,
            ProvisionOutcome::Provisioned {
                handle: "acme/alice".into(),
            },
            ProvisionOutcome::BadSession,
            ProvisionOutcome::PossessionFailed,
            ProvisionOutcome::Rejected,
            ProvisionOutcome::ServerError,
            ProvisionOutcome::Assigned {
                handle: "acme/alice".into(),
                device: 4,
            },
        ] {
            assert_eq!(
                decode_provision_outcome(&encode_provision_outcome(&outcome)),
                Some(outcome),
            );
        }
        let zero = encode_provision_outcome(&ProvisionOutcome::Assigned {
            handle: "acme/alice".into(),
            device: 0,
        });
        assert_eq!(decode_provision_outcome(&zero), None, "never device 0");
    }
}
