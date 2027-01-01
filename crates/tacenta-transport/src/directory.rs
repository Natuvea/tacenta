//! A TCP transport for the directory service: register public key
//! material, or look a device up, over a socket.
//!
//! It mirrors the relay transport's shape, minus push — the directory is
//! plain request/response, so a client writes a request and reads the
//! reply on the same stream, no demultiplexing needed. On connect the
//! server issues one challenge; a `Register` carries a signature over it,
//! the registrant's proof of possession of the identity key it submits
//! (decision record 0019). A `Rotate` carries two signatures — possession
//! of the new key and an authorization by the currently bound key —
//! replacing the binding along a continuity chain (decision record 0024).
//! The server delegates every signature check to an injected [`Possession`]
//! verifier — the crypto stays out of the transport, just as connection
//! auth does — then applies the trust rule through the crypto-free
//! `Directory`. A lookup of a handle outside any tenant needs no proof (the
//! material is public). `LookupAs` proves the caller and answers a tenant
//! handle only within the caller's tenant. A plain `Lookup` of a tenant handle
//! is answered as before unless the server closes it
//! ([`DirServer::close_anonymous_tenant_lookup`]), which releases from v1.12
//! and older, whose clients know only `Lookup`, depend on. Messaging between
//! tenants is refused by the relay either way. Both lookups are rate-limited,
//! `LookupAs` per proven caller and `Lookup` per source address (decision
//! 0160).

use crate::{read_frame, write_frame};
use std::sync::{Arc, Mutex};
use tacenta_directory::{
    DEFAULT_LOOKUPS_PER_WINDOW, DEFAULT_MAX_PER_WINDOW, DirRequest, DirResponse, Directory,
    RegistrationLimiter, decode_dir_response, encode_dir_request,
};
// Used only by the native-only connection-serving code.
#[cfg(not(target_arch = "wasm32"))]
use tacenta_directory::{decode_dir_request, encode_dir_response};
use tacenta_relay::DeviceAddr;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

/// Verifies a registrant's proof of possession. The transport owns the
/// register/lookup protocol but delegates the cryptography — a fresh
/// challenge, and checking a signature over it against the *submitted*
/// identity key — to this trait, so the transport itself stays free of any
/// cryptographic dependency (the sibling of `Authenticator` for relay
/// connections).
pub trait Possession: Send + Sync + 'static {
    /// A fresh, unpredictable challenge for one connection.
    fn challenge(&self) -> Vec<u8>;

    /// Whether `signature` over `challenge` proves possession of the
    /// private key for `identity`. `false` refuses the registration.
    fn verify(&self, identity: &[u8], challenge: &[u8], signature: &[u8]) -> bool;

    /// Whether `record` is `identity`'s signature over its generation record
    /// for `device` at `generation` (decision 0163). Checked before a record
    /// is kept, as defence in depth: the client checks the record itself and
    /// does not rely on this.
    fn verify_record(
        &self,
        identity: &[u8],
        device: &DeviceAddr,
        generation: u64,
        record: &[u8],
    ) -> bool;

    /// Accept a device list publication (decision 0162) for the handle
    /// `user`: from the account's `current` record (none before its first
    /// list), the encoded `publish`, the `publisher`'s bound identity, and
    /// the identities bound to the user's devices. The new record to store, or a refusal code. Defence in
    /// depth: contacts check every list themselves. The default refuses
    /// every publication (code 0), for a server that keeps no lists.
    fn accept_list(
        &self,
        user: &str,
        current: Option<&[u8]>,
        publish: &[u8],
        publisher: &[u8],
        bound: &[Vec<u8>],
    ) -> Result<Vec<u8>, u8> {
        let _ = (user, current, publish, publisher, bound);
        Err(0)
    }

    /// The account id a stored list record names, so `FetchList` answers
    /// only for the account asked about. The default names none.
    fn list_account(&self, record: &[u8]) -> Option<Vec<u8>> {
        let _ = record;
        None
    }

    /// The recovery key a stored list record names, so a device of the
    /// same user can fetch its own record by the card it was bound with
    /// (increment 14). The default names none.
    fn list_recovery(&self, record: &[u8]) -> Option<Vec<u8>> {
        let _ = record;
        None
    }

    /// Whether the list a stored record holds now names the bound
    /// `identity`, so `FetchDevices` answers only for listed devices. The
    /// default names none.
    fn list_names(&self, record: &[u8], identity: &[u8]) -> bool {
        let _ = (record, identity);
        false
    }
}

/// How the unauthenticated directory `Register` path admits *new* raw handles
/// (registration admission control, RA-1). Re-confirms of an already-bound handle
/// are unaffected by either mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RegistrationPolicy {
    /// Anyone may self-register a new raw handle, subject to the per-source
    /// throttle (layer 1, decision 0079). The default.
    #[default]
    Open,
    /// Unauthenticated self-registration of a *new* raw handle is closed
    /// ([`DirResponse::RegistrationClosed`]); handles are obtained only through
    /// authenticated account provisioning (layer 2, decision 0080). Account
    /// provisioning calls `Directory::register` directly, not through this path,
    /// so it is unaffected.
    AccountsOnly,
}

/// A directory and its possession verifier, shared across connections.
/// The directory is held behind a shared lock so the *same* store can be
/// read by a co-located relay server's authenticator (the directory
/// service writes registrations; the relay reads identities to
/// authenticate connections). It is locked only for the synchronous
/// register/lookup — no lock is ever held across an `await`.
pub struct DirServer<P: Possession> {
    directory: Arc<Mutex<Directory>>,
    possession: P,
    /// Per-source throttle on *new* handle registrations (RA-1 layer 1, decision
    /// 0079). Consulted only for a new binding under [`RegistrationPolicy::Open`],
    /// so a returning client re-confirming its own handle is never throttled.
    reg_limiter: Mutex<RegistrationLimiter>,
    /// Bundle lookups per caller per hour (decision 0160): per authenticated
    /// caller handle for `LookupAs`, per source address for `Lookup`.
    lookup_limiter: Mutex<RegistrationLimiter>,
    /// How new raw-handle registration is admitted (RA-1 layer 2, decision 0080).
    registration_policy: RegistrationPolicy,
    /// When set, the reply to a request that changed the directory waits
    /// until the change is durable (the directory reports its changes to the
    /// server's journal itself; see `Directory::record_changes`).
    journal: std::sync::OnceLock<Arc<dyn crate::journal::Journal>>,
    /// A plain `Lookup` of a tenant handle is refused (`Unauthorized`), so a
    /// tenant's users are found only through `LookupAs` from that tenant.
    closed_tenant_lookup: std::sync::atomic::AtomicBool,
    /// Told of each list that replaces another.
    list_replaced: std::sync::OnceLock<Box<ListReplaced>>,
}

/// Takes the handle, the record its list replaces and the new one. Called
/// with the directory locked, so it only takes note.
type ListReplaced = dyn Fn(&str, &[u8], &[u8]) + Send + Sync;

/// Wrap a shared directory and a possession verifier for sharing across
/// connections, with the default registration throttle
/// ([`DEFAULT_MAX_PER_WINDOW`] new handles per source per hour) and the default
/// [`RegistrationPolicy::Open`]. Pass the same `Arc<Mutex<Directory>>` to a relay
/// server's authenticator to co-locate the two services over one store.
pub fn dir_server<P: Possession>(
    directory: Arc<Mutex<Directory>>,
    possession: P,
) -> Arc<DirServer<P>> {
    dir_server_with_limit(directory, possession, DEFAULT_MAX_PER_WINDOW)
}

/// Like [`dir_server`] but with an explicit registration ceiling
/// (`TACENTA_REGISTRATION_MAX_PER_HOUR`, decision 0079) and the default
/// [`RegistrationPolicy::Open`].
pub fn dir_server_with_limit<P: Possession>(
    directory: Arc<Mutex<Directory>>,
    possession: P,
    max_registrations_per_hour: usize,
) -> Arc<DirServer<P>> {
    dir_server_gated(
        directory,
        possession,
        max_registrations_per_hour,
        RegistrationPolicy::Open,
    )
}

/// Like [`dir_server_with_limit`] but with an explicit [`RegistrationPolicy`] — the
/// deployment sets this from `TACENTA_REGISTRATION_POLICY` (decision 0080). The
/// ceiling still applies to new registrations under `Open`; under `AccountsOnly`
/// new raw-handle registration is closed and the ceiling is moot.
pub fn dir_server_gated<P: Possession>(
    directory: Arc<Mutex<Directory>>,
    possession: P,
    max_registrations_per_hour: usize,
    registration_policy: RegistrationPolicy,
) -> Arc<DirServer<P>> {
    Arc::new(DirServer {
        directory,
        possession,
        reg_limiter: Mutex::new(RegistrationLimiter::with_max(max_registrations_per_hour)),
        lookup_limiter: Mutex::new(RegistrationLimiter::with_max(DEFAULT_LOOKUPS_PER_WINDOW)),
        registration_policy,
        journal: std::sync::OnceLock::new(),
        list_replaced: std::sync::OnceLock::new(),
        closed_tenant_lookup: std::sync::atomic::AtomicBool::new(false),
    })
}

/// Is this handle in the namespace reserved for account provisioning?
///
/// **Why `/` and why here.** `tacenta_accounts::handle` builds every account
/// handle as `format!("{tenant}/{username}")`, so `/` is exactly the marker
/// that separates the account namespace from raw handles. Reserving it makes
/// the two namespaces disjoint by construction rather than by convention.
///
/// This lives on the *transport* path and not in `Directory::register`, which
/// is deliberate and is the whole design: `AccountProvisioner` calls
/// `Directory::register` directly with a handle derived from a validated
/// session, and must keep being allowed to bind `tenant/user`. It is the
/// unauthenticated request path that may not.
///
/// Added 2026-08-06. Before it, an unauthenticated caller could bind
/// any unclaimed handle including an account-shaped one; `lookup` then returned
/// their key to senders, and trust on first use locked the rightful owner out
/// permanently, provisioning included.
fn is_reserved_handle(user: &str) -> bool {
    user.contains('/')
}

impl<P: Possession> DirServer<P> {
    /// A device's published material, taking a one-time bundle if its pool
    /// has one.
    fn lookup(&self, device: &DeviceAddr) -> DirResponse {
        match self
            .directory
            .lock()
            .expect("directory mutex poisoned")
            .lookup(device)
        {
            Some((identity, bundle)) => DirResponse::Found {
                identity: identity.to_vec(),
                bundle: bundle.to_vec(),
            },
            None => DirResponse::NotFound,
        }
    }

    /// The stored record of `user`'s list for account id `account`, as
    /// `caller`, whose possession `signature` proves. Authenticated, limited
    /// and confined to the caller's tenant exactly as `LookupAs` is, and
    /// every miss is the same `NotFound`: another tenant, no such user, no
    /// list, or another account id under the same handle.
    fn account_record(
        &self,
        challenge: &[u8],
        user: &str,
        account: &[u8],
        caller: &DeviceAddr,
        signature: &[u8],
    ) -> Result<Vec<u8>, DirResponse> {
        {
            let dir = self.directory.lock().expect("directory mutex poisoned");
            let Some(current) = dir.identity(caller).map(<[u8]>::to_vec) else {
                return Err(DirResponse::Unregistered);
            };
            drop(dir);
            if !self.possession.verify(&current, challenge, signature) {
                return Err(DirResponse::PossessionFailed);
            }
        }
        if self.lookup_over_limit(&format!("caller\0{}", caller.user)) {
            return Err(DirResponse::RateLimited);
        }
        if !crate::same_tenant(&caller.user, user) {
            return Err(DirResponse::NotFound);
        }
        let dir = self.directory.lock().expect("directory mutex poisoned");
        match dir.list(user) {
            Some(record)
                if self.possession.list_account(record).as_deref() == Some(account)
                    || (caller.user == user
                        && self.possession.list_recovery(record).as_deref() == Some(account)) =>
            {
                Ok(record.to_vec())
            }
            _ => Err(DirResponse::NotFound),
        }
    }

    /// Whether `key` has used its lookups for this window (decision 0160). A
    /// refused lookup is not counted, so a caller that keeps asking recovers
    /// one window after its last answered lookup.
    fn lookup_over_limit(&self, key: &str) -> bool {
        self.lookup_limiter
            .lock()
            .expect("lookup limiter poisoned")
            .over_limit(key)
    }

    /// Hold each reply until the changes it reports are durable in
    /// `journal`. Set once, before serving; a second call is ignored.
    pub fn set_journal(&self, journal: Arc<dyn crate::journal::Journal>) {
        let _ = self.journal.set(journal);
    }

    /// Tell `f` of each published list that replaces another: the handle, the
    /// old record and the new. It runs with the directory locked, so it may
    /// only take note. Set once, before serving; a second call is ignored.
    pub fn on_list_replaced(&self, f: impl Fn(&str, &[u8], &[u8]) + Send + Sync + 'static) {
        let _ = self.list_replaced.set(Box::new(f));
    }

    /// Refuse a plain `Lookup` of a tenant handle, registered or not, with
    /// `Unauthorized`, so a tenant's users are found only through `LookupAs`
    /// from inside that tenant. Clients from releases before `LookupAs` (v1.12
    /// and older) then cannot find tenant users at all: close it once they are
    /// no longer in use. Set before serving.
    pub fn close_anonymous_tenant_lookup(&self) {
        self.closed_tenant_lookup
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Dispatch one request against the connection's `challenge`. A
    /// `Register` proves possession (injected crypto) before the directory
    /// applies trust on first use; a `Lookup` returns public material.
    fn handle(&self, challenge: &[u8], source: &str, request: DirRequest) -> DirResponse {
        match request {
            DirRequest::Register {
                device,
                identity,
                bundle,
                signature,
            } => {
                // **The handle namespace check, and it comes before the
                // signature check on purpose** -- a caller who may not bind this
                // handle at all should not be told whether their signature was
                // acceptable.
                //
                // One exception (decision 0160): the device already bound to an
                // account handle may refresh its own bundle, proving possession of
                // the identity bound there, so a rotated last-resort key reaches
                // the directory. That binds nothing new: the same key could
                // replace the binding outright through `Rotate`. Every other
                // case, the handle bound or not, gets the same `ReservedHandle`.
                if is_reserved_handle(&device.user) {
                    let proven = self.possession.verify(&identity, challenge, &signature);
                    let mut directory = self.directory.lock().expect("directory mutex poisoned");
                    if !proven || directory.identity(&device) != Some(identity.as_slice()) {
                        return DirResponse::ReservedHandle;
                    }
                    return directory.register(&device, identity, bundle).into();
                }
                if !self.possession.verify(&identity, challenge, &signature) {
                    return DirResponse::PossessionFailed;
                }
                let mut directory = self.directory.lock().expect("directory mutex poisoned");
                // Registration admission control (RA-1). A re-confirm of a handle
                // this caller already holds is never gated — only a *new* binding
                // is. Both checks are after possession, so a caller who cannot
                // prove the key learns nothing about the policy or the throttle.
                if !directory.contains_device(&device) {
                    match self.registration_policy {
                        // Layer 2 (decision 0080): unauthenticated self-registration
                        // of a new raw handle is closed; use account provisioning.
                        RegistrationPolicy::AccountsOnly => {
                            return DirResponse::RegistrationClosed;
                        }
                        // Layer 1 (decision 0079): per-source throttle. A refused
                        // new registration is not recorded.
                        RegistrationPolicy::Open => {
                            if self
                                .reg_limiter
                                .lock()
                                .expect("registration limiter poisoned")
                                .over_limit(source)
                            {
                                return DirResponse::RateLimited;
                            }
                        }
                    }
                }
                directory.register(&device, identity, bundle).into()
            }
            DirRequest::DepositPrekeys {
                device,
                identity,
                bundles,
                signature,
            } => {
                // Same proof `Register` demands, and for the same reason: the
                // pool a peer is served from must be stocked only by the
                // device it belongs to.
                if !self.possession.verify(&identity, challenge, &signature) {
                    return DirResponse::PossessionFailed;
                }
                self.directory
                    .lock()
                    .expect("directory mutex poisoned")
                    .deposit_prekeys(&device, &identity, bundles)
                    .into()
            }
            DirRequest::Lookup { device } => {
                // Closed (the default): a tenant's handles are answered only to a caller
                // proven to be in that tenant (`LookupAs`). The same answer for
                // every tenant handle, registered or not, so it tells nobody who
                // exists. Open (`TACENTA_DIRECTORY_TENANT_LOOKUP=open`): answered.
                if crate::tenant_of(&device.user).is_some()
                    && self
                        .closed_tenant_lookup
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return DirResponse::Unauthorized;
                }
                // Per source, since nothing else names the caller (0160).
                if self.lookup_over_limit(&format!("source\0{source}")) {
                    return DirResponse::RateLimited;
                }
                self.lookup(&device)
            }
            DirRequest::LookupAs {
                device,
                caller,
                signature,
            } => {
                {
                    let dir = self.directory.lock().expect("directory mutex poisoned");
                    let Some(current) = dir.identity(&caller).map(<[u8]>::to_vec) else {
                        return DirResponse::Unregistered;
                    };
                    drop(dir);
                    if !self.possession.verify(&current, challenge, &signature) {
                        return DirResponse::PossessionFailed;
                    }
                }
                // Per proven caller handle, which names its tenant, so one
                // tenant's callers never spend another's lookups (0160). Before
                // the tenant check and the lookup, so the refusal is the same
                // whether the device exists, does not, or is in another tenant.
                if self.lookup_over_limit(&format!("caller\0{}", caller.user)) {
                    return DirResponse::RateLimited;
                }
                // Another tenant's device is answered as one nobody registered.
                if !crate::same_tenant(&caller.user, &device.user) {
                    return DirResponse::NotFound;
                }
                self.lookup(&device)
            }
            DirRequest::Rotate {
                device,
                new_identity,
                new_bundle,
                possession_sig,
                rotation_sig,
            } => {
                // Possession of the new key needs no directory state.
                if !self
                    .possession
                    .verify(&new_identity, challenge, &possession_sig)
                {
                    return DirResponse::PossessionFailed;
                }
                // Read the current binding, verify the authorization, and
                // rotate under one lock, so the binding cannot change between
                // the check and the swap. The verify is synchronous CPU work;
                // no lock is held across an await.
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                // A handle with a device list changes keys only by its list
                // (decision 0162, G5).
                if dir.has_list(&device.user) {
                    return DirResponse::Unauthorized;
                }
                let Some(current) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                let mut statement = challenge.to_vec();
                statement.extend_from_slice(&new_identity);
                if !self.possession.verify(&current, &statement, &rotation_sig) {
                    return DirResponse::Unauthorized;
                }
                dir.rotate(&device, new_identity, new_bundle).into()
            }
            DirRequest::SetRecovery {
                device,
                recovery,
                signature,
            } => {
                // Attaching a recovery key is authorized by the currently
                // bound identity key, checked and applied under one lock.
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                if dir.has_list(&device.user) {
                    return DirResponse::Unauthorized;
                }
                let Some(current) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                if !self.possession.verify(&current, challenge, &signature) {
                    return DirResponse::Unauthorized;
                }
                dir.set_recovery(&device, recovery).into()
            }
            DirRequest::Recover {
                device,
                new_identity,
                new_bundle,
                possession_sig,
                recovery_sig,
            } => {
                // Possession of the new key needs no directory state.
                if !self
                    .possession
                    .verify(&new_identity, challenge, &possession_sig)
                {
                    return DirResponse::PossessionFailed;
                }
                // Authorize against the *recovery* key (not the lost identity
                // key), then rotate — read, verify, and swap under one lock.
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                if dir.has_list(&device.user) {
                    return DirResponse::Unauthorized;
                }
                let Some(recovery) = dir.recovery_key(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::NoRecovery;
                };
                let mut statement = challenge.to_vec();
                statement.extend_from_slice(&new_identity);
                if !self.possession.verify(&recovery, &statement, &recovery_sig) {
                    return DirResponse::Unauthorized;
                }
                dir.rotate(&device, new_identity, new_bundle).into()
            }
            DirRequest::Witness {
                device,
                generation,
                signature,
            } => {
                // Possession is proven against the *bound* identity, read under
                // the same lock the witness advances, so only the device that
                // owns the binding can move its own rollback anchor (0078).
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                let Some(current) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                if !self.possession.verify(&current, challenge, &signature) {
                    return DirResponse::PossessionFailed;
                }
                dir.witness(&device, generation).into()
            }
            DirRequest::WitnessAnchor {
                device,
                generation,
                signature,
            } => {
                // The same proof and the same lock as `Witness`; the answer
                // also carries the highest generation (0078, decision 3b).
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                let Some(current) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                if !self.possession.verify(&current, challenge, &signature) {
                    return DirResponse::PossessionFailed;
                }
                match dir.witness_with_highest(&device, generation) {
                    (tacenta_directory::Witness::Unregistered, _) => DirResponse::Unregistered,
                    (verdict, highest) => DirResponse::Witnessed {
                        rolled_back: verdict == tacenta_directory::Witness::RolledBack,
                        highest,
                    },
                }
            }
            DirRequest::WitnessRecord {
                device,
                generation,
                signature,
                record,
            } => {
                // The same proof and the same lock as `Witness`, and the record
                // must verify under the bound key before it is kept (0163).
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                let Some(current) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                if !self.possession.verify(&current, challenge, &signature)
                    || !self
                        .possession
                        .verify_record(&current, &device, generation, &record)
                {
                    return DirResponse::PossessionFailed;
                }
                dir.witness_record(&device, generation, record).into()
            }
            DirRequest::PublishList {
                device,
                publish,
                signature,
            } => {
                // The publisher proves the identity bound to its device, read
                // under the lock the list is stored under, so the bindings the
                // authority checks the list against cannot change in between.
                let mut dir = self.directory.lock().expect("directory mutex poisoned");
                let Some(publisher) = dir.identity(&device).map(<[u8]>::to_vec) else {
                    return DirResponse::Unregistered;
                };
                if !self.possession.verify(&publisher, challenge, &signature) {
                    return DirResponse::PossessionFailed;
                }
                let bound: Vec<Vec<u8>> = dir
                    .devices_of(&device.user)
                    .iter()
                    .filter_map(|&d| {
                        dir.identity(&DeviceAddr::new(device.user.clone(), d))
                            .map(<[u8]>::to_vec)
                    })
                    .collect();
                let current = dir.list(&device.user).map(<[u8]>::to_vec);
                match self.possession.accept_list(
                    &device.user,
                    current.as_deref(),
                    &publish,
                    &publisher,
                    &bound,
                ) {
                    Ok(record) => {
                        let stored = dir.set_list(&device.user, record);
                        if stored
                            && let (Some(told), Some(old)) = (self.list_replaced.get(), &current)
                            && let Some(new) = dir.list(&device.user)
                        {
                            told(&device.user, old, new);
                        }
                        if stored {
                            DirResponse::ListStored
                        } else {
                            DirResponse::Unregistered
                        }
                    }
                    Err(code) => DirResponse::ListRefused(code),
                }
            }
            DirRequest::FetchList {
                user,
                account,
                caller,
                signature,
            } => match self.account_record(challenge, &user, &account, &caller, &signature) {
                Ok(record) => DirResponse::List { record },
                Err(miss) => miss,
            },
            DirRequest::FetchDevices {
                user,
                account,
                caller,
                signature,
            } => {
                let record =
                    match self.account_record(challenge, &user, &account, &caller, &signature) {
                        Ok(record) => record,
                        Err(miss) => return miss,
                    };
                // Only the devices the stored list names: a device being
                // linked, or one the phone removed, is not shown.
                let dir = self.directory.lock().expect("directory mutex poisoned");
                let devices = dir
                    .devices_of(&user)
                    .iter()
                    .filter_map(|&d| {
                        let identity = dir.identity(&DeviceAddr::new(user.clone(), d))?;
                        self.possession
                            .list_names(&record, identity)
                            .then(|| (d, identity.to_vec()))
                    })
                    .collect();
                DirResponse::Devices { devices }
            }
        }
    }
}

/// Serve one directory connection: issue a challenge, then answer
/// register/lookup requests until the client disconnects. Generic over the
/// byte stream, so it serves plain TCP or a TLS stream over TCP identically.
#[cfg(not(target_arch = "wasm32"))]
async fn serve_dir_connection<S, P>(
    mut stream: S,
    source: String,
    server: Arc<DirServer<P>>,
    idle: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: Possession,
{
    let challenge = server.possession.challenge();
    crate::write_frame_within(&mut stream, &challenge, idle).await?;
    loop {
        // A client that connects and falls silent is closed.
        let Some(frame) = crate::read_frame_within(&mut stream, idle).await? else {
            return Ok(());
        };
        let Some(request) = decode_dir_request(&frame) else {
            return Ok(());
        };
        // The handling is synchronous, so whatever the directory recorded
        // while handling it is noted on this thread, with no await between.
        crate::journal::take_noted();
        let response = server.handle(&challenge, &source, request);
        if let (Some(seq), Some(journal)) = (crate::journal::take_noted(), server.journal.get()) {
            journal.durable(seq).await?;
        }
        crate::write_frame_within(&mut stream, &encode_dir_response(&response), idle).await?;
    }
}

/// Accept directory connections forever, serving each against the shared
/// server. Returns only on a fatal accept error.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_directory<P: Possession>(
    listener: TcpListener,
    server: Arc<DirServer<P>>,
) -> std::io::Result<()> {
    serve_directory_with_limits(listener, server, crate::ServeLimits::default()).await
}

/// [`serve_directory`] under explicit [`ServeLimits`](crate::ServeLimits).
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_directory_with_limits<P: Possession>(
    listener: TcpListener,
    server: Arc<DirServer<P>>,
    limits: crate::ServeLimits,
) -> std::io::Result<()> {
    crate::accept_loop(listener, limits, move |stream, peer| {
        let source = peer.ip().to_string();
        let server = server.clone();
        async move {
            let _ = serve_dir_connection(stream, source, server, limits.idle).await;
        }
    })
    .await
}

/// Like [`serve_directory`], but each accepted connection is wrapped in TLS
/// before the framed protocol runs. A failed handshake ends that connection.
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_directory_tls<P: Possession>(
    listener: TcpListener,
    server: Arc<DirServer<P>>,
    tls: crate::ServerTls,
) -> std::io::Result<()> {
    serve_directory_tls_with_limits(listener, server, tls, crate::ServeLimits::default()).await
}

/// [`serve_directory_tls`] under explicit [`ServeLimits`](crate::ServeLimits).
#[cfg(not(target_arch = "wasm32"))]
pub async fn serve_directory_tls_with_limits<P: Possession>(
    listener: TcpListener,
    server: Arc<DirServer<P>>,
    tls: crate::ServerTls,
    limits: crate::ServeLimits,
) -> std::io::Result<()> {
    crate::accept_loop(listener, limits, move |tcp, peer| {
        let source = peer.ip().to_string();
        let server = server.clone();
        let tls = tls.clone();
        async move {
            if let Some(stream) = tls.accept(tcp, limits.handshake).await {
                let _ = serve_dir_connection(stream, source, server, limits.idle).await;
            }
        }
    })
    .await
}

/// A client connection to a directory server. The connection's challenge
/// (issued once, on connect) is what a `register` signs. The stream halves
/// are boxed so the connection is agnostic to the underlying transport
/// (plain TCP, TLS over TCP, or the WebSocket carriage).
pub struct DirConnection {
    read: Box<dyn AsyncRead + Unpin + Send + Sync>,
    write: Box<dyn AsyncWrite + Unpin + Send + Sync>,
    challenge: Vec<u8>,
}

impl DirConnection {
    /// Connect over TCP and receive the connection challenge.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(addr: impl ToSocketAddrs) -> std::io::Result<DirConnection> {
        let stream = TcpStream::connect(addr).await?;
        DirConnection::establish(stream).await
    }

    /// Connect over TLS to a server presenting `server_name`, then receive
    /// the connection challenge. `tls` decides which server certificate to
    /// trust.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        tls: &crate::ClientTls,
    ) -> std::io::Result<DirConnection> {
        let tcp = TcpStream::connect(addr).await?;
        let stream = tls.wrap(server_name, tcp).await?;
        DirConnection::establish(stream).await
    }

    /// Receive the connection challenge over an already-connected `stream`.
    /// The transport layer — TCP, or TLS over TCP — is the caller's; a TLS
    /// client wraps a stream and calls this.
    pub async fn establish<S>(mut stream: S) -> std::io::Result<DirConnection>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let challenge = read_frame(&mut stream).await?.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no challenge")
        })?;
        let (read, write) = tokio::io::split(stream);
        Ok(DirConnection {
            read: Box::new(read),
            write: Box::new(write),
            challenge,
        })
    }

    /// Publish `identity` and `bundle` for `device`. `sign` signs the
    /// connection challenge with the identity's private key (the caller
    /// owns the identity key and the signing crypto). Returns the server's
    /// outcome — `Registered` / `Refreshed` / `Rejected` / `PossessionFailed`.
    pub async fn register(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::Register {
            device: device.clone(),
            identity,
            bundle,
            signature,
        });
        self.exchange(&request).await
    }

    /// Stock the device's one-time bundle pool (decision 0074).
    ///
    /// Sent after `register`, and again whenever the pool runs low. Each
    /// bundle carries a one-time prekey the directory hands to exactly one
    /// peer; when the pool empties, lookups fall back to the multi-use bundle
    /// registered above.
    ///
    /// Signs the same challenge `register` does, because the directory has to
    /// know the batch came from the device whose pool it stocks.
    pub async fn deposit_prekeys(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundles: Vec<Vec<u8>>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::DepositPrekeys {
            device: device.clone(),
            identity,
            bundles,
            signature,
        });
        self.exchange(&request).await
    }

    /// Present `device`'s current persisted-state `generation` for the
    /// directory to witness (decision 0078). `sign` signs the challenge
    /// with the device's identity key — the server verifies against the bound
    /// key, so no identity is sent. Returns `Fresh`, `RolledBack`, or
    /// `Unregistered`/`PossessionFailed`.
    pub async fn witness(
        &mut self,
        device: &DeviceAddr,
        generation: u64,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::Witness {
            device: device.clone(),
            generation,
            signature,
        });
        self.exchange(&request).await
    }

    /// [`witness`](DirConnection::witness), asking for the highest generation
    /// too (decision 0078, decision 3b). Returns `Witnessed { .. }`, or
    /// `Unregistered`/`PossessionFailed`. A directory that does not know this
    /// request closes the connection without a response, which surfaces here
    /// as an `UnexpectedEof` error.
    pub async fn witness_anchor(
        &mut self,
        device: &DeviceAddr,
        generation: u64,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::WitnessAnchor {
            device: device.clone(),
            generation,
            signature,
        });
        self.exchange(&request).await
    }

    /// Present `device`'s `generation` with `record`, its signature over its
    /// generation record (decision 0163). `sign` signs the connection
    /// challenge with the device's identity key. Returns `Fresh`,
    /// `Older { .. }` (which the caller must check), or
    /// `Unregistered`/`PossessionFailed`. A directory that does not know this
    /// request closes the connection without a response, which surfaces here
    /// as an `UnexpectedEof` error.
    pub async fn witness_record(
        &mut self,
        device: &DeviceAddr,
        generation: u64,
        record: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::WitnessRecord {
            device: device.clone(),
            generation,
            signature,
            record,
        });
        self.exchange(&request).await
    }

    /// Publish a device list for `device`'s user (decision 0162): `publish`
    /// is the encoded publication, and `sign` proves the identity bound to
    /// `device` over the challenge. `ListStored` or `ListRefused(code)`.
    pub async fn publish_list(
        &mut self,
        device: &DeviceAddr,
        publish: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::PublishList {
            device: device.clone(),
            publish,
            signature,
        });
        self.exchange(&request).await
    }

    /// Fetch `user`'s device list record for `account`, as `caller`, whose
    /// bound identity `sign` proves. `List { record }` or `NotFound`.
    pub async fn fetch_list(
        &mut self,
        user: &str,
        account: &[u8],
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::FetchList {
            user: user.to_owned(),
            account: account.to_vec(),
            caller: caller.clone(),
            signature,
        });
        self.exchange(&request).await
    }

    /// The device numbers of `user`'s listed devices for `account`, as
    /// `caller`, whose bound identity `sign` proves. `Devices { .. }` or
    /// `NotFound`.
    pub async fn fetch_devices(
        &mut self,
        user: &str,
        account: &[u8],
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::FetchDevices {
            user: user.to_owned(),
            account: account.to_vec(),
            caller: caller.clone(),
            signature,
        });
        self.exchange(&request).await
    }

    /// Look up a device's published identity key and prekey bundle.
    /// Returns `Found { .. }` or `NotFound`.
    pub async fn lookup(&mut self, device: &DeviceAddr) -> std::io::Result<DirResponse> {
        let request = encode_dir_request(&DirRequest::Lookup {
            device: device.clone(),
        });
        self.exchange(&request).await
    }

    /// [`lookup`](DirConnection::lookup) as `caller`, which `sign` proves by
    /// signing the connection challenge with the identity bound to it. Needed
    /// for a tenant handle; answered only within the caller's tenant.
    pub async fn lookup_as(
        &mut self,
        device: &DeviceAddr,
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::LookupAs {
            device: device.clone(),
            caller: caller.clone(),
            signature,
        });
        self.exchange(&request).await
    }

    /// Rotate `device`'s bound identity to `new_identity` + `new_bundle`
    /// (decision record 0024). `sign_possession` signs the connection
    /// challenge with the *new* key; `sign_rotation` signs `challenge ++
    /// new_identity` with the *currently bound* key, authorizing the change.
    /// Returns `Rotated` / `Unauthorized` / `Unregistered` / `PossessionFailed`.
    pub async fn rotate(
        &mut self,
        device: &DeviceAddr,
        new_identity: Vec<u8>,
        new_bundle: Vec<u8>,
        sign_possession: impl FnOnce(&[u8]) -> Vec<u8>,
        sign_rotation: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let possession_sig = sign_possession(&self.challenge);
        let mut statement = self.challenge.clone();
        statement.extend_from_slice(&new_identity);
        let rotation_sig = sign_rotation(&statement);
        let request = encode_dir_request(&DirRequest::Rotate {
            device: device.clone(),
            new_identity,
            new_bundle,
            possession_sig,
            rotation_sig,
        });
        self.exchange(&request).await
    }

    /// Attach a `recovery` key to `device` (decision record 0025).
    /// `sign` signs the connection challenge with the *currently bound*
    /// identity key, authorizing the change. Returns `RecoverySet` /
    /// `Unauthorized` / `Unregistered`.
    pub async fn set_recovery(
        &mut self,
        device: &DeviceAddr,
        recovery: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let signature = sign(&self.challenge);
        let request = encode_dir_request(&DirRequest::SetRecovery {
            device: device.clone(),
            recovery,
            signature,
        });
        self.exchange(&request).await
    }

    /// Recover `device` to `new_identity` + `new_bundle` when its identity
    /// key is lost. `sign_possession` signs the challenge with the *new*
    /// key; `sign_recovery` signs `challenge ++ new_identity` with the
    /// *recovery* key. Returns `Rotated` / `Unauthorized` / `NoRecovery` /
    /// `PossessionFailed`.
    pub async fn recover(
        &mut self,
        device: &DeviceAddr,
        new_identity: Vec<u8>,
        new_bundle: Vec<u8>,
        sign_possession: impl FnOnce(&[u8]) -> Vec<u8>,
        sign_recovery: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> std::io::Result<DirResponse> {
        let possession_sig = sign_possession(&self.challenge);
        let mut statement = self.challenge.clone();
        statement.extend_from_slice(&new_identity);
        let recovery_sig = sign_recovery(&statement);
        let request = encode_dir_request(&DirRequest::Recover {
            device: device.clone(),
            new_identity,
            new_bundle,
            possession_sig,
            recovery_sig,
        });
        self.exchange(&request).await
    }

    /// Write a request frame and read the decoded response. Answers do not
    /// say which request they are for: once a call here failed or was dropped,
    /// drop the connection, or the next is given the late answer.
    async fn exchange(&mut self, request: &[u8]) -> std::io::Result<DirResponse> {
        write_frame(&mut self.write, request).await?;
        let frame = read_frame(&mut self.read)
            .await?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no response"))?;
        decode_dir_response(&frame).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed response")
        })
    }
}

#[cfg(test)]
mod ra1_tests {
    //! Registration admission control (RA-1, decision 0079): the directory
    //! throttles *new* handle registrations per source, never re-confirms, and
    //! checks the throttle only after possession.
    use super::*;
    use tacenta_directory::Directory;

    /// A possession verifier whose answer is fixed, so a test can drive the
    /// register path with or without a valid proof.
    struct TestPoss {
        ok: bool,
    }
    impl Possession for TestPoss {
        fn challenge(&self) -> Vec<u8> {
            vec![0u8; 16]
        }
        fn verify(&self, _identity: &[u8], _challenge: &[u8], _signature: &[u8]) -> bool {
            self.ok
        }
        fn verify_record(&self, _: &[u8], _: &DeviceAddr, _: u64, _: &[u8]) -> bool {
            self.ok
        }
    }

    fn register(user: &str) -> DirRequest {
        DirRequest::Register {
            device: DeviceAddr::new(user, 1),
            identity: format!("id-{user}").into_bytes(),
            bundle: b"bundle".to_vec(),
            signature: b"sig".to_vec(),
        }
    }

    fn server(max: usize, ok: bool) -> Arc<DirServer<TestPoss>> {
        dir_server_with_limit(Arc::new(Mutex::new(Directory::new())), TestPoss { ok }, max)
    }

    /// New registrations from one source are allowed up to the ceiling, then
    /// refused as `RateLimited` — while a *different* source is unaffected.
    #[test]
    fn new_registrations_are_throttled_per_source() {
        let s = server(2, true);
        let ch = vec![0u8; 16];
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::Registered
        );
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("b")),
            DirResponse::Registered
        );
        // Third *new* handle from the same source is over the ceiling.
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("c")),
            DirResponse::RateLimited
        );
        // A different source has its own budget; the same handle it refused
        // above registers fine here.
        assert_eq!(
            s.handle(&ch, "2.2.2.2", register("c")),
            DirResponse::Registered
        );
    }

    /// A returning client re-confirming a handle it already holds is never
    /// throttled, even when the source is over the ceiling for *new* handles.
    #[test]
    fn re_confirms_are_never_throttled() {
        let s = server(1, true);
        let ch = vec![0u8; 16];
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::Registered
        );
        // The source is now at its new-handle ceiling: a new handle is refused.
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("b")),
            DirResponse::RateLimited
        );
        // But re-confirming the handle it already holds (same key) still works.
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::Refreshed
        );
    }

    /// The throttle is checked after possession, so a caller who cannot prove
    /// the key gets `PossessionFailed` and learns nothing about the limit — and
    /// a failed proof never consumes a registration slot.
    #[test]
    fn possession_is_checked_before_the_throttle() {
        let s = server(1, false);
        let ch = vec![0u8; 16];
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::PossessionFailed
        );
        // A second failing attempt is still PossessionFailed, not RateLimited:
        // the ceiling of 1 was not consumed by the rejected attempt.
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::PossessionFailed
        );
    }

    // ---- RA-1 layer 2: account-gated registration (decision 0080) ----

    /// Under `AccountsOnly`, a *new* raw-handle self-registration is closed —
    /// nothing is bound — regardless of source or ceiling.
    #[test]
    fn accounts_only_closes_a_new_raw_registration() {
        let dir = Arc::new(Mutex::new(Directory::new()));
        let s = dir_server_gated(
            dir.clone(),
            TestPoss { ok: true },
            20,
            RegistrationPolicy::AccountsOnly,
        );
        let ch = vec![0u8; 16];
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::RegistrationClosed
        );
        assert!(
            !dir.lock()
                .unwrap()
                .contains_device(&DeviceAddr::new("a", 1)),
            "a closed registration binds nothing"
        );
    }

    /// Under `AccountsOnly`, a returning client re-confirming a handle it already
    /// holds still succeeds — the gate is only on *new* bindings, so provisioning
    /// (which binds directly) and returning clients are unaffected.
    #[test]
    fn accounts_only_still_allows_a_re_confirm() {
        let dir = Arc::new(Mutex::new(Directory::new()));
        // Seed a raw-handle binding directly, as account provisioning would.
        dir.lock().unwrap().register(
            &DeviceAddr::new("a", 1),
            b"id-a".to_vec(),
            b"bundle".to_vec(),
        );
        let s = dir_server_gated(
            dir.clone(),
            TestPoss { ok: true },
            20,
            RegistrationPolicy::AccountsOnly,
        );
        let ch = vec![0u8; 16];
        // Same key, new bundle → a refresh of the existing binding, not closed.
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::Refreshed
        );
    }

    /// Possession is still checked before the policy, so a caller who cannot prove
    /// the key gets `PossessionFailed`, not `RegistrationClosed`.
    #[test]
    fn accounts_only_checks_possession_first() {
        let dir = Arc::new(Mutex::new(Directory::new()));
        let s = dir_server_gated(
            dir,
            TestPoss { ok: false },
            20,
            RegistrationPolicy::AccountsOnly,
        );
        let ch = vec![0u8; 16];
        assert_eq!(
            s.handle(&ch, "1.1.1.1", register("a")),
            DirResponse::PossessionFailed
        );
    }
}

/// Device lists at the transport (decision 0162): who may publish, the G5
/// refusals, and fetches confined like `LookupAs`. The verifier here is a
/// stand-in; the server's real one is tested where it lives.
#[cfg(test)]
mod list_tests {
    use super::*;

    /// Possession holds when the signature is `ok`. A publication `refuse` is
    /// refused with code 3; any other is stored as the account id (16 bytes
    /// of the publication's first byte) followed by the publication, and only
    /// if the publisher is one of the bound identities.
    struct ListPoss;
    impl Possession for ListPoss {
        fn challenge(&self) -> Vec<u8> {
            vec![0u8; 16]
        }
        fn verify(&self, _identity: &[u8], _challenge: &[u8], signature: &[u8]) -> bool {
            signature == b"ok"
        }
        fn verify_record(&self, _: &[u8], _: &DeviceAddr, _: u64, _: &[u8]) -> bool {
            true
        }
        fn accept_list(
            &self,
            _user: &str,
            _current: Option<&[u8]>,
            publish: &[u8],
            publisher: &[u8],
            bound: &[Vec<u8>],
        ) -> Result<Vec<u8>, u8> {
            if publish == b"refuse" {
                return Err(3);
            }
            if !bound.iter().any(|b| b == publisher) {
                return Err(9);
            }
            let mut record = vec![publish[0]; 16];
            record.extend_from_slice(publish);
            Ok(record)
        }
        fn list_account(&self, record: &[u8]) -> Option<Vec<u8>> {
            record.get(..16).map(<[u8]>::to_vec)
        }
        /// The publication names an identity by containing it.
        fn list_names(&self, record: &[u8], identity: &[u8]) -> bool {
            record[16..].windows(identity.len()).any(|w| w == identity)
        }
    }

    fn setup() -> (Arc<Mutex<Directory>>, Arc<DirServer<ListPoss>>) {
        let dir = Arc::new(Mutex::new(Directory::new()));
        {
            let mut d = dir.lock().unwrap();
            d.register(
                &DeviceAddr::new("acme/bob", 1),
                b"bob-phone".to_vec(),
                b"b".to_vec(),
            );
            d.register(
                &DeviceAddr::new("acme/bob", 2),
                b"bob-mac".to_vec(),
                b"b".to_vec(),
            );
            d.register(
                &DeviceAddr::new("acme/ann", 1),
                b"ann".to_vec(),
                b"b".to_vec(),
            );
            d.register(
                &DeviceAddr::new("other/eve", 1),
                b"eve".to_vec(),
                b"b".to_vec(),
            );
        }
        let server = dir_server(dir.clone(), ListPoss);
        (dir, server)
    }

    fn publish(device: u32, what: &[u8], sig: &[u8]) -> DirRequest {
        DirRequest::PublishList {
            device: DeviceAddr::new("acme/bob", device),
            publish: what.to_vec(),
            signature: sig.to_vec(),
        }
    }

    fn fetch(user: &str, account: u8, caller: &str, sig: &[u8]) -> DirRequest {
        DirRequest::FetchList {
            user: user.into(),
            account: vec![account; 16],
            caller: DeviceAddr::new(caller, 1),
            signature: sig.to_vec(),
        }
    }

    const CH: [u8; 16] = [0u8; 16];

    #[test]
    fn a_publication_needs_the_bound_key_and_the_authority() {
        let (dir, s) = setup();
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"L1", b"no")),
            DirResponse::PossessionFailed
        );
        assert_eq!(
            s.handle(&CH, "s", publish(7, b"L1", b"ok")),
            DirResponse::Unregistered
        );
        assert!(!dir.lock().unwrap().has_list("acme/bob"));
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"L1", b"ok")),
            DirResponse::ListStored
        );
        let stored = dir.lock().unwrap().list("acme/bob").unwrap().to_vec();
        assert_eq!(&stored[16..], b"L1");
        // A refusal stores nothing.
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"refuse", b"ok")),
            DirResponse::ListRefused(3)
        );
        assert_eq!(
            dir.lock().unwrap().list("acme/bob").unwrap(),
            stored.as_slice()
        );
        // The authority is handed the user's bound identities: the computer,
        // bound to the same user, may publish here (the real authority then
        // refuses it for not being the listed phone).
        assert_eq!(
            s.handle(&CH, "s", publish(2, b"L2", b"ok")),
            DirResponse::ListStored
        );
    }

    #[test]
    fn a_handle_with_a_list_refuses_the_old_key_changes() {
        let (_, s) = setup();
        let bob = DeviceAddr::new("acme/bob", 1);
        let set_recovery = || DirRequest::SetRecovery {
            device: bob.clone(),
            recovery: b"rec".to_vec(),
            signature: b"ok".to_vec(),
        };
        let rotate = || DirRequest::Rotate {
            device: bob.clone(),
            new_identity: b"new".to_vec(),
            new_bundle: b"b".to_vec(),
            possession_sig: b"ok".to_vec(),
            rotation_sig: b"ok".to_vec(),
        };
        let recover = || DirRequest::Recover {
            device: bob.clone(),
            new_identity: b"new".to_vec(),
            new_bundle: b"b".to_vec(),
            possession_sig: b"ok".to_vec(),
            recovery_sig: b"ok".to_vec(),
        };
        // Without a list, the old requests work as before.
        assert_eq!(s.handle(&CH, "s", set_recovery()), DirResponse::RecoverySet);
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"L1", b"ok")),
            DirResponse::ListStored
        );
        assert_eq!(
            s.handle(&CH, "s", set_recovery()),
            DirResponse::Unauthorized
        );
        assert_eq!(s.handle(&CH, "s", rotate()), DirResponse::Unauthorized);
        assert_eq!(s.handle(&CH, "s", recover()), DirResponse::Unauthorized);
    }

    #[test]
    fn a_fetch_is_answered_only_inside_the_tenant_and_for_the_account() {
        let (_, s) = setup();
        // No list yet: the same answer as every other miss.
        assert_eq!(
            s.handle(&CH, "s", fetch("acme/bob", b'L', "acme/ann", b"ok")),
            DirResponse::NotFound
        );
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"L1", b"ok")),
            DirResponse::ListStored
        );
        match s.handle(&CH, "s", fetch("acme/bob", b'L', "acme/ann", b"ok")) {
            DirResponse::List { record } => assert_eq!(&record[16..], b"L1"),
            r => panic!("{r:?}"),
        }
        for miss in [
            fetch("acme/bob", b'X', "acme/ann", b"ok"), // another account id
            fetch("acme/nobody", b'L', "acme/ann", b"ok"), // no such user
            fetch("acme/bob", b'L', "other/eve", b"ok"), // another tenant
        ] {
            assert_eq!(s.handle(&CH, "s", miss), DirResponse::NotFound);
        }
        assert_eq!(
            s.handle(&CH, "s", fetch("acme/bob", b'L', "acme/ann", b"no")),
            DirResponse::PossessionFailed
        );
        assert_eq!(
            s.handle(&CH, "s", fetch("acme/bob", b'L', "acme/zed", b"ok")),
            DirResponse::Unregistered
        );
    }

    #[test]
    fn device_numbers_are_answered_only_for_listed_devices_as_a_fetch_is() {
        let (_, s) = setup();
        let devices =
            |user: &str, account: u8, caller: &str, sig: &[u8]| DirRequest::FetchDevices {
                user: user.into(),
                account: vec![account; 16],
                caller: DeviceAddr::new(caller, 1),
                signature: sig.to_vec(),
            };
        assert_eq!(
            s.handle(&CH, "s", devices("acme/bob", b'L', "acme/ann", b"ok")),
            DirResponse::NotFound
        );
        // The list names the phone only: the computer, bound, is not shown.
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"Lbob-phone", b"ok")),
            DirResponse::ListStored
        );
        assert_eq!(
            s.handle(&CH, "s", devices("acme/bob", b'L', "acme/ann", b"ok")),
            DirResponse::Devices {
                devices: vec![(1, b"bob-phone".to_vec())]
            }
        );
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"Lbob-phone bob-mac", b"ok")),
            DirResponse::ListStored
        );
        assert_eq!(
            s.handle(&CH, "s", devices("acme/bob", b'L', "acme/ann", b"ok")),
            DirResponse::Devices {
                devices: vec![(1, b"bob-phone".to_vec()), (2, b"bob-mac".to_vec())]
            }
        );
        for miss in [
            devices("acme/bob", b'X', "acme/ann", b"ok"),
            devices("acme/nobody", b'L', "acme/ann", b"ok"),
            devices("acme/bob", b'L', "other/eve", b"ok"),
        ] {
            assert_eq!(s.handle(&CH, "s", miss), DirResponse::NotFound);
        }
        assert_eq!(
            s.handle(&CH, "s", devices("acme/bob", b'L', "acme/ann", b"no")),
            DirResponse::PossessionFailed
        );
    }

    #[test]
    fn a_server_that_keeps_no_lists_refuses_every_publication() {
        struct NoLists;
        impl Possession for NoLists {
            fn challenge(&self) -> Vec<u8> {
                vec![0u8; 16]
            }
            fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
                true
            }
            fn verify_record(&self, _: &[u8], _: &DeviceAddr, _: u64, _: &[u8]) -> bool {
                true
            }
        }
        let dir = Arc::new(Mutex::new(Directory::new()));
        dir.lock().unwrap().register(
            &DeviceAddr::new("acme/bob", 1),
            b"id".to_vec(),
            b"b".to_vec(),
        );
        let s = dir_server(dir.clone(), NoLists);
        assert_eq!(
            s.handle(&CH, "s", publish(1, b"L1", b"ok")),
            DirResponse::ListRefused(0)
        );
        assert!(!dir.lock().unwrap().has_list("acme/bob"));
    }
}
