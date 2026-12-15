//! What an app uses (decision 0157): a [`Tenant`] that signs users in, and
//! a [`Client`] that finds people, sends, and yields what arrives. Nothing
//! else is part of the surface: state is kept as [`KeepState`] says, always
//! sealed; delivery, resends, reconnects and recovery from an older state
//! happen inside.
//!
//! Every head (Swift and Kotlin through the FFI crate, the Node module
//! through the WebAssembly crate) wraps these types, so a call means the
//! same thing in each language.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{Mutex, watch};

use crate::content::{self, Content};
use crate::tenant::TenantHandle;
use crate::{DefaultClient, DirResponse, Error, Result, SecureStore, StateSink};

/// A device's address: the user's handle (for example `acme/alice`) and
/// the device number.
pub use tacenta_relay::DeviceAddr as Address;

/// One tenant on one server, from its API key: signs users up and in.
/// Cheap to clone; hold one per tenant.
#[derive(Clone, Debug)]
pub struct Tenant {
    handle: TenantHandle,
}

/// How a signed-in client keeps its state (decision 0157): where it is
/// saved, and the secure store it is sealed under. The client resumes from
/// what `sink` loads, or starts fresh and saves at once; from then on it
/// saves through `sink` itself.
///
/// Sealed, a changed copy is refused and an older one is caught, and the
/// client recovers from it by itself. The state is encrypted as well as
/// authenticated under the store's key (decision 0167), so a copy of the
/// bytes alone reads nothing; the file sink still writes them readable by
/// their owner only.
///
/// Each head ships both halves: [`FileStateSink`] and
/// [`OsKeychainStore`] here, the Keychain in Swift, the Keystore on
/// Android, the desktop keychain in the Node module.
///
/// [`FileStateSink`]: crate::FileStateSink
/// [`OsKeychainStore`]: crate::OsKeychainStore
#[derive(Clone)]
pub struct KeepState {
    pub sink: Arc<dyn StateSink>,
    pub store: Arc<dyn SecureStore + Send + Sync>,
}

impl Tenant {
    /// Connect to hosted Tacenta with the tenant's API key.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(api_key: &str) -> Result<Tenant> {
        Ok(Tenant::from_handle(
            TenantHandle::connect(api_key).await?.preferred_carriage(),
        ))
    }

    /// Connect to a self-hosted Tacenta server by its host name, or to a
    /// development server on this machine (`localhost:4780`).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_to(api_key: &str, server: &str) -> Result<Tenant> {
        Ok(Tenant::from_handle(
            TenantHandle::connect_to(api_key, server)
                .await?
                .preferred_carriage(),
        ))
    }

    /// Wrap a handle built another way (the WebAssembly module's own
    /// streams, tests). Not part of the app surface.
    #[doc(hidden)]
    pub fn from_handle(handle: TenantHandle) -> Tenant {
        Tenant { handle }
    }

    /// Create a user in this tenant.
    pub async fn sign_up(&self, username: &str, password: &str) -> Result<()> {
        self.handle.sign_up(username, password).await
    }

    /// Sign a user in on this device, keeping its state as `keep` says.
    /// With `None` nothing is kept: the next sign-in is a new device
    /// identity, which suits a bot or a test, not a person.
    pub async fn sign_in(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
    ) -> Result<Client> {
        let signer = Signer {
            handle: self.handle.clone(),
            username: username.to_owned(),
            password: std::sync::Mutex::new(zeroize::Zeroizing::new(password.to_owned())),
            unconfirmed: std::sync::Mutex::new(None),
            keep,
        };
        let engine = signer.sign_in().await?;
        Ok(Client::new(engine, signer))
    }
}

/// What a sign-in needs, kept so the client can sign in again by itself.
/// The engine keeps the same credentials to reconnect, so this adds no copy
/// that outlives the client.
struct Signer {
    handle: TenantHandle,
    username: String,
    /// Replaced by [`Client::change_password`].
    password: std::sync::Mutex<zeroize::Zeroizing<String>>,
    /// A new password whose change ended without an answer (the network
    /// failed after asking): the server may hold it. Tried if `password` is
    /// refused, and kept as the password if it signs in.
    unconfirmed: std::sync::Mutex<Option<zeroize::Zeroizing<String>>>,
    keep: Option<KeepState>,
}

impl Signer {
    async fn sign_in(&self) -> Result<DefaultClient> {
        let password = self.password.lock().expect("password lock").clone();
        let refused = match self.sign_in_as(&password).await {
            Err(e) if e.kind() == crate::ErrorKind::SignInRefused => e,
            other => return other,
        };
        let Some(candidate) = self.unconfirmed.lock().expect("password lock").take() else {
            return Err(refused);
        };
        let engine = self.sign_in_as(&candidate).await?;
        *self.password.lock().expect("password lock") = candidate;
        Ok(engine)
    }

    /// The change's outcome is unknown unless the server answered: a
    /// refusal means nothing changed, any other failure may have come after
    /// the change was made.
    fn note_change(&self, new: &str, outcome: &Result<()>) {
        use crate::ErrorKind::{InvalidArgument, RateLimited, SignInRefused, WeakPassword};
        let new = zeroize::Zeroizing::new(new.to_owned());
        match outcome {
            Ok(()) => {
                *self.password.lock().expect("password lock") = new;
                *self.unconfirmed.lock().expect("password lock") = None;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    SignInRefused | WeakPassword | RateLimited | InvalidArgument
                ) => {}
            Err(_) => *self.unconfirmed.lock().expect("password lock") = Some(new),
        }
    }

    async fn sign_in_as(&self, password: &str) -> Result<DefaultClient> {
        let username = self.username.as_str();
        let Some(KeepState { sink, store }) = self.keep.clone() else {
            return self.handle.sign_in(username, password).await;
        };
        let loaded = sink.load().map_err(Error::StateSink)?;
        let pending = sink.clone();
        let mut engine = self
            .handle
            .sign_in_kept(username, password, loaded, store, |bytes| async move {
                pending.save(&bytes).map_err(Error::StateSink)
            })
            .await?;
        // Saves now: a fresh identity, or the state a recovery from an older
        // one left, replaces what the sink held before anything is sent.
        engine.set_state_sink(sink).await?;
        Ok(engine)
    }
}

/// How often a receive that is waiting wakes while a sent message awaits
/// its receipt, so resends go on without other traffic (decision 0156).
/// Resends are paced in polls; this only makes sure polls happen.
pub(crate) const RESEND_TICK: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(not(target_arch = "wasm32"))]
async fn sleep(d: std::time::Duration) {
    tokio::time::sleep(d).await;
}

#[cfg(target_arch = "wasm32")]
async fn sleep(d: std::time::Duration) {
    gloo_timers::future::sleep(d).await;
}

/// The directory found this device's state older than one it had seen,
/// after sign-in (decision 0078): the engine refuses until signed in again.
fn rolled_back(e: &Error) -> bool {
    matches!(e, Error::Directory(DirResponse::RolledBack))
}

/// What arrives, in order. Within one delivery, `Unreadable` notices come
/// first, then the messages, then the `Delivered` notices.
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    Message(Message),
    /// A message from `from` arrived and could not be read: its content is
    /// lost to this device, for instance after an older backup was
    /// restored. Given once per sender until one of their messages reads
    /// again (decision 0156).
    Unreadable {
        from: Address,
    },
    /// A message this device sent arrived on `to`'s device: `id` is what
    /// [`Client::send`] returned (decision 0166). Given again if the app
    /// restarts before it asks for the next item, so mark it by id. A sent
    /// message has no other outcome: until this, it is on its way, and the
    /// server keeps it until the recipient's device takes it.
    Delivered {
        to: Address,
        id: String,
    },
    /// This device's sessions were discarded: its saved state was found
    /// older than one already seen, by the secure store's counter or by a
    /// record this device signed that the server showed, so the client kept
    /// its identity and dropped every session (decisions 0078 and 0163). The
    /// server cannot cause this by itself. Contacts' next messages start new
    /// sessions, and messages sent under the old ones are lost. Show one
    /// quiet line, such as "Some earlier messages can't be shown on this
    /// phone.", in the chats it affects (the `Unreadable` notices that
    /// follow name them); there is nothing for the user to do.
    SessionsReset,
}

/// A message, decrypted.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub from: Address,
    pub content: Content,
    /// Stable across redelivery: a message handed over again after a crash
    /// has the same id, so an app that stores by id stores it once.
    pub id: String,
}

/// One user signed in on one device. Cheap to clone; every clone is the
/// same client.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    address: Address,
    engine: Mutex<DefaultClient>,
    signer: Signer,
    /// What a poll returned and `next` has not yet given. Kept here rather
    /// than in a [`Messages`], so a dropped stream loses nothing: the
    /// engine counts a batch as handed over only once it is asked again.
    pending: Mutex<VecDeque<Incoming>>,
    /// A [`Incoming::SessionsReset`] owed to the stream: set at sign-in
    /// and on each sign-in again that discarded the sessions. A flag, not a
    /// push onto `pending`, which a waiting stream holds.
    reset_owed: std::sync::atomic::AtomicBool,
    closed: watch::Sender<bool>,
}

impl Client {
    fn new(engine: DefaultClient, signer: Signer) -> Client {
        let reset = discarded(&engine);
        Client {
            inner: Arc::new(Inner {
                reset_owed: std::sync::atomic::AtomicBool::new(reset),
                address: engine.address().clone(),
                engine: Mutex::new(engine),
                signer,
                pending: Mutex::new(VecDeque::new()),
                closed: watch::channel(false).0,
            }),
        }
    }

    /// The engine underneath, for tests and the head shims.
    #[doc(hidden)]
    pub fn engine(&self) -> &Mutex<DefaultClient> {
        &self.inner.engine
    }

    fn open(&self) -> Result<()> {
        if *self.inner.closed.borrow() {
            return Err(Error::InvalidArgument("the client is shut down"));
        }
        Ok(())
    }

    /// Change this user's password (decision 0169). Ask the person for their
    /// current password as well as the new one, so someone holding an
    /// unlocked phone cannot change it. Every other session ends: another
    /// device signing in needs the new password. A wrong `current` is
    /// [`SignInRefused`](crate::ErrorKind::SignInRefused) (or
    /// [`RateLimited`](crate::ErrorKind::RateLimited) after too many), a weak
    /// `new` is [`WeakPassword`](crate::ErrorKind::WeakPassword). This
    /// device carries on as it was; when it signs in again by itself it uses
    /// the new password. If the change fails without an answer (a network
    /// failure), the server may have made it: the device then tries the new
    /// password when the old one is refused, and the person should try the
    /// change again (refused as `SignInRefused` if it had gone through).
    pub async fn change_password(&self, current: &str, new: &str) -> Result<()> {
        self.open()?;
        let signer = &self.inner.signer;
        let outcome = signer
            .handle
            .change_password(&signer.username, current, new)
            .await;
        signer.note_change(new, &outcome);
        outcome
    }

    /// Sign in again in place of `engine`, after the directory caught an
    /// older state: the sink now holds the recovered one.
    async fn renew(&self, engine: &mut DefaultClient) -> Result<()> {
        *engine = self.inner.signer.sign_in().await?;
        if discarded(engine) {
            self.inner
                .reset_owed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// This device's address.
    pub fn address(&self) -> &Address {
        &self.inner.address
    }

    /// Look a username up in this tenant: its address, or `None`.
    pub async fn find(&self, username: &str) -> Result<Option<Address>> {
        self.open()?;
        let found = self.inner.engine.lock().await.find(username).await?;
        Ok(found.map(|contact| contact.address))
    }

    /// Send `content` to `to`: text (`client.send(&to, "hi")`), a location,
    /// a payment request or an app's own named data (decision 0159).
    /// Content that breaks a rule is refused with `InvalidArgument` and
    /// nothing is sent. Kept and resent until the recipient's device
    /// confirms it (decision 0156): once this returns `Ok`, do not send it
    /// again, even after a network failure.
    ///
    /// Returns the message's id. [`Incoming::Delivered`] names it when the
    /// recipient's device confirms it (decision 0166). Refused with
    /// `RateLimited` while too many sent messages still await their
    /// receipts; nothing is sent, so retry later.
    pub async fn send(&self, to: &Address, content: impl Into<Content>) -> Result<String> {
        let body = content::encode(&content.into()).map_err(Error::InvalidArgument)?;
        let body = body.as_slice();
        self.open()?;
        let mut engine = self.inner.engine.lock().await;
        match engine.send(to, body).await {
            Err(e) if rolled_back(&e) => {
                // Refused before anything was kept: send it on the new one.
                self.renew(&mut engine).await?;
                engine.send(to, body).await
            }
            other => other,
        }
    }

    /// What arrives, one at a time, in order. Run one loop per client; a
    /// send on the same client goes through while it waits.
    pub fn messages(&self) -> Messages {
        Messages {
            client: self.clone(),
        }
    }

    /// Stop: a wait in [`Messages::next`] ends, and later calls are
    /// refused. Returns once nothing more can be taken from the server.
    pub async fn shutdown(&self) {
        self.inner.closed.send_replace(true);
        drop(self.inner.engine.lock().await);
    }

    /// One poll: what it returned, or nothing; the signal to wait on; and
    /// whether anything sent awaits a receipt.
    async fn poll(&self) -> Result<(Vec<Incoming>, crate::MailSignal, bool)> {
        let mut engine = self.inner.engine.lock().await;
        let batch = match engine.drain().await {
            Err(e) if rolled_back(&e) => {
                self.renew(&mut engine).await?;
                engine.drain().await?
            }
            other => other?,
        };
        let mut items: Vec<Incoming> = engine
            .undecryptable()
            .into_iter()
            .map(|u| Incoming::Unreadable { from: u.from })
            .collect();
        items.extend(batch.into_iter().map(|m| {
            Incoming::Message(Message {
                from: m.from,
                content: content::decode(&m.plaintext),
                id: m.id,
            })
        }));
        items.extend(
            engine
                .delivered()
                .into_iter()
                .map(|(to, id)| Incoming::Delivered { to, id }),
        );
        Ok((items, engine.mail(), engine.unconfirmed_sends() > 0))
    }
}

/// Whether signing in discarded the sessions (decision 0078).
fn discarded(engine: &DefaultClient) -> bool {
    engine.restore_outcome() == crate::RestoreOutcome::SessionsDiscarded
}

/// What arrives at a [`Client`]; from [`Client::messages`].
pub struct Messages {
    client: Client,
}

impl Messages {
    /// The next thing to arrive, waiting for it; `None` once the client is
    /// shut down. An error (the network, say) is given once, and the next
    /// call tries again.
    pub async fn next(&mut self) -> Option<Result<Incoming>> {
        let inner = &self.client.inner;
        // Held across the wait, so two loops take turns.
        let mut pending = inner.pending.lock().await;
        let mut closed = inner.closed.subscribe();
        loop {
            if *closed.borrow_and_update() {
                return None;
            }
            // Before anything else: what arrives after a reset is read
            // under new sessions.
            if inner
                .reset_owed
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Some(Ok(Incoming::SessionsReset));
            }
            if let Some(item) = pending.pop_front() {
                return Some(Ok(item));
            }
            // Poll under the engine's lock; wait for mail outside it.
            let (mail, awaiting) = match self.client.poll().await {
                Err(e) => return Some(Err(e)),
                Ok((items, mail, awaiting)) => {
                    pending.extend(items);
                    (mail, awaiting)
                }
            };
            if pending.is_empty() {
                let tick = async {
                    if awaiting {
                        sleep(RESEND_TICK).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    _ = mail.wait() => {}
                    _ = closed.changed() => {}
                    _ = tick => {}
                }
            }
        }
    }
}

/// What the client keeps when a password change ends without an answer
/// (decision 0169). A lost answer cannot be made on demand over a real
/// server, so the change is made at the server directly and the client is
/// told its own attempt failed the way a lost answer fails.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    async fn tenant() -> Tenant {
        let server = tacenta_server::Server::bind(&tacenta_server::Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            close_tenant_lookup: true,
            ..tacenta_server::Config::default()
        })
        .await
        .unwrap();
        let endpoints = crate::Endpoints {
            directory: server.directory_addr().unwrap(),
            relay: server.relay_addr().unwrap(),
            accounts: server.accounts_addr().unwrap(),
            provisioning: server.provisioning_addr().unwrap(),
        };
        tokio::spawn(server.serve());
        let mut admin = tacenta_transport::AccountConnection::connect(endpoints.accounts)
            .await
            .unwrap();
        let tacenta_accounts::AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None))
    }

    /// A keychain in memory, and the state file in a temporary directory of
    /// its own, as a device keeps them.
    struct MemoryStore(std::sync::atomic::AtomicU64);

    impl crate::SecureStore for MemoryStore {
        fn wrap_key(&self) -> std::result::Result<[u8; 32], crate::SecureStoreError> {
            Ok([0x5a; 32])
        }
        fn rollback_counter(&self) -> std::result::Result<u64, crate::SecureStoreError> {
            Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn bump_rollback_counter(&self) -> std::result::Result<u64, crate::SecureStoreError> {
            Ok(self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
    }

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kept() -> (Dir, Option<KeepState>) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Dir(std::env::temp_dir().join(format!(
            "tacenta-facade-unit-{}-{nanos}",
            std::process::id()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        let keep = KeepState {
            sink: std::sync::Arc::new(crate::FileStateSink::new(dir.0.join("state"))),
            store: std::sync::Arc::new(MemoryStore(std::sync::atomic::AtomicU64::new(0))),
        };
        (dir, Some(keep))
    }

    fn lost_answer() -> Error {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "the answer was lost",
        ))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_change_with_no_answer_the_client_still_signs_itself_in() {
        let tenant = tenant().await;
        tenant.sign_up("alice", "alice old horse").await.unwrap();
        let (_dir, keep) = kept();
        let alice = tenant
            .sign_in("alice", "alice old horse", keep)
            .await
            .unwrap();
        let signer = &alice.inner.signer;

        // The server made the change; the client heard nothing back.
        signer
            .handle
            .change_password("alice", "alice old horse", "alice new horse")
            .await
            .unwrap();
        signer.note_change("alice new horse", &Err(lost_answer()));

        // Signing in again by itself (after a rollback, say), the stored
        // password is refused and the unconfirmed one is tried and kept.
        signer
            .sign_in()
            .await
            .expect("signed in with the new password");
        assert_eq!(signer.password.lock().unwrap().as_str(), "alice new horse");
        assert!(signer.unconfirmed.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_change_leaves_nothing_unconfirmed() {
        let tenant = tenant().await;
        tenant.sign_up("alice", "alice old horse").await.unwrap();
        let alice = tenant
            .sign_in("alice", "alice old horse", None)
            .await
            .unwrap();
        let refused = alice
            .change_password("not alice's password", "alice new horse")
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), crate::ErrorKind::SignInRefused);
        let signer = &alice.inner.signer;
        assert!(signer.unconfirmed.lock().unwrap().is_none());
        assert_eq!(signer.password.lock().unwrap().as_str(), "alice old horse");
    }
}
