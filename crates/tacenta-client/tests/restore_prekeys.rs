//! Decision 0078, decision 3b: what a restore does with the prekeys a state
//! carries, end to end against the in-process server.
//!
//! A restore that is detected as older (by the secure store's counter or by
//! the directory) takes neither the sessions nor the prekey store from the
//! state, publishes a new store, and replaces the directory's one-time pool;
//! it decides before it registers or provisions anything; a later older
//! verdict drops both and republishes. A restore of the latest state resumes
//! as before. The tests compare bundle bytes and handshake outcomes, never
//! prekey identifiers, because a new store numbers from the start again.
//!
//! "R" below is the set of bundles a device published before the state under
//! test was saved: every one-time bundle in its pool plus its multi-use one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rand::TryRngCore as _;
use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, Config as ClientConfig, DefaultClient, DeviceAddr, DirResponse, Error,
    RestoreOutcome, SecureStore, SecureStoreError,
};
use tacenta_core::crypto::{Address, CryptoProvider, DefaultProvider};
use tacenta_relay::{Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{AccountConnection, Connection, DirConnection};
use tacenta_wire::{Envelope, Kind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ------------------------------------------------------------------ harness

fn scratch_dir() -> PathBuf {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng.unwrap_err(), &mut b);
    std::env::temp_dir().join(format!("tacenta-restore-prekeys-{}", u64::from_le_bytes(b)))
}

struct Running {
    directory: SocketAddr,
    relay: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<std::io::Result<()>>,
    dir: PathBuf,
    /// The server's directory: tenant handles are bound and looked up here,
    /// since over the wire only provisioning binds one and only a caller in
    /// the tenant may look one up.
    state: Arc<Mutex<tacenta_directory::Directory>>,
}

impl Running {
    async fn start() -> Running {
        let dir = scratch_dir();
        let config = Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            database_url: None,
            data_dir: Some(dir.clone()),
            tls: None,
            snapshot_interval: None,
            relay_max_total_bytes: None,
            registration_max_per_hour: None,
            registration_policy: None,
            close_tenant_lookup: true,
            max_connections: None,
            user_signups_per_tenant_hour: None,
            open_tenant_signup: true,
        };
        let server = Server::bind(&config).await.unwrap();
        let directory = server.directory_addr().unwrap();
        let relay = server.relay_addr().unwrap();
        let accounts = server.accounts_addr().unwrap();
        let provisioning = server.provisioning_addr().unwrap();
        let state = server.directory_for_test();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(server.serve_until(async move {
            let _ = stopped.await;
        }));
        Running {
            directory,
            relay,
            accounts,
            provisioning,
            stop,
            handle,
            dir,
            state,
        }
    }

    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.handle.await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    fn cfg(&self, user: &str) -> ClientConfig {
        ClientConfig {
            directory: self.directory,
            relay: self.relay,
            user: user.into(),
            device: 1,
        }
    }

    fn acfg(&self, api_key: &str, who: &str) -> AccountConfig {
        AccountConfig {
            directory: self.directory,
            relay: self.relay,
            accounts: self.accounts,
            provisioning: self.provisioning,
            api_key: api_key.into(),
            identifier: who.into(),
            password: "hunter2!!".into(),
            device: 1,
        }
    }

    async fn tenant(&self, users: &[&str]) -> String {
        let mut admin = AccountConnection::connect(self.accounts).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for u in users {
            DefaultClient::sign_up(self.accounts, &api_key, u, "hunter2!!")
                .await
                .unwrap();
        }
        api_key
    }
}

/// A synthetic secure store: a fixed key and an in-memory counter.
struct TestStore {
    counter: AtomicU64,
}

impl TestStore {
    fn at(counter: u64) -> Arc<TestStore> {
        Arc::new(TestStore {
            counter: AtomicU64::new(counter),
        })
    }
    fn value(&self) -> u64 {
        self.counter.load(Ordering::SeqCst)
    }
}

impl SecureStore for TestStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        Ok([0x5a; 32])
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.value())
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.counter.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

fn addr(user: &str) -> DeviceAddr {
    DeviceAddr::new(user, 1)
}

async fn lookup(directory: SocketAddr, who: &str) -> Vec<u8> {
    let mut dir = DirConnection::connect(directory).await.unwrap();
    match dir.lookup(&addr(who)).await.unwrap() {
        DirResponse::Found { bundle, .. } => bundle,
        other => panic!("lookup: {other:?}"),
    }
}

/// [`lookup`] for a tenant handle, taken from the server's directory as a
/// lookup from inside the tenant would be (a one-time bundle included).
fn lookup_tenant(run: &Running, who: &str) -> Vec<u8> {
    let mut state = run.state.lock().unwrap();
    let (_, bundle) = state.lookup(&addr(who)).expect("registered");
    bundle.to_vec()
}

/// Every bundle the directory serves for `who` until the multi-use one
/// repeats: the one-time pool, then the multi-use bundle last.
async fn take_all(directory: SocketAddr, who: &str) -> Vec<Vec<u8>> {
    let mut seen = Vec::new();
    let mut prev = lookup(directory, who).await;
    for _ in 0..80 {
        let next = lookup(directory, who).await;
        if next == prev {
            seen.push(prev);
            return seen;
        }
        seen.push(prev);
        prev = next;
    }
    panic!("the pool did not end in the multi-use bundle");
}

/// A registered raw party that opens a session from given bundle bytes and
/// sends the first message through the relay.
struct Tester {
    party: DefaultProvider,
    relay: Connection,
    name: String,
}

impl Tester {
    async fn new(run: &Running, name: &str) -> Tester {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut party = DefaultProvider::generate(name, 1, &mut rng).unwrap();
        let bundle = CryptoProvider::publish_bundle(&mut party, &mut rng)
            .await
            .unwrap();
        if name.contains('/') {
            // A tenant handle, bound as provisioning binds one.
            let mut state = run.state.lock().unwrap();
            state.register(&addr(name), CryptoProvider::identity_key(&party), bundle);
        } else {
            let mut dir = DirConnection::connect(run.directory).await.unwrap();
            let out = dir
                .register(
                    &addr(name),
                    CryptoProvider::identity_key(&party),
                    bundle,
                    |ch| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err()),
                )
                .await
                .unwrap();
            assert_eq!(out, DirResponse::Registered);
        }
        let relay = Connection::connect_as(run.relay, &addr(name), |ch| {
            party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
        })
        .await
        .unwrap();
        Tester {
            party,
            relay,
            name: name.into(),
        }
    }

    /// Open a session to `to` from `bundle` and send `text` as its first
    /// message.
    async fn first_contact(&mut self, to: &str, bundle: &[u8], text: &[u8]) {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let peer = Address::new(to, 1);
        self.party
            .establish_session(&peer, bundle, &mut rng)
            .await
            .unwrap();
        let payload = self.party.encrypt(&peer, text, &mut rng).await.unwrap();
        let req = encode_request(&Request::Send {
            to: addr(to),
            envelope: Envelope {
                kind: Kind::Dm,
                payload,
            },
        });
        let resp = decode_response(&self.relay.request(&req).await.unwrap());
        assert!(
            matches!(resp, Some(Response::Ok)),
            "relay accepted: {resp:?}"
        );
    }
}

/// How many of `bundles` open a session at `who`: one first contact per
/// bundle from one registered tester, then one drain.
async fn opened_by(
    run: &Running,
    client: &mut DefaultClient,
    who: &str,
    bundles: &[Vec<u8>],
    tester: &str,
) -> usize {
    let mut t = Tester::new(run, tester).await;
    for (i, bundle) in bundles.iter().enumerate() {
        t.first_contact(who, bundle, format!("t-{i}").as_bytes())
            .await;
    }
    let got = client.drain().await.unwrap();
    got.iter().filter(|m| m.from.user == t.name).count()
}

/// Bob connected with a store, the bundles he published (R), and a peer he
/// has sent to.
struct Fixture {
    run: Running,
    store: Arc<TestStore>,
    bob: DefaultClient,
    alice: DefaultClient,
    r: Vec<Vec<u8>>,
}

async fn fixture() -> Fixture {
    let run = Running::start().await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let r = take_all(run.directory, "+bob").await;
    assert_eq!(r.len(), 33, "32 one-time bundles and the multi-use one");
    let alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    Fixture {
        run,
        store,
        bob,
        alice,
        r,
    }
}

/// A directory proxy that logs the first byte (the request tag) of every
/// frame a client sends. It can close a connection, without forwarding or
/// answering, when it sees a given tag; or answer a given tag itself with
/// `Unregistered`, as a directory that holds no record for the device would.
/// It can also lie (decision 0163): answer a request with whatever a closure
/// makes of it, and hand a connection a challenge of its choosing in place
/// of the server's.
#[derive(Clone)]
struct Proxy {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<(&'static str, u8)>>>,
    /// (tag, how many more times to close on it).
    kill: Arc<Mutex<Vec<(u8, u32)>>>,
    /// (tag, how many more times to answer it with `Unregistered`).
    unregistered: Arc<Mutex<Vec<(u8, u32)>>>,
    /// Answers the proxy gives itself: the request's bytes in, a response's
    /// bytes out, or `None` to forward the request.
    answer: Arc<Mutex<Option<Lie>>>,
    /// Challenges to hand the next connections in place of the server's.
    challenges: Arc<Mutex<Vec<Vec<u8>>>>,
}

type Lie = Box<dyn FnMut(&[u8]) -> Option<Vec<u8>> + Send>;

fn take_one(rules: &Mutex<Vec<(u8, u32)>>, tag: u8) -> bool {
    let mut rules = rules.lock().unwrap();
    match rules.iter_mut().find(|(t, n)| *t == tag && *n > 0) {
        Some(entry) => {
            entry.1 -= 1;
            true
        }
        None => false,
    }
}

impl Proxy {
    async fn start(
        name: &'static str,
        upstream: SocketAddr,
        log: Arc<Mutex<Vec<(&'static str, u8)>>>,
    ) -> Proxy {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy {
            addr: listener.local_addr().unwrap(),
            log,
            kill: Arc::new(Mutex::new(Vec::new())),
            unregistered: Arc::new(Mutex::new(Vec::new())),
            answer: Arc::new(Mutex::new(None)),
            challenges: Arc::new(Mutex::new(Vec::new())),
        };
        let p = proxy.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let p = p.clone();
                tokio::spawn(async move {
                    let Ok(server) = tokio::net::TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (mut cr, cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let cw = Arc::new(tokio::sync::Mutex::new(cw));
                    let down_writer = cw.clone();
                    let mut swap = p.challenges.lock().unwrap().pop();
                    let down = tokio::spawn(async move {
                        loop {
                            let mut len = [0u8; 4];
                            if sr.read_exact(&mut len).await.is_err() {
                                break;
                            }
                            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                            if sr.read_exact(&mut body).await.is_err() {
                                break;
                            }
                            // The first frame down is the challenge.
                            if let Some(challenge) = swap.take() {
                                len = (challenge.len() as u32).to_be_bytes();
                                body = challenge;
                            }
                            let mut w = down_writer.lock().await;
                            if w.write_all(&len).await.is_err() || w.write_all(&body).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    loop {
                        let mut len = [0u8; 4];
                        if cr.read_exact(&mut len).await.is_err() {
                            break;
                        }
                        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                        if cr.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        let tag = body.first().copied().unwrap_or(0);
                        p.log.lock().unwrap().push((name, tag));
                        if take_one(&p.kill, tag) {
                            break;
                        }
                        let lie = p.answer.lock().unwrap().as_mut().and_then(|f| f(&body));
                        if let Some(lie) = lie {
                            let mut w = cw.lock().await;
                            if w.write_all(&(lie.len() as u32).to_be_bytes())
                                .await
                                .is_err()
                                || w.write_all(&lie).await.is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        if take_one(&p.unregistered, tag) {
                            // Tag 9 is `Unregistered` (tacenta_directory::protocol).
                            let mut w = cw.lock().await;
                            if w.write_all(&1u32.to_be_bytes()).await.is_err()
                                || w.write_all(&[9]).await.is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        if sw.write_all(&len).await.is_err() || sw.write_all(&body).await.is_err() {
                            break;
                        }
                    }
                    down.abort();
                });
            }
        });
        proxy
    }

    fn kill_on(&self, tag: u8, times: u32) {
        self.kill.lock().unwrap().push((tag, times));
    }

    fn answer_unregistered_on(&self, tag: u8, times: u32) {
        self.unregistered.lock().unwrap().push((tag, times));
    }

    /// Answer requests with `lie` from now on (it returns `None` to let one
    /// through).
    fn lie(&self, lie: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static) {
        *self.answer.lock().unwrap() = Some(Box::new(lie));
    }

    fn stop_lying(&self) {
        *self.answer.lock().unwrap() = None;
    }

    /// Hand the next connection `challenge` in place of the server's.
    fn swap_next_challenge(&self, challenge: Vec<u8>) {
        self.challenges.lock().unwrap().push(challenge);
    }
}

/// Directory request tags (`tacenta_directory::protocol`).
const REGISTER: u8 = 1;
const DEPOSIT: u8 = 6;
const WITNESS: u8 = 7;
const WITNESS_ANCHOR: u8 = 8;
const WITNESS_RECORD: u8 = 10;
/// `Request::Send` on the relay (tacenta_relay::protocol).
const RELAY_SEND: u8 = 1;

// -------------------------------------------------------------------- tests

/// Counter-detected older restore: every bundle published before the save
/// stops opening a session, and the new pool opens them (which also shows the
/// refusals left the new store as it was, although its identifiers start
/// again from the beginning).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_sealed_restore_makes_every_earlier_bundle_unusable() {
    let mut f = fixture().await;
    f.bob.send(&addr("+alice"), b"b-0").await.unwrap();
    let blob_old = f.bob.export_state_sealed().await.unwrap();
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    drop(f.bob);

    let mut bob =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob_old, f.store.clone())
            .await
            .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    assert!(
        !bob.has_open_session(&addr("+alice")),
        "the state's sessions were not taken"
    );
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &f.r, "+tester").await,
        0,
        "a bundle from before the save still opened a session"
    );

    let new_pool = take_all(f.run.directory, "+bob").await;
    assert_eq!(new_pool.len(), 33);
    assert!(
        new_pool.iter().all(|b| !f.r.contains(b)),
        "the directory served a bundle from before the save"
    );
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &new_pool, "+tester2").await,
        33,
        "every bundle of the new store opens a session"
    );
    let _ = f.alice;
    f.run.shutdown().await;
}

/// Control: restoring the latest sealed state resumes as before: the prekeys, the
/// multi-use bundle bytes and the sessions are as they were. The state was
/// encrypted, so this is also the round trip of the encryption.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_latest_sealed_restore_resumes_as_before() {
    let mut f = fixture().await;
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(f.alice.receive().await.unwrap()[0].plaintext, b"b-1");
    let blob_latest = f.bob.export_state_sealed().await.unwrap();
    // The sealed state is encrypted, not only authenticated: no 16 bytes of
    // the plain state (the identity key, the sessions, the prekeys) are in it.
    let plain = f.bob.export_state().await.unwrap();
    assert!(plain.len() > 1000, "a plain state of {} bytes", plain.len());
    let shared = plain[3..]
        .as_chunks::<16>()
        .0
        .iter()
        .filter(|c| blob_latest.windows(16).any(|w| w == c.as_slice()))
        .count();
    assert_eq!(shared, 0, "pieces of the plain state in the sealed one");
    drop(f.bob);

    let mut bob =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob_latest, f.store.clone())
            .await
            .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
    assert!(bob.has_open_session(&addr("+alice")));
    assert_eq!(
        take_all(f.run.directory, "+bob").await.last(),
        f.r.last(),
        "the multi-use bundle is unchanged"
    );
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &f.r, "+tester").await,
        33
    );
    f.alice.send(&addr("+bob"), b"a-1").await.unwrap();
    let got = bob.drain().await.unwrap();
    assert_eq!(got[0].plaintext, b"a-1", "the session continued");
    f.run.shutdown().await;
}

/// Decision 0165: a restore registers the same bundle, which keeps the pool,
/// then deposits, which replaces it. After two restores the device has
/// trimmed the first batch from its store (decision 0161), so the directory
/// must serve only the latest batch and the multi-use bundle, and each of
/// them opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_restore_deposit_replaces_the_pool() {
    let f = fixture().await;
    let mut blob = f.bob.export_state_sealed().await.unwrap();
    drop(f.bob);
    let mut bob = None;
    for _ in 0..2 {
        drop(bob.take());
        let b =
            DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob, f.store.clone())
                .await
                .unwrap();
        assert_eq!(b.restore_outcome(), RestoreOutcome::Resumed);
        blob = b.export_state_sealed().await.unwrap();
        bob = Some(b);
    }
    let mut bob = bob.unwrap();
    let served = take_all(f.run.directory, "+bob").await;
    assert_eq!(served.len(), 33, "the latest batch and the multi-use one");
    assert_eq!(
        served.last(),
        f.r.last(),
        "the multi-use bundle is unchanged"
    );
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &served, "+tester").await,
        33
    );
    f.run.shutdown().await;
}

/// The restore witnesses before it registers or deposits anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_restore_witnesses_before_it_registers() {
    let f = fixture().await;
    let blob = f.bob.export_state_sealed().await.unwrap();
    drop(f.bob);
    let log = Arc::new(Mutex::new(Vec::new()));
    let proxy = Proxy::start("dir", f.run.directory, log.clone()).await;
    let cfg = ClientConfig {
        directory: proxy.addr,
        ..f.run.cfg("+bob")
    };
    let _bob = DefaultClient::connect_with_state_sealed(&cfg, &blob, f.store.clone())
        .await
        .unwrap();
    let tags: Vec<u8> = log.lock().unwrap().iter().map(|(_, t)| *t).collect();
    let first_witness = tags
        .iter()
        .position(|t| *t == WITNESS_RECORD)
        .expect("a witness was sent");
    let first_publish = tags
        .iter()
        .position(|t| *t == REGISTER || *t == DEPOSIT)
        .expect("a bundle was registered");
    assert!(
        first_witness < first_publish,
        "registered before witnessing: {tags:?}"
    );
    let _ = f.alice;
    f.run.shutdown().await;
}

/// Account path: the sealed sign-in witnesses before it provisions, and an
/// older state provisions a new store (new multi-use bundle bytes), so the
/// bundle from before the save no longer opens a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_sealed_sign_in_witnesses_first_and_provisions_a_new_store() {
    let run = Running::start().await;
    let api_key = run.tenant(&["alice", "bob"]).await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::sign_in(&run.acfg(&api_key, "bob"))
        .await
        .unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let before = lookup_tenant(&run, "acme/bob");
    let blob_old = bob.export_state_sealed().await.unwrap();
    let _alice = DefaultClient::sign_in(&run.acfg(&api_key, "alice"))
        .await
        .unwrap();
    bob.send(&addr("acme/alice"), b"b-1").await.unwrap();
    drop(bob);

    let log = Arc::new(Mutex::new(Vec::new()));
    let dir = Proxy::start("dir", run.directory, log.clone()).await;
    let prov = Proxy::start("prov", run.provisioning, log.clone()).await;
    let cfg = AccountConfig {
        directory: dir.addr,
        provisioning: prov.addr,
        ..run.acfg(&api_key, "bob")
    };
    let mut bob = DefaultClient::sign_in_with_state_sealed(&cfg, &blob_old, store.clone())
        .await
        .unwrap();
    let entries = log.lock().unwrap().clone();
    let first_witness = entries
        .iter()
        .position(|(s, t)| *s == "dir" && *t == WITNESS_RECORD)
        .expect("a witness was sent");
    let first_provision = entries
        .iter()
        .position(|(s, _)| *s == "prov")
        .expect("provisioned");
    assert!(
        first_witness < first_provision,
        "provisioned before witnessing: {entries:?}"
    );

    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    let after = lookup_tenant(&run, "acme/bob");
    assert_ne!(after, before, "the multi-use bundle was replaced");
    assert_eq!(
        opened_by(&run, &mut bob, "acme/bob", &[before], "acme/tester").await,
        0
    );
    assert_eq!(
        opened_by(&run, &mut bob, "acme/bob", &[after], "acme/tester2").await,
        1
    );
    run.shutdown().await;
}

/// A later older verdict (`checkpoint`): two clients restore one state, the
/// first moves the directory's anchor, the second is told `RolledBack`.
/// Afterwards no earlier bundle opens a session at the second, and the pool
/// serves only new bundles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_older_verdict_replaces_the_prekeys_and_the_pool() {
    let mut f = fixture().await;
    f.bob.send(&addr("+alice"), b"b-0").await.unwrap();
    let blob = f.bob.export_state_sealed().await.unwrap();
    let counter = f.store.value();
    drop(f.bob);
    let _carol = DefaultClient::connect(&f.run.cfg("+carol")).await.unwrap();

    let mut first =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob, TestStore::at(counter))
            .await
            .unwrap();
    let second_store = TestStore::at(counter);
    let mut second =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob, second_store.clone())
            .await
            .unwrap();
    assert_eq!(second.restore_outcome(), RestoreOutcome::Resumed);
    assert!(second.has_open_session(&addr("+alice")));
    // A new peer moves the first copy's generation on.
    first.send(&addr("+carol"), b"b-1").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    assert_eq!(second.checkpoint().await.unwrap(), DirResponse::RolledBack);
    assert_eq!(second.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    assert!(
        !second.has_open_session(&addr("+alice")),
        "every session was discarded"
    );
    assert_eq!(
        opened_by(&f.run, &mut second, "+bob", &f.r, "+tester").await,
        0
    );
    let pool = take_all(f.run.directory, "+bob").await;
    assert_eq!(pool.len(), 33);
    assert!(pool.iter().all(|b| !f.r.contains(b)));

    // The generation was raised: the state saved now restores as current.
    let saved = second.export_state_sealed().await.unwrap();
    drop(second);
    let again = DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &saved, second_store)
        .await
        .unwrap();
    assert_eq!(again.restore_outcome(), RestoreOutcome::Resumed);
    let _ = f.alice;
    f.run.shutdown().await;
}

/// After a directory-detected older restore the client adopts a generation
/// the directory accepts, so the state it saves next restores as current,
/// with the prekeys it published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_saved_after_recovery_restores_as_current() {
    let mut f = fixture().await;
    let blob_old = f.bob.export_state_sealed().await.unwrap();
    let counter = f.store.value();
    // A new peer moves the generation; the witness records it.
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(f.bob.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(f.bob);

    // The counter comes back with the state, so only the directory sees it.
    let store = TestStore::at(counter);
    let bob =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob_old, store.clone())
            .await
            .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    let published = take_all(f.run.directory, "+bob").await;
    let saved = bob.export_state_sealed().await.unwrap();
    drop(bob);

    let mut bob = DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &saved, store)
        .await
        .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &published, "+tester").await,
        published.len(),
        "the recovered store's bundles still open sessions after a restart from the latest state"
    );
    let _ = f.alice;
    f.run.shutdown().await;
}

/// A failure at each step of an older restore (the connection closes at
/// register, at deposit, or the relay is unreachable), then a retry from the
/// same state: the end state is the same, and no earlier bundle is served or
/// opens a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_restore_interrupted_at_each_step_repeats_cleanly() {
    for step in ["register", "deposit", "relay"] {
        let mut f = fixture().await;
        let blob_old = f.bob.export_state_sealed().await.unwrap();
        f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
        drop(f.bob);

        let log = Arc::new(Mutex::new(Vec::new()));
        let proxy = Proxy::start("dir", f.run.directory, log.clone()).await;
        let mut cfg = ClientConfig {
            directory: proxy.addr,
            ..f.run.cfg("+bob")
        };
        match step {
            "register" => proxy.kill_on(REGISTER, 1),
            "deposit" => proxy.kill_on(DEPOSIT, 1),
            _ => {
                let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                cfg.relay = closed.local_addr().unwrap();
                drop(closed);
            }
        }
        let interrupted =
            DefaultClient::connect_with_state_sealed(&cfg, &blob_old, f.store.clone()).await;
        drop(interrupted);

        let mut bob = DefaultClient::connect_with_state_sealed(
            &f.run.cfg("+bob"),
            &blob_old,
            f.store.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            bob.restore_outcome(),
            RestoreOutcome::SessionsDiscarded,
            "{step}"
        );
        let pool = take_all(f.run.directory, "+bob").await;
        assert!(
            pool.iter().all(|b| !f.r.contains(b)),
            "{step}: earlier bundle served"
        );
        assert_eq!(
            opened_by(&f.run, &mut bob, "+bob", &f.r, "+tester").await,
            0,
            "{step}"
        );
        let _ = f.alice;
        f.run.shutdown().await;
    }
}

/// A later older verdict whose republish fails: the prekeys are already gone
/// (earlier bundles open nothing at once), and the next reconnect republishes
/// a new pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_verdict_whose_republish_fails_retries_on_reconnect() {
    let f = fixture().await;
    let blob = f.bob.export_state_sealed().await.unwrap();
    let counter = f.store.value();
    drop(f.bob);

    let log = Arc::new(Mutex::new(Vec::new()));
    let proxy = Proxy::start("dir", f.run.directory, log.clone()).await;
    let cfg = ClientConfig {
        directory: proxy.addr,
        ..f.run.cfg("+bob")
    };
    let mut first =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob, TestStore::at(counter))
            .await
            .unwrap();
    let mut second = DefaultClient::connect_with_state_sealed(&cfg, &blob, TestStore::at(counter))
        .await
        .unwrap();
    first.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    proxy.kill_on(REGISTER, 1);
    assert_eq!(second.checkpoint().await.unwrap(), DirResponse::RolledBack);
    // The pool still holds what the restore deposited, but none opens a
    // session now.
    let still = take_all(f.run.directory, "+bob").await;
    assert_eq!(
        opened_by(&f.run, &mut second, "+bob", &still, "+tester").await,
        0
    );

    second.reconnect().await.unwrap();
    let pool = take_all(f.run.directory, "+bob").await;
    assert_eq!(pool.len(), 33, "republished on reconnect");
    assert!(pool.iter().all(|b| !f.r.contains(b) && !still.contains(b)));
    assert_eq!(
        opened_by(&f.run, &mut second, "+bob", &pool, "+tester2").await,
        33
    );
    let _ = f.alice;
    f.run.shutdown().await;
}

/// Account path, later older verdict: the prekeys are dropped, the client
/// refuses traffic until it signs in again from a saved state, and the
/// directory still refuses a raw registration of the account handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_client_signs_in_again_after_a_later_older_verdict() {
    let run = Running::start().await;
    let api_key = run.tenant(&["alice", "bob"]).await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::sign_in(&run.acfg(&api_key, "bob"))
        .await
        .unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let before = lookup_tenant(&run, "acme/bob");
    let blob = bob.export_state_sealed().await.unwrap();
    let counter = store.value();
    drop(bob);
    let _alice = DefaultClient::sign_in(&run.acfg(&api_key, "alice"))
        .await
        .unwrap();

    let mut first = DefaultClient::sign_in_with_state_sealed(
        &run.acfg(&api_key, "bob"),
        &blob,
        TestStore::at(counter),
    )
    .await
    .unwrap();
    let second_store = TestStore::at(counter);
    let mut second = DefaultClient::sign_in_with_state_sealed(
        &run.acfg(&api_key, "bob"),
        &blob,
        second_store.clone(),
    )
    .await
    .unwrap();
    first.send(&addr("acme/alice"), b"b-1").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    // A first contact made against the bundle the directory serves.
    let mut t = Tester::new(&run, "acme/tester").await;
    t.first_contact("acme/bob", &before, b"t-0").await;

    assert_eq!(second.checkpoint().await.unwrap(), DirResponse::RolledBack);
    assert_eq!(second.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    assert!(matches!(
        second.send(&addr("acme/alice"), b"b-2").await,
        Err(Error::Directory(DirResponse::RolledBack))
    ));
    assert!(matches!(
        second.drain().await,
        Err(Error::Directory(DirResponse::RolledBack))
    ));

    // The account-handle guard is unchanged.
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut party = DefaultProvider::generate("x", 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut party, &mut rng)
        .await
        .unwrap();
    let mut dir = DirConnection::connect(run.directory).await.unwrap();
    let out = dir
        .register(
            &addr("acme/bob"),
            CryptoProvider::identity_key(&party),
            bundle,
            |ch| party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err()),
        )
        .await
        .unwrap();
    assert_eq!(out, DirResponse::ReservedHandle);

    // Save and sign in again: a new store is provisioned, the contact made
    // against the old bundle does not open, and a new one does.
    let saved = second.export_state_sealed().await.unwrap();
    drop(second);
    let mut bob =
        DefaultClient::sign_in_with_state_sealed(&run.acfg(&api_key, "bob"), &saved, second_store)
            .await
            .unwrap();
    let after = lookup_tenant(&run, "acme/bob");
    assert_ne!(after, before);
    let got = bob.drain().await.unwrap();
    assert!(got.iter().all(|m| m.from.user != "acme/tester"), "{got:?}");
    assert_eq!(
        opened_by(&run, &mut bob, "acme/bob", &[after], "acme/tester2").await,
        1
    );
    run.shutdown().await;
}

/// The opt-in `checkpoint` on an unsealed client: an older verdict replaces
/// the prekeys there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsealed_checkpoint_with_an_older_verdict_replaces_the_prekeys() {
    let run = Running::start().await;
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    let r = take_all(run.directory, "+bob").await;
    let blob = bob.export_state().await.unwrap();
    let _alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    bob.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(bob.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(bob);

    let mut bob = DefaultClient::connect_with_state(&run.cfg("+bob"), &blob)
        .await
        .unwrap();
    assert_eq!(bob.checkpoint().await.unwrap(), DirResponse::RolledBack);
    assert_eq!(opened_by(&run, &mut bob, "+bob", &r, "+tester").await, 0);
    let pool = take_all(run.directory, "+bob").await;
    assert!(pool.iter().all(|b| !r.contains(b)));
    run.shutdown().await;
}

/// Decision 0163, rule 5: a directory that closes the connection on the
/// request it does not know gives no verdict, never an unsigned "older".
/// Another copy of the state has moved the directory on; the restore against
/// the old directory resumes (the residual: an old directory catches no copy),
/// sends neither of the older witness requests, and works as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_without_the_record_request_gives_no_verdict() {
    let mut f = fixture().await;
    let blob_old = f.bob.export_state_sealed().await.unwrap();
    let counter = f.store.value();
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(f.bob.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(f.bob);

    let log = Arc::new(Mutex::new(Vec::new()));
    let proxy = Proxy::start("dir", f.run.directory, log.clone()).await;
    proxy.kill_on(WITNESS_RECORD, u32::MAX);
    let cfg = ClientConfig {
        directory: proxy.addr,
        ..f.run.cfg("+bob")
    };
    let store = TestStore::at(counter);
    let mut bob = DefaultClient::connect_with_state_sealed(&cfg, &blob_old, store.clone())
        .await
        .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
    let tags: Vec<u8> = log.lock().unwrap().iter().map(|(_, t)| *t).collect();
    assert!(tags.contains(&WITNESS_RECORD), "{tags:?}");
    assert!(
        !tags.contains(&WITNESS) && !tags.contains(&WITNESS_ANCHOR),
        "an unsigned witness was sent: {tags:?}"
    );
    assert!(matches!(bob.checkpoint().await, Err(Error::Protocol(_))));
    assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
    // It still works: a peer's first contact opens.
    assert_eq!(
        opened_by(&f.run, &mut bob, "+bob", &f.r[..1], "+tester").await,
        1
    );
    let _ = f.alice;
    f.run.shutdown().await;
}

/// A restart from a state saved before the last send is detected as older,
/// so the prekeys are replaced: a first contact a new peer sent against the
/// old pool before the restart does not open. (The behaviour saving after
/// every send avoids; see the next test.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_from_a_state_saved_before_the_last_send_replaces_the_prekeys() {
    let mut f = fixture().await;
    let saved = f.bob.export_state_sealed().await.unwrap();
    let mut t = Tester::new(&f.run, "+dave").await;
    t.first_contact("+bob", &f.r[0], b"d-first").await;
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    drop(f.bob);

    let mut bob =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &saved, f.store.clone())
            .await
            .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    let got = bob.drain().await.unwrap();
    assert!(got.iter().all(|m| m.from.user != "+dave"), "{got:?}");
    let _ = f.alice;
    f.run.shutdown().await;
}

/// A restart from the state saved after the last send resumes as before:
/// one-time and last-resort first contacts queued across it open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_from_the_latest_state_resumes_queued_first_contacts() {
    let mut f = fixture().await;
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    let saved = f.bob.export_state_sealed().await.unwrap();
    let mut one_time = Tester::new(&f.run, "+dave").await;
    one_time.first_contact("+bob", &f.r[0], b"d-first").await;
    let mut last_resort = Tester::new(&f.run, "+carol").await;
    last_resort
        .first_contact("+bob", f.r.last().unwrap(), b"c-first")
        .await;
    drop(f.bob);

    let mut bob =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &saved, f.store.clone())
            .await
            .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
    let got = bob.drain().await.unwrap();
    let mut texts: Vec<_> = got
        .iter()
        .map(|m| String::from_utf8_lossy(&m.plaintext).into_owned())
        .collect();
    texts.sort();
    assert_eq!(texts, ["c-first", "d-first"]);
    let _ = f.alice;
    f.run.shutdown().await;
}

/// Account path, a state whose first witness gets no verdict (here the
/// directory answers `Unregistered` once): the restored bundle is provisioned,
/// the witness after provisioning reports the state as older, and the client
/// then drops the restored prekeys and provisions a new store with the same
/// sign-in before it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_restore_found_older_after_provisioning_provisions_again() {
    let run = Running::start().await;
    let api_key = run.tenant(&["alice", "bob"]).await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::sign_in(&run.acfg(&api_key, "bob"))
        .await
        .unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let before = lookup_tenant(&run, "acme/bob");
    let blob = bob.export_state_sealed().await.unwrap();
    let counter = store.value();
    drop(bob);
    let _alice = DefaultClient::sign_in(&run.acfg(&api_key, "alice"))
        .await
        .unwrap();
    // Another copy of the same state moves the directory's generation on.
    let mut first = DefaultClient::sign_in_with_state_sealed(
        &run.acfg(&api_key, "bob"),
        &blob,
        TestStore::at(counter),
    )
    .await
    .unwrap();
    first.send(&addr("acme/alice"), b"b-1").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    let log = Arc::new(Mutex::new(Vec::new()));
    let dir = Proxy::start("dir", run.directory, log.clone()).await;
    let prov = Proxy::start("prov", run.provisioning, log.clone()).await;
    dir.answer_unregistered_on(WITNESS_RECORD, 1);
    let cfg = AccountConfig {
        directory: dir.addr,
        provisioning: prov.addr,
        ..run.acfg(&api_key, "bob")
    };
    let mut bob = DefaultClient::sign_in_with_state_sealed(&cfg, &blob, TestStore::at(counter))
        .await
        .unwrap();
    let provisions = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(s, _)| *s == "prov")
        .count();
    assert!(
        provisions >= 2,
        "provisioned again: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    let after = lookup_tenant(&run, "acme/bob");
    assert_ne!(
        after, before,
        "the restored multi-use bundle is no longer served"
    );
    assert_eq!(
        opened_by(&run, &mut bob, "acme/bob", &[before], "acme/tester").await,
        0
    );
    assert_eq!(
        opened_by(&run, &mut bob, "acme/bob", &[after], "acme/tester2").await,
        1
    );
    run.shutdown().await;
}

/// A later older verdict whose deposit fails: the pool stays empty (the new
/// multi-use bundle is served), the republish stays pending, `checkpoint`
/// reports the failed retry as its error, and `reconnect` completes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_verdict_whose_deposit_fails_is_reported_and_repeated() {
    let f = fixture().await;
    let blob = f.bob.export_state_sealed().await.unwrap();
    let counter = f.store.value();
    drop(f.bob);

    let log = Arc::new(Mutex::new(Vec::new()));
    let proxy = Proxy::start("dir", f.run.directory, log.clone()).await;
    let cfg = ClientConfig {
        directory: proxy.addr,
        ..f.run.cfg("+bob")
    };
    let mut first =
        DefaultClient::connect_with_state_sealed(&f.run.cfg("+bob"), &blob, TestStore::at(counter))
            .await
            .unwrap();
    let mut second = DefaultClient::connect_with_state_sealed(&cfg, &blob, TestStore::at(counter))
        .await
        .unwrap();
    first.send(&addr("+alice"), b"b-1").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    proxy.kill_on(DEPOSIT, 2);
    assert_eq!(second.checkpoint().await.unwrap(), DirResponse::RolledBack);
    let pool = take_all(f.run.directory, "+bob").await;
    assert_eq!(pool.len(), 1, "only the new multi-use bundle is served");
    assert!(!f.r.contains(&pool[0]));
    assert!(
        second.checkpoint().await.is_err(),
        "the failed retry is reported"
    );

    second.reconnect().await.unwrap();
    let pool = take_all(f.run.directory, "+bob").await;
    assert_eq!(pool.len(), 33, "deposited on the next retry");
    assert!(pool.iter().all(|b| !f.r.contains(b)));
    let _ = f.alice;
    f.run.shutdown().await;
}

/// A relay proxy that cuts the connection at the first acknowledgement and
/// then refuses every connection until `up` is set again: the poll that
/// decrypted a message cannot be acknowledged, and the reconnect fails too.
async fn ack_cutting_proxy(relay: SocketAddr) -> (SocketAddr, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::AtomicBool;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let up = Arc::new(AtomicBool::new(true));
    let shared = up.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            if !shared.load(Ordering::SeqCst) {
                drop(client);
                continue;
            }
            let Ok(upstream) = tokio::net::TcpStream::connect(relay).await else {
                continue;
            };
            let up = shared.clone();
            tokio::spawn(async move {
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = upstream.into_split();
                let outbound = async move {
                    loop {
                        let len = cr.read_u32().await?;
                        let mut frame = vec![0; len as usize];
                        cr.read_exact(&mut frame).await?;
                        if matches!(
                            tacenta_relay::decode_request(&frame),
                            Some(Request::Ack { .. })
                        ) {
                            up.store(false, Ordering::SeqCst);
                            return Ok::<(), std::io::Error>(());
                        }
                        sw.write_u32(len).await?;
                        sw.write_all(&frame).await?;
                    }
                };
                let inbound = async move {
                    loop {
                        let len = sr.read_u32().await?;
                        let mut frame = vec![0; len as usize];
                        sr.read_exact(&mut frame).await?;
                        if frame.is_empty() {
                            return Ok::<(), std::io::Error>(());
                        }
                        cw.write_u32(len).await?;
                        cw.write_all(&frame).await?;
                    }
                };
                tokio::select! {
                    _ = outbound => {}
                    _ = inbound => {}
                }
            });
        }
    });
    (addr, up)
}

/// A message decrypted before a later rollback verdict reaches the
/// application on an account client, and `drain` refuses after the verdict
/// until a new sign-in. With the acknowledgement owed to the next poll
/// (decision 0151), a failed acknowledgement no longer stands between the
/// decrypt and the return: the drain that decrypts it returns it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_held_at_a_later_verdict_is_returned_before_drain_refuses() {
    let run = Running::start().await;
    let api_key = run.tenant(&["alice", "bob", "carol"]).await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::sign_in(&run.acfg(&api_key, "bob"))
        .await
        .unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let before = lookup_tenant(&run, "acme/bob");
    let blob = bob.export_state_sealed().await.unwrap();
    let counter = store.value();
    drop(bob);
    let _alice = DefaultClient::sign_in(&run.acfg(&api_key, "alice"))
        .await
        .unwrap();
    let _carol = DefaultClient::sign_in(&run.acfg(&api_key, "carol"))
        .await
        .unwrap();

    let mut first = DefaultClient::sign_in_with_state_sealed(
        &run.acfg(&api_key, "bob"),
        &blob,
        TestStore::at(counter),
    )
    .await
    .unwrap();
    let (proxied, up) = ack_cutting_proxy(run.relay).await;
    let mut cfg = run.acfg(&api_key, "bob");
    cfg.relay = proxied;
    let mut second = DefaultClient::sign_in_with_state_sealed(&cfg, &blob, TestStore::at(counter))
        .await
        .unwrap();
    // Two new sessions, so the saved state stays older than this one even
    // after the other client opens the first contact below (one more).
    first.send(&addr("acme/alice"), b"b-1").await.unwrap();
    first.send(&addr("acme/carol"), b"b-2").await.unwrap();
    assert_eq!(first.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(first);

    let mut t = Tester::new(&run, "acme/tester").await;
    t.first_contact("acme/bob", &before, b"t-0").await;

    // The poll decrypts t-0 and returns it; its acknowledgement waits.
    let held = second.drain().await.unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].from.user, "acme/tester");
    assert_eq!(held[0].plaintext, b"t-0");
    up.store(true, Ordering::SeqCst);

    assert_eq!(second.checkpoint().await.unwrap(), DirResponse::RolledBack);
    assert!(matches!(
        second.drain().await,
        Err(Error::Directory(DirResponse::RolledBack))
    ));
    run.shutdown().await;
}

/// **A resend is not reported as a loss.** A sender whose connection dies
/// before the relay's reply sends the same ciphertext again. The relay stores
/// it once, so the recipient gets the message once and nothing is reported
/// as undecryptable. Stored twice, the second copy would not decrypt and the
/// app would be told a message was lost (decision 0152).
#[tokio::test]
async fn a_resent_ciphertext_is_delivered_once_and_not_reported() {
    let run = Running::start().await;
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    let mut t = Tester::new(&run, "+tester").await;
    let bundle = lookup(run.directory, "+bob").await;
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let peer = Address::new("+bob", 1);
    t.party
        .establish_session(&peer, &bundle, &mut rng)
        .await
        .unwrap();
    let payload = t.party.encrypt(&peer, b"once", &mut rng).await.unwrap();
    let req = encode_request(&Request::Send {
        to: addr("+bob"),
        envelope: Envelope {
            kind: Kind::Dm,
            payload,
        },
    });
    for _ in 0..2 {
        let resp = decode_response(&t.relay.request(&req).await.unwrap());
        assert_eq!(resp, Some(Response::Ok), "the resend is accepted");
    }
    let got = bob.drain().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"once");
    let again = bob.drain().await.unwrap();
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(bob.undecryptable(), vec![], "nothing is reported lost");
    run.shutdown().await;
}

// ---- Decision 0156: framed messages, receipts and the outbox ----

/// The frame a client of decision 0156 puts inside the encryption.
const FRAME_MAGIC: &[u8; 16] = b"\x00tacenta-frame\x00\x01";

fn framed_message(id: [u8; 16], body: &[u8]) -> Vec<u8> {
    let mut out = FRAME_MAGIC.to_vec();
    out.push(1);
    out.extend_from_slice(&id);
    out.extend_from_slice(body);
    out
}

impl Tester {
    /// Poll the tester's queue, decrypt everything, acknowledge it.
    async fn take_plaintexts(&mut self) -> Vec<Vec<u8>> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let poll = encode_request(&Request::Poll {
            device: addr(&self.name),
        });
        let Some(Response::Delivered { from, messages }) =
            decode_response(&self.relay.request(&poll).await.unwrap())
        else {
            panic!("expected a delivery");
        };
        let mut out = Vec::new();
        for m in &messages {
            let peer = Address::new(m.from.user.as_str(), u8::try_from(m.from.device).unwrap());
            out.push(
                self.party
                    .decrypt(&peer, &m.envelope.payload, &mut rng)
                    .await
                    .unwrap(),
            );
        }
        if !messages.is_empty() {
            let ack = encode_request(&Request::Ack {
                device: addr(&self.name),
                up_to: from + messages.len() as u64,
            });
            self.relay.request(&ack).await.unwrap();
        }
        out
    }
}

/// Two clients of decision 0156: the message arrives as the app's bytes,
/// the recipient's next poll confirms it, and the sender's outbox empties.
#[tokio::test]
async fn a_framed_message_is_confirmed_and_leaves_the_outbox() {
    let run = Running::start().await;
    let mut alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    // Each tells the directory what it understands when it first polls.
    assert!(alice.drain().await.unwrap().is_empty());
    assert!(bob.drain().await.unwrap().is_empty());

    alice.send(&addr("+bob"), b"hello").await.unwrap();
    assert_eq!(alice.unconfirmed_sends(), 1, "kept until confirmed");
    let got = bob.drain().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"hello", "the app sees its own bytes");
    // Bob's next poll says the batch is stored: the receipt goes then.
    assert!(bob.drain().await.unwrap().is_empty());
    assert_eq!(alice.unconfirmed_sends(), 1);
    assert!(
        alice.drain().await.unwrap().is_empty(),
        "a receipt is not a message"
    );
    assert_eq!(alice.unconfirmed_sends(), 0);
    assert_eq!(alice.undecryptable(), vec![]);
    assert_eq!(bob.undecryptable(), vec![]);
    run.shutdown().await;
}

/// A resend whose first copy was decrypted and acknowledged is stored by
/// the relay again; the recipient drops it without reporting a loss, and
/// owes the sender its receipt again.
#[tokio::test]
async fn a_resent_copy_after_delivery_is_dropped_and_confirmed_again() {
    let run = Running::start().await;
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    assert!(bob.drain().await.unwrap().is_empty());
    let mut t = Tester::new(&run, "+tester").await;
    let bundle = lookup(run.directory, "+bob").await;
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let peer = Address::new("+bob", 1);
    t.party
        .establish_session(&peer, &bundle, &mut rng)
        .await
        .unwrap();
    let id = [0x42; 16];
    let payload = t
        .party
        .encrypt(&peer, &framed_message(id, b"once"), &mut rng)
        .await
        .unwrap();
    let req = encode_request(&Request::Send {
        to: addr("+bob"),
        envelope: Envelope {
            kind: Kind::Dm,
            payload,
        },
    });
    assert_eq!(
        decode_response(&t.relay.request(&req).await.unwrap()),
        Some(Response::Ok)
    );
    let got = bob.drain().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"once");
    // Acknowledged, and the receipt sent.
    assert!(bob.drain().await.unwrap().is_empty());
    let receipt = |n: usize| {
        let mut r = FRAME_MAGIC.to_vec();
        r.push(2);
        r.extend_from_slice(&(n as u16).to_be_bytes());
        r.extend_from_slice(&id);
        r
    };
    assert_eq!(t.take_plaintexts().await, vec![receipt(1)]);

    // The receipt "did not arrive": the tester resends the same ciphertext.
    assert_eq!(
        decode_response(&t.relay.request(&req).await.unwrap()),
        Some(Response::Ok)
    );
    assert!(
        bob.drain().await.unwrap().is_empty(),
        "not handed over twice"
    );
    assert_eq!(bob.undecryptable(), vec![], "nothing reported lost");
    assert!(bob.drain().await.unwrap().is_empty());
    assert_eq!(
        t.take_plaintexts().await,
        vec![receipt(1)],
        "confirmed again"
    );
    run.shutdown().await;
}

/// The outbox is in the saved state: a client restored from it resends at
/// its first poll, the recipient gets the message once, and the restored
/// client takes the receipt.
#[tokio::test]
async fn the_outbox_survives_a_restart_and_is_resent() {
    let run = Running::start().await;
    let mut alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    assert!(alice.drain().await.unwrap().is_empty());
    assert!(bob.drain().await.unwrap().is_empty());
    alice.send(&addr("+bob"), b"kept").await.unwrap();
    let blob = alice.export_state().await.unwrap();
    drop(alice);

    let mut alice = DefaultClient::connect_with_state(&run.cfg("+alice"), &blob)
        .await
        .unwrap();
    assert_eq!(alice.unconfirmed_sends(), 1, "restored with the state");
    // The first poll resends; the relay still holds the first copy, so it
    // is stored once (decision 0155).
    assert!(alice.drain().await.unwrap().is_empty());
    let got = bob.drain().await.unwrap();
    assert_eq!(
        got.iter().map(|m| m.plaintext.clone()).collect::<Vec<_>>(),
        vec![b"kept".to_vec()]
    );
    assert!(bob.drain().await.unwrap().is_empty());
    assert!(alice.drain().await.unwrap().is_empty());
    assert_eq!(alice.unconfirmed_sends(), 0);
    assert_eq!(bob.undecryptable(), vec![]);
    run.shutdown().await;
}

/// A message this device cannot decrypt is never confirmed, so its sender
/// resends it; the copy is dropped, and the loss is reported once.
#[tokio::test]
async fn an_undecryptable_message_resent_is_reported_once() {
    let run = Running::start().await;
    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    assert!(bob.drain().await.unwrap().is_empty());
    let mut t = Tester::new(&run, "+tester").await;
    let req = encode_request(&Request::Send {
        to: addr("+bob"),
        envelope: Envelope {
            kind: Kind::Dm,
            payload: vec![0x5a; 200],
        },
    });
    assert_eq!(
        decode_response(&t.relay.request(&req).await.unwrap()),
        Some(Response::Ok)
    );
    assert!(bob.drain().await.unwrap().is_empty());
    assert_eq!(bob.undecryptable().len(), 1, "reported");
    // Acknowledged; the "sender" resends it.
    assert_eq!(
        decode_response(&t.relay.request(&req).await.unwrap()),
        Some(Response::Ok)
    );
    assert!(bob.drain().await.unwrap().is_empty());
    assert_eq!(bob.undecryptable(), vec![], "not reported again");
    run.shutdown().await;
}

/// The exactly-once ledger (decision 0156): random sends, polls, sends
/// lost on the way to the relay (both attempts cut, so only the outbox has
/// it), and restarts of either side, each from the state the app saved
/// last, against a ledger of what was sent. At the end every message sent
/// is stored by the recipient's app exactly once, nothing is reported
/// lost, and the outbox is empty. The app stores by message id, as the
/// guide says; the check is on the bodies, so a duplicate under a second
/// id is caught too.
#[tokio::test]
async fn exactly_once_ledger_under_random_restarts() {
    for seed in [1u64, 7, 42, 1234, 0xdead_beef] {
        let run = Running::start().await;
        // Alice reaches the relay through a proxy that can cut a send.
        let proxy = Proxy::start("relay", run.relay, Arc::new(Mutex::new(Vec::new()))).await;
        let alice_cfg = ClientConfig {
            relay: proxy.addr,
            ..run.cfg("+alice")
        };
        let mut alice = DefaultClient::connect(&alice_cfg).await.unwrap();
        let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
        assert!(alice.drain().await.unwrap().is_empty());
        assert!(bob.drain().await.unwrap().is_empty());
        let mut x = seed;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let mut stored: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
        let mut log = Vec::new();
        for step in 0..200 {
            match next() % 10 {
                0..=3 => {
                    let body = format!("m{step}").into_bytes();
                    let cut = next() % 3 == 0;
                    if cut {
                        // The send and its one retry both die before the
                        // relay: the message is only in the outbox.
                        proxy.kill_on(RELAY_SEND, 2);
                    }
                    alice.send(&addr("+bob"), &body).await.unwrap();
                    sent.push(body);
                    log.push(if cut { 'x' } else { 's' });
                }
                4..=6 => {
                    for m in bob.drain().await.unwrap() {
                        stored.entry(m.id).or_insert(m.plaintext);
                    }
                    log.push('b');
                }
                7 | 8 => {
                    // A drain can meet a cut still armed: retried, as an
                    // app retries a network failure.
                    let mut tries = 0;
                    loop {
                        match alice.drain().await {
                            Ok(got) => {
                                assert!(got.is_empty());
                                break;
                            }
                            Err(e) if tries < 5 => {
                                tries += 1;
                                let _ = e;
                            }
                            Err(e) => panic!("seed {seed}: {e:?}"),
                        }
                    }
                    log.push('a');
                }
                _ => {
                    // A restart of one side from its latest save.
                    if next() % 2 == 0 {
                        let blob = alice.export_state().await.unwrap();
                        drop(alice);
                        alice = DefaultClient::connect_with_state(&alice_cfg, &blob)
                            .await
                            .unwrap();
                        log.push('A');
                    } else {
                        let blob = bob.export_state().await.unwrap();
                        drop(bob);
                        bob = DefaultClient::connect_with_state(&run.cfg("+bob"), &blob)
                            .await
                            .unwrap();
                        log.push('B');
                    }
                }
            }
        }
        // Quiesce: both sides poll until nothing waits.
        for _ in 0..2000 {
            for m in bob.drain().await.unwrap() {
                stored.entry(m.id).or_insert(m.plaintext);
            }
            assert!(alice.drain().await.unwrap().is_empty());
            if alice.unconfirmed_sends() == 0 {
                break;
            }
        }
        let log: String = log.into_iter().collect();
        assert_eq!(alice.unconfirmed_sends(), 0, "seed {seed}: {log}");
        let mut got: Vec<Vec<u8>> = stored.into_values().collect();
        got.sort();
        sent.sort();
        assert_eq!(got.len(), sent.len(), "seed {seed}: each once: {log}");
        assert_eq!(got, sent, "seed {seed}: {log}");
        assert_eq!(bob.undecryptable(), vec![], "seed {seed}: {log}");
        assert_eq!(alice.undecryptable(), vec![], "seed {seed}: {log}");
        run.shutdown().await;
    }
}

// ------------------------------------------- decision 0163: a reset is proved

/// Bob and Alice on the account path, each holding a session with the other;
/// Bob's sealed state and store; and a proxy in front of the directory for
/// Bob's sealed sign-in.
struct Talking {
    run: Running,
    api_key: String,
    alice: DefaultClient,
    store: Arc<TestStore>,
    blob: Vec<u8>,
    /// Bob's identity, to sign records as only a copy of Bob could.
    identity: Vec<u8>,
    proxy: Proxy,
    cfg: AccountConfig,
}

async fn talking() -> Talking {
    let run = Running::start().await;
    let api_key = run.tenant(&["alice", "bob", "carol"]).await;
    let store = TestStore::at(0);
    let mut bob = DefaultClient::sign_in(&run.acfg(&api_key, "bob"))
        .await
        .unwrap();
    bob.attach_secure_store(store.clone()).unwrap();
    let mut alice = DefaultClient::sign_in(&run.acfg(&api_key, "alice"))
        .await
        .unwrap();
    alice.send(&addr("acme/bob"), b"a-1").await.unwrap();
    assert_eq!(texts(&mut bob).await, ["a-1"]);
    bob.send(&addr("acme/alice"), b"b-1").await.unwrap();
    assert_eq!(texts(&mut alice).await, ["b-1"]);
    let identity = bob.export_identity();
    let blob = bob.export_state_sealed().await.unwrap();
    drop(bob);
    let proxy = Proxy::start("dir", run.directory, Arc::new(Mutex::new(Vec::new()))).await;
    let cfg = AccountConfig {
        directory: proxy.addr,
        ..run.acfg(&api_key, "bob")
    };
    Talking {
        run,
        api_key,
        alice,
        store,
        blob,
        identity,
        proxy,
        cfg,
    }
}

impl Talking {
    /// Bob signs in from his saved state, through the proxy.
    async fn bob(&self) -> DefaultClient {
        DefaultClient::sign_in_with_state_sealed(&self.cfg, &self.blob, self.store.clone())
            .await
            .unwrap()
    }

    /// Bob's key, as a copy of Bob would hold it.
    fn bob_key(&self) -> DefaultProvider {
        DefaultProvider::from_identity("acme/bob", 1, &self.identity).unwrap()
    }

    /// Alice writes under the session she already has, and Bob reads it.
    async fn chats_continue(&mut self, bob: &mut DefaultClient, text: &str) {
        assert_eq!(bob.restore_outcome(), RestoreOutcome::Resumed);
        self.alice
            .send(&addr("acme/bob"), text.as_bytes())
            .await
            .unwrap();
        assert_eq!(texts(bob).await, [text], "Bob reads Alice's message");
        assert!(bob.undecryptable().is_empty(), "nothing was unreadable");
    }
}

/// What `client` reads now, as text.
async fn texts(client: &mut DefaultClient) -> Vec<String> {
    client
        .drain()
        .await
        .unwrap()
        .into_iter()
        .map(|m| String::from_utf8(m.plaintext).unwrap())
        .collect()
}

/// A lie for the proxy: every `WitnessRecord` is answered with what `answer`
/// makes of the generation presented.
fn on_witness(
    mut answer: impl FnMut(u64) -> DirResponse + Send + 'static,
) -> impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static {
    move |body| match tacenta_directory::decode_dir_request(body)? {
        tacenta_directory::DirRequest::WitnessRecord { generation, .. } => {
            Some(tacenta_directory::encode_dir_response(&answer(generation)))
        }
        _ => None,
    }
}

/// Decision 0163, test 1: a directory that says "older" without a record is
/// ignored, at sign-in and at a later witness, whether it answers in the new
/// form or the two older ones. Bob keeps his sessions and reads Alice's next
/// message under the old one; nothing is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_verdict_without_a_record_changes_nothing() {
    let mut t = talking().await;
    t.proxy.lie(on_witness(|_| DirResponse::Older {
        generation: u64::MAX,
        record: Vec::new(),
    }));
    let mut bob = t.bob().await;
    assert_eq!(bob.unproven_older_verdicts(), 1, "the lie was told");
    t.chats_continue(&mut bob, "a-2").await;

    for lie in [
        DirResponse::Older {
            generation: u64::MAX,
            record: Vec::new(),
        },
        DirResponse::RolledBack,
        DirResponse::Witnessed {
            rolled_back: true,
            highest: u64::MAX,
        },
    ] {
        t.proxy.lie(on_witness(move |_| lie.clone()));
        assert!(matches!(bob.checkpoint().await, Err(Error::Protocol(_))));
    }
    assert_eq!(bob.unproven_older_verdicts(), 4);
    t.chats_continue(&mut bob, "a-3").await;
    bob.send(&addr("acme/alice"), b"b-2").await.unwrap();
    assert_eq!(texts(&mut t.alice).await, ["b-2"]);
    t.run.shutdown().await;
}

/// Decision 0163, test 2: each way a record can fail its check, and none of
/// them resets Bob. Then, as the control that the lie is well-formed, Bob's
/// own record for a higher generation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_verdict_with_a_forged_record_changes_nothing() {
    let mut t = talking().await;
    let mut bob = t.bob().await;
    assert_eq!(bob.unproven_older_verdicts(), 0);
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mallory = DefaultProvider::generate("acme/bob", 1, &mut rng).unwrap();
    let key = Arc::new(t.bob_key());
    let sign = |key: &Arc<DefaultProvider>, user: &'static str, device: u32, at: u64| {
        key.sign_generation_record(user, device, at, &mut rand::rngs::OsRng.unwrap_err())
    };
    type Forge = Box<dyn Fn(u64) -> (u64, Vec<u8>) + Send + Sync>;
    let mallory = Arc::new(mallory);
    let forged: Vec<(&str, Forge)> = vec![
        ("another identity", {
            let m = mallory.clone();
            Box::new(move |g| (g + 5, sign(&m, "acme/bob", 1, g + 5)))
        }),
        ("another device", {
            let k = key.clone();
            Box::new(move |g| (g + 5, sign(&k, "acme/bob", 2, g + 5)))
        }),
        ("another user", {
            let k = key.clone();
            Box::new(move |g| (g + 5, sign(&k, "acme/alice", 1, g + 5)))
        }),
        ("the same generation", {
            let k = key.clone();
            Box::new(move |g| (g, sign(&k, "acme/bob", 1, g)))
        }),
        ("a lower generation", {
            let k = key.clone();
            Box::new(move |g| (g - 1, sign(&k, "acme/bob", 1, g - 1)))
        }),
        ("another generation than shown", {
            let k = key.clone();
            Box::new(move |g| (g + 5, sign(&k, "acme/bob", 1, g + 6)))
        }),
        ("another label", {
            let k = key.clone();
            Box::new(move |g| {
                let mut m = tacenta_core::crypto::generation_record("acme/bob", 1, g + 5);
                m[0] = b't';
                (
                    g + 5,
                    k.sign_challenge(&m, &mut rand::rngs::OsRng.unwrap_err()),
                )
            })
        }),
        ("truncated", {
            let k = key.clone();
            Box::new(move |g| {
                let mut r = sign(&k, "acme/bob", 1, g + 5);
                r.pop();
                (g + 5, r)
            })
        }),
    ];
    let mut told = 0;
    for (what, forge) in forged {
        let forge = Arc::new(forge);
        t.proxy.lie(on_witness(move |g| {
            assert!(g > 0, "Bob has a session, so his generation moved");
            let (generation, record) = forge(g);
            DirResponse::Older { generation, record }
        }));
        let answer = bob.checkpoint().await;
        told += 1;
        assert!(
            matches!(answer, Err(Error::Protocol(_))),
            "{what}: {answer:?}"
        );
        assert_eq!(bob.unproven_older_verdicts(), told, "{what}");
        t.chats_continue(&mut bob, what).await;
    }

    // Control: Bob's own record, above the generation presented, proves it.
    let k = key.clone();
    t.proxy.lie(on_witness(move |g| DirResponse::Older {
        generation: g + 5,
        record: sign(&k, "acme/bob", 1, g + 5),
    }));
    assert_eq!(bob.checkpoint().await.unwrap(), DirResponse::RolledBack);
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    assert_eq!(bob.unproven_older_verdicts(), told);
    t.run.shutdown().await;
}

/// Decision 0163, test 3: a genuine copy. A copy of Bob's state and store
/// moves ahead and witnesses; the original signs in and is shown the copy's
/// record. A directory that withholds the record leaves it unseen (the
/// residual the decision states: not a reset, and counted); the honest
/// directory's record resets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_genuine_copy_is_proved_older_unless_the_record_is_withheld() {
    let t = talking().await;
    let counter = t.store.value();
    let mut copy = DefaultClient::sign_in_with_state_sealed(
        &t.run.acfg(&t.api_key, "bob"),
        &t.blob,
        TestStore::at(counter),
    )
    .await
    .unwrap();
    // A new session moves the copy's generation: Carol is new to it.
    let mut carol = DefaultClient::sign_in(&t.run.acfg(&t.api_key, "carol"))
        .await
        .unwrap();
    copy.send(&addr("acme/carol"), b"from the copy")
        .await
        .unwrap();
    assert_eq!(texts(&mut carol).await, ["from the copy"]);
    assert_eq!(copy.checkpoint().await.unwrap(), DirResponse::Fresh);
    drop(copy);

    // Withheld: the honest answer, with its record stripped.
    let stripped = Arc::new(AtomicU64::new(0));
    let seen = stripped.clone();
    t.proxy.lie(move |body| {
        let tacenta_directory::DirRequest::WitnessRecord { .. } =
            tacenta_directory::decode_dir_request(body)?
        else {
            return None;
        };
        seen.fetch_add(1, Ordering::SeqCst);
        Some(tacenta_directory::encode_dir_response(
            &DirResponse::Older {
                generation: u64::MAX,
                record: Vec::new(),
            },
        ))
    });
    let bob = t.bob().await;
    assert!(stripped.load(Ordering::SeqCst) > 0);
    assert_eq!(
        bob.restore_outcome(),
        RestoreOutcome::Resumed,
        "the residual"
    );
    assert_eq!(bob.unproven_older_verdicts(), 1);
    drop(bob);

    // Honest: the copy's record comes back, and the original is reset.
    t.proxy.stop_lying();
    let bob = t.bob().await;
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    assert_eq!(bob.unproven_older_verdicts(), 0);
    t.run.shutdown().await;
}

/// Decision 0163, test 4: a directory that hands Bob a record as its
/// challenge gets no signature it can use. What Bob signs is not a record,
/// and answering a later witness with it changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_challenge_shaped_like_a_record_is_not_signed() {
    let mut t = talking().await;
    let mut bob = t.bob().await;
    let high = 1u64 << 40;
    let harvested = Arc::new(Mutex::new(None));
    let keep = harvested.clone();
    t.proxy
        .swap_next_challenge(tacenta_core::crypto::generation_record("acme/bob", 1, high));
    t.proxy.lie(move |body| {
        if let Some(tacenta_directory::DirRequest::WitnessRecord { signature, .. }) =
            tacenta_directory::decode_dir_request(body)
        {
            *keep.lock().unwrap() = Some(signature);
        }
        None
    });
    // The directory refuses the proof: it was made over the wrong challenge.
    assert_eq!(
        bob.checkpoint().await.unwrap(),
        DirResponse::PossessionFailed
    );
    let harvested = harvested
        .lock()
        .unwrap()
        .take()
        .expect("a witness was sent");
    assert!(!tacenta_core::crypto::verify_generation_record(
        &t.bob_key().identity_key(),
        "acme/bob",
        1,
        high,
        &harvested,
    ));

    t.proxy.lie(on_witness(move |_| DirResponse::Older {
        generation: high,
        record: harvested.clone(),
    }));
    assert!(matches!(bob.checkpoint().await, Err(Error::Protocol(_))));
    assert_eq!(bob.unproven_older_verdicts(), 1);
    t.chats_continue(&mut bob, "after the challenge").await;
    t.run.shutdown().await;
}

/// Decision 0163, test 6: the local half needs no server. A state older than
/// the store's counter is caught even when the directory says it is fresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counter_older_state_is_caught_whatever_the_directory_says() {
    let mut f = fixture().await;
    let blob_old = f.bob.export_state_sealed().await.unwrap();
    f.bob.send(&addr("+alice"), b"b-1").await.unwrap();
    drop(f.bob);
    let proxy = Proxy::start("dir", f.run.directory, Arc::new(Mutex::new(Vec::new()))).await;
    proxy.lie(on_witness(|_| DirResponse::Fresh));
    let cfg = ClientConfig {
        directory: proxy.addr,
        ..f.run.cfg("+bob")
    };
    let bob = DefaultClient::connect_with_state_sealed(&cfg, &blob_old, f.store.clone())
        .await
        .unwrap();
    assert_eq!(bob.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    let _ = f.alice;
    f.run.shutdown().await;
}
