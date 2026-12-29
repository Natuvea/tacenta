//! Decision 0160, end to end against the in-process server: a client rotates
//! its last-resort key before the key's handshake budget runs out and
//! publishes the new one, and the directory rate-limits bundle lookups.
//!
//! open-tacenta accepts at most 1024 last-resort handshakes per key and then
//! refuses new ones under it. The first test spends a whole budget the way an
//! attacker in the tenant can, with nothing but the published bundle, and then
//! checks that a new contact is still accepted. The second floods lookups and
//! checks the refusal, and that it reads the same whatever the target.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rand::TryRngCore as _;
use tacenta_accounts::AccountResponse;
use tacenta_client::{AccountConfig, DefaultClient, DeviceAddr, DirResponse, Error, ErrorKind};
use tacenta_core::crypto::{Address, CryptoProvider, DefaultProvider};
use tacenta_relay::{Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{AccountConnection, Connection, DirConnection};
use tacenta_wire::{Envelope, Kind};

/// open-tacenta's per-key last-resort budget (`MAX_LAST_RESORT_SEEN`).
const LAST_RESORT_BUDGET: usize = 1024;

struct Running {
    directory: SocketAddr,
    relay: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
    state: Arc<Mutex<tacenta_directory::Directory>>,
}

async fn start() -> Running {
    let server = Server::bind(&Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        database_url: None,
        data_dir: None,
        tls: None,
        snapshot_interval: None,
        relay_max_total_bytes: None,
        registration_max_per_hour: None,
        registration_policy: None,
        close_tenant_lookup: true,
        max_connections: None,
        user_signups_per_tenant_hour: None,
        open_tenant_signup: true,
    })
    .await
    .unwrap();
    let running = Running {
        directory: server.directory_addr().unwrap(),
        relay: server.relay_addr().unwrap(),
        accounts: server.accounts_addr().unwrap(),
        provisioning: server.provisioning_addr().unwrap(),
        state: server.directory_for_test(),
    };
    tokio::spawn(server.serve());
    running
}

impl Running {
    async fn tenant(&self, users: &[&str]) -> String {
        let mut admin = AccountConnection::connect(self.accounts).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for user in users {
            DefaultClient::sign_up(self.accounts, &api_key, user, "hunter2!!")
                .await
                .unwrap();
        }
        api_key
    }

    fn cfg(&self, api_key: &str, user: &str) -> AccountConfig {
        AccountConfig {
            directory: self.directory,
            relay: self.relay,
            accounts: self.accounts,
            provisioning: self.provisioning,
            api_key: api_key.into(),
            identifier: user.into(),
            password: "hunter2!!".into(),
            device: 1,
        }
    }

    /// A lookup from inside the tenant, taken from the server's directory
    /// (it dispenses a one-time bundle while the pool has one).
    fn lookup(&self, who: &str) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        state.lookup(&addr(who)).expect("registered").1
    }

    /// Empty `who`'s one-time pool and return the multi-use bundle the
    /// directory serves after it, the one naming the last-resort key.
    fn multi_use_bundle(&self, who: &str) -> Vec<u8> {
        let mut prev = self.lookup(who);
        for _ in 0..200 {
            let next = self.lookup(who);
            if next == prev {
                return next;
            }
            prev = next;
        }
        panic!("the pool did not end in the multi-use bundle");
    }
}

fn addr(user: &str) -> DeviceAddr {
    DeviceAddr::new(user, 1)
}

/// A party in the tenant, bound as provisioning binds one, that makes first
/// contacts from bundle bytes and sends them through the relay itself.
struct Tester {
    party: DefaultProvider,
    relay: Connection,
}

impl Tester {
    async fn new(run: &Running, name: &str) -> Tester {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut party = DefaultProvider::generate(name, 1, &mut rng).unwrap();
        let bundle = CryptoProvider::publish_bundle(&mut party, &mut rng)
            .await
            .unwrap();
        run.state.lock().unwrap().register(
            &addr(name),
            CryptoProvider::identity_key(&party),
            bundle,
        );
        let relay = Connection::connect_as(run.relay, &addr(name), |ch| {
            party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
        })
        .await
        .unwrap();
        Tester { party, relay }
    }

    /// Open a fresh session to `to` from `bundle` and send its first message:
    /// one more last-resort handshake when `bundle` carries no one-time key.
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
        assert_eq!(resp, Some(Response::Ok), "the relay accepted it");
    }
}

/// Drain `client` until the relay holds nothing more, counting what arrived
/// from `from`.
async fn drain_all(client: &mut DefaultClient, from: &str) -> usize {
    let mut count = 0;
    loop {
        let batch = client.drain().await.unwrap();
        if batch.is_empty() {
            return count;
        }
        count += batch.iter().filter(|m| m.from.user == from).count();
    }
}

/// **The real trigger.** A party in the tenant empties Bob's one-time pool and
/// then makes a full budget of last-resort handshakes from the one multi-use
/// bundle it got. Every one is accepted, Bob's client rotates on the way and
/// republishes, and afterwards a new contact still reaches him: Alice through
/// the SDK, and a third party through the last-resort path itself, from the
/// bundle the directory serves now.
///
/// With the rotation switched off, the handshakes after the budget are
/// refused, and so are Alice's and the third party's first messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_contacts_still_open_after_a_last_resort_budget_is_spent() {
    let run = start().await;
    let api_key = run.tenant(&["alice", "bob"]).await;
    let mut bob = DefaultClient::sign_in(&run.cfg(&api_key, "bob"))
        .await
        .unwrap();
    let mut alice = DefaultClient::sign_in(&run.cfg(&api_key, "alice"))
        .await
        .unwrap();

    let spent = run.multi_use_bundle("acme/bob");
    let mut mallory = Tester::new(&run, "acme/mallory").await;
    let mut accepted = 0;
    for i in 0..LAST_RESORT_BUDGET {
        mallory
            .first_contact("acme/bob", &spent, format!("m-{i}").as_bytes())
            .await;
        // Bob reads as he goes, as a connected client would.
        if i % 128 == 127 {
            accepted += drain_all(&mut bob, "acme/mallory").await;
        }
    }
    accepted += drain_all(&mut bob, "acme/mallory").await;
    assert_eq!(
        accepted, LAST_RESORT_BUDGET,
        "every handshake within the budget is accepted"
    );
    assert_eq!(bob.undecryptable(), vec![], "nothing was refused");

    // A new contact through the SDK reaches Bob.
    alice
        .send(&addr("acme/bob"), b"hello after the flood")
        .await
        .unwrap();
    let got = bob.drain().await.unwrap();
    assert!(
        got.iter()
            .any(|m| m.from.user == "acme/alice" && m.plaintext == b"hello after the flood"),
        "Alice's first contact was refused: {got:?}, {:?}",
        bob.undecryptable()
    );

    // And the last-resort path itself has a budget again, under the key the
    // directory now names.
    let fresh = run.multi_use_bundle("acme/bob");
    assert!(fresh != spent, "the rotated key was published");
    let mut trent = Tester::new(&run, "acme/trent").await;
    trent.first_contact("acme/bob", &fresh, b"t-0").await;
    assert_eq!(drain_all(&mut bob, "acme/trent").await, 1);
    assert_eq!(bob.undecryptable(), vec![]);
}

/// **A lookup flood is refused.** One caller's lookups stop at the ceiling
/// with `RateLimited`, the same whether the target exists or not, through
/// `find` and through a first `send`. Another caller in the tenant is
/// unaffected. Anonymous `Lookup` is limited per source the same way.
///
/// With the limiter switched off, every lookup is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_flood_is_rate_limited() {
    let run = start().await;
    let api_key = run.tenant(&["alice", "bob", "carol"]).await;
    let mut alice = DefaultClient::sign_in(&run.cfg(&api_key, "alice"))
        .await
        .unwrap();
    let _bob = DefaultClient::sign_in(&run.cfg(&api_key, "bob"))
        .await
        .unwrap();
    let mut carol = DefaultClient::sign_in(&run.cfg(&api_key, "carol"))
        .await
        .unwrap();

    let ceiling = tacenta_directory::DEFAULT_LOOKUPS_PER_WINDOW;
    for i in 0..ceiling {
        let found = alice
            .find("bob")
            .await
            .unwrap_or_else(|e| panic!("lookup {i} was refused: {e:?}"));
        assert!(found.is_some());
    }
    for target in ["bob", "nobody"] {
        let refused = alice.find(target).await;
        assert!(
            matches!(refused, Err(Error::Directory(DirResponse::RateLimited))),
            "{target}: {refused:?}"
        );
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::RateLimited);
    }
    let refused = alice.send(&addr("acme/bob"), b"hi").await;
    assert_eq!(
        refused.map_err(|e| e.kind()),
        Err(ErrorKind::RateLimited),
        "a first send is refused for the lookup, not as an unknown recipient"
    );

    // Another caller has its own budget.
    assert!(carol.find("bob").await.unwrap().is_some());

    // Anonymous lookups, per source.
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut dave = DefaultProvider::generate("+dave", 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut dave, &mut rng)
        .await
        .unwrap();
    let mut dir = DirConnection::connect(run.directory).await.unwrap();
    let registered = dir
        .register(
            &addr("+dave"),
            CryptoProvider::identity_key(&dave),
            bundle,
            |ch| dave.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err()),
        )
        .await
        .unwrap();
    assert_eq!(registered, DirResponse::Registered);
    for i in 0..ceiling {
        let answer = dir.lookup(&addr("+dave")).await.unwrap();
        assert!(
            matches!(answer, DirResponse::Found { .. }),
            "anonymous lookup {i}: {answer:?}"
        );
    }
    for target in ["+dave", "+nobody"] {
        assert_eq!(
            dir.lookup(&addr(target)).await.unwrap(),
            DirResponse::RateLimited,
            "{target}"
        );
    }
}

/// A device signed in through an account starts with a stocked one-time pool,
/// as one from `connect` does, so its first contacts get one-time keys.
#[tokio::test]
async fn an_account_sign_in_stocks_the_one_time_pool() {
    use tacenta_client::{Endpoints, Tenant, TenantHandle};
    let s = start().await;
    let k = s.tenant(&["alice"]).await;
    let t = Tenant::from_handle(TenantHandle::from_endpoints(
        &k,
        Endpoints {
            directory: s.directory,
            relay: s.relay,
            accounts: s.accounts,
            provisioning: s.provisioning,
        },
        None,
    ));
    let a = t
        .sign_in_without_phone("alice", "hunter2!!", None)
        .await
        .unwrap();
    let depth = s.state.lock().unwrap().pool_depth(a.address());
    assert!(
        depth > 0,
        "freshly provisioned account has {depth} one-time bundles"
    );
}

/// Decision 0165: a sign-in from the saved state registers the same bundle
/// again, and the directory keeps the pool the first sign-in stocked, less
/// what it handed out. Before 0165 every such sign-in emptied it, so first
/// contacts after any relaunch got the last-resort key.
#[tokio::test]
async fn a_sign_in_from_saved_state_keeps_the_one_time_pool() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tacenta_client::{
        Endpoints, FileStateSink, KeepState, SecureStore, SecureStoreError, Tenant, TenantHandle,
    };
    struct Store(AtomicU64);
    impl SecureStore for Store {
        fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
            Ok([0x5a; 32])
        }
        fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
        fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
            Ok(self.0.fetch_add(1, Ordering::SeqCst) + 1)
        }
    }
    let s = start().await;
    let k = s.tenant(&["alice"]).await;
    let t = Tenant::from_handle(TenantHandle::from_endpoints(
        &k,
        Endpoints {
            directory: s.directory,
            relay: s.relay,
            accounts: s.accounts,
            provisioning: s.provisioning,
        },
        None,
    ));
    let dir = std::env::temp_dir().join(format!("tacenta-pool-kept-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store: Arc<Store> = Arc::new(Store(AtomicU64::new(0)));
    let keep = || {
        Some(KeepState {
            sink: Arc::new(FileStateSink::new(dir.join("alice.state"))),
            store: store.clone(),
        })
    };

    let a = t
        .sign_in_without_phone("alice", "hunter2!!", keep())
        .await
        .unwrap();
    let me = a.address().clone();
    let stocked = s.state.lock().unwrap().pool_depth(&me);
    assert!(stocked > 1, "enrollment stocked {stocked}");
    assert!(s.state.lock().unwrap().take_bundle(&me).is_some());
    a.shutdown().await;

    let again = t
        .sign_in_without_phone("alice", "hunter2!!", keep())
        .await
        .unwrap();
    assert_eq!(again.address(), &me);
    assert_eq!(
        s.state.lock().unwrap().pool_depth(&me),
        stocked - 1,
        "the pool survives a sign-in from saved state"
    );
    again.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
