//! The app surface end to end (decision 0157): `Tenant` and `Client` over a
//! real server, with each thing the facade does by itself checked from the
//! outside: state kept and resumed, an older copy recovered from, a send
//! while a receive waits, and shutdown.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    Address, Client, Content, Endpoints, ErrorKind, FileStateSink, Incoming, KeepState, Message,
    SecureStore, SecureStoreError, StateSink, Tenant, TenantHandle,
};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

/// A message's text; anything else fails the test.
fn text_of(m: Message) -> String {
    match m.content {
        Content::Text(text) => text,
        other => panic!("expected text, got {other:?}"),
    }
}

async fn tenant() -> Tenant {
    let server = Server::bind(&ServerConfig {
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
    })
    .await
    .unwrap();
    let endpoints = Endpoints {
        directory: server.directory_addr().unwrap(),
        relay: server.relay_addr().unwrap(),
        accounts: server.accounts_addr().unwrap(),
        provisioning: server.provisioning_addr().unwrap(),
    };
    tokio::spawn(server.serve());
    let mut admin = AccountConnection::connect(endpoints.accounts)
        .await
        .unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = admin
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None))
}

/// A secure store in memory: the key and counter outlive the clients that
/// use it, as a keychain's do.
struct MemoryStore(AtomicU64);

impl MemoryStore {
    fn new() -> Arc<MemoryStore> {
        Arc::new(MemoryStore(AtomicU64::new(0)))
    }
}

impl SecureStore for MemoryStore {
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

/// A directory of its own under the system's temporary one, removed when
/// dropped.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new() -> Dir {
        let path = std::env::temp_dir().join(format!("tacenta-facade-{:016x}", rand_u64()));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rand_u64() -> u64 {
    use rand::TryRngCore as _;
    let mut b = [0u8; 8];
    rand::rngs::OsRng.try_fill_bytes(&mut b).unwrap();
    u64::from_le_bytes(b)
}

fn keep(dir: &Dir, store: &Arc<MemoryStore>) -> Option<KeepState> {
    Some(KeepState {
        sink: Arc::new(FileStateSink::new(dir.path().join("state"))),
        store: store.clone(),
    })
}

/// The next item, or a panic after `secs`.
async fn next(client: &Client, secs: u64) -> Incoming {
    tokio::time::timeout(Duration::from_secs(secs), client.messages().next())
        .await
        .expect("nothing arrived in time")
        .expect("the client was shut down")
        .expect("receiving failed")
}

/// The next message's text from `from`, skipping nothing.
async fn text_from(client: &Client, from: &Address) -> String {
    match next(client, 20).await {
        Incoming::Message(m) => {
            assert_eq!(&m.from, from);
            text_of(m)
        }
        other => panic!("expected a message, got {other:?}"),
    }
}

async fn pair(tenant: &Tenant) {
    tenant
        .sign_up("alice", "alice correct horse")
        .await
        .unwrap();
    tenant.sign_up("bob", "bob correct horse").await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_users_find_each_other_and_talk_in_order() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();

    let to_bob = alice.find("bob").await.unwrap().expect("bob is registered");
    assert_eq!(&to_bob, bob.address());
    assert_eq!(alice.find("nobody").await.unwrap(), None);

    for i in 0..5 {
        alice.send(&to_bob, format!("a{i}")).await.unwrap();
    }
    for i in 0..5 {
        assert_eq!(text_from(&bob, alice.address()).await, format!("a{i}"));
    }
    bob.send(alice.address(), "b0").await.unwrap();
    assert_eq!(text_from(&alice, bob.address()).await, "b0");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_goes_through_while_a_receive_waits() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();

    let waiting = {
        let alice = alice.clone();
        tokio::spawn(async move { next(&alice, 30).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokio::time::timeout(Duration::from_secs(10), alice.send(bob.address(), "hi"))
        .await
        .expect("the send waited on the receive")
        .unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "hi");
    bob.send(alice.address(), "back").await.unwrap();
    match waiting.await.unwrap() {
        Incoming::Message(m) => assert_eq!(text_of(m), "back"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kept_state_resumes_the_same_device_and_its_sessions() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    // Saved at once, before anything is sent.
    assert!(dir.path().join("state").exists());
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(bob.address(), "one").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "one");
    alice.shutdown().await;
    drop(alice);

    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    // The session bob holds still reads: nothing reported unreadable.
    bob.send(alice.address(), "two").await.unwrap();
    assert_eq!(text_from(&alice, bob.address()).await, "two");
    alice.send(bob.address(), "three").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "three");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_copy_is_recovered_from_and_reported_once() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let path = dir.path().join("state");
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(bob.address(), "one").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "one");
    let old = std::fs::read(&path).unwrap();
    // Move the conversation on, then put the older copy back.
    for text in ["two", "three"] {
        bob.send(alice.address(), text).await.unwrap();
        assert_eq!(text_from(&alice, bob.address()).await, text);
        alice.send(bob.address(), text).await.unwrap();
        assert_eq!(text_from(&bob, alice.address()).await, text);
    }
    alice.shutdown().await;
    drop(alice);
    std::fs::write(&path, &old).unwrap();

    // No error to handle: the client recovers and replaces the old copy.
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_ne!(
        std::fs::read(&path).unwrap(),
        old,
        "the older copy was kept"
    );

    // Bob's next messages go to a session alice no longer has: reported
    // once, however many arrive.
    bob.send(alice.address(), "lost-1").await.unwrap();
    bob.send(alice.address(), "lost-2").await.unwrap();
    // First: the sessions were reset, before anything that came after.
    assert_eq!(next(&alice, 20).await, Incoming::SessionsReset);
    assert_eq!(
        next(&alice, 20).await,
        Incoming::Unreadable {
            from: bob.address().clone()
        }
    );
    // Alice writes first; the conversation heals both ways.
    alice.send(bob.address(), "again").await.unwrap();
    let mut seen = Vec::new();
    while seen.is_empty() {
        match next(&bob, 20).await {
            Incoming::Message(m) => seen.push(text_of(m)),
            Incoming::Unreadable { .. } => {}
            Incoming::SessionsReset => panic!("bob's sessions were reset"),
        }
    }
    assert_eq!(seen, vec!["again".to_owned()]);
    bob.send(alice.address(), "healed").await.unwrap();
    match next(&alice, 20).await {
        Incoming::Message(m) => assert_eq!(text_of(m), "healed"),
        other => panic!("after healing: {other:?}"),
    }
}

/// A sink whose saved state cannot be read: not "nothing saved".
struct Unreadable(AtomicUsize);

impl StateSink for Unreadable {
    fn save(&self, _: &[u8]) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Err("disk error".into())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sink_that_cannot_load_stops_the_sign_in_and_overwrites_nothing() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let sink = Arc::new(Unreadable(AtomicUsize::new(0)));
    let keep = Some(KeepState {
        sink: sink.clone(),
        store: MemoryStore::new(),
    });
    let Err(e) = tenant.sign_in("alice", "alice correct horse", keep).await else {
        panic!("signed in over an unreadable state");
    };
    assert_eq!(e.kind(), ErrorKind::State);
    assert_eq!(sink.0.load(Ordering::SeqCst), 0, "a new identity was saved");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_a_waiting_receive_and_refuses_later_calls() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in("alice", "alice correct horse", None)
        .await
        .unwrap();
    let waiting = {
        let alice = alice.clone();
        tokio::spawn(async move { alice.messages().next().await.is_none() })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    alice.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the receive kept waiting")
            .unwrap(),
        "the receive returned an item, not the end"
    );
    let e = alice.send(alice.address(), "x").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    let e = alice.find("bob").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
}

/// A sink that refuses every save past `allow`.
struct Limited {
    saved: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    saves: AtomicUsize,
    allow: AtomicUsize,
}

impl StateSink for Limited {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        let n = self.saves.fetch_add(1, Ordering::SeqCst) + 1;
        if n > self.allow.load(Ordering::SeqCst) {
            return Err("disk full".into());
        }
        *self.saved.lock().unwrap() = Some(state.to_vec());
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.saved.lock().unwrap().clone())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_left_waiting_resends_when_the_receipt_is_lost() {
    sender_left_waiting_resends(false).await;
}

/// The order that hid behind the race above: Alice's receive polls, finds
/// nothing awaiting a receipt and parks before she sends. Her send must wake
/// it, or the lost receipt waits for unrelated traffic. The pause only
/// orders the two; on a machine too slow for it to, this passes without
/// testing that order (checked: without the wake it fails here).
#[tokio::test(flavor = "multi_thread")]
async fn a_send_wakes_a_receive_that_was_already_waiting() {
    sender_left_waiting_resends(true).await;
}

async fn sender_left_waiting_resends(park_first: bool) {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in("alice", "alice correct horse", None)
        .await
        .unwrap();
    let sink = Arc::new(Limited {
        saved: Arc::default(),
        saves: AtomicUsize::new(0),
        allow: AtomicUsize::new(usize::MAX),
    });
    let keep = KeepState {
        sink: sink.clone(),
        store: MemoryStore::new(),
    };
    let bob = tenant
        .sign_in("bob", "bob correct horse", Some(keep))
        .await
        .unwrap();

    // Alice waits for mail and does nothing else, as an app's loop does.
    let waiting = {
        let alice = alice.clone();
        tokio::spawn(async move { alice.messages().next().await })
    };
    if park_first {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    alice.send(bob.address(), "needs a receipt").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "needs a receipt");

    // Bob asks again: the save past the message works, the one before its
    // receipt goes out fails, so the receipt is dropped and only a resend
    // from Alice can bring it back.
    sink.allow
        .store(sink.saves.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
    let failed = tokio::time::timeout(Duration::from_secs(20), bob.messages().next())
        .await
        .expect("bob's receive did not return");
    assert!(
        matches!(failed, Some(Err(ref e)) if e.kind() == ErrorKind::State),
        "{failed:?}"
    );
    sink.allow.store(usize::MAX, Ordering::SeqCst);
    let awaiting = || async { alice.engine().lock().await.unconfirmed_sends() };
    assert_eq!(awaiting().await, 1, "the receipt arrived after all");

    // Bob goes on receiving; Alice only waits. Her resend reaches Bob as a
    // copy he has seen (not handed again), and his receipt for it arrives.
    let until = tokio::time::Instant::now() + Duration::from_secs(60);
    while awaiting().await > 0 {
        assert!(
            tokio::time::Instant::now() < until,
            "a waiting sender never resent: the receipt never came"
        );
        if let Ok(Some(item)) =
            tokio::time::timeout(Duration::from_millis(500), bob.messages().next()).await
        {
            panic!(
                "bob was handed {:?} again",
                item.map(|i| matches!(i, Incoming::Message(_)))
            );
        }
    }
    assert!(!waiting.is_finished(), "alice's wait ended without mail");
    waiting.abort();
}

/// Both open a session with the other at once, so each one's first message
/// replaces the other's session. Nothing may be lost or reported, and both
/// directions must still read afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn first_contact_from_both_sides_at_once_loses_nothing_and_reports_nothing() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();
    let n = 50;
    let (a, b) = (alice.clone(), bob.clone());
    let (to_bob, to_alice) = (bob.address().clone(), alice.address().clone());
    tokio::join!(
        async move {
            for i in 0..n {
                a.send(&to_bob, format!("there {i}")).await.unwrap();
            }
        },
        async move {
            for i in 0..n {
                b.send(&to_alice, format!("back {i}")).await.unwrap();
            }
        },
    );
    for (who, prefix) in [(&bob, "there"), (&alice, "back")] {
        let mut got = Vec::new();
        while got.len() < n {
            match next(who, 30).await {
                Incoming::Message(m) => got.push(text_of(m)),
                Incoming::Unreadable { from } => panic!(
                    "{prefix}: reported a message from {from} unreadable after {} of {n}",
                    got.len()
                ),
                Incoming::SessionsReset => panic!("{prefix}: sessions reset"),
            }
        }
        let want: Vec<String> = (0..n).map(|i| format!("{prefix} {i}")).collect();
        assert_eq!(got, want);
        // Ask once more, as an app does: this sends the receipts for what
        // it was handed, before the other side reads.
        let more = tokio::time::timeout(Duration::from_millis(500), who.messages().next()).await;
        if let Ok(Some(Ok(Incoming::Unreadable { from }))) = more {
            panic!("{prefix}: reported a message from {from} unreadable after all arrived");
        }
    }
    // After the crossing, both directions still read.
    for round in 0..3 {
        alice
            .send(bob.address(), format!("later {round}"))
            .await
            .unwrap();
        bob.send(alice.address(), format!("later back {round}"))
            .await
            .unwrap();
        for (who, text) in [
            (&bob, format!("later {round}")),
            (&alice, format!("later back {round}")),
        ] {
            match next(who, 30).await {
                Incoming::Message(m) => assert_eq!(text_of(m), text),
                Incoming::Unreadable { from } => {
                    panic!("round {round}: {from} unreadable waiting for {text}")
                }
                Incoming::SessionsReset => panic!("round {round}: sessions reset"),
            }
        }
    }
}

/// The directory alone can find a saved state older (the store's counter
/// put back with it here, so only the server knows). The sessions are then
/// discarded, which a server can also do with a false verdict; either way
/// the app is told first, before anything read under the new sessions.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_discarded_on_the_directory_word_alone_are_reported_first() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let path = dir.path().join("state");
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();
    // Saved at sign-in, before any session: the older copy.
    let (old, counter) = (
        std::fs::read(&path).unwrap(),
        store.0.load(Ordering::SeqCst),
    );
    // A new session moves the state's generation on; signing in again is
    // when the directory witnesses it.
    alice.send(bob.address(), "one").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "one");
    alice.shutdown().await;
    drop(alice);
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    alice.shutdown().await;
    drop(alice);
    // The older copy, and the store's counter with it: only the directory
    // can tell.
    std::fs::write(&path, &old).unwrap();
    store.0.store(counter, Ordering::SeqCst);

    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    bob.send(alice.address(), "lost").await.unwrap();
    assert_eq!(next(&alice, 20).await, Incoming::SessionsReset);
    assert_eq!(
        next(&alice, 20).await,
        Incoming::Unreadable {
            from: bob.address().clone()
        }
    );
}

/// A sign-in that resumed reports no reset.
#[tokio::test(flavor = "multi_thread")]
async fn a_resumed_sign_in_reports_no_reset() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(bob.address(), "one").await.unwrap();
    assert_eq!(text_from(&bob, alice.address()).await, "one");
    alice.shutdown().await;
    drop(alice);
    let alice = tenant
        .sign_in("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    bob.send(alice.address(), "two").await.unwrap();
    match next(&alice, 20).await {
        Incoming::Message(m) => assert_eq!(text_of(m), "two"),
        other => panic!("after resuming: {other:?}"),
    }
}
