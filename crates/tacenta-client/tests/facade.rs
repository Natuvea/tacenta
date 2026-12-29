//! The app surface end to end (decision 0157): `Tenant` and `Client` over a
//! real server, with each thing the facade does by itself checked from the
//! outside: state kept and resumed, an older copy recovered from, a send
//! while a receive waits, and shutdown.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    Client, Content, Endpoints, ErrorKind, FileStateSink, Incoming, KeepState, Message,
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
        user_signups_per_tenant_hour: None,
        open_tenant_signup: true,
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
    // Delivered notices (decision 0166) are skipped here: the tests that
    // are about them use `next_any`.
    loop {
        match next_any(client, secs).await {
            Incoming::Delivered { .. } => {}
            other => return other,
        }
    }
}

/// The next item, delivered notices included.
async fn next_any(client: &Client, secs: u64) -> Incoming {
    tokio::time::timeout(Duration::from_secs(secs), client.messages().next())
        .await
        .expect("nothing arrived in time")
        .expect("the client was shut down")
        .expect("receiving failed")
}

/// The next message's text from `from`, skipping nothing.
async fn text_from(client: &Client, from: &str) -> String {
    match next(client, 20).await {
        Incoming::Message(m) => {
            assert_eq!(m.from, from);
            text_of(m)
        }
        other => panic!("expected a message, got {other:?}"),
    }
}

async fn pair(tenant: &Tenant) {
    tenant
        .sign_up_without_phone("alice", "alice correct horse")
        .await
        .unwrap();
    tenant
        .sign_up_without_phone("bob", "bob correct horse")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_users_find_each_other_and_talk_in_order() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();

    let to_bob = alice.find("bob").await.unwrap().expect("bob is registered");
    assert_eq!(to_bob, bob.address().user);
    assert_eq!(alice.find("nobody").await.unwrap(), None);

    for i in 0..5 {
        alice.send(&to_bob, format!("a{i}")).await.unwrap();
    }
    for i in 0..5 {
        assert_eq!(
            text_from(&bob, &alice.address().user).await,
            format!("a{i}")
        );
    }
    bob.send(&alice.address().user, "b0").await.unwrap();
    assert_eq!(text_from(&alice, &bob.address().user).await, "b0");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_goes_through_while_a_receive_waits() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();

    let waiting = {
        let alice = alice.clone();
        tokio::spawn(async move { next(&alice, 30).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokio::time::timeout(
        Duration::from_secs(10),
        alice.send(&bob.address().user, "hi"),
    )
    .await
    .expect("the send waited on the receive")
    .unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "hi");
    bob.send(&alice.address().user, "back").await.unwrap();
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
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    // Saved at once, before anything is sent.
    assert!(dir.path().join("state").exists());
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(&bob.address().user, "one").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "one");
    alice.shutdown().await;
    drop(alice);

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    // The session bob holds still reads: nothing reported unreadable.
    bob.send(&alice.address().user, "two").await.unwrap();
    assert_eq!(text_from(&alice, &bob.address().user).await, "two");
    alice.send(&bob.address().user, "three").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "three");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_copy_is_recovered_from_and_reported_once() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let path = dir.path().join("state");
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(&bob.address().user, "one").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "one");
    let old = std::fs::read(&path).unwrap();
    // Move the conversation on, then put the older copy back.
    for text in ["two", "three"] {
        bob.send(&alice.address().user, text).await.unwrap();
        assert_eq!(text_from(&alice, &bob.address().user).await, text);
        alice.send(&bob.address().user, text).await.unwrap();
        assert_eq!(text_from(&bob, &alice.address().user).await, text);
    }
    alice.shutdown().await;
    drop(alice);
    std::fs::write(&path, &old).unwrap();

    // No error to handle: the client recovers and replaces the old copy.
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_ne!(
        std::fs::read(&path).unwrap(),
        old,
        "the older copy was kept"
    );

    // Bob's next messages go to a session alice no longer has: reported
    // once, however many arrive.
    bob.send(&alice.address().user, "lost-1").await.unwrap();
    bob.send(&alice.address().user, "lost-2").await.unwrap();
    // First: the sessions were reset, before anything that came after.
    assert_eq!(next(&alice, 20).await, Incoming::SessionsReset);
    assert_eq!(
        next(&alice, 20).await,
        Incoming::Unreadable {
            from: bob.address().user.clone()
        }
    );
    // Alice writes first; the conversation heals both ways.
    alice.send(&bob.address().user, "again").await.unwrap();
    let mut seen = Vec::new();
    while seen.is_empty() {
        match next(&bob, 20).await {
            Incoming::Message(m) => seen.push(text_of(m)),
            Incoming::Unreadable { .. } => {}
            Incoming::SessionsReset => panic!("bob's sessions were reset"),
            Incoming::Delivered { .. } => unreachable!("next skips these"),
            Incoming::Sent { .. } => panic!("nobody here has a second device"),
        }
    }
    assert_eq!(seen, vec!["again".to_owned()]);
    bob.send(&alice.address().user, "healed").await.unwrap();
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
    let Err(e) = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep)
        .await
    else {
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
        .sign_in_without_phone("alice", "alice correct horse", None)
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
    let e = alice.send(&alice.address().user, "x").await.unwrap_err();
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
        .sign_in_without_phone("alice", "alice correct horse", None)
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
        .sign_in_without_phone("bob", "bob correct horse", Some(keep))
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
    let id = alice
        .send(&bob.address().user, "needs a receipt")
        .await
        .unwrap();
    assert_eq!(
        text_from(&bob, &alice.address().user).await,
        "needs a receipt"
    );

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
    // Alice's wait, which only waited, ends with the receipt's notice
    // (decision 0166) and nothing else.
    match tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .expect("alice's wait did not end with the receipt")
        .unwrap()
    {
        Some(Ok(Incoming::Delivered { to, id: got })) => {
            assert_eq!(to, bob.address().user);
            assert_eq!(got, id);
        }
        other => panic!("alice's wait ended with {other:?}"),
    }
}

/// Both open a session with the other at once, so each one's first message
/// replaces the other's session. Nothing may be lost or reported, and both
/// directions must still read afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn first_contact_from_both_sides_at_once_loses_nothing_and_reports_nothing() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    let n = 50;
    let (a, b) = (alice.clone(), bob.clone());
    let (to_bob, to_alice) = (bob.address().user.clone(), alice.address().user.clone());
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
                Incoming::Delivered { .. } => unreachable!("next skips these"),
                Incoming::Sent { .. } => panic!("nobody here has a second device"),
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
            .send(&bob.address().user, format!("later {round}"))
            .await
            .unwrap();
        bob.send(&alice.address().user, format!("later back {round}"))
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
                Incoming::Delivered { .. } => unreachable!("next skips these"),
                Incoming::Sent { .. } => panic!("nobody here has a second device"),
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
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    // Saved at sign-in, before any session: the older copy.
    let (old, counter) = (
        std::fs::read(&path).unwrap(),
        store.0.load(Ordering::SeqCst),
    );
    // A new session moves the state's generation on; signing in again is
    // when the directory witnesses it.
    alice.send(&bob.address().user, "one").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "one");
    alice.shutdown().await;
    drop(alice);
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    alice.shutdown().await;
    drop(alice);
    // The older copy, and the store's counter with it: only the directory
    // can tell.
    std::fs::write(&path, &old).unwrap();
    store.0.store(counter, Ordering::SeqCst);

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    bob.send(&alice.address().user, "lost").await.unwrap();
    assert_eq!(next(&alice, 20).await, Incoming::SessionsReset);
    assert_eq!(
        next(&alice, 20).await,
        Incoming::Unreadable {
            from: bob.address().user.clone()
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
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send(&bob.address().user, "one").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "one");
    alice.shutdown().await;
    drop(alice);
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    bob.send(&alice.address().user, "two").await.unwrap();
    match next(&alice, 20).await {
        Incoming::Message(m) => assert_eq!(text_of(m), "two"),
        other => panic!("after resuming: {other:?}"),
    }
}

struct FailingSave {
    file: FileStateSink,
    fail: std::sync::atomic::AtomicBool,
}
impl StateSink for FailingSave {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
    fn save(&self, bytes: &[u8]) -> Result<(), String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("disk full".into());
        }
        self.file.save(bytes)
    }
}
fn failing_storage(dir: &Dir) -> (KeepState, Arc<FailingSave>) {
    let sink = Arc::new(FailingSave {
        file: FileStateSink::new(dir.path().join("device")),
        fail: std::sync::atomic::AtomicBool::new(false),
    });
    (
        KeepState {
            sink: sink.clone(),
            store: MemoryStore::new(),
        },
        sink,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_whose_first_save_failed_can_be_retried() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let (storage, sink) = failing_storage(&dir);
    sink.fail.store(true, Ordering::SeqCst);
    let first = t
        .sign_in_without_phone("alice", "alice correct horse", Some(storage.clone()))
        .await;
    assert_eq!(first.err().unwrap().kind(), ErrorKind::State);
    sink.fail.store(false, Ordering::SeqCst);
    let retry = t
        .sign_in_without_phone("alice", "alice correct horse", Some(storage))
        .await;
    assert!(
        retry.is_ok(),
        "retry with working storage: {:?}",
        retry.err().map(|e| (e.kind(), e.to_string()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_that_failed_to_save_is_never_delivered() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let (storage, sink) = failing_storage(&dir);
    let a = t
        .sign_in_without_phone("alice", "alice correct horse", Some(storage))
        .await
        .unwrap();
    let b = t
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    let saved = sink.load().unwrap().unwrap();
    sink.fail.store(true, Ordering::SeqCst);
    let e = a.send(&b.address().user, "rejected").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::State);
    let mut am = a.messages();
    let mut bm = b.messages();
    // Leave the usual receive loop running. A sender-side failure must not
    // cancel the observation of the recipient.
    let worker = tokio::spawn(async move { am.next().await });
    let arrived = tokio::time::timeout(Duration::from_secs(12), bm.next()).await;
    worker.abort();
    assert!(
        saved == sink.load().unwrap().unwrap(),
        "the failed sink wrote data"
    );
    assert!(arrived.is_err(), "recipient got {arrived:?} after State");
}

/// A sink whose saves fail from the `fail_from`th on (counting from 1).
struct SaveCounter {
    file: FileStateSink,
    saves: AtomicUsize,
    fail_from: AtomicUsize,
}
impl StateSink for SaveCounter {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
    fn save(&self, bytes: &[u8]) -> Result<(), String> {
        let n = self.saves.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= self.fail_from.load(Ordering::SeqCst) {
            return Err("disk full".into());
        }
        self.file.save(bytes)
    }
}

/// The identity is saved before it is bound, so a sign-in that fails after
/// binding (its first full save) is retried under the same key; a copy of
/// that pending identity put back once the device has sent is refused, and
/// so is one made for another user.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_failed_after_binding_is_retried_under_the_same_key() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let sink = Arc::new(SaveCounter {
        file: FileStateSink::new(dir.path().join("device")),
        saves: AtomicUsize::new(0),
        fail_from: AtomicUsize::new(2),
    });
    let store = MemoryStore::new();
    let keep = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    // The pending identity saves; the full state after binding does not.
    let first = t
        .sign_in_without_phone("alice", "alice correct horse", Some(keep.clone()))
        .await;
    assert_eq!(first.err().unwrap().kind(), ErrorKind::State);
    let pending = sink.load().unwrap().unwrap();

    // Another user cannot be signed in from it.
    let other = Arc::new(SaveCounter {
        file: FileStateSink::new(dir.path().join("other")),
        saves: AtomicUsize::new(0),
        fail_from: AtomicUsize::new(usize::MAX),
    });
    other.file.save(&pending).unwrap();
    let wrong = t
        .sign_in_without_phone(
            "bob",
            "bob correct horse",
            Some(KeepState {
                sink: other,
                store: store.clone(),
            }),
        )
        .await;
    let wrong = wrong.err().unwrap();
    assert_eq!(wrong.kind(), ErrorKind::IdentityMismatch);
    assert!(wrong.to_string().contains("alice"), "{wrong}");

    // The retry binds the same key, and the full state replaces the pending one.
    sink.fail_from.store(usize::MAX, Ordering::SeqCst);
    let a = t
        .sign_in_without_phone("alice", "alice correct horse", Some(keep.clone()))
        .await
        .unwrap();
    assert_ne!(sink.load().unwrap().unwrap(), pending);
    let b = t
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    a.send(&b.address().user, "after the retry").await.unwrap();
    let mut bm = b.messages();
    let got = tokio::time::timeout(Duration::from_secs(10), bm.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(got, Incoming::Message(m) if m.content == Content::Text("after the retry".into()))
    );
    a.shutdown().await;

    // Put back after a send: older than the store's counter, refused.
    sink.file.save(&pending).unwrap();
    let stale = t
        .sign_in_without_phone("alice", "alice correct horse", Some(keep))
        .await;
    assert_eq!(stale.err().unwrap().kind(), ErrorKind::State);
}

/// Every delivered notice `client` gives within `secs`, waiting for `want`.
async fn delivered(client: &Client, want: usize, secs: u64) -> Vec<(String, String)> {
    let mut got = Vec::new();
    while got.len() < want {
        match next_any(client, secs).await {
            Incoming::Delivered { to, id } => got.push((to, id)),
            other => panic!("expected a delivered notice, got {other:?}"),
        }
    }
    got
}

/// One more poll on `client`, as an app's loop makes after each item: it
/// sends the receipts owed for what was handed over.
async fn poll_once(client: &Client) {
    let _ = tokio::time::timeout(Duration::from_millis(500), client.messages().next()).await;
}

/// Decision 0166: a send returns its id, and the recipient's receipt comes
/// back as one delivered notice naming it.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_returns_an_id_and_its_receipt_names_it_once() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();

    let first = alice.send(&bob.address().user, "hi").await.unwrap();
    let second = alice.send(&bob.address().user, "again").await.unwrap();
    for id in [&first, &second] {
        assert_eq!(id.len(), 32, "{id}");
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }
    assert_ne!(first, second);
    assert_eq!(text_from(&bob, &alice.address().user).await, "hi");
    assert_eq!(text_from(&bob, &alice.address().user).await, "again");
    poll_once(&bob).await;

    let got = delivered(&alice, 2, 30).await;
    assert_eq!(
        got,
        vec![
            (bob.address().user.clone(), first),
            (bob.address().user.clone(), second)
        ]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(800), alice.messages().next())
            .await
            .is_err(),
        "each notice is given once"
    );
}

/// Decision 0166: a notice handed over is given again after a restart until
/// the app asks for the next item, as a message is (decision 0153).
#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_notice_survives_a_restart_until_the_next_ask() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    let id = alice.send(&bob.address().user, "hi").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "hi");
    poll_once(&bob).await;
    assert_eq!(
        delivered(&alice, 1, 30).await,
        vec![(bob.address().user.clone(), id.clone())]
    );
    // A head that saves for itself (the wasm module) is still owed the save
    // that releases a handed notice after any other save.
    {
        let mut engine = alice.engine().lock().await;
        engine.state_saved();
        assert!(engine.save_due(), "a handed notice owes a save");
    }
    // A send saves the state before it goes out, with the receipt already
    // read: after this, only the saved notice can bring it back, not the
    // relay handing the receipt over again.
    alice.send(&bob.address().user, "after").await.unwrap();
    alice.shutdown().await;
    drop(alice);

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_eq!(
        delivered(&alice, 1, 30).await,
        vec![(bob.address().user.clone(), id)],
        "given again: the app may not have had it"
    );
    poll_once(&alice).await;
    alice.shutdown().await;
    drop(alice);

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let more = tokio::time::timeout(Duration::from_millis(800), alice.messages().next()).await;
    assert!(
        more.is_err(),
        "released once the app asked for the next item: {more:?}"
    );
}

/// Decision 0166: a message still being resent is never dropped to make
/// room; a recipient whose share of the outbox is full is refused, and
/// frees up as receipts arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_outbox_refuses_a_send_instead_of_dropping_one() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let dir = Dir::new();
    let store = MemoryStore::new();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let to_bob = bob.address().user.clone();
    bob.shutdown().await;
    drop(bob);

    // An outbox of 8, so one recipient's share is 2.
    alice.engine().lock().await.limit_outbox(8);
    let one = alice.send(&to_bob, "one").await.unwrap();
    let two = alice.send(&to_bob, "two").await.unwrap();
    let refused = alice.send(&to_bob, "three").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused}");

    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "one");
    assert_eq!(text_from(&bob, &alice.address().user).await, "two");
    poll_once(&bob).await;
    assert_eq!(
        delivered(&alice, 2, 30).await,
        vec![(to_bob.clone(), one), (to_bob.clone(), two)]
    );
    alice.send(&to_bob, "three").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "three");
}

/// A message the server refused is not in the saved state either: a device
/// that stops right after the refusal does not send it once it is back.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_send_is_not_sent_after_a_restart() {
    let tenant = tenant().await;
    pair(&tenant).await;
    tenant
        .sign_up_without_phone("carol", "carol correct horse")
        .await
        .unwrap();
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    let carol = tenant
        .sign_in_without_phone("carol", "carol correct horse", None)
        .await
        .unwrap();

    // Carol fills Bob's queue on the server, so it refuses Alice.
    let large = "x".repeat(900_000);
    let mut filled = 0;
    while carol
        .send(&bob.address().user, large.as_str())
        .await
        .is_ok()
    {
        filled += 1;
    }
    carol.shutdown().await;
    let refused = alice
        .send(&bob.address().user, large.as_str())
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused}");
    alice.shutdown().await;
    drop(alice);
    for _ in 0..filled {
        // They come in one batch, 64 MiB to open in a debug build.
        next(&bob, 120).await;
    }
    // Bob's queue is empty once he asks again.
    poll_once(&bob).await;

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    alice.send(&bob.address().user, "last").await.unwrap();
    // Alice polls meanwhile, which resends whatever the state still holds.
    let polling = tokio::spawn(async move {
        loop {
            let _ = alice.messages().next().await;
        }
    });
    let mut got = Vec::new();
    while let Ok(item) = tokio::time::timeout(Duration::from_secs(8), bob.messages().next()).await {
        if let Some(Ok(Incoming::Message(m))) = item {
            got.push(text_of(m));
        }
    }
    polling.abort();
    let got: Vec<&str> = got.iter().map(|t| &t[..4]).collect();
    assert_eq!(got, ["last"], "the refused message stays unsent");
}

/// The example that keeps state (`examples/chat.rs`), run as written.
#[path = "../examples/chat.rs"]
#[allow(dead_code)]
mod chat_example;

/// The example keeps its device across runs: a message handed over again
/// is shown once, because it is kept by id, and a send is marked delivered
/// on the sender's next run. The TypeScript example has the same test.
#[tokio::test(flavor = "multi_thread")]
async fn the_example_that_keeps_state_is_the_same_device_across_runs() {
    use chat_example::{Chat, Seen, chat};
    let tenant = tenant().await;
    pair(&tenant).await;
    let dir = Dir::new();
    let (alice_store, bob_store) = (MemoryStore::new(), MemoryStore::new());
    let (tenant, dir) = (&tenant, &dir);
    let (alice_store, bob_store) = (&alice_store, &bob_store);
    let run = move |me: &'static str,
                    them: &'static str,
                    say: Option<&'static str>,
                    secs: u64,
                    until: &'static (dyn Fn(&Seen) -> bool + Sync)| async move {
        let store: Arc<dyn SecureStore + Send + Sync> = if me == "alice" {
            alice_store.clone()
        } else {
            bob_store.clone()
        };
        let password = if me == "alice" {
            "alice correct horse"
        } else {
            "bob correct horse"
        };
        // Accounts with no phone: the test's stand-in for the phone's
        // computer, as in the TypeScript example's test.
        let sign_in = move |keep| -> chat_example::Pending<'_, Client> {
            Box::pin(async move { Ok(tenant.sign_in_without_phone(me, password, keep).await?) })
        };
        chat(Chat {
            sign_in: &sign_in,
            them,
            say,
            folder: dir.path().join(me),
            store: Some(store),
            listen: Duration::from_secs(secs),
            until,
            show: &|_| {},
        })
        .await
    };
    // Bob signs in once, so Alice can find him.
    run("bob", "alice", None, 0, &|_| true).await.unwrap();
    let first = run("alice", "bob", Some("hello"), 0, &|_| true)
        .await
        .unwrap();
    let id = first.sent.expect("an id");
    // Bob stops as soon as he has it, before asking again: the client has
    // not let go of it, so his next run is handed it again.
    let got = run("bob", "alice", None, 30, &|s| s.received.len() == 1)
        .await
        .unwrap();
    assert_eq!(got.received.len(), 1);
    assert_eq!(got.received[0].2, "hello");
    let again = run("bob", "alice", None, 2, &|_| false).await.unwrap();
    assert!(
        again.received.is_empty(),
        "a message kept by id was shown twice: {:?}",
        again.received
    );
    // Alice's next run is the device that sent it, so the notice names it.
    let later = run("alice", "bob", None, 30, &|s| s.delivered.len() == 1)
        .await
        .unwrap();
    assert_eq!(later.delivered, vec![id.clone()]);
    let book: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("alice/messages.json")).unwrap())
            .unwrap();
    assert_eq!(book[&id]["text"], "hello");
    assert_eq!(book[&id]["delivered"], true);
}

/// Changing a password (decision 0169) through the client: a wrong current
/// password and a weak new one are refused with their kinds, the change ends
/// the old password at the server, and the client carries on as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_needs_the_current_one_and_ends_the_old_one() {
    let tenant = tenant().await;
    pair(&tenant).await;
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .unwrap();
    let bob = tenant
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();

    let wrong = alice
        .change_password("not alice's password", "alice new horse")
        .await
        .unwrap_err();
    assert_eq!(wrong.kind(), ErrorKind::SignInRefused, "{wrong:?}");
    let weak = alice
        .change_password("alice correct horse", "short")
        .await
        .unwrap_err();
    assert_eq!(weak.kind(), ErrorKind::WeakPassword, "{weak:?}");

    alice
        .change_password("alice correct horse", "alice new horse")
        .await
        .unwrap();
    // The old password no longer signs in (refused at the account service,
    // before any device is bound).
    let old = tenant
        .sign_in_without_phone("alice", "alice correct horse", None)
        .await
        .err()
        .expect("the old password was refused");
    assert_eq!(old.kind(), ErrorKind::SignInRefused, "{old:?}");

    // The client carries on.
    alice.send(&bob.address().user, "still here").await.unwrap();
    assert_eq!(text_from(&bob, &alice.address().user).await, "still here");

    // The server holds the new one: changing back needs it.
    alice
        .change_password("alice new horse", "alice correct horse")
        .await
        .unwrap();
}

/// A store that can lock, as a keychain does: its key is at hand, its
/// counter is not. `fixed` lets the counter be read but not moved. `half`
/// moves it once and then fails, as a store does that locks before it reads
/// back what it wrote.
struct LockingStore {
    counter: AtomicU64,
    locked: AtomicBool,
    fixed: AtomicBool,
    half: AtomicBool,
}

impl LockingStore {
    fn new() -> Arc<LockingStore> {
        Arc::new(LockingStore {
            counter: AtomicU64::new(0),
            locked: false.into(),
            fixed: false.into(),
            half: false.into(),
        })
    }
    fn refuse(&self, when: &AtomicBool) -> Result<(), SecureStoreError> {
        match when.load(Ordering::SeqCst) {
            true => Err(SecureStoreError::Unavailable("locked".into())),
            false => Ok(()),
        }
    }
}

impl SecureStore for LockingStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        self.refuse(&self.locked)?;
        Ok([0x5a; 32])
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        self.refuse(&self.locked)?;
        Ok(self.counter.load(Ordering::SeqCst))
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        self.refuse(&self.locked)?;
        self.refuse(&self.fixed)?;
        let moved = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        match self.half.swap(false, Ordering::SeqCst) {
            true => Err(SecureStoreError::Unavailable("locked".into())),
            false => Ok(moved),
        }
    }
}

/// Locks the store right after the next save, once armed.
struct LocksAfterSave {
    file: FileStateSink,
    store: Arc<LockingStore>,
    armed: AtomicBool,
}

impl StateSink for LocksAfterSave {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
    fn save(&self, bytes: &[u8]) -> Result<(), String> {
        self.file.save(bytes)?;
        if self.armed.swap(false, Ordering::SeqCst) {
            self.store.locked.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// The store locks between the save and the counter. The send is refused,
/// so the message must be in no saved state: the app quits, starts again,
/// the person sends it again, and the friend gets it once.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_refused_as_the_store_locked_is_not_sent_after_a_restart() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let store = LockingStore::new();
    let sink = Arc::new(LocksAfterSave {
        file: FileStateSink::new(dir.path().join("state")),
        store: store.clone(),
        armed: false.into(),
    });
    let keep = Some(KeepState {
        sink: sink.clone(),
        store: store.clone(),
    });
    let alice = t
        .sign_in_without_phone("alice", "alice correct horse", keep.clone())
        .await
        .unwrap();
    let bob = t
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send("bob", "zero").await.unwrap();
    sink.armed.store(true, Ordering::SeqCst);
    let refused = alice.send("bob", "one").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::StoreUnavailable, "{refused}");
    alice.shutdown().await;
    store.locked.store(false, Ordering::SeqCst);
    let alice = t
        .sign_in_without_phone("alice", "alice correct horse", keep)
        .await
        .unwrap();
    alice.send("bob", "one again").await.unwrap();
    // Alice polls meanwhile, which resends whatever the state still holds.
    let polling = tokio::spawn(async move {
        loop {
            let _ = alice.messages().next().await;
        }
    });
    let mut got = Vec::new();
    while let Ok(item) = tokio::time::timeout(Duration::from_secs(8), bob.messages().next()).await {
        if let Some(Ok(Incoming::Message(m))) = item {
            got.push(text_of(m));
        }
    }
    polling.abort();
    assert_eq!(got, ["zero", "one again"]);
}

/// Many sends refused at the counter leave the saved state one step ahead
/// of the store, not one for each: after a restart, a copy from then is
/// still caught as older than the next send.
#[tokio::test(flavor = "multi_thread")]
async fn refused_sends_do_not_add_up_ahead_of_the_counter() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let store = LockingStore::new();
    let sink = Arc::new(FileStateSink::new(dir.path().join("state")));
    let sign_in = || {
        let keep = KeepState {
            sink: sink.clone(),
            store: store.clone(),
        };
        t.sign_in_without_phone("alice", "alice correct horse", Some(keep))
    };
    let alice = sign_in().await.unwrap();
    let _bob = t
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send("bob", "zero").await.unwrap();
    store.fixed.store(true, Ordering::SeqCst);
    for _ in 0..70 {
        alice.send("bob", "x").await.unwrap_err();
    }
    let old = sink.load().unwrap().unwrap();
    alice.shutdown().await;
    store.fixed.store(false, Ordering::SeqCst);
    let alice = sign_in().await.unwrap();
    alice.send("bob", "after").await.unwrap();
    alice.shutdown().await;
    let newest = sink.load().unwrap().unwrap();
    for (state, reset) in [(newest, false), (old, true)] {
        sink.save(&state).unwrap();
        let alice = sign_in().await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), alice.messages().next()).await;
        let seen = matches!(first, Ok(Some(Ok(Incoming::SessionsReset))));
        assert_eq!(seen, reset, "{first:?}");
        alice.shutdown().await;
    }
}

/// Whether alice's next start under `keep` drops her sessions.
async fn starts_anew(t: &Tenant, keep: KeepState) -> bool {
    let alice = t
        .sign_in_without_phone("alice", "alice correct horse", Some(keep))
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), alice.messages().next()).await;
    alice.shutdown().await;
    matches!(first, Ok(Some(Ok(Incoming::SessionsReset))))
}

/// A sink that fails while `full`.
struct Full {
    file: FileStateSink,
    full: AtomicBool,
}

impl StateSink for Full {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
    fn save(&self, bytes: &[u8]) -> Result<(), String> {
        match self.full.load(Ordering::SeqCst) {
            true => Err("disk full".into()),
            false => self.file.save(bytes),
        }
    }
}

/// A send the store refused is over once a poll has moved the counter for
/// it. A later answer whose save fails moves nothing: the state saved before
/// is still the newest.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_refused_before_does_not_make_a_later_state_old() {
    for refused_before in [false, true] {
        let t = tenant().await;
        pair(&t).await;
        let dir = Dir::new();
        let store = LockingStore::new();
        let sink = Arc::new(Full {
            file: FileStateSink::new(dir.path().join("state")),
            full: false.into(),
        });
        let keep = KeepState {
            sink: sink.clone(),
            store: store.clone(),
        };
        let alice = t
            .sign_in_without_phone("alice", "alice correct horse", Some(keep.clone()))
            .await
            .unwrap();
        let bob = t
            .sign_in_without_phone("bob", "bob correct horse", None)
            .await
            .unwrap();
        alice.send("bob", "hello").await.unwrap();
        next(&bob, 10).await;
        if refused_before {
            store.fixed.store(true, Ordering::SeqCst);
            alice.send("bob", "refused").await.unwrap_err();
            store.fixed.store(false, Ordering::SeqCst);
        }
        bob.send("alice", "a question").await.unwrap();
        next(&alice, 10).await;
        sink.full.store(true, Ordering::SeqCst);
        let refused = alice.send("bob", "an answer").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::State, "{refused}");
        alice.shutdown().await;
        sink.full.store(false, Ordering::SeqCst);
        assert!(!starts_anew(&t, keep).await, "refused: {refused_before}");
    }
}

/// A store that moves its counter and then says it failed: the move counts
/// once, or the saved state would be behind the store and taken for old.
#[tokio::test(flavor = "multi_thread")]
async fn a_counter_moved_by_a_store_that_then_failed_counts_once() {
    let t = tenant().await;
    pair(&t).await;
    let dir = Dir::new();
    let store = LockingStore::new();
    let keep = KeepState {
        sink: Arc::new(FileStateSink::new(dir.path().join("state"))),
        store: store.clone(),
    };
    let alice = t
        .sign_in_without_phone("alice", "alice correct horse", Some(keep.clone()))
        .await
        .unwrap();
    let bob = t
        .sign_in_without_phone("bob", "bob correct horse", None)
        .await
        .unwrap();
    alice.send("bob", "hello").await.unwrap();
    next(&bob, 10).await;
    let idle = async |secs| {
        let _ = tokio::time::timeout(Duration::from_secs(secs), async {
            let mut items = alice.messages();
            while items.next().await.is_some() {}
        })
        .await;
    };
    idle(2).await;
    store.half.store(true, Ordering::SeqCst);
    let refused = alice.send("bob", "refused").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::StoreUnavailable, "{refused}");
    idle(1).await;
    alice.shutdown().await;
    assert!(!starts_anew(&t, keep).await);
}
