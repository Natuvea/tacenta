//! Decision 0162, increment 4 through the app surface: a phone signs up
//! with its secret words and its account key, people check each other by
//! scanning codes, and then talk. Multi-device; hidden until switch-over.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountSigner, BackupState, CheckedBy, Client, Content, Endpoints, ErrorKind, FileStateSink,
    Incoming, KeepState, Message, Met, SecureStore, SecureStoreError, SoftwareAccountSigner,
    StateSink, Tenant, TenantHandle,
};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

async fn tenant() -> Tenant {
    tenant_with_push().await.0
}

/// A tenant on a server whose Apple and Google push services are
/// recorded, not reached (increment 16); the server's push tokens; and
/// the recorder.
async fn tenant_with_push() -> (
    Tenant,
    Arc<tacenta_server::push::PushWaker>,
    Arc<tacenta_server::push_http::Recording>,
) {
    let (api_key, endpoints, push, recording) = server_with_push().await;
    (
        Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None)),
        push,
        recording,
    )
}

/// As [`tenant_with_push`], with the tenant's key and the server's
/// addresses in place of the tenant.
async fn server_with_push() -> (
    String,
    Endpoints,
    Arc<tacenta_server::push::PushWaker>,
    Arc<tacenta_server::push_http::Recording>,
) {
    let (api_key, endpoints, push, recording, _) = server_and_directory().await;
    (api_key, endpoints, push, recording)
}

/// As [`server_with_push`], with the server's directory.
async fn server_and_directory() -> (
    String,
    Endpoints,
    Arc<tacenta_server::push::PushWaker>,
    Arc<tacenta_server::push_http::Recording>,
    Arc<Mutex<tacenta_directory::Directory>>,
) {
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
    let recording = Arc::new(tacenta_server::push_http::Recording::new(
        tacenta_client::PushPlatform::Apple,
        None,
    ));
    let sink: Arc<dyn tacenta_server::push::PushSink> = recording.clone();
    server
        .push()
        .set_sink(tacenta_client::PushPlatform::Apple, Some(sink));
    let push = server.push().clone();
    let directory = server.directory_for_test();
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
    (api_key, endpoints, push, recording, directory)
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

fn key(n: u8) -> Arc<dyn AccountSigner> {
    Arc::new(SoftwareAccountSigner::from_scalar(&[n; 32]).unwrap())
}

/// Sign `name` up as a phone, then back the words up, typing back the
/// first four letters of each word, as a person may. Returns the client
/// and the words as typed.
async fn backed_up(
    tenant: &Tenant,
    name: &str,
    n: u8,
    kept: Option<KeepState>,
) -> (Client, Vec<String>) {
    let client = tenant
        .sign_up(name, &format!("{name} correct horse"), kept, key(n))
        .await
        .unwrap();
    let backup = client.devices().back_up(&*key(n)).await.unwrap();
    let words = backup.words();
    assert_eq!(words.len(), 13);
    let typed: Vec<String> = words.iter().map(|w| w.chars().take(4).collect()).collect();
    backup.confirm(&typed).await.unwrap();
    (client, typed)
}

/// Two words the wrong way round. The first two of 13 random words are now
/// and then the same one.
fn mistype(words: &mut [String]) {
    let other = words.iter().position(|w| *w != words[0]).unwrap();
    words.swap(0, other);
}

/// As [`backed_up`], for the client alone.
async fn phone(tenant: &Tenant, name: &str, n: u8, kept: Option<KeepState>) -> Client {
    backed_up(tenant, name, n, kept).await.0
}

/// How many saves a phone's sign-up makes, on a user of its own: the last
/// is the one after its list is published, the one before it the list's.
async fn sign_up_saves(tenant: &Tenant) -> u64 {
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(1_000),
    });
    let zed = tenant
        .sign_up(
            "zed",
            "zed correct horse",
            Some(KeepState {
                sink: sink.clone(),
                store,
            }),
            key(26),
        )
        .await
        .unwrap();
    zed.shutdown().await;
    1_000 - sink.allow.load(Ordering::SeqCst)
}

/// Both people check each other.
async fn check_both(a: &Client, b: &Client) {
    let (a_user, b_user) = (&a.address().user, &b.address().user);
    let a_checks = a
        .contacts()
        .check(b_user.split('/').nth(1).unwrap())
        .await
        .unwrap();
    let b_checks = b
        .contacts()
        .check(a_user.split('/').nth(1).unwrap())
        .await
        .unwrap();
    a_checks.scan(b_checks.code()).await.unwrap();
    b_checks.scan(a_checks.code()).await.unwrap();
    a_checks.confirm(Met::InPerson).await.unwrap();
    b_checks.confirm(Met::Video).await.unwrap();
}

async fn next_text(client: &Client) -> String {
    loop {
        let item = tokio::time::timeout(Duration::from_secs(20), client.messages().next())
            .await
            .expect("nothing arrived in time")
            .expect("shut down")
            .expect("receiving failed");
        match item {
            Incoming::Message(m) => match m.content {
                Content::Text(t) => return t,
                other => panic!("expected text, got {other:?}"),
            },
            Incoming::Delivered { .. } | Incoming::SessionsReset => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_phones_sign_up_check_each_other_and_talk() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    // However the name is typed, it is the handle the account service keeps.
    for typed in ["Bob", " bob ", "ACME/bob"] {
        let check = alice.contacts().check(typed).await.unwrap();
        assert_eq!(check.user(), "acme/bob", "{typed:?}");
    }
    check_both(&alice, &bob).await;
    // Each kept how, where (as the person said) and the day.
    let listed = alice.contacts().list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].user, "acme/bob");
    assert_eq!(listed[0].by, Some(CheckedBy::Scan));
    assert_eq!(listed[0].met, Some(Met::InPerson));
    let on = listed[0].on.clone().unwrap();
    assert!(on.len() == 10 && on.starts_with("20"), "{on}");
    assert_eq!(
        bob.contacts().list().await.unwrap()[0].met,
        Some(Met::Video)
    );
    alice.send(&bob.address().user, "hi bob").await.unwrap();
    assert_eq!(next_text(&bob).await, "hi bob");
    bob.send(&alice.address().user, "hi alice").await.unwrap();
    assert_eq!(next_text(&alice).await, "hi alice");
    // Like every other call, the list is refused once the client stops.
    alice.shutdown().await;
    assert!(alice.contacts().list().await.is_err());
}

/// The next message, whole.
async fn next_message(client: &Client) -> Message {
    loop {
        let item = tokio::time::timeout(Duration::from_secs(20), client.messages().next())
            .await
            .expect("nothing arrived in time")
            .expect("shut down")
            .expect("receiving failed");
        match item {
            Incoming::Message(m) => return m,
            Incoming::Delivered { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// A message goes to a person, however their name is typed, and an answer
/// goes to the message's `from`. One of their devices is not a person: it is
/// refused, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_goes_to_a_person_and_never_to_one_device() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    for typed in ["bob", " Bob", "acme/bob", "ACME/bob "] {
        alice.send(typed, typed).await.unwrap();
        let got = next_message(&bob).await;
        assert_eq!(got.from, "acme/alice");
        assert_eq!(got.content, Content::Text(typed.into()));
        bob.send(&got.from, format!("got {typed}")).await.unwrap();
        let back = next_message(&alice).await;
        assert_eq!(back.from, "acme/bob");
        assert_eq!(back.content, Content::Text(format!("got {typed}")));
    }
    let device = bob.address().to_string();
    assert!(device.starts_with("acme/bob/"), "{device}");
    for typed in [device.as_str(), "acme/bob/1", "bob/1", "/bob", "bob/", ""] {
        let refused = alice.send(typed, "to one device").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{typed:?}");
        assert!(refused.to_string().contains("a person"), "{refused}");
    }
    // Nor is it a message to write to oneself: it would come back on the
    // other device as something a friend wrote.
    for typed in ["alice", " Alice", "acme/alice"] {
        let refused = alice.send(typed, "to myself").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{typed:?}");
        assert!(refused.to_string().contains("your own"), "{refused}");
    }
    // A name that only begins like one's own is someone else's.
    let other = alice.send("alic", "hi").await.unwrap_err();
    assert_eq!(other.kind(), ErrorKind::NotChecked);
    // Nothing was sent by those: the next message is the next thing Bob gets.
    alice.send("bob", "last").await.unwrap();
    assert_eq!(
        next_message(&bob).await.content,
        Content::Text("last".into())
    );
}

/// Everything `client` is given, as it comes.
fn everything(client: &Client) -> tokio::sync::mpsc::UnboundedReceiver<Incoming> {
    let (tell, told) = tokio::sync::mpsc::unbounded_channel();
    let client = client.clone();
    tokio::spawn(async move {
        let mut messages = client.messages();
        while let Some(item) = messages.next().await {
            if let Ok(item) = item {
                let _ = tell.send(item);
            }
        }
    });
    told
}

/// The next `n` items, and then nothing more for a while.
async fn exactly(
    told: &mut tokio::sync::mpsc::UnboundedReceiver<Incoming>,
    n: usize,
) -> Vec<Incoming> {
    let mut got = Vec::new();
    while got.len() < n {
        let item = tokio::time::timeout(Duration::from_secs(20), told.recv()).await;
        got.push(item.unwrap_or_else(|_| panic!("only {got:?}")).unwrap());
    }
    let more = tokio::time::timeout(Duration::from_secs(1), told.recv()).await;
    assert!(more.is_err(), "one too many: {more:?} after {got:?}");
    got
}

/// What a person sends on one device shows on their other one as sent by
/// them, to that friend, under the id `send` returned. Only the device that
/// sent it is told that it arrived, once for each device the friend has.
#[tokio::test(flavor = "multi_thread")]
async fn what_you_send_shows_on_your_other_device_as_sent() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let mut to_phone = everything(&alice);
    let (computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    let mut to_computer = everything(&computer);
    let mut to_bob = everything(&bob);
    learned_friends(&computer).await;

    let text = |t: &str| Content::Text(t.into());
    for (from, said, own, other) in [
        (&alice, "from the phone", 0, 1),
        (&computer, "from the computer", 1, 0),
    ] {
        let id = from.send("bob", said).await.unwrap();
        let mine = [&mut to_phone, &mut to_computer];
        assert_eq!(
            exactly(mine[other], 1).await,
            [Incoming::Sent {
                to: "acme/bob".into(),
                content: text(said),
                id: id.clone(),
            }]
        );
        assert_eq!(
            exactly(mine[own], 1).await,
            [Incoming::Delivered {
                to: "acme/bob".into(),
                id: id.clone(),
            }]
        );
        let got = exactly(&mut to_bob, 1).await;
        let [Incoming::Message(m)] = &got[..] else {
            panic!("expected a message, got {got:?}");
        };
        assert_eq!((&*m.from, &m.content), ("acme/alice", &text(said)));
        assert_ne!(m.id, id, "Bob's own id for it");
    }

    // Bob answers the person, and both of her devices have it.
    let id = bob.send("acme/alice", "hi both").await.unwrap();
    for mine in [&mut to_phone, &mut to_computer] {
        let got = exactly(mine, 1).await;
        let [Incoming::Message(m)] = &got[..] else {
            panic!("expected a message, got {got:?}");
        };
        assert_eq!((&*m.from, &m.content), ("acme/bob", &text("hi both")));
    }
    let arrived = Incoming::Delivered {
        to: "acme/alice".into(),
        id,
    };
    assert_eq!(exactly(&mut to_bob, 2).await, [arrived.clone(), arrived]);
}

/// Wait until a new computer has the friends its phone checked.
async fn learned_friends(computer: &Client) {
    for _ in 0..200 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the phone's friends never came");
}

/// Sign-up shows no words (increment 14b): the list is published at once,
/// with the card in it, and the phone keeps the words. "Back up now" until
/// a friend is checked, then "Back up your account"; the words show only
/// after the account key signs, and are backed up only when typed back
/// right. Until then no computer is added and no new card made.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_are_backed_up_only_when_typed_back() {
    let tenant = tenant().await;
    let alice = tenant
        .sign_up("alice", "alice correct horse", None, key(1))
        .await
        .unwrap();
    let bob = phone(&tenant, "bob", 2, None).await;
    let devices = alice.devices();
    assert_eq!(
        devices.profile().await.map(|p| p.backup).unwrap(),
        BackupState::Ready
    );
    check_both(&alice, &bob).await;
    assert_eq!(
        devices.profile().await.map(|p| p.backup).unwrap(),
        BackupState::Due
    );
    let code = tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .unwrap();
    let tacenta_client::ComputerSignIn::Link(link) = code else {
        panic!("a new computer shows a code");
    };
    let refused = devices.add(&link.code()).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{refused}");
    // Another key than the list's shows nothing.
    let refused = devices.back_up(&*key(9)).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    // Nor a chip that names the list's key but signs with another, or one
    // whose prompt was cancelled.
    struct Posing(bool);
    impl AccountSigner for Posing {
        fn public_key(&self) -> Vec<u8> {
            key(1).public_key()
        }
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            if self.0 {
                Err(tacenta_devicelist::SignError::Declined("cancelled".into()))
            } else {
                key(9).sign(m)
            }
        }
    }
    let posing = devices.back_up(&Posing(false)).await.err().unwrap();
    assert_eq!(posing.kind(), ErrorKind::Internal, "{posing}");
    let cancelled = devices.back_up(&Posing(true)).await.err().unwrap();
    assert_eq!(cancelled.kind(), ErrorKind::StoreUnavailable, "{cancelled}");

    let backup = devices.back_up(&*key(1)).await.unwrap();
    let mut wrong = backup.words();
    mistype(&mut wrong);
    let refused = backup.confirm(&wrong).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    let short = backup.confirm(&backup.words()[..12]).await.err().unwrap();
    assert_eq!(short.kind(), ErrorKind::InvalidArgument);
    assert_eq!(
        devices.profile().await.map(|p| p.backup).unwrap(),
        BackupState::Due
    );
    // The words shown are the card the list names: they start a new card.
    let refused = devices.new_words(&backup.words()).await.err().unwrap();
    assert_eq!(
        refused.kind(),
        ErrorKind::InvalidArgument,
        "not before the backup"
    );
    backup.confirm(&backup.words()).await.unwrap();
    assert_eq!(
        devices.profile().await.map(|p| p.backup).unwrap(),
        BackupState::BackedUp
    );
    // A second tap does nothing more; the words are not shown again.
    backup.confirm(&backup.words()).await.unwrap();
    let refused = devices.back_up(&*key(1)).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    assert!(devices.new_words(&backup.words()).await.is_ok());
    // Bob and Alice still talk.
    alice.send(&bob.address().user, "backed up").await.unwrap();
    assert_eq!(next_text(&bob).await, "backed up");
}
/// The phone sets the password a computer signs in with (increment 15):
/// with the account key and the current password, or with the account key
/// and the words when it is forgotten; a password alone does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_phone_changes_and_resets_the_password() {
    let tenant = tenant().await;
    let alice = tenant
        .sign_up("alice", "alice correct horse", None, key(1))
        .await
        .unwrap();
    let (_bob, bob_words) = backed_up(&tenant, "bob", 2, None).await;
    let devices = alice.devices();
    fn kind<T>(r: tacenta_client::Result<T>) -> ErrorKind {
        r.err().unwrap().kind()
    }
    let computer_signs_in = |password: &'static str| {
        let tenant = tenant.clone();
        async move {
            tenant
                .sign_in_computer("alice", password, None)
                .await
                .map(|_| ())
        }
    };
    // A password alone: a list's account answers that it needs the phone.
    assert_eq!(
        kind(
            alice
                .change_password("alice correct horse", "a new good horse")
                .await
        ),
        ErrorKind::NeedsPhone
    );
    // The words before they are backed up: not yet.
    let backup = devices.back_up(&*key(1)).await.unwrap();
    let words = backup.words();
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(1),
                    &tacenta_client::PasswordWith::Words(words.to_vec()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::InvalidArgument
    );
    backup.confirm(&words).await.unwrap();

    // Refused, and the password stays.
    // A chip that names the list's key but signs with another is caught on
    // the phone, before anything is sent.
    struct Posing;
    impl AccountSigner for Posing {
        fn public_key(&self) -> Vec<u8> {
            key(1).public_key()
        }
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            key(9).sign(m)
        }
    }
    assert_eq!(
        kind(
            devices
                .change_password(
                    &Posing,
                    &tacenta_client::PasswordWith::Current("alice correct horse".into()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::Internal
    );
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(9),
                    &tacenta_client::PasswordWith::Current("alice correct horse".into()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::InvalidArgument,
        "another key"
    );
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(1),
                    &tacenta_client::PasswordWith::Current("wrong horse".into()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::SignInRefused
    );
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(1),
                    &tacenta_client::PasswordWith::Current("alice correct horse".into()),
                    "short"
                )
                .await
        ),
        ErrorKind::WeakPassword
    );
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(1),
                    &tacenta_client::PasswordWith::Words(bob_words.to_vec()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::InvalidArgument,
        "another account's words"
    );
    assert_eq!(
        kind(
            devices
                .change_password(
                    &*key(1),
                    &tacenta_client::PasswordWith::Words(words[..12].to_vec()),
                    "a new good horse"
                )
                .await
        ),
        ErrorKind::InvalidArgument
    );
    assert!(computer_signs_in("alice correct horse").await.is_ok());

    // Changed with the current one.
    devices
        .change_password(
            &*key(1),
            &tacenta_client::PasswordWith::Current("alice correct horse".into()),
            "a new good horse",
        )
        .await
        .unwrap();
    assert_eq!(
        kind(computer_signs_in("alice correct horse").await),
        ErrorKind::SignInRefused
    );
    assert!(computer_signs_in("a new good horse").await.is_ok());

    // Forgotten: the words set it.
    devices
        .change_password(
            &*key(1),
            &tacenta_client::PasswordWith::Words(words.to_vec()),
            "a forgotten horse",
        )
        .await
        .unwrap();
    assert_eq!(
        kind(computer_signs_in("a new good horse").await),
        ErrorKind::SignInRefused
    );
    assert!(computer_signs_in("a forgotten horse").await.is_ok());
}

/// A code for someone else is refused naming them; nothing is kept without
/// a scan; one person checking is not enough to send.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_is_of_the_person_named_and_both_ways() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let _carol = phone(&tenant, "carol", 3, None).await;
    let bobs_code = bob
        .contacts()
        .check("alice")
        .await
        .unwrap()
        .code()
        .to_owned();

    let checking_carol = alice.contacts().check("carol").await.unwrap();
    let wrong = checking_carol.scan(&bobs_code).await.err().unwrap();
    assert_eq!(wrong.kind(), ErrorKind::InvalidArgument);
    assert_eq!(wrong.to_string(), "this code is for acme/bob");
    let early = checking_carol.confirm(Met::InPerson).await.err().unwrap();
    assert_eq!(early.kind(), ErrorKind::InvalidArgument);
    assert!(alice.contacts().list().await.unwrap().is_empty());

    let checking_bob = alice.contacts().check("bob").await.unwrap();
    assert_eq!(checking_bob.user(), "acme/bob");
    checking_bob.scan(&bobs_code).await.unwrap();
    checking_bob.confirm(Met::InPerson).await.unwrap();
    let refused = bob.send(&alice.address().user, "x").await.err().unwrap();
    assert_eq!(
        refused.kind(),
        ErrorKind::NotChecked,
        "bob has not checked alice"
    );
}

/// A phone's state is kept: signed in again, it shows the same code and
/// still talks with the person it checked.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_phone_resumes_with_its_list_and_contacts() {
    let tenant = tenant().await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = phone(&tenant, "alice", 1, keep(&dir, &store)).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let code = alice
        .contacts()
        .check("bob")
        .await
        .unwrap()
        .code()
        .to_owned();
    alice.shutdown().await;
    drop(alice);

    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_eq!(alice.contacts().check("bob").await.unwrap().code(), code);
    bob.send(&alice.address().user, "still there")
        .await
        .unwrap();
    assert_eq!(next_text(&alice).await, "still there");
}

/// Stopped right after sign-up, before anything else: the list is saved,
/// so the phone signs in again with it. Without it, the directory would
/// refuse another first list.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_list_is_saved_before_sign_up_returns() {
    let tenant = tenant().await;
    let dir = Dir::new();
    let store = MemoryStore::new();
    let alice = phone(&tenant, "alice", 1, keep(&dir, &store)).await;
    let code = alice
        .contacts()
        .check("bob")
        .await
        .unwrap()
        .code()
        .to_owned();
    drop(alice);
    let alice = tenant
        .sign_in_without_phone("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert_eq!(alice.contacts().check("bob").await.unwrap().code(), code);
}

/// A file sink that refuses saves once `allow` runs out, as a full disk or
/// an app killed mid-save would leave things.
struct Faltering {
    file: FileStateSink,
    allow: AtomicU64,
}

impl StateSink for Faltering {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        let left = self.allow.load(Ordering::SeqCst);
        if left == 0 {
            return Err("disk full".into());
        }
        self.allow.store(left - 1, Ordering::SeqCst);
        self.file.save(state)
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
}

/// The app stopped after the list was published and before it saved that:
/// started again, the phone finds the directory's copy of the very list it
/// saved, keeps it and the words, and can be checked and talk.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_stopped_after_publishing_takes_up_the_directorys_copy() {
    let tenant = tenant().await;
    let saves = sign_up_saves(&tenant).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(saves - 1),
    });
    let failed = tenant
        .sign_up(
            "alice",
            "alice correct horse",
            Some(KeepState {
                sink: sink.clone(),
                store: store.clone(),
            }),
            key(1),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failed.kind(), ErrorKind::State, "{failed}");

    let alice = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap();
    assert!(!alice.engine().lock().await.first_list_pending());
    assert_eq!(
        alice.devices().profile().await.map(|p| p.backup).unwrap(),
        BackupState::Ready
    );
    let backup = alice.devices().back_up(&*key(1)).await.unwrap();
    backup.confirm(&backup.words()).await.unwrap();
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice
        .send(&bob.address().user, "after the restart")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "after the restart");
}

/// The face or finger was cancelled at sign-up, so no list was signed:
/// started again, the phone signs its list then, and once it has, a later
/// start is a plain sign-in that keeps the list and the words.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_cancelled_at_the_chip_finishes_on_resume() {
    struct Cancelled;
    impl AccountSigner for Cancelled {
        fn public_key(&self) -> Vec<u8> {
            key(1).public_key()
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            Err(tacenta_devicelist::SignError::Declined("cancelled".into()))
        }
    }
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let refused = tenant
        .sign_up(
            "alice",
            "alice correct horse",
            keep(&dir, &store),
            Arc::new(Cancelled),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::StoreUnavailable, "{refused}");

    let alice = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap();
    let code = alice
        .contacts()
        .check("bob")
        .await
        .unwrap()
        .code()
        .to_owned();
    alice.shutdown().await;

    let alice = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap();
    assert!(!alice.engine().lock().await.first_list_pending());
    assert_eq!(alice.contacts().check("bob").await.unwrap().code(), code);
    assert_eq!(
        alice.devices().profile().await.map(|p| p.backup).unwrap(),
        BackupState::Ready
    );
}

/// The app was killed while the face or finger prompt showed: started
/// again with another password it is refused, and the name is taken; with
/// the first one it finishes all the same.
#[test]
fn a_sign_up_killed_at_the_prompt_finishes_with_the_first_password() {
    struct Hangs(std::sync::mpsc::Sender<()>);
    impl AccountSigner for Hangs {
        fn public_key(&self) -> Vec<u8> {
            key(1).public_key()
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            self.0.send(()).unwrap();
            loop {
                std::thread::park();
            }
        }
    }
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let server = runtime();
    let (api_key, endpoints, ..) = server.block_on(server_with_push());
    let tenant = || {
        Tenant::from_handle(TenantHandle::from_endpoints(
            &api_key,
            endpoints.clone(),
            None,
        ))
    };
    let (dir, store) = (Dir::new(), MemoryStore::new());

    let (asked, prompt) = std::sync::mpsc::channel();
    let (first, kept) = (tenant(), keep(&dir, &store));
    let app = runtime();
    app.spawn(async move {
        let chip = Arc::new(Hangs(asked));
        let _ = first
            .sign_up("alice", "alice correct horse", kept, chip)
            .await;
    });
    prompt.recv().unwrap();
    app.shutdown_background();

    runtime().block_on(async {
        let again = tenant()
            .resume_sign_up("alice", "another horse", keep(&dir, &store), key(1))
            .await;
        assert_eq!(again.err().unwrap().kind(), ErrorKind::SignInRefused);
        let anew = tenant()
            .sign_up("alice", "another horse", keep(&dir, &store), key(1))
            .await;
        assert_eq!(anew.err().unwrap().kind(), ErrorKind::UsernameTaken);
        let alice = tenant()
            .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
            .await
            .unwrap();
        assert!(!alice.engine().lock().await.first_list_pending());
    });
}

/// The list's save failed, so nothing was published: started again, the
/// phone makes and publishes its list then, and can be checked and talk.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_whose_list_did_not_save_finishes_on_resume() {
    let tenant = tenant().await;
    let saves = sign_up_saves(&tenant).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(saves - 2),
    });
    let failed = tenant
        .sign_up(
            "alice",
            "alice correct horse",
            Some(KeepState {
                sink: sink.clone(),
                store: store.clone(),
            }),
            key(1),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failed.kind(), ErrorKind::State, "{failed}");

    let alice = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap();
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    bob.send(&alice.address().user, "made it").await.unwrap();
    assert_eq!(next_text(&alice).await, "made it");
}
/// An account key that is not a compressed P-256 key is refused before the
/// chip is asked to sign (the list does not encode), so a wrong key never
/// costs the person a prompt.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_key_is_refused_before_any_prompt() {
    struct Short(AtomicU64);
    impl AccountSigner for Short {
        fn public_key(&self) -> Vec<u8> {
            vec![2; 32]
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(tacenta_devicelist::SignError::Declined("no".into()))
        }
    }
    let tenant = tenant().await;
    let chip = Arc::new(Short(AtomicU64::new(0)));
    let refused = tenant
        .sign_up("alice", "alice correct horse", None, chip.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{refused}");
    assert_eq!(chip.0.load(Ordering::SeqCst), 0, "no prompt");
}

/// Started again with another account key than the one the saved list
/// names (the chip's key was replaced): refused, published or not, rather
/// than reported ready with a list this phone can never sign again.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_under_another_account_key_is_refused() {
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    tenant
        .sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap()
        .shutdown()
        .await;
    let refused = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(2))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{refused}");
    let again = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(1))
        .await
        .unwrap();
    assert!(again.engine().lock().await.own_list().is_some());
}

/// The chat example (`examples/chat.rs`), run as written.
#[path = "../examples/chat.rs"]
#[allow(dead_code)]
mod chat_example;

/// The chat example as the phone's computer: the first run is added by its
/// code and numbers and sends to a friend the phone checked; the second run
/// is the same device from what it kept, with no code, and gets the reply.
#[tokio::test(flavor = "multi_thread")]
async fn the_chat_example_is_the_phones_computer_and_keeps_it() {
    use chat_example::{Chat, Pending, Step, chat, sign_in_computer};
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading(&alice);
    let dir = Dir::new();
    let store: Arc<dyn SecureStore + Send + Sync> = MemoryStore::new();
    // The phone: scan the code it is shown, then type the numbers.
    let (codes, mut code_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (numbers, mut numbers_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let codes_shown = std::sync::atomic::AtomicUsize::new(0);
    let show = |step: Step<'_>| match step {
        Step::Code(code) => {
            codes_shown.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            codes.send(code.to_owned()).unwrap();
        }
        Step::Numbers(n) => numbers.send(n.to_owned()).unwrap(),
    };
    let on_phone = alice.clone();
    let phone_adds = tokio::spawn(async move {
        let code = code_rx.recv().await.unwrap();
        let pending = on_phone.devices().add(&code).await.unwrap();
        let typed = numbers_rx.recv().await.unwrap();
        while !pending.ready().await.unwrap() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            pending.confirm(&typed, &*key(1)).await.unwrap(),
            LinkOutcome::Linked
        );
    });
    let tenant = &tenant;
    let sign_in = |keep| -> Pending<'_, Client> {
        Box::pin(sign_in_computer(
            tenant,
            "alice",
            "alice correct horse",
            keep,
            &show,
        ))
    };
    let run = |say: Option<&'static str>,
               until: &'static (dyn Fn(&chat_example::Seen) -> bool + Sync)| {
        chat(Chat {
            sign_in: &sign_in,
            them: "bob",
            say,
            folder: dir.path().join("alice"),
            store: Some(store.clone()),
            listen: Duration::from_secs(30),
            until,
            show: &|_| {},
        })
    };
    let first = run(Some("hello from the example"), &|_| true)
        .await
        .unwrap();
    phone_adds.await.unwrap();
    assert!(first.sent.is_some());
    assert_eq!(next_text(&bob).await, "hello from the example");
    assert_eq!(codes_shown.load(std::sync::atomic::Ordering::SeqCst), 1);
    bob.send("alice", "hello back").await.unwrap();
    let second = run(None, &|s| !s.received.is_empty()).await.unwrap();
    assert_eq!(
        codes_shown.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the second run is the kept device: no code"
    );
    assert_eq!(second.received.len(), 1, "{:?}", second.received);
    assert_eq!(second.received[0].2, "hello back");
}

/// A friend checked only after the example started is still written to, and
/// the example's listening time starts at that send: the whole of it is left
/// for a reply.
#[tokio::test(flavor = "multi_thread")]
async fn the_chat_example_waits_for_a_friend_and_listens_from_the_send() {
    use chat_example::{Chat, Pending, chat};
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let _reading = keep_reading(&alice);
    let dir = Dir::new();
    let computer = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &computer).await;
    pending.confirm(&numbers, &*key(1)).await.unwrap();
    let linked = loop {
        if let Some(c) = computer.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let sign_in = |_| -> Pending<'_, Client> {
        let linked = linked.clone();
        Box::pin(async move { Ok(linked) })
    };
    let friend = async {
        // Longer than the example listens.
        tokio::time::sleep(Duration::from_secs(4)).await;
        check_both(&alice, &bob).await;
        assert_eq!(next_text(&bob).await, "hi");
        bob.send("alice", "back").await.unwrap();
    };
    let example = chat(Chat {
        sign_in: &sign_in,
        them: "bob",
        say: Some("hi"),
        folder: dir.path().join("alice"),
        store: None,
        listen: Duration::from_secs(3),
        until: &|s| !s.received.is_empty(),
        show: &|_| {},
    });
    let (seen, ()) = tokio::join!(example, friend);
    let seen = seen.unwrap();
    assert!(seen.sent.is_some());
    assert_eq!(seen.received.len(), 1, "the reply came within the listen");
}

/// On a network that goes silent the example does not wait for ever, and what
/// it says is true. With no directory the message is not sent. With a relay
/// that says nothing it may be kept, if the send came before the read that
/// hangs: then this device sends it again at its next start.
#[tokio::test(flavor = "multi_thread")]
async fn the_chat_example_ends_on_a_silent_network() {
    use chat_example::{Chat, Pending, chat};
    const PW: &str = "correct horse battery";
    for directory_too in [true, false] {
        let (tenant, relay, directory, _) = tenant_on_wires().await;
        for name in ["alice", "bob"] {
            tenant.sign_up_without_phone(name, PW).await.unwrap();
        }
        let bob = tenant.sign_in_without_phone("bob", PW, None).await.unwrap();
        let dir = Dir::new();
        let (tenant, relay, directory) = (&tenant, &relay, &directory);
        let sign_in = |keep| -> Pending<'_, Client> {
            Box::pin(async move {
                let client = tenant.sign_in_without_phone("alice", PW, keep).await?;
                relay.turn(Network::Silent).await;
                if directory_too {
                    directory.turn(Network::Silent).await;
                }
                Ok(client)
            })
        };
        let shown = std::sync::Mutex::new(Vec::new());
        let show = |line: &str| shown.lock().unwrap().push(line.to_owned());
        let store = MemoryStore::new();
        let example = chat(Chat {
            sign_in: &sign_in,
            them: "bob",
            say: Some("hello"),
            folder: dir.path().join("alice"),
            store: Some(store.clone()),
            listen: Duration::from_secs(1),
            until: &|_| false,
            show: &show,
        });
        let ended = tokio::time::timeout(Duration::from_secs(25), example)
            .await
            .expect("the example is still waiting");
        let sent = ended.is_ok();
        assert!(!(sent && directory_too));
        let says = match sent {
            true => "you to bob: hello",
            false => "not sent to bob: hello",
        };
        assert_eq!(*shown.lock().unwrap(), [says]);

        relay.network.send_replace(Network::Up);
        directory.network.send_replace(Network::Up);
        if sent {
            let keep = Some(KeepState {
                sink: Arc::new(FileStateSink::new(dir.path().join("alice/state"))),
                store,
            });
            let alice = tenant
                .sign_in_without_phone("alice", PW, keep)
                .await
                .unwrap();
            let _reading = keep_reading(&alice);
            assert_eq!(next_text(&bob).await, "hello");
        }
    }
}

/// Keep reading `client`'s messages in the background, as an app does.
fn keep_reading(client: &Client) -> tokio::task::JoinHandle<()> {
    let client = client.clone();
    tokio::spawn(async move {
        let mut messages = client.messages();
        while messages.next().await.is_some() {}
    })
}

/// A computer that keeps reading while it waits (asking for the numbers
/// again, as a screen that refreshes does) still gets the phone's records:
/// the records the phone sends as the numbers match can arrive before the
/// computer has taken the list that names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_that_keeps_asking_for_the_numbers_still_gets_the_records() {
    use tacenta_client::{ComputerSignIn, LinkOutcome};
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading(&alice);
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    // The records are on their way: read them before taking the list.
    for _ in 0..10 {
        let _ = link.numbers().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let computer = link.finish().await.unwrap().expect("added");
    let _reading_too = keep_reading(&computer);
    let mut friends = Vec::new();
    for _ in 0..100 {
        friends = computer.contacts().list().await.unwrap();
        if !friends.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(friends, alice.contacts().list().await.unwrap());
}

/// Someone the phone checks after the computer was added reaches the
/// computer at once, with both idle: a check by scanning sends no message,
/// so nothing else would wake the phone to pass it on.
#[tokio::test(flavor = "multi_thread")]
async fn a_friend_checked_later_reaches_an_idle_computer() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let _reading = keep_reading(&alice);
    let (computer, link) = computer_of(&tenant, &alice, "alice", 1).await;
    let _reading_too = keep_reading(&computer);
    // Asked again while the app reads, finish still answers at once.
    let again = tokio::time::timeout(Duration::from_secs(5), link.finish()).await;
    assert!(again.expect("finish waits").unwrap().is_some());
    // Let both settle into waiting for mail.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(computer.contacts().list().await.unwrap().is_empty());
    check_both(&alice, &bob).await;
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        computer.contacts().list().await.unwrap(),
        alice.contacts().list().await.unwrap()
    );
}

/// The server refuses the records once (a full queue). The phone, idle and
/// with nothing else to send, tries again by itself, and not at every poll.
#[tokio::test(flavor = "multi_thread")]
async fn refused_records_are_sent_again_by_an_idle_phone() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let _reading = keep_reading(&alice);
    let (computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    let _reading_too = keep_reading(&computer);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let friends = async || computer.contacts().list().await.unwrap().len();
    let refuse = tacenta_client::FrameTamper {
        refuse_records: 1,
        ..Default::default()
    };
    alice.engine().lock().await.tamper_frames(refuse);
    check_both(&alice, &bob).await;
    // Let the refusal happen, then a few of the timer's polls pass.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(friends().await, 0, "refused, and not tried at every poll");
    for _ in 0..300 {
        if friends().await > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(friends().await, 1);
    // Sent: the timer stops.
    assert!(!alice.engine().lock().await.resends_wait());
}

/// "Keep signed in" on the phone reaches an idle computer at once: the list
/// it renews goes there only with the phone's records.
#[tokio::test(flavor = "multi_thread")]
async fn keeping_a_computer_signed_in_reaches_it_while_idle() {
    use tacenta_client::ComputerState;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let (computer, link) = computer_of(&tenant, &alice, "alice", 1).await;
    let _reading_too = keep_reading(&computer);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asked = tokio::time::timeout(Duration::from_secs(5), link.numbers()).await;
    assert!(
        asked
            .expect("answers while the app reads")
            .unwrap()
            .is_none()
    );
    let state = async || computer.devices().profile().await.unwrap().computer_state;
    for who in [&alice, &computer] {
        who.advance_clock(12 * 24 * 60).await.unwrap();
    }
    assert_eq!(state().await, Some(ComputerState::EndingSoon));
    // Let both settle into waiting for mail.
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice.devices().keep_signed_in(&*key(1)).await.unwrap();
    for _ in 0..100 {
        if state().await == Some(ComputerState::SignedIn) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state().await, Some(ComputerState::SignedIn));
}

/// The numbers typed wrong twice stop the link. A computer that only asks
/// whether it was added is told, rather than left waiting; a new code works
/// after the wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_is_told_when_the_numbers_did_not_match() {
    use tacenta_client::{ComputerSignIn, LinkOutcome};
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let right: u32 = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n.parse().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let wrong = format!("{:06}", (right + 1) % 1_000_000);
    assert_eq!(
        pending.confirm(&wrong, &*key(1)).await.unwrap(),
        LinkOutcome::TryAgain
    );
    assert!(link.finish().await.unwrap().is_none(), "one more try");
    assert_eq!(
        pending.confirm(&wrong, &*key(1)).await.unwrap(),
        LinkOutcome::Stopped
    );
    let mut told = None;
    for _ in 0..100 {
        match link.finish().await {
            Ok(added) => assert!(added.is_none()),
            Err(e) => {
                told = Some(e.kind());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(told, Some(ErrorKind::InvalidArgument));
    // A new code is refused at first, so the numbers can't be tried over and
    // over; after the wait it is another code, and it works.
    let first = link.code();
    let refused = link.new_code().await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    assert_eq!(link.code(), first);
    link.client_for_tests().advance_clock(2).await.unwrap();
    let second = link.new_code().await.unwrap();
    assert_ne!(second, first);
    assert_eq!(link.code(), second);
    add_by(&alice, &link, 1).await;
}

/// Add a computer to `phone`'s account, which must be reading its messages.
async fn computer_of(
    tenant: &Tenant,
    phone: &Client,
    name: &str,
    n: u8,
) -> (Client, tacenta_client::ComputerLink) {
    use tacenta_client::ComputerSignIn;
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer(name, &format!("{name} correct horse"), None)
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    let computer = add_by(phone, &link, n).await;
    (computer, link)
}

/// `phone` scans the code `link` shows, and types its numbers.
async fn add_by(phone: &Client, link: &tacenta_client::ComputerLink, n: u8) -> Client {
    use tacenta_client::LinkOutcome;
    let pending = phone.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pending.confirm(&numbers, &*key(n)).await.unwrap(),
        LinkOutcome::Linked
    );
    link.finish().await.unwrap().expect("added")
}

/// Decision 0162, increment 9: the phone adds a computer by the code on
/// its screen and the numbers typed; the computer gets the phone's records
/// and cannot change them; signed in again from its kept state, it is
/// ready at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_adds_a_computer_by_its_code_and_numbers() {
    use tacenta_client::{ComputerSignIn, LinkOutcome};
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading(&alice);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    assert_eq!(
        alice.devices().profile().await.map(|p| p.computer).unwrap(),
        None
    );
    // A computer polls `finish` from the moment it shows its code: before
    // the phone scans, it is still waiting, not refused.
    assert!(link.finish().await.unwrap().is_none(), "not scanned yet");
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(link.finish().await.unwrap().is_none(), "not added yet");
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let computer = link.finish().await.unwrap().expect("added");
    // The password is the phone's to set.
    assert_eq!(
        computer
            .devices()
            .change_password(
                &*key(1),
                &tacenta_client::PasswordWith::Current("alice correct horse".into()),
                "a new good horse"
            )
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::NeedsPhone
    );
    // The words are never asked of a computer.
    assert_eq!(
        computer
            .devices()
            .back_up(&*key(1))
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::NeedsPhone
    );
    assert_eq!(
        alice
            .devices()
            .profile()
            .await
            .map(|p| p.computer)
            .unwrap()
            .as_ref(),
        Some(computer.address())
    );
    assert_eq!(
        computer
            .devices()
            .profile()
            .await
            .map(|p| p.computer)
            .unwrap(),
        None
    );
    let _reading_too = keep_reading(&computer);
    for _ in 0..100 {
        if computer.contacts().list().await.unwrap() == alice.contacts().list().await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        computer.contacts().list().await.unwrap(),
        alice.contacts().list().await.unwrap()
    );
    // The computer talks with Bob, who takes it from Alice's new list.
    computer
        .send(&bob.address().user, "hi from alice's computer")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "hi from alice's computer");
    // The computer cannot check anyone or add a device.
    let carol = phone(&tenant, "carol", 3, None).await;
    let check = computer.contacts().check("carol").await.unwrap();
    let carols = carol.contacts().check("alice").await.unwrap();
    let refused = check.scan(carols.code()).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::NeedsPhone);
    let refused = computer
        .devices()
        .add("TACENTA-LINK:00")
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::NeedsPhone);
    // A wrong kind of code on the phone.
    let wrong = alice.devices().add(carols.code()).await.err().unwrap();
    assert_eq!(wrong.kind(), ErrorKind::InvalidArgument);
    computer.shutdown().await;
    // Signed in again from what it kept: ready, no code.
    let again = tenant
        .sign_in_computer("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let ComputerSignIn::Ready(again) = again else {
        panic!("a kept computer is ready");
    };
    assert_eq!(
        again
            .devices()
            .profile()
            .await
            .map(|p| p.computer_state)
            .unwrap(),
        Some(tacenta_client::ComputerState::SignedIn)
    );
    // Increment 11: a phone signs out only by being the account.
    let refused = alice.devices().sign_out().await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    // The phone removes the computer: the computer finds out and signs out,
    // and what it kept starts a new computer.
    alice.devices().remove(&*key(1)).await.unwrap();
    assert_eq!(
        alice.devices().profile().await.map(|p| p.computer).unwrap(),
        None
    );
    assert_eq!(
        again
            .devices()
            .profile()
            .await
            .map(|p| p.computer_state)
            .unwrap(),
        Some(tacenta_client::ComputerState::SignedIn),
        "it asks the directory at most once a minute"
    );
    again.advance_clock(1).await.unwrap();
    assert_eq!(
        again
            .devices()
            .profile()
            .await
            .map(|p| p.computer_state)
            .unwrap(),
        Some(tacenta_client::ComputerState::Removed)
    );
    again.shutdown().await;
    let fresh = tenant
        .sign_in_computer("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    let ComputerSignIn::Link(link) = fresh else {
        panic!("a removed computer starts again");
    };
    // Added again, then removed while it is away: the next sign-in asks the
    // directory and shows a code, rather than a computer that can't send.
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let second = loop {
        if let Some(c) = link.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    second.shutdown().await;
    alice.devices().remove(&*key(1)).await.unwrap();
    let away = tenant
        .sign_in_computer("alice", "alice correct horse", keep(&dir, &store))
        .await
        .unwrap();
    assert!(
        matches!(away, ComputerSignIn::Link(_)),
        "a computer removed while away starts again"
    );
}

/// Decision 0162, increment 12: "I have a new phone". The person types the
/// username and the words on the new phone, scans its code with the old
/// one, and types the numbers; the new phone takes the account, the old
/// one finds itself moved, and the new phone starts again from what it
/// kept with no password.
#[tokio::test(flavor = "multi_thread")]
async fn the_old_phone_and_the_words_move_the_account_through_the_app() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let reading = keep_reading(&old);

    // Words the person mistyped never leave the phone.
    let mut wrong = typed.clone();
    mistype(&mut wrong);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let refused = tenant
        .move_to_this_phone("alice", &wrong, keep(&dir, &store), key(9))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    let refused = tenant
        .move_to_this_phone("alice", &typed[..12], keep(&dir, &store), key(9))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);

    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    // "Add a computer" refuses a phone's code.
    let wrong_place = old.devices().add(&moving.code()).await.err().unwrap();
    assert_eq!(wrong_place.kind(), ErrorKind::InvalidArgument);
    let approving = old.devices().move_to(&moving.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = moving.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for _ in 0..100 {
        assert!(moving.finish().await.unwrap().is_none(), "not approved yet");
        if approving.ready().await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let new = loop {
        if let Some(c) = moving.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_ne!(new.address(), old.address());
    let contacts = new.contacts().list().await.unwrap();
    assert_eq!(contacts.len(), 1, "{contacts:?}");
    let mut moved = false;
    for _ in 0..100 {
        if old.devices().profile().await.map(|p| p.moved).unwrap() {
            moved = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(moved, "the old phone found itself moved");
    // It has shut down: its messages end, and it sends nothing more.
    tokio::time::timeout(Duration::from_secs(10), reading)
        .await
        .expect("the old phone's messages ended")
        .unwrap();
    assert!(old.send(&bob.address().user, "still me?").await.is_err());

    // Bob takes the new phone from its first message.
    new.send(&bob.address().user, "same alice, new phone")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "same alice, new phone");
    bob.send(&new.address().user, "welcome back").await.unwrap();
    assert_eq!(next_text(&new).await, "welcome back");

    // Started again from what it kept: no password, the same phone.
    let address = new.address().clone();
    new.shutdown().await;
    let again = tenant
        .sign_in("alice", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    assert_eq!(again.address(), &address);
    again.send(&bob.address().user, "still here").await.unwrap();
    assert_eq!(next_text(&bob).await, "still here");
}

/// A new phone that keeps asking for the numbers after the old phone
/// approved (a waiting screen refreshing) still gets the old phone's
/// records, as a computer does.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_phone_that_keeps_asking_for_the_numbers_still_gets_the_records() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let approving = old.devices().move_to(&moving.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = moving.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for _ in 0..100 {
        assert!(moving.finish().await.unwrap().is_none(), "not approved yet");
        if approving.ready().await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    for _ in 0..10 {
        let _ = moving.numbers().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let new = loop {
        if let Some(c) = moving.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _reading_new = keep_reading(&new);
    let mut friends = Vec::new();
    for _ in 0..50 {
        friends = new.contacts().list().await.unwrap();
        if !friends.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(friends.len(), 1, "{friends:?}");
}

/// The old phone scans `moving`'s code and both get ready; the numbers.
async fn move_ready(
    old: &Client,
    moving: &tacenta_client::PhoneMove,
) -> (tacenta_client::PendingLink, String) {
    let approving = old.devices().move_to(&moving.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = moving.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for _ in 0..100 {
        assert!(moving.finish().await.unwrap().is_none(), "not approved yet");
        if approving.ready().await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (approving, numbers)
}

/// The numbers typed wrong twice stop a move. The new phone is told, and
/// starting again over the state the first try kept, with a new key, moves
/// the account.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_phone_is_told_when_the_numbers_did_not_match_and_starts_again() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    let wrong = format!("{:06}", (numbers.parse::<u32>().unwrap() + 1) % 1_000_000);
    for outcome in [LinkOutcome::TryAgain, LinkOutcome::Stopped] {
        assert_eq!(approving.confirm(&wrong, &*key(1)).await.unwrap(), outcome);
    }
    let mut told = None;
    for _ in 0..100 {
        match moving.finish().await {
            Ok(done) => assert!(done.is_none()),
            Err(e) => {
                told = Some(e.kind());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(told, Some(ErrorKind::InvalidArgument));
    drop(moving);

    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(10))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let new = loop {
        if let Some(c) = moving.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_ne!(new.address(), old.address());
}

/// The save just before a move is published fails once. The old phone has
/// approved, so asking again saves, publishes and gives the client; and it
/// takes nothing from an app that is reading its messages.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_whose_last_save_failed_finishes_when_asked_again() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(u64::MAX),
    });
    let kept = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let moving = tenant
        .move_to_this_phone("alice", &typed, Some(kept), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    sink.allow.store(0, Ordering::SeqCst);
    let mut failed = None;
    for _ in 0..100 {
        match moving.finish().await {
            Ok(done) => assert!(done.is_none(), "it cannot have saved"),
            Err(e) => {
                failed = Some(e.kind());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(failed, Some(ErrorKind::State));
    assert_eq!(
        moving.finish().await.err().unwrap().kind(),
        ErrorKind::State
    );
    sink.allow.store(u64::MAX, Ordering::SeqCst);
    let new = moving.finish().await.unwrap().expect("the move is done");
    let address = new.address().clone();
    let reading_new = keep_reading(&new);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let again = tokio::time::timeout(Duration::from_secs(5), async {
        assert!(moving.numbers().await.unwrap().is_none());
        moving.finish().await.unwrap()
    })
    .await
    .expect("answers while the app reads");
    assert!(again.is_some());
    // It was saved: the phone starts again from what it kept.
    new.shutdown().await;
    reading_new.await.unwrap();
    let kept = KeepState { sink, store };
    assert_eq!(
        tenant.sign_in("alice", kept).await.unwrap().address(),
        &address
    );
}

/// The app stops right after the next save once `stop` is set: that save is
/// kept and nothing after it is.
struct StopsAfterSaving {
    file: FileStateSink,
    stop: AtomicBool,
    stopped: AtomicBool,
}

impl StateSink for StopsAfterSaving {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err("the app stopped".into());
        }
        self.file.save(state)?;
        if self.stop.load(Ordering::SeqCst) {
            self.stopped.store(true, Ordering::SeqCst);
            return Err("the app stopped".into());
        }
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.file.load()
    }
}

/// Ask until `finish` fails, as the app's screen does.
async fn finish_fails(moving: &tacenta_client::PhoneMove) -> ErrorKind {
    for _ in 0..100 {
        match moving.finish().await {
            Ok(done) => assert!(done.is_none(), "it cannot be done"),
            Err(e) => return e.kind(),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("it never failed");
}

/// The app on the new phone stopped as the move was published, before it
/// heard so: started again from what it kept, it is the account, with the
/// friends.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_phone_stopped_as_the_move_was_published_keeps_the_friends() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    lose_the_next_answer(moving.client_for_tests()).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    finish_fails(&moving).await;
    assert_eq!(
        moving
            .client_for_tests()
            .contacts()
            .list()
            .await
            .unwrap()
            .len(),
        1,
        "the friends came with the move"
    );
    moving.client_for_tests().shutdown().await;
    drop(moving);

    let new = tenant
        .sign_in("alice", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    assert_eq!(new.contacts().list().await.unwrap().len(), 1);
    new.send(&bob.address().user, "same alice").await.unwrap();
    assert_eq!(next_text(&bob).await, "same alice");
}

/// The network goes as the move is published, and comes back: asking again
/// on the same `PhoneMove`, as the app's screen does, finishes it. The name
/// was typed with a capital, and signs in so too.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_cut_as_it_was_published_goes_on_when_the_network_is_back() {
    use tacenta_client::LinkOutcome;
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("Alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    directory.turn(Network::Refuses).await;
    assert_eq!(finish_fails(&moving).await, ErrorKind::Network);
    relay.turn(Network::Refuses).await;
    assert_eq!(finish_fails(&moving).await, ErrorKind::Network);
    directory.network.send_replace(Network::Up);
    relay.network.send_replace(Network::Up);
    let new = moving.finish().await.unwrap().expect("the move is done");
    assert_eq!(new.contacts().list().await.unwrap().len(), 1);
    new.shutdown().await;
    let new = tenant
        .sign_in("Alice", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    assert_eq!(new.contacts().list().await.unwrap().len(), 1);
}

/// A move was published and its answer lost, and the person starts it
/// again: what this phone kept is the account, and is not replaced, with
/// the network away or back.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_started_again_does_not_replace_one_that_was_done() {
    use tacenta_client::LinkOutcome;
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    lose_the_next_answer(moving.client_for_tests()).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    finish_fails(&moving).await;
    moving.client_for_tests().shutdown().await;
    drop(moving);

    for (network, refused) in [
        (Network::Refuses, ErrorKind::Network),
        (Network::Up, ErrorKind::InvalidArgument),
    ] {
        relay.network.send_replace(network);
        directory.network.send_replace(network);
        let again = tenant
            .move_to_this_phone("alice", &typed, keep(&dir, &store), key(10))
            .await;
        assert_eq!(again.err().unwrap().kind(), refused);
    }
    let new = tenant
        .sign_in("alice", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    assert_eq!(new.contacts().list().await.unwrap().len(), 1);
    new.send(&bob.address().user, "same alice").await.unwrap();
    assert_eq!(next_text(&bob).await, "same alice");
}

/// The person leaves a move whose publication hangs on a dead network, and
/// starts again: the first try is over, and never publishes later.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_that_was_left_publishes_nothing_later() {
    use tacenta_client::LinkOutcome;
    let (tenant, _relay, directory, _) = tenant_on_wires().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = Arc::new(
        tenant
            .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
            .await
            .unwrap(),
    );
    let (approving, numbers) = move_ready(&old, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    directory.turn(Network::Silent).await;
    let hangs = tokio::spawn({
        let moving = moving.clone();
        async move {
            loop {
                match moving.finish().await {
                    Ok(None) => tokio::time::sleep(Duration::from_millis(50)).await,
                    ended => return ended.map(|_| ()),
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!hangs.is_finished(), "it waits for the server");
    tokio::time::timeout(Duration::from_secs(15), moving.stop())
        .await
        .expect("stopping does not wait for the network");
    directory.network.send_replace(Network::Up);
    let ended = tokio::time::timeout(Duration::from_secs(5), hangs)
        .await
        .expect("what was under way ends");
    assert!(ended.unwrap().is_err());
    assert!(moving.finish().await.is_err());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!old.devices().profile().await.unwrap().moved);
    let kept = keep(&dir, &store).unwrap();
    let refused = tenant.sign_in("alice", kept).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::SignInRefused);
}

/// A move that was only begun, with words that were not this account's: what
/// was kept signs nobody in, however often it is asked, and does not use up
/// the account's password tries. The name counts without its capitals.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_hardly_begun_does_not_use_up_password_tries() {
    let tenant = tenant().await;
    let (_alice, typed) = backed_up(&tenant, "alice", 1, None).await;
    let (_bob, others) = backed_up(&tenant, "bob", 2, None).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let wrong = tenant
        .move_to_this_phone("Alice", &others, keep(&dir, &store), key(9))
        .await;
    assert_eq!(wrong.err().unwrap().kind(), ErrorKind::SignInRefused);
    for _ in 0..8 {
        let refused = tenant.sign_in("alice", keep(&dir, &store).unwrap()).await;
        assert_eq!(refused.err().unwrap().kind(), ErrorKind::SignInRefused);
    }
    tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .expect("the password still works");
    tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(10))
        .await
        .expect("the same phone, without the capital");
}

/// The old phone approved a move and then made new words, before the new
/// phone published: the move is refused as one to start again, and the new
/// words start it.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_the_server_refuses_says_to_start_again() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&old, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let card = old.devices().new_words(&typed).await.unwrap();
    let fresh = card.words();
    card.confirm(&fresh, &*key(1)).await.unwrap();
    assert_eq!(finish_fails(&moving).await, ErrorKind::InvalidArgument);
    moving.client_for_tests().shutdown().await;
    drop(moving);
    assert!(
        tenant
            .move_to_this_phone("alice", &fresh, keep(&dir, &store), key(10))
            .await
            .is_ok()
    );
}

/// The app on the new phone stopped after saving and before the move was
/// published: the old phone still has the account, the new phone cannot
/// sign in, and both ways of starting again work.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_phone_stopped_before_the_move_was_published_starts_again() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    for lost in [false, true] {
        let who = if lost { "carol" } else { "alice" };
        let (old, typed) = backed_up(&tenant, who, 1, None).await;
        let bob = phone(&tenant, if lost { "dave" } else { "bob" }, 2, None).await;
        check_both(&old, &bob).await;
        let _reading = keep_reading(&old);
        let (dir, store) = (Dir::new(), MemoryStore::new());
        let sink = Arc::new(StopsAfterSaving {
            file: FileStateSink::new(dir.path().join("state")),
            stop: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });
        let kept = KeepState {
            sink: sink.clone(),
            store: store.clone(),
        };
        let moving = tenant
            .move_to_this_phone(who, &typed, Some(kept.clone()), key(9))
            .await
            .unwrap();
        let (approving, numbers) = move_ready(&old, &moving).await;
        assert_eq!(
            approving.confirm(&numbers, &*key(1)).await.unwrap(),
            LinkOutcome::Linked
        );
        sink.stop.store(true, Ordering::SeqCst);
        assert_eq!(finish_fails(&moving).await, ErrorKind::State);
        moving.client_for_tests().shutdown().await;
        drop(moving);
        sink.stop.store(false, Ordering::SeqCst);
        sink.stopped.store(false, Ordering::SeqCst);

        assert!(!old.devices().profile().await.unwrap().moved);
        let refused = tenant.sign_in(who, kept.clone()).await.err().unwrap();
        assert_eq!(refused.kind(), ErrorKind::SignInRefused);

        if lost {
            let new = tenant
                .recover_on_this_phone(who, &typed, Some(kept), key(10))
                .await
                .unwrap();
            assert!(new.contacts().list().await.unwrap().is_empty());
            continue;
        }
        let moving = tenant
            .move_to_this_phone(who, &typed, Some(kept), key(10))
            .await
            .unwrap();
        let (approving, numbers) = move_ready(&old, &moving).await;
        assert_eq!(
            approving.confirm(&numbers, &*key(1)).await.unwrap(),
            LinkOutcome::Linked
        );
        let new = loop {
            if let Some(c) = moving.finish().await.unwrap() {
                break c;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(new.contacts().list().await.unwrap().len(), 1);
    }
}

/// The stop can be lost, or kept back by the server: a new device ends its
/// wait by its own clock too. Nobody scanned the code, or somebody did and
/// went no further.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_nobody_finishes_ends_by_the_new_devices_clock() {
    use tacenta_client::{ComputerSignIn, LinkOutcome};
    let tenant = tenant().await;
    let (alice, typed) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    assert!(link.finish().await.unwrap().is_none());
    link.client_for_tests().advance_clock(5).await.unwrap();
    let old = link.finish().await.err().unwrap();
    assert_eq!(old.kind(), ErrorKind::InvalidArgument);
    // A new code has no wait after that, and works.
    link.new_code().await.unwrap();
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    link.client_for_tests().advance_clock(10).await.unwrap();
    assert!(link.finish().await.unwrap().is_none(), "still in time");
    link.client_for_tests().advance_clock(6).await.unwrap();
    let over = link.finish().await.err().unwrap();
    assert_eq!(over.kind(), ErrorKind::InvalidArgument);
    // The phone, its ten minutes over too, does not add it any more.
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    alice.advance_clock(11).await.unwrap();
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Stopped
    );
    assert!(alice.devices().profile().await.unwrap().computer.is_none());

    let moving = tenant
        .move_to_this_phone("alice", &typed, None, key(9))
        .await
        .unwrap();
    let _approving = move_ready(&alice, &moving).await;
    moving.client_for_tests().advance_clock(16).await.unwrap();
    let over = moving.finish().await.err().unwrap();
    assert_eq!(over.kind(), ErrorKind::InvalidArgument);

    // Approved in time, and only then late: carried on.
    let moving = tenant
        .move_to_this_phone("alice", &typed, None, key(10))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&alice, &moving).await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    moving.client_for_tests().advance_clock(16).await.unwrap();
    assert!(moving.finish().await.unwrap().is_some());
}

/// Shows the numbers of the code `link` shows, which `phone` scans.
async fn link_ready(
    phone: &Client,
    link: &tacenta_client::ComputerLink,
) -> (tacenta_client::PendingLink, String) {
    let pending = phone.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (pending, numbers)
}

async fn new_computer(tenant: &Tenant) -> tacenta_client::ComputerLink {
    use tacenta_client::ComputerSignIn;
    match tenant
        .sign_in_computer("alice", "alice correct horse", None)
        .await
        .unwrap()
    {
        ComputerSignIn::Link(link) => link,
        _ => panic!("a new computer has a code to show"),
    }
}

/// Counts the prompts a person would see.
struct Counted(std::sync::atomic::AtomicUsize);
impl AccountSigner for Counted {
    fn public_key(&self) -> Vec<u8> {
        key(1).public_key()
    }
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        key(1).sign(m)
    }
}

/// A new password signs the computer out, with one prompt; a refused one, a
/// cancelled prompt or a wrong password leaves both as they were; and when
/// the answer is lost, the phone finds that both are done.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_signs_the_computer_out() {
    use tacenta_client::{ComputerState, PasswordWith};
    for lost in [false, true] {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let _reading = keep_reading(&alice);
        let link = new_computer(&tenant).await;
        let (pending, numbers) = link_ready(&alice, &link).await;
        pending.confirm(&numbers, &*key(1)).await.unwrap();
        let computer = link.finish().await.unwrap().expect("added");
        let devices = alice.devices();
        let old = PasswordWith::Current("alice correct horse".into());
        let state = async || computer.devices().profile().await.unwrap().computer_state;

        for (with, new, key) in [
            (
                PasswordWith::Current("wrong horse".into()),
                "a new good horse",
                key(1),
            ),
            (old.clone(), "short", key(1)),
            (old.clone(), "a new good horse", Arc::new(Cancels)),
        ] {
            assert!(devices.change_password(&*key, &with, new).await.is_err());
        }
        computer.advance_clock(1).await.unwrap();
        assert_eq!(state().await, Some(ComputerState::SignedIn));
        assert!(devices.profile().await.unwrap().computer.is_some());

        if lost {
            lose_the_next_answer(&alice).await;
        }
        let prompts = Counted(0.into());
        let had = devices
            .change_password(&prompts, &old, "a new good horse")
            .await;
        assert!(had.unwrap(), "there was a computer");
        assert_eq!(prompts.0.into_inner(), 1);
        assert!(devices.profile().await.unwrap().computer.is_none());
        computer.advance_clock(1).await.unwrap();
        assert_eq!(state().await, Some(ComputerState::Removed));
        let refused = tenant
            .sign_in_computer("alice", "alice correct horse", None)
            .await;
        assert_eq!(refused.err().unwrap().kind(), ErrorKind::SignInRefused);
        // With no computer now, a change is one prompt too.
        let prompts = Counted(0.into());
        let had = devices
            .change_password(
                &prompts,
                &PasswordWith::Current("a new good horse".into()),
                "another good horse",
            )
            .await;
        assert!(!had.unwrap(), "there is none now");
        assert_eq!(prompts.0.into_inner(), 1);
    }
}

/// The phone does not know of its computer (the answer to adding it was
/// lost): a new password finds it and signs it out all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_signs_out_a_computer_the_phone_did_not_know() {
    use tacenta_client::PasswordWith;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    reading.abort();
    let _ = reading.await;
    lose_the_next_answer(&alice).await;
    assert!(pending.confirm(&numbers, &*key(1)).await.is_err());
    let computer = link.finish().await.unwrap().expect("added");
    let old = PasswordWith::Current("alice correct horse".into());
    let had = alice
        .devices()
        .change_password(&*key(1), &old, "a new good horse")
        .await;
    assert!(had.unwrap());
    computer.advance_clock(1).await.unwrap();
    assert_eq!(
        computer.devices().profile().await.unwrap().computer_state,
        Some(tacenta_client::ComputerState::Removed)
    );
}

/// A way to the server at `to` that, once `mute` is set, brings each new
/// connection's challenge and then nothing more, though requests still go.
async fn mutable_way(to: std::net::SocketAddr) -> (std::net::SocketAddr, Arc<AtomicBool>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mute = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let muted = mute.clone();
    tokio::spawn(async move {
        loop {
            let (near, _) = listener.accept().await.unwrap();
            let far = tokio::net::TcpStream::connect(to).await.unwrap();
            let (mut near_in, mut near_out) = near.into_split();
            let (mut far_in, mut far_out) = far.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut near_in, &mut far_out).await });
            let muted = muted.load(Ordering::SeqCst);
            tokio::spawn(async move {
                // A frame: its length, then as much. The challenge is one.
                let len = far_in.read_u32().await.unwrap();
                let mut challenge = vec![0; len as usize];
                far_in.read_exact(&mut challenge).await.unwrap();
                near_out.write_u32(len).await.unwrap();
                near_out.write_all(&challenge).await.unwrap();
                if muted {
                    std::future::pending::<()>().await;
                }
                tokio::io::copy(&mut far_in, &mut near_out).await
            });
        }
    });
    (at, mute)
}

/// The server takes the new password and its answer never comes, with no
/// error either: the call ends, and finds that both are done.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_whose_answer_never_comes_still_ends() {
    let (api_key, mut endpoints, ..) = server_with_push().await;
    let (at, mute) = mutable_way(endpoints.provisioning).await;
    endpoints.provisioning = at;
    let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    pending.confirm(&numbers, &*key(1)).await.unwrap();
    mute.store(true, Ordering::SeqCst);
    let old = tacenta_client::PasswordWith::Current("alice correct horse".into());
    let had = tokio::time::timeout(
        Duration::from_secs(40),
        alice
            .devices()
            .change_password(&*key(1), &old, "a new good horse"),
    )
    .await
    .expect("it ends");
    assert!(had.unwrap());
}

/// A server restored from an older copy names a computer that the phone
/// took off since: a new password takes it off again.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_is_taken_by_a_server_with_an_older_list() {
    let (api_key, endpoints, _, _, directory) = server_and_directory().await;
    let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    pending.confirm(&numbers, &*key(1)).await.unwrap();
    let user = alice.address().user.clone();
    let older = directory.lock().unwrap().list(&user).unwrap().to_vec();
    alice.devices().remove(&*key(1)).await.unwrap();
    assert!(directory.lock().unwrap().set_list(&user, older.clone()));
    let old = tacenta_client::PasswordWith::Current("alice correct horse".into());
    let had = alice
        .devices()
        .change_password(&*key(1), &old, "a new good horse")
        .await;
    assert!(had.unwrap());
    assert_ne!(directory.lock().unwrap().list(&user).unwrap(), older);
}

/// A chip whose prompt the person always cancels.
struct Cancels;
impl AccountSigner for Cancels {
    fn public_key(&self) -> Vec<u8> {
        key(1).public_key()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
        Err(tacenta_devicelist::SignError::Declined("cancelled".into()))
    }
}

/// The right numbers in time, but the prompt cancelled, and nothing more
/// for ten minutes: nothing was published, and the computer may have given
/// up, so the link is over and the computer is told. One that never
/// answered is over too, and the person is not left waiting for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_prompt_does_not_keep_a_link_open() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    let cancelled = pending.confirm(&numbers, &Cancels).await.err().unwrap();
    assert_eq!(cancelled.kind(), ErrorKind::StoreUnavailable);
    alice.advance_clock(11).await.unwrap();
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Stopped
    );
    assert!(alice.devices().profile().await.unwrap().computer.is_none());
    let over = pending.confirm(&numbers, &*key(1)).await.err().unwrap();
    assert_eq!(over.kind(), ErrorKind::InvalidArgument, "it is gone");
    // The computer's own clock has not moved: it heard the stop.
    let told = link.finish().await.err().unwrap();
    assert_eq!(told.kind(), ErrorKind::InvalidArgument);

    let silent = new_computer(&tenant).await;
    let pending = alice.devices().add(&silent.code()).await.unwrap();
    assert!(!pending.ready().await.unwrap());
    alice.advance_clock(11).await.unwrap();
    assert!(pending.ready().await.unwrap());
    assert_eq!(
        pending.confirm("123456", &*key(1)).await.unwrap(),
        LinkOutcome::Stopped
    );
}

/// A computer asks each second whether it was added, for up to ten minutes.
/// That does not use up what the directory allows the account in an hour (its
/// phone needs some too), and being refused for asking too often is not the
/// end of the link.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_computer_does_not_use_up_the_accounts_lookups() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    for _ in 0..700 {
        assert!(link.finish().await.unwrap().is_none(), "not added yet");
    }
    let done = pending.confirm(&numbers, &*key(1)).await.unwrap();
    assert_eq!(done, LinkOutcome::Linked);
    let mut added = None;
    for _ in 0..5 {
        added = added.or(link.finish().await.unwrap());
    }
    assert!(added.is_some(), "within five seconds");

    // Asked far more often than an app does: refused, and still waiting.
    let link = new_computer(&tenant).await;
    let _pending = link_ready(&alice, &link).await;
    for _ in 0..3000 {
        assert!(link.finish().await.unwrap().is_none(), "still waiting");
    }
}

/// The person left the screen and scanned the same code again: the link goes
/// on. The computer answers one scan of a code, so before, the phone waited
/// for ever. A second scan gives no new tries and no new time.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_scanned_twice_goes_on_with_its_link() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let again = async |link: &tacenta_client::ComputerLink| {
        let pending = alice.devices().add(&link.code()).await.unwrap();
        assert!(
            pending.ready().await.unwrap(),
            "no second answer to wait for"
        );
        pending
    };
    let wrong = |numbers: &str| {
        let n: u32 = numbers.replace(' ', "").parse().unwrap();
        format!("{:06}", (n + 1) % 1_000_000)
    };

    // One miss before the second scan and one after stop it.
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    let missed = pending.confirm(&wrong(&numbers), &*key(1)).await.unwrap();
    assert_eq!(missed, LinkOutcome::TryAgain);
    let pending = again(&link).await;
    let missed = pending.confirm(&wrong(&numbers), &*key(1)).await.unwrap();
    assert_eq!(missed, LinkOutcome::Stopped);

    // Its ten minutes count from the first scan.
    let link = new_computer(&tenant).await;
    let (_, numbers) = link_ready(&alice, &link).await;
    alice.advance_clock(6).await.unwrap();
    let pending = again(&link).await;
    alice.advance_clock(6).await.unwrap();
    let late = pending.confirm(&numbers, &*key(1)).await.unwrap();
    assert_eq!(late, LinkOutcome::Stopped);

    // The right numbers finish it.
    let link = new_computer(&tenant).await;
    let (_, numbers) = link_ready(&alice, &link).await;
    let pending = again(&link).await;
    let done = pending.confirm(&numbers, &*key(1)).await.unwrap();
    assert_eq!(done, LinkOutcome::Linked);
    assert!(link.finish().await.unwrap().is_some());
}

/// A device shows a computer's code and then, with the same link id, a new
/// phone's. Scanned at "Move to a new phone", that is another link: it does
/// not go on with the first and add a computer.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_of_the_other_kind_does_not_go_on_with_the_link() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (_, numbers) = link_ready(&alice, &link).await;
    // The code's first two bytes, its version and its kind, are the first
    // three characters.
    let code = link.code();
    let rest = code.strip_prefix("TACENTA-LINK:W50").unwrap();
    let other = format!("TACENTA-LINK:X50{rest}");
    let pending = alice.devices().move_to(&other).await.unwrap();
    assert!(!pending.ready().await.unwrap(), "a new link, not answered");
    let refused = pending.confirm(&numbers, &*key(1)).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    assert!(alice.devices().profile().await.unwrap().computer.is_none());
}

/// A new words card is made between the scan and the numbers, with the code
/// scanned again or not: the computer is added to the list as it is now,
/// with the new card.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_card_does_not_stop_a_link_under_way() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (alice, mut words) = backed_up(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    for again in [false, true] {
        let link = new_computer(&tenant).await;
        let (mut pending, numbers) = link_ready(&alice, &link).await;
        let card = alice.devices().new_words(&words).await.unwrap();
        words = card.words();
        card.confirm(&words, &*key(1)).await.unwrap();
        if again {
            pending = alice.devices().add(&link.code()).await.unwrap();
        }
        let done = pending.confirm(&numbers, &*key(1)).await.unwrap();
        assert_eq!(done, LinkOutcome::Linked);
        assert!(link.finish().await.unwrap().is_some());
        // The new words are the card still: they start the next one.
        alice.devices().new_words(&words).await.unwrap();
    }
}

/// The new words card was stored and its answer lost, and then the numbers
/// are typed: the computer is added at the first try.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_card_whose_answer_was_lost_does_not_stop_a_link() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (alice, words) = backed_up(&tenant, "alice", 1, None).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    // Only typing the numbers may look: no poll does it first.
    reading.abort();
    let _ = reading.await;
    let card = alice.devices().new_words(&words).await.unwrap();
    lose_the_next_answer(&alice).await;
    let lost = card.confirm(&card.words(), &*key(1)).await.unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Network);
    let done = pending.confirm(&numbers, &*key(1)).await.unwrap();
    assert_eq!(done, LinkOutcome::Linked);
    assert!(link.finish().await.unwrap().is_some());
    // The new words are the card still.
    alice.devices().new_words(&card.words()).await.unwrap();
}

/// The list naming the computer was published and the phone's save then
/// failed: the same numbers finish it, however late, with no second prompt.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_whose_list_was_published_is_added_when_asked_again() {
    use std::sync::atomic::AtomicU32;
    use tacenta_client::LinkOutcome;
    struct Counts(AtomicU32);
    impl AccountSigner for Counts {
        fn public_key(&self) -> Vec<u8> {
            key(1).public_key()
        }
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, tacenta_devicelist::SignError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            key(1).sign(m)
        }
    }
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(u64::MAX),
    });
    let kept = KeepState {
        sink: sink.clone(),
        store,
    };
    let alice = phone(&tenant, "alice", 1, Some(kept)).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    for late in [0, 11] {
        let link = new_computer(&tenant).await;
        let reading = keep_reading(&alice);
        let (pending, numbers) = link_ready(&alice, &link).await;
        reading.abort();
        let signer = Counts(AtomicU32::new(0));
        sink.allow.store(0, Ordering::SeqCst);
        let failed = pending.confirm(&numbers, &signer).await.err().unwrap();
        assert_eq!(failed.kind(), ErrorKind::State);
        sink.allow.store(u64::MAX, Ordering::SeqCst);
        alice.advance_clock(late).await.unwrap();
        assert_eq!(
            pending.confirm(&numbers, &signer).await.unwrap(),
            LinkOutcome::Linked
        );
        assert_eq!(signer.0.load(Ordering::SeqCst), 1, "one prompt");
        let computer = link.finish().await.unwrap().expect("added");
        let shown = alice.devices().profile().await.unwrap().computer;
        assert_eq!(shown.as_ref(), Some(computer.address()));
        let _reading = keep_reading(&alice);
        let _reading_too = keep_reading(&computer);
        for _ in 0..100 {
            if !computer.contacts().list().await.unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(computer.contacts().list().await.unwrap().len(), 1);
    }
}

/// The next list `phone` publishes is stored and its answer lost.
async fn lose_the_next_answer(phone: &Client) {
    let lose = tacenta_client::FrameTamper {
        lose_answer: true,
        ..Default::default()
    };
    phone.engine().lock().await.tamper_frames(lose);
}

/// A computer's list was published and the app closed before it kept that.
/// Opened again, the phone shows the computer, sends it the friends, and can
/// remove it.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_added_as_the_app_closed_is_shown_and_can_be_removed() {
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let alice = phone(&tenant, "alice", 1, keep(&dir, &store)).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let link = new_computer(&tenant).await;
    let reading = keep_reading(&alice);
    let (pending, numbers) = link_ready(&alice, &link).await;
    lose_the_next_answer(&alice).await;
    let lost = pending.confirm(&numbers, &*key(1)).await.err().unwrap();
    assert_eq!(lost.kind(), ErrorKind::Network);
    alice.shutdown().await;
    reading.await.unwrap();
    drop((pending, alice));

    let computer = link.finish().await.unwrap().expect("added");
    let _reading_too = keep_reading(&computer);
    let alice = tenant
        .sign_in("alice", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    let shown = alice.devices().profile().await.unwrap().computer;
    assert_eq!(shown.as_ref(), Some(computer.address()));
    let _reading = keep_reading(&alice);
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(computer.contacts().list().await.unwrap().len(), 1);
    alice.devices().remove(&*key(1)).await.unwrap();
    assert!(alice.devices().profile().await.unwrap().computer.is_none());
}

/// The answer to each change of the list is lost in turn: asked again, the
/// change is done, and the next one is not refused as stale.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_change_whose_answer_was_lost_is_done_when_asked_again() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    // Only the retry may look: no poll does it first.
    reading.abort();
    let _ = reading.await;
    lose_the_next_answer(&alice).await;
    assert!(pending.confirm(&numbers, &*key(1)).await.is_err());
    // However late, and with no second prompt.
    alice.advance_clock(11).await.unwrap();
    assert_eq!(
        pending.confirm(&numbers, &Cancels).await.unwrap(),
        LinkOutcome::Linked
    );
    let devices = alice.devices();
    lose_the_next_answer(&alice).await;
    assert!(devices.keep_signed_in(&*key(1)).await.is_err());
    devices.keep_signed_in(&*key(1)).await.unwrap();
    lose_the_next_answer(&alice).await;
    assert!(devices.remove(&*key(1)).await.is_err());
    devices.remove(&*key(1)).await.unwrap();
    assert!(devices.profile().await.unwrap().computer.is_none());
}

/// A new words card was published, its answer lost, and the phone found the
/// new list by itself: trying again is done, not refused as wrong words.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_card_whose_answer_was_lost_is_done_when_asked_again() {
    let tenant = tenant().await;
    let (alice, typed) = backed_up(&tenant, "alice", 1, None).await;
    let card = alice.devices().new_words(&typed).await.unwrap();
    for looked in [false, true] {
        if !looked {
            lose_the_next_answer(&alice).await;
            assert!(card.confirm(&card.words(), &*key(1)).await.is_err());
        } else {
            alice.advance_clock(2).await.unwrap();
            alice.devices().profile().await.unwrap();
        }
        // No second prompt: nothing is left to sign.
        card.confirm(&card.words(), &Cancels).await.unwrap();
    }
    assert!(alice.devices().new_words(&typed).await.is_err());
    // Starting over after a lost answer: the old words are refused before
    // another card, which could never work, is shown.
    let typed = card.words();
    let card = alice.devices().new_words(&typed).await.unwrap();
    lose_the_next_answer(&alice).await;
    assert!(card.confirm(&card.words(), &*key(1)).await.is_err());
    assert!(alice.devices().new_words(&typed).await.is_err());
    assert!(alice.devices().new_words(&card.words()).await.is_ok());
}

/// A computer past its 14 days, with a friend checked meanwhile: "Keep
/// signed in" brings it back by itself, friend and all.
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_computer_comes_back_when_kept_signed_in() {
    use tacenta_client::ComputerState;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let _reading = keep_reading(&alice);
    let (computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    let _reading_too = keep_reading(&computer);
    tokio::time::sleep(Duration::from_secs(1)).await;
    for who in [&alice, &bob, &computer] {
        who.advance_clock(16 * 24 * 60).await.unwrap();
    }
    let state = async || computer.devices().profile().await.unwrap().computer_state;
    assert_ne!(state().await, Some(ComputerState::SignedIn));
    check_both(&alice, &bob).await;
    // The phone tries, and its own rules refuse.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(computer.contacts().list().await.unwrap().is_empty());
    alice.devices().keep_signed_in(&*key(1)).await.unwrap();
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state().await, Some(ComputerState::SignedIn));
    assert_eq!(computer.contacts().list().await.unwrap().len(), 1);
}

/// A computer whose number the directory does not give is shown all the
/// same; once it does, an idle phone sends the friends by itself. The next
/// computer is another: neither a cancelled prompt nor the old number stands for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_listed_computer_is_shown_whatever_number_the_directory_gives() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let hidden = tacenta_client::FrameTamper {
        lose_answer: true,
        hide_computer_number: true,
        ..Default::default()
    };
    let link = new_computer(&tenant).await;
    let reading = keep_reading(&alice);
    let (pending, numbers) = link_ready(&alice, &link).await;
    reading.abort();
    let _ = reading.await;
    alice.engine().lock().await.tamper_frames(hidden);
    assert!(pending.confirm(&numbers, &*key(1)).await.is_err());
    let computer = link.finish().await.unwrap().expect("added");
    let shown = async || {
        alice.advance_clock(2).await.unwrap();
        alice.devices().profile().await.unwrap().computer
    };
    assert_eq!(shown().await.expect("it is shown").device, 0);

    let _reading = keep_reading(&alice);
    let _reading_too = keep_reading(&computer);
    // Let both settle into waiting for mail.
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice
        .engine()
        .lock()
        .await
        .tamper_frames(Default::default());
    assert_eq!(shown().await.as_ref(), Some(computer.address()));
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(computer.contacts().list().await.unwrap().len(), 1);

    let link = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &link).await;
    for _ in 0..2 {
        let cancelled = pending.confirm(&numbers, &Cancels).await.err().unwrap();
        assert_eq!(cancelled.kind(), ErrorKind::StoreUnavailable);
    }
    lose_the_next_answer(&alice).await;
    assert!(pending.confirm(&numbers, &*key(1)).await.is_err());
    let second = link.finish().await.unwrap().expect("added");
    assert_ne!(second.address(), computer.address());
    assert_eq!(shown().await.as_ref(), Some(second.address()));
    assert_eq!(
        pending.confirm(&numbers, &Cancels).await.unwrap(),
        LinkOutcome::Linked
    );
}

/// A change's answer was lost and a new computer's code scanned next: its
/// list follows the published one, and is not refused as stale.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_scanned_after_a_lost_answer_can_be_finished() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    computer_of(&tenant, &alice, "alice", 1).await;
    lose_the_next_answer(&alice).await;
    assert!(alice.devices().remove(&*key(1)).await.is_err());
    let (second, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    let shown = alice.devices().profile().await.unwrap().computer;
    assert_eq!(shown.as_ref(), Some(second.address()));
}

/// Records nobody will take do not keep the phone polling: not after the
/// computer is removed, not once it lapsed, and not for ever while the
/// server refuses (ten tries, further and further apart).
#[tokio::test(flavor = "multi_thread")]
async fn refused_records_do_not_keep_the_phone_polling() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let reading = keep_reading(&alice);
    let (_computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    reading.abort();
    let _ = reading.await;
    let refuse = || tacenta_client::FrameTamper {
        refuse_records: u32::MAX,
        ..Default::default()
    };
    check_both(&alice, &bob).await;
    {
        let engine = alice.engine();
        let mut engine = engine.lock().await;
        engine.tamper_frames(refuse());
        engine.drain().await.unwrap();
        assert!(engine.resends_wait());
        let mut polls = 1;
        while engine.resends_wait() {
            engine.drain().await.unwrap();
            polls += 1;
            assert!(polls < 3_000, "it never ends");
        }
        assert!(polls > 1_000, "the waits grow: {polls}");
    }

    // Asked for anew, refused, and the computer removed.
    alice.devices().keep_signed_in(&*key(1)).await.unwrap();
    let engine = alice.engine();
    engine.lock().await.drain().await.unwrap();
    assert!(engine.lock().await.resends_wait());
    alice.devices().remove(&*key(1)).await.unwrap();
    assert!(!engine.lock().await.resends_wait());

    // A computer that lapsed: this phone's own rules refuse.
    engine.lock().await.tamper_frames(Default::default());
    let reading = keep_reading(&alice);
    let (_computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
    reading.abort();
    let _ = reading.await;
    alice.advance_clock(15 * 24 * 60).await.unwrap();
    let cara = phone(&tenant, "cara", 3, None).await;
    cara.advance_clock(15 * 24 * 60).await.unwrap();
    check_both(&alice, &cara).await;
    let mut engine = engine.lock().await;
    engine.drain().await.unwrap();
    assert!(!engine.resends_wait());
}

/// "I have a new phone" with the old phone lost: the person types the
/// username and the words on the new phone, which takes the account at
/// once. The old phone finds itself moved; Bob's next message is kept, he
/// is told "Alice has a new phone", and it goes once they check again.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_alone_move_the_account_through_the_app() {
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let reading = keep_reading(&old);

    let mut wrong = typed.clone();
    mistype(&mut wrong);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let refused = tenant
        .recover_on_this_phone("alice", &wrong, keep(&dir, &store), key(9))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);

    let new = tenant
        .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    assert_ne!(new.address(), old.address());
    assert!(new.contacts().list().await.unwrap().is_empty());

    // The old phone looks at most once a minute; a minute on, it is gone.
    old.advance_clock(2).await.unwrap();
    assert!(old.devices().profile().await.map(|p| p.moved).unwrap());
    tokio::time::timeout(Duration::from_secs(10), reading)
        .await
        .expect("the old phone's messages ended")
        .unwrap();

    // Bob's message waits, and he is told.
    let id = bob
        .send(&old.address().user, "are you there?")
        .await
        .unwrap();
    assert!(!id.is_empty());
    let alice = bob.contacts().list().await.unwrap();
    assert!(
        alice.iter().any(|c| c.user == "acme/alice" && c.held),
        "{alice:?}"
    );
    let alerts = bob.alerts().await.unwrap();
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == "newPhone" && a.user == "acme/alice"),
        "{alerts:?}"
    );

    // They scan each other's codes; what waited arrives.
    check_both(&new, &bob).await;
    assert!(!bob.contacts().list().await.unwrap().iter().any(|c| c.held));
    assert_eq!(next_text(&new).await, "are you there?");
    new.send(&bob.address().user, "new phone, it's me")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "new phone, it's me");
}

/// The old phone, still running just after its account moved, is told that it
/// is the one that no longer counts: not that its friend is gone, nor that the
/// SDK has a bug.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_phone_is_told_that_it_is_the_one_signed_out() {
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    // It asked whether it moved a moment ago, which it does once a minute.
    assert!(!old.devices().profile().await.unwrap().moved);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    tenant
        .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let card = old.devices().new_words(&typed).await.unwrap();
    for refused in [
        // What removing the computer or keeping it signed in publishes.
        old.publish_next_list(&*key(1)).await.err(),
        card.confirm(&card.words(), &*key(1)).await.err(),
        old.send("bob", "from the old phone").await.err(),
        // And from then on.
        old.send("bob", "again").await.err(),
    ] {
        let refused = refused.expect("refused");
        assert_eq!(refused.kind(), ErrorKind::SignInRefused, "{refused}");
        assert!(refused.to_string().contains("new phone"), "{refused}");
    }
}

/// So are adding a computer, starting another move, checking a friend by
/// call, asking to be woken and setting the password. Each is the first thing
/// the old phone asks, and is told the same when it asks again.
#[tokio::test(flavor = "multi_thread")]
async fn every_request_of_an_old_phone_says_it_is_signed_out() {
    let tenant = tenant().await;
    let _dave = phone(&tenant, "dave", 4, None).await;
    let all = [
        "add",
        "moveTo",
        "checkByCall",
        "setPush",
        "changePassword",
        "changePassword, by the words",
    ];
    for (n, asks) in all.into_iter().enumerate() {
        let name = format!("alice{n}");
        let (old, typed) = backed_up(&tenant, &name, 1, None).await;
        assert!(!old.devices().profile().await.unwrap().moved);
        let password = format!("{name} correct horse");
        let code = match asks {
            "add" => match tenant.sign_in_computer(&name, &password, None).await {
                Ok(tacenta_client::ComputerSignIn::Link(link)) => link.code(),
                _ => panic!("expected a code"),
            },
            "moveTo" => tenant
                .move_to_this_phone(&name, &typed, None, key(8))
                .await
                .unwrap()
                .code(),
            _ => String::new(),
        };
        tenant
            .recover_on_this_phone(&name, &typed, None, key(9))
            .await
            .unwrap();
        let new = "a new good horse";
        for _ in 0..2 {
            let refused = match asks {
                "add" => old.devices().add(&code).await.err(),
                "moveTo" => old.devices().move_to(&code).await.err(),
                "checkByCall" => old.contacts().check_by_call("dave").await.err(),
                "setPush" => old.set_push(Some(apple_token())).await.err(),
                _ => {
                    let with = match asks {
                        "changePassword" => tacenta_client::PasswordWith::Current(password.clone()),
                        _ => tacenta_client::PasswordWith::Words(typed.clone()),
                    };
                    old.devices()
                        .change_password(&*key(1), &with, new)
                        .await
                        .err()
                }
            }
            .expect(asks);
            assert_eq!(
                refused.kind(),
                ErrorKind::SignInRefused,
                "{asks}: {refused}"
            );
            assert!(
                refused.to_string().contains("new phone"),
                "{asks}: {refused}"
            );
        }
    }
}

/// If the record that says so cannot be asked, the call says that, which an
/// app tries again, and not that this phone can never be woken or that the
/// friend is not there.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_phone_that_cannot_ask_why_it_is_refused_says_so() {
    let (tenant, _relay, directory, _) = tenant_on_wires().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    old.send("bob", "hi").await.unwrap();
    tenant
        .recover_on_this_phone("alice", &typed, None, key(9))
        .await
        .unwrap();
    directory.turn(Network::Refuses).await;
    let refused = old.set_push(Some(apple_token())).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Network, "{refused}");
    let refused = old.send("bob", "still there?").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Network, "{refused}");
    directory.network.send_replace(Network::Up);
    let refused = old.set_push(Some(apple_token())).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::SignInRefused, "{refused}");
    let refused = old.send("bob", "still there?").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::SignInRefused, "{refused}");
}

/// The same when the account has made too many lookups to ask another.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_phone_with_no_lookups_left_is_told_to_wait() {
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    tenant
        .recover_on_this_phone("alice", &typed, None, key(9))
        .await
        .unwrap();
    for _ in 0..700 {
        let _ = old.devices().add("not a code").await;
    }
    let refused = old.set_push(Some(apple_token())).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused}");
}

/// And on a computer its phone removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_computer_with_no_lookups_left_is_told_to_wait() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let computer = add_by(&alice, &link, 1).await;
    learned_friends(&computer).await;
    computer.send("bob", "hi").await.unwrap();
    alice.devices().remove(&*key(1)).await.unwrap();
    reading.abort();
    for _ in 0..700 {
        let _ = alice.devices().add("not a code").await;
    }
    let refused = computer.send("bob", "again").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused}");
    let refused = computer.set_push(Some(apple_token())).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused}");
}

/// A program built without optimisation runs its `main` in the 1 MiB that
/// Windows gives the first thread. Every connection is made on the heap for
/// this, and the workspace's `Cargo.toml` optimises ML-KEM. Without both it
/// goes over; on Intel, without the second alone.
#[test]
fn a_debug_program_fits_the_first_thread_of_windows() {
    let app = async {
        let tenant = tenant().await;
        let (alice, typed) = backed_up(&tenant, "alice", 1, None).await;
        let bob = phone(&tenant, "bob", 2, None).await;
        check_both(&alice, &bob).await;
        let reading = keep_reading(&alice);
        let link = new_computer(&tenant).await;
        let computer = add_by(&alice, &link, 1).await;
        learned_friends(&computer).await;
        computer.send("bob", "hi").await.unwrap();
        assert!(bob.messages().next().await.is_some());
        reading.abort();
        tenant
            .recover_on_this_phone("alice", &typed, None, key(9))
            .await
            .unwrap();
    };
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(app);
        })
        .unwrap()
        .join()
        .unwrap();
}

/// A computer its phone just removed is told to use the phone, not that its
/// friend is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_just_removed_is_told_to_use_the_phone() {
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let computer = add_by(&alice, &link, 1).await;
    learned_friends(&computer).await;
    computer.send("bob", "hi").await.unwrap();
    alice.devices().remove(&*key(1)).await.unwrap();
    reading.abort();
    for _ in 0..2 {
        let refused = computer.send("bob", "again").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NeedsPhone, "{refused}");
    }
}

/// A store that refuses its counter `refusals` times; if `moves`, after
/// moving it.
struct Refuses {
    counter: MemoryStore,
    refusals: AtomicU64,
    moves: bool,
}

impl SecureStore for Refuses {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        self.counter.wrap_key()
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        self.counter.rollback_counter()
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let left = self.refusals.load(Ordering::SeqCst);
        if left > 0 {
            self.refusals.store(left - 1, Ordering::SeqCst);
            if self.moves {
                self.counter.bump_rollback_counter()?;
            }
            return Err(SecureStoreError::Unavailable("locked".into()));
        }
        self.counter.bump_rollback_counter()
    }
}

/// A store that moves its counter for a send, and then says it failed. What
/// is saved next is not a step ahead of the store: put back after another
/// send, it is taken for the old copy it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_saved_after_a_store_failed_is_not_ahead_of_it() {
    let tenant = tenant().await;
    let dir = Dir::new();
    let store = Arc::new(Refuses {
        counter: MemoryStore(0.into()),
        refusals: 0.into(),
        moves: true,
    });
    let sink = Arc::new(FileStateSink::new(dir.path().join("state")));
    let kept = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let alice = phone(&tenant, "alice", 1, Some(kept.clone())).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let carol = phone(&tenant, "carol", 3, None).await;
    check_both(&alice, &bob).await;
    alice.send("bob", "one").await.unwrap();
    store.refusals.store(1, Ordering::SeqCst);
    alice.send("bob", "refused").await.unwrap_err();
    // Checking a friend saves at once.
    check_both(&alice, &carol).await;
    let old = sink.load().unwrap().unwrap();
    alice.send("bob", "two").await.unwrap();
    alice.shutdown().await;
    sink.save(&old).unwrap();
    let alice = tenant.sign_in("alice", kept).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), alice.messages().next()).await;
    assert!(
        matches!(first, Ok(Some(Ok(Incoming::SessionsReset)))),
        "{first:?}"
    );
}

/// However often the store refuses, a send that says it went reaches both
/// of the friend's devices, and one that says it did not reaches neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_after_refused_ones_reaches_both_devices_or_neither() {
    for refusals in [1, 2] {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let reading = keep_reading(&alice);
        let link = new_computer(&tenant).await;
        let computer = add_by(&alice, &link, 1).await;
        reading.abort();
        let (mut at_phone, mut at_computer) = (hear(&alice), hear(&computer));
        let dir = Dir::new();
        let store = Arc::new(Refuses {
            counter: MemoryStore(0.into()),
            refusals: 0.into(),
            moves: false,
        });
        let kept = KeepState {
            sink: Arc::new(FileStateSink::new(dir.path().join("state"))),
            store: store.clone(),
        };
        let bob = phone(&tenant, "bob", 2, Some(kept)).await;
        check_both(&alice, &bob).await;
        bob.send("alice", "first").await.unwrap();
        assert_eq!(next_heard(&mut at_phone).await, "first");
        assert_eq!(next_heard(&mut at_computer).await, "first");
        store.refusals.store(refusals, Ordering::SeqCst);
        bob.send("alice", "one").await.unwrap_err();
        let went = bob.send("alice", "two").await.is_ok();
        assert_eq!(went, refusals == 1);
        bob.send("alice", "last").await.unwrap();
        for heard in [&mut at_phone, &mut at_computer] {
            if went {
                assert_eq!(next_heard(heard).await, "two");
            }
            assert_eq!(next_heard(heard).await, "last");
        }
    }
}

/// The right password on another phone does not take a sign-up over: that
/// account has its phone, and the error says what to use.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_on_a_second_phone_says_what_to_use() {
    let tenant = tenant().await;
    let _alice = phone(&tenant, "alice", 1, None).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let refused = tenant
        .resume_sign_up("alice", "alice correct horse", keep(&dir, &store), key(9))
        .await
        .err()
        .expect("refused");
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{refused}");
    assert!(
        refused.to_string().contains("recoverOnThisPhone"),
        "{refused}"
    );
}

/// A move to a new phone, then the words alone on a third phone. The
/// third phone can take the first phone's device number back under a new
/// key; Bob's next message is still kept, and he is still told, rather than
/// the send failing at the key check.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_after_a_move_still_tell_friends() {
    use tacenta_client::LinkOutcome;
    let tenant = tenant().await;
    let (old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&old, &bob).await;
    let _reading = keep_reading(&old);
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let moving = tenant
        .move_to_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    let approving = old.devices().move_to(&moving.code()).await.unwrap();
    let mut numbers = None;
    for _ in 0..100 {
        numbers = moving.numbers().await.unwrap();
        if numbers.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let numbers = numbers.expect("the numbers in time");
    for _ in 0..100 {
        assert!(moving.finish().await.unwrap().is_none(), "not approved yet");
        if approving.ready().await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let mut moved = None;
    for _ in 0..100 {
        moved = moving.finish().await.unwrap();
        if moved.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let moved = moved.expect("the move in time");
    let _reading_moved = keep_reading(&moved);
    moved.send(&bob.address().user, "moved").await.unwrap();
    assert_eq!(next_text(&bob).await, "moved");

    let (dir3, store3) = (Dir::new(), MemoryStore::new());
    let third = tenant
        .recover_on_this_phone("alice", &typed, keep(&dir3, &store3), key(10))
        .await
        .unwrap();

    let id = bob
        .send(&old.address().user, "are you there?")
        .await
        .unwrap();
    assert!(!id.is_empty());
    let alerts = bob.alerts().await.unwrap();
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == "newPhone" && a.user == "acme/alice"),
        "{alerts:?}"
    );
    check_both(&third, &bob).await;
    assert_eq!(next_text(&third).await, "are you there?");
}

/// Decision 0162, increment 14: a new secret words card from Settings. The
/// old words first, then the new ones written down and typed back; from
/// then on only the new words move the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_words_card_through_the_app() {
    let tenant = tenant().await;
    let (alice, typed) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;

    let mut wrong = typed.clone();
    mistype(&mut wrong);
    let refused = alice.devices().new_words(&wrong).await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    let card = alice.devices().new_words(&typed).await.unwrap();
    let fresh = card.words();
    assert_eq!(fresh.len(), 13);
    assert_ne!(
        fresh
            .iter()
            .map(|w| w.chars().take(4).collect::<String>())
            .collect::<Vec<_>>(),
        typed
    );
    let mut mistyped = fresh.clone();
    mistyped.swap(2, 3);
    assert_eq!(
        card.confirm(&mistyped, &*key(1)).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    // Nothing changed yet: the old words still start a new card.
    assert!(alice.devices().new_words(&typed).await.is_ok());
    card.confirm(&fresh, &*key(1)).await.unwrap();
    // The old words are not this account's card any more.
    assert_eq!(
        alice
            .devices()
            .new_words(&typed)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::InvalidArgument
    );
    alice.send(&bob.address().user, "new card").await.unwrap();
    assert_eq!(next_text(&bob).await, "new card");

    // The old words move nothing; the new ones do.
    let (dir, store) = (Dir::new(), MemoryStore::new());
    assert!(
        tenant
            .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
            .await
            .is_err()
    );
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let new = tenant
        .recover_on_this_phone("alice", &fresh, keep(&dir, &store), key(9))
        .await
        .unwrap();
    assert_ne!(new.address(), alice.address());
}

/// Increment 16: the phone asks to be woken when the app is closed. The
/// wake says nothing but that something waits; a reconnect gives the token
/// again; off stops it. (The server test covers the computer.)
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_phone_is_woken_with_nothing_in_the_wake() {
    use tacenta_client::{PushPlatform, PushToken};
    let (tenant, push, recording) = tenant_with_push().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let token = |n: &str| PushToken {
        platform: PushPlatform::Apple,
        token: n.repeat(64),
    };
    // Not a token Apple gives; not a platform the server has.
    for bad in [
        token("z"),
        PushToken {
            platform: PushPlatform::Google,
            token: "fcm:1".into(),
        },
    ] {
        let refused = alice.set_push(Some(bad)).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    }
    assert!(!alice.devices().profile().await.unwrap().push);
    alice.set_push(Some(token("a"))).await.unwrap();
    assert!(alice.devices().profile().await.unwrap().push);
    let address = alice.address().clone();
    assert!(push.holds(&address));
    // The server loses it (a restart before a snapshot): the next
    // connection gives it again.
    assert!(push.restore(&[1, 0, 0, 0, 0]));
    assert!(!push.holds(&address));
    alice.engine().lock().await.reconnect().await.unwrap();
    assert!(push.holds(&address));
    // The app closes (shut down, not dropped: the connection goes with the
    // shutdown); Bob's message wakes it, once, with nothing in it.
    alice.shutdown().await;
    let mut woken = Vec::new();
    for _ in 0..100 {
        bob.send(&address.user, "are you there").await.unwrap();
        woken = recording.sent();
        if !woken.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(woken.len(), 1, "one wake until the phone connects");
    let wake = &woken[0];
    assert!(wake.url.ends_with(&format!("/3/device/{}", "a".repeat(64))));
    assert_eq!(wake.body, tacenta_server::push::APNS_BODY);
    let all = format!("{:?}{}", wake.headers, String::from_utf8_lossy(&wake.body));
    for name in ["bob", "alice", "acme", "there"] {
        assert!(!all.contains(name), "{name} in the wake");
    }
    // Bob's phone stops it.
    bob.set_push(Some(token("b"))).await.unwrap();
    assert!(push.holds(bob.address()));
    bob.set_push(None).await.unwrap();
    assert!(!push.holds(bob.address()));
    assert!(!bob.devices().profile().await.unwrap().push);
}

/// What a [`Wire`] does with connections.
#[derive(Clone, Copy, PartialEq)]
enum Network {
    /// Carries them.
    Up,
    /// Ends every one at once.
    Refuses,
    /// Takes them and carries nothing, as a lift does.
    Silent,
    /// Carries what is sent on those there are, and loses every answer.
    Unanswered,
    /// Carries new ones. Those there are go silent, as when a phone changes
    /// networks: nothing moves on them, or only the answers are lost.
    Left { unanswered: bool },
}

/// Carries connections to `to` while the network is up.
struct Wire {
    at: std::net::SocketAddr,
    network: tokio::sync::watch::Sender<Network>,
    /// How many connections it has carried.
    taken: tokio::sync::watch::Sender<usize>,
    /// How many it carries now, both ways.
    carried: tokio::sync::watch::Sender<usize>,
}

impl Wire {
    async fn to(to: std::net::SocketAddr) -> Wire {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let network = tokio::sync::watch::channel(Network::Up).0;
        let networks = network.clone();
        let taken = tokio::sync::watch::channel(0).0;
        let count = taken.clone();
        let carried = tokio::sync::watch::channel(0).0;
        let carrying = carried.clone();
        tokio::spawn(async move {
            while let Ok((mut near, _)) = listener.accept().await {
                let mut network = networks.subscribe();
                let (count, carrying) = (count.clone(), carrying.clone());
                tokio::spawn(async move {
                    let now = *network.borrow_and_update();
                    if matches!(now, Network::Up | Network::Left { .. }) {
                        let mut far = tokio::net::TcpStream::connect(to).await.unwrap();
                        count.send_modify(|n| *n += 1);
                        carrying.send_modify(|n| *n += 1);
                        let changed = tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut near, &mut far) => false,
                            _ = network.changed() => true,
                        };
                        carrying.send_modify(|n| *n -= 1);
                        if !changed {
                            return;
                        }
                        if matches!(
                            *network.borrow_and_update(),
                            Network::Unanswered | Network::Left { unanswered: true }
                        ) {
                            let (mut near, _) = near.split();
                            let (mut answers, mut far) = far.split();
                            let mut lost = tokio::io::sink();
                            tokio::select! {
                                _ = tokio::io::copy(&mut near, &mut far) => {}
                                _ = tokio::io::copy(&mut answers, &mut lost) => {}
                                _ = network.changed() => {}
                            }
                            return;
                        }
                    }
                    if matches!(
                        *network.borrow_and_update(),
                        Network::Silent | Network::Left { .. }
                    ) {
                        let _ = network.changed().await;
                    }
                });
            }
        });
        Wire {
            at,
            network,
            taken,
            carried,
        }
    }

    /// The network becomes one that carries nothing new, and every connection
    /// there is has noticed: told only, a busy machine still lets an answer by.
    async fn turn(&self, to: Network) {
        self.network.send_replace(to);
        let mut carried = self.carried.subscribe();
        tokio::time::timeout(Duration::from_secs(30), carried.wait_for(|n| *n == 0))
            .await
            .expect("a connection did not notice")
            .unwrap();
    }

    /// Ends every connection at once, as a phone finds them after it slept.
    fn cut(&self) {
        self.network.send_replace(Network::Up);
    }

    /// The same, and waits until somebody has connected again.
    async fn cut_until_back(&self) {
        let mut taken = self.taken.subscribe();
        let before = *taken.borrow_and_update();
        self.cut();
        tokio::time::timeout(Duration::from_secs(30), taken.wait_for(|n| *n > before))
            .await
            .expect("nobody connected again")
            .unwrap();
    }
}

/// A server with push, reached over wires to its relay and its directory.
async fn tenant_on_wires() -> (
    Tenant,
    Wire,
    Wire,
    Arc<tacenta_server::push_http::Recording>,
) {
    let (api_key, endpoints, _, recording) = server_with_push().await;
    let relay = Wire::to(endpoints.relay).await;
    let directory = Wire::to(endpoints.directory).await;
    let endpoints = Endpoints {
        relay: relay.at,
        directory: directory.at,
        ..endpoints
    };
    let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
    (tenant, relay, directory, recording)
}

/// Reads messages as the apps do: after an error, again five seconds later.
fn keep_reading_as_an_app(client: &Client) -> tokio::task::JoinHandle<()> {
    let mut messages = client.messages();
    tokio::spawn(async move {
        while let Some(item) = messages.next().await {
            if item.is_err() {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    })
}

/// How many wakes the server sent once `from` sent `to` a message and time
/// passed for one to go.
async fn wakes_after(
    from: &Client,
    to: &Client,
    text: &str,
    recording: &tacenta_server::push_http::Recording,
) -> usize {
    from.send(&to.address().user, text).await.unwrap();
    for _ in 0..20 {
        if !recording.sent().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    recording.sent().len()
}

fn apple_token() -> tacenta_client::PushToken {
    tacenta_client::PushToken {
        platform: tacenta_client::PushPlatform::Apple,
        token: "a".repeat(64),
    }
}

/// What a client does that is left running while its connections die, as
/// they do while a phone sleeps: a stream that waits connects again by
/// itself, and a link under way goes on. But while the connection holds the
/// server takes the phone for present, whatever the app does, and sends no
/// wake: why an app in the background pauses its client.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_left_running_outlives_its_connections_but_is_not_woken() {
    let (tenant, relay, directory, recording) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice.set_push(Some(apple_token())).await.unwrap();
    // Connected and doing nothing, as in a frozen app: no wake.
    assert_eq!(wakes_after(&bob, &alice, "one", &recording).await, 0);

    let _reading = keep_reading(&alice);
    let computer = new_computer(&tenant).await;
    let (pending, numbers) = link_ready(&alice, &computer).await;
    directory.cut();
    // The waiting stream connects again with no call from the app: at once,
    // or up to 1.5 seconds later if a request was under way. The second
    // after it is for signing in on the new connection.
    relay.cut_until_back().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(wakes_after(&bob, &alice, "two", &recording).await, 0);
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        tacenta_client::LinkOutcome::Linked
    );
}

/// The app goes to the background with steps the person has not finished:
/// paused, the phone counts as gone and is woken by push, and nothing the
/// client does connects again; back on screen, every step goes on where it
/// was, and the loop reading messages never ended.
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_steps_go_on_after_a_pause() {
    let (tenant, _, recording) = tenant_with_push().await;
    let (alice, words) = backed_up(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let carol = phone(&tenant, "carol", 3, None).await;
    check_both(&alice, &bob).await;
    alice.set_push(Some(apple_token())).await.unwrap();
    let (heard, mut texts) = tokio::sync::mpsc::unbounded_channel();
    let mut messages = alice.messages();
    let reading = tokio::spawn(async move {
        while let Some(item) = messages.next().await {
            if let Ok(Incoming::Message(m)) = item {
                heard.send(m.content).unwrap();
            }
        }
    });

    // A check with the code scanned, a new words card, and a computer whose
    // numbers are on its screen.
    let check = alice.contacts().check("carol").await.unwrap();
    let theirs = carol.contacts().check("alice").await.unwrap();
    check.scan(theirs.code()).await.unwrap();
    let card = alice.devices().new_words(&words).await.unwrap();
    let computer = new_computer(&tenant).await;
    let (link, numbers) = link_ready(&alice, &computer).await;

    // Twice, as when a push wake ends in the background.
    alice.pause().await;
    alice.pause().await;
    // Sent as the screen went dark: kept, without connecting again.
    let sending = alice.send(&bob.address().user, "goodnight");
    tokio::time::timeout(Duration::from_secs(1), sending)
        .await
        .expect("no tries to connect")
        .unwrap();
    assert_eq!(wakes_after(&bob, &alice, "asleep", &recording).await, 1);
    assert!(texts.try_recv().is_err(), "read while paused");

    // The push wakes it: the message comes, and it stops again.
    alice.resume().await;
    let got = tokio::time::timeout(Duration::from_secs(10), texts.recv())
        .await
        .expect("nothing arrived in time");
    assert_eq!(got, Some(Content::Text("asleep".into())));
    assert_eq!(next_text(&bob).await, "goodnight");
    alice.pause().await;

    // Back on screen, each step is finished.
    alice.resume().await;
    check.confirm(Met::InPerson).await.unwrap();
    assert_eq!(alice.contacts().list().await.unwrap().len(), 2);
    assert_eq!(
        link.confirm(&numbers, &*key(1)).await.unwrap(),
        tacenta_client::LinkOutcome::Linked
    );
    card.confirm(&card.words(), &*key(1)).await.unwrap();

    // Stopped while paused, it stays stopped.
    alice.pause().await;
    alice.shutdown().await;
    alice.resume().await;
    tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the loop ends")
        .unwrap();
    assert!(alice.contacts().list().await.is_err());
}

/// The words being written down for the first time, and a move to a new
/// phone, go on after a pause too.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_and_a_move_go_on_after_a_pause() {
    let tenant = tenant().await;
    let alice = tenant
        .sign_up("alice", "alice correct horse", None, key(1))
        .await
        .unwrap();
    let backup = alice.devices().back_up(&*key(1)).await.unwrap();
    alice.pause().await;
    alice.resume().await;
    backup.confirm(&backup.words()).await.unwrap();

    let reading = keep_reading(&alice);
    let moving = tenant
        .move_to_this_phone("alice", &backup.words(), None, key(2))
        .await
        .unwrap();
    let (approving, numbers) = move_ready(&alice, &moving).await;
    // Nothing has connected again by the time the person types the numbers.
    reading.abort();
    let _ = reading.await;
    alice.pause().await;
    alice.resume().await;
    assert_eq!(
        approving.confirm(&numbers, &*key(1)).await.unwrap(),
        tacenta_client::LinkOutcome::Linked
    );
    for _ in 0..100 {
        if let Some(moved) = moving.finish().await.unwrap() {
            // Leaving the screen just then does not end the account's client.
            moving.stop().await;
            moved.devices().profile().await.unwrap();
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the account did not move");
}

/// The network goes as the app goes to the background: the pause does not
/// wait for it, whether connecting is refused, or never answered, or a
/// request under way is. The step is still there after, and the phone is
/// woken again.
#[tokio::test(flavor = "multi_thread")]
async fn a_pause_does_not_wait_for_a_dead_network() {
    for (relay_does, directory_does, within) in [
        (Network::Refuses, Network::Refuses, 1),
        (Network::Silent, Network::Silent, 7),
        // The relay's connection ends, and the directory never answers.
        (Network::Refuses, Network::Silent, 7),
    ] {
        let (tenant, relay, directory, recording) = tenant_on_wires().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let bob = phone(&tenant, "bob", 2, None).await;
        check_both(&alice, &bob).await;
        alice.set_push(Some(apple_token())).await.unwrap();
        let reading = keep_reading_as_an_app(&alice);
        let check = alice.contacts().check("bob").await.unwrap();
        let theirs = bob.contacts().check("alice").await.unwrap();
        check.scan(theirs.code()).await.unwrap();
        // The first poll ends, and the loop waits.
        tokio::time::sleep(Duration::from_millis(500)).await;

        relay.network.send_replace(relay_does);
        directory.network.send_replace(directory_does);
        // A request the directory gets and never answers, holding the client.
        alice.advance_clock(60).await.unwrap();
        let devices = alice.devices();
        let asking = tokio::spawn(async move { devices.profile().await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::time::timeout(Duration::from_secs(within), alice.pause())
            .await
            .expect("the pause waited for the network");
        asking.await.unwrap().unwrap();

        relay.cut();
        directory.cut();
        alice.resume().await;
        check.confirm(Met::InPerson).await.unwrap();
        alice.set_push(Some(apple_token())).await.unwrap();
        alice.pause().await;
        assert_eq!(wakes_after(&bob, &alice, "asleep", &recording).await, 1);
        alice.shutdown().await;
        reading.await.unwrap();
    }
}

/// A message typed as the screen went dark is sent on a client that is
/// paused already, over a directory connection that is still open and no
/// longer answers. It fails in time and does not hold the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_after_a_pause_does_not_wait_for_a_dead_network() {
    let (tenant, _relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading_as_an_app(&alice);
    tokio::time::sleep(Duration::from_millis(500)).await;
    tokio::time::timeout(Duration::from_secs(1), alice.pause())
        .await
        .expect("nothing was under way");
    directory.turn(Network::Silent).await;
    let sending = alice.send(&bob.address().user, "one");
    let failed = tokio::time::timeout(Duration::from_secs(8), sending)
        .await
        .expect("the send waited for the network")
        .unwrap_err();
    assert_eq!(failed.kind(), ErrorKind::Network);

    // Back on screen with a network, it goes.
    directory.cut();
    alice.resume().await;
    alice.send(&bob.address().user, "two").await.unwrap();
    assert_eq!(next_text(&bob).await, "two");
}

/// A message goes out as the phone changes networks: it is lost on its way,
/// or it arrives and only the answer is lost. The client finds out by itself
/// and connects again. The message arrives, once, and what the app asked
/// meanwhile is done then.
#[tokio::test]
async fn a_send_into_silence_arrives_once_and_holds_up_nothing() {
    let (api_key, endpoints, _, _) = server_with_push().await;
    let relay = Wire::to(endpoints.relay).await;
    let on = |e| Tenant::from_handle(TenantHandle::from_endpoints(&api_key, e, None));
    let tenant = on(endpoints.clone());
    let wired = on(Endpoints {
        relay: relay.at,
        ..endpoints
    });
    let alice = phone(&wired, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let mut bob_gets = hear(&bob);
    alice.send("bob", "hello").await.unwrap();
    assert_eq!(next_heard(&mut bob_gets).await, "hello");

    for unanswered in [false, true] {
        relay.network.send_replace(Network::Left { unanswered });
        let (sender, asker) = (alice.clone(), alice.clone());
        let sending = tokio::spawn(async move { sender.send("bob", "lost").await });
        if unanswered {
            assert_eq!(next_heard(&mut bob_gets).await, "lost");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let asking = tokio::spawn(async move {
            asker.contacts().list().await.unwrap();
            asker.send("bob", "next").await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!sending.is_finished() && !asking.is_finished());

        // Nineteen seconds later. The rest is real time.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(19)).await;
        tokio::time::resume();
        let both = async { (sending.await.unwrap(), asking.await.unwrap()) };
        let (sent, next) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("held up by a dead connection");
        sent.unwrap();
        next.unwrap();
        if !unanswered {
            assert_eq!(next_heard(&mut bob_gets).await, "lost");
        }
        assert_eq!(next_heard(&mut bob_gets).await, "next");
    }

    // Alice reads the receipts, and nothing is left to send again.
    let _reading = keep_reading(&alice);
    let received = async {
        while alice.engine().lock().await.unconfirmed_sends() > 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), received)
        .await
        .expect("every message is confirmed");
    assert!(bob_gets.try_recv().is_err(), "shown twice");
}

/// The network is silent and stays so, for every connection: a send ends all
/// the same, kept, after one wait for the answer and the tries to connect.
#[tokio::test]
async fn a_send_on_a_dead_network_ends() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice.send("bob", "hello").await.unwrap();
    relay.turn(Network::Silent).await;
    directory.turn(Network::Silent).await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    alice.send("bob", "kept").await.unwrap();
    let took = start.elapsed().as_secs();
    assert!((20 + 5 * 10..=93).contains(&took), "{took} seconds");
}

/// The texts `client` gets, taken by a loop as an app's.
fn hear(client: &Client) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (heard, texts) = tokio::sync::mpsc::unbounded_channel();
    let mut messages = client.messages();
    tokio::spawn(async move {
        while let Some(item) = messages.next().await {
            if let Ok(Incoming::Message(Message {
                content: Content::Text(t),
                ..
            })) = item
            {
                let _ = heard.send(t);
            }
        }
    });
    texts
}

async fn next_heard(texts: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(20), texts.recv())
        .await
        .expect("nothing arrived in time")
        .unwrap()
}

/// `phone` hears that a friend added a computer.
async fn learns_of_a_computer(phone: &Client) {
    for _ in 0..100 {
        if !phone.alerts().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let alerts = phone.alerts().await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, "computerAdded");
    phone.acknowledge_alert(&alerts[0].id).await.unwrap();
}

/// `from` learns the numbers of `to`'s devices and opens no session: the
/// message is refused for its size once they are fetched.
async fn learns_the_numbers(from: &Client, to: &Client) {
    let long = vec![0; 1 << 20];
    let mut engine = from.engine().lock().await;
    let refused = engine.send(to.address(), &long).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
}

/// The first message to a friend with a phone and a computer, cut by a pause
/// and the app then closed: kept for both, it reaches each, and once.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_cut_by_a_pause_reaches_both_devices() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let reading = keep_reading(&alice);
    let link = new_computer(&tenant).await;
    let computer = add_by(&alice, &link, 1).await;
    reading.abort();
    let (mut phone_gets, mut computer_gets) = (hear(&alice), hear(&computer));
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let bob = phone(&tenant, "bob", 2, keep(&dir, &store)).await;
    check_both(&alice, &bob).await;
    let reading = keep_reading_as_an_app(&bob);
    tokio::time::sleep(Duration::from_secs(1)).await;

    // The relay does not answer, so the pause ends the send part way.
    relay.turn(Network::Silent).await;
    let (sender, to) = (bob.clone(), alice.address().user.clone());
    let sending = tokio::spawn(async move { sender.send(&to, "first").await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    bob.pause().await;
    sending.await.unwrap().unwrap();
    bob.shutdown().await;
    reading.await.unwrap();
    drop(bob);
    relay.cut();
    directory.cut();

    let bob = tenant
        .sign_in("bob", keep(&dir, &store).unwrap())
        .await
        .unwrap();
    let _reading = keep_reading_as_an_app(&bob);
    assert_eq!(next_heard(&mut phone_gets).await, "first");
    assert_eq!(next_heard(&mut computer_gets).await, "first");
    bob.send(&alice.address().user, "second").await.unwrap();
    assert_eq!(next_heard(&mut phone_gets).await, "second");
    assert_eq!(next_heard(&mut computer_gets).await, "second");
}

/// After too many lookups in the hour, a message to a friend with a computer
/// not reached before is refused, whether its number or its keys must be
/// looked up. Nothing was sent to the phone, and nothing goes later, after a
/// restart neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_after_too_many_lookups_leaves_no_device_out() {
    for number_known in [false, true] {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let (dir, store) = (Dir::new(), MemoryStore::new());
        let bob = phone(&tenant, "bob", 2, keep(&dir, &store)).await;
        check_both(&alice, &bob).await;
        let reading = keep_reading(&bob);
        let mut phone_gets = hear(&alice);
        bob.send(&alice.address().user, "hi").await.unwrap();
        assert_eq!(next_heard(&mut phone_gets).await, "hi");
        let link = new_computer(&tenant).await;
        let _computer = add_by(&alice, &link, 1).await;
        alice.send(&bob.address().user, "a computer").await.unwrap();
        learns_of_a_computer(&bob).await;
        if number_known {
            learns_the_numbers(&bob, &alice).await;
        }
        for _ in 0..700 {
            let _ = bob.devices().add("not a code").await;
        }
        let refused = bob
            .send(&alice.address().user, "goodnight")
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::RateLimited, "{number_known}");

        bob.shutdown().await;
        reading.await.unwrap();
        drop(bob);
        let bob = tenant
            .sign_in("bob", keep(&dir, &store).unwrap())
            .await
            .unwrap();
        let _reading = keep_reading(&bob);
        let more = tokio::time::timeout(Duration::from_secs(4), phone_gets.recv()).await;
        assert!(more.is_err(), "{more:?}");
    }
}

/// The connection dies and nothing says so, while the app only waits: what
/// a friend sends then still comes in, with nothing done on this phone.
#[tokio::test(flavor = "multi_thread")]
async fn an_app_that_only_waits_notices_a_silent_connection() {
    let (tenant, relay, _, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let mut alice_gets = hear(&alice);
    bob.send(&alice.address().user, "before").await.unwrap();
    assert_eq!(next_heard(&mut alice_gets).await, "before");
    let _bob_reads = keep_reading(&bob);
    // Nothing is on its way any more: no receipt, no answer.
    tokio::time::sleep(Duration::from_secs(5)).await;
    relay
        .network
        .send_replace(Network::Left { unanswered: true });
    bob.send(&alice.address().user, "after").await.unwrap();
    let after = tokio::time::timeout(Duration::from_secs(75), alice_gets.recv()).await;
    assert_eq!(after.expect("it noticed").unwrap(), "after");
}

/// What was sent while paused goes before a message sent on return. A friend
/// who gets the newer one first may lose the older ones: a session keeps the
/// keys of a few steps back only.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_sent_while_paused_goes_before_what_is_sent_on_return() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice.send(&bob.address().user, "hello").await.unwrap();
    assert_eq!(next_text(&bob).await, "hello");
    let mut alice_gets = hear(&alice);
    bob.pause().await;
    relay.cut();
    directory.cut();
    let texts = ["one", "two", "three", "four", "five"];
    for text in texts {
        bob.send(&alice.address().user, text).await.unwrap();
    }
    bob.resume().await;
    // Nothing reads at Bob's, so no poll has sent the others before this.
    bob.send(&alice.address().user, "back").await.unwrap();
    for text in texts.into_iter().chain(["back"]) {
        assert_eq!(next_heard(&mut alice_gets).await, text);
    }
}

/// Sent while paused, a message goes to all of a friend's devices on return
/// or was refused: not "sent" with the friend's new computer left out,
/// whether its number is not known yet or only its keys are not.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_send_does_not_leave_out_a_friends_new_computer() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice.send(&bob.address().user, "hello").await.unwrap();
    assert_eq!(next_text(&bob).await, "hello");
    let _bob_reads = keep_reading(&bob);
    let pause = async || {
        bob.pause().await;
        // The others, waiting for messages, connect again by themselves.
        relay.cut();
        directory.cut();
        tokio::time::sleep(Duration::from_secs(1)).await;
    };

    // Her phone alone needs nothing from the directory: kept, and it goes.
    let mut phone_gets = hear(&alice);
    pause().await;
    bob.send(&alice.address().user, "kept").await.unwrap();
    bob.resume().await;
    assert_eq!(next_heard(&mut phone_gets).await, "kept");

    for number_known in [false, true] {
        // Bob learns of the computer from Alice's next message.
        let link = new_computer(&tenant).await;
        let computer = add_by(&alice, &link, 1).await;
        let mut computer_gets = hear(&computer);
        alice.send(&bob.address().user, "a computer").await.unwrap();
        learns_of_a_computer(&bob).await;
        if number_known {
            learns_the_numbers(&bob, &alice).await;
        }
        pause().await;
        let refused = bob
            .send(&alice.address().user, "goodnight")
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Network);
        bob.resume().await;
        // Sent again as the person taps, it reaches both, and once.
        bob.send(&alice.address().user, "again").await.unwrap();
        assert_eq!(next_heard(&mut phone_gets).await, "again");
        assert_eq!(next_heard(&mut computer_gets).await, "again");
    }
}

/// The screen went dark, or the network went, just as the code was scanned:
/// the phone's first message was lost, or it arrived and only its answer was
/// lost. The same code scanned again goes on with the link either way, and
/// the ten minutes still count from the first scan.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_whose_first_scan_was_cut_goes_on_when_scanned_again() {
    use tacenta_client::LinkOutcome;
    let (api_key, endpoints, _, _) = server_with_push().await;
    let relay = Wire::to(endpoints.relay).await;
    let on = |e| Tenant::from_handle(TenantHandle::from_endpoints(&api_key, e, None));
    let tenant = on(endpoints.clone());
    let wired = on(Endpoints {
        relay: relay.at,
        ..endpoints
    });
    let alice = phone(&wired, "alice", 1, None).await;
    let _reading = keep_reading(&alice);
    for (lost, late) in [
        (Network::Silent, false),
        (Network::Unanswered, false),
        (Network::Silent, true),
        (Network::Unanswered, true),
    ] {
        // The first poll ends, and the loop waits.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let link = new_computer(&tenant).await;
        relay.turn(lost).await;
        let (scanning, code) = (alice.clone(), link.code());
        let scan = tokio::spawn(async move { scanning.devices().add(&code).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(500)).await;
        alice.pause().await;
        let failed = scan.await.unwrap().unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::Network);
        let shown = link.numbers().await.unwrap();
        assert_eq!(shown.is_some(), lost == Network::Unanswered);

        relay.cut();
        alice.resume().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        if late {
            alice.advance_clock(6).await.unwrap();
        }
        let answered = async {
            let (pending, numbers) = link_ready(&alice, &link).await;
            if let Some(shown) = shown {
                assert_eq!(numbers, shown, "the same hello gives the same numbers");
            }
            (pending, numbers)
        };
        let (pending, numbers) = tokio::time::timeout(Duration::from_secs(10), answered)
            .await
            .expect("no answer to the second scan");
        if late {
            alice.advance_clock(6).await.unwrap();
        }
        let done = pending.confirm(&numbers, &*key(1)).await.unwrap();
        let expected = if late {
            LinkOutcome::Stopped
        } else {
            LinkOutcome::Linked
        };
        assert_eq!(done, expected);
        assert_eq!(link.finish().await.is_ok_and(|c| c.is_some()), !late);
    }
}

/// With the server out of reach and the app on screen, what needs no network
/// does not wait for the tries to connect; and a server that comes back is
/// found with no call from the app.
#[tokio::test(flavor = "multi_thread")]
async fn tries_to_connect_do_not_hold_up_the_app() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let mut messages = alice.messages();
    let waiting = tokio::spawn(async move { messages.next().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    relay.turn(Network::Refuses).await;
    directory.turn(Network::Refuses).await;
    for _ in 0..30 {
        let list = alice.contacts();
        tokio::time::timeout(Duration::from_millis(500), list.list())
            .await
            .expect("the list waited for the network")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    relay.cut();
    directory.cut();
    bob.send(&alice.address().user, "back").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(15), waiting)
        .await
        .expect("nothing arrived in time")
        .unwrap();
    assert!(matches!(got, Some(Ok(Incoming::Message(_)))), "{got:?}");
}

/// The app gives its push token as it comes back, before anything else has
/// connected: the call connects. With no network it says so, and not that
/// the server cannot wake the phone.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_token_given_after_a_pause_connects() {
    let (tenant, relay, directory, _) = tenant_on_wires().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    alice.pause().await;
    alice.resume().await;
    alice.set_push(Some(apple_token())).await.unwrap();
    relay.turn(Network::Refuses).await;
    directory.turn(Network::Refuses).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let refused = alice.set_push(Some(apple_token())).await.unwrap_err();
    assert_eq!(refused.kind(), tacenta_client::ErrorKind::Network);
}

/// The app turned alerts off and the answer was lost: connecting again does
/// not turn them on.
#[tokio::test(flavor = "multi_thread")]
async fn alerts_turned_off_as_the_connection_dropped_stay_off() {
    let (api_key, endpoints, push, _) = server_with_push().await;
    let relay = Wire::to(endpoints.relay).await;
    let endpoints = Endpoints {
        relay: relay.at,
        ..endpoints
    };
    let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
    let alice = phone(&tenant, "alice", 1, None).await;
    alice.set_push(Some(apple_token())).await.unwrap();
    assert!(push.holds(alice.address()));
    relay.turn(Network::Unanswered).await;
    let refused = {
        let off = alice.set_push(None);
        let drop_it = async {
            for _ in 0..100 {
                if !push.holds(alice.address()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(!push.holds(alice.address()), "the server took it");
            relay.turn(Network::Refuses).await;
        };
        tokio::join!(off, drop_it).0.unwrap_err()
    };
    assert_eq!(refused.kind(), ErrorKind::Network, "{refused}");
    relay.network.send_replace(Network::Up);
    alice.engine().lock().await.reconnect().await.unwrap();
    assert!(!push.holds(alice.address()), "on again by itself");
}

/// The app went to the background as "moved" was on its way to it: asked
/// again, the client still says so, though it has stopped.
#[tokio::test(flavor = "multi_thread")]
async fn moved_is_told_again() {
    let tenant = tenant().await;
    let (old, words) = backed_up(&tenant, "alice", 1, None).await;
    let _new = tenant
        .recover_on_this_phone("alice", &words, None, key(9))
        .await
        .unwrap();
    old.advance_clock(60).await.unwrap();
    assert!(old.devices().profile().await.unwrap().moved);
    old.pause().await;
    old.resume().await;
    assert!(old.contacts().list().await.is_err());
    assert!(old.devices().profile().await.unwrap().moved);
}

/// A send that is refused, or whose save fails, costs nothing: the app
/// stops right after it, and started again it still has its sessions.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_that_failed_costs_no_session_at_the_next_start() {
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(u64::MAX),
    });
    let kept = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let mut alice = phone(&tenant, "alice", 1, Some(kept.clone())).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    alice.send("bob", "hello").await.unwrap();
    assert_eq!(next_text(&bob).await, "hello");
    let too_big = "x".repeat(2 * 1024 * 1024);
    for (to, text, saves, kind) in [
        ("carol", "hi", true, ErrorKind::NotChecked),
        ("alice", "hi", true, ErrorKind::InvalidArgument),
        ("bob/1", "hi", true, ErrorKind::InvalidArgument),
        ("bob", too_big.as_str(), true, ErrorKind::InvalidArgument),
        ("bob", "never sent", false, ErrorKind::State),
    ] {
        if !saves {
            sink.allow.store(0, Ordering::SeqCst);
        }
        let before = store.rollback_counter().unwrap();
        let failed = alice.send(to, text).await.unwrap_err();
        assert_eq!(failed.kind(), kind, "{to}: {failed}");
        assert_eq!(store.rollback_counter().unwrap(), before, "{to}: {kind:?}");
        alice.shutdown().await;
        sink.allow.store(u64::MAX, Ordering::SeqCst);
        alice = tenant.sign_in("alice", kept.clone()).await.unwrap();
        // Fails on `SessionsReset`. The last message read before the stop
        // may come once more.
        let text = format!("after {to}");
        bob.send("alice", text.as_str()).await.unwrap();
        while next_message(&alice).await.content != Content::Text(text.clone()) {}
        alice.send("bob", "still here").await.unwrap();
        assert_eq!(next_text(&bob).await, "still here");
    }
}

/// Decision 0162, increment 8, on a real chip: a computer whose state is
/// sealed under its TPM is added once, then signs in again from what it
/// kept with no code, reads what was sent while it was away, and talks; a
/// wrong PIN opens nothing. Needs a TPM 2.0 chip this user may use, set up
/// for Tacenta, and a running Secret Service: `TACENTA_REAL_TPM=1 cargo
/// test -p tacenta-client --test facade_phone tpm -- --ignored`. Spends one
/// guess.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_computer_keeps_its_state_under_its_tpm() {
    use tacenta_client::{ComputerSignIn, LinkOutcome, TpmStore};
    if std::env::var_os("TACENTA_REAL_TPM").is_none() {
        return;
    }
    const PIN: &str = "20261221";
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading(&alice);
    let dir = Dir::new();
    let service = format!("com.tacenta.test.{:016x}", rand_u64());
    let kept = |pin: &str| {
        Some(KeepState {
            sink: Arc::new(FileStateSink::new(dir.path().join("state"))),
            store: Arc::new(TpmStore::new(&dir.path().join("chip"), &service, pin).unwrap()),
        })
    };
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", kept(PIN))
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    let computer = loop {
        if let Some(c) = link.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _r = keep_reading(&computer);
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    computer
        .send("bob", "first, from the computer")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "first, from the computer");
    let address = computer.address().clone();
    computer.shutdown().await;
    drop(_r);

    // While it is away, Bob writes to Alice, which reaches her computer too.
    bob.send("alice", "while you were away").await.unwrap();

    // A wrong PIN opens nothing, and nothing kept is changed.
    let before = std::fs::read(dir.path().join("state")).unwrap();
    let wrong = tenant
        .sign_in_computer("alice", "alice correct horse", kept("11112222"))
        .await
        .err()
        .expect("a wrong PIN is refused");
    assert_eq!(wrong.kind(), ErrorKind::StoreUnavailable, "{wrong}");
    assert!(format!("{wrong}").contains("wrongPin"), "{wrong}");
    assert_eq!(std::fs::read(dir.path().join("state")).unwrap(), before);

    // The right PIN: ready at once, the same computer, with what Bob sent.
    let ComputerSignIn::Ready(again) = tenant
        .sign_in_computer("alice", "alice correct horse", kept(PIN))
        .await
        .unwrap()
    else {
        panic!("a kept computer is ready");
    };
    assert_eq!(again.address(), &address);
    assert_eq!(next_chat(&again).await, "while you were away");
    again.send("bob", "back again").await.unwrap();
    assert_eq!(next_text(&bob).await, "back again");
    again.shutdown().await;
}

/// The Mac twin, on a real Mac with Touch ID and a finger set up:
/// `TACENTA_REAL_TOUCH_ID=1 cargo test -p tacenta-client --test facade_phone
/// touch_id -- --ignored`. Asks for a finger twice: once when the computer
/// first saves, once when it opens again.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_computer_keeps_its_state_under_touch_id() {
    use tacenta_client::{ComputerSignIn, LinkOutcome, TouchIdStore};
    if std::env::var_os("TACENTA_REAL_TOUCH_ID").is_none() {
        return;
    }
    let tenant = tenant().await;
    let alice = phone(&tenant, "alice", 1, None).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    let _reading = keep_reading(&alice);
    let dir = Dir::new();
    let service = format!("com.tacenta.test.{:016x}", rand_u64());
    let kept = || {
        Some(KeepState {
            sink: Arc::new(FileStateSink::new(dir.path().join("state"))),
            store: Arc::new(TouchIdStore::new(&dir.path().join("chip"), &service).unwrap()),
        })
    };
    let ComputerSignIn::Link(link) = tenant
        .sign_in_computer("alice", "alice correct horse", kept())
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
    let pending = alice.devices().add(&link.code()).await.unwrap();
    let numbers = loop {
        if let Some(n) = link.numbers().await.unwrap() {
            break n;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    while !pending.ready().await.unwrap() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pending.confirm(&numbers, &*key(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    eprintln!("touch the sensor (1 of 2)");
    let computer = loop {
        if let Some(c) = link.finish().await.unwrap() {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _r = keep_reading(&computer);
    for _ in 0..100 {
        if !computer.contacts().list().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    computer
        .send("bob", "first, from the computer")
        .await
        .unwrap();
    assert_eq!(next_text(&bob).await, "first, from the computer");
    let address = computer.address().clone();
    computer.shutdown().await;
    drop(_r);

    bob.send("alice", "while you were away").await.unwrap();

    // A new store, as a new run would make: the same key after a finger.
    eprintln!("touch the sensor (2 of 2)");
    let ComputerSignIn::Ready(again) = tenant
        .sign_in_computer("alice", "alice correct horse", kept())
        .await
        .unwrap()
    else {
        panic!("a kept computer is ready");
    };
    assert_eq!(again.address(), &address);
    assert_eq!(next_chat(&again).await, "while you were away");
    again.send("bob", "back again").await.unwrap();
    assert_eq!(next_text(&bob).await, "back again");
    again.shutdown().await;
    let _ = std::process::Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", &service])
        .output();
}

/// The next text, past the phone's own records a computer is sent.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn next_chat(client: &Client) -> String {
    loop {
        let item = tokio::time::timeout(Duration::from_secs(20), client.messages().next())
            .await
            .expect("nothing arrived in time")
            .expect("shut down")
            .expect("receiving failed");
        match item {
            Incoming::Message(m) => match m.content {
                Content::Text(t) => return t,
                Content::Custom { .. } => {}
                other => panic!("expected text, got {other:?}"),
            },
            Incoming::Delivered { .. } | Incoming::SessionsReset => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// A sink that keeps every save, and fails them all from the `fail_from`th
/// on (counted from 1), as an app that stopped there would leave it.
struct Saves {
    all: Mutex<Vec<Vec<u8>>>,
    fail_from: usize,
}

impl Saves {
    fn new(fail_from: usize) -> Arc<Saves> {
        Arc::new(Saves {
            all: Mutex::default(),
            fail_from,
        })
    }
}

impl StateSink for Saves {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        let mut all = self.all.lock().unwrap();
        if all.len() + 1 >= self.fail_from {
            return Err("the app stopped".into());
        }
        all.push(state.to_vec());
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.all.lock().unwrap().last().cloned())
    }
}

/// `state` as what an app kept, with `store`.
fn kept(state: Vec<u8>, store: &Arc<MemoryStore>) -> KeepState {
    let sink = Saves::new(usize::MAX);
    sink.all.lock().unwrap().push(state);
    KeepState {
        sink,
        store: store.clone(),
    }
}

/// Whatever this phone saved during its sign-up, signing in with it either
/// is refused here or gives a client that writes only to checked people.
/// The server says yes to each: it is the listed phone's own key.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_signs_in_only_with_the_checked_contact_rules() {
    let tenant = tenant().await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let (sink, store) = (Saves::new(usize::MAX), MemoryStore::new());
    let keep = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let alice = phone(&tenant, "alice", 1, Some(keep)).await;
    alice.shutdown().await;
    drop(alice);
    let saves = sink.all.lock().unwrap().clone();
    let (mut refused, mut signed_in) = (0, 0);
    for state in saves {
        match tenant.sign_in("alice", kept(state, &store)).await {
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::SignInRefused, "{e:?}");
                refused += 1;
            }
            Ok(alice) => {
                let e = alice.send(&bob.address().user, "hi").await.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::NotChecked, "{e:?}");
                alice.shutdown().await;
                signed_in += 1;
            }
        }
    }
    // The pending identity and the save before the first list, at least.
    assert!(refused >= 2, "refused {refused}");
    assert!(signed_in >= 1, "signed in {signed_in}");
}

/// An app that stops anywhere in a recovery: signing in with what it kept
/// is refused, or gives the account's phone, with its list and the rules.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_stopped_anywhere_never_leaves_a_phone_without_the_rules() {
    let tenant = tenant().await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let mut finished_by_sign_in = 0;
    for stop in 1..20 {
        let name = format!("alice{stop}");
        let old_kept = (Dir::new(), MemoryStore::new());
        let old_keep = keep(&old_kept.0, &old_kept.1);
        let (old, typed) = backed_up(&tenant, &name, 1, old_keep.clone()).await;
        let (sink, store) = (Saves::new(stop), MemoryStore::new());
        let keep = KeepState {
            sink: sink.clone(),
            store: store.clone(),
        };
        let recovered = tenant
            .recover_on_this_phone(&name, &typed, Some(keep), key(9))
            .await;
        old.shutdown().await;
        let done = recovered.is_ok();
        if let Ok(client) = recovered {
            client.shutdown().await;
        }
        let last = sink.all.lock().unwrap().last().cloned();
        if let Some(state) = last {
            match tenant.sign_in(&name, kept(state, &store)).await {
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::SignInRefused, "stop {stop}: {e:?}");
                    assert!(!done, "a finished recovery signs in");
                    // Nothing was published before it could be taken up.
                    let old = tenant.sign_in(&name, old_keep.unwrap()).await;
                    old.expect("the old phone is the account").shutdown().await;
                }
                Ok(new) => {
                    let e = new.send(&bob.address().user, "hi").await.unwrap_err();
                    assert_eq!(e.kind(), ErrorKind::NotChecked, "stop {stop}: {e:?}");
                    assert!(
                        new.engine().lock().await.own_list().is_some(),
                        "stop {stop}: the list came with it"
                    );
                    check_both(&new, &bob).await;
                    new.send(&bob.address().user, "a new phone").await.unwrap();
                    new.shutdown().await;
                    finished_by_sign_in += usize::from(!done);
                }
            }
        }
        if done {
            assert!(finished_by_sign_in >= 1, "no stop fell after publishing");
            return;
        }
    }
    panic!("the recovery never finished");
}

/// What alice's phone saved during a sign-up that finished: the last but one
/// has her list, not yet known to be stored.
async fn list_saved_not_stored(tenant: &Tenant) -> (Vec<u8>, Arc<Saves>, Arc<MemoryStore>) {
    let (sink, store) = (Saves::new(usize::MAX), MemoryStore::new());
    let keep = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let alice = tenant
        .sign_up("alice", "alice correct horse", Some(keep), key(1))
        .await
        .unwrap();
    alice.shutdown().await;
    let all = sink.all.lock().unwrap().clone();
    (all[all.len() - 2].clone(), sink, store)
}

/// A server that signs the phone in but hides its list takes nothing from
/// what the phone kept: with an honest answer the same state signs in.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_hides_the_list_does_not_spoil_what_is_kept() {
    use tacenta_devicelist::{Label, Published, SignedList, Signer as _, SoftwareAccountKey};
    let (api_key, endpoints, _, _, directory) = server_and_directory().await;
    let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
    let (state, _, store) = list_saved_not_stored(&tenant).await;
    let user = "acme/alice";
    let true_record = directory.lock().unwrap().list(user).unwrap().to_vec();
    // The same phone, under another account: what alice asks for is not found.
    let mut body = Published::decode(&true_record)
        .unwrap()
        .current()
        .body
        .clone();
    body.account[0] ^= 1;
    let sig = SoftwareAccountKey::from_scalar(&[1; 32])
        .unwrap()
        .sign(Label::List, &body.encode().unwrap())
        .unwrap();
    let false_record = Published::first(SignedList { body, sig })
        .unwrap()
        .encode()
        .unwrap();
    assert!(directory.lock().unwrap().set_list(user, false_record));
    let kept = kept(state, &store);
    let e = tenant.sign_in("alice", kept.clone()).await.err().unwrap();
    assert_eq!(e.kind(), ErrorKind::SignInRefused, "{e:?}");

    assert!(directory.lock().unwrap().set_list(user, true_record));
    let alice = tenant.sign_in("alice", kept).await.unwrap();
    assert!(alice.engine().lock().await.own_list().is_some());
}

/// A state from before the list was known to be stored signs in though the
/// phone has published another since, and takes the later one.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_older_than_the_published_list_takes_the_later_list() {
    let tenant = tenant().await;
    let (state, sink, store) = list_saved_not_stored(&tenant).await;
    let keep = KeepState {
        sink,
        store: store.clone(),
    };
    let alice = tenant.sign_in("alice", keep).await.unwrap();
    alice.publish_next_list(&*key(1)).await.unwrap();
    alice.shutdown().await;

    let alice = tenant.sign_in("alice", kept(state, &store)).await.unwrap();
    let version = alice.engine().lock().await.own_list().unwrap().body.version;
    assert_eq!(version, 2);
}

/// The app stopped as its recovery was published, and the person types the
/// words again with the same account key: this phone has the account.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_done_twice_with_one_key_gives_the_account() {
    let tenant = tenant().await;
    let (_old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let (sink, store) = (Saves::new(usize::MAX), MemoryStore::new());
    let keep = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    tenant
        .recover_on_this_phone("alice", &typed, Some(keep), key(9))
        .await
        .unwrap()
        .shutdown()
        .await;
    // The first save with the list is the one before it was published.
    let states = sink.all.lock().unwrap().clone();
    let mut again = 0;
    for state in states.into_iter().rev().take(2) {
        let keep = Some(kept(state, &store));
        let alice = tenant
            .recover_on_this_phone("alice", &typed, keep, key(9))
            .await
            .unwrap();
        assert!(alice.engine().lock().await.own_list().is_some());
        alice.shutdown().await;
        again += 1;
    }
    assert_eq!(again, 2);
}

/// A store that fails once, reading its key or its counter, then works.
struct FailsOnce {
    inner: Arc<MemoryStore>,
    key: Mutex<Option<SecureStoreError>>,
    counter: Mutex<Option<SecureStoreError>>,
}

impl SecureStore for FailsOnce {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        let failure = self.key.lock().unwrap().take();
        failure.map_or_else(|| self.inner.wrap_key(), Err)
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let failure = self.counter.lock().unwrap().take();
        failure.map_or_else(|| self.inner.rollback_counter(), Err)
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        self.inner.bump_rollback_counter()
    }
}

/// A store that fails for a moment stops a recovery before it replaces what
/// is kept, which may be the account itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_fails_once_does_not_let_a_recovery_replace_the_account() {
    let tenant = tenant().await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let (_old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let alice = tenant
        .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    check_both(&alice, &bob).await;
    alice.shutdown().await;

    let locked = || Some(SecureStoreError::Unavailable("locked".into()));
    let busy = || Some(SecureStoreError::Backend("busy".into()));
    for (of_key, of_counter, kind) in [
        (locked(), None, ErrorKind::StoreUnavailable),
        (busy(), None, ErrorKind::State),
        (None, busy(), ErrorKind::State),
    ] {
        let mut fails = keep(&dir, &store).unwrap();
        fails.store = Arc::new(FailsOnce {
            inner: store.clone(),
            key: Mutex::new(of_key),
            counter: Mutex::new(of_counter),
        });
        let again = tenant.recover_on_this_phone("alice", &typed, Some(fails.clone()), key(9));
        let e = again.await.err().unwrap();
        assert_eq!(e.kind(), kind, "{e:?}");
        let alice = tenant
            .recover_on_this_phone("alice", &typed, Some(fails), key(9))
            .await
            .unwrap();
        assert_eq!(alice.contacts().list().await.unwrap().len(), 1);
        alice.shutdown().await;
    }
}

/// A phone that stopped after saving what it received, before it raised its
/// store's counter, has a state one ahead of the store. A recovery repeated
/// then still finds the account.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_one_ahead_of_its_store_is_still_the_account() {
    let tenant = tenant().await;
    let bob = phone(&tenant, "bob", 2, None).await;
    let (_old, typed) = backed_up(&tenant, "alice", 1, None).await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let alice = tenant
        .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    check_both(&alice, &bob).await;
    alice.send(&bob.address().user, "one").await.unwrap();
    alice.shutdown().await;

    let raised = store.0.fetch_sub(1, Ordering::SeqCst);
    assert!(raised >= 1, "a send raises the counter");
    let alice = tenant
        .recover_on_this_phone("alice", &typed, keep(&dir, &store), key(9))
        .await
        .unwrap();
    assert_eq!(alice.contacts().list().await.unwrap().len(), 1);
    assert!(store.0.load(Ordering::SeqCst) >= raised, "raised again");
}

/// Two messages come together, and the sender is let go between them: the
/// second, read already, is not handed to the app.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_already_read_is_not_handed_over_after_a_block() {
    for remove in [false, true] {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let bob = phone(&tenant, "bob", 2, None).await;
        let carol = phone(&tenant, "carol", 3, None).await;
        check_both(&alice, &bob).await;
        check_both(&alice, &carol).await;
        for text in ["one", "two"] {
            bob.send(&alice.address().user, text).await.unwrap();
        }
        assert_eq!(next_text(&alice).await, "one");
        match remove {
            true => alice.contacts().remove("bob").await.unwrap(),
            false => alice.contacts().block("bob").await.unwrap(),
        }
        carol.send(&alice.address().user, "three").await.unwrap();
        assert_eq!(next_text(&alice).await, "three");
    }
}

/// A removal that could not be saved holds, and asked for again it is saved.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_that_did_not_save_can_be_asked_for_again() {
    let tenant = tenant().await;
    let (dir, store) = (Dir::new(), MemoryStore::new());
    let sink = Arc::new(Faltering {
        file: FileStateSink::new(dir.path().join("state")),
        allow: AtomicU64::new(1_000),
    });
    let kept = KeepState {
        sink: sink.clone(),
        store: store.clone(),
    };
    let alice = phone(&tenant, "alice", 1, Some(kept)).await;
    let bob = phone(&tenant, "bob", 2, None).await;
    check_both(&alice, &bob).await;
    sink.allow.store(0, Ordering::SeqCst);
    for _ in 0..2 {
        let failed = alice.contacts().remove("bob").await.unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::State, "{failed}");
        assert!(alice.contacts().list().await.unwrap().is_empty());
    }
    sink.allow.store(1_000, Ordering::SeqCst);
    alice.contacts().remove("bob").await.unwrap();
    alice.shutdown().await;
    let kept = keep(&dir, &store).unwrap();
    let alice = tenant.sign_in("alice", kept).await.unwrap();
    assert!(alice.contacts().list().await.unwrap().is_empty());
}

/// Copies of what the computer wrote, read together: those to a person
/// deleted meanwhile are not handed over, those to one blocked are.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_already_read_is_not_handed_over_after_a_removal() {
    for remove in [false, true] {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1, None).await;
        let bob = phone(&tenant, "bob", 2, None).await;
        check_both(&alice, &bob).await;
        let reading = keep_reading(&alice);
        let (computer, _link) = computer_of(&tenant, &alice, "alice", 1).await;
        learned_friends(&computer).await;
        reading.abort();
        let _ = reading.await;
        // Its copies go while it reads.
        let reading = keep_reading(&computer);
        for text in ["one", "two", "three"] {
            computer.send("bob", text).await.unwrap();
        }
        // All three wait at the server, so the phone reads them together.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut messages = alice.messages();
        let mut sent = async |wait| {
            loop {
                let next = tokio::time::timeout(Duration::from_secs(wait), messages.next());
                match next.await {
                    Err(_) => return None,
                    Ok(item) => match item.unwrap().unwrap() {
                        Incoming::Sent {
                            content: Content::Text(t),
                            ..
                        } => return Some(t),
                        Incoming::Delivered { .. } => {}
                        other => panic!("unexpected {other:?}"),
                    },
                }
            }
        };
        assert_eq!(sent(20).await.as_deref(), Some("one"));
        if remove {
            alice.contacts().remove("bob").await.unwrap();
            assert_eq!(sent(1).await, None);
        } else {
            alice.contacts().block("bob").await.unwrap();
            assert_eq!(sent(20).await.as_deref(), Some("two"));
            assert_eq!(sent(20).await.as_deref(), Some("three"));
        }
        reading.abort();
    }
}
