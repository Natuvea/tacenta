//! Decision 0177 in the SDK, against the in-process server: the phone deletes
//! its account with each proof, and is wiped only by an answer to what its own
//! person asked; opening the app stops a request made on the web page, for the
//! account in use and for the other one kept on the phone; and a device whose
//! account is gone is told so, and nothing on it changes.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::{AccountResponse, AccountStore};
use tacenta_client::{
    AccountSigner, Client, ComputerSignIn, Content, DeleteWith, DeletionState, Endpoints, Error,
    ErrorKind, Incoming, KeepState, LinkOutcome, Met, SecureStore, SecureStoreError,
    SoftwareAccountSigner, StateSink, Tenant, TenantHandle,
};
use tacenta_server::deletion::Deletions;
use tacenta_server::{Config, Server};
use tacenta_transport::{AccountConnection, ProvisionOutcome, encode_provision_outcome};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const DAY: u64 = 24 * 60 * 60;

/// What a [`Way`] does with a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Pass,
    /// Closes the connection and passes nothing on.
    LoseRequest,
    /// Passes it on, and closes the connection when the answer comes.
    LoseAnswer,
    /// Passes it on, and answers that the server failed (the provisioning
    /// service's way of saying so).
    FailAnswer,
    /// Passes nothing on and says nothing.
    Mute,
}

/// Stands before one of the server's services, and counts who connects.
struct Way {
    at: SocketAddr,
    taken: Arc<AtomicUsize>,
    /// What to do with the next requests, in order; then all pass.
    acts: Arc<Mutex<VecDeque<Act>>>,
}

async fn frame(from: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let len = from.read_u32().await?;
    let mut all = len.to_be_bytes().to_vec();
    all.resize(4 + len as usize, 0);
    from.read_exact(&mut all[4..]).await?;
    Ok(all)
}

impl Way {
    async fn to(service: SocketAddr) -> Way {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = Way {
            at: listener.local_addr().unwrap(),
            taken: Arc::default(),
            acts: Arc::default(),
        };
        let (taken, acts) = (way.taken.clone(), way.acts.clone());
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                taken.fetch_add(1, Ordering::SeqCst);
                let far = TcpStream::connect(service).await.unwrap();
                tokio::spawn(carry(near, far, acts.clone()));
            }
        });
        way
    }

    fn next(&self, acts: &[Act]) {
        *self.acts.lock().unwrap() = acts.iter().copied().collect();
    }

    fn taken(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }
}

async fn carry(
    near: TcpStream,
    far: TcpStream,
    acts: Arc<Mutex<VecDeque<Act>>>,
) -> std::io::Result<()> {
    let (mut near_in, mut near_out) = near.into_split();
    let (mut far_in, mut far_out) = far.into_split();
    let lose = Arc::new(tokio::sync::Notify::new());
    let losing = lose.clone();
    let fail = Arc::new(AtomicBool::new(false));
    let failing = fail.clone();
    let answers = async move {
        loop {
            let mut answer = frame(&mut far_in).await?;
            if failing.swap(false, Ordering::SeqCst) {
                let said = encode_provision_outcome(&ProvisionOutcome::ServerError);
                answer = (said.len() as u32).to_be_bytes().to_vec();
                answer.extend_from_slice(&said);
            }
            tokio::select! {
                biased;
                () = losing.notified() => return Ok::<(), std::io::Error>(()),
                sent = near_out.write_all(&answer) => sent?,
            }
        }
    };
    let requests = async move {
        loop {
            let request = frame(&mut near_in).await?;
            let act = acts.lock().unwrap().pop_front().unwrap_or(Act::Pass);
            match act {
                Act::Pass => {}
                Act::LoseRequest => return Ok::<(), std::io::Error>(()),
                Act::LoseAnswer => lose.notify_one(),
                Act::FailAnswer => fail.store(true, Ordering::SeqCst),
                Act::Mute => std::future::pending().await,
            }
            far_out.write_all(&request).await?;
        }
    };
    tokio::select! {
        done = answers => done,
        done = requests => done,
    }
}

/// A server that may delete accounts, reached over a way to each service.
struct World {
    tenant: Tenant,
    api_key: String,
    accounts_at: SocketAddr,
    directory: Way,
    relay: Way,
    accounts: Way,
    provisioning: Way,
    deletions: Arc<Deletions>,
    store: Arc<AccountStore>,
    clock: Arc<AtomicU64>,
}

impl World {
    async fn new() -> World {
        let server = Server::bind(&Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            open_tenant_signup: true,
            ..Config::default()
        })
        .await
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = Arc::new(AtomicU64::new(now));
        let read = clock.clone();
        let deletions = server.deletions().clone();
        deletions.set_clock(Arc::new(move || read.load(Ordering::SeqCst)));
        deletions.allow();
        let store = server.accounts_for_test();
        let accounts_at = server.accounts_addr().unwrap();
        let directory = Way::to(server.directory_addr().unwrap()).await;
        let relay = Way::to(server.relay_addr().unwrap()).await;
        let accounts = Way::to(accounts_at).await;
        let provisioning = Way::to(server.provisioning_addr().unwrap()).await;
        tokio::spawn(server.serve());
        let mut admin = AccountConnection::connect(accounts_at).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        let endpoints = Endpoints {
            directory: directory.at,
            relay: relay.at,
            accounts: accounts.at,
            provisioning: provisioning.at,
        };
        let tenant = Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None));
        World {
            tenant,
            api_key,
            accounts_at,
            directory,
            relay,
            accounts,
            provisioning,
            deletions,
            store,
            clock,
        }
    }

    /// Whether `user` can sign in with their password: the account is there.
    async fn exists(&self, user: &str) -> bool {
        let mut accounts = AccountConnection::connect(self.accounts_at).await.unwrap();
        let answer = accounts
            .sign_in(&self.api_key, user, &password(user))
            .await
            .unwrap();
        match answer {
            AccountResponse::SignedIn { .. } => true,
            AccountResponse::SignInRefused => false,
            other => panic!("{user}: {other:?}"),
        }
    }

    /// Somebody asks on the web page. The day it is due.
    async fn web_request(&self, user: &str) -> u64 {
        let today = self.clock.load(Ordering::SeqCst) / DAY;
        self.store
            .request_deletion("acme", user, &password(user), today)
            .await
            .unwrap()
            .due
    }

    /// 31 days pass, and the hourly round comes.
    async fn a_month_passes(&self) {
        self.clock.fetch_add(31 * DAY, Ordering::SeqCst);
        self.deletions.round().await;
    }

    /// The account of `user`, whose phone is off, is deleted by a web request.
    async fn delete_on_the_web(&self, user: &str) {
        self.web_request(user).await;
        self.a_month_passes().await;
        assert!(!self.exists(user).await, "{user} is still there");
    }
}

fn password(user: &str) -> String {
    format!("{user} correct horse")
}

fn key(n: u8) -> Arc<dyn AccountSigner> {
    Arc::new(SoftwareAccountSigner::from_scalar(&[n; 32]).unwrap())
}

/// What an app keeps on a phone: the sink's last state and the store's
/// counter. It has room for `room` more saves.
struct Kept {
    state: Mutex<Option<Vec<u8>>>,
    room: AtomicUsize,
    counter: AtomicU64,
}

impl Kept {
    fn new() -> Arc<Kept> {
        Kept::of(None, 0)
    }

    fn of(state: Option<Vec<u8>>, counter: u64) -> Arc<Kept> {
        Arc::new(Kept {
            state: Mutex::new(state),
            room: AtomicUsize::new(usize::MAX),
            counter: AtomicU64::new(counter),
        })
    }

    /// The same bytes and counter, as a copy of the phone has them.
    fn copy(&self) -> Arc<Kept> {
        let (state, counter) = self.all();
        Kept::of(state, counter)
    }

    fn all(&self) -> (Option<Vec<u8>>, u64) {
        let state = self.state.lock().unwrap().clone();
        (state, self.counter.load(Ordering::SeqCst))
    }

    fn keep(self: &Arc<Kept>) -> KeepState {
        KeepState {
            sink: self.clone(),
            store: self.clone(),
        }
    }

    fn is_wiped(self: &Arc<Kept>) -> bool {
        self.keep().is_wiped().unwrap()
    }
}

impl StateSink for Kept {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        let room = self.room.load(Ordering::SeqCst);
        if room == 0 {
            return Err("disk full".into());
        }
        self.room.store(room - 1, Ordering::SeqCst);
        *self.state.lock().unwrap() = Some(state.to_vec());
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.state.lock().unwrap().clone())
    }
}

impl SecureStore for Kept {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        Ok([0x5a; 32])
    }
    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.counter.load(Ordering::SeqCst))
    }
    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        Ok(self.counter.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

/// `user` signs up on a phone with account key `n` and backs up the words.
async fn phone(world: &World, user: &str, n: u8, kept: &Arc<Kept>) -> (Client, Vec<String>) {
    let client = world
        .tenant
        .sign_up(user, &password(user), Some(kept.keep()), key(n))
        .await
        .unwrap();
    let backup = client.devices().back_up(&*key(n)).await.unwrap();
    let words = backup.words();
    backup.confirm(&words).await.unwrap();
    (client, words)
}

async fn check_both(a: &Client, b: &Client) {
    let a_checks = a.contacts().check("bob").await.unwrap();
    let b_checks = b.contacts().check("alice").await.unwrap();
    a_checks.scan(b_checks.code()).await.unwrap();
    b_checks.scan(a_checks.code()).await.unwrap();
    a_checks.confirm(Met::InPerson).await.unwrap();
    b_checks.confirm(Met::InPerson).await.unwrap();
}

fn keep_reading(client: &Client) -> tokio::task::JoinHandle<()> {
    let mut messages = client.messages();
    tokio::spawn(async move { while messages.next().await.is_some() {} })
}

async fn next_text(client: &Client) -> String {
    let mut messages = client.messages();
    loop {
        let next = tokio::time::timeout(Duration::from_secs(20), messages.next());
        match next.await.expect("in time").expect("open").unwrap() {
            Incoming::Message(m) => match m.content {
                Content::Text(text) => return text,
                other => panic!("{other:?}"),
            },
            _ => continue,
        }
    }
}

/// The first error the messages of `client` end or stop with.
async fn next_error(client: &Client) -> Error {
    let mut messages = client.messages();
    let first = async {
        loop {
            if let Err(e) = messages.next().await.expect("the stream ended") {
                return e;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("no error in time")
}

/// A computer for `phone`'s account, which somebody must be reading.
async fn computer(world: &World, phone: &Client, user: &str, n: u8, kept: &Arc<Kept>) -> Client {
    let ComputerSignIn::Link(link) = world
        .tenant
        .sign_in_computer(user, &password(user), Some(kept.keep()))
        .await
        .unwrap()
    else {
        panic!("a new computer has a code to show");
    };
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

fn by_password(user: &str) -> DeleteWith {
    DeleteWith::Current(password(user))
}

async fn sign_in(world: &World, user: &str, kept: &Arc<Kept>) -> Result<Client, ErrorKind> {
    let signed_in = world.tenant.sign_in(user, kept.keep()).await;
    signed_in.map_err(|e| e.kind())
}

/// Each proof deletes the account at once. The phone keeps only the mark that
/// it is signed out, its client has stopped, and nobody can have the name.
#[tokio::test(flavor = "multi_thread")]
async fn each_proof_deletes_the_account_and_wipes_the_phone() {
    let world = World::new().await;
    for (n, user) in [(1, "face"), (2, "password"), (3, "words")] {
        let kept = Kept::new();
        let (client, words) = phone(&world, user, n, &kept).await;
        assert!(!kept.is_wiped());
        let with = match user {
            "face" => DeleteWith::AccountKey(key(n)),
            "password" => by_password(user),
            _ => DeleteWith::Words(words),
        };
        client.devices().delete_account(&with).await.unwrap();
        assert!(!world.exists(user).await, "{user}");
        assert!(kept.is_wiped());
        assert_eq!(kept.all().0.unwrap(), [0xff, 0x42], "{user}");
        // Nothing this client does writes the state again.
        assert!(client.messages().next().await.is_none());
        assert!(client.send("bob", "hi").await.is_err());
        assert!(client.devices().delete_account(&with).await.is_err());
        // Nor does a call that was waiting for the engine.
        {
            let mut engine = client.engine().lock().await;
            let bob = tacenta_client::DeviceAddr::new("acme/bob", 1);
            let sent = engine.send(&bob, b"hi").await.unwrap_err();
            assert_eq!(sent.kind(), ErrorKind::AccountDeleted);
            let connected = world.relay.taken();
            let read = engine.drain().await.unwrap_err();
            assert_eq!(read.kind(), ErrorKind::AccountDeleted);
            assert_eq!(world.relay.taken(), connected);
            // An app that exports and saves by itself gets the mark too.
            let exported = engine.export_state_sealed().await.unwrap();
            assert_eq!(exported, [0xff, 0x42], "{user}");
        }
        client.shutdown().await;
        assert_eq!(kept.all().0.unwrap(), [0xff, 0x42], "{user}");
        assert_eq!(
            sign_in(&world, user, &kept).await.err(),
            Some(ErrorKind::SignInRefused)
        );
        let again = world
            .tenant
            .sign_up(user, "another good horse", None, key(n))
            .await;
        assert_eq!(again.err().unwrap().kind(), ErrorKind::UsernameTaken);
    }
}

/// What the server or the phone refuses leaves the account, and the phone no
/// longer takes itself for one that asked: told later that its account is
/// gone, it is not wiped.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_deletion_leaves_everything_and_is_forgotten() {
    let world = World::new().await;
    let kept = Kept::new();
    let alice = world
        .tenant
        .sign_up("alice", &password("alice"), Some(kept.keep()), key(1))
        .await
        .unwrap();
    let devices = alice.devices();
    let refused = async |with| devices.delete_account(&with).await.unwrap_err().kind();
    let words = devices.back_up(&*key(1)).await.unwrap();
    // Not yet backed up; a card of another account; no card at all.
    let mine = words.words();
    let asked = world.provisioning.taken();
    assert_eq!(
        refused(DeleteWith::Words(mine.clone())).await,
        ErrorKind::InvalidArgument
    );
    words.confirm(&mine).await.unwrap();
    let (_bob, bobs) = phone(&world, "bob", 2, &Kept::new()).await;
    let taken = world.provisioning.taken();
    assert!(taken > asked, "bob signed up");
    for bad in [bobs, vec!["no".into(); 13], mine[..12].to_vec()] {
        assert_eq!(
            refused(DeleteWith::Words(bad)).await,
            ErrorKind::InvalidArgument
        );
    }
    assert_eq!(
        refused(DeleteWith::AccountKey(key(2))).await,
        ErrorKind::InvalidArgument
    );
    assert_eq!(world.provisioning.taken(), taken, "the server was asked");
    // The server's: it says no more than that it refused, until there were
    // too many.
    let wrong = || DeleteWith::Current("a wrong horse".into());
    assert_eq!(refused(wrong()).await, ErrorKind::SignInRefused);
    let once = kept.copy();
    let mut last = ErrorKind::SignInRefused;
    for _ in 0..50 {
        last = refused(wrong()).await;
        if last != ErrorKind::SignInRefused {
            break;
        }
    }
    assert_eq!(last, ErrorKind::RateLimited);
    let often = kept.copy();
    // The phone is as it was, open and started again.
    assert!(!devices.app_opened().await.unwrap());
    alice.shutdown().await;
    let alice = sign_in(&world, "alice", &kept).await.unwrap();
    let with = DeleteWith::AccountKey(key(1));
    alice.devices().delete_account(&with).await.unwrap();

    for kept in [once, often] {
        let (state, _) = kept.all();
        assert_eq!(
            sign_in(&world, "alice", &kept).await.err(),
            Some(ErrorKind::AccountDeleted)
        );
        assert_eq!(kept.all().0, state, "told only by the server");
    }
}

/// The account is deleted and the answer lost. The phone is wiped at its next
/// start, by the server's word, for its person asked; a copy of it from before
/// they asked is told and not wiped. A question that gets no answer settles
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_settled_at_the_next_start() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let before = kept.copy();
    world.provisioning.next(&[Act::LoseAnswer]);
    let lost = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
    alice.shutdown().await;
    assert!(!world.exists("alice").await);
    assert!(!kept.is_wiped());

    // The sign-in is refused, and then the question is not answered: by a
    // server too old for it, which closes the connection, and by none. A
    // phone that asked is told that it cannot be known yet.
    let (state, _) = kept.all();
    for (act, asked, other) in [
        (
            Act::LoseRequest,
            ErrorKind::SignInRefused,
            ErrorKind::SignInRefused,
        ),
        (Act::Mute, ErrorKind::Network, ErrorKind::SignInRefused),
    ] {
        for (kept, kind) in [(&kept, asked), (&before, other)] {
            world.provisioning.next(&[Act::Pass, act]);
            assert_eq!(
                sign_in(&world, "alice", kept).await.err(),
                Some(kind),
                "{act:?}"
            );
            assert!(world.provisioning.acts.lock().unwrap().is_empty());
        }
        assert_eq!(kept.all().0, state);
    }

    let deleted = Some(ErrorKind::AccountDeleted);
    let (old, _) = before.all();
    assert_eq!(sign_in(&world, "alice", &before).await.err(), deleted);
    assert_eq!(before.all().0, old);
    // No room to wipe it: it says so, and is wiped the next time.
    kept.room.store(0, Ordering::SeqCst);
    assert_eq!(
        sign_in(&world, "alice", &kept).await.err(),
        Some(ErrorKind::State)
    );
    kept.room.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(sign_in(&world, "alice", &kept).await.err(), deleted);
    assert!(kept.is_wiped());
}

/// The app stopped after it noted the deletion and before that left the
/// phone: the account is there, the phone signs in, and has forgotten it.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_that_never_left_is_forgotten_at_the_next_sign_in() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    world.provisioning.next(&[Act::LoseRequest]);
    let lost = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
    alice.shutdown().await;
    let asked = kept.copy();
    let alice = sign_in(&world, "alice", &kept).await.unwrap();
    assert!(!alice.devices().app_opened().await.unwrap());
    alice.shutdown().await;

    world.delete_on_the_web("alice").await;
    let deleted = Some(ErrorKind::AccountDeleted);
    assert_eq!(sign_in(&world, "alice", &kept).await.err(), deleted);
    assert!(!kept.is_wiped());
    // While it was noted, the same word wiped it.
    assert_eq!(sign_in(&world, "alice", &asked).await.err(), deleted);
    assert!(asked.is_wiped());
}

/// A phone that cannot note that it asked does not ask. One that cannot save
/// the wipe says so, and does it as soon as it can.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_phone_sends_nothing_and_wipes_later() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let (bob, _) = phone(&world, "bob", 2, &Kept::new()).await;
    check_both(&alice, &bob).await;
    kept.room.store(0, Ordering::SeqCst);
    let delete = async || {
        let deleted = alice.devices().delete_account(&by_password("alice")).await;
        deleted.map_err(|e| e.kind())
    };
    assert_eq!(delete().await, Err(ErrorKind::State));
    assert!(world.exists("alice").await);
    // Room for the note, and not for the wipe.
    kept.room.store(1, Ordering::SeqCst);
    assert_eq!(delete().await, Err(ErrorKind::State));
    assert!(!world.exists("alice").await);
    assert_eq!(next_error(&alice).await.kind(), ErrorKind::State);
    // A send says the same, not that the phone is needed, and tries again too.
    let send = async || alice.send("bob", "hello").await.unwrap_err().kind();
    assert_eq!(send().await, ErrorKind::State);
    assert!(!kept.is_wiped());
    kept.room.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(send().await, ErrorKind::AccountDeleted);
    assert!(kept.is_wiped());
    // The reader hears it once as well.
    assert_eq!(next_error(&alice).await.kind(), ErrorKind::AccountDeleted);
    assert!(alice.messages().next().await.is_none());
}

/// After a lost answer the client is still open. Asked to delete once more, or
/// just reading, it finds that the account is gone, and is wiped.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_left_open_finds_out_too() {
    let world = World::new().await;
    for (n, user) in [(1, "asks"), (2, "reads")] {
        let kept = Kept::new();
        let (client, _) = phone(&world, user, n, &kept).await;
        world.provisioning.next(&[Act::LoseAnswer]);
        let with = by_password(user);
        let lost = client.devices().delete_account(&with).await;
        assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
        if user == "asks" {
            // Not known yet: it stays noted.
            world.provisioning.next(&[Act::Pass, Act::LoseRequest]);
            let unknown = client.devices().delete_account(&with).await;
            assert_eq!(unknown.unwrap_err().kind(), ErrorKind::Network);
            assert!(!kept.is_wiped());
            client.devices().delete_account(&with).await.unwrap();
        } else {
            assert_eq!(next_error(&client).await.kind(), ErrorKind::AccountDeleted);
        }
        assert!(kept.is_wiped());
        // Said once.
        assert!(client.messages().next().await.is_none());
    }

    // A send finds out, on a session already open: what it saves as it gives
    // the message up does not bring the state back.
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 3, &kept).await;
    let (bob, _) = phone(&world, "bob", 4, &Kept::new()).await;
    check_both(&alice, &bob).await;
    bob.send("alice", "hello").await.unwrap();
    assert_eq!(next_text(&alice).await, "hello");
    alice.send("bob", "hello you").await.unwrap();
    world.provisioning.next(&[Act::LoseAnswer]);
    let lost = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
    let sent = alice.send("bob", "are you there?").await.unwrap_err();
    assert_eq!(sent.kind(), ErrorKind::AccountDeleted, "{sent}");
    assert!(kept.is_wiped(), "after the send");
    alice.shutdown().await;
    assert!(kept.is_wiped(), "after shutdown");
}

/// The server failed, after it deleted the account: the phone still knows that
/// it asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_failed_may_have_deleted() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    world.provisioning.next(&[Act::FailAnswer]);
    let failed = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(failed.unwrap_err().kind(), ErrorKind::ServerFailure);
    assert!(!world.exists("alice").await);
    assert!(!kept.is_wiped());
    alice.shutdown().await;
    assert_eq!(
        sign_in(&world, "alice", &kept).await.err(),
        Some(ErrorKind::AccountDeleted)
    );
    assert!(kept.is_wiped(), "the note was kept");
}

/// A client that the directory told to sign in again, and whose account is
/// gone then: what is kept is wiped, and the client with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_must_sign_in_again_is_wiped_whole() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let twin = kept.copy();
    world.provisioning.next(&[Act::LoseRequest]);
    let lost = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
    // A copy of the phone goes on further than this one.
    let twin = sign_in(&world, "alice", &twin).await.unwrap();
    for _ in 0..5 {
        world.provisioning.next(&[Act::LoseRequest]);
        let lost = twin.devices().delete_account(&by_password("alice")).await;
        assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
    }
    twin.engine().lock().await.checkpoint().await.unwrap();
    let old = alice.engine().lock().await.checkpoint().await.unwrap();
    assert_eq!(format!("{old:?}"), "RolledBack");
    twin.devices()
        .delete_account(&by_password("alice"))
        .await
        .unwrap();
    assert_eq!(next_error(&alice).await.kind(), ErrorKind::AccountDeleted);
    assert!(kept.is_wiped());
    assert!(alice.messages().next().await.is_none());
}

/// The same, but the phone is full before the client itself is wiped: it says
/// so again, and nothing is put over what marks the account as deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_half_wiped_as_it_signs_in_again_finishes_the_wipe() {
    for signed_in in [false, true] {
        let world = World::new().await;
        let kept = Kept::new();
        let (mut alice, _) = phone(&world, "alice", 1, &kept).await;
        if signed_in {
            alice.shutdown().await;
            alice = sign_in(&world, "alice", &kept).await.unwrap();
        }
        let twin = kept.copy();
        world.provisioning.next(&[Act::LoseRequest]);
        let lost = alice.devices().delete_account(&by_password("alice")).await;
        assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
        // A copy of the phone goes on further than this one.
        let twin = sign_in(&world, "alice", &twin).await.unwrap();
        for _ in 0..5 {
            world.provisioning.next(&[Act::LoseRequest]);
            let lost = twin.devices().delete_account(&by_password("alice")).await;
            assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);
        }
        twin.engine().lock().await.checkpoint().await.unwrap();
        let old = alice.engine().lock().await.checkpoint().await.unwrap();
        assert_eq!(format!("{old:?}"), "RolledBack");
        twin.devices()
            .delete_account(&by_password("alice"))
            .await
            .unwrap();
        // Room for one save: what is kept is wiped, and the client is not.
        kept.room.store(1, Ordering::SeqCst);
        assert_eq!(next_error(&alice).await.kind(), ErrorKind::State);
        assert!(kept.is_wiped());
        kept.room.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(next_error(&alice).await.kind(), ErrorKind::AccountDeleted);
        assert!(kept.is_wiped(), "the mark stays");
        assert!(alice.messages().next().await.is_none());
    }
}

/// The words, on a phone that still has the account: it is told that the
/// account is gone, and what it has is not replaced.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_do_not_replace_what_a_deleted_account_left() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, words) = phone(&world, "alice", 1, &kept).await;
    let old = kept.copy();
    alice
        .devices()
        .delete_account(&by_password("alice"))
        .await
        .unwrap();
    let (state, _) = old.all();
    let recovered = world
        .tenant
        .recover_on_this_phone("alice", &words, Some(old.keep()), key(1))
        .await;
    assert_eq!(recovered.err().unwrap().kind(), ErrorKind::AccountDeleted);
    let moved = world
        .tenant
        .move_to_this_phone("alice", &words, Some(old.keep()), key(1))
        .await;
    assert_eq!(moved.err().unwrap().kind(), ErrorKind::AccountDeleted);
    assert_eq!(old.all().0, state);
}

/// Somebody who knows the password asks on the web page. An app woken in the
/// background sees it and stops nothing; a person opening the app does, and is
/// told until the notice was shown.
#[tokio::test(flavor = "multi_thread")]
async fn opening_the_app_stops_a_web_request() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let devices = alice.devices();
    assert!(!devices.app_opened().await.unwrap());
    assert_eq!(devices.deletion_state().await.unwrap(), DeletionState::None);

    let due = world.web_request("alice").await;
    for _ in 0..2 {
        let DeletionState::Waiting { due: day } = devices.deletion_state().await.unwrap() else {
            panic!("looking at it stopped it");
        };
        assert_eq!(day.len(), "2027-01-29".len());
        let (y, rest) = day.split_once('-').unwrap();
        let (m, d) = rest.split_once('-').unwrap();
        assert_eq!(days(y, m, d), due);
    }
    // No answer: the app learns that it must ask again.
    world.provisioning.next(&[Act::LoseRequest]);
    let unheard = devices.app_opened().await.unwrap_err();
    assert_eq!(unheard.kind(), ErrorKind::Network);
    for _ in 0..2 {
        assert!(devices.app_opened().await.unwrap());
        assert_eq!(
            devices.deletion_state().await.unwrap(),
            DeletionState::Stopped
        );
    }
    devices.deletion_notice_shown().await.unwrap();
    assert_eq!(devices.deletion_state().await.unwrap(), DeletionState::None);
    assert!(!devices.app_opened().await.unwrap());
    alice.shutdown().await;
    world.a_month_passes().await;
    assert!(world.exists("alice").await);
}

/// The day number since 1970 of a date, the plain way.
fn days(y: &str, m: &str, d: &str) -> u64 {
    let (y, m, d): (u64, u64, u64) = (y.parse().unwrap(), m.parse().unwrap(), d.parse().unwrap());
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let years: u64 = (1970..y).map(|y| 365 + u64::from(leap(y))).sum();
    let months = [
        31,
        28 + u64::from(leap(y)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    years + months[..m as usize - 1].iter().sum::<u64>() + d - 1
}

/// The other account on the phone, which has no client open: from what is kept
/// alone the app says it was opened and the notice shown. That touches nothing
/// else: no message is taken, and the state and its counter are as they were.
#[tokio::test(flavor = "multi_thread")]
async fn the_other_account_is_opened_from_what_is_kept() {
    let world = World::new().await;
    let (kept, bobs) = (Kept::new(), Kept::new());
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let (bob, _) = phone(&world, "bob", 2, &bobs).await;
    check_both(&alice, &bob).await;
    alice.devices().app_opened().await.unwrap();
    alice.send("bob", "bye").await.unwrap();
    alice.shutdown().await;
    bob.send("alice", "still there").await.unwrap();
    world.web_request("alice").await;

    let connected = || {
        [&world.directory, &world.relay, &world.accounts]
            .map(Way::taken)
            .into_iter()
            .sum::<usize>()
    };
    let (before, others, asked) = (kept.all(), connected(), world.provisioning.taken());
    kept.room.store(0, Ordering::SeqCst);
    let tenant = &world.tenant;
    for name in ["alice", " Alice", "acme/alice"] {
        assert!(tenant.app_opened(name, &kept.keep()).await.unwrap());
    }
    tenant
        .deletion_notice_shown("alice", &kept.keep())
        .await
        .unwrap();
    assert!(!tenant.app_opened("alice", &kept.keep()).await.unwrap());
    assert_eq!(kept.all(), before);
    // Also where signing in would first bring the counter up to the state's.
    let ahead = Kept::of(before.0.clone(), before.1 - 1);
    assert!(!tenant.app_opened("alice", &ahead.keep()).await.unwrap());
    assert_eq!(ahead.all(), (before.0, before.1 - 1));
    assert_eq!(world.provisioning.taken(), asked + 6);
    // Nothing kept, somebody else's, and a wiped state: nobody is asked.
    let asked = world.provisioning.taken();
    let none = [
        (Kept::new(), "alice", ErrorKind::SignInRefused),
        (
            Kept::of(Some(vec![0xff, 0x42]), 0),
            "alice",
            ErrorKind::SignInRefused,
        ),
        (kept.copy(), "bob", ErrorKind::IdentityMismatch),
    ];
    for (kept, name, kind) in none {
        let refused = tenant.app_opened(name, &kept.keep()).await.unwrap_err();
        assert_eq!(refused.kind(), kind, "{refused}");
    }
    assert_eq!(world.provisioning.taken(), asked);
    assert_eq!(connected(), others, "only the one service is connected to");

    kept.room.store(usize::MAX, Ordering::SeqCst);
    let alice = sign_in(&world, "alice", &kept).await.unwrap();
    assert_eq!(next_text(&alice).await, "still there");
}

/// A computer cannot delete the account or speak for its person. Once the
/// phone deleted it, the computer is told, open and at its next start, and
/// keeps what it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_is_told_and_keeps_what_it_has() {
    let world = World::new().await;
    let (kept, computers) = (Kept::new(), Kept::new());
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let _reading = keep_reading(&alice);
    let computer = computer(&world, &alice, "alice", 1, &computers).await;
    let devices = computer.devices();
    let taken = world.provisioning.taken();
    let needs_phone = [
        devices
            .delete_account(&by_password("alice"))
            .await
            .unwrap_err(),
        devices.app_opened().await.unwrap_err(),
        devices.deletion_notice_shown().await.unwrap_err(),
        devices.deletion_state().await.unwrap_err(),
    ];
    for e in needs_phone {
        assert_eq!(e.kind(), ErrorKind::NeedsPhone);
    }
    assert_eq!(world.provisioning.taken(), taken);

    alice
        .devices()
        .delete_account(&DeleteWith::AccountKey(key(1)))
        .await
        .unwrap();
    assert_eq!(
        next_error(&computer).await.kind(),
        ErrorKind::AccountDeleted
    );
    // At once, not after trying for a while, as when the server is away.
    let read = async { computer.engine().lock().await.drain().await };
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    let told = read.expect("it went on trying").unwrap_err();
    assert_eq!(told.kind(), ErrorKind::AccountDeleted);
    computer.shutdown().await;
    assert!(!computers.is_wiped());
    let (state, _) = computers.all();
    let again = world
        .tenant
        .sign_in_computer("alice", &password("alice"), Some(computers.keep()))
        .await;
    assert_eq!(again.err().unwrap().kind(), ErrorKind::AccountDeleted);
    assert_eq!(computers.all().0, state);
}

/// A friend is told only that a new message cannot go. The check stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_to_a_deleted_friend_is_refused() {
    let world = World::new().await;
    let (alice, _) = phone(&world, "alice", 1, &Kept::new()).await;
    let (bob, _) = phone(&world, "bob", 2, &Kept::new()).await;
    check_both(&alice, &bob).await;
    bob.send("alice", "hello").await.unwrap();
    assert_eq!(next_text(&alice).await, "hello");
    alice.send("bob", "hello you").await.unwrap();
    assert_eq!(next_text(&bob).await, "hello you");
    alice
        .devices()
        .delete_account(&by_password("alice"))
        .await
        .unwrap();
    for _ in 0..2 {
        let asked = world.provisioning.taken();
        let refused = bob.send("alice", "are you there?").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NotFound, "{refused}");
        // Bob's own account was asked after, once.
        assert_eq!(world.provisioning.taken(), asked + 1);
    }
    assert_eq!(bob.contacts().list().await.unwrap().len(), 1);
}

/// A device whose own account is gone, writing to a friend it has no session
/// with, is refused in the words for a missing person. It is told of its
/// account, not that the friend is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_account_is_not_taken_for_a_missing_friend() {
    let world = World::new().await;
    let (kept, computers) = (Kept::new(), Kept::new());
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let (bob, _) = phone(&world, "bob", 2, &Kept::new()).await;
    check_both(&alice, &bob).await;
    let reading = keep_reading(&alice);
    let computer = computer(&world, &alice, "alice", 1, &computers).await;
    {
        let mut messages = computer.messages();
        let told = async {
            while computer.contacts().list().await.unwrap().is_empty() {
                let _ = tokio::time::timeout(Duration::from_millis(100), messages.next()).await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(30), told).await;
        told.expect("the computer was not told of bob");
    }
    reading.abort();
    let _ = reading.await;
    // The phone's answer is lost, so it has not been told.
    world.provisioning.next(&[Act::LoseAnswer]);
    let lost = alice.devices().delete_account(&by_password("alice")).await;
    assert_eq!(lost.unwrap_err().kind(), ErrorKind::Network);

    // The computer, which was told and goes on.
    assert_eq!(
        next_error(&computer).await.kind(),
        ErrorKind::AccountDeleted
    );
    // It cannot ask: that is the answer, not that bob is gone.
    world.provisioning.next(&[Act::Mute]);
    let unasked = computer.send("bob", "hi").await.unwrap_err();
    assert_eq!(unasked.kind(), ErrorKind::Network, "{unasked}");
    // A server too old for the question closes the connection.
    world.provisioning.next(&[Act::LoseRequest]);
    let old = computer.send("bob", "hi").await.unwrap_err();
    assert_eq!(old.kind(), ErrorKind::NotFound, "{old}");
    let sent = computer.send("bob", "hi").await.unwrap_err();
    assert_eq!(sent.kind(), ErrorKind::AccountDeleted, "{sent}");
    assert!(!computers.is_wiped());

    // The phone, which asked: told, and wiped.
    let sent = alice.send("bob", "hi").await.unwrap_err();
    assert_eq!(sent.kind(), ErrorKind::AccountDeleted, "{sent}");
    assert!(kept.is_wiped(), "after the send");
    alice.shutdown().await;
    assert!(kept.is_wiped(), "after shutdown");
}

/// The account moved to a new phone by the words. The old phone cannot delete
/// it, even with the right password, and learns that it moved.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_phone_cannot_delete_the_account() {
    let world = World::new().await;
    let kept = Kept::new();
    let (old, words) = phone(&world, "alice", 1, &kept).await;
    let _new = world
        .tenant
        .recover_on_this_phone("alice", &words, Some(Kept::new().keep()), key(7))
        .await
        .unwrap();
    let refused = old
        .devices()
        .delete_account(&by_password("alice"))
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::SignInRefused);
    assert!(refused.to_string().contains("new phone"), "{refused}");
    assert!(world.exists("alice").await);
}

/// Many messages wait as the account is gone: a send learns it from the first
/// one, not once from each.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_from_a_deleted_account_connects_once() {
    let world = World::new().await;
    let kept = Kept::new();
    let (alice, _) = phone(&world, "alice", 1, &kept).await;
    let (bob, _) = phone(&world, "bob", 2, &Kept::new()).await;
    check_both(&alice, &bob).await;
    bob.send("alice", "hello").await.unwrap();
    assert_eq!(next_text(&alice).await, "hello");
    alice.send("bob", "hello you").await.unwrap();
    let copy = kept.copy();
    alice.pause().await;
    for n in 0..10 {
        alice.send("bob", format!("m{n}")).await.unwrap();
    }
    let other = sign_in(&world, "alice", &copy).await.unwrap();
    let deleted = other.devices().delete_account(&by_password("alice")).await;
    deleted.unwrap();
    alice.resume().await;
    let before = world.relay.taken.load(Ordering::SeqCst);
    let gone = alice.send("bob", "now").await.unwrap_err();
    assert_eq!(gone.kind(), ErrorKind::AccountDeleted);
    let connected = world.relay.taken.load(Ordering::SeqCst) - before;
    assert!(connected <= 2, "it connected {connected} times");
}
