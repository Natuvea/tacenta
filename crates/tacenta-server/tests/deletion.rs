//! Deleting an account (decision 0177), over real sockets to a real server:
//! at once from its phone, with each proof, and by a web request on its day,
//! which a person stops by opening the app. Each scenario runs with the
//! accounts in memory and, when `TACENTA_TEST_DATABASE_URL` is set, in
//! PostgreSQL.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::TryRngCore as _;
use tacenta_accounts::{AccountResponse, AccountStore, SignupReason, TenantId};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Handover, HandoverBody, Label, ListBody, Publish, Role, SignedList, Signer,
    SoftwareAccountKey, delete_message, password_message, provision_message,
};
use tacenta_directory::{DirResponse, Directory};
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::deletion::Deletions;
use tacenta_server::push::{Platform, PushSink, PushToken, PushWaker};
use tacenta_server::push_http::Recording;
use tacenta_server::{Config, Server};
use tacenta_transport::{
    AccountConnection, Connection, DeletionProof, DeletionState, DirConnection,
    ProvisionConnection, ProvisionOutcome,
};
use tacenta_wire::{Envelope, Kind};

const PASSWORD: &str = "hunter2!!";
const DEPLOYMENT: [u8; 32] = [1; 32];
const ALICE: &str = "acme/alice";
const BOB: &str = "acme/bob";
const CAROL: &str = "acme/carol";
const TOM: &str = "acme/tom";
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// What everything refused gets.
const REFUSED: ProvisionOutcome = ProvisionOutcome::BadSession;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The account key `n`; the account's recovery key is `n + 100`.
fn key(n: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
}

/// A device: its address and its party.
struct Dev {
    addr: DeviceAddr,
    p: DefaultProvider,
}

impl Dev {
    fn identity(&self) -> Vec<u8> {
        CryptoProvider::identity_key(&self.p)
    }

    fn ident(&self) -> [u8; 33] {
        let mut i = [0x05; 33];
        i[1..].copy_from_slice(&self.identity());
        i
    }

    fn sign(&self, challenge: &[u8]) -> Vec<u8> {
        self.p
            .sign_challenge(challenge, &mut rand::rngs::OsRng.unwrap_err())
    }
}

async fn party(handle: &str) -> (DefaultProvider, Vec<u8>) {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut p = DefaultProvider::generate(handle, 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
        .await
        .unwrap();
    (p, bundle)
}

/// The list of `user` naming `phone` and `computer`, under account key `acc`.
fn list(user: &str, version: u64, acc: u8, phone: &Dev, computer: Option<&Dev>) -> SignedList {
    let device = |dev: &Dev, role| Device {
        ident: dev.ident(),
        role,
    };
    let mut devices = vec![device(phone, Role::Phone)];
    devices.extend(computer.map(|c| device(c, Role::Computer)));
    let body = ListBody {
        deployment: DEPLOYMENT,
        account: [acc; 16],
        user: user.into(),
        version,
        issued: now() / 60 + version,
        account_key: key(acc).public(),
        recovery: key(acc + 100).public(),
        devices,
    };
    let sig = key(acc).sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

/// A server that runs, and what a test reaches into it by.
struct Running {
    relay: SocketAddr,
    directory_at: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
    directory: Arc<Mutex<Directory>>,
    store: Arc<AccountStore>,
    deletions: Arc<Deletions>,
    push: Arc<PushWaker>,
    apple: Arc<Recording>,
    stop: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn start(config: &Config, clock: &Arc<AtomicU64>, allowed: bool) -> Running {
    let server = Server::bind(config).await.unwrap();
    let apple = Arc::new(Recording::new(Platform::Apple, None));
    let sink: Arc<dyn PushSink> = apple.clone();
    server.push().set_sink(Platform::Apple, Some(sink));
    let read = || {
        let clock = clock.clone();
        Arc::new(move || clock.load(Ordering::SeqCst))
    };
    server.push().set_clock(read());
    server.deletions().set_clock(read());
    if allowed {
        server.deletions().allow();
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    Running {
        relay: server.relay_addr().unwrap(),
        directory_at: server.directory_addr().unwrap(),
        accounts: server.accounts_addr().unwrap(),
        provisioning: server.provisioning_addr().unwrap(),
        directory: server.directory_for_test(),
        store: server.accounts_for_test(),
        deletions: server.deletions().clone(),
        push: server.push().clone(),
        apple,
        stop,
        serving: tokio::spawn(server.serve_until(async move {
            let _ = stopped.await;
        })),
    }
}

/// Alice with a phone and a computer, Bob and Carol with a phone, all three
/// with a list; Tom with one device and no list.
struct World {
    on: Running,
    config: Config,
    clock: Arc<AtomicU64>,
    api_key: String,
    acme: TenantId,
    alice: Dev,
    computer: Dev,
    bob: Dev,
    carol: Dev,
    tom: Dev,
    data_dir: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

impl World {
    async fn new(database_url: Option<String>) -> World {
        let data_dir =
            std::env::temp_dir().join(format!("tacenta-deletion-{}", rand::random::<u64>()));
        let config = Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            data_dir: Some(data_dir.clone()),
            database_url,
            open_tenant_signup: true,
            ..Config::default()
        };
        // Midday, so that a round is one that may wake phones.
        let clock = Arc::new(AtomicU64::new(now() / DAY * DAY + 13 * HOUR));
        let on = start(&config, &clock, true).await;
        let mut acc = AccountConnection::connect(on.accounts).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = acc
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for user in ["alice", "bob", "carol", "tom"] {
            acc.sign_up_user(&api_key, user, PASSWORD).await.unwrap();
        }
        let acme = on.store.tenant_by_username("acme").await.unwrap().unwrap();
        let alice = bind(&on, &api_key, "alice").await;
        let computer = bind(&on, &api_key, "alice").await;
        let bob = bind(&on, &api_key, "bob").await;
        let carol = bind(&on, &api_key, "carol").await;
        let tom = bind(&on, &api_key, "tom").await;
        let world = World {
            on,
            config,
            clock,
            api_key,
            acme,
            alice,
            computer,
            bob,
            carol,
            tom,
            data_dir,
        };
        let publish = async |dev: &Dev, l: SignedList| world.publish(dev, Publish::List(l)).await;
        let lists = [
            (
                &world.alice,
                list(ALICE, 1, 10, &world.alice, Some(&world.computer)),
            ),
            (&world.bob, list(BOB, 1, 20, &world.bob, None)),
            (&world.carol, list(CAROL, 1, 30, &world.carol, None)),
        ];
        for (dev, l) in lists {
            assert_eq!(publish(dev, l).await, DirResponse::ListStored);
        }
        world
    }

    async fn publish(&self, by: &Dev, what: Publish) -> DirResponse {
        DirConnection::connect(self.on.directory_at)
            .await
            .unwrap()
            .publish_list(&by.addr, what.encode().unwrap(), |ch| by.sign(ch))
            .await
            .unwrap()
    }

    /// End the server as a kill does, with nothing saved on the way out, and
    /// start it again. `meanwhile` runs between the two.
    async fn crash_and_start(&mut self, meanwhile: impl FnOnce()) {
        self.on.serving.abort();
        let _ = (&mut self.on.serving).await;
        meanwhile();
        self.on = start(&self.config, &self.clock, true).await;
    }

    /// End the server in good order, saving everything.
    async fn stop(&mut self) {
        let (none, _) = tokio::sync::oneshot::channel();
        let stop = std::mem::replace(&mut self.on.stop, none);
        stop.send(()).unwrap();
        (&mut self.on.serving).await.unwrap().unwrap();
    }

    fn pass(&self, seconds: u64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn today(&self) -> u64 {
        self.clock.load(Ordering::SeqCst) / DAY
    }

    /// A request on the web page, as the gateway makes it.
    async fn web_request(&self, user: &str) -> u64 {
        self.on
            .store
            .request_deletion("acme", user, PASSWORD, self.today())
            .await
            .unwrap()
            .due
    }

    async fn state(&self, user: &str) -> tacenta_accounts::DeletionState {
        let store = &self.on.store;
        store.deletion_state(&self.acme, user).await.unwrap()
    }

    /// Whether `user` can sign in: the account is there.
    async fn exists(&self, user: &str) -> bool {
        let mut acc = AccountConnection::connect(self.on.accounts).await.unwrap();
        let answer = acc.sign_in(&self.api_key, user, PASSWORD).await.unwrap();
        match answer {
            AccountResponse::SignedIn { .. } => true,
            AccountResponse::SignInRefused => false,
            other => panic!("{user}: {other:?}"),
        }
    }

    async fn delete(&self, ask: &Ask<'_>) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(self.on.provisioning)
            .await
            .unwrap();
        ask.send(&mut prov).await.unwrap()
    }

    async fn is_deleted(&self, user: &str, dev: &Dev) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(self.on.provisioning)
            .await
            .unwrap();
        let sig = dev.sign(prov.challenge());
        prov.is_deleted(user, dev.addr.device, dev.identity(), sig)
            .await
            .unwrap()
    }

    async fn opened(&self, user: &str, dev: &Dev) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(self.on.provisioning)
            .await
            .unwrap();
        let sig = dev.sign(prov.challenge());
        prov.opened(user, dev.addr.device, dev.identity(), sig)
            .await
            .unwrap()
    }

    async fn notice_shown(&self, user: &str, dev: &Dev) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(self.on.provisioning)
            .await
            .unwrap();
        let sig = dev.sign(prov.challenge());
        prov.notice_shown(user, dev.addr.device, dev.identity(), sig)
            .await
            .unwrap()
    }

    async fn deletion_state(&self, user: &str, dev: &Dev) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(self.on.provisioning)
            .await
            .unwrap();
        let sig = dev.sign(prov.challenge());
        prov.deletion_state(user, dev.addr.device, dev.identity(), sig)
            .await
            .unwrap()
    }

    async fn connect(&self, dev: &Dev) -> std::io::Result<Connection> {
        Connection::connect_as(self.on.relay, &dev.addr, |ch| dev.sign(ch)).await
    }

    /// Give a phone a push token, over its own connection, and disconnect.
    async fn set_push(&self, dev: &Dev, n: u8) {
        let push = Some(PushToken {
            platform: Platform::Apple,
            token: format!("{n:02x}").repeat(32),
        });
        let mut conn = self.connect(dev).await.unwrap();
        let answer = conn
            .request(&encode_request(&Request::SetPush { push }))
            .await
            .unwrap();
        assert_eq!(
            decode_response(&answer),
            Some(Response::PushSet { accepted: true })
        );
        conn.close().await;
        self.disconnected(dev).await;
    }

    /// Wait until the server has seen that `dev` is gone: only then is a wake
    /// a push.
    async fn disconnected(&self, dev: &Dev) {
        let deletions = &self.on.deletions;
        eventually("the connection ends", async || {
            !deletions.is_connected_for_test(&dev.addr)
        })
        .await;
    }

    /// How many wakes went out, once those on their way have.
    async fn wakes(&self) -> usize {
        tokio::time::sleep(Duration::from_millis(200)).await;
        self.on.apple.sent().len()
    }

    /// The account and all it had are gone; the name is taken for good.
    async fn assert_gone(&self, user: &str, devices: &[&Dev]) {
        let handle = format!("acme/{user}");
        assert!(!self.exists(user).await, "{user} signs in");
        let mut acc = AccountConnection::connect(self.on.accounts).await.unwrap();
        assert_eq!(
            acc.sign_up_user(&self.api_key, user, PASSWORD)
                .await
                .unwrap(),
            AccountResponse::SignupRefused {
                reason: SignupReason::UsernameTaken
            },
            "{user}'s name is free"
        );
        {
            let directory = self.on.directory.lock().unwrap();
            assert!(directory.devices_of(&handle).is_empty());
            assert!(directory.list(&handle).is_none());
            assert!(directory.is_retired(&handle));
        }
        for dev in devices {
            assert!(!self.on.push.holds(&dev.addr));
            assert!(self.connect(dev).await.is_err(), "the relay lets it in");
            assert_eq!(
                self.is_deleted(&handle, dev).await,
                ProvisionOutcome::Deleted
            );
        }
        let stranger = self.is_deleted(&handle, &self.tom).await;
        assert_eq!(stranger, REFUSED);
    }
}

/// Sign `user` in and bind a new device for it.
async fn bind(on: &Running, api_key: &str, user: &str) -> Dev {
    let mut acc = AccountConnection::connect(on.accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(api_key, user, PASSWORD).await.unwrap()
    else {
        panic!("expected a session token");
    };
    let handle = format!("acme/{user}");
    let (p, bundle) = party(&handle).await;
    let mut dev = Dev {
        addr: DeviceAddr::new(handle, 0),
        p,
    };
    let mut prov = ProvisionConnection::connect(on.provisioning).await.unwrap();
    let outcome = prov
        .provision(&token, 0, dev.identity(), bundle, |ch| dev.sign(ch))
        .await
        .unwrap();
    let ProvisionOutcome::Assigned { device, .. } = outcome else {
        panic!("expected a device number, got {outcome:?}");
    };
    dev.addr.device = device;
    dev
}

async fn eventually(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if holds().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}: it did not happen");
}

/// What proves a deletion in a test.
#[derive(Clone)]
enum By<'a> {
    /// The key `n` signs under a label, sent as the account key's word.
    Account(u8, Label),
    /// The same, sent as the recovery key's.
    Recovery(u8, Label),
    Password(&'a str),
}

/// One request to delete an account, and what is signed for it.
#[derive(Clone)]
struct Ask<'a> {
    user: &'a str,
    device: u32,
    dev: &'a Dev,
    /// Proves possession instead of `dev` (normally `dev`).
    prover: &'a Dev,
    by: By<'a>,
    /// The account id, user and challenge that are signed (normally the
    /// account's own and the connection's).
    account: u8,
    signed_user: &'a str,
    signed_challenge: Option<&'a [u8]>,
}

impl<'a> Ask<'a> {
    fn new(user: &'a str, dev: &'a Dev, acc: u8, by: By<'a>) -> Ask<'a> {
        Ask {
            user,
            device: dev.addr.device,
            dev,
            prover: dev,
            by,
            account: acc,
            signed_user: user,
            signed_challenge: None,
        }
    }

    async fn send(&self, prov: &mut ProvisionConnection) -> std::io::Result<ProvisionOutcome> {
        let challenge = prov.challenge().to_vec();
        let message = delete_message(
            &DEPLOYMENT,
            &[self.account; 16],
            self.signed_user,
            self.signed_challenge.unwrap_or(&challenge),
        )
        .unwrap();
        let signed = |k: u8, label| key(k).sign(label, &message).unwrap().to_vec();
        let proof = match self.by {
            By::Account(k, label) => DeletionProof::AccountKey(signed(k, label)),
            By::Recovery(k, label) => DeletionProof::Recovery(signed(k, label)),
            By::Password(password) => DeletionProof::Password(password.to_owned()),
        };
        prov.delete_account(
            self.user,
            self.device,
            self.dev.identity(),
            self.prover.sign(&challenge),
            proof,
        )
        .await
    }
}

fn send_to(to: &DeviceAddr) -> Vec<u8> {
    encode_request(&Request::Send {
        to: to.clone(),
        envelope: Envelope {
            kind: Kind::Dm,
            payload: b"hello".to_vec(),
        },
    })
}

async fn send(conn: &mut Connection, to: &Dev) -> Option<Response> {
    decode_response(&conn.request(&send_to(&to.addr)).await.unwrap())
}

/// The account key, the recovery key and the password each delete, with
/// everything the account had, on every service and on the disk.
async fn each_proof_deletes_the_account(mut w: World) {
    for dev in [&w.alice, &w.bob, &w.carol] {
        w.set_push(dev, dev.addr.user.len() as u8).await;
        // A message that waits for it.
        let mut tom = w.connect(&w.tom).await.unwrap();
        assert_eq!(send(&mut tom, dev).await, Some(Response::Ok));
    }
    for (ask, devices) in [
        (
            Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete)),
            &[&w.alice, &w.computer][..],
        ),
        (
            Ask::new(BOB, &w.bob, 20, By::Recovery(120, Label::Delete)),
            &[&w.bob],
        ),
        (
            Ask::new(CAROL, &w.carol, 30, By::Password(PASSWORD)),
            &[&w.carol],
        ),
    ] {
        assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
        let user = ask.user.strip_prefix("acme/").unwrap();
        w.assert_gone(user, devices).await;
        // Asked again, there is no such account.
        assert_eq!(w.delete(&ask).await, REFUSED);
    }
    assert!(w.exists("tom").await);
    assert_eq!(w.is_deleted(TOM, &w.tom).await, REFUSED);

    // Only the accounts file still holds the names, as retired ones.
    w.stop().await;
    for file in std::fs::read_dir(&w.data_dir).unwrap() {
        let path = file.unwrap().path();
        if path.ends_with("accounts.snapshot") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        for name in [ALICE, BOB, CAROL] {
            let held = bytes.windows(name.len()).any(|w| w == name.as_bytes());
            assert!(!held, "{} holds {name}", path.display());
        }
    }
}

/// Whatever is wrong, the answer is the one an unknown name gets, and nothing
/// is deleted. Wrong passwords share sign-in's throttle.
async fn every_refusal_is_the_same_and_deletes_nothing(w: World) {
    let good = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    let old_challenge = [7; 32];
    let refused = [
        (
            "another account key",
            Ask {
                by: By::Account(11, Label::Delete),
                ..good.clone()
            },
        ),
        (
            "the recovery key as the account key",
            Ask {
                by: By::Account(110, Label::Delete),
                ..good.clone()
            },
        ),
        (
            "the account key as the recovery key",
            Ask {
                by: By::Recovery(10, Label::Delete),
                ..good.clone()
            },
        ),
        (
            "signed as a list",
            Ask {
                by: By::Account(10, Label::List),
                ..good.clone()
            },
        ),
        (
            "signed as a password",
            Ask {
                by: By::Account(10, Label::Password),
                ..good.clone()
            },
        ),
        (
            "signed as the words are, to be shown",
            Ask {
                by: By::Account(10, Label::ShowWords),
                ..good.clone()
            },
        ),
        (
            "the recovery key's word for a new phone",
            Ask {
                by: By::Recovery(110, Label::Provision),
                ..good.clone()
            },
        ),
        (
            "signed for another user",
            Ask {
                signed_user: BOB,
                ..good.clone()
            },
        ),
        (
            "signed for another account",
            Ask {
                account: 11,
                ..good.clone()
            },
        ),
        (
            "signed over another challenge",
            Ask {
                signed_challenge: Some(&old_challenge),
                ..good.clone()
            },
        ),
        (
            "by the computer",
            Ask {
                device: w.computer.addr.device,
                dev: &w.computer,
                prover: &w.computer,
                ..good.clone()
            },
        ),
        (
            "by the computer, as the phone",
            Ask {
                prover: &w.computer,
                ..good.clone()
            },
        ),
        (
            "by the phone, under another number",
            Ask {
                device: w.computer.addr.device,
                ..good.clone()
            },
        ),
        (
            "by another account's phone",
            Ask {
                device: w.bob.addr.device,
                dev: &w.bob,
                prover: &w.bob,
                ..good.clone()
            },
        ),
        (
            "with no list, and the right password",
            Ask::new(TOM, &w.tom, 40, By::Password(PASSWORD)),
        ),
        (
            "a name nobody has",
            Ask::new("acme/nobody", &w.alice, 10, By::Password(PASSWORD)),
        ),
        (
            "a name that is no handle",
            Ask::new("alice", &w.alice, 10, By::Password(PASSWORD)),
        ),
        (
            "a wrong password",
            Ask {
                by: By::Password("wrong horse"),
                ..good.clone()
            },
        ),
        (
            "the right password, by the computer",
            Ask {
                device: w.computer.addr.device,
                dev: &w.computer,
                prover: &w.computer,
                by: By::Password(PASSWORD),
                ..good.clone()
            },
        ),
    ];
    for (what, ask) in &refused {
        assert_eq!(w.delete(ask).await, REFUSED, "{what}");
    }
    for user in ["alice", "bob", "tom"] {
        assert!(w.exists(user).await, "{user}");
    }
    assert!(w.on.store.retired().await.unwrap().is_empty());
    assert_eq!(w.is_deleted(ALICE, &w.alice).await, REFUSED);

    // The throttle is the one sign-in uses.
    let guess = Ask {
        by: By::Password("wrong horse"),
        ..good.clone()
    };
    for _ in 0..5 {
        assert_eq!(w.delete(&guess).await, REFUSED);
    }
    let right = Ask {
        by: By::Password(PASSWORD),
        ..good.clone()
    };
    assert_eq!(w.delete(&right).await, ProvisionOutcome::RateLimited);
    let mut acc = AccountConnection::connect(w.on.accounts).await.unwrap();
    let sign_in = acc.sign_in(&w.api_key, "alice", PASSWORD).await.unwrap();
    assert_eq!(sign_in, AccountResponse::RateLimited);
    // A signature is no guess.
    assert_eq!(w.delete(&good).await, ProvisionOutcome::Deleted);
}

/// A signature made to delete does nothing else: it sets no password and
/// binds no phone.
async fn a_signature_to_delete_does_nothing_else(w: World) {
    let mut prov = ProvisionConnection::connect(w.on.provisioning)
        .await
        .unwrap();
    let ch = prov.challenge().to_vec();
    let m = password_message(&DEPLOYMENT, &[20; 16], BOB, &ch, "a new good horse").unwrap();
    let signed = |k: u8, m: &[u8]| key(k).sign(Label::Delete, m).unwrap().to_vec();
    let outcome = prov
        .set_password(
            &w.api_key,
            "bob",
            w.bob.addr.device,
            w.bob.identity(),
            "a new good horse",
            Some(PASSWORD),
            w.bob.sign(&ch),
            signed(20, &m),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome, REFUSED);

    let (p, bundle) = party(BOB).await;
    let new = Dev {
        addr: DeviceAddr::new(BOB, 0),
        p,
    };
    let outcome = prov
        .provision_by_recovery(
            &w.api_key,
            "bob",
            new.identity(),
            bundle,
            |ch| new.sign(ch),
            |ch| {
                let m = provision_message(&key(120).public(), ch, &new.ident()).unwrap();
                signed(120, &m)
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome, REFUSED);
    assert!(w.exists("bob").await);
}

/// Off, as a release that deletes nothing yet: a deletion is refused as for
/// an unknown name and spends no try at the password, and a request that is
/// due waits. Opening the app and the rest work.
async fn switched_off_nobody_is_deleted_and_the_rest_works(mut w: World) {
    w.stop().await;
    w.on = start(&w.config, &w.clock, false).await;
    for by in [
        By::Account(10, Label::Delete),
        By::Password(PASSWORD),
        By::Password("wrong horse"),
        By::Password("wrong horse"),
        By::Password("wrong horse"),
        By::Password("wrong horse"),
        By::Password("wrong horse"),
    ] {
        let ask = Ask::new(ALICE, &w.alice, 10, by);
        assert_eq!(w.delete(&ask).await, REFUSED);
    }
    assert!(w.exists("alice").await, "no try was spent");

    w.web_request("alice").await;
    w.web_request("bob").await;
    let notice = w.opened(ALICE, &w.alice).await;
    assert_eq!(notice, ProvisionOutcome::AccountNotice { stopped: true });
    w.pass(40 * DAY);
    w.on.deletions.round().await;
    assert!(w.exists("bob").await);
    // A name retired by a server that deletes stays gone here too.
    w.on.store.delete_user(&w.acme, "bob", &[]).await.unwrap();
    w.on.deletions.round().await;
    w.assert_gone("bob", &[&w.bob]).await;

    w.on.deletions.allow();
    let ask = Ask::new(ALICE, &w.alice, 10, By::Password(PASSWORD));
    assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
}

/// The phone that got no answer asks whether the account is gone. A database
/// that deleted it without saying so is caught up with by the round.
async fn a_lost_answer_is_asked_for_again(w: World) {
    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    let mut prov = ProvisionConnection::connect(w.on.provisioning)
        .await
        .unwrap();
    // Dropped as soon as the request is on its way.
    let _ = tokio::time::timeout(Duration::from_millis(1), ask.send(&mut prov)).await;
    drop(prov);
    let deleted = async || w.is_deleted(ALICE, &w.alice).await == ProvisionOutcome::Deleted;
    if tokio::time::timeout(Duration::from_secs(1), eventually("deleted", deleted))
        .await
        .is_err()
    {
        // The request itself was lost: the phone was told no, and asks again.
        assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
    }
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;

    // Bob's: the store deleted him, with the hashes, and only it knows.
    let hash = tacenta_server::deletion::device_hash(&w.bob.identity());
    let store = &w.on.store;
    assert!(store.delete_user(&w.acme, "bob", &[hash]).await.unwrap());
    let ask = Ask::new(BOB, &w.bob, 20, By::Account(20, Label::Delete));
    assert_eq!(
        w.is_deleted(BOB, &w.bob).await,
        ProvisionOutcome::Deleted,
        "said at once"
    );
    w.on.deletions.round().await;
    w.assert_gone("bob", &[&w.bob]).await;
    assert_eq!(w.delete(&ask).await, REFUSED);
}

/// The same request twice, at the same moment: both are told it is done.
async fn two_requests_at_once_are_both_told(w: World) {
    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    let (a, b) = tokio::join!(w.delete(&ask), w.delete(&ask));
    for outcome in [&a, &b] {
        assert!(
            // The second may come when there is nothing left to ask about.
            matches!(
                outcome,
                ProvisionOutcome::Deleted | ProvisionOutcome::BadSession
            ),
            "{outcome:?}"
        );
    }
    assert!([a, b].contains(&ProvisionOutcome::Deleted));
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;
}

/// A friend's message afterwards is refused as for a name nobody has, also on
/// a connection from before. One the deleted person sent stays with them.
async fn a_friend_is_refused_afterwards(w: World) {
    let mut tom = w.connect(&w.tom).await.unwrap();
    assert_eq!(send(&mut tom, &w.alice).await, Some(Response::Ok));
    let mut alice = w.connect(&w.alice).await.unwrap();
    assert_eq!(send(&mut alice, &w.tom).await, Some(Response::Ok));

    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
    for dev in [&w.alice, &w.computer] {
        assert_eq!(send(&mut tom, dev).await, Some(Response::UnknownRecipient));
    }
    let poll = encode_request(&Request::Poll {
        device: w.tom.addr.clone(),
    });
    let answer = decode_response(&tom.request(&poll).await.unwrap());
    let Some(Response::Delivered { messages, .. }) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].from, w.alice.addr);
}

/// A connection that was open when the account went ends at once, and one
/// that has said nothing since cannot be used.
async fn an_open_connection_ends_with_the_account(w: World) {
    let mut alice = w.connect(&w.alice).await.unwrap();
    let mut computer = w.connect(&w.computer).await.unwrap();
    let mut bob = w.connect(&w.bob).await.unwrap();
    let mut dir = DirConnection::connect(w.on.directory_at).await.unwrap();
    let mut prov = ProvisionConnection::connect(w.on.provisioning)
        .await
        .unwrap();
    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);

    for conn in [&mut alice, &mut computer] {
        let told = tokio::time::timeout(Duration::from_secs(5), conn.next_notification()).await;
        assert_eq!(told.expect("it ends by itself"), None);
        assert!(conn.request(&send_to(&w.tom.addr)).await.is_err());
    }
    assert_eq!(send(&mut bob, &w.tom).await, Some(Response::Ok));

    // The other services ask for the binding each time.
    let l = Publish::List(list(ALICE, 2, 10, &w.alice, None));
    let publish = dir.publish_list(&w.alice.addr, l.encode().unwrap(), |ch| w.alice.sign(ch));
    assert_eq!(publish.await.unwrap(), DirResponse::Unregistered);
    let (_, bundle) = party(ALICE).await;
    let back = prov.provision_phone(
        ALICE,
        w.alice.addr.device,
        w.alice.identity(),
        bundle,
        |ch| w.alice.sign(ch),
    );
    assert_eq!(back.await.unwrap(), REFUSED);
}

/// A session from before the deletion binds nothing under the name.
async fn a_deleted_name_cannot_be_bound_again(w: World) {
    let mut acc = AccountConnection::connect(w.on.accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(&w.api_key, "alice", PASSWORD).await.unwrap()
    else {
        panic!("expected a session token");
    };
    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
    let (p, bundle) = party(ALICE).await;
    let new = Dev {
        addr: DeviceAddr::new(ALICE, 0),
        p,
    };
    let mut prov = ProvisionConnection::connect(w.on.provisioning)
        .await
        .unwrap();
    let outcome = prov
        .provision(&token, 0, new.identity(), bundle, |ch| new.sign(ch))
        .await
        .unwrap();
    assert_eq!(outcome, REFUSED);
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;
}

/// Killed after the answer, with the older snapshot and the journal on the
/// disk: the next start finds the account gone, before it listens.
async fn a_crash_after_the_answer_brings_nothing_back(mut w: World) {
    let mut tom = w.connect(&w.tom).await.unwrap();
    assert_eq!(send(&mut tom, &w.alice).await, Some(Response::Ok));
    let ask = Ask::new(ALICE, &w.alice, 10, By::Account(10, Label::Delete));
    assert_eq!(w.delete(&ask).await, ProvisionOutcome::Deleted);
    let journal = files_holding(&w.data_dir, ALICE);
    assert!(
        journal.iter().any(|f| f.starts_with("journal")),
        "{journal:?}"
    );

    w.crash_and_start(|| {}).await;
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;
    assert!(w.exists("bob").await);
}

/// The names of the files in `dir` that hold `name`.
fn files_holding(dir: &std::path::Path, name: &str) -> Vec<String> {
    let files = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
    files
        .filter(|path| {
            let bytes = std::fs::read(path).unwrap();
            bytes.windows(name.len()).any(|w| w == name.as_bytes())
        })
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect()
}

/// Killed between the store's deletion and the rest, with no key hash stored:
/// the start removes the rest and keeps the hashes it finds, so the devices
/// are still told.
async fn a_crash_between_the_two_steps_is_finished_at_the_start(mut w: World) {
    // The store alone, as a kill straight after it leaves things: for the
    // accounts in memory, their file too.
    let store = w.on.store.clone();
    assert!(store.delete_user(&w.acme, "alice", &[]).await.unwrap());
    let accounts = w.data_dir.join("accounts.snapshot");
    let snapshot = store.snapshot();
    w.crash_and_start(|| {
        if let Some(bytes) = snapshot {
            std::fs::write(accounts, bytes).unwrap();
        }
    })
    .await;
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;
    let (handle, hashes) = w.on.store.retired().await.unwrap().remove(0);
    assert_eq!((handle.as_str(), hashes.len()), (ALICE, 2));
    assert!(w.exists("bob").await);
}

/// A web request on its day deletes the account of a person who has not
/// opened the app, and not a day before.
async fn a_request_deletes_on_its_day(w: World) {
    let due = w.web_request("alice").await;
    assert_eq!(due, w.today() + 31);
    w.pass(30 * DAY);
    w.on.deletions.round().await;
    assert!(w.exists("alice").await, "a day early");
    assert_eq!(
        w.deletion_state(ALICE, &w.alice).await,
        ProvisionOutcome::DeletionState(DeletionState::Waiting { due }),
        "and asking is not opening"
    );
    w.pass(DAY);
    w.on.deletions.round().await;
    w.assert_gone("alice", &[&w.alice, &w.computer]).await;
    for user in ["bob", "carol", "tom"] {
        assert!(w.exists(user).await, "{user}");
    }
}

/// Nobody is deleted in the first day after a start: phones that could not
/// connect while the server was away have that long.
async fn nobody_is_deleted_in_the_first_day(mut w: World) {
    w.web_request("bob").await;
    // Due for long, and the server has just started: its clock is `now`,
    // which its start is measured by.
    w.clock.store(now(), Ordering::SeqCst);
    w.on.store.postpone_all_deletions(0).await.unwrap();
    w.stop().await;
    w.on = start(&w.config, &w.clock, true).await;
    w.pass(23 * HOUR);
    w.on.deletions.round().await;
    assert!(w.exists("bob").await);
    w.pass(2 * HOUR);
    w.on.deletions.round().await;
    assert!(!w.exists("bob").await);
}

/// A person who opens the app stops the request, and the app is told until it
/// has shown the notice.
async fn opening_the_app_stops_a_request(w: World) {
    let notice = |stopped| ProvisionOutcome::AccountNotice { stopped };
    assert_eq!(w.opened(ALICE, &w.alice).await, notice(false));
    w.web_request("alice").await;
    assert_eq!(w.opened(ALICE, &w.alice).await, notice(true));
    assert_eq!(w.opened(ALICE, &w.alice).await, notice(true), "until shown");
    assert_eq!(
        w.deletion_state(ALICE, &w.alice).await,
        ProvisionOutcome::DeletionState(DeletionState::Stopped)
    );
    w.pass(40 * DAY);
    w.on.deletions.round().await;
    assert!(w.exists("alice").await);

    let shown = w.notice_shown(ALICE, &w.alice).await;
    assert_eq!(shown, ProvisionOutcome::NoticeShown);
    assert_eq!(w.opened(ALICE, &w.alice).await, notice(false));
    assert_eq!(
        w.deletion_state(ALICE, &w.alice).await,
        ProvisionOutcome::DeletionState(DeletionState::None)
    );

    // Only the phone the list names is answered, and only it stops anything.
    w.web_request("alice").await;
    w.web_request("tom").await;
    for (user, dev) in [
        (ALICE, &w.computer),
        (ALICE, &w.bob),
        (TOM, &w.tom),
        ("acme/nobody", &w.alice),
    ] {
        assert_eq!(w.opened(user, dev).await, REFUSED, "{user}");
        assert_eq!(w.notice_shown(user, dev).await, REFUSED, "{user}");
        assert_eq!(w.deletion_state(user, dev).await, REFUSED, "{user}");
    }
    for user in ["alice", "tom"] {
        let state = w.state(user).await;
        assert!(
            matches!(state, tacenta_accounts::DeletionState::Waiting { .. }),
            "{user}: {state:?}"
        );
    }
}

/// That the app was opened is on the disk before the answer.
async fn an_opening_outlives_a_crash(mut w: World) {
    w.web_request("alice").await;
    w.opened(ALICE, &w.alice).await;
    w.crash_and_start(|| {}).await;
    assert_eq!(
        w.deletion_state(ALICE, &w.alice).await,
        ProvisionOutcome::DeletionState(DeletionState::Stopped)
    );
}

/// For an app that never says that it was opened, its phone connecting stops
/// the request; for one that does, or a computer, it does not. An account
/// with no list is stopped by any of its devices.
async fn a_connection_stops_a_request_for_an_older_app(w: World) {
    use tacenta_accounts::DeletionState::Stopped;
    let waits = async |user: &str| {
        let state = w.state(user).await;
        matches!(state, tacenta_accounts::DeletionState::Waiting { .. })
    };
    w.opened(CAROL, &w.carol).await;
    for user in ["alice", "bob", "carol", "tom"] {
        w.web_request(user).await;
    }
    let _computer = w.connect(&w.computer).await.unwrap();
    let _carol = w.connect(&w.carol).await.unwrap();
    let _bob = w.connect(&w.bob).await.unwrap();
    let _tom = w.connect(&w.tom).await.unwrap();
    for user in ["bob", "tom"] {
        eventually(user, async || w.state(user).await == Stopped).await;
    }
    // Both connected before the two that stopped theirs.
    assert!(waits("alice").await, "by a computer");
    assert!(
        waits("carol").await,
        "by an app that says when it is opened"
    );
    w.on.deletions.round().await;
    assert!(waits("alice").await && waits("carol").await);
}

/// A phone that was connected when the request was made stops it in the next
/// round, however late that is.
async fn a_phone_connected_before_the_request_stops_it(w: World) {
    let _bob = w.connect(&w.bob).await.unwrap();
    // Let its connecting be looked at first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.web_request("bob").await;
    w.pass(40 * DAY);
    w.on.deletions.round().await;
    assert_eq!(
        w.state("bob").await,
        tacenta_accounts::DeletionState::Stopped
    );
    assert!(w.exists("bob").await);
}

/// The account's app said when it was opened, and moves to a phone whose app
/// has not: by its list, or bound by the recovery key. The new phone's
/// connection counts again.
async fn a_new_phone_starts_that_over(w: World) {
    let says_opened = async |user: &str| {
        let pending = w.on.store.pending_deletions().await.unwrap();
        pending
            .iter()
            .find(|p| p.username == user)
            .unwrap()
            .says_opened
    };
    for (user, dev) in [(BOB, &w.bob), (CAROL, &w.carol)] {
        w.opened(user, dev).await;
        w.web_request(user.strip_prefix("acme/").unwrap()).await;
    }
    // A new list with the same phone changes nothing.
    let again = Publish::List(list(BOB, 2, 20, &w.bob, None));
    assert_eq!(w.publish(&w.bob, again).await, DirResponse::ListStored);
    w.on.deletions.round().await;
    assert!(says_opened("bob").await && says_opened("carol").await);

    // Bob's list names another phone, under a new account key.
    let new = bind(&w.on, &w.api_key, "bob").await;
    let mut next = list(BOB, 3, 21, &new, None);
    next.body.account = [20; 16];
    next.body.recovery = key(120).public();
    next.sig = key(21)
        .sign(Label::List, &next.body.encode().unwrap())
        .unwrap();
    let body = HandoverBody {
        deployment: DEPLOYMENT,
        account: [20; 16],
        user: BOB.into(),
        old_key: key(20).public(),
        new_key: key(21).public(),
        new_list: next.body.digest().unwrap(),
    };
    let enc = body.encode().unwrap();
    let handover = Handover {
        acc_sig: key(20).sign(Label::Handover, &enc).unwrap(),
        rec_sig: key(120).sign(Label::Handover, &enc).unwrap(),
        body,
    };
    let moved = w.publish(&new, Publish::Handover(next, handover)).await;
    assert_eq!(moved, DirResponse::ListStored);
    eventually("bob moved", async || !says_opened("bob").await).await;

    // Carol's recovery key binds one.
    let (p, bundle) = party(CAROL).await;
    let new = Dev {
        addr: DeviceAddr::new(CAROL, 0),
        p,
    };
    let mut prov = ProvisionConnection::connect(w.on.provisioning)
        .await
        .unwrap();
    let outcome = prov
        .provision_by_recovery(
            &w.api_key,
            "carol",
            new.identity(),
            bundle,
            |ch| new.sign(ch),
            |ch| {
                let m = provision_message(&key(130).public(), ch, &new.ident()).unwrap();
                key(130).sign(Label::Provision, &m).unwrap().to_vec()
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, ProvisionOutcome::Assigned { .. }),
        "{outcome:?}"
    );
    eventually("carol moved", async || !says_opened("carol").await).await;
}

/// Once a day the phone of a waiting request is woken, with the wake a
/// message sends and under its rule, if its app says when it is opened.
async fn a_waiting_requests_phone_is_woken_once_a_day(w: World) {
    for (dev, n) in [(&w.alice, 1), (&w.bob, 2), (&w.carol, 3)] {
        w.set_push(dev, n).await;
    }
    // Carol's is woken: she says so, and has a request. Bob's app does not
    // say so, and Alice has no request.
    w.opened(ALICE, &w.alice).await;
    w.opened(CAROL, &w.carol).await;
    w.web_request("carol").await;
    w.web_request("bob").await;
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 1);
    let sent = w.on.apple.sent();
    assert!(sent[0].url.ends_with(&"03".repeat(32)), "{}", sent[0].url);

    w.pass(HOUR);
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 1, "once a day");
    // The night after, not yet; from midday, again.
    w.pass(12 * HOUR);
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 1, "in the night");
    // A message has just woken it: no second wake until it connects.
    w.pass(12 * HOUR);
    let mut tom = w.connect(&w.tom).await.unwrap();
    assert_eq!(send(&mut tom, &w.carol).await, Some(Response::Ok));
    assert_eq!(w.wakes().await, 2);
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 2, "one wake at a time");
    w.pass(DAY);
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 3);
    // Opened: nothing more to say.
    w.opened(CAROL, &w.carol).await;
    w.pass(DAY);
    w.on.deletions.round().await;
    assert_eq!(w.wakes().await, 3);
}

macro_rules! on_both_stores {
    ($($scenario:ident,)*) => {
        mod memory {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $scenario() {
                    super::$scenario(super::World::new(None).await).await;
                }
            )*
        }

        #[cfg(feature = "postgres")]
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $scenario() {
                    let _serial = super::SERIAL.lock().await;
                    let Some(url) = super::empty_database().await else { return };
                    super::$scenario(super::World::new(Some(url)).await).await;
                }
            )*
        }
    };
}

on_both_stores! {
    each_proof_deletes_the_account,
    every_refusal_is_the_same_and_deletes_nothing,
    a_signature_to_delete_does_nothing_else,
    switched_off_nobody_is_deleted_and_the_rest_works,
    a_lost_answer_is_asked_for_again,
    two_requests_at_once_are_both_told,
    a_friend_is_refused_afterwards,
    an_open_connection_ends_with_the_account,
    a_deleted_name_cannot_be_bound_again,
    a_crash_after_the_answer_brings_nothing_back,
    a_crash_between_the_two_steps_is_finished_at_the_start,
    a_request_deletes_on_its_day,
    nobody_is_deleted_in_the_first_day,
    opening_the_app_stops_a_request,
    an_opening_outlives_a_crash,
    a_connection_stops_a_request_for_an_older_app,
    a_phone_connected_before_the_request_stops_it,
    a_new_phone_starts_that_over,
    a_waiting_requests_phone_is_woken_once_a_day,
}

/// The tests share one database, so they take turns.
#[cfg(feature = "postgres")]
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(feature = "postgres")]
async fn empty_database() -> Option<String> {
    let Ok(url) = std::env::var("TACENTA_TEST_DATABASE_URL") else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run on PostgreSQL");
        return None;
    };
    let pg = tacenta_accounts::pg::PgAccounts::connect(&url)
        .await
        .unwrap();
    pg.migrate().await.unwrap();
    pg.truncate().await.unwrap();
    Some(url)
}
