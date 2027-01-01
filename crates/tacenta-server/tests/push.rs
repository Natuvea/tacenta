//! Content-free wake push (decision 0162, increment 16), over real
//! sockets: only the phone its list names sets a token; a message queued
//! for it while it has no connection wakes it once, with the same bytes
//! every time, until it connects or 15 minutes pass; off, a list that no
//! longer names it, 60 days without a refresh or the push service saying
//! the token is gone each drop the token; tokens outlive a restart; and a
//! wake that did not go is tried once more, on paused time and no sockets.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tacenta_accounts::AccountResponse;
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Label, ListBody, Published, Role, SignedList, Signer, SoftwareAccountKey,
};
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::push::{
    APNS_BODY, Platform, PushSink, PushToken, PushWaker, RETRY_SECS, Sent, TOKEN_LIFE_SECS,
    WAKE_AGAIN_SECS,
};
use tacenta_server::push_http::Recording;
use tacenta_server::{Config, Server};
use tacenta_transport::{
    AccountConnection, Connection, ProvisionConnection, ProvisionOutcome, Waker as _,
};
use tacenta_wire::{Envelope, Kind};

const PASSWORD: &str = "hunter2!!";

fn config(data_dir: Option<std::path::PathBuf>) -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        data_dir,
        open_tenant_signup: true,
        ..Config::default()
    }
}

fn key(n: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
}

fn sign(p: &DefaultProvider) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    |ch| p.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
}

fn ident(p: &DefaultProvider) -> [u8; 33] {
    let mut i = [0x05; 33];
    i[1..].copy_from_slice(&CryptoProvider::identity_key(p));
    i
}

fn minutes() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

/// `user`'s list naming `phone` as its phone (and `computer`, if any), at
/// `version`, under account key `acc`.
fn list(
    user: &str,
    version: u64,
    acc: u8,
    phone: &DefaultProvider,
    computer: Option<&DefaultProvider>,
) -> Vec<u8> {
    let mut devices = vec![Device {
        ident: ident(phone),
        role: Role::Phone,
    }];
    if let Some(c) = computer {
        devices.push(Device {
            ident: ident(c),
            role: Role::Computer,
        });
    }
    let body = ListBody {
        deployment: [1; 32],
        account: [acc; 16],
        user: user.into(),
        version,
        issued: minutes() + version,
        account_key: key(acc).public(),
        recovery: key(acc + 100).public(),
        devices,
    };
    let sig = key(acc).sign(Label::List, &body.encode().unwrap()).unwrap();
    Published::first(SignedList { body, sig })
        .unwrap()
        .encode()
        .unwrap()
}

/// Sign `user` in and bind a new device for it.
async fn bind(
    accounts: SocketAddr,
    provisioning: SocketAddr,
    api_key: &str,
    user: &str,
) -> (DeviceAddr, DefaultProvider) {
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(api_key, user, PASSWORD).await.unwrap()
    else {
        panic!("expected a session token");
    };
    let handle = format!("acme/{user}");
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut p = DefaultProvider::generate(&handle, 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
        .await
        .unwrap();
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    let outcome = prov
        .provision(
            &token,
            0,
            CryptoProvider::identity_key(&p),
            bundle,
            sign(&p),
        )
        .await
        .unwrap();
    let ProvisionOutcome::Assigned { device, .. } = outcome else {
        panic!("expected a device number, got {outcome:?}");
    };
    (DeviceAddr::new(handle, device), p)
}

fn apple(n: u8) -> PushToken {
    PushToken {
        platform: Platform::Apple,
        token: format!("{n:02x}").repeat(32),
    }
}

/// Set (or drop) `device`'s token over its own relay connection.
async fn set_push(
    relay: SocketAddr,
    device: &DeviceAddr,
    p: &DefaultProvider,
    push: Option<PushToken>,
) -> bool {
    let mut conn = Connection::connect_as(relay, device, sign(p))
        .await
        .unwrap();
    let answer = conn
        .request(&encode_request(&Request::SetPush { push }))
        .await
        .unwrap();
    match decode_response(&answer) {
        Some(Response::PushSet { accepted }) => accepted,
        other => panic!("unexpected answer {other:?}"),
    }
}

struct World {
    relay: SocketAddr,
    server_push: Arc<tacenta_server::push::PushWaker>,
    directory: Arc<std::sync::Mutex<tacenta_directory::Directory>>,
    phone: (DeviceAddr, DefaultProvider),
    computer: (DeviceAddr, DefaultProvider),
    tom: (DeviceAddr, DefaultProvider),
    bob: (DeviceAddr, DefaultProvider),
    apple: Arc<Recording>,
    clock: Arc<AtomicU64>,
    stop: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// Alice's phone and computer under a list, Bob's phone under his, and Tom
/// with no list; Apple's service recorded, Google's not set.
async fn world(data_dir: Option<std::path::PathBuf>) -> World {
    let server = Server::bind(&config(data_dir)).await.unwrap();
    let relay = server.relay_addr().unwrap();
    let accounts = server.accounts_addr().unwrap();
    let provisioning = server.provisioning_addr().unwrap();
    let directory = server.directory_for_test();
    let apple = Arc::new(Recording::new(Platform::Apple, None));
    let sink: Arc<dyn PushSink> = apple.clone();
    server.push().set_sink(Platform::Apple, Some(sink));
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let read = clock.clone();
    server
        .push()
        .set_clock(Arc::new(move || read.load(Ordering::SeqCst)));
    let server_push = server.push().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = acc
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    for user in ["alice", "tom", "bob"] {
        acc.sign_up_user(&api_key, user, PASSWORD).await.unwrap();
    }
    let phone = bind(accounts, provisioning, &api_key, "alice").await;
    let computer = bind(accounts, provisioning, &api_key, "alice").await;
    let tom = bind(accounts, provisioning, &api_key, "tom").await;
    let bob = bind(accounts, provisioning, &api_key, "bob").await;
    {
        let mut d = directory.lock().unwrap();
        assert!(d.set_list(
            "acme/alice",
            list("acme/alice", 1, 10, &phone.1, Some(&computer.1))
        ));
        assert!(d.set_list("acme/bob", list("acme/bob", 1, 20, &bob.1, None)));
    }
    World {
        relay,
        server_push,
        directory,
        phone,
        computer,
        tom,
        bob,
        apple,
        clock,
        stop,
        serving,
    }
}

impl World {
    /// Tom sends `n` messages to `to`.
    async fn tom_sends(&self, to: &DeviceAddr, n: usize) {
        self.sends(&self.tom, to, n).await;
    }

    /// `from` sends `n` messages to `to`.
    async fn sends(&self, from: &(DeviceAddr, DefaultProvider), to: &DeviceAddr, n: usize) {
        let mut conn = Connection::connect_as(self.relay, &from.0, sign(&from.1))
            .await
            .unwrap();
        for i in 0..n {
            let send = encode_request(&Request::Send {
                to: to.clone(),
                envelope: Envelope {
                    kind: Kind::Dm,
                    payload: format!("message {i}").into_bytes(),
                },
            });
            let answer = conn.request(&send).await.unwrap();
            assert_eq!(decode_response(&answer), Some(Response::Ok));
        }
    }

    /// Wait until `n` wakes are recorded (a wake is sent on its own task),
    /// or a while; how many there are.
    async fn wakes(&self, n: usize) -> usize {
        for _ in 0..50 {
            if self.apple.sent().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // Long enough for a wake that should not happen to show.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        self.apple.sent().len()
    }

    /// Tom sends to `to` until a wake is recorded: a connection just
    /// closed may still be live at the server for a moment.
    async fn send_until_woken(&self, to: &DeviceAddr, before: usize) {
        for _ in 0..50 {
            self.tom_sends(to, 1).await;
            if self.wakes(before + 1).await > before {
                return;
            }
        }
        panic!("never woken");
    }

    fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        self.serving.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn only_the_listed_phone_sets_a_token() {
    let w = world(None).await;
    let (phone, phone_p) = (&w.phone.0, &w.phone.1);
    // Not the computer, not a device with no list, not a token that is not
    // one, not a platform with no push service.
    assert!(!set_push(w.relay, &w.computer.0, &w.computer.1, Some(apple(1))).await);
    assert!(!set_push(w.relay, &w.tom.0, &w.tom.1, Some(apple(1))).await);
    for bad in ["ab".repeat(31), "zz".repeat(32), "ab".repeat(101)] {
        let push = PushToken {
            platform: Platform::Apple,
            token: bad,
        };
        assert!(!set_push(w.relay, phone, phone_p, Some(push)).await);
    }
    let google = PushToken {
        platform: Platform::Google,
        token: "fcm-token:1".into(),
    };
    assert!(!set_push(w.relay, phone, phone_p, Some(google)).await);
    assert!(!w.server_push.holds(phone));
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    assert!(w.server_push.holds(phone));
    // A token wakes one device: Bob's phone taking it takes it from Alice's.
    assert!(set_push(w.relay, &w.bob.0, &w.bob.1, Some(apple(1))).await);
    assert!(!w.server_push.holds(phone));
    // Off drops it.
    assert!(set_push(w.relay, &w.bob.0, &w.bob.1, None).await);
    assert!(!w.server_push.holds(&w.bob.0));
    w.stop().await;
}

#[tokio::test]
async fn a_phone_with_no_connection_is_woken_once_with_the_same_bytes() {
    let w = world(None).await;
    let (phone, phone_p) = (&w.phone.0, &w.phone.1);
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    assert!(set_push(w.relay, &w.bob.0, &w.bob.1, Some(apple(2))).await);

    // A message the relay refuses (too large) queues nothing, so wakes
    // nothing.
    {
        let mut conn = Connection::connect_as(w.relay, &w.tom.0, sign(&w.tom.1))
            .await
            .unwrap();
        let send = encode_request(&Request::Send {
            to: phone.clone(),
            envelope: Envelope {
                kind: Kind::Dm,
                payload: vec![0; tacenta_relay::MAX_ENVELOPE_BYTES + 1],
            },
        });
        let answer = conn.request(&send).await.unwrap();
        assert_eq!(decode_response(&answer), Some(Response::TooLarge));
    }
    assert_eq!(w.wakes(1).await, 0, "no wake for a refused message");
    // A message for the phone wakes it once; more wait for it to connect.
    w.send_until_woken(phone, 0).await;
    w.tom_sends(phone, 3).await;
    assert_eq!(w.wakes(2).await, 1, "one wake until the phone connects");
    // Nothing for a device that has no token, or for the phone while it
    // is connected.
    w.tom_sends(&w.computer.0, 2).await;
    assert_eq!(w.wakes(2).await, 1);
    w.advance(WAKE_AGAIN_SECS);
    {
        let _open = Connection::connect_as(w.relay, phone, sign(phone_p))
            .await
            .unwrap();
        w.tom_sends(phone, 2).await;
        assert_eq!(w.wakes(2).await, 1, "no wake while connected");
    }
    // The connection just closed: one wake is due after the next message.
    // After 15 minutes, one more.
    w.advance(WAKE_AGAIN_SECS);
    w.tom_sends(phone, 1).await;
    assert_eq!(w.wakes(2).await, 2);
    // Connecting lets the next message wake it again at once.
    drop(
        Connection::connect_as(w.relay, phone, sign(phone_p))
            .await
            .unwrap(),
    );
    w.send_until_woken(phone, 2).await;
    // Bob's phone, for another sender's message, gets the same bytes.
    w.send_until_woken(&w.bob.0, 3).await;

    let sent = w.apple.sent();
    assert_eq!(sent.len(), 4);
    let token = |n: u8| apple(n).token;
    for (request, n) in sent.iter().zip([1, 1, 1, 2]) {
        assert!(request.url.ends_with(&format!("/3/device/{}", token(n))));
        assert_eq!(request.body, APNS_BODY, "nothing but a background wake");
        let constant: Vec<_> = request
            .headers
            .iter()
            .filter(|(name, _)| *name != "apns-expiration")
            .collect();
        let first: Vec<_> = sent[0]
            .headers
            .iter()
            .filter(|(name, _)| *name != "apns-expiration")
            .collect();
        assert_eq!(constant, first, "the same headers every time");
        let all = format!(
            "{:?}{}",
            request.headers,
            String::from_utf8_lossy(&request.body)
        );
        for name in ["tom", "alice", "bob", "message", "acme"] {
            assert!(!all.contains(name), "{name} in a wake: {all}");
        }
    }
    w.stop().await;
}

/// A message from the account's own computer does not wake its phone: it
/// is not news, and a friend's message still wakes it at once after.
#[tokio::test]
async fn the_persons_own_computer_does_not_wake_the_phone() {
    let w = world(None).await;
    let (phone, phone_p) = (&w.phone.0, &w.phone.1);
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    // The connection that set the token is gone at the server.
    w.send_until_woken(phone, 0).await;
    w.advance(WAKE_AGAIN_SECS);
    w.sends(&w.computer, phone, 3).await;
    assert_eq!(w.wakes(2).await, 1, "woken by the person's own computer");
    w.tom_sends(phone, 1).await;
    assert_eq!(w.wakes(2).await, 2);
    // While it is connected it is told, as of any message.
    let mut open = Connection::connect_as(w.relay, phone, sign(phone_p))
        .await
        .unwrap();
    w.sends(&w.computer, phone, 1).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), open.next_notification())
        .await
        .expect("a connected phone is told")
        .unwrap();
    w.stop().await;
}

/// The phone gave its token as the network went silent, connected again and
/// turned alerts off. What the first connection still held arrives after
/// that, or after the second is gone too: it does not turn them on again.
#[tokio::test]
async fn a_token_that_arrives_late_does_not_turn_alerts_on_again() {
    let w = world(None).await;
    let (phone, phone_p) = (&w.phone.0, &w.phone.1);
    let connect = || Connection::connect_as(w.relay, phone, sign(phone_p));
    let on = encode_request(&Request::SetPush {
        push: Some(apple(1)),
    });
    let off = encode_request(&Request::SetPush { push: None });
    for second_open in [true, false] {
        let mut first = connect().await.unwrap();
        first.request(&on).await.unwrap();
        assert!(w.server_push.holds(phone));
        let mut second = connect().await.unwrap();
        second.request(&off).await.unwrap();
        assert!(!w.server_push.holds(phone));
        if !second_open {
            second.close().await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let late = first.request(&on).await;
        assert!(!w.server_push.holds(phone), "on again by itself");
        assert_eq!(
            late.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof,
            "the connection ends"
        );
    }
    w.stop().await;
}

#[tokio::test]
async fn a_token_is_dropped_when_off_stale_unlisted_or_gone() {
    let w = world(None).await;
    let (phone, phone_p) = (&w.phone.0, &w.phone.1);

    // Off: no more wakes.
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    assert!(set_push(w.relay, phone, phone_p, None).await);
    w.tom_sends(phone, 2).await;
    assert_eq!(w.wakes(1).await, 0);

    // Sixty days without being set again: dropped at the next message.
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    w.advance(TOKEN_LIFE_SECS + 1);
    w.tom_sends(phone, 2).await;
    assert_eq!(w.wakes(1).await, 0);
    assert!(!w.server_push.holds(phone));

    // The list now names it as a computer, not the phone: dropped at the
    // next message, not woken. (A device the list leaves out gets no
    // messages at all.)
    assert!(set_push(w.relay, phone, phone_p, Some(apple(1))).await);
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let other = DefaultProvider::generate("acme/alice", 1, &mut rng).unwrap();
    assert!(w.directory.lock().unwrap().set_list(
        "acme/alice",
        list("acme/alice", 1, 10, &other, Some(phone_p))
    ));
    w.tom_sends(phone, 2).await;
    assert_eq!(w.wakes(1).await, 0);
    assert!(!w.server_push.holds(phone));

    // The push service says the token is gone: dropped after that wake.
    struct Gone;
    impl PushSink for Gone {
        fn send<'a>(
            &'a self,
            _token: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Sent> + Send + 'a>> {
            Box::pin(async { Sent::Gone })
        }
    }
    w.server_push
        .set_sink(Platform::Apple, Some(Arc::new(Gone)));
    assert!(set_push(w.relay, &w.bob.0, &w.bob.1, Some(apple(2))).await);
    for _ in 0..50 {
        w.tom_sends(&w.bob.0, 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if !w.server_push.holds(&w.bob.0) {
            break;
        }
    }
    assert!(!w.server_push.holds(&w.bob.0));
    w.stop().await;
}

#[tokio::test]
async fn tokens_outlive_a_restart() {
    let dir = std::env::temp_dir().join(format!("tacenta-push-{}", rand::random::<u64>()));
    let w = world(Some(dir.clone())).await;
    assert!(set_push(w.relay, &w.phone.0, &w.phone.1, Some(apple(1))).await);
    let phone = w.phone.0.clone();
    w.stop().await;
    let again = Server::bind(&config(Some(dir.clone()))).await.unwrap();
    assert!(again.push().holds(&phone));
    drop(again);
    // A push snapshot that does not read stops startup, as the others do,
    // rather than starting with no tokens.
    let file = dir.join("push.snapshot");
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.push(0);
    std::fs::write(&file, bytes).unwrap();
    let refused = Server::bind(&config(Some(dir.clone())))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    let _ = std::fs::remove_dir_all(dir);
}

/// A push service that answers after 2 seconds and fails its first
/// `failures` wakes; how many it got.
struct Failing {
    failures: usize,
    asked: AtomicUsize,
}

impl PushSink for Failing {
    fn send<'a>(
        &'a self,
        _token: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            let failed = self.asked.fetch_add(1, Ordering::SeqCst) < self.failures;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if failed {
                Sent::Failed
            } else {
                Sent::Delivered
            }
        })
    }
}

impl Failing {
    /// How many wakes it got, `secs` from now.
    async fn asked_after(&self, secs: u64) -> usize {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        self.asked.load(Ordering::SeqCst)
    }
}

/// Alice's phone with its token set, and a push service that fails its first
/// `failures` wakes.
fn phone_and_failing(failures: usize) -> (PushWaker, DeviceAddr, Arc<Failing>) {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let p = DefaultProvider::generate("acme/alice", 1, &mut rng).unwrap();
    let phone = DeviceAddr::new("acme/alice", 1);
    let mut directory = tacenta_directory::Directory::new();
    directory.register(&phone, CryptoProvider::identity_key(&p).to_vec(), vec![1]);
    assert!(directory.set_list("acme/alice", list("acme/alice", 1, 10, &p, None)));
    let push = PushWaker::new(Arc::new(std::sync::Mutex::new(directory)));
    let start = tokio::time::Instant::now();
    push.set_clock(Arc::new(move || 1_000_000 + start.elapsed().as_secs()));
    let sink = Arc::new(Failing {
        failures,
        asked: AtomicUsize::new(0),
    });
    push.set_sink(Platform::Apple, Some(sink.clone()));
    assert!(push.set_push(&phone, Some(apple(1))));
    (push, phone, sink)
}

#[tokio::test(start_paused = true)]
async fn a_wake_that_failed_is_tried_once_more() {
    let (push, phone, sink) = phone_and_failing(1);
    push.wake(&phone);
    assert_eq!(sink.asked_after(RETRY_SECS).await, 1);
    push.wake(&phone);
    assert_eq!(sink.asked_after(1).await, 1, "the retry is still to come");
    assert_eq!(sink.asked_after(2).await, 2);
    // That one went, so the phone counts as woken.
    assert_eq!(sink.asked_after(5).await, 2);
    push.wake(&phone);
    assert_eq!(sink.asked_after(100).await, 2);
}

#[tokio::test(start_paused = true)]
async fn after_a_wake_that_failed_twice_the_next_message_tries_again() {
    let (push, phone, sink) = phone_and_failing(2);
    push.wake(&phone);
    assert_eq!(sink.asked_after(100).await, 2, "tried twice");
    push.wake(&phone);
    assert_eq!(sink.asked_after(100).await, 3);

    // The phone connected during the second try, and was woken anew: that
    // wake still counts when the try fails.
    let (push, phone, sink) = phone_and_failing(2);
    push.wake(&phone);
    assert_eq!(sink.asked_after(RETRY_SECS + 3).await, 2);
    push.connected(&phone);
    push.wake(&phone);
    assert_eq!(sink.asked_after(10).await, 3);
    push.wake(&phone);
    assert_eq!(sink.asked_after(100).await, 3, "woken twice");
}

/// A phone that connected, gave its token again, turned push off or was
/// deleted is not woken by a retry, whether the first try had failed by then
/// (3 seconds) or not (1 second).
#[tokio::test(start_paused = true)]
async fn a_phone_that_came_back_is_not_woken_by_a_retry() {
    let came_back: [fn(&PushWaker, &DeviceAddr); 4] = [
        |push, phone| push.connected(phone),
        |push, phone| assert!(push.set_push(phone, Some(apple(1)))),
        |push, phone| assert!(push.set_push(phone, None)),
        |push, phone| push.remove_user(&phone.user),
    ];
    for back in came_back {
        for secs in [1, 3] {
            let (push, phone, sink) = phone_and_failing(1);
            push.wake(&phone);
            assert_eq!(sink.asked_after(secs).await, 1);
            back(&push, &phone);
            assert_eq!(sink.asked_after(100).await, 1, "{secs}");
        }
    }

    // Woken in the same second under a new token: the old one is not tried
    // again.
    let (push, phone, sink) = phone_and_failing(1);
    push.wake(&phone);
    assert!(push.set_push(&phone, Some(apple(2))));
    push.wake(&phone);
    assert_eq!(sink.asked_after(100).await, 2);
}

/// An answer that the token is gone, arriving after the phone gave another,
/// does not drop the new one.
#[tokio::test(start_paused = true)]
async fn a_late_gone_keeps_the_new_token() {
    struct SlowGone;
    impl PushSink for SlowGone {
        fn send<'a>(
            &'a self,
            _token: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Sent> + Send + 'a>> {
            Box::pin(async {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                Sent::Gone
            })
        }
    }
    let (push, phone, _) = phone_and_failing(0);
    push.set_sink(Platform::Apple, Some(Arc::new(SlowGone)));
    push.wake(&phone);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(push.set_push(&phone, Some(apple(2))));
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    assert!(push.holds(&phone));
}

/// However often a phone connects and then fails to be woken, one retry
/// waits.
#[tokio::test(start_paused = true)]
async fn at_most_one_retry_waits_for_a_phone() {
    let (push, phone, sink) = phone_and_failing(5);
    for n in 1..=5 {
        push.connected(&phone);
        push.wake(&phone);
        assert_eq!(sink.asked_after(3).await, n);
    }
    assert_eq!(sink.asked_after(100).await, 6);
}
