//! Two people, one of them with a phone and a computer, against the
//! in-process server, for the tests that need them.
//!
//! A tap stands where the relay does, between a client and it. It keeps
//! every message sent, and can answer in the relay's place: refuse, lose,
//! cut the connection, or hand over messages of its own. A gate stands
//! before the directory, and can say nothing.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, DefaultClient, DeviceAddr, LinkOutcome, RestoreOutcome, SecureStore,
    SecureStoreError, SoftwareAccountSigner, StateSink,
};
use tacenta_devicelist::{RecoveryWords, SoftwareAccountKey, deployment_id};
use tacenta_relay::{Envelope, Request, Response, StoredMessage, decode_request, encode_response};
use tacenta_server::{Config, Server};
use tacenta_transport::AccountConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const ALICE: &str = "acme/alice";
pub const BOB: &str = "acme/bob";

// ---- The tap.

/// What the tap does with a message on its way to the relay.
pub enum Act {
    Pass,
    Answer(Response),
    /// End the connection: the message goes nowhere.
    Cut,
    /// Never answer.
    Silent,
}

pub type Rule = Box<dyn FnMut(&DeviceAddr, &[u8]) -> Act + Send>;

#[derive(Default)]
pub struct TapState {
    /// Every message the client sent, passed on or not.
    pub sends: Vec<(DeviceAddr, Vec<u8>)>,
    pub rule: Option<Rule>,
    /// Handed over at the next poll in place of what the relay holds.
    pub inject: Vec<StoredMessage>,
    pub injected: bool,
    /// Tell the client that the relay does not seal, so polls can be made up.
    pub plain: bool,
}

#[derive(Clone)]
pub struct Tap {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<TapState>>,
}

impl Tap {
    pub async fn to(relay: SocketAddr) -> Tap {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap = Tap {
            addr: listener.local_addr().unwrap(),
            state: Arc::default(),
        };
        let state = tap.state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let upstream = TcpStream::connect(relay).await.unwrap();
                client.set_nodelay(true).unwrap();
                upstream.set_nodelay(true).unwrap();
                tokio::spawn(serve(client, upstream, state.clone()));
            }
        });
        tap
    }

    pub fn rule(&self, rule: impl FnMut(&DeviceAddr, &[u8]) -> Act + Send + 'static) {
        self.state.lock().unwrap().rule = Some(Box::new(rule));
    }

    /// Answer every message to `to` with `response`.
    pub fn answer(&self, to: &DeviceAddr, response: Response) {
        let to = to.clone();
        self.rule(move |at, _| match *at == to {
            true => Act::Answer(response.clone()),
            false => Act::Pass,
        });
    }

    pub fn pass(&self) {
        self.state.lock().unwrap().rule = None;
    }

    /// The messages sent to `to` since the last [`Tap::forget`].
    pub fn sent_to(&self, to: &DeviceAddr) -> Vec<Vec<u8>> {
        let state = self.state.lock().unwrap();
        let sends = state.sends.iter().filter(|(at, _)| at == to);
        sends.map(|(_, payload)| payload.clone()).collect()
    }

    pub fn forget(&self) {
        self.state.lock().unwrap().sends.clear();
    }
}

pub async fn read_frame(from: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut frame = vec![0; from.read_u32().await? as usize];
    from.read_exact(&mut frame).await?;
    Ok(frame)
}

pub async fn write_frame(
    to: &mut (impl AsyncWriteExt + Unpin),
    frame: &[u8],
) -> std::io::Result<()> {
    // In one piece: in two, Linux holds the second back for 40 ms.
    let len = (frame.len() as u32).to_be_bytes();
    to.write_all(&[&len, frame].concat()).await
}

pub async fn serve(
    client: TcpStream,
    upstream: TcpStream,
    state: Arc<Mutex<TapState>>,
) -> std::io::Result<()> {
    let (mut cr, cw) = client.into_split();
    let (mut sr, mut sw) = upstream.into_split();
    let cw = Arc::new(tokio::sync::Mutex::new(cw));
    let back = cw.clone();
    let inbound = async move {
        loop {
            let frame = read_frame(&mut sr).await?;
            write_frame(&mut *back.lock().await, &frame).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), std::io::Error>(())
    };
    let outbound = async move {
        loop {
            let frame = read_frame(&mut cr).await?;
            match act(&state, &frame) {
                Act::Pass => write_frame(&mut sw, &frame).await?,
                Act::Answer(response) => {
                    // A response to a request is tagged 0.
                    let mut tagged = vec![0];
                    tagged.extend_from_slice(&encode_response(&response));
                    write_frame(&mut *cw.lock().await, &tagged).await?;
                }
                Act::Cut => return Ok::<(), std::io::Error>(()),
                Act::Silent => {}
            }
        }
    };
    tokio::select! { r = inbound => r, r = outbound => r }
}

/// Where the polls made up here start: far past what a relay counts to.
const MADE_UP: u64 = 1_000_000;

pub fn act(state: &Mutex<TapState>, frame: &[u8]) -> Act {
    let mut state = state.lock().unwrap();
    match decode_request(frame) {
        Some(Request::Send { to, envelope }) => {
            state.sends.push((to.clone(), envelope.payload.clone()));
            match state.rule.as_mut() {
                Some(rule) => rule(&to, &envelope.payload),
                None => Act::Pass,
            }
        }
        Some(Request::SetRecordsKey { .. }) if state.plain => {
            Act::Answer(Response::RecordsKeySet { accepted: false })
        }
        Some(Request::Poll { .. }) if !state.inject.is_empty() => {
            state.injected = true;
            Act::Answer(Response::Delivered {
                from: MADE_UP,
                messages: std::mem::take(&mut state.inject),
            })
        }
        // What the relay never held is not its to acknowledge.
        Some(Request::Ack { up_to, .. }) if up_to > MADE_UP => {
            state.injected = false;
            Act::Answer(Response::Acked { accepted: true })
        }
        _ => Act::Pass,
    }
}

// ---- The server and the people.

/// Passes a directory's traffic on, until told to say nothing more: then it
/// takes requests and drops them, on connections old and new.
#[derive(Clone)]
pub struct Gate {
    pub addr: SocketAddr,
    pub silent: Arc<AtomicBool>,
    /// Requests still passed on before it goes silent.
    pub left: Arc<AtomicUsize>,
}

impl Gate {
    pub async fn to(directory: SocketAddr) -> Gate {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = Gate {
            addr: listener.local_addr().unwrap(),
            silent: Arc::default(),
            left: Arc::new(AtomicUsize::new(usize::MAX)),
        };
        let (silent, left) = (gate.silent.clone(), gate.left.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let upstream = TcpStream::connect(directory).await.unwrap();
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = upstream.into_split();
                let (silent, left) = (silent.clone(), left.clone());
                tokio::spawn(async move {
                    while let Ok(frame) = read_frame(&mut cr).await {
                        let passes = left.load(Ordering::SeqCst) > 0;
                        if passes {
                            left.fetch_sub(1, Ordering::SeqCst);
                        }
                        if passes && !silent.load(Ordering::SeqCst) {
                            write_frame(&mut sw, &frame).await?;
                        }
                    }
                    Ok::<(), std::io::Error>(())
                });
                tokio::spawn(async move { tokio::io::copy(&mut sr, &mut cw).await });
            }
        });
        gate
    }
}

pub struct Running {
    pub directory: SocketAddr,
    pub gate: Gate,
    pub relay: SocketAddr,
    pub accounts: SocketAddr,
    pub provisioning: SocketAddr,
    pub api_key: String,
}

impl Running {
    pub async fn start(users: &[&str]) -> Running {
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
        let gate = Gate::to(server.directory_addr().unwrap()).await;
        let run = Running {
            directory: gate.addr,
            gate,
            relay: server.relay_addr().unwrap(),
            accounts: server.accounts_addr().unwrap(),
            provisioning: server.provisioning_addr().unwrap(),
            api_key: String::new(),
        };
        tokio::spawn(server.serve());
        let mut admin = AccountConnection::connect(run.accounts).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for user in users {
            DefaultClient::sign_up(run.accounts, &api_key, user, "hunter2!!")
                .await
                .unwrap();
        }
        Running { api_key, ..run }
    }

    pub fn cfg(&self, user: &str, device: u8, relay: SocketAddr) -> AccountConfig {
        AccountConfig {
            directory: self.directory,
            relay,
            accounts: self.accounts,
            provisioning: self.provisioning,
            api_key: self.api_key.clone(),
            identifier: user.into(),
            password: "hunter2!!".into(),
            device,
        }
    }
}

pub struct Store(pub AtomicU64);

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

/// Keeps what was saved last.
#[derive(Default)]
pub struct Disk(Mutex<Vec<u8>>);

impl StateSink for Disk {
    fn save(&self, state: &[u8]) -> Result<(), String> {
        *self.0.lock().unwrap() = state.to_vec();
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

impl Disk {
    pub fn read(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

/// A device: its client, the tap in front of its relay, and its chip.
pub struct Dev {
    /// Boxed: a test holds many, and passes them about.
    pub client: Box<DefaultClient>,
    pub tap: Tap,
    pub store: Arc<Store>,
    pub cfg: AccountConfig,
}

impl std::ops::Deref for Dev {
    type Target = DefaultClient;
    fn deref(&self) -> &DefaultClient {
        &self.client
    }
}

impl std::ops::DerefMut for Dev {
    fn deref_mut(&mut self) -> &mut DefaultClient {
        &mut self.client
    }
}

impl Dev {
    pub async fn new(run: &Running, user: &str, device: u8) -> Dev {
        let tap = Tap::to(run.relay).await;
        let mut cfg = run.cfg(user, device, tap.addr);
        let mut client = Box::new(DefaultClient::sign_in(&cfg).await.unwrap());
        cfg.device = client.address().device as u8;
        let store = Arc::new(Store(AtomicU64::new(0)));
        client.attach_secure_store(store.clone()).unwrap();
        Dev {
            client,
            tap,
            store,
            cfg,
        }
    }

    /// The app is closed as it is and started again from `state`.
    pub async fn restart(self, state: &[u8], clock: u64) -> Dev {
        let Dev {
            client,
            tap,
            store,
            cfg,
        } = self;
        drop(client);
        let mut client = Box::new(
            DefaultClient::sign_in_with_state_sealed(&cfg, state, store.clone())
                .await
                .unwrap(),
        );
        client.set_contact_clock(Some(clock));
        Dev {
            client,
            tap,
            store,
            cfg,
        }
    }
}

pub fn chip(seed: u8) -> SoftwareAccountSigner {
    SoftwareAccountSigner::from_scalar(&[seed; 32]).unwrap()
}

/// Sign `who` up as a phone at `clock`; its 13 words.
pub async fn sign_up(who: &mut DefaultClient, seed: u8, clock: u64) -> Vec<String> {
    who.set_contact_clock(Some(clock));
    let (account, words) = who.new_account_words();
    let typed: Vec<String> = words.words().iter().map(|w| (*w).to_owned()).collect();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    let key = SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap();
    who.publish_first_list(deployment_id("test.example"), account, &again, &key)
        .await
        .unwrap();
    typed
}

/// Something handed over: who sent it, whom it was sent to if it is a
/// copy, the text and the id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Got {
    pub from: DeviceAddr,
    pub sent_to: Option<String>,
    pub text: Vec<u8>,
    pub id: String,
}

impl From<tacenta_client::Received> for Got {
    fn from(m: tacenta_client::Received) -> Got {
        Got {
            from: m.from,
            sent_to: m.sent_to,
            text: m.plaintext,
            id: m.id,
        }
    }
}

impl Got {
    pub fn copy(from: &DefaultClient, to: &str, text: &[u8], id: &str) -> Got {
        Got {
            from: from.address().clone(),
            sent_to: Some(to.into()),
            text: text.to_vec(),
            id: id.into(),
        }
    }
}

pub async fn poll(who: &mut DefaultClient) -> Vec<Got> {
    let batch = tokio::time::timeout(Duration::from_secs(20), who.drain())
        .await
        .expect("a poll ends")
        .unwrap();
    batch.into_iter().map(Got::from).collect()
}

/// Everything `who` is handed in a few polls.
pub async fn read(who: &mut DefaultClient) -> Vec<Got> {
    let mut got = Vec::new();
    for _ in 0..5 {
        got.extend(poll(who).await);
    }
    got
}

pub fn texts(got: &[Got]) -> Vec<String> {
    let text = |g: &Got| String::from_utf8_lossy(&g.text).into_owned();
    got.iter().map(text).collect()
}

/// The accounts of the messages reported missing since last asked.
pub fn missing(who: &mut DefaultClient) -> Vec<String> {
    who.undecryptable()
        .into_iter()
        .map(|u| u.from.user)
        .collect()
}

/// `phone` links `computer`, which then has its records.
pub async fn link(phone: &mut DefaultClient, computer: &mut DefaultClient, seed: u8) {
    let code = computer.begin_link(deployment_id("test.example")).unwrap();
    phone.start_link(&code).await.unwrap();
    for _ in 0..3 {
        poll(computer).await;
        poll(phone).await;
    }
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(seed)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
}

pub async fn settle(who: &mut [&mut DefaultClient]) {
    for _ in 0..4 {
        for w in who.iter_mut() {
            poll(w).await;
            w.undecryptable();
            w.delivered();
        }
    }
}

/// Alice's phone and computer, and Bob's phone, checked both ways.
pub struct World {
    pub run: Running,
    pub phone: Dev,
    pub computer: Dev,
    pub bob: Dev,
    pub clock: u64,
    pub alices_words: Vec<String>,
    pub bobs_words: Vec<String>,
}

impl World {
    pub async fn new() -> World {
        let mut w = World::unlinked().await;
        link(&mut w.phone, &mut w.computer, 1).await;
        settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob]).await;
        // Bob takes the list that names the computer, and says so.
        w.phone.send(&bob_at(), b"hello").await.unwrap();
        settle(&mut [&mut w.phone, &mut w.bob, &mut w.computer]).await;
        w.bob.send(&alice_at(), b"hello").await.unwrap();
        settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob]).await;
        for d in [&w.phone, &w.computer, &w.bob] {
            d.tap.forget();
            assert_eq!(d.unconfirmed_sends(), 0);
        }
        w
    }

    /// The same, before the computer is linked.
    pub async fn unlinked() -> World {
        let run = Running::start(&["alice", "bob", "carol"]).await;
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 60;
        let mut bob = Dev::new(&run, "bob", 1).await;
        let bobs_words = sign_up(&mut bob, 2, clock).await;
        let mut phone = Dev::new(&run, "alice", 1).await;
        let alices_words = sign_up(&mut phone, 1, clock).await;
        let mut computer = Dev::new(&run, "alice", 0).await;
        computer.set_contact_clock(Some(clock));
        phone
            .check_by_scan(&bob.verify_code().unwrap(), BOB)
            .unwrap();
        bob.check_by_scan(&phone.verify_code().unwrap(), ALICE)
            .unwrap();
        World {
            run,
            phone,
            computer,
            bob,
            clock,
            alices_words,
            bobs_words,
        }
    }

    /// Alice moves her account to a new phone, with the old one and words.
    pub async fn move_alice(&mut self) -> DefaultClient {
        let new = self.bound_by_words("alice", &self.alices_words).await;
        moved(&mut self.phone, 1, new, 9).await
    }

    /// A new phone for `user`, signed in by `words`, and their card.
    pub async fn bound_by_words(
        &self,
        user: &str,
        words: &[String],
    ) -> (DefaultClient, Arc<tacenta_devicelist::RecoveryKey>) {
        let card = Arc::new(RecoveryWords::parse_alone(words).unwrap().recovery_key());
        let cfg = AccountConfig {
            password: String::new(),
            ..self.run.cfg(user, 0, self.run.relay)
        };
        let mut new = DefaultClient::sign_in_by_words(&cfg, card.clone())
            .await
            .unwrap();
        new.set_contact_clock(Some(self.clock));
        (new, card)
    }

    pub fn computer_at(&self) -> DeviceAddr {
        self.computer.address().clone()
    }

    /// Bob reads what waits, and Alice's phone his receipts.
    pub async fn bob_reads(&mut self) -> Vec<Got> {
        let got = read(&mut self.bob).await;
        poll(&mut self.phone).await;
        got
    }
}

/// The account on the phone `old`, with chip `old_chip`, moved to the phone
/// `new`, bound by the words of `card`, with chip `new_chip`.
pub async fn moved(
    old: &mut DefaultClient,
    old_chip: u8,
    (mut new, card): (DefaultClient, Arc<tacenta_devicelist::RecoveryKey>),
    new_chip: u8,
) -> DefaultClient {
    let deployment = deployment_id("test.example");
    let list = new.list_by_card(deployment, &card).await.unwrap();
    let code = new.begin_move(deployment, list.body.account, card).unwrap();
    old.start_move(&code).await.unwrap();
    settle(&mut [&mut new, old]).await;
    assert!(!new.finish_move(&chip(new_chip)).await.unwrap());
    settle(&mut [&mut new, old]).await;
    let digits = new.link_digits().unwrap();
    assert_eq!(
        old.confirm_link(&digits, &chip(old_chip)).await.unwrap(),
        LinkOutcome::Linked
    );
    settle(&mut [&mut new, old]).await;
    assert!(new.finish_move(&chip(new_chip)).await.unwrap());
    new
}

/// The two phones' addresses.
pub fn bob_at() -> DeviceAddr {
    DeviceAddr::new(BOB, 1)
}

pub fn alice_at() -> DeviceAddr {
    DeviceAddr::new(ALICE, 1)
}

/// A message as the server hands it over.
pub fn stored(from: &DeviceAddr, payload: Vec<u8>) -> Vec<StoredMessage> {
    vec![StoredMessage {
        from: from.clone(),
        envelope: Envelope {
            kind: tacenta_wire::Kind::Dm,
            payload,
        },
    }]
}

/// `payload` with its last byte changed: it does not open.
pub fn spoiled(mut payload: Vec<u8>) -> Vec<u8> {
    *payload.last_mut().unwrap() ^= 1;
    payload
}

/// Let the tap make up what polls give: it needs a relay that does not seal.
pub async fn made_up_polls(who: &mut Dev) {
    who.tap.state.lock().unwrap().plain = true;
    who.reconnect().await.unwrap();
}

/// The phone is handed a spoiled copy from its computer, and so believes
/// their session, which is sound, to be broken.
pub async fn phone_told_its_session_is_broken() -> World {
    let mut w = World::new().await;
    made_up_polls(&mut w.phone).await;
    w.computer.send(&bob_at(), b"real").await.unwrap();
    let real = w.computer.waiting_copies()[0].clone();
    let _ = read(&mut w.computer).await;
    assert_eq!(texts(&read(&mut w.phone).await), ["real"]);
    let at = w.computer_at();
    w.phone.tap.state.lock().unwrap().inject = stored(&at, spoiled(real));
    w
}

/// The computer is started from an old state: its sessions are gone.
pub async fn computer_that_lost_its_sessions() -> World {
    let mut w = World::new().await;
    let old = w.computer.export_state_sealed().await.unwrap();
    w.computer.send(&bob_at(), b"moves on").await.unwrap();
    w.computer = w.computer.restart(&old, w.clock).await;
    assert_eq!(
        w.computer.restore_outcome(),
        RestoreOutcome::SessionsDiscarded
    );
    w
}

/// Drop `call` once it has been driven `steps` times, as an app does that
/// closes a screen. What it gave, if it ended before that.
pub async fn dropped<T>(call: impl Future<Output = T>, steps: usize) -> Option<T> {
    let mut call = std::pin::pin!(call);
    let mut left = steps;
    std::future::poll_fn(|cx| {
        if left == 0 {
            return std::task::Poll::Ready(None);
        }
        left -= 1;
        call.as_mut().poll(cx).map(Some)
    })
    .await
}
