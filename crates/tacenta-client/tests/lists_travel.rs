//! Decision 0162, increment 6, against the in-process server: lists travel
//! with messages. A contact who missed a list update takes it from the next
//! message, or fetches it when the message says it is newer and carries
//! none. What a relay can change on the way (the versions, the attachment)
//! costs at most a fetch or an alert: an older list or one under another key
//! is ignored, and the message is still read.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, AlertKind, DefaultClient, DeviceAddr, FrameTamper, SoftwareAccountSigner,
};
use tacenta_devicelist::{Label, RecoveryWords, Signer, SoftwareAccountKey, deployment_id};
use tacenta_server::{Config, Server};
use tacenta_transport::AccountConnection;

struct Running {
    directory: SocketAddr,
    relay: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
    api_key: String,
}

impl Running {
    /// A server with tenant `acme` and the users named.
    async fn start(users: &[&str]) -> Running {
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
            user_signups_per_tenant_hour: None,
            open_tenant_signup: true,
            max_connections: None,
        })
        .await
        .unwrap();
        let run = Running {
            directory: server.directory_addr().unwrap(),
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

    fn cfg(&self, user: &str) -> AccountConfig {
        AccountConfig {
            directory: self.directory,
            relay: self.relay,
            accounts: self.accounts,
            provisioning: self.provisioning,
            api_key: self.api_key.clone(),
            identifier: user.into(),
            password: "hunter2!!".into(),
            device: 1,
        }
    }

    async fn sign_in(&self, user: &str) -> DefaultClient {
        DefaultClient::sign_in(&self.cfg(user)).await.unwrap()
    }
}

/// Everything `who` is handed within a few seconds.
async fn read(who: &mut DefaultClient) -> Vec<(String, Vec<u8>)> {
    let mut got = Vec::new();
    for _ in 0..6 {
        let batch = tokio::time::timeout(Duration::from_millis(400), who.drain())
            .await
            .ok()
            .transpose()
            .unwrap()
            .unwrap_or_default();
        got.extend(batch.into_iter().map(|m| (m.from.user, m.plaintext)));
    }
    got
}

const ALICE: &str = "acme/alice";
const BOB: &str = "acme/bob";

fn deployment() -> [u8; 32] {
    deployment_id("test.example")
}

fn key(seed: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap()
}

/// Sign `who` up as a phone: new words, typed back, then the first list.
async fn sign_up(who: &mut DefaultClient, seed: u8) {
    let (account, words) = who.new_account_words();
    let typed = words.words();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    assert_eq!(again.words(), words.words(), "typed back");
    who.publish_first_list(deployment(), account, &again, &key(seed))
        .await
        .unwrap();
    who.set_contact_clock(Some(2_000_000));
}

/// The account key of seed `seed` as a phone's chip holds it.
fn chip(seed: u8) -> SoftwareAccountSigner {
    SoftwareAccountSigner::from_scalar(&[seed; 32]).unwrap()
}

/// Alice and Bob, signed up as phones, each checked by the other.
async fn checked_pair(run: &Running) -> (DefaultClient, DefaultClient) {
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    (alice, bob)
}

async fn say(from: &mut DefaultClient, to: &str, text: &[u8]) {
    from.send(&DeviceAddr::new(to, 1), text).await.unwrap();
}

/// Alice publishes a newer list; Bob, who held the first, takes it from her
/// next message, and reads the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_list_travels_with_the_next_message() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    assert_eq!(alice.own_list().unwrap().body.version, 2);
    assert_eq!(bob.held_list_version(ALICE), Some(1));
    say(&mut alice, BOB, b"news").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"news".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(2));
    assert_eq!(bob.list_fetches(), 0, "it came with the message");
    assert!(bob.alerts().is_empty());
}

/// The relay stripped the list: the message says Alice's list is at 2 and
/// carries none, so Bob fetches it from the directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stripped_list_is_fetched() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    alice.tamper_frames(FrameTamper {
        strip_list: true,
        ..FrameTamper::default()
    });
    say(&mut alice, BOB, b"news").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"news".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(2));
    assert_eq!(bob.list_fetches(), 1);
    assert!(bob.alerts().is_empty());
}

/// The relay claims a version the directory does not have: Bob fetches,
/// stays where he was, and is told once ("We couldn't get Alice's latest
/// update"). The message is still read. Within the hour he does not fetch
/// again, nor alert twice; once acknowledged, the alert is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_the_directory_cannot_back_is_an_alert_and_nothing_more() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    alice.tamper_frames(FrameTamper {
        strip_list: true,
        claim_version: Some(9),
        ..FrameTamper::default()
    });
    say(&mut alice, BOB, b"one").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"one".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(1));
    let alerts = bob.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].kind,
        AlertKind::ListUpdateMissed {
            user: ALICE.to_owned()
        }
    );
    assert_eq!(bob.list_fetches(), 1);
    say(&mut alice, BOB, b"two").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"two".to_vec())]
    );
    assert_eq!(bob.list_fetches(), 1, "not again within the hour");
    assert_eq!(bob.alerts(), alerts);
    // An hour on, the next claim fetches again; the alert still waiting is
    // not doubled.
    bob.set_contact_clock(Some(2_000_000 + 61));
    say(&mut alice, BOB, b"three").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"three".to_vec())]
    );
    assert_eq!(bob.list_fetches(), 2);
    assert_eq!(bob.alerts(), alerts, "one alert, not two");
    bob.acknowledge_alert(alerts[0].id);
    assert!(bob.alerts().is_empty());
}

/// A replayed older list (P2) is ignored: Bob keeps the newer one he holds,
/// with no alert, and reads the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_older_list_is_ignored() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    let first = alice.own_list().unwrap().clone();
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    say(&mut alice, BOB, b"news").await;
    read(&mut bob).await;
    assert_eq!(bob.held_list_version(ALICE), Some(2));
    alice.tamper_frames(FrameTamper {
        attach: Some(first),
        claim_version: Some(1),
        ..FrameTamper::default()
    });
    say(&mut alice, BOB, b"again").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"again".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(2));
    assert!(bob.alerts().is_empty());
}

/// A list for Alice's account signed by another key (P8) is ignored: no
/// change, no alert, and nothing that would read as "a new phone".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_under_another_key_is_ignored() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    let mut forged = alice.own_list().unwrap().clone();
    forged.body.version = 5;
    forged.body.account_key = key(7).public();
    forged.sig = key(7)
        .sign(Label::List, &forged.body.encode().unwrap())
        .unwrap();
    assert!(forged.self_signed(), "a list anyone could make");
    alice.tamper_frames(FrameTamper {
        attach: Some(forged),
        ..FrameTamper::default()
    });
    say(&mut alice, BOB, b"hello").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"hello".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(1));
    assert!(bob.alerts().is_empty());
}

/// Bob tells Alice which of her lists he holds: once he has her newest, her
/// messages stop carrying it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_attached_only_while_the_contact_is_behind() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    assert_eq!(alice.attaches_list_to(BOB), Some(true), "not yet told");
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    say(&mut alice, BOB, b"news").await;
    read(&mut bob).await;
    say(&mut bob, ALICE, b"got it").await;
    assert_eq!(
        read(&mut alice).await,
        vec![(BOB.to_owned(), b"got it".to_vec())]
    );
    assert_eq!(
        alice.attaches_list_to(BOB),
        Some(false),
        "Bob holds version 2"
    );
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    assert_eq!(
        alice.attaches_list_to(BOB),
        Some(true),
        "and now he is behind"
    );
}

/// Bob holds an older list of Alice's that names another key, as if from
/// her previous phone. Her message, from a key only her newer list names,
/// carries that list: it is taken first, so the message is read rather than
/// dropped as from an unlisted key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_from_a_key_only_the_attached_list_names_is_read() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    let mut old = alice.own_list().unwrap().clone();
    old.body.devices[0].ident = bob.identity_ec();
    old.sig = key(1)
        .sign(Label::List, &old.body.encode().unwrap())
        .unwrap();
    bob.check_contact(old).unwrap();
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    say(&mut alice, BOB, b"new phone").await;
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"new phone".to_vec())]
    );
    assert_eq!(bob.held_list_version(ALICE), Some(2));
    assert_eq!(bob.dropped_unchecked(), 0);
}

/// The largest message a send accepts still goes, as the first message to a
/// checked phone (a handshake, with the list attached) and after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_message_still_fits_with_a_list_attached() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = checked_pair(&run).await;
    let big = vec![b'x'; tacenta_client::MAX_MESSAGE_BYTES];
    assert_eq!(alice.attaches_list_to(BOB), Some(true));
    say(&mut alice, BOB, &big).await;
    let got = read(&mut bob).await;
    assert_eq!(got.len(), 1, "the first message arrived");
    assert_eq!(got[0].1.len(), big.len());
    say(&mut bob, ALICE, b"ok").await;
    read(&mut alice).await;
    alice.publish_next_list_by(&chip(1)).await.unwrap();
    say(&mut alice, BOB, &big).await;
    assert_eq!(
        read(&mut bob).await.len(),
        1,
        "and with a newer list attached"
    );
}
