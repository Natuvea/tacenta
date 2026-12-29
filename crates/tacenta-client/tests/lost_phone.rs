//! Decision 0162, increment 13, against the in-process server: moving the
//! account to a new phone with the secret words alone, the old phone lost.
//! The words bind the new phone with no password; it signs a first list
//! naming only itself and the card signs the `Recover`. The server then
//! lists only the new phone. A friend whose send is refused fetches the
//! list and holds: nothing is sent and what is typed waits, until a person
//! checks again; then it goes. The old phone and the computer find the
//! recovery and stop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, DefaultClient, DeviceAddr, Error, FrameTamper, LinkOutcome, SecureStore,
    SecureStoreError, SoftwareAccountSigner, StateSink,
};
use tacenta_devicelist::{RecoveryWords, Role, SoftwareAccountKey, deployment_id};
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

fn deployment() -> [u8; 32] {
    deployment_id("test.example")
}

fn key(seed: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap()
}

/// Sign `who` up as a phone: new words, typed back, then the first list.
async fn sign_up(who: &mut DefaultClient, seed: u8) {
    sign_up_at(who, seed, minutes_now()).await;
}

/// [`sign_up`] with the first list dated `clock`, which the client keeps.
async fn sign_up_at(who: &mut DefaultClient, seed: u8, clock: u64) {
    who.set_contact_clock(Some(clock));
    let (account, words) = who.new_account_words();
    let typed = words.words();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    assert_eq!(again.words(), words.words(), "typed back");
    who.publish_first_list(deployment(), account, &again, &key(seed))
        .await
        .unwrap();
}

/// The real clock in minutes: the server unlists a computer 14 days after
/// its list's date by its own clock, so lists here are dated now.
fn minutes_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

fn chip(seed: u8) -> SoftwareAccountSigner {
    SoftwareAccountSigner::from_scalar(&[seed; 32]).unwrap()
}

impl Running {
    /// A second device for `user`: the server assigns its number.
    async fn computer(&self, user: &str) -> DefaultClient {
        DefaultClient::sign_in(&AccountConfig {
            device: 0,
            ..self.cfg(user)
        })
        .await
        .unwrap()
    }
}

/// Run both sides' polls a few times.
async fn exchange(a: &mut DefaultClient, b: &mut DefaultClient) {
    for _ in 0..3 {
        for who in [&mut *a, &mut *b] {
            let _ = tokio::time::timeout(Duration::from_millis(300), who.drain()).await;
        }
    }
}

/// Alice's phone (chip 1) with its words, a linked computer, and Bob
/// checked both ways.
async fn alice_with_computer_and_bob(
    run: &Running,
) -> (DefaultClient, DefaultClient, DefaultClient, Vec<String>) {
    let mut phone = run.sign_in("alice").await;
    phone.set_contact_clock(Some(minutes_now()));
    let (account, words) = phone.new_account_words();
    let typed: Vec<String> = words.words().iter().map(|w| (*w).to_owned()).collect();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    phone
        .publish_first_list(deployment(), account, &again, &key(1))
        .await
        .unwrap();
    let mut computer = run.computer("alice").await;
    let code = computer.begin_link(deployment()).unwrap();
    phone.start_link(&code).await.unwrap();
    exchange(&mut computer, &mut phone).await;
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    phone
        .check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.check_by_scan(&phone.verify_code().unwrap(), "acme/alice")
        .unwrap();
    exchange(&mut computer, &mut phone).await;
    (phone, computer, bob, typed)
}

/// The card the words typed make.
fn card(typed: &[String]) -> Arc<tacenta_devicelist::RecoveryKey> {
    Arc::new(RecoveryWords::parse_alone(typed).unwrap().recovery_key())
}

/// A new phone bound by the words typed, not yet the account.
async fn bound_by_words(run: &Running, typed: &[String]) -> DefaultClient {
    let recovery = card(typed);
    let mut new = DefaultClient::sign_in_by_words(
        &AccountConfig {
            device: 0,
            password: String::new(),
            ..run.cfg("alice")
        },
        recovery,
    )
    .await
    .unwrap();
    new.set_contact_clock(Some(minutes_now()));
    new
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_words_alone_move_the_account_and_friends_hold_until_checked() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut old, mut computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = old.own_list().unwrap().clone();
    // Bob has written to Alice before, so he holds her devices' numbers.
    bob.send(&DeviceAddr::new("acme/alice", 1), b"before")
        .await
        .unwrap();
    let got = read(&mut old).await;
    assert!(got.iter().any(|(_, m)| m == b"before"), "{got:?}");

    let mut new = bound_by_words(&run, &typed).await;
    let recovery = card(&typed);
    new.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    let list = new.own_list().unwrap().clone();
    assert_eq!(list.body.version, 1);
    assert_eq!(list.body.account, before.body.account);
    assert_eq!(list.body.recovery, before.body.recovery);
    assert_ne!(list.body.account_key, before.body.account_key);
    assert_eq!(list.body.devices.len(), 1);
    assert_eq!(list.body.devices[0].ident, new.identity_ec());
    assert_eq!(list.body.devices[0].role, Role::Phone);
    assert!(new.checked_users().is_empty(), "nothing is copied");
    // Called again, it is refused: this phone is the account already.
    assert!(
        new.recover_here(deployment(), &recovery, &chip(9))
            .await
            .is_err()
    );

    // The old phone finds the recovery and wipes; it sends nothing more.
    old.advance_contact_clock(2);
    let _ = read(&mut old).await;
    assert!(old.moved_away());
    assert!(matches!(
        old.send(bob.address(), b"still me?").await.unwrap_err(),
        Error::Directory(tacenta_client::DirResponse::Unregistered)
    ));
    // The computer finds it too and signs out, as by its phone.
    computer.advance_contact_clock(2);
    computer.check_still_listed().await.unwrap();
    assert_eq!(
        computer.computer_state(),
        Some(tacenta_client::ComputerState::Removed)
    );

    // Bob's send is refused at every old device: he fetches the list, the
    // card's recovery holds Alice, and the message waits under its id.
    assert!(!bob.checked().iter().any(|c| c.held));
    bob.send(&DeviceAddr::new("acme/alice", 1), b"one")
        .await
        .unwrap();
    bob.send(&DeviceAddr::new("acme/alice", 1), b"two")
        .await
        .unwrap();
    let alice = bob
        .checked()
        .into_iter()
        .find(|c| c.user == "acme/alice")
        .unwrap();
    assert!(alice.held, "held");
    assert!(
        bob.alerts().iter().any(|a| a.kind
            == tacenta_client::AlertKind::NewPhone {
                user: "acme/alice".into()
            }),
        "{:?}",
        bob.alerts()
    );
    assert_eq!(
        bob.checked_contact("acme/alice").unwrap().account_key(),
        &before.body.account_key,
        "the new key is not adopted without a check"
    );
    // Nothing reaches the new phone while held, however long Bob polls.
    let _ = read(&mut bob).await;
    let at_new = read(&mut new).await;
    assert!(at_new.is_empty(), "{at_new:?}");

    // They meet and scan each other's codes: the hold ends, and what
    // waited goes, in order.
    bob.check_by_scan(&new.verify_code().unwrap(), "acme/alice")
        .unwrap();
    new.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    assert!(!bob.checked().iter().any(|c| c.held));
    let _ = read(&mut bob).await;
    let at_new: Vec<Vec<u8>> = read(&mut new).await.into_iter().map(|(_, m)| m).collect();
    assert_eq!(at_new, vec![b"one".to_vec(), b"two".to_vec()]);
    // And the new phone reaches Bob.
    new.send(bob.address(), b"it's me").await.unwrap();
    let got = read(&mut bob).await;
    assert!(
        got.iter()
            .any(|(from, m)| from == "acme/alice" && m == b"it's me"),
        "{got:?}"
    );
}

/// The server took the recovery and its answer was lost: tried again, the
/// phone finds its own list there and is the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_whose_answer_was_lost_is_finished_on_the_next_try() {
    let run = Running::start(&["alice", "bob"]).await;
    let (_old, _computer, _bob, typed) = alice_with_computer_and_bob(&run).await;
    let recovery = card(&typed);
    let mut new = bound_by_words(&run, &typed).await;
    new.tamper_frames(FrameTamper {
        lose_answer: true,
        ..FrameTamper::default()
    });
    let lost = new.recover_here(deployment(), &recovery, &chip(9)).await;
    assert!(lost.is_err() && new.own_list().is_none());
    new.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    let list = new.own_list().unwrap();
    assert_eq!(list.body.version, 1, "the list first published");
    assert_eq!(list.body.devices[0].ident, new.identity_ec());
}

/// A recovery the card did not sign (someone with Alice's username, bound
/// some other way, or a server inventing one) is refused by the server and
/// would be by every friend: nobody holds, and the old phone stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_the_card_did_not_sign_moves_nothing() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut old, _computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = old.own_list().unwrap().clone();
    let mut new = bound_by_words(&run, &typed).await;
    new.tamper_frames(FrameTamper {
        move_card: Some([77; 32]),
        ..FrameTamper::default()
    });
    let recovery = card(&typed);
    let refused = new
        .recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            Error::Directory(tacenta_directory::DirResponse::ListRefused(7))
        ),
        "{refused:?}"
    );
    assert!(new.own_list().is_none());
    old.advance_contact_clock(2);
    bob.send(&DeviceAddr::new("acme/alice", 1), b"still you")
        .await
        .unwrap();
    let got = read(&mut old).await;
    assert!(got.iter().any(|(_, m)| m == b"still you"), "{got:?}");
    assert!(!old.moved_away());
    assert_eq!(old.own_list(), Some(&before));
    assert!(!bob.checked().iter().any(|c| c.held));
}

/// What waits for a held person is saved: a restart keeps it, and it goes
/// after the check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_waits_for_a_held_friend_survives_a_restart() {
    let run = Running::start(&["alice", "bob"]).await;
    let (_old, _computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    bob.attach_secure_store(store.clone()).unwrap();
    let mut new = bound_by_words(&run, &typed).await;
    let recovery = card(&typed);
    new.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    bob.send(&DeviceAddr::new("acme/alice", 1), b"kept")
        .await
        .unwrap();
    assert!(bob.checked().iter().any(|c| c.held));
    let saved = bob.export_state_sealed().await.unwrap();
    drop(bob);
    let mut bob = DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &saved, store)
        .await
        .unwrap();
    assert!(bob.checked().iter().any(|c| c.held), "still held");
    bob.check_by_scan(&new.verify_code().unwrap(), "acme/alice")
        .unwrap();
    new.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    let _ = read(&mut bob).await;
    let at_new = read(&mut new).await;
    assert!(at_new.iter().any(|(_, m)| m == b"kept"), "{at_new:?}");
}

/// A message to a held person that could not be saved was reported as not
/// sent, so it does not go after the check either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_for_a_held_friend_that_was_not_saved_is_not_sent() {
    struct Disk(AtomicBool);
    impl StateSink for Disk {
        fn save(&self, _: &[u8]) -> Result<(), String> {
            if self.0.load(Ordering::SeqCst) {
                return Err("disk full".into());
            }
            Ok(())
        }
        fn load(&self) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    let run = Running::start(&["alice", "bob"]).await;
    let (_old, _computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let mut new = bound_by_words(&run, &typed).await;
    let recovery = card(&typed);
    new.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    bob.attach_secure_store(Arc::new(TestStore(AtomicU64::new(0))))
        .unwrap();
    let disk = Arc::new(Disk(AtomicBool::new(false)));
    bob.set_state_sink(disk.clone()).await.unwrap();
    let alice = DeviceAddr::new("acme/alice", 1);
    bob.send(&alice, b"kept").await.unwrap();
    assert!(bob.checked().iter().any(|c| c.held));
    disk.0.store(true, Ordering::SeqCst);
    let refused = bob.send(&alice, b"refused").await.unwrap_err();
    assert!(matches!(refused, Error::StateSink(_)), "{refused:?}");
    disk.0.store(false, Ordering::SeqCst);

    bob.check_by_scan(&new.verify_code().unwrap(), "acme/alice")
        .unwrap();
    new.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    let _ = read(&mut bob).await;
    let at_new: Vec<Vec<u8>> = read(&mut new).await.into_iter().map(|(_, m)| m).collect();
    assert_eq!(at_new, [b"kept".to_vec()]);
}

/// A secure store in memory.
struct TestStore(AtomicU64);

impl SecureStore for TestStore {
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

/// Bob wrote to Alice's phone at list version 1, and meets her new phone
/// (also a version 1 list) before writing again: his first message after
/// the check reaches the new phone, not the old phone's number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_who_checks_the_new_phone_first_reaches_it_at_once() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut old = run.sign_in("alice").await;
    old.set_contact_clock(Some(minutes_now()));
    let (account, words) = old.new_account_words();
    let typed: Vec<String> = words.words().iter().map(|w| (*w).to_owned()).collect();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    old.publish_first_list(deployment(), account, &again, &key(1))
        .await
        .unwrap();
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    old.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.check_by_scan(&old.verify_code().unwrap(), "acme/alice")
        .unwrap();
    bob.send(&DeviceAddr::new("acme/alice", 1), b"before")
        .await
        .unwrap();
    let got = read(&mut old).await;
    assert!(got.iter().any(|(_, m)| m == b"before"), "{got:?}");

    let mut new = bound_by_words(&run, &typed).await;
    let recovery = card(&typed);
    new.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    assert_eq!(new.own_list().unwrap().body.version, 1);
    bob.check_by_scan(&new.verify_code().unwrap(), "acme/alice")
        .unwrap();
    new.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.send(&DeviceAddr::new("acme/alice", 1), b"after")
        .await
        .unwrap();
    let at_new = read(&mut new).await;
    assert!(at_new.iter().any(|(_, m)| m == b"after"), "{at_new:?}");
}

/// Someone who took Alice's card used it first; Alice, with the same card,
/// takes the account back the same way. Bob, held by the first recovery,
/// stays held until he checks the phone Alice holds now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_card_takes_the_account_back_after_someone_else_used_it() {
    let run = Running::start(&["alice", "bob"]).await;
    let (_old, _computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let recovery = card(&typed);
    let mut thief = bound_by_words(&run, &typed).await;
    thief
        .recover_here(deployment(), &recovery, &chip(66))
        .await
        .unwrap();
    bob.send(&DeviceAddr::new("acme/alice", 1), b"who has it?")
        .await
        .unwrap();
    assert!(bob.checked().iter().any(|c| c.held));

    let mut back = bound_by_words(&run, &typed).await;
    back.recover_here(deployment(), &recovery, &chip(9))
        .await
        .unwrap();
    let list = back.own_list().unwrap().clone();
    assert_eq!(list.body.devices[0].ident, back.identity_ec());
    // The thief's phone finds itself moved away in turn.
    thief.advance_contact_clock(2);
    let _ = read(&mut thief).await;
    assert!(thief.moved_away());
    // Bob is still held, and nothing he typed went to the thief.
    assert!(bob.checked().iter().any(|c| c.held));
    assert!(read(&mut thief).await.is_empty());
    bob.check_by_scan(&back.verify_code().unwrap(), "acme/alice")
        .unwrap();
    back.check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    let _ = read(&mut bob).await;
    let at_back = read(&mut back).await;
    assert!(
        at_back.iter().any(|(_, m)| m == b"who has it?"),
        "{at_back:?}"
    );
}
