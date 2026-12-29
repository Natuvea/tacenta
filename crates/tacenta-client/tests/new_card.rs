//! Decision 0162, increment 14, against the in-process server: a new secret
//! words card. The phone signs the next list with the new card's key in it,
//! and the old card signs the change; the server, friends and the computer
//! take it only with the old card's signature. Afterwards only the new
//! words move the account; a friend that missed the change follows it from
//! the directory's record.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, DefaultClient, DeviceAddr, Error, FrameTamper, LinkOutcome,
    SoftwareAccountSigner,
};
use tacenta_devicelist::{RecoveryWords, Signer as _, SoftwareAccountKey, deployment_id};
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

/// New words for a card: (the words, typed).
fn fresh_words(who: &DefaultClient) -> (RecoveryWords, Vec<String>) {
    let (_, words) = who.new_account_words();
    let typed = words.words().iter().map(|w| (*w).to_owned()).collect();
    (words, typed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_card_takes_the_old_cards_place_everywhere() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = phone.own_list().unwrap().clone();
    let old = card(&typed);
    assert!(phone.holds_card(&old).await);
    let (fresh, fresh_typed) = fresh_words(&phone);
    phone.new_card(&old, &fresh, &chip(1)).await.unwrap();
    let after = phone.own_list().unwrap().clone();
    assert_eq!(after.body.version, before.body.version + 1);
    assert_eq!(after.body.recovery, card(&fresh_typed).public());
    assert_eq!(after.body.account, before.body.account);
    assert_eq!(after.body.account_key, before.body.account_key);
    assert_eq!(after.body.devices, before.body.devices);
    assert!(!phone.holds_card(&old).await);
    // The same card again is refused, and so is the old one now.
    assert!(matches!(
        phone.new_card(&card(&fresh_typed), &fresh, &chip(1)).await,
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        phone.new_card(&old, &fresh_words(&phone).0, &chip(1)).await,
        Err(Error::InvalidArgument(_))
    ));

    // Bob takes it from the record when Alice's next message names a newer
    // list: the list it carries has no rotation signature of its own.
    assert_eq!(bob.held_card("acme/alice"), Some(before.body.recovery));
    phone.send(bob.address(), b"new card").await.unwrap();
    let got = read(&mut bob).await;
    assert!(got.iter().any(|(_, m)| m == b"new card"), "{got:?}");
    assert_eq!(bob.held_card("acme/alice"), Some(after.body.recovery));
    // The computer takes it from the record, by the old card.
    computer.advance_contact_clock(2);
    computer.check_still_listed().await.unwrap();
    assert_eq!(
        computer.own_list().unwrap().body.recovery,
        after.body.recovery
    );
    assert_eq!(
        computer.computer_state(),
        Some(tacenta_client::ComputerState::SignedIn)
    );

    // The old words bind nothing now.
    let refused = DefaultClient::sign_in_by_words(
        &AccountConfig {
            device: 0,
            password: String::new(),
            ..run.cfg("alice")
        },
        old.clone(),
    )
    .await;
    assert!(refused.is_err(), "the old card bound a phone");
    // The new words, which no longer make the account id, move the account:
    // the new phone learns the id from its list.
    assert_ne!(fresh.account(), before.body.account);
    let mut new = bound_by_words(&run, &fresh_typed).await;
    assert_eq!(
        new.list_by_card(deployment(), &card(&fresh_typed))
            .await
            .unwrap()
            .body
            .account,
        before.body.account
    );
    new.recover_here(deployment(), &card(&fresh_typed), &chip(9))
        .await
        .unwrap();
    assert_eq!(new.own_list().unwrap().body.account, before.body.account);
    bob.send(&DeviceAddr::new("acme/alice", 1), b"who?")
        .await
        .unwrap();
    assert!(
        bob.checked()
            .iter()
            .any(|c| c.user == "acme/alice" && c.held)
    );
}

/// The server took the new card and its answer was lost. Asked again with the
/// same words, the phone finds its own list there and keeps it: one card, not
/// a person holding words that open nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_card_whose_answer_was_lost_is_taken_on_the_next_try() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, _computer, _bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = phone.own_list().unwrap().clone();
    let old = card(&typed);
    let (fresh, fresh_typed) = fresh_words(&phone);
    phone.tamper_frames(FrameTamper {
        lose_answer: true,
        ..FrameTamper::default()
    });
    assert!(phone.new_card(&old, &fresh, &chip(1)).await.is_err());
    assert_eq!(phone.own_list(), Some(&before), "not known to be taken");
    // Other new words now are not what the server holds: refused.
    let others = fresh_words(&phone).0;
    assert!(phone.new_card(&old, &others, &chip(1)).await.is_err());
    phone.new_card(&old, &fresh, &chip(1)).await.unwrap();
    let after = phone.own_list().unwrap().clone();
    assert_eq!(after.body.version, before.body.version + 1, "one new list");
    assert_eq!(after.body.recovery, card(&fresh_typed).public());
    assert!(phone.holds_card(&card(&fresh_typed)).await && !phone.holds_card(&old).await);
    // The words the person now holds are the ones that move the account.
    let mut new = bound_by_words(&run, &fresh_typed).await;
    new.recover_here(deployment(), &card(&fresh_typed), &chip(9))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_card_needs_the_old_one_and_the_phone() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = phone.own_list().unwrap().clone();
    let (fresh, _) = fresh_words(&phone);
    // Another card's words.
    let (_, other) = bob.new_account_words();
    let other = Arc::new(other.recovery_key());
    assert!(!phone.holds_card(&other).await);
    assert!(matches!(
        phone.new_card(&other, &fresh, &chip(1)).await,
        Err(Error::InvalidArgument(_))
    ));
    // Another account key.
    assert!(matches!(
        phone.new_card(&card(&typed), &fresh, &chip(7)).await,
        Err(Error::InvalidArgument(_))
    ));
    // On the computer.
    assert!(matches!(
        computer.new_card(&card(&typed), &fresh, &chip(1)).await,
        Err(Error::NeedsPhone)
    ));
    // A change the old card did not sign: the server refuses it.
    phone.tamper_frames(FrameTamper {
        move_card: Some([77; 32]),
        ..FrameTamper::default()
    });
    assert!(matches!(
        phone.new_card(&card(&typed), &fresh, &chip(1)).await,
        Err(Error::Directory(
            tacenta_directory::DirResponse::ListRefused(_)
        ))
    ));
    phone.tamper_frames(FrameTamper::default());
    assert_eq!(phone.own_list().unwrap(), &before);
    // Nothing moved: Bob and the computer keep the old card, and the old
    // words still recover.
    phone.send(bob.address(), b"still").await.unwrap();
    let _ = read(&mut bob).await;
    assert_eq!(bob.held_card("acme/alice"), Some(before.body.recovery));
    computer.advance_contact_clock(2);
    computer.check_still_listed().await.unwrap();
    assert_eq!(
        computer.own_list().unwrap().body.recovery,
        before.body.recovery
    );
    let mut new = bound_by_words(&run, &typed).await;
    new.recover_here(deployment(), &card(&typed), &chip(9))
        .await
        .unwrap();
}

/// R14 with a missed card change: Bob never hears of the new card, then
/// the account is recovered with it. Bob's refused send fetches the record,
/// whose log holds the rotation before the recovery, so he follows both
/// and holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_that_missed_the_new_card_follows_it_from_the_record() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, _computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    bob.send(phone.address(), b"hi").await.unwrap();
    let _ = read(&mut phone).await;
    let (fresh, fresh_typed) = fresh_words(&phone);
    phone
        .new_card(&card(&typed), &fresh, &chip(1))
        .await
        .unwrap();
    let old_card = bob.held_card("acme/alice");
    let mut new = bound_by_words(&run, &fresh_typed).await;
    new.recover_here(deployment(), &card(&fresh_typed), &chip(9))
        .await
        .unwrap();
    assert_eq!(bob.held_card("acme/alice"), old_card, "Bob missed it");
    bob.send(&DeviceAddr::new("acme/alice", 1), b"there?")
        .await
        .unwrap();
    assert!(
        bob.checked()
            .iter()
            .any(|c| c.user == "acme/alice" && c.held)
    );
    assert_eq!(
        bob.held_card("acme/alice"),
        Some(new.own_list().unwrap().body.recovery)
    );
}

/// The computer takes a new card only from the record, by the old card: a
/// list in the phone's records that changes the card, signed by the account
/// key alone, changes nothing there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_cannot_change_the_computers_card() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, _bob, _typed) = alice_with_computer_and_bob(&run).await;
    let held = phone.own_list().unwrap().clone();
    let mut body = held.body.clone();
    body.version += 1;
    body.recovery = SoftwareAccountKey::from_scalar(&[66; 32]).unwrap().public();
    let sig = key(1)
        .sign(tacenta_devicelist::Label::List, &body.encode().unwrap())
        .unwrap();
    let forged = tacenta_devicelist::SignedList { body, sig };
    assert!(forged.self_signed());
    let at = computer.address().clone();
    phone.send_records_for_tests(&at, forged).await.unwrap();
    let _ = read(&mut computer).await;
    assert_eq!(computer.own_list().unwrap(), &held);
}

/// The engine itself makes no new card while the words are only on the
/// phone (increment 14b), even with the kept card as the old one: the new
/// card waits for the backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_new_card_before_the_backup() {
    let run = Running::start(&["alice"]).await;
    let mut alice = run.sign_in("alice").await;
    alice
        .sign_up_first_list(deployment(), &chip(1))
        .await
        .unwrap();
    let kept = alice.kept_words(&chip(1)).unwrap();
    let (fresh, _) = fresh_words(&alice);
    let refused = alice.new_card(&kept.recovery_key(), &fresh, &chip(1)).await;
    assert!(
        matches!(&refused, Err(Error::InvalidArgument(m)) if m.contains("back up")),
        "{refused:?}"
    );
    assert_eq!(
        alice.own_list().unwrap().body.recovery,
        kept.recovery_key().public()
    );
}
