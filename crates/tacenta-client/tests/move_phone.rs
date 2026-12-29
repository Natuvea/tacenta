//! Decision 0162, increment 12, against the in-process server: moving the
//! account to a new phone with the old phone and the secret words. The
//! words bind the new phone with no password; it shows a phone code; the
//! old phone scans it at "Move to a new phone", its person types the six
//! numbers, and it approves the new phone's sealed proposal. The new phone
//! publishes the handover with both signatures and takes the records. The
//! old phone wipes itself only once it sees the move published. A friend
//! takes the handover from the new phone's first message, and the computer
//! follows it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, DefaultClient, DeviceAddr, Error, ErrorKind, FrameTamper, LinkOutcome,
    SoftwareAccountSigner,
};
use tacenta_devicelist::{LinkError, RecoveryWords, Role, SoftwareAccountKey, deployment_id};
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

/// The new phone, bound by the words typed.
async fn new_phone(run: &Running, typed: &[String]) -> (DefaultClient, String) {
    let recovery = Arc::new(RecoveryWords::parse_alone(typed).unwrap().recovery_key());
    let mut new = DefaultClient::sign_in_by_words(
        &AccountConfig {
            device: 0,
            password: String::new(),
            ..run.cfg("alice")
        },
        recovery.clone(),
    )
    .await
    .unwrap();
    // The words make the card; the account id comes from its list.
    let account = new
        .list_by_card(deployment(), &recovery)
        .await
        .unwrap()
        .body
        .account;
    let code = new.begin_move(deployment(), account, recovery).unwrap();
    (new, code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_phone_and_the_words_move_the_account_to_a_new_phone() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut old, mut computer, mut bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = old.own_list().unwrap().clone();
    let (mut new, code) = new_phone(&run, &typed).await;
    assert!(code.starts_with("TACENTA-LINK:"));
    assert_ne!(new.address(), old.address());

    // "Add a computer" refuses a phone's code; "Move to a new phone" takes it.
    assert!(matches!(
        old.start_link(&code).await.unwrap_err(),
        Error::Link(LinkError::WrongCodeType)
    ));
    old.start_move(&code).await.unwrap();
    exchange(&mut new, &mut old).await;
    assert!(!old.link_ready(), "no proposal yet");
    // One glance on the new phone: the proposal goes, sealed.
    assert!(!new.finish_move(&chip(9)).await.unwrap());
    exchange(&mut new, &mut old).await;
    assert!(old.link_ready());
    let digits = new.link_digits().unwrap();
    assert_eq!(
        old.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    exchange(&mut new, &mut old).await;
    // Approved but not yet published: the old phone is still the account
    // (a server that delays publication delays the wipe, never the other
    // way round).
    assert!(!old.moved_away());
    assert_eq!(old.own_list(), Some(&before));
    assert!(new.finish_move(&chip(9)).await.unwrap());

    let list = new.own_list().unwrap().clone();
    assert_eq!(list.body.version, before.body.version + 1);
    assert_eq!(list.body.recovery, before.body.recovery);
    assert_ne!(list.body.account_key, before.body.account_key);
    let phones: Vec<_> = list
        .body
        .devices
        .iter()
        .filter(|d| d.role == Role::Phone)
        .map(|d| d.ident)
        .collect();
    assert_eq!(phones, vec![new.identity_ec()]);
    assert!(
        list.body
            .devices
            .iter()
            .any(|d| d.ident == computer.identity_ec() && d.role == Role::Computer)
    );
    assert_eq!(new.checked_users(), vec!["acme/bob".to_owned()]);
    assert_eq!(new.linked_computer(), Some(computer.address().clone()));

    // The old phone sees itself gone and wipes; it sends nothing more.
    let _ = read(&mut old).await;
    assert!(old.moved_away());
    assert!(matches!(
        old.send(bob.address(), b"still me?").await.unwrap_err(),
        Error::Directory(tacenta_client::DirResponse::Unregistered)
    ));

    // Bob takes the handover from the new phone's first message.
    new.send(bob.address(), b"new phone, same me")
        .await
        .unwrap();
    let got = read(&mut bob).await;
    assert!(
        got.iter()
            .any(|(from, m)| from == "acme/alice" && m == b"new phone, same me"),
        "{got:?}"
    );
    assert_eq!(
        bob.checked_contact("acme/alice").unwrap().account_key(),
        &list.body.account_key
    );
    // And Bob's reply reaches the new phone and the computer.
    bob.send(&DeviceAddr::new("acme/alice", 1), b"hi both")
        .await
        .unwrap();
    let at_new = read(&mut new).await;
    assert!(at_new.iter().any(|(_, m)| m == b"hi both"), "{at_new:?}");
    // The computer follows the handover the new phone's records carry,
    // and reads Bob too.
    let at_computer = read(&mut computer).await;
    assert_eq!(computer.own_list(), Some(&list), "the computer followed");
    assert!(
        at_computer.iter().any(|(_, m)| m == b"hi both"),
        "{at_computer:?}"
    );
}

/// The server took the move and its answer was lost: the next try finds this
/// phone's list there, and the move is done with the friends it was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_whose_answer_was_lost_is_finished_on_the_next_try() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut old, computer, _bob, typed) = alice_with_computer_and_bob(&run).await;
    let version = old.own_list().unwrap().body.version;
    let (mut new, code) = new_phone(&run, &typed).await;
    old.start_move(&code).await.unwrap();
    exchange(&mut new, &mut old).await;
    assert!(!new.finish_move(&chip(9)).await.unwrap());
    exchange(&mut new, &mut old).await;
    let digits = new.link_digits().unwrap();
    old.confirm_link(&digits, &chip(1)).await.unwrap();
    exchange(&mut new, &mut old).await;
    new.tamper_frames(FrameTamper {
        lose_answer: true,
        ..FrameTamper::default()
    });
    assert!(new.finish_move(&chip(9)).await.is_err());
    // Saved before it was published, so that an app stopped here comes back as
    // the account; the move itself is not known to be done yet.
    assert!(new.own_list().is_some());
    assert!(new.finish_move(&chip(9)).await.unwrap());
    assert_eq!(new.own_list().unwrap().body.version, version + 1);
    assert_eq!(new.checked_users(), ["acme/bob"]);
    assert_eq!(new.linked_computer(), Some(computer.address().clone()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_words_bind_nothing_and_another_accounts_words_move_nothing() {
    let run = Running::start(&["alice", "bob"]).await;
    let (_old, _computer, bob, _typed) = alice_with_computer_and_bob(&run).await;
    // Bob's words for Alice's username: refused at the server.
    let (_, bob_words) = bob.new_account_words();
    let refused = DefaultClient::sign_in_by_words(
        &AccountConfig {
            device: 0,
            password: String::new(),
            ..run.cfg("alice")
        },
        Arc::new(bob_words.recovery_key()),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(
            refused,
            Error::Provision(tacenta_transport::ProvisionOutcome::BadSession)
        ),
        "{refused:?}"
    );
}

/// The old phone refuses a proposal the card did not sign (someone with
/// the old phone's numbers but not the words), and one that drops the
/// computer: nothing is signed, sent or moved, and the link ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_phone_refuses_a_proposal_without_the_card_or_the_computer() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut old, _computer, _bob, typed) = alice_with_computer_and_bob(&run).await;
    let before = old.own_list().unwrap().clone();
    for tamper in [
        FrameTamper {
            move_card: Some([77; 32]),
            ..FrameTamper::default()
        },
        FrameTamper {
            move_drop_computer: true,
            ..FrameTamper::default()
        },
    ] {
        let (mut new, code) = new_phone(&run, &typed).await;
        new.tamper_frames(tamper);
        old.start_move(&code).await.unwrap();
        exchange(&mut new, &mut old).await;
        assert!(!new.finish_move(&chip(9)).await.unwrap());
        exchange(&mut new, &mut old).await;
        assert!(old.link_ready());
        let digits = new.link_digits().unwrap();
        let refused = old.confirm_link(&digits, &chip(1)).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidArgument, "{refused:?}");
        assert!(!old.link_ready(), "the link ended");
        exchange(&mut new, &mut old).await;
        assert!(
            !new.finish_move(&chip(9)).await.unwrap(),
            "no approval came"
        );
        assert_eq!(old.own_list(), Some(&before));
        assert!(!old.moved_away());
    }
}

/// The computer follows only a handover the held keys signed: a list under
/// another key, with a handover signed by keys that are not the account's
/// and the card's, changes nothing on it, whoever's message carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_computer_follows_no_handover_its_keys_did_not_sign() {
    use tacenta_devicelist::{Handover, HandoverBody, Label, SignedList, Signer as _};
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, _bob, _typed) = alice_with_computer_and_bob(&run).await;
    let held = computer.own_list().unwrap().clone();
    let mut body = held.body.clone();
    body.version += 1;
    body.account_key = key(55).public();
    let sig = key(55).sign(Label::List, &body.encode().unwrap()).unwrap();
    let forged = SignedList { body, sig };
    let hb = HandoverBody {
        deployment: held.body.deployment,
        account: held.body.account,
        user: held.body.user.clone(),
        old_key: held.body.account_key,
        new_key: forged.body.account_key,
        new_list: forged.body.digest().unwrap(),
    };
    let enc = hb.encode().unwrap();
    phone.tamper_frames(FrameTamper {
        attach: Some(forged),
        attach_handover: Some(Handover {
            acc_sig: key(55).sign(Label::Handover, &enc).unwrap(),
            rec_sig: key(56).sign(Label::Handover, &enc).unwrap(),
            body: hb,
        }),
        ..FrameTamper::default()
    });
    phone
        .send(computer.address(), b"follow this")
        .await
        .unwrap();
    let _ = read(&mut computer).await;
    assert_eq!(computer.own_list(), Some(&held));
}
