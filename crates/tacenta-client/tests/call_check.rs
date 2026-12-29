//! Decision 0162, increment 7, against the in-process server: checking
//! someone on a video call. Both people start; their phones swap lists and
//! show the same six numbers; each types what the other read out, and a
//! match checks the other person. A mismatch may be typed once more; a
//! second one leaves only scanning, as do three runs without a match and a
//! reveal that breaks its commitment. Starting again breaks nothing. Check
//! messages from anyone not being checked, or after 10 minutes, are
//! dropped.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, CallOutcome, CheckedBy, DefaultClient, DeviceAddr, ErrorKind, FrameTamper, Met,
    SecureStore, SecureStoreError,
};
use tacenta_devicelist::{RecoveryWords, SoftwareAccountKey, deployment_id};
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

/// Both read until each shows its numbers (or a few rounds pass).
async fn swap(a: &mut DefaultClient, b: &mut DefaultClient, a_user: &str, b_user: &str) {
    for _ in 0..4 {
        read(b).await;
        read(a).await;
        if a.call_check_code(b_user).is_some() && b.call_check_code(a_user).is_some() {
            return;
        }
    }
}

async fn phones(run: &Running) -> (DefaultClient, DefaultClient) {
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    (alice, bob)
}

/// Alice (whose name sorts first) and Bob each start; both see the same six
/// numbers; each types what the other read out; then they can talk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_check_with_matching_numbers_checks_both() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code = alice.call_check_code(BOB).expect("alice's numbers");
    assert_eq!(bob.call_check_code(ALICE).as_deref(), Some(code.as_str()));
    assert_eq!(code.len(), 6);
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    assert_eq!(
        bob.confirm_call_check(ALICE, &spaced).unwrap(),
        CallOutcome::Checked
    );
    assert_eq!(
        alice.confirm_call_check(BOB, &code).unwrap(),
        CallOutcome::Checked
    );
    assert_eq!(alice.checked_users(), vec![BOB.to_owned()]);
    assert_eq!(bob.checked_users(), vec![ALICE.to_owned()]);
    // Noted as a call, on video, on the contacts' clock's day.
    let noted = alice.checked();
    assert_eq!(noted[0].by, Some(CheckedBy::Call));
    assert_eq!(noted[0].met, Some(Met::Video));
    assert_eq!(noted[0].on.as_deref(), Some("1973-10-20"));
    alice.send(&DeviceAddr::new(BOB, 1), b"hi").await.unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"hi".to_vec())]
    );
}

/// Bob starts first; Alice's open, sent before Bob's phone listened, is
/// not needed: his ready brings it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn either_person_may_start_first() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    bob.start_call_check(ALICE).await.unwrap();
    read(&mut alice).await; // Bob's ready arrives before Alice starts: dropped.
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code = alice.call_check_code(BOB).expect("alice's numbers");
    assert_eq!(bob.call_check_code(ALICE), Some(code));
}

/// Wrong numbers: typed again once, then the check ends and only scanning
/// works for that person. Nobody is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn numbers_that_do_not_match_twice_leave_only_scanning() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code: u32 = bob.call_check_code(ALICE).unwrap().parse().unwrap();
    let wrong = format!("{:06}", (code + 1) % 1_000_000);
    let typo = bob.confirm_call_check(ALICE, "12345").unwrap_err();
    assert_eq!(
        typo.kind(),
        ErrorKind::InvalidArgument,
        "not six digits is not a try"
    );
    assert_eq!(
        bob.confirm_call_check(ALICE, &wrong).unwrap(),
        CallOutcome::TryAgain
    );
    assert_eq!(
        bob.confirm_call_check(ALICE, &wrong).unwrap(),
        CallOutcome::NoMatch
    );
    assert!(bob.checked_users().is_empty());
    assert_eq!(bob.call_check_code(ALICE), None);
    let again = bob.start_call_check(ALICE).await.unwrap_err();
    assert_eq!(again.kind(), ErrorKind::InvalidArgument);
    // Scanning still works, and a scan lets a call check run again.
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    assert_eq!(bob.checked_users(), vec![ALICE.to_owned()]);
    bob.start_call_check(ALICE).await.unwrap();
}

/// "Only scanning" is kept in the saved state: the same phone, restored
/// from it, still refuses a call check with that person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_scanning_survives_a_restore() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    bob.attach_secure_store(store.clone()).unwrap();
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code: u32 = bob.call_check_code(ALICE).unwrap().parse().unwrap();
    let wrong = format!("{:06}", (code + 1) % 1_000_000);
    bob.confirm_call_check(ALICE, &wrong).unwrap();
    assert_eq!(
        bob.confirm_call_check(ALICE, &wrong).unwrap(),
        CallOutcome::NoMatch
    );
    let sealed = bob.export_state_sealed().await.unwrap();
    drop(bob);

    let mut bob = DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &sealed, store)
        .await
        .unwrap();
    bob.set_contact_clock(Some(2_000_000));
    let again = bob.start_call_check(ALICE).await.unwrap_err();
    assert_eq!(again.kind(), ErrorKind::InvalidArgument);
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

/// Aaron starts a check with Bob, who did not start one with him. Aaron's
/// name sorts first, so he sends an open: it is dropped, and does not touch
/// the check Bob is running with Alice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_nobody_started_is_ignored() {
    let run = Running::start(&["alice", "bob", "aaron"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    let mut aaron = run.sign_in("aaron").await;
    sign_up(&mut aaron, 3).await;
    bob.start_call_check(ALICE).await.unwrap();
    aaron.start_call_check(BOB).await.unwrap();
    read(&mut bob).await;
    read(&mut aaron).await;
    assert_eq!(bob.call_check_code("acme/aaron"), None);
    assert_eq!(aaron.call_check_code(BOB), None, "bob never answered");
    // Bob's check with Alice is unaffected.
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    assert!(bob.call_check_code(ALICE).is_some());
    assert_eq!(bob.call_check_code(ALICE), alice.call_check_code(BOB));
}

/// More than 10 minutes after Bob started, Alice's messages are dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_is_taken_only_for_ten_minutes() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    bob.start_call_check(ALICE).await.unwrap();
    bob.set_contact_clock(Some(2_000_000 + 11));
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    assert_eq!(bob.call_check_code(ALICE), None);
    assert_eq!(alice.call_check_code(BOB), None);
}

/// A name nobody has is "not found", as sending to it is, and nothing is
/// left running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_with_nobody_is_not_found() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, _bob) = phones(&run).await;
    let missing = alice.start_call_check("acme/nobody").await.unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::NotFound);
    assert_eq!(alice.call_check_code("acme/nobody"), None);
    let none = alice
        .confirm_call_check("acme/nobody", "123456")
        .unwrap_err();
    assert_eq!(none.kind(), ErrorKind::InvalidArgument);
}

/// A phone cannot check its own user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_cannot_check_itself() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, _bob) = phones(&run).await;
    let own = alice.start_call_check(ALICE).await.unwrap_err();
    assert_eq!(own.kind(), ErrorKind::InvalidArgument);
}

/// Alice starts again after Bob answered her first open (she tapped twice,
/// or her app restarted). Bob's phone is not locked, and both show the same
/// numbers (finding 1 of the read of increments 5-7).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initiator_starting_again_breaks_nothing() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    read(&mut bob).await; // Bob answers the first open.
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code = alice.call_check_code(BOB).expect("alice's numbers");
    assert_eq!(bob.call_check_code(ALICE), Some(code.clone()));
    assert_eq!(
        bob.confirm_call_check(ALICE, &code).unwrap(),
        CallOutcome::Checked
    );
}

/// Bob starts again after answering. His phone never shows numbers other
/// than Alice's: it shows none, and Alice starting again gives both the
/// same ones (finding 2 of the read of increments 5-7).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_responder_starting_again_never_shows_other_numbers() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    read(&mut bob).await; // Bob answers the first open.
    bob.start_call_check(ALICE).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    assert!(alice.call_check_code(BOB).is_some());
    assert_eq!(bob.call_check_code(ALICE), None, "none, never other ones");
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    let code = alice.call_check_code(BOB).expect("alice's numbers");
    assert_eq!(bob.call_check_code(ALICE), Some(code));
}

/// Each run counts, finished or not: after three without a match only
/// scanning works, so a server in the middle that quietly stops the checks
/// it would lose gets three chances, not as many as the people have
/// patience for (finding 3). The count is kept in the saved state, and a
/// scan starts it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_runs_without_a_match_leave_only_scanning() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let bob = run.sign_in("bob").await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    alice.attach_secure_store(store.clone()).unwrap();
    sign_up(&mut alice, 1).await;
    let mut bob = bob;
    sign_up(&mut bob, 2).await;
    // Bob never starts: Alice's opens reach nobody listening.
    alice.start_call_check(BOB).await.unwrap();
    alice.start_call_check(BOB).await.unwrap();
    let sealed = alice.export_state_sealed().await.unwrap();
    drop(alice);
    let mut alice = DefaultClient::sign_in_with_state_sealed(&run.cfg("alice"), &sealed, store)
        .await
        .unwrap();
    alice.set_contact_clock(Some(2_000_000));
    alice.start_call_check(BOB).await.unwrap();
    let fourth = alice.start_call_check(BOB).await.unwrap_err();
    assert_eq!(fourth.kind(), ErrorKind::InvalidArgument);
    // A scan checks Bob, and call checks may run again.
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    alice.start_call_check(BOB).await.unwrap();
}

/// The responder counts too: each new open it answers is a run, and past
/// three it answers no more, whatever the other phone's count says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_responder_answers_three_runs_at_most() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    bob.start_call_check(ALICE).await.unwrap();
    for _ in 0..3 {
        alice.start_call_check(BOB).await.unwrap();
        swap(&mut alice, &mut bob, ALICE, BOB).await;
        assert!(bob.call_check_code(ALICE).is_some(), "answered");
    }
    // Alice's own count starts again after a scan; Bob's does not.
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    alice.start_call_check(BOB).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    assert_eq!(alice.call_check_code(BOB), None, "bob answered no fourth");
    let again = bob.start_call_check(ALICE).await.unwrap_err();
    assert_eq!(again.kind(), ErrorKind::InvalidArgument);
}

/// A reveal that does not open its commitment (a server in the middle that
/// chose the value late) ends the check, and only scanning works after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_commitment_leaves_only_scanning() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut alice, mut bob) = phones(&run).await;
    alice.tamper_frames(FrameTamper {
        break_reveal: true,
        ..FrameTamper::default()
    });
    alice.start_call_check(BOB).await.unwrap();
    bob.start_call_check(ALICE).await.unwrap();
    swap(&mut alice, &mut bob, ALICE, BOB).await;
    assert!(alice.call_check_code(BOB).is_some());
    assert_eq!(bob.call_check_code(ALICE), None, "no numbers to compare");
    let again = bob.start_call_check(ALICE).await.unwrap_err();
    assert_eq!(again.kind(), ErrorKind::InvalidArgument);
}
