//! Decision 0162, increment 3, end to end against the in-process server: with
//! the checked-contact rules on, a client sends only to an account a person
//! checked, opens a session only under a key that account's list names, and
//! drops unread any message from another key, before a key is touched.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, DefaultClient, DeviceAddr, Error, SecureStore, SecureStoreError,
};
use tacenta_devicelist::{Device, Label, ListBody, Role, SignedList, Signer, SoftwareAccountKey};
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

/// A one-phone list for `user` naming `phone`, signed by the account key
/// made from `seed`.
fn list(user: &str, seed: u8, phone: [u8; 33]) -> SignedList {
    let key = SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap();
    let recovery = SoftwareAccountKey::from_scalar(&[seed.wrapping_add(100); 32]).unwrap();
    let body = ListBody {
        deployment: [1; 32],
        account: [seed; 16],
        user: user.into(),
        version: 1,
        issued: 1_000,
        account_key: key.public(),
        recovery: recovery.public(),
        devices: vec![Device {
            ident: phone,
            role: Role::Phone,
        }],
    };
    let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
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

/// Nobody checked Bob: Alice cannot send to him, and nothing reaches him.
/// Once she checks his list, she can, and he reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_checked_account_is_sent_to() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    alice.require_checked_contacts();
    alice.set_contact_clock(Some(2_000));
    let to = DeviceAddr::new(BOB, 1);

    let refused = alice.send(&to, b"unchecked").await;
    assert!(
        matches!(refused, Err(Error::NotChecked(ref u)) if u == BOB),
        "{refused:?}"
    );
    assert!(read(&mut bob).await.is_empty(), "nothing was sent");

    alice
        .check_contact(list(BOB, 7, bob.identity_ec()))
        .unwrap();
    alice.send(&to, b"checked").await.unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"checked".to_vec())]
    );
}

/// Alice holds a list for Bob that names another key (a server's substitute
/// looks the same from here): the bundle the directory serves is refused as
/// an unexpected identity, no session is opened, and nothing reaches Bob.
/// With the list naming his real key, the same send goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_the_list_does_not_name_opens_no_session() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let carol = run.sign_in("carol").await;
    alice.require_checked_contacts();
    alice.set_contact_clock(Some(2_000));
    let to = DeviceAddr::new(BOB, 1);

    alice
        .check_contact(list(BOB, 7, carol.identity_ec()))
        .unwrap();
    let refused = alice.send(&to, b"to the wrong key").await;
    assert!(
        matches!(refused, Err(Error::UnexpectedIdentity(ref a)) if *a == to),
        "{refused:?}"
    );
    assert!(read(&mut bob).await.is_empty());

    alice
        .check_contact(list(BOB, 7, bob.identity_ec()))
        .unwrap();
    alice.send(&to, b"to the listed key").await.unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"to the listed key".to_vec())]
    );
}

/// Bob checks the rules on and holds Carol, not Alice. Alice's first
/// message is dropped unread: not shown, not reported, and Bob's prekey
/// store is byte-identical afterwards, so the one-time key it named is still
/// his. Once Bob checks Alice, her next message (which repeats the same
/// handshake) opens under that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_from_an_unlisted_key_is_dropped_before_any_key_is_used() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let carol = run.sign_in("carol").await;
    bob.require_checked_contacts();
    bob.set_contact_clock(Some(2_000));
    bob.check_contact(list("acme/carol", 9, carol.identity_ec()))
        .unwrap();
    let to = DeviceAddr::new(BOB, 1);
    let before = bob.prekey_store_bytes();

    alice.send(&to, b"first").await.unwrap();
    assert!(read(&mut bob).await.is_empty(), "not shown");
    assert!(bob.undecryptable().is_empty(), "not reported");
    assert_eq!(bob.dropped_unchecked(), 1);
    assert_eq!(bob.prekey_store_bytes(), before, "no key touched");

    bob.check_contact(list(ALICE, 8, alice.identity_ec()))
        .unwrap();
    alice.send(&to, b"second").await.unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"second".to_vec())]
    );
    assert_eq!(bob.dropped_unchecked(), 1);
}

/// Alice talks with Bob, then checks a list for him that no longer names
/// that key. Her unconfirmed message to that device leaves the outbox, she
/// cannot send over the session she holds, and a message arriving under it
/// is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_under_a_key_no_longer_listed_is_not_used() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let carol = run.sign_in("carol").await;
    alice.require_checked_contacts();
    alice.set_contact_clock(Some(2_000));
    alice
        .check_contact(list(BOB, 7, bob.identity_ec()))
        .unwrap();
    let to = DeviceAddr::new(BOB, 1);
    alice.send(&to, b"hello").await.unwrap();
    assert_eq!(read(&mut bob).await.len(), 1);

    assert_eq!(alice.unconfirmed_sends(), 1, "its receipt is not read yet");

    alice
        .check_contact(list(BOB, 7, carol.identity_ec()))
        .unwrap();
    assert_eq!(
        alice.unconfirmed_sends(),
        0,
        "nothing waits on an unlisted device"
    );
    let refused = alice.send(&to, b"again").await;
    assert!(
        matches!(refused, Err(Error::UnexpectedIdentity(_))),
        "{refused:?}"
    );
    bob.send(&DeviceAddr::new(ALICE, 1), b"reply")
        .await
        .unwrap();
    assert!(read(&mut alice).await.is_empty());
    // The reply, and Bob's receipt for "hello" with it.
    assert!(alice.dropped_unchecked() >= 1);
}

/// The rules and the checked contacts are in the sealed state (v10), which
/// a sign-in from it restores: the restored client still sends to the
/// checked account, still refuses an unchecked one, and still drops an
/// unlisted sender. Without the rules a sealed state stays v9, and with
/// them the unsealed export is refused. Its marker cannot be changed to v9
/// to drop the contacts and with them the rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rules_and_contacts_survive_a_sealed_restore() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let mut carol = run.sign_in("carol").await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    bob.attach_secure_store(store.clone()).unwrap();
    assert_eq!(
        &bob.export_state_sealed().await.unwrap()[..2],
        &[0xff, 0x09]
    );

    bob.require_checked_contacts();
    bob.check_contact(list(ALICE, 8, alice.identity_ec()))
        .unwrap();
    assert!(bob.export_state().await.is_err(), "kept only sealed");
    let sealed = bob.export_state_sealed().await.unwrap();
    assert_eq!(&sealed[..2], &[0xff, 0x0a]);
    drop(bob);
    let mut as_v9 = sealed.clone();
    as_v9[1] = 0x09;
    assert!(
        DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &as_v9, store.clone())
            .await
            .is_err(),
        "read as v9, without the rules"
    );

    let mut bob = DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &sealed, store)
        .await
        .unwrap();
    assert!(bob.checks_contacts());
    assert!(bob.checked_contact(ALICE).is_some());
    bob.set_contact_clock(Some(2_000));
    let refused = bob.send(&DeviceAddr::new("acme/carol", 1), b"x").await;
    assert!(matches!(refused, Err(Error::NotChecked(_))), "{refused:?}");

    let to = DeviceAddr::new(BOB, 1);
    carol.send(&to, b"from carol").await.unwrap();
    alice.send(&to, b"from alice").await.unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"from alice".to_vec())]
    );
    assert_eq!(bob.dropped_unchecked(), 1);
    bob.send(&DeviceAddr::new(ALICE, 1), b"back").await.unwrap();
    assert_eq!(
        read(&mut alice).await,
        vec![(BOB.to_owned(), b"back".to_vec())]
    );
}
