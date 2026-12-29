//! Decision 0162, increment 4 in the engine, against the in-process server:
//! a phone signs up by signing and publishing its first device list, shows
//! its list as a check code, and checks a friend by scanning theirs. Two
//! phones that scan each other can then talk; a one-sided scan is not
//! enough, and a code for someone else or another server is refused.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, CheckedBy, DefaultClient, DeviceAddr, Error, ErrorKind, Met, SecureStore,
    SecureStoreError,
};
use tacenta_devicelist::{
    CodeError, RecoveryWords, Role, Signer, SoftwareAccountKey, deployment_id, verify_code,
};
use tacenta_directory::DirResponse;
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

fn account_key(seed: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap()
}

/// Sign `who` up as a phone: new words, typed back, then the first list.
async fn sign_up(who: &mut DefaultClient, seed: u8) {
    let (account, words) = who.new_account_words();
    let typed = words.words();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    assert_eq!(again.words(), words.words(), "typed back");
    who.publish_first_list(deployment(), account, &again, &account_key(seed))
        .await
        .unwrap();
    who.set_contact_clock(Some(2_000_000));
}

/// Two phones sign up and scan each other's codes; then each can send to
/// the other. The code is the list the directory holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_phones_that_scan_each_other_can_talk() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    assert!(alice.verify_code().is_none(), "no list before sign-up");
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    assert!(
        alice.checks_contacts(),
        "a phone with a list checks contacts"
    );

    let own = alice.own_list().unwrap().clone();
    assert_eq!(own.body.version, 1);
    assert_eq!(own.body.user, ALICE);
    assert_eq!(own.body.account_key, account_key(1).public());
    assert_eq!(own.body.devices.len(), 1);
    assert_eq!(own.body.devices[0].role, Role::Phone);
    assert_eq!(own.body.devices[0].ident, alice.identity_ec());
    assert_eq!(alice.verify_code(), verify_code(&own));

    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    assert_eq!(alice.checked_users(), vec![BOB.to_owned()]);

    alice
        .send(&DeviceAddr::new(BOB, 1), b"hi bob")
        .await
        .unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"hi bob".to_vec())]
    );
    bob.send(&DeviceAddr::new(ALICE, 1), b"hi alice")
        .await
        .unwrap();
    assert_eq!(
        read(&mut alice).await,
        vec![(BOB.to_owned(), b"hi alice".to_vec())]
    );
}

/// Only Alice scanned: Bob cannot send to her, and what she sends him is
/// dropped unread. Once Bob checks her too, her resend of it is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_one_sided_scan_is_not_enough() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();

    let refused = bob.send(&DeviceAddr::new(ALICE, 1), b"x").await;
    assert!(
        matches!(refused, Err(Error::NotChecked(ref u)) if u == ALICE),
        "{refused:?}"
    );
    alice
        .send(&DeviceAddr::new(BOB, 1), b"unread")
        .await
        .unwrap();
    assert!(read(&mut bob).await.is_empty());
    assert_eq!(bob.dropped_unchecked(), 1);

    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    // Alice's polls bring her resend round (decision 0156).
    let mut got = Vec::new();
    for _ in 0..12 {
        let _ = tokio::time::timeout(Duration::from_millis(200), alice.drain()).await;
        got.extend(read_once(&mut bob).await);
        if !got.is_empty() {
            break;
        }
    }
    assert_eq!(got, vec![(ALICE.to_owned(), b"unread".to_vec())]);
}

/// What `who` is handed in one short poll.
async fn read_once(who: &mut DefaultClient) -> Vec<(String, Vec<u8>)> {
    tokio::time::timeout(Duration::from_millis(300), who.drain())
        .await
        .ok()
        .transpose()
        .unwrap()
        .unwrap_or_default()
        .into_iter()
        .map(|m| (m.from.user, m.plaintext))
        .collect()
}

/// A code for someone other than the person being checked names them, a
/// code from another server is refused, and so are a scan of one's own
/// code and any scan before sign-up. None of them changes anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_for_someone_else_or_another_server_is_refused() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let mut carol = run.sign_in("carol").await;
    let early = carol.check_by_scan("TACENTA-VERIFY:00", BOB);
    assert!(matches!(early, Err(Error::InvalidArgument(_))), "{early:?}");
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    let bob_code = bob.verify_code().unwrap();

    let wrong = alice.check_by_scan(&bob_code, "acme/carol");
    assert!(
        matches!(wrong, Err(Error::Check(CodeError::WrongUser(ref u))) if u == BOB),
        "{wrong:?}"
    );
    assert_eq!(wrong.unwrap_err().to_string(), "this code is for acme/bob");
    let own = alice.check_by_scan(&alice.verify_code().unwrap(), ALICE);
    assert!(matches!(own, Err(Error::InvalidArgument(_))), "{own:?}");
    let link = alice.check_by_scan("TACENTA-LINK:00", BOB);
    assert!(
        matches!(link, Err(Error::Check(CodeError::WrongCodeType))),
        "{link:?}"
    );

    // Carol signs up on what her app thinks is another server.
    let (account, words) = carol.new_account_words();
    carol
        .publish_first_list(
            deployment_id("elsewhere.example"),
            account,
            &words,
            &account_key(3),
        )
        .await
        .unwrap();
    let other = alice.check_by_scan(&carol.verify_code().unwrap(), "acme/carol");
    assert!(
        matches!(other, Err(Error::Check(CodeError::OtherServer))),
        "{other:?}"
    );
    assert!(alice.checked_users().is_empty(), "nothing was held");
}

/// A second first list is refused by this device, and the directory keeps
/// the first: another account key cannot take the handle over by signing
/// up again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_signs_up_once() {
    let run = Running::start(&["alice"]).await;
    let mut alice = run.sign_in("alice").await;
    sign_up(&mut alice, 1).await;
    let (account, words) = alice.new_account_words();
    let again = alice
        .publish_first_list(deployment(), account, &words, &account_key(9))
        .await;
    assert!(matches!(again, Err(Error::InvalidArgument(_))), "{again:?}");

    // Another device of the account, with no list of its own, publishes a
    // version-1 list naming itself, under another account key.
    let mut twin = DefaultClient::sign_in(&AccountConfig {
        device: 2,
        ..run.cfg("alice")
    })
    .await
    .unwrap();
    let (account, words) = twin.new_account_words();
    let refused = twin
        .publish_first_list(deployment(), account, &words, &account_key(9))
        .await;
    assert!(
        // Refused as another account (code 1): a new sign-up makes a new
        // account id, and the handle already has an account.
        matches!(refused, Err(Error::Directory(DirResponse::ListRefused(1)))),
        "{refused:?}"
    );
    assert!(twin.own_list().is_none() && !twin.checks_contacts());

    // The same through the sign-up that keeps the words (increment 14b):
    // refused, and no words are left to back up for a card no list names.
    let mut third = DefaultClient::sign_in(&AccountConfig {
        device: 3,
        ..run.cfg("alice")
    })
    .await
    .unwrap();
    let chip = tacenta_client::SoftwareAccountSigner::from_scalar(&[9; 32]).unwrap();
    let refused = third.sign_up_first_list(deployment(), &chip).await;
    assert!(
        matches!(refused, Err(Error::Directory(DirResponse::ListRefused(1)))),
        "{refused:?}"
    );
    assert!(third.own_list().is_none());
    assert_eq!(third.backup_state(), tacenta_client::BackupState::BackedUp);
}

/// A signer whose key is not the one it signs with produces a list nobody
/// would accept; it is refused before anything is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_the_signer_did_not_sign_is_not_published() {
    struct Liar;
    impl Signer for Liar {
        fn public(&self) -> [u8; 33] {
            account_key(1).public()
        }
        fn sign(
            &self,
            label: tacenta_devicelist::Label,
            body: &[u8],
        ) -> Result<[u8; 64], tacenta_devicelist::SignError> {
            account_key(2).sign(label, body)
        }
    }
    let run = Running::start(&["alice"]).await;
    let mut alice = run.sign_in("alice").await;
    let (account, words) = alice.new_account_words();
    let refused = alice
        .publish_first_list(deployment(), account, &words, &Liar)
        .await;
    assert!(matches!(refused, Err(Error::Crypto(_))), "{refused:?}");
    assert!(alice.own_list().is_none() && !alice.checks_contacts());
    // Nothing reached the directory: the honest list is still the first.
    sign_up(&mut alice, 1).await;
}

/// The own list is in the sealed state: a sign-in from it shows the same
/// code and still talks with the checked contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_own_list_survives_a_sealed_restore() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    bob.attach_secure_store(store.clone()).unwrap();
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    let code = bob.verify_code().unwrap();
    let sealed = bob.export_state_sealed().await.unwrap();
    assert_eq!(&sealed[..2], &[0xff, 0x0a]);
    drop(bob);

    let mut bob = DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &sealed, store)
        .await
        .unwrap();
    bob.set_contact_clock(Some(2_000_000));
    assert_eq!(bob.verify_code(), Some(code));
    // How and when Alice was checked came back too.
    let noted = bob.checked();
    assert_eq!(noted.len(), 1);
    assert_eq!(
        (noted[0].by, noted[0].met),
        (Some(CheckedBy::Scan), Some(Met::InPerson))
    );
    assert!(noted[0].on.is_some());
    alice
        .send(&DeviceAddr::new(BOB, 1), b"after restore")
        .await
        .unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"after restore".to_vec())]
    );
}

/// Device 0 asks the server for a number (G1): each fresh sign-in gets one
/// never used under the account, above any chosen explicitly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_assigns_device_numbers_never_used_before() {
    let run = Running::start(&["alice"]).await;
    let assigned = |device| AccountConfig {
        device,
        ..run.cfg("alice")
    };
    let first = DefaultClient::sign_in(&assigned(0)).await.unwrap();
    assert_eq!(first.address(), &DeviceAddr::new(ALICE, 1));
    let second = DefaultClient::sign_in(&assigned(0)).await.unwrap();
    assert_eq!(second.address(), &DeviceAddr::new(ALICE, 2));
    let chosen = DefaultClient::sign_in(&assigned(5)).await.unwrap();
    assert_eq!(chosen.address(), &DeviceAddr::new(ALICE, 5));
    let next = DefaultClient::sign_in(&assigned(0)).await.unwrap();
    assert_eq!(next.address(), &DeviceAddr::new(ALICE, 6));
}

/// A provisioning service from before G1 refuses the assign request as
/// malformed and closes the connection: the sign-in fails as "server too
/// old" and never falls back to a number of the client's choosing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_server_is_not_asked_twice() {
    let run = Running::start(&["alice"]).await;
    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = old.local_addr().unwrap();
    let frames = Arc::new(AtomicU64::new(0));
    let seen = frames.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = old.accept().await {
            // As the old service: a challenge, then one frame read (a u32
            // length and the body); it does not decode, so the connection
            // closes unanswered.
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut challenge = 32u32.to_be_bytes().to_vec();
            challenge.extend_from_slice(&[7; 32]);
            stream.write_all(&challenge).await.unwrap();
            let mut len = [0u8; 4];
            if stream.read_exact(&mut len).await.is_ok() {
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                if stream.read_exact(&mut body).await.is_ok() {
                    assert_eq!(body.last(), Some(&1), "the assign byte");
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });
    let refused = DefaultClient::sign_in(&AccountConfig {
        device: 0,
        provisioning: at,
        ..run.cfg("alice")
    })
    .await;
    assert!(
        matches!(&refused, Err(e @ Error::Io(_)) if e.to_string().contains("too old")
            && e.kind() == ErrorKind::Network),
        "{:?}",
        refused.err()
    );
    assert_eq!(frames.load(Ordering::SeqCst), 1, "one request, no retry");
}

/// A device signed in under an assigned number restores under that number,
/// with device 0 still in its configuration, and takes no new number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_keeps_its_assigned_number() {
    let run = Running::start(&["alice"]).await;
    let assigned = AccountConfig {
        device: 0,
        ..run.cfg("alice")
    };
    let _first = DefaultClient::sign_in(&assigned).await.unwrap();
    let mut second = DefaultClient::sign_in(&assigned).await.unwrap();
    assert_eq!(second.address(), &DeviceAddr::new(ALICE, 2));
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    second.attach_secure_store(store.clone()).unwrap();
    let sealed = second.export_state_sealed().await.unwrap();
    drop(second);

    let restored = DefaultClient::sign_in_with_state_sealed(&assigned, &sealed, store.clone())
        .await
        .unwrap();
    assert_eq!(restored.address(), &DeviceAddr::new(ALICE, 2));
    drop(restored);
    // A plain sign-in names device 1; the state goes on as device 2.
    let sealed = {
        let again = DefaultClient::sign_in_with_state_sealed(&assigned, &sealed, store.clone())
            .await
            .unwrap();
        again.export_state_sealed().await.unwrap()
    };
    let plain = DefaultClient::sign_in_with_state_sealed(&run.cfg("alice"), &sealed, store.clone())
        .await
        .unwrap();
    assert_eq!(plain.address(), &DeviceAddr::new(ALICE, 2));
    drop(plain);
    // A number from 2 up is the caller's own, and must match.
    let other = DefaultClient::sign_in_with_state_sealed(
        &AccountConfig {
            device: 3,
            ..run.cfg("alice")
        },
        &sealed,
        store,
    )
    .await;
    assert!(other.is_err());
    let next = DefaultClient::sign_in(&assigned).await.unwrap();
    assert_eq!(next.address(), &DeviceAddr::new(ALICE, 3), "none used up");
}

/// A list signed and saved but never published (the app stopped in
/// between) comes back from the sealed state as unfinished: no code to
/// show, nothing to check with. Finishing publishes it, and then it is the
/// code a friend checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_saved_but_not_published_is_finished_after_a_restore() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    let store = Arc::new(TestStore(AtomicU64::new(0)));
    bob.attach_secure_store(store.clone()).unwrap();
    sign_up(&mut alice, 1).await;
    let (account, words) = bob.new_account_words();
    bob.prepare_first_list(deployment(), account, &words, &account_key(2))
        .unwrap();
    assert!(bob.first_list_pending());
    assert_eq!(bob.verify_code(), None, "no code before the list is stored");
    let sealed = bob.export_state_sealed().await.unwrap();
    drop(bob);

    let mut bob = DefaultClient::sign_in_with_state_sealed(&run.cfg("bob"), &sealed, store)
        .await
        .unwrap();
    bob.set_contact_clock(Some(2_000_000));
    assert!(
        bob.first_list_pending(),
        "still unfinished after the restore"
    );
    assert_eq!(bob.verify_code(), None);
    bob.finish_first_list().await.unwrap();
    assert!(!bob.first_list_pending());
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    alice
        .send(&DeviceAddr::new(BOB, 1), b"finished")
        .await
        .unwrap();
    assert_eq!(
        read(&mut bob).await,
        vec![(ALICE.to_owned(), b"finished".to_vec())]
    );
}

/// The directory already holds a list under the saved list's account id,
/// but not this phone's list (here a twin device that published first under
/// the same id; in general a server that answers with another list). The
/// phone does not take it as its own and does not count its own as stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_list_under_the_same_account_id_is_not_taken_as_ours() {
    let run = Running::start(&["alice"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut twin = DefaultClient::sign_in(&AccountConfig {
        device: 2,
        ..run.cfg("alice")
    })
    .await
    .unwrap();
    let (account, words) = alice.new_account_words();
    alice
        .prepare_first_list(deployment(), account, &words, &account_key(1))
        .unwrap();
    twin.publish_first_list(deployment(), account, &words, &account_key(1))
        .await
        .unwrap();
    let refused = alice.finish_first_list().await;
    assert!(
        matches!(refused, Err(Error::Directory(DirResponse::List { .. }))),
        "{refused:?}"
    );
    assert!(alice.first_list_pending(), "not counted as stored");
    assert!(alice.own_list().is_none() && alice.verify_code().is_none());
}

/// Decision 0172: a list carries the day it was signed, not the minute,
/// since the server keeps it and every contact sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_dated_to_the_day() {
    const DAY: u64 = 24 * 60;
    let run = Running::start(&["alice"]).await;
    let mut alice = run.sign_in("alice").await;
    alice.set_contact_clock(Some(1_000 * DAY + 777));
    let (account, words) = alice.new_account_words();
    alice
        .publish_first_list(deployment(), account, &words, &account_key(1))
        .await
        .unwrap();
    assert_eq!(alice.own_list().unwrap().body.issued, 1_000 * DAY);
}
