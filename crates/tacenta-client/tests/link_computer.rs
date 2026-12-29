//! Decision 0162, increment 9, against the in-process server: a phone links
//! a computer that signed in with the password. The computer shows a code;
//! the phone scans it; the computer shows six numbers, typed on the phone;
//! the phone publishes the next list with the computer in it, and the
//! computer takes the account key only from that list. A mismatch may be
//! typed once more, then the link stops on both. Another kind of code, or
//! a code for another account, is refused on the phone, and an unlisted
//! computer cannot send to anyone else.
//!
//! Increment 10: a message to a person reaches each of their signed-in
//! devices under one id; contacts stop talking with a computer 14 days
//! after the list they hold, however far ahead it is dated; the computer
//! stops itself at 13 days; and a contact is told when a computer is added.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{
    AccountConfig, AlertKind, ComputerState, DefaultClient, DeviceAddr, Error, ErrorKind,
    LinkOutcome, SoftwareAccountSigner,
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

async fn linked_pair(run: &Running) -> (DefaultClient, DefaultClient) {
    let mut phone = run.sign_in("alice").await;
    sign_up(&mut phone, 1).await;
    let mut computer = run.computer("alice").await;
    link(&mut phone, &mut computer).await;
    (phone, computer)
}

/// `phone` scans `computer`'s code, up to typing the numbers.
async fn link(phone: &mut DefaultClient, computer: &mut DefaultClient) {
    let code = computer.begin_link(deployment()).unwrap();
    assert!(code.starts_with("TACENTA-LINK:"));
    phone.start_link(&code).await.unwrap();
    exchange(computer, phone).await;
    assert!(phone.link_ready(), "the computer's reveal arrived");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_links_a_computer_and_the_computer_takes_the_list() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    let (mut phone, mut computer) = linked_pair(&run).await;
    // Unlisted: the computer reaches nobody but its phone.
    let sent = computer.send(&DeviceAddr::new("acme/bob", 1), b"hi").await;
    assert!(sent.is_err(), "{sent:?}");
    assert!(read(&mut bob).await.is_empty());
    assert!(!computer.finish_link().await.unwrap(), "not yet listed");
    let digits = computer.link_digits().expect("the computer's numbers");
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    let list = computer
        .own_list()
        .expect("the computer holds the list")
        .clone();
    assert_eq!(Some(&list), phone.own_list());
    assert_eq!(list.body.version, 2);
    assert_eq!(
        list.body
            .devices
            .iter()
            .filter(|d| d.role == Role::Computer)
            .map(|d| d.ident)
            .collect::<Vec<_>>(),
        vec![computer.identity_ec()]
    );
    // The code is spent: the computer cannot make another for this list.
    assert!(computer.begin_link(deployment()).is_err());
}

/// A device waiting to be linked reads nothing but link messages, whatever
/// the server delivers (decision 0162, no trust in the server). The
/// server's own rule does not cover an account with no list, so this is
/// the case where only the client stands between the sender and the
/// device: bob's message reaches the computer and must be dropped unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_waiting_to_be_linked_reads_nothing_else() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut computer = run.computer("alice").await;
    computer.begin_link(deployment()).unwrap();
    let mut bob = run.sign_in("bob").await;
    bob.send(computer.address(), b"read me before you are linked")
        .await
        .unwrap();
    assert!(
        read(&mut computer).await.is_empty(),
        "a device waiting to be linked read a message from outside its link"
    );
    assert!(
        computer.dropped_unchecked() >= 1,
        "the message never arrived, so the test proves nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_retype_then_the_link_stops_on_both() {
    let run = Running::start(&["alice"]).await;
    let (mut phone, mut computer) = linked_pair(&run).await;
    let digits = computer.link_digits().unwrap();
    let wrong = format!("{:06}", (digits.parse::<u32>().unwrap() + 1) % 1_000_000);
    assert_eq!(
        phone.confirm_link(&wrong, &chip(1)).await.unwrap(),
        LinkOutcome::TryAgain
    );
    assert_eq!(
        phone.confirm_link(&wrong, &chip(1)).await.unwrap(),
        LinkOutcome::Stopped
    );
    assert!(!phone.link_ready());
    exchange(&mut computer, &mut phone).await;
    assert_eq!(computer.link_digits(), None, "the computer stopped too");
    assert_eq!(phone.own_list().unwrap().body.version, 1, "no list signed");
    // A new code waits a minute or two, so the numbers cannot be tried
    // over and over; then the computer makes one.
    assert_eq!(
        computer.begin_link(deployment()).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    computer.set_contact_clock(Some(u64::MAX / 2));
    assert!(computer.begin_link(deployment()).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_phone_takes_only_a_computer_code_for_its_own_account() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut phone = run.sign_in("alice").await;
    sign_up(&mut phone, 1).await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    // A friend's check code.
    let verify = bob.verify_code().unwrap();
    let link = |e: Error| match e {
        Error::Link(l) => l,
        other => panic!("expected a link refusal, got {other:?}"),
    };
    assert_eq!(
        link(phone.start_link(&verify).await.unwrap_err()),
        LinkError::WrongCodeType
    );
    // Someone else's computer.
    let mut bobs_computer = run.computer("bob").await;
    let code = bobs_computer.begin_link(deployment()).unwrap();
    assert_eq!(
        link(phone.start_link(&code).await.unwrap_err()),
        LinkError::WrongUser("acme/bob".into())
    );
    assert_eq!(
        link(phone.start_link("not a code").await.unwrap_err()),
        LinkError::Malformed
    );
    assert!(!phone.link_ready());
}

/// P6: the phone copies its checked people to the computer, and keeps them
/// in step; the computer cannot check anyone itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_phone_copies_its_records_and_the_computer_cannot_write_them() {
    let run = Running::start(&["alice", "bob", "carol"]).await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    let mut carol = run.sign_in("carol").await;
    sign_up(&mut carol, 3).await;
    let (mut phone, mut computer) = linked_pair(&run).await;
    // Bob was checked before the link; Carol after it.
    phone
        .check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    exchange(&mut computer, &mut phone).await;
    assert_eq!(computer.checked_users(), vec!["acme/bob".to_owned()]);
    phone
        .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
        .unwrap();
    exchange(&mut computer, &mut phone).await;
    assert_eq!(computer.checked_users(), phone.checked_users());
    assert_eq!(computer.checked(), phone.checked());
    // The computer cannot check anyone, or link anything.
    let refused = computer
        .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
        .unwrap_err();
    assert!(matches!(refused, Error::NeedsPhone), "{refused:?}");
    assert_eq!(refused.kind().as_str(), "needsPhone");
    assert!(matches!(
        computer.start_call_check("acme/carol").await.unwrap_err(),
        Error::NeedsPhone
    ));
    assert!(matches!(
        computer.start_link("TACENTA-LINK:00").await.unwrap_err(),
        Error::NeedsPhone
    ));
    assert_eq!(computer.checked_users(), phone.checked_users());

    // Bob, whom the computer now talks with, sends records as if he were
    // the phone, with Alice's own list (which he holds) in them: the
    // computer ignores them.
    bob.check_by_scan(&phone.verify_code().unwrap(), "acme/alice")
        .unwrap();
    let at = DeviceAddr::new("acme/alice", computer.address().device);
    let alices = phone.own_list().unwrap().clone();
    bob.send_records_for_tests(&at, alices).await.unwrap();
    exchange(&mut computer, &mut bob).await;
    assert_eq!(computer.checked_users(), phone.checked_users());
}

/// Everything `who` is sent within a few seconds, with the sending device.
/// Not the copies of what this person sent elsewhere (sent_copies.rs).
async fn read_from(who: &mut DefaultClient) -> Vec<(DeviceAddr, Vec<u8>)> {
    let mut got = Vec::new();
    for _ in 0..6 {
        let batch = tokio::time::timeout(Duration::from_millis(400), who.drain())
            .await
            .ok()
            .transpose()
            .unwrap()
            .unwrap_or_default();
        let messages = batch.into_iter().filter(|m| m.sent_to.is_none());
        got.extend(messages.map(|m| (m.from, m.plaintext)));
    }
    got
}

const DAY: u64 = 24 * 60;

/// Alice's phone and computer linked, and Bob, who checked Alice's phone
/// before the link; every clock at the minute Alice's first list was
/// signed, returned, which the new list is dated too.
async fn alice_and_bob(run: &Running) -> (DefaultClient, DefaultClient, DefaultClient, u64) {
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    let (mut phone, mut computer) = linked_pair(run).await;
    let t0 = phone.own_list().unwrap().body.issued;
    for who in [&mut phone, &mut computer, &mut bob] {
        who.set_contact_clock(Some(t0));
    }
    phone
        .check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.check_by_scan(&phone.verify_code().unwrap(), "acme/alice")
        .unwrap();
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    exchange(&mut computer, &mut phone).await;
    assert_eq!(phone.own_list().unwrap().body.issued, t0);
    (phone, computer, bob, t0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_reaches_the_phone_and_the_computer_and_bob_is_told() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, _) = alice_and_bob(&run).await;
    let alice = phone.address().clone();
    // Bob holds Alice's list from before the link: the phone's next message
    // carries the new one, and Bob is told a computer was added.
    phone.send(bob.address(), b"from the phone").await.unwrap();
    let got = read_from(&mut bob).await;
    assert_eq!(got, vec![(alice.clone(), b"from the phone".to_vec())]);
    assert!(
        bob.alerts().iter().any(|a| a.kind
            == AlertKind::ComputerAdded {
                user: "acme/alice".into()
            }),
        "{:?}",
        bob.alerts()
    );
    // One send to Alice reaches both of her devices, under one id, and
    // each device's receipt comes back.
    let id = bob.send(&alice, b"hi alice").await.unwrap();
    assert_eq!(
        read_from(&mut phone).await,
        vec![(bob.address().clone(), b"hi alice".to_vec())]
    );
    assert_eq!(
        read_from(&mut computer).await,
        vec![(bob.address().clone(), b"hi alice".to_vec())]
    );
    let _ = read_from(&mut bob).await;
    let mut confirmed: Vec<DeviceAddr> = bob
        .delivered()
        .into_iter()
        .filter(|(_, i)| *i == id)
        .map(|(to, _)| to)
        .collect();
    confirmed.sort_by_key(|a| a.device);
    assert_eq!(confirmed, vec![alice.clone(), computer.address().clone()]);
    assert_eq!(bob.unconfirmed_sends(), 0);
    // Alice's computer talks with Bob, who takes it as Alice.
    computer
        .send(bob.address(), b"from the computer")
        .await
        .unwrap();
    assert_eq!(
        read_from(&mut bob).await,
        vec![(computer.address().clone(), b"from the computer".to_vec())]
    );
    // Renewal changes no computer: no second alert.
    let alerts = bob.alerts().len();
    phone.publish_next_list_by(&chip(1)).await.unwrap();
    phone.send(bob.address(), b"renewed").await.unwrap();
    let _ = read_from(&mut bob).await;
    assert_eq!(bob.alerts().len(), alerts);
}

/// P3 at a contact: Bob stops talking with Alice's computer at 14 days by
/// his own clock after he took the list, and drops what it sends; the
/// phone goes on. The boundary is exact: a minute before, both devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_contact_stops_talking_with_the_computer_at_14_days() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, t0) = alice_and_bob(&run).await;
    let alice = phone.address().clone();
    phone
        .send(bob.address(), b"carries the list")
        .await
        .unwrap();
    let _ = read_from(&mut bob).await;
    // The list was signed at t0 and taken at t0.
    bob.set_contact_clock(Some(t0 + 14 * DAY - 1));
    bob.send(&alice, b"just in time").await.unwrap();
    assert_eq!(read_from(&mut computer).await.len(), 1, "a minute before");
    let _ = read_from(&mut phone).await;
    bob.set_contact_clock(Some(t0 + 14 * DAY));
    bob.send(&alice, b"too late").await.unwrap();
    assert!(
        read_from(&mut computer).await.is_empty(),
        "lapsed at 14 days"
    );
    assert_eq!(
        read_from(&mut phone).await,
        vec![(bob.address().clone(), b"too late".to_vec())],
        "the phone never lapses"
    );
    // What the computer sends is dropped unread (its own clock is still
    // at t0, so it sends).
    let dropped = bob.dropped_unchecked();
    computer.send(bob.address(), b"unheard").await.unwrap();
    assert!(read_from(&mut bob).await.is_empty());
    assert!(bob.dropped_unchecked() > dropped);
}

/// P3: a list dated 100 days ahead buys nothing; a contact counts from its
/// own clock when it took the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_dated_ahead_buys_nothing() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut bob, 2).await;
    let mut phone = run.sign_in("alice").await;
    sign_up(&mut phone, 1).await;
    let mut computer = run.computer("alice").await;
    let t0 = phone.own_list().unwrap().body.issued;
    bob.set_contact_clock(Some(t0));
    phone
        .check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.check_by_scan(&phone.verify_code().unwrap(), "acme/alice")
        .unwrap();
    // The phone's clock is 100 days ahead when it signs the computer in.
    phone.set_contact_clock(Some(t0 + 100 * DAY));
    computer.set_contact_clock(Some(t0 + 100 * DAY));
    link(&mut phone, &mut computer).await;
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    assert_eq!(phone.own_list().unwrap().body.issued, t0 + 100 * DAY);
    phone
        .send(bob.address(), b"carries the list")
        .await
        .unwrap();
    let _ = read_from(&mut bob).await;
    // Bob, at t0, took it as signed at t0: at t0 + 14 days it has lapsed.
    bob.set_contact_clock(Some(t0 + 14 * DAY));
    bob.send(phone.address(), b"phone only").await.unwrap();
    assert!(read_from(&mut computer).await.is_empty());
}

/// The computer tells the person at 12 days, and stops sending at 13, by
/// its own clock against the list naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_computer_warns_at_12_days_and_stops_at_13() {
    let run = Running::start(&["alice", "bob"]).await;
    let (phone, mut computer, bob, t0) = alice_and_bob(&run).await;
    assert_eq!(phone.computer_state(), None, "a phone never lapses");
    assert_eq!(computer.computer_state(), Some(ComputerState::SignedIn));
    computer.set_contact_clock(Some(t0 + 12 * DAY - 1));
    assert_eq!(computer.computer_state(), Some(ComputerState::SignedIn));
    computer.set_contact_clock(Some(t0 + 12 * DAY));
    assert_eq!(computer.computer_state(), Some(ComputerState::EndingSoon));
    computer.send(bob.address(), b"still here").await.unwrap();
    computer.set_contact_clock(Some(t0 + 13 * DAY));
    assert_eq!(computer.computer_state(), Some(ComputerState::SignedOut));
    let refused = computer.send(bob.address(), b"gone").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::NeedsPhone);
}

/// Increment 11: the phone asks after a week, and a renewal keeps the
/// computer at a contact past the first 14 days, counted from when the
/// contact took the renewed list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_keeps_the_computer_at_a_contact_past_14_days() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, t0) = alice_and_bob(&run).await;
    let alice = phone.address().clone();
    assert!(!phone.renewal_due());
    assert!(!computer.renewal_due(), "a computer never asks");
    for who in [&mut phone, &mut computer, &mut bob] {
        who.set_contact_clock(Some(t0 + 7 * DAY - 1));
    }
    assert!(!phone.renewal_due(), "a minute before a week");
    for who in [&mut phone, &mut computer, &mut bob] {
        who.set_contact_clock(Some(t0 + 7 * DAY));
    }
    assert!(phone.renewal_due());
    assert!(matches!(
        computer
            .keep_computer_signed_in(&chip(1))
            .await
            .unwrap_err(),
        Error::NeedsPhone
    ));
    phone.keep_computer_signed_in(&chip(1)).await.unwrap();
    assert!(!phone.renewal_due());
    assert_eq!(phone.own_list().unwrap().body.issued, t0 + 7 * DAY);
    phone.send(bob.address(), b"renewed").await.unwrap();
    let _ = read_from(&mut bob).await;
    exchange(&mut computer, &mut phone).await;
    assert_eq!(
        computer.own_list(),
        phone.own_list(),
        "the computer took it"
    );
    // A newer list that still names it leaves the computer signed in.
    computer.check_still_listed().await.unwrap();
    assert_eq!(computer.computer_state(), Some(ComputerState::SignedIn));
    // Bob at 20 days from the link: without the renewal, lapsed at 14.
    bob.set_contact_clock(Some(t0 + 20 * DAY));
    bob.send(&alice, b"still there").await.unwrap();
    assert_eq!(read_from(&mut computer).await.len(), 1);
    // The computer counts from the renewal too.
    computer.set_contact_clock(Some(t0 + 19 * DAY));
    assert_eq!(computer.computer_state(), Some(ComputerState::EndingSoon));
}

/// A contact the phone sent nothing to since renewing fetches the list
/// when the computer lapses there, and goes on sending to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_contact_fetches_a_renewal_when_the_computer_lapses() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, t0) = alice_and_bob(&run).await;
    let alice = phone.address().clone();
    phone
        .send(bob.address(), b"carries the list")
        .await
        .unwrap();
    let _ = read_from(&mut bob).await;
    let alerts = bob.alerts().len();
    phone.set_contact_clock(Some(t0 + 7 * DAY));
    phone.keep_computer_signed_in(&chip(1)).await.unwrap();
    // Bob, at 14 days, holds the first list: the computer has lapsed.
    bob.set_contact_clock(Some(t0 + 14 * DAY));
    bob.send(&alice, b"after a fetch").await.unwrap();
    assert_eq!(
        read_from(&mut computer).await,
        vec![(bob.address().clone(), b"after a fetch".to_vec())]
    );
    assert_eq!(
        bob.alerts().len(),
        alerts,
        "a fetch for a lapse alerts nobody"
    );
}

/// Removal: contacts stop as soon as they take the list; the computer finds
/// it was removed, signs out, and leaves nothing of the account behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_computer_is_dropped_at_once_and_signs_out() {
    let run = Running::start(&["alice", "bob"]).await;
    let (mut phone, mut computer, mut bob, _) = alice_and_bob(&run).await;
    let alice = phone.address().clone();
    assert!(matches!(
        computer.remove_computer(&chip(1)).await.unwrap_err(),
        Error::NeedsPhone
    ));
    phone.remove_computer(&chip(1)).await.unwrap();
    assert_eq!(phone.linked_computer(), None);
    assert!(
        phone
            .own_list()
            .unwrap()
            .body
            .devices
            .iter()
            .all(|d| d.role != Role::Computer)
    );
    assert_eq!(
        phone.remove_computer(&chip(1)).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        phone
            .keep_computer_signed_in(&chip(1))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    phone.send(bob.address(), b"without it").await.unwrap();
    let _ = read_from(&mut bob).await;
    bob.send(&alice, b"phone only").await.unwrap();
    assert_eq!(read_from(&mut phone).await.len(), 1);
    assert!(read_from(&mut computer).await.is_empty());
    // The computer, still signed in by its own list, finds the newer one.
    assert_eq!(computer.computer_state(), Some(ComputerState::SignedIn));
    // It asks at most once a minute, and its polls ask too.
    computer.advance_contact_clock(1);
    computer.check_still_listed().await.unwrap();
    assert_eq!(computer.computer_state(), Some(ComputerState::Removed));
    assert_eq!(
        computer
            .send(bob.address(), b"gone")
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NeedsPhone
    );
    let left = computer.state_for_sink().await.unwrap();
    assert!(left.len() < 4, "nothing of the account is saved: {left:?}");
    // A phone does not sign out as a computer.
    assert_eq!(
        phone.sign_out_computer().await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
}

/// The person signs a computer out on it: nothing is saved but the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_signs_out_here() {
    let run = Running::start(&["alice", "bob"]).await;
    let (_phone, mut computer, bob, _) = alice_and_bob(&run).await;
    computer.sign_out_computer().await.unwrap();
    assert_eq!(
        computer.computer_state(),
        Some(ComputerState::SignedOutHere)
    );
    assert_eq!(
        computer
            .send(bob.address(), b"gone")
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NeedsPhone
    );
    assert!(computer.state_for_sink().await.unwrap().len() < 4);
}

/// P8: a server that stops relaying for a computer changes nothing at a
/// contact, which goes by the list it holds. The list is dated 15 days
/// back, so this server has already unlisted the computer, while Bob's
/// clock is just after the date.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_unbind_alone_changes_nothing_at_a_contact() {
    let run = Running::start(&["alice", "bob"]).await;
    // A whole day, as lists are dated (decision 0172).
    let back = (minutes_now() - 15 * DAY) / DAY * DAY;
    let mut bob = run.sign_in("bob").await;
    sign_up_at(&mut bob, 2, back).await;
    let mut phone = run.sign_in("alice").await;
    sign_up_at(&mut phone, 1, back).await;
    let mut computer = run.computer("alice").await;
    computer.set_contact_clock(Some(back));
    let code = computer.begin_link(deployment()).unwrap();
    phone.start_link(&code).await.unwrap();
    exchange(&mut computer, &mut phone).await;
    phone
        .check_by_scan(&bob.verify_code().unwrap(), "acme/bob")
        .unwrap();
    bob.check_by_scan(&phone.verify_code().unwrap(), "acme/alice")
        .unwrap();
    let digits = computer.link_digits().unwrap();
    assert_eq!(
        phone.confirm_link(&digits, &chip(1)).await.unwrap(),
        LinkOutcome::Linked
    );
    assert!(computer.finish_link().await.unwrap());
    phone
        .send(bob.address(), b"carries the list")
        .await
        .unwrap();
    let _ = read_from(&mut bob).await;
    assert_eq!(phone.own_list().unwrap().body.issued, back);
    let held = bob.held_list_version("acme/alice");
    let alerts = bob.alerts().len();
    // Bob still sends to both; the server takes the phone's copy only.
    bob.send(phone.address(), b"hello").await.unwrap();
    assert_eq!(read_from(&mut phone).await.len(), 1);
    assert!(read_from(&mut computer).await.is_empty());
    assert_eq!(bob.held_list_version("acme/alice"), held);
    assert_eq!(bob.alerts().len(), alerts);
}
