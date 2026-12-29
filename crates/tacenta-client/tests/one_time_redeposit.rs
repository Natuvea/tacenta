//! Decision 0161, end to end against the in-process server: a client that
//! reconnects from its saved state does not deposit again the one-time
//! prekeys the directory already handed out.
//!
//! The prekey store keeps a one-time key until a first message naming it
//! arrives. Before 0161 every connect deposited the whole store, so a key the
//! directory had handed to Alice, whose message was still queued, went back
//! into the pool, reached a second peer, and that peer's first message was
//! refused (`UnknownPrekeyId`) once Alice's had used the key.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_client::{Config as ClientConfig, DefaultClient, DeviceAddr};
use tacenta_server::{Config, Server};

struct Running {
    directory: SocketAddr,
    relay: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<std::io::Result<()>>,
    /// The server's directory, to read the pool a device's lookups draw on.
    state: Arc<Mutex<tacenta_directory::Directory>>,
}

impl Running {
    async fn start() -> Running {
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
            // Each first contact below connects a new client from one address.
            registration_max_per_hour: Some(1000),
            registration_policy: None,
            close_tenant_lookup: true,
            max_connections: None,
            user_signups_per_tenant_hour: None,
            open_tenant_signup: false,
        })
        .await
        .unwrap();
        let directory = server.directory_addr().unwrap();
        let relay = server.relay_addr().unwrap();
        let state = server.directory_for_test();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(server.serve_until(async move {
            let _ = stopped.await;
        }));
        Running {
            directory,
            relay,
            stop,
            handle,
            state,
        }
    }

    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.handle.await;
    }

    fn cfg(&self, user: &str) -> ClientConfig {
        ClientConfig {
            directory: self.directory,
            relay: self.relay,
            user: user.into(),
            device: 1,
        }
    }

    /// Every one-time bundle in `who`'s pool, in the order the directory
    /// would hand them out, leaving the pool as it was.
    fn pool(&self, who: &DeviceAddr) -> Vec<Vec<u8>> {
        let mut dir = self.state.lock().unwrap();
        let identity = dir.identity(who).expect("registered").to_vec();
        let mut bundles = Vec::new();
        while dir.pool_depth(who) > 0 {
            bundles.push(dir.take_bundle(who).expect("registered"));
        }
        if !bundles.is_empty() {
            dir.deposit_prekeys(who, &identity, bundles.clone());
        }
        bundles
    }
}

/// The one-time identifiers a dispensed bundle names: curve, then KEM.
fn one_time_ids(bundle: &[u8]) -> (u32, u32) {
    let w = open_tacenta::serialization::decode_bundle(bundle).expect("a bundle");
    (w.one_time_prekey_id, w.kem_prekey_id)
}

/// The bundle `before` held and `after` does not: the one a lookup took.
fn taken(before: &[Vec<u8>], after: &[Vec<u8>]) -> Vec<u8> {
    assert_eq!(before.len(), after.len() + 1, "one bundle was handed out");
    before
        .iter()
        .find(|b| !after.contains(b))
        .expect("the bundle handed out")
        .clone()
}

/// New peers make first contact with Bob until his pool is empty and one
/// more has been served the multi-use bundle. Returns what each sent.
async fn first_contacts(
    run: &Running,
    bob: &DeviceAddr,
    how_many: usize,
) -> Vec<(String, Vec<u8>)> {
    let mut sent = Vec::new();
    for i in 0..how_many {
        let name = if i == 0 {
            "+carol".to_string()
        } else {
            format!("+throwaway-{i}")
        };
        let mut peer = DefaultClient::connect(&run.cfg(&name)).await.unwrap();
        let text = format!("hello from {name}").into_bytes();
        peer.send(bob, &text).await.unwrap();
        sent.push((name, text));
    }
    sent
}

/// Bob drains until every expected message has arrived or nothing more
/// comes; returns what arrived and every undecryptable report.
async fn bob_reads(
    bob: &mut DefaultClient,
    expected: usize,
) -> (Vec<(String, Vec<u8>)>, Vec<tacenta_client::Undecryptable>) {
    let mut got = Vec::new();
    let mut lost = Vec::new();
    let mut idle = 0;
    while got.len() + lost.len() < expected && idle < 20 {
        let batch = tokio::time::timeout(Duration::from_millis(500), bob.drain())
            .await
            .ok()
            .transpose()
            .unwrap()
            .unwrap_or_default();
        let reports = bob.undecryptable();
        if batch.is_empty() && reports.is_empty() {
            idle += 1;
        }
        got.extend(batch.into_iter().map(|m| (m.from.user, m.plaintext)));
        lost.extend(reports);
    }
    (got, lost)
}

/// Bob connects, saves and goes away. Alice makes first contact from the
/// one-time bundle the directory hands her; her message queues. Bob
/// reconnects from the saved state. The pool he deposits must not name
/// Alice's keys, and when Carol and enough others to empty the pool make
/// first contact too, every message, Alice's included, opens.
///
/// Without 0161's filter, the reconnect deposits Alice's bundle again, the
/// pool hands it to a second peer, and that peer's message is reported
/// undecryptable after Alice's has used the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_does_not_deposit_a_one_time_key_already_handed_out() {
    let run = Running::start().await;
    let bob_addr = DeviceAddr::new("+bob", 1);

    let bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    let saved = bob.export_state().await.unwrap();
    drop(bob);

    let before = run.pool(&bob_addr);
    let mut alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    alice.send(&bob_addr, b"hello from +alice").await.unwrap();
    let alice_ids = one_time_ids(&taken(&before, &run.pool(&bob_addr)));

    let mut bob = DefaultClient::connect_with_state(&run.cfg("+bob"), &saved)
        .await
        .unwrap();
    let pool = run.pool(&bob_addr);
    let reoffered: Vec<(u32, u32)> = pool
        .iter()
        .map(|b| one_time_ids(b))
        .filter(|(curve, kem)| *curve == alice_ids.0 || *kem == alice_ids.1)
        .collect();
    let distinct: BTreeSet<(u32, u32)> = pool.iter().map(|b| one_time_ids(b)).collect();
    assert_eq!(distinct.len(), pool.len(), "the pool names each key once");

    // Empty the pool with first contacts, and one more past it.
    let mut sent = vec![("+alice".to_string(), b"hello from +alice".to_vec())];
    sent.extend(first_contacts(&run, &bob_addr, pool.len() + 1).await);
    assert_eq!(run.pool(&bob_addr).len(), 0, "the pool was emptied");

    let (got, lost) = bob_reads(&mut bob, sent.len()).await;
    assert!(lost.is_empty(), "first messages were refused: {lost:?}");
    let got: BTreeSet<_> = got.into_iter().collect();
    for message in &sent {
        assert!(got.contains(message), "{} did not arrive", message.0);
    }
    assert!(
        reoffered.is_empty(),
        "the reconnect deposited Alice's one-time keys {alice_ids:?} again: {reoffered:?}"
    );

    run.shutdown().await;
}

/// The same, except that Bob reads Alice's message before he saves: her key
/// is used and gone before the reconnect, so there is nothing to deposit
/// twice. Passes with and without decision 0161; it shows that the test
/// above fails for the re-deposit and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_used_before_the_save_is_not_deposited_again_either() {
    let run = Running::start().await;
    let bob_addr = DeviceAddr::new("+bob", 1);

    let mut bob = DefaultClient::connect(&run.cfg("+bob")).await.unwrap();
    let before = run.pool(&bob_addr);
    let mut alice = DefaultClient::connect(&run.cfg("+alice")).await.unwrap();
    alice.send(&bob_addr, b"hello from +alice").await.unwrap();
    let alice_ids = one_time_ids(&taken(&before, &run.pool(&bob_addr)));
    let (got, lost) = bob_reads(&mut bob, 1).await;
    assert!(lost.is_empty(), "{lost:?}");
    assert_eq!(
        got,
        vec![("+alice".to_string(), b"hello from +alice".to_vec())]
    );

    let saved = bob.export_state().await.unwrap();
    drop(bob);
    let mut bob = DefaultClient::connect_with_state(&run.cfg("+bob"), &saved)
        .await
        .unwrap();
    let pool = run.pool(&bob_addr);
    assert!(
        pool.iter()
            .map(|b| one_time_ids(b))
            .all(|(curve, kem)| curve != alice_ids.0 && kem != alice_ids.1),
        "a used key was deposited"
    );

    let sent = first_contacts(&run, &bob_addr, pool.len() + 1).await;
    let (got, lost) = bob_reads(&mut bob, sent.len()).await;
    assert!(lost.is_empty(), "first messages were refused: {lost:?}");
    let got: BTreeSet<_> = got.into_iter().collect();
    for message in &sent {
        assert!(got.contains(message), "{} did not arrive", message.0);
    }

    run.shutdown().await;
}
