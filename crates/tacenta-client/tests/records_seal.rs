//! Metadata protection, M1, through the client: a device's client gives the
//! server its records key before its first poll, and from then on what the
//! server journals for a message to it holds no sender. The client opens
//! what it is given and reads the messages as before. The control, a
//! message sent before the recipient's first poll, is journaled with its
//! sender, so the search is shown to find one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use tacenta_client::{Config, DefaultClient};
use tacenta_server::{Config as ServerConfig, Server};

fn scratch_dir() -> PathBuf {
    std::env::temp_dir().join(format!("tacenta-client-records-{}", rand::random::<u64>()))
}

async fn start_server(data: &Path) -> (SocketAddr, SocketAddr) {
    let server = Server::bind(&ServerConfig {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        database_url: None,
        data_dir: Some(data.to_path_buf()),
        tls: None,
        snapshot_interval: None,
        relay_max_total_bytes: None,
        registration_max_per_hour: None,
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
    tokio::spawn(server.serve());
    (directory, relay)
}

async fn connect(directory: SocketAddr, relay: SocketAddr, user: &str) -> DefaultClient {
    DefaultClient::connect(&Config {
        directory,
        relay,
        user: user.into(),
        device: 1,
    })
    .await
    .unwrap()
}

/// The journal's relay records (kind 1, a request with its sender first;
/// kind 3, a sealed item with its recipient first), in order.
fn relay_records(dir: &Path) -> Vec<(u8, Vec<u8>)> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("journal-")
        })
        .collect();
    names.sort();
    let mut out = Vec::new();
    for path in names {
        let bytes = std::fs::read(&path).unwrap();
        let mut at = 0;
        while at + 4 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let body = &bytes[at + 4..at + 4 + len];
            if matches!(body[8], 1 | 3) {
                out.push((body[8], body[9..].to_vec()));
            }
            at += 4 + len + 4;
        }
    }
    out
}

/// Whether a record shows Alice as a sender: a request she made, or a
/// sealed item with her name anywhere in it. A request naming her as the
/// recipient does not count (the relay keeps recipients).
fn names_alice((kind, payload): &(u8, Vec<u8>)) -> bool {
    match kind {
        1 => payload.get(4..10) == Some(b"+alice".as_slice()),
        _ => payload.windows(6).any(|w| w == b"+alice"),
    }
}

#[tokio::test]
async fn after_its_first_poll_a_device_is_stored_for_with_no_sender() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();

    // The control: sent before Bob's first poll, so before his key.
    alice.send(&to_bob, b"before").await.unwrap();
    let before = relay_records(&data);
    assert!(before.iter().any(names_alice), "the search finds a sender");

    // Bob's first poll gives his key (sealing the waiting message) and
    // reads it.
    let got = bob.receive().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"before");
    let registered = relay_records(&data).len();

    alice.send(&to_bob, b"after one").await.unwrap();
    alice.send(&to_bob, b"after two").await.unwrap();
    let after = relay_records(&data).split_off(registered);
    assert!(!after.is_empty(), "the later sends were journaled");
    assert!(
        !after.iter().any(names_alice),
        "no record after Bob's key names Alice"
    );
    let mut got = Vec::new();
    while got.len() < 2 {
        got.extend(bob.receive().await.unwrap());
    }
    let texts: Vec<&[u8]> = got.iter().map(|m| m.plaintext.as_slice()).collect();
    assert_eq!(texts, [b"after one".as_slice(), b"after two"]);
    assert_eq!(got[0].from.user, "+alice", "Bob still learns who wrote");

    // A reconnect gives the same key again and journals nothing for it.
    let count = relay_records(&data).len();
    bob.reconnect().await.unwrap();
    assert!(bob.drain().await.unwrap().is_empty());
    let added = relay_records(&data).split_off(count);
    assert!(added.iter().all(|r| !names_alice(r)));
    std::fs::remove_dir_all(&data).ok();
}

/// Code read 1, MA-2: more waiting for a device than one frame can carry
/// (17 messages at the size limit, sealed: about 17 MiB) is handed over in
/// pages, and the device reads every message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queue_larger_than_a_frame_is_read_in_pages() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();
    assert!(bob.drain().await.unwrap().is_empty(), "Bob gives his key");
    for i in 0..17u8 {
        let mut text = vec![b'x'; tacenta_client::MAX_MESSAGE_BYTES];
        text[0] = i;
        alice.send(&to_bob, &text).await.unwrap();
    }
    let mut got = Vec::new();
    let mut batches = 0;
    while got.len() < 17 {
        let batch = tokio::time::timeout(std::time::Duration::from_secs(60), bob.receive())
            .await
            .expect("a page arrives")
            .unwrap();
        batches += 1;
        got.extend(batch);
    }
    assert!(batches > 2, "read in pages ({batches})");
    let firsts: Vec<u8> = got.iter().map(|m| m.plaintext[0]).collect();
    assert_eq!(firsts, (0..17).collect::<Vec<u8>>());
    std::fs::remove_dir_all(&data).ok();
}

/// Code read 1, delta DM-2: an app that waits on the mail signal before
/// each drain is woken for the next page by the client itself, since no
/// push comes for messages already waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_waiting_on_mail_is_woken_for_the_next_page() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();
    assert!(bob.drain().await.unwrap().is_empty(), "Bob gives his key");
    for i in 0..17u8 {
        let mut text = vec![b'x'; tacenta_client::MAX_MESSAGE_BYTES];
        text[0] = i;
        alice.send(&to_bob, &text).await.unwrap();
    }
    let mail = bob.mail();
    let mut got = Vec::new();
    while got.len() < 17 {
        tokio::time::timeout(std::time::Duration::from_secs(5), mail.wait())
            .await
            .expect("woken while messages wait");
        got.extend(bob.drain().await.unwrap());
    }
    assert_eq!(got.len(), 17);
    std::fs::remove_dir_all(&data).ok();
}
