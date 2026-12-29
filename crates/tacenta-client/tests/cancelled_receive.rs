//! A `receive` that is cancelled while its poll is on the wire leaves the
//! relay connection in step. Bob reaches the relay through a proxy that holds
//! every server-to-client chunk back for a while, so each short timeout around
//! `receive` drops it while a request is written and its answer is on the way.
//! After several such cancellations a message Alice sends reaches him, and he
//! is still on the connection he started with.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tacenta_client::{Config, DefaultClient};
use tacenta_server::{Config as ServerConfig, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long the proxy holds each chunk the server sends.
const ANSWER_DELAY: Duration = Duration::from_millis(150);
/// How long each cancelled `receive` runs: well inside `ANSWER_DELAY`.
const CANCEL_AFTER: Duration = Duration::from_millis(30);
const CANCELLATIONS: usize = 8;

async fn start_server() -> (SocketAddr, SocketAddr) {
    let server = Server::bind(&ServerConfig {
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

/// What the proxy has seen: connections accepted, and bytes sent upstream.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    upstream_bytes: AtomicUsize,
}

/// A TCP proxy to `target` that forwards client bytes at once and holds each
/// chunk from the server for `ANSWER_DELAY` before passing it on.
async fn slow_answer_proxy(target: SocketAddr) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            counted.connections.fetch_add(1, Ordering::SeqCst);
            let server = TcpStream::connect(target).await.unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let up = counted.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = client_read.read(&mut buf).await {
                    if n == 0 || server_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    up.upstream_bytes.fetch_add(n, Ordering::SeqCst);
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = server_read.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    tokio::time::sleep(ANSWER_DELAY).await;
                    if client_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn a_receive_cancelled_mid_request_leaves_the_connection_in_step() {
    let (directory, relay) = start_server().await;
    let (slow_relay, seen) = slow_answer_proxy(relay).await;

    let mut alice = DefaultClient::connect(&Config {
        directory,
        relay,
        user: "+alice".into(),
        device: 1,
    })
    .await
    .unwrap();
    let mut bob = DefaultClient::connect(&Config {
        directory,
        relay: slow_relay,
        user: "+bob".into(),
        device: 1,
    })
    .await
    .unwrap();
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);

    // Back to back, so a request is on the wire through all of them: the
    // first call writes its poll and is dropped; the later ones are dropped
    // while an earlier answer is still held by the proxy, or after writing
    // their own poll once it has come.
    let before = seen.upstream_bytes.load(Ordering::SeqCst);
    for round in 0..CANCELLATIONS {
        let cancelled = tokio::time::timeout(CANCEL_AFTER, bob.receive()).await;
        assert!(
            cancelled.is_err(),
            "receive {round} finished before it was cancelled: {cancelled:?}"
        );
        if round == 0 {
            assert!(
                seen.upstream_bytes.load(Ordering::SeqCst) > before,
                "the first receive was cancelled before it sent its poll"
            );
        }
    }

    let bob_addr = bob.address().clone();
    alice
        .send(&bob_addr, b"after the cancellations")
        .await
        .unwrap();
    let inbox = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let batch = bob
                .receive()
                .await
                .expect("receive fails after cancellations");
            if !batch.is_empty() {
                return batch;
            }
        }
    })
    .await
    .expect("the message did not arrive");
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].from, *alice.address());
    assert_eq!(inbox[0].plaintext, b"after the cancellations");
    assert_eq!(
        seen.connections.load(Ordering::SeqCst),
        1,
        "the client reconnected to the relay"
    );
}
