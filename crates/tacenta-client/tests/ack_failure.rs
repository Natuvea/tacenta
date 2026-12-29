//! A failed acknowledgement must not lose a message, nor deliver it twice.
//! A batch is acknowledged with the next poll (decision 0151), so the
//! message has already reached the application when the acknowledgement
//! fails. Whether the relay never saw the acknowledgement (and redelivers,
//! which no longer decrypts) or accepted it and the response was lost (and
//! has dropped the message), the next poll returns nothing more and the
//! session continues.
//!
//! A proxy between the receiving client and the relay injects the failure.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use tacenta_client::{Config as ClientConfig, DefaultClient};
use tacenta_relay::{Request, decode_request};
use tacenta_server::{Config, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Where the proxy breaks the connection on the first acknowledgement.
#[derive(Clone, Copy)]
enum Fault {
    /// Close before forwarding the acknowledgement: the relay never sees it.
    BeforeAck,
    /// Forward the acknowledgement, then close before its response reaches the
    /// client: the relay has dropped the acknowledged messages.
    BeforeResponse,
}

// Fault states: armed, then waiting to drop the response, then spent.
const ARMED: u8 = 0;
const DROP_RESPONSE: u8 = 1;
const SPENT: u8 = 2;

/// The transport tags each frame from the relay: 0 for a response, 1 for a
/// push notification.
const RESPONSE_TAG: u8 = 0;

fn server_config() -> Config {
    Config {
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
    }
}

/// A frame-aware proxy to `relay` that breaks the first connection carrying an
/// acknowledgement, at the point `fault` names. Later connections pass through.
async fn faulty_proxy(relay: SocketAddr, fault: Fault) -> (SocketAddr, Arc<AtomicU8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(AtomicU8::new(ARMED));
    let shared = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let upstream = TcpStream::connect(relay).await.unwrap();
            let state = shared.clone();
            tokio::spawn(async move {
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = upstream.into_split();
                let outbound = {
                    let state = state.clone();
                    async move {
                        loop {
                            let len = cr.read_u32().await?;
                            let mut frame = vec![0; len as usize];
                            cr.read_exact(&mut frame).await?;
                            let is_ack =
                                matches!(decode_request(&frame), Some(Request::Ack { .. }));
                            if is_ack && state.load(Ordering::SeqCst) == ARMED {
                                match fault {
                                    Fault::BeforeAck => {
                                        state.store(SPENT, Ordering::SeqCst);
                                        return Ok::<(), std::io::Error>(());
                                    }
                                    Fault::BeforeResponse => {
                                        state.store(DROP_RESPONSE, Ordering::SeqCst);
                                    }
                                }
                            }
                            sw.write_u32(len).await?;
                            sw.write_all(&frame).await?;
                        }
                    }
                };
                let inbound = async move {
                    loop {
                        let len = sr.read_u32().await?;
                        let mut frame = vec![0; len as usize];
                        sr.read_exact(&mut frame).await?;
                        // Drop only a response frame: a push notification
                        // shares the stream and must not stand in for it.
                        let is_response = frame.first() == Some(&RESPONSE_TAG);
                        if is_response
                            && state
                                .compare_exchange(
                                    DROP_RESPONSE,
                                    SPENT,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                )
                                .is_ok()
                        {
                            return Ok::<(), std::io::Error>(());
                        }
                        cw.write_u32(len).await?;
                        cw.write_all(&frame).await?;
                    }
                };
                tokio::select! {
                    _ = outbound => {}
                    _ = inbound => {}
                }
            });
        }
    });
    (addr, state)
}

async fn message_survives(fault: Fault, tag: &str) {
    let server = Server::bind(&server_config()).await.unwrap();
    let directory = server.directory_addr().unwrap();
    let relay = server.relay_addr().unwrap();
    let service = tokio::spawn(server.serve());
    let (proxied, state) = faulty_proxy(relay, fault).await;

    let mut alice = DefaultClient::connect(&ClientConfig {
        directory,
        relay,
        user: format!("+ack-{tag}-alice"),
        device: 1,
    })
    .await
    .unwrap();
    let mut bob = DefaultClient::connect(&ClientConfig {
        directory,
        relay: proxied,
        user: format!("+ack-{tag}-bob"),
        device: 1,
    })
    .await
    .unwrap();

    alice
        .send(bob.address(), b"must reach the application")
        .await
        .unwrap();

    // The first drain returns the message without acknowledging it.
    let got = tokio::time::timeout(Duration::from_secs(10), bob.receive())
        .await
        .expect("the message arrives")
        .unwrap();
    assert_eq!(got.len(), 1, "the decrypted message is returned once");
    assert_eq!(got[0].plaintext, b"must reach the application");
    // The next drain acknowledges it, hits the fault, reconnects and polls
    // again: nothing more, whichever side of the relay the fault fell on.
    let again = bob.drain().await.unwrap_or_default();
    assert_eq!(
        state.load(Ordering::SeqCst),
        SPENT,
        "the fault was injected"
    );
    assert!(again.is_empty(), "and not returned again: {again:?}");
    assert!(
        bob.drain().await.unwrap().is_empty(),
        "nor on the poll after"
    );

    // The session continues.
    alice.send(bob.address(), b"next").await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(10), bob.receive())
        .await
        .expect("next message arrives")
        .unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].plaintext, b"next");

    service.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_acknowledgement_does_not_lose_the_message() {
    tokio::time::timeout(
        Duration::from_secs(60),
        message_survives(Fault::BeforeAck, "req"),
    )
    .await
    .expect("completes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_acknowledgement_response_does_not_lose_the_message() {
    tokio::time::timeout(
        Duration::from_secs(60),
        message_survives(Fault::BeforeResponse, "resp"),
    )
    .await
    .expect("completes");
}
