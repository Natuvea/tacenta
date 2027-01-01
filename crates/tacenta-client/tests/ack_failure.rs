//! A failed acknowledgement must not lose a message, nor deliver it twice.
//! A batch is acknowledged with the next poll (decision 0151), so the
//! message has already reached the application when the acknowledgement
//! fails. Whether the relay never saw the acknowledgement (and redelivers,
//! which no longer decrypts) or accepted it and the response was lost (and
//! has dropped the message), the next poll returns nothing more and the
//! session continues.
//!
//! A resend that fails must not hold back the others that are due.
//!
//! A proxy between the client and the relay injects the failure.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;
use tacenta_client::{Config as ClientConfig, DefaultClient};
use tacenta_relay::{Request, decode_request};
use tacenta_server::{Config, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Where the proxy breaks the connection.
#[derive(Clone, Copy)]
enum Fault {
    /// Close before forwarding the first message sent.
    FirstSend,
    /// Close before forwarding any message, on every connection.
    EverySend,
    /// The same, but the first one is held and never answered.
    HeldSend,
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

/// A frame-aware proxy to `relay` that breaks the first connection carrying
/// what `fault` names, or every one. Later connections pass through. The last
/// value counts the messages sent on to the relay.
async fn faulty_proxy(
    relay: SocketAddr,
    fault: Fault,
) -> (SocketAddr, Arc<AtomicU8>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(AtomicU8::new(ARMED));
    let shared = state.clone();
    let sends = Arc::new(AtomicUsize::new(0));
    let counted = sends.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let upstream = TcpStream::connect(relay).await.unwrap();
            let state = shared.clone();
            let sends = counted.clone();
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
                            let request = decode_request(&frame);
                            let is_send = matches!(request, Some(Request::Send { .. }));
                            let broken = match fault {
                                Fault::FirstSend | Fault::EverySend => is_send,
                                _ => matches!(request, Some(Request::Ack { .. })),
                            };
                            if is_send && matches!(fault, Fault::HeldSend) {
                                if state.swap(SPENT, Ordering::SeqCst) == ARMED {
                                    std::future::pending::<()>().await;
                                }
                                return Ok(());
                            }
                            if broken && state.load(Ordering::SeqCst) == ARMED {
                                match fault {
                                    Fault::EverySend => return Ok(()),
                                    Fault::FirstSend | Fault::HeldSend | Fault::BeforeAck => {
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
                            sends.fetch_add(is_send as usize, Ordering::SeqCst);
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
    (addr, state, sends)
}

async fn message_survives(fault: Fault, tag: &str) {
    let server = Server::bind(&server_config()).await.unwrap();
    let directory = server.directory_addr().unwrap();
    let relay = server.relay_addr().unwrap();
    let service = tokio::spawn(server.serve());
    let (proxied, state, _) = faulty_proxy(relay, fault).await;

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

/// Alice, restored from a state with three messages due again, on a network
/// with `fault`. Bob has sent her one meanwhile.
async fn three_due_again(
    fault: Fault,
    tag: &str,
) -> (DefaultClient, Arc<AtomicU8>, Arc<AtomicUsize>) {
    let server = Server::bind(&server_config()).await.unwrap();
    let relay = server.relay_addr().unwrap();
    let directory = server.directory_addr().unwrap();
    let config = |name: &str, relay| ClientConfig {
        directory,
        relay,
        user: format!("+{tag}-{name}"),
        device: 1,
    };
    tokio::spawn(server.serve());
    let (proxied, state, sends) = faulty_proxy(relay, fault).await;

    let mut alice = DefaultClient::connect(&config("alice", relay))
        .await
        .unwrap();
    let mut bob = DefaultClient::connect(&config("bob", relay)).await.unwrap();
    for text in [b"one", b"two", b"six"] {
        alice.send(bob.address(), text).await.unwrap();
    }
    // After a restore every message not confirmed is due at the first poll.
    let saved = alice.export_state().await.unwrap();
    bob.send(alice.address(), b"hello").await.unwrap();
    drop(alice);
    let alice = DefaultClient::connect_with_state(&config("alice", proxied), &saved)
        .await
        .unwrap();
    (alice, state, sends)
}

/// The first one's request fails. All three go with the next polls: the
/// relay has none of them, so none waits longer for the failure.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_resend_does_not_hold_back_the_others() {
    let (mut alice, state, sends) = three_due_again(Fault::FirstSend, "first").await;
    let two_polls = async {
        for _ in 0..2 {
            let _ = alice.drain().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), two_polls)
        .await
        .expect("completes");
    assert_eq!(state.load(Ordering::SeqCst), SPENT, "the first one failed");
    // The three, and the receipt for what Bob sent.
    assert_eq!(sends.load(Ordering::SeqCst), 4, "all of them went");
}

/// Every resend fails, as large ones do on a slow network. What waits for
/// this device arrives with the first poll all the same.
#[tokio::test(flavor = "multi_thread")]
async fn failing_resends_do_not_hold_back_what_arrives() {
    let (mut alice, _, sends) = three_due_again(Fault::EverySend, "every").await;
    let got = tokio::time::timeout(Duration::from_secs(30), alice.drain())
        .await
        .expect("completes")
        .unwrap();
    assert_eq!(got.len(), 1, "one message waited");
    assert_eq!(got[0].plaintext, b"hello");
    assert_eq!(sends.load(Ordering::SeqCst), 0, "no resend got through");
}

/// The app is left during a resend, and the connection closed. The next poll
/// starts on a dead connection, so its first try fetches nothing. What waits
/// arrives with its second.
#[tokio::test(flavor = "multi_thread")]
async fn a_resend_cut_by_leaving_does_not_hold_back_what_arrives() {
    let (mut alice, state, _) = three_due_again(Fault::HeldSend, "held").await;
    let cut = tokio::time::timeout(Duration::from_millis(300), alice.drain()).await;
    assert!(cut.is_err(), "it waits for the resend's answer");
    assert_eq!(state.load(Ordering::SeqCst), SPENT, "a resend was held");
    alice.close_relay().await;
    let got = tokio::time::timeout(Duration::from_secs(10), alice.drain())
        .await
        .expect("completes")
        .unwrap();
    assert_eq!(got.len(), 1, "one message waited");
    assert_eq!(got[0].plaintext, b"hello");
}
