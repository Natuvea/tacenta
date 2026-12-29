//! An established conversation stays with the identity it was established
//! under, whatever sender label the relay puts on a later message.
//!
//! A real in-process server (directory and relay) and three real clients.
//! Alice's relay connection goes through a proxy that stands in for a relay
//! that does not tell the truth. It forwards every frame unchanged except:
//! - in a `Delivered` response to alice, a message stamped `from = mallory`
//!   is re-stamped `from = bob`;
//! - once `redirect` is set, alice's `Send { to: bob }` goes to mallory;
//! - alice's records key is replaced by one the server refuses, so what is
//!   stored for her stays plain and can be relabelled (a lying server can
//!   always refuse the key: decision 0171).
//!
//! Mallory is an ordinary account with its own identity key. The relabelled
//! message is an ordinary initial message built from alice's published
//! bundle. It must not be delivered as bob's, must not displace bob's
//! session, and must not make alice's later messages to bob readable by
//! mallory.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tacenta_client::{Config, DefaultClient, Engine as Client};
use tacenta_relay::{
    DeviceAddr, Request, Response, decode_request, decode_response, encode_request, encode_response,
};
use tacenta_server::{Config as ServerConfig, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.ok()?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    r.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, b: &[u8]) -> Option<()> {
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(b);
    w.write_all(&out).await.ok()
}

fn addr(user: &str) -> DeviceAddr {
    DeviceAddr {
        user: user.into(),
        device: 1,
    }
}

/// The relabelling proxy in front of the real relay.
async fn relabelling_relay(upstream: SocketAddr, redirect: Arc<AtomicBool>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let server = TcpStream::connect(upstream).await.unwrap();
            let (mut cr, mut cw) = client.into_split();
            let (mut sr, mut sw) = server.into_split();
            let redirect = redirect.clone();
            // client -> server: the authentication frame, then requests.
            tokio::spawn(async move {
                let Some(auth) = read_frame(&mut cr).await else {
                    return;
                };
                write_frame(&mut sw, &auth).await;
                while let Some(frame) = read_frame(&mut cr).await {
                    let frame = match decode_request(&frame) {
                        Some(Request::Send { to, envelope })
                            if to == addr("+bob") && redirect.load(Ordering::SeqCst) =>
                        {
                            encode_request(&Request::Send {
                                to: addr("+mallory"),
                                envelope,
                            })
                        }
                        Some(Request::SetRecordsKey { .. }) => {
                            encode_request(&Request::SetRecordsKey { key: [0; 32] })
                        }
                        _ => frame,
                    };
                    if write_frame(&mut sw, &frame).await.is_none() {
                        return;
                    }
                }
            });
            // server -> client: the challenge, the accept byte, then tagged
            // frames.
            tokio::spawn(async move {
                for _ in 0..2 {
                    let Some(f) = read_frame(&mut sr).await else {
                        return;
                    };
                    write_frame(&mut cw, &f).await;
                }
                while let Some(frame) = read_frame(&mut sr).await {
                    let out = match frame.split_first() {
                        Some((&0, body)) => match decode_response(body) {
                            Some(Response::Delivered { from, mut messages }) => {
                                for m in &mut messages {
                                    if m.from == addr("+mallory") {
                                        m.from = addr("+bob");
                                    }
                                }
                                let mut f = vec![0u8];
                                f.extend(encode_response(&Response::Delivered { from, messages }));
                                f
                            }
                            _ => frame,
                        },
                        _ => frame,
                    };
                    if write_frame(&mut cw, &out).await.is_none() {
                        return;
                    }
                }
            });
        }
    });
    local
}

async fn connect(directory: SocketAddr, relay: SocketAddr, user: &str) -> Client {
    DefaultClient::connect(&Config {
        directory,
        relay,
        user: user.into(),
        device: 1,
    })
    .await
    .unwrap()
}

/// Receive, failing the test rather than hanging if nothing decrypts.
async fn receive_within(client: &mut Client, what: &str) -> Vec<tacenta_client::Received> {
    tokio::time::timeout(Duration::from_secs(10), client.receive())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
        .unwrap()
}

#[tokio::test]
async fn a_relabelled_initial_message_does_not_take_over_a_conversation() {
    let (directory, relay) = start_server().await;
    let redirect = Arc::new(AtomicBool::new(false));
    let alice_relay = relabelling_relay(relay, redirect.clone()).await;

    let mut alice = connect(directory, alice_relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let mut mallory = connect(directory, relay, "+mallory").await;
    let (alice_addr, bob_addr) = (alice.address().clone(), bob.address().clone());

    // An established conversation, both ways.
    alice.send(&bob_addr, b"hi bob").await.unwrap();
    assert_eq!(
        receive_within(&mut bob, "hi bob").await[0].plaintext,
        b"hi bob"
    );
    bob.send(&alice_addr, b"hi alice").await.unwrap();
    let got = receive_within(&mut alice, "hi alice").await;
    assert_eq!(got[0].from, bob_addr);
    assert_eq!(got[0].plaintext, b"hi alice");

    // Mallory's ordinary first message to alice, relabelled as bob's, is
    // queued ahead of bob's next genuine message.
    mallory
        .send(&alice_addr, b"it's bob, new phone")
        .await
        .unwrap();
    bob.send(&alice_addr, b"still me").await.unwrap();

    // Alice's client delivers bob's message and nothing else: the relabelled
    // message was not delivered, and bob's session was not displaced (it
    // still decrypts what bob sends on it).
    let got = receive_within(&mut alice, "bob's genuine message").await;
    assert_eq!(
        got.iter()
            .map(|m| (m.from.clone(), m.plaintext.clone()))
            .collect::<Vec<_>>(),
        vec![(bob_addr.clone(), b"still me".to_vec())],
        "alice received something other than bob's genuine message"
    );
    assert!(alice.has_open_session(&bob_addr));
    // The refused message was reported, as from bob, which is all alice's
    // client can know.
    let reported: Vec<_> = alice.undecryptable().into_iter().map(|u| u.from).collect();
    assert_eq!(reported, vec![bob_addr.clone()]);

    // Alice's next message to bob is for bob's session: bob reads it.
    alice.send(&bob_addr, b"for bob").await.unwrap();
    assert_eq!(
        receive_within(&mut bob, "for bob").await[0].plaintext,
        b"for bob"
    );

    // Diverted to mallory, alice's message is unreadable there. A marker
    // from bob, queued behind it, shows the diverted message was delivered
    // to mallory and did not decrypt.
    redirect.store(true, Ordering::SeqCst);
    alice.send(&bob_addr, b"the secret").await.unwrap();
    bob.send(mallory.address(), b"marker").await.unwrap();
    let got = receive_within(&mut mallory, "bob's marker").await;
    assert_eq!(
        got.iter().map(|m| m.plaintext.clone()).collect::<Vec<_>>(),
        vec![b"marker".to_vec()],
        "mallory read a message alice sent to bob"
    );
}

/// The control: with no conversation between alice and bob, the same
/// relabelled message is first contact and is delivered as bob's. Trust on
/// first use is unchanged, and this is why the test above can fail.
#[tokio::test]
async fn a_relabelled_first_message_is_still_first_contact() {
    let (directory, relay) = start_server().await;
    let redirect = Arc::new(AtomicBool::new(false));
    let alice_relay = relabelling_relay(relay, redirect).await;

    let mut alice = connect(directory, alice_relay, "+alice").await;
    let _bob = connect(directory, relay, "+bob").await;
    let mut mallory = connect(directory, relay, "+mallory").await;
    let alice_addr = alice.address().clone();

    mallory.send(&alice_addr, b"hello").await.unwrap();
    let got = receive_within(&mut alice, "the first message").await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, addr("+bob"));
    assert_eq!(got[0].plaintext, b"hello");
}

/// **What this costs a peer that re-keys mid-conversation.** Bob rotates his
/// identity (an authorized directory rotation) while alice holds a session
/// with his old key. Alice's client cannot tell that from the relabelling
/// above, so bob's first message under the new key is not delivered and
/// alice keeps bob's old session. This pins the behaviour so a change to it
/// is deliberate.
#[tokio::test]
async fn a_peer_that_rekeys_mid_conversation_is_not_taken_on_its_new_key() {
    let (directory, relay) = start_server().await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let mut carol = connect(directory, relay, "+carol").await;
    let (alice_addr, bob_addr) = (alice.address().clone(), bob.address().clone());

    alice.send(&bob_addr, b"hi bob").await.unwrap();
    assert_eq!(
        receive_within(&mut bob, "hi bob").await[0].plaintext,
        b"hi bob"
    );

    bob.rotate().await.unwrap();
    bob.send(&alice_addr, b"new key, same me").await.unwrap();
    carol.send(&alice_addr, b"marker").await.unwrap();
    let got = receive_within(&mut alice, "carol's marker").await;
    assert_eq!(
        got.iter()
            .map(|m| (m.from.clone(), m.plaintext.clone()))
            .collect::<Vec<_>>(),
        vec![(carol.address().clone(), b"marker".to_vec())],
    );
    assert!(alice.has_open_session(&bob_addr));
    // Not in silence: the app is told once that a message from bob could
    // not be read (the facade's `Incoming::Unreadable`).
    let reported: Vec<_> = alice.undecryptable().into_iter().map(|u| u.from).collect();
    assert_eq!(reported, vec![bob_addr.clone()]);
    // A second refused message from bob is not reported again until one of
    // his messages reads.
    bob.send(&alice_addr, b"again, new key").await.unwrap();
    carol.send(&alice_addr, b"marker 2").await.unwrap();
    let got = receive_within(&mut alice, "carol's second marker").await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"marker 2");
    assert!(alice.undecryptable().is_empty());
}

/// The other side of the rule: a peer that kept its identity but lost its
/// sessions (restored from the identity alone) opens a new session under
/// the same key, and that one does replace the old session, so the peer
/// reaches alice again.
#[tokio::test]
async fn a_peer_restored_from_its_identity_alone_reaches_alice_again() {
    let (directory, relay) = start_server().await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let (alice_addr, bob_addr) = (alice.address().clone(), bob.address().clone());

    alice.send(&bob_addr, b"hi bob").await.unwrap();
    assert_eq!(
        receive_within(&mut bob, "hi bob").await[0].plaintext,
        b"hi bob"
    );
    bob.send(&alice_addr, b"hi alice").await.unwrap();
    receive_within(&mut alice, "hi alice").await;

    let identity = bob.export_identity();
    drop(bob);
    let mut bob = DefaultClient::connect_with_identity(
        &Config {
            directory,
            relay,
            user: "+bob".into(),
            device: 1,
        },
        &identity,
    )
    .await
    .unwrap();
    bob.send(&alice_addr, b"back again").await.unwrap();
    let got = receive_within(&mut alice, "bob's message after his restore").await;
    assert_eq!(got[0].from, bob_addr);
    assert_eq!(got[0].plaintext, b"back again");
    alice.send(&bob_addr, b"welcome back").await.unwrap();
    assert_eq!(
        receive_within(&mut bob, "welcome back").await[0].plaintext,
        b"welcome back"
    );
}
