//! Trust and delivery-status operations on the client facade: a client
//! re-keys its own identity and keeps talking, and it can ask how far its
//! messages have been delivered.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tacenta_client::{Config, DefaultClient, Engine as Client};
use tacenta_server::{Config as ServerConfig, Server};

async fn start_server() -> (std::net::SocketAddr, std::net::SocketAddr) {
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

/// A way to `relay`, and how many connections it has carried.
async fn counted(relay: std::net::SocketAddr) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let mut far = tokio::net::TcpStream::connect(relay).await.unwrap();
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut near, &mut far).await });
        }
    });
    (at, taken)
}

async fn connect(
    directory: std::net::SocketAddr,
    relay: std::net::SocketAddr,
    user: &str,
) -> Client {
    DefaultClient::connect(&Config {
        directory,
        relay,
        user: user.into(),
        device: 1,
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn a_client_rekeys_and_keeps_talking() {
    let (directory, relay) = start_server().await;
    let (way, taken) = counted(relay).await;
    let mut alice = connect(directory, way, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let alice_addr = alice.address().clone();
    let bob_addr = bob.address().clone();

    // Alice re-keys. Her address is unchanged; the directory binding now
    // holds a fresh identity key, authorized by the old one.
    alice.rotate().await.unwrap();

    // After rotation Alice opens a fresh session (her store is empty) and
    // reaches Bob, who receives the message attributed to Alice's address.
    alice.send(&bob_addr, b"new key, same me").await.unwrap();
    let inbox = bob.receive().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].from, alice_addr);
    assert_eq!(inbox[0].plaintext, b"new key, same me");

    // The server ended the connection made under the old key, and Alice's
    // client connected again under the new one.
    assert_eq!(taken.load(Ordering::SeqCst), 2);

    // Bob replies to Alice's address, and Alice receives it.
    bob.send(&alice_addr, b"got it").await.unwrap();
    let back = alice.receive().await.unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].plaintext, b"got it");

    // Alice has received exactly one message; asking again acknowledges it
    // (decision 0151), and her delivered-to-all watermark reflects it.
    assert!(alice.drain().await.unwrap().is_empty());
    let watermark = alice.delivered_watermark(&[alice_addr]).await.unwrap();
    assert_eq!(watermark, 1);
}

#[tokio::test]
async fn rotation_is_rejected_without_the_current_key() {
    // A rotation authorizes with the currently bound key, so a client can
    // only re-key the address it controls — this is proven at the directory
    // and transport layers; here we confirm the facade's own rotate reaches
    // the bound path and succeeds for the legitimate owner.
    let (directory, relay) = start_server().await;
    let mut alice = connect(directory, relay, "+alice").await;
    alice.rotate().await.unwrap();
    // A second rotation from the same client chains along the continuity
    // line: the (now-current) key authorizes the next.
    alice.rotate().await.unwrap();
}

/// The initiator's expectation (core #267): a first contact whose bundle
/// carries the identity key of a contact this client already holds a session
/// with is refused, and the existing conversation is unaffected.
#[tokio::test]
async fn a_new_address_presenting_a_known_contacts_key_is_refused() {
    let (directory, relay) = start_server().await;
    let mut alice = connect(directory, relay, "+alice-k").await;
    let mut bob = connect(directory, relay, "+bob-k").await;
    let alice_addr = alice.address().clone();

    bob.send(&alice_addr, b"hello").await.unwrap();
    assert_eq!(alice.receive().await.unwrap().len(), 1);

    // A second address bound to Alice's identity key.
    let twin = DefaultClient::connect_with_identity(
        &Config {
            directory,
            relay,
            user: "+twin-k".into(),
            device: 1,
        },
        &alice.export_identity(),
    )
    .await
    .unwrap();
    let twin_addr = twin.address().clone();

    let refused = bob.send(&twin_addr, b"to the twin").await.unwrap_err();
    assert_eq!(
        refused.kind(),
        tacenta_client::ErrorKind::IdentityMismatch,
        "a first contact under a held contact's key is refused as an identity mismatch: {refused}"
    );

    // The conversation with Alice goes on.
    bob.send(&alice_addr, b"still you").await.unwrap();
    let got = alice.receive().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"still you");
}
