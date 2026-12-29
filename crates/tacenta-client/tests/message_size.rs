//! The size limit a send promises (`MAX_MESSAGE_BYTES`): a message at the
//! limit goes as the first message, which carries the handshake, and as a
//! later one; one byte more is refused before any ratchet step, and nothing
//! is kept.

use std::net::{IpAddr, Ipv4Addr};

use tacenta_client::{Config, DefaultClient, ErrorKind, MAX_MESSAGE_BYTES};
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

async fn connect(
    directory: std::net::SocketAddr,
    relay: std::net::SocketAddr,
    user: &str,
) -> DefaultClient {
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
async fn a_message_at_the_limit_goes_first_and_later() {
    let (directory, relay) = start_server().await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let (to_bob, to_alice) = (bob.address().clone(), alice.address().clone());
    let at_limit = vec![b'x'; MAX_MESSAGE_BYTES];

    let over = alice
        .send(&to_bob, &vec![b'x'; MAX_MESSAGE_BYTES + 1])
        .await;
    assert_eq!(over.unwrap_err().kind(), ErrorKind::InvalidArgument);
    assert_eq!(alice.unconfirmed_sends(), 0, "nothing kept");

    alice
        .send(&to_bob, &at_limit)
        .await
        .expect("the first message, with the handshake, at the limit");
    let got = bob.receive().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext.len(), MAX_MESSAGE_BYTES);

    bob.send(&to_alice, &at_limit)
        .await
        .expect("the reply at the limit");
    assert_eq!(alice.receive().await.unwrap().len(), 1);
    alice
        .send(&to_bob, &at_limit)
        .await
        .expect("a later message at the limit");
    assert_eq!(bob.receive().await.unwrap().len(), 1);
}
