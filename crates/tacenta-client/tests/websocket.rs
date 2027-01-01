//! The whole handle through the WebSocket carriage (decision 0090):
//! a real server, the gateway in front of it, a document offering the
//! carriage, and two users who sign up, sign in, message and reconnect
//! without any of them touching a TCP port of the server.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use tacenta_accounts::{AccountResponse, AccountStore, Accounts};
use tacenta_client::{ClientTls, ServiceDocument, TenantHandle, Tls};
use tacenta_gateway::{GatewayState, app};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

async fn server() -> ([u16; 4], String) {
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
        open_tenant_signup: true,
    })
    .await
    .unwrap();
    let ports = [
        server.directory_addr().unwrap().port(),
        server.relay_addr().unwrap().port(),
        server.accounts_addr().unwrap().port(),
        server.provisioning_addr().unwrap().port(),
    ];
    let accounts = server.accounts_addr().unwrap();
    tokio::spawn(server.serve());
    let mut admin = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = admin
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    (ports, api_key)
}

/// The gateway serving a document that offers the carriage at itself.
async fn gateway(ports: [u16; 4]) -> ServiceDocument {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let doc = ServiceDocument::on("127.0.0.1", "127.0.0.1", ports, Tls::None)
        .with_ws(&format!("ws://127.0.0.1:{port}/v1/ws"));
    let state =
        GatewayState::with_service(Arc::new(AccountStore::memory(Accounts::new())), doc.clone())
            .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app(state, &[])).await.unwrap();
    });
    doc
}

#[tokio::test]
async fn two_users_message_through_the_carriage() {
    let (ports, api_key) = server().await;
    let doc = gateway(ports).await;
    let tenant = TenantHandle::from_document(&api_key, &doc, &ClientTls::web_pki())
        .await
        .unwrap()
        .websocket()
        .unwrap();
    assert!(tenant.is_websocket());

    tenant.sign_up("alice", "hunter2!!").await.unwrap();
    tenant.sign_up("bob", "hunter2!!").await.unwrap();
    let mut alice = tenant.sign_in("alice", "hunter2!!").await.unwrap();
    let mut bob = tenant.sign_in("bob", "hunter2!!").await.unwrap();

    let to_bob = alice.find("bob").await.unwrap().unwrap();
    alice.send(&to_bob.address, b"over the wire").await.unwrap();
    let inbox = bob.receive().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"over the wire");

    // The relay's push and the reply come back the same way.
    bob.send(alice.address(), b"and back").await.unwrap();
    assert_eq!(alice.receive().await.unwrap()[0].plaintext, b"and back");

    // A reconnect re-dials directory and relay through the carriage too.
    alice.reconnect().await.unwrap();
    bob.send(alice.address(), b"after reconnect").await.unwrap();
    assert_eq!(
        alice.receive().await.unwrap()[0].plaintext,
        b"after reconnect"
    );
}

/// A port that carries connections to `port` until the signal, and then
/// nothing more on those there are, without closing them.
async fn goes_silent(port: u16) -> (u16, Arc<tokio::sync::Notify>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().port();
    let silence = Arc::new(tokio::sync::Notify::new());
    let signal = silence.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            let signal = signal.clone();
            tokio::spawn(async move {
                let mut far = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                    () = signal.notified() => std::future::pending().await,
                }
            });
        }
    });
    (at, silence)
}

/// The network goes silent behind the gateway, whose WebSocket stays open: a
/// send does not wait for it, and arrives over a new one, once.
#[tokio::test]
async fn a_send_into_silence_arrives_through_the_carriage() {
    let (mut ports, api_key) = server().await;
    let (relay, silence) = goes_silent(ports[1]).await;
    ports[1] = relay;
    let doc = gateway(ports).await;
    let tenant = TenantHandle::from_document(&api_key, &doc, &ClientTls::web_pki())
        .await
        .unwrap()
        .websocket()
        .unwrap();
    tenant.sign_up("alice", "hunter2!!").await.unwrap();
    tenant.sign_up("bob", "hunter2!!").await.unwrap();
    let mut alice = tenant.sign_in("alice", "hunter2!!").await.unwrap();
    let mut bob = tenant.sign_in("bob", "hunter2!!").await.unwrap();

    silence.notify_waiters();
    let sent = async {
        let sent = alice.send(bob.address(), b"into silence");
        tokio::time::timeout(Duration::from_secs(29), sent).await
    };
    let later = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(19)).await;
        tokio::time::resume();
    };
    let (sent, ()) = tokio::join!(sent, later);
    sent.expect("it waits for a dead connection").unwrap();

    bob.reconnect().await.unwrap();
    let inbox = bob.receive().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"into silence");
    assert!(bob.drain().await.unwrap().is_empty());
}
