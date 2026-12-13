//! The relay delivers only within a tenant: a send addressed to another
//! tenant's device is refused exactly as one to a device nobody registered.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::Connection;
use tacenta_wire::{Envelope, Kind};

fn config() -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        ..Config::default()
    }
}

fn sign(p: &DefaultProvider) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    |ch| p.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
}

fn send_to(to: &DeviceAddr) -> Vec<u8> {
    encode_request(&Request::Send {
        to: to.clone(),
        envelope: Envelope {
            kind: Kind::Dm,
            payload: b"payload".to_vec(),
        },
    })
}

#[tokio::test]
async fn the_relay_refuses_a_send_to_another_tenant() {
    let server = Server::bind(&config()).await.unwrap();
    let relay_addr = server.relay_addr().unwrap();
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut parties = Vec::new();
    for name in ["acme/alice", "acme/bob", "globex/bob", "carol"] {
        let mut p = DefaultProvider::generate(name, 1, &mut rng).unwrap();
        let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
            .await
            .unwrap();
        let identity = CryptoProvider::identity_key(&p);
        let addr = DeviceAddr::new(name, 1);
        server
            .directory_for_test()
            .lock()
            .unwrap()
            .register(&addr, identity, bundle);
        parties.push((addr, p));
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let (alice, alice_p) = &parties[0];
    let (acme_bob, globex_bob, carol) = (&parties[1].0, &parties[2].0, &parties[3].0);
    let stranger = DeviceAddr::new("globex/nobody", 1);

    let mut conn = Connection::connect_as(relay_addr, alice, sign(alice_p))
        .await
        .unwrap();
    for (to, want) in [
        (globex_bob, Response::UnknownRecipient),
        (carol, Response::UnknownRecipient),
        (&stranger, Response::UnknownRecipient),
        (acme_bob, Response::Ok),
    ] {
        let resp = conn.request(&send_to(to)).await.unwrap();
        assert_eq!(decode_response(&resp), Some(want), "send to {}", to.user);
    }

    // And from outside any tenant into one.
    let (carol, carol_p) = &parties[3];
    let mut conn = Connection::connect_as(relay_addr, carol, sign(carol_p))
        .await
        .unwrap();
    let resp = conn.request(&send_to(acme_bob)).await.unwrap();
    assert_eq!(decode_response(&resp), Some(Response::UnknownRecipient));

    stop.send(()).unwrap();
    handle.await.unwrap().unwrap();
}
