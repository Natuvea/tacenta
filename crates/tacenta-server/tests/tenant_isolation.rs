//! Tenants are closed to each other on the server, not only in the SDK: a
//! client that addresses another tenant's handle directly is refused by the
//! relay and the directory exactly as for a handle nobody registered.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_directory::DirResponse;
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{Connection, DirConnection};
use tacenta_wire::{Envelope, Kind};

fn config() -> Config {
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

/// Open (`TACENTA_DIRECTORY_TENANT_LOOKUP=open`, not the default): anonymous
/// lookups of tenant handles are answered as they were in v1.12, for the
/// clients that know nothing else. Messaging is refused all the same, and
/// `LookupAs` is tenant-scoped.
#[tokio::test]
async fn the_relay_refuses_another_tenant_with_lookups_open_for_older_clients() {
    refuses_another_tenant(false).await;
}

/// Closed (the default): an anonymous lookup of a tenant handle is refused
/// too, whether or not it is registered.
#[tokio::test]
async fn the_relay_and_the_directory_refuse_another_tenant_with_lookups_closed() {
    refuses_another_tenant(true).await;
}

async fn refuses_another_tenant(closed: bool) {
    let server = Server::bind(&Config {
        close_tenant_lookup: closed,
        ..config()
    })
    .await
    .unwrap();
    let dir_addr = server.directory_addr().unwrap();
    let relay_addr = server.relay_addr().unwrap();

    // Three tenant devices, bound as provisioning binds them.
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let names = ["acme/alice", "acme/bob", "globex/bob"];
    let mut parties = Vec::new();
    for name in names {
        let mut p = DefaultProvider::generate(name, 1, &mut rng).unwrap();
        let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
            .await
            .unwrap();
        let identity = CryptoProvider::identity_key(&p);
        let addr = DeviceAddr::new(name, 1);
        server
            .directory_changes_for_test(|d| {
                d.register(&addr, identity, bundle);
            })
            .await
            .unwrap();
        parties.push((addr, p));
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let (alice, alice_p) = &parties[0];
    let acme_bob = &parties[1].0;
    let globex_bob = &parties[2].0;
    let stranger = DeviceAddr::new("globex/nobody", 1);

    // The relay: another tenant's registered device is refused as one that
    // does not exist; the same tenant's is accepted.
    let mut conn = Connection::connect_as(relay_addr, alice, sign(alice_p))
        .await
        .unwrap();
    for (to, want) in [
        (globex_bob, Response::UnknownRecipient),
        (&stranger, Response::UnknownRecipient),
        (acme_bob, Response::Ok),
    ] {
        let resp = conn.request(&send_to(to)).await.unwrap();
        assert_eq!(decode_response(&resp), Some(want), "send to {}", to.user);
    }

    // The directory, plain lookup. Closed: every tenant handle is
    // Unauthorized, registered or not, so it says nothing about who exists.
    // Open: answered as in v1.12.
    let mut dir = DirConnection::connect(dir_addr).await.unwrap();
    for (to, registered) in [(globex_bob, true), (&stranger, false), (acme_bob, true)] {
        let r = dir.lookup(to).await.unwrap();
        if closed {
            assert_eq!(r, DirResponse::Unauthorized, "{}", to.user);
        } else if registered {
            assert!(matches!(r, DirResponse::Found { .. }), "{}: {r:?}", to.user);
        } else {
            assert_eq!(r, DirResponse::NotFound, "{}", to.user);
        }
    }

    // The directory, as alice: another tenant's device is NotFound, as one
    // nobody registered; her own tenant's is found.
    for (to, found) in [(globex_bob, false), (&stranger, false), (acme_bob, true)] {
        let r = dir.lookup_as(to, alice, sign(alice_p)).await.unwrap();
        if found {
            assert!(matches!(r, DirResponse::Found { .. }), "{}: {r:?}", to.user);
        } else {
            assert_eq!(r, DirResponse::NotFound, "{}", to.user);
        }
    }

    // The caller must prove it is who it claims to be.
    let (_, globex_p) = &parties[2];
    let forged = dir
        .lookup_as(acme_bob, alice, sign(globex_p))
        .await
        .unwrap();
    assert_eq!(forged, DirResponse::PossessionFailed);
    let unbound = DeviceAddr::new("acme/carol", 1);
    let r = dir
        .lookup_as(acme_bob, &unbound, sign(alice_p))
        .await
        .unwrap();
    assert_eq!(r, DirResponse::Unregistered);

    stop.send(()).unwrap();
    handle.await.unwrap().unwrap();
}
