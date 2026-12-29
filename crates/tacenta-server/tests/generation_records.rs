//! The directory keeps a device's signed generation record and shows it with
//! every "older" verdict (decision 0163), over a real socket against the
//! server's own verifier. A record that does not verify under the bound
//! identity is refused and not kept; that check is defence in depth, since
//! the client checks the record itself.

use futures_util::FutureExt;
use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider, verify_generation_record};
use tacenta_directory::DirResponse;
use tacenta_relay::DeviceAddr;
use tacenta_server::{Config, Server};
use tacenta_transport::DirConnection;

async fn start() -> std::net::SocketAddr {
    let server = Server::bind(&Config {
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
    let dir_addr = server.directory_addr().unwrap();
    tokio::spawn(server.serve());
    dir_addr
}

#[tokio::test]
async fn the_directory_keeps_the_highest_verified_record_and_shows_it() {
    let dir_addr = start().await;
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut bob = DefaultProvider::generate("+bob", 1, &mut rng).unwrap();
    let mallory = DefaultProvider::generate("+bob", 1, &mut rng).unwrap();
    let me = DeviceAddr::new("+bob", 1);
    let identity = CryptoProvider::identity_key(&bob);
    let bundle = CryptoProvider::publish_bundle(&mut bob, &mut rng)
        .now_or_never()
        .unwrap()
        .unwrap();
    let mut dir = DirConnection::connect(dir_addr).await.unwrap();
    assert_eq!(
        dir.register(&me, identity.clone(), bundle, |ch| {
            bob.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
        })
        .await
        .unwrap(),
        DirResponse::Registered
    );
    let record = |p: &DefaultProvider, at: u64| {
        p.sign_generation_record("+bob", 1, at, &mut rand::rngs::OsRng.unwrap_err())
    };
    let witness = async |dir: &mut DirConnection, at: u64, rec: Vec<u8>| {
        dir.witness_record(&me, at, rec, |ch| {
            bob.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
        })
        .await
        .unwrap()
    };

    // A record that does not verify under Bob's key is refused and not kept.
    for bad in [
        record(&mallory, 9),
        record(&bob, 8),
        Vec::new(),
        bob.sign_generation_record("+bob", 2, 9, &mut rng),
    ] {
        let mut d = DirConnection::connect(dir_addr).await.unwrap();
        assert_eq!(witness(&mut d, 9, bad).await, DirResponse::PossessionFailed);
    }
    let mut d = DirConnection::connect(dir_addr).await.unwrap();
    assert_eq!(
        witness(&mut d, 1, record(&bob, 1)).await,
        DirResponse::Fresh
    );

    let mut d = DirConnection::connect(dir_addr).await.unwrap();
    assert_eq!(
        witness(&mut d, 7, record(&bob, 7)).await,
        DirResponse::Fresh
    );
    let mut d = DirConnection::connect(dir_addr).await.unwrap();
    match witness(&mut d, 3, record(&bob, 3)).await {
        DirResponse::Older { generation, record } => {
            assert_eq!(generation, 7);
            assert!(verify_generation_record(&identity, "+bob", 1, 7, &record));
        }
        other => panic!("expected Older, got {other:?}"),
    }
}
