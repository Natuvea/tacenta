//! Directory changes survive an unclean stop: the server is dropped without
//! its shutdown snapshot (as a SIGKILL leaves it) and bound again on the same
//! data directory, which replays the journal.
//!
//! The case that matters most is a one-time prekey bundle that was handed
//! out: restored into the pool, it could be handed to a second peer.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use tacenta_relay::DeviceAddr;
use tacenta_server::{Config, Server};

fn config(data_dir: PathBuf) -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        database_url: None,
        data_dir: Some(data_dir),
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

#[tokio::test]
async fn directory_changes_survive_an_unclean_stop() {
    let dir = std::env::temp_dir().join(format!("tacenta-journal-crash-{}", rand::random::<u64>()));
    let a = DeviceAddr::new("alice", 1);

    let server = Server::bind(&config(dir.clone())).await.unwrap();
    server
        .directory_changes_for_test(|d| {
            d.register(&a, b"id".to_vec(), b"fallback".to_vec());
            d.deposit_prekeys(&a, b"id", vec![b"one".to_vec(), b"two".to_vec()]);
            assert_eq!(d.take_bundle(&a), Some(b"one".to_vec()));
        })
        .await
        .unwrap();
    // No serve, no persist: the process just ends.
    drop(server);

    let server = Server::bind(&config(dir.clone())).await.unwrap();
    server
        .directory_changes_for_test(|d| {
            assert_eq!(
                d.identity(&a),
                Some(&b"id"[..]),
                "the registration survived"
            );
            assert_eq!(
                d.pool_depth(&a),
                1,
                "the handed-out bundle did not come back"
            );
            assert_eq!(d.take_bundle(&a), Some(b"two".to_vec()));
        })
        .await
        .unwrap();
    drop(server);
    std::fs::remove_dir_all(&dir).ok();
}
