//! Metadata protection, M1: for a device with a records key, what the
//! server stores for a waiting message (the relay snapshot and the journal)
//! holds no sender: not the address and not the identity key the message
//! may carry. The control, a device without a key, finds both, so the
//! search is shown to work. After an unclean stop the journal is replayed
//! and the device opens every item.

use futures_util::FutureExt;
use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_core::records::{RecordsKey, decode_item, open_from};
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{Connection, DirConnection};
use tacenta_wire::{Envelope, Kind};

fn now<T>(fut: impl std::future::Future<Output = T>) -> T {
    fut.now_or_never().expect("synchronous")
}

fn scratch_dir() -> PathBuf {
    let mut b = [0u8; 8];
    rand::rngs::OsRng.try_fill_bytes(&mut b).unwrap();
    std::env::temp_dir().join(format!("tacenta-records-{}", u64::from_le_bytes(b)))
}

fn config(data_dir: &Path) -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        database_url: None,
        data_dir: Some(data_dir.to_path_buf()),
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

struct Device {
    addr: DeviceAddr,
    party: DefaultProvider,
}

async fn register(dir_addr: std::net::SocketAddr, user: &str) -> Device {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut party = DefaultProvider::generate(user, 1, &mut rng).unwrap();
    let addr = DeviceAddr::new(user, 1);
    let bundle = now(CryptoProvider::publish_bundle(&mut party, &mut rng)).unwrap();
    let mut dir = DirConnection::connect(dir_addr).await.unwrap();
    dir.register(&addr, CryptoProvider::identity_key(&party), bundle, |ch| {
        party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
    })
    .await
    .unwrap();
    Device { addr, party }
}

async fn connect(relay: std::net::SocketAddr, d: &Device) -> Connection {
    Connection::connect_as(relay, &d.addr, |ch| {
        d.party
            .sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
    })
    .await
    .unwrap()
}

async fn ask(conn: &mut Connection, request: Request) -> Response {
    decode_response(&conn.request(&encode_request(&request)).await.unwrap()).unwrap()
}

/// The relay records in the journal (kinds 1 and 3), as raw payloads.
fn relay_records(dir: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("journal-")
        })
        .collect();
    names.sort();
    for path in names {
        let bytes = std::fs::read(&path).unwrap();
        let mut at = 0;
        while at + 4 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let body = &bytes[at + 4..at + 4 + len];
            if matches!(body[8], 1 | 3) {
                out.push(body[9..].to_vec());
            }
            at += 4 + len + 4;
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn shows(hay: &[u8], alice_key: &[u8]) -> bool {
    contains(hay, b"+alice") || contains(hay, alice_key)
}

/// Alice sends Bob a message, Bob registers a records key (when `keyed`),
/// Alice sends a second and resends it. Each payload carries Alice's
/// identity key, as a first message does. Then the server stops uncleanly
/// and a new one replays the journal; Bob polls it, and it stops cleanly,
/// writing a snapshot. Returns whether a record written after the
/// registration, or that snapshot, shows Alice, and what Bob was given.
async fn run(keyed: bool) -> (bool, Option<RecordsKey>, Response, Vec<u8>) {
    let data = scratch_dir();
    let server = Server::bind(&config(&data)).await.unwrap();
    let (dir_addr, relay_addr) = (
        server.directory_addr().unwrap(),
        server.relay_addr().unwrap(),
    );
    let handle = tokio::spawn(server.serve());
    let alice = register(dir_addr, "+alice").await;
    let bob = register(dir_addr, "+bob").await;
    let alice_key = CryptoProvider::identity_key(&alice.party).to_vec();
    let envelope = |n: u8| Envelope {
        kind: Kind::Dm,
        payload: [alice_key.as_slice(), &[n]].concat(),
    };
    let mut a = connect(relay_addr, &alice).await;
    let mut b = connect(relay_addr, &bob).await;
    let send = |n| Request::Send {
        to: bob.addr.clone(),
        envelope: envelope(n),
    };
    assert_eq!(ask(&mut a, send(1)).await, Response::Ok);
    let before = relay_records(&data).len();
    let key = keyed.then(RecordsKey::generate);
    if let Some(k) = &key {
        // A key no seal to it would be secret under is refused.
        for weak in [[0; 32], [0xff; 32]] {
            assert_eq!(
                ask(&mut b, Request::SetRecordsKey { key: weak }).await,
                Response::RecordsKeySet { accepted: false }
            );
        }
        assert_eq!(
            ask(&mut b, Request::SetRecordsKey { key: k.public() }).await,
            Response::RecordsKeySet { accepted: true }
        );
    }
    assert_eq!(ask(&mut a, send(2)).await, Response::Ok);
    assert_eq!(ask(&mut a, send(2)).await, Response::Ok);
    // Another message while one waits is not a resend: it is kept too.
    assert_eq!(ask(&mut a, send(3)).await, Response::Ok);
    let after: Vec<Vec<u8>> = relay_records(&data).split_off(before);
    let mut seen = after.iter().any(|r| shows(r, &alice_key));

    // An unclean stop: every acknowledged change is in the journal.
    handle.abort();
    let _ = handle.await;
    drop((a, b));
    let server = Server::bind(&config(&data)).await.unwrap();
    let relay_addr = server.relay_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let mut b = connect(relay_addr, &bob).await;
    let polled = ask(
        &mut b,
        Request::Poll {
            device: bob.addr.clone(),
        },
    )
    .await;
    drop(b);
    stop.send(()).unwrap();
    handle.await.unwrap().unwrap();
    seen |= shows(
        &std::fs::read(data.join("relay.snapshot")).unwrap(),
        &alice_key,
    );
    std::fs::remove_dir_all(&data).ok();
    (seen, key, polled, alice_key)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_records_of_a_keyed_device_hold_no_sender() {
    let (seen, key, polled, alice_key) = run(true).await;
    assert!(
        !seen,
        "no record after the registration, and no snapshot, shows Alice"
    );
    // After the replay Bob gets the three messages, sealed, and opens each; the
    // resend was stored once; the first was sealed at registration.
    let Response::DeliveredSealed { from: 0, items } = polled else {
        panic!("expected sealed items, got {polled:?}");
    };
    assert_eq!(items.len(), 3, "the resend was stored once");
    let key = key.unwrap();
    for (n, sealed) in items.iter().enumerate() {
        let item = open_from(&key, sealed).expect("Bob opens it");
        let (user, device, envelope) = decode_item(&item).unwrap();
        assert_eq!((user.as_str(), device), ("+alice", 1));
        let envelope = tacenta_wire::decode(envelope).unwrap();
        assert_eq!(
            envelope.payload,
            [alice_key.as_slice(), &[n as u8 + 1]].concat()
        );
    }
}

/// The control: without a key the same search finds Alice, so a pass above
/// is not a search that finds nothing anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_records_of_a_device_without_a_key_show_the_sender() {
    let (seen, _, polled, _) = run(false).await;
    assert!(seen, "the search finds Alice in plain records");
    assert!(matches!(polled, Response::Delivered { messages, .. } if messages.len() == 3));
}
