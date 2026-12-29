//! Metadata protection, M3 (decision 0173): what the server writes down
//! when one person looks another up does not name the person who asked.
//!
//! Alice asks the directory for Bob's keys (`LookupAs`), for the devices his
//! list names (`FetchDevices`) and for his list (`FetchList`), each request
//! naming and proving her. Then the server stops cleanly and writes its
//! snapshots. Neither the journal records written for those requests nor
//! any snapshot holds Alice's handle or identity key more often than before
//! she asked. The control has Alice send Bob a message instead, to a device
//! with no records key: the same search finds her, so a pass is not a
//! search that finds nothing.

use rand::TryRngCore as _;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use tacenta_accounts::AccountResponse;
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Label, ListBody, Published, Role, SignedList, Signer, SoftwareAccountKey,
};
use tacenta_directory::DirResponse;
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{
    AccountConnection, Connection, DirConnection, ProvisionConnection, ProvisionOutcome,
};
use tacenta_wire::{Envelope, Kind};

const BOB: &str = "acme/bob";
const ACCOUNT: [u8; 16] = [6; 16];

fn scratch_dir() -> PathBuf {
    let mut b = [0u8; 8];
    rand::rngs::OsRng.try_fill_bytes(&mut b).unwrap();
    std::env::temp_dir().join(format!("tacenta-lookups-{}", u64::from_le_bytes(b)))
}

fn config(data: &Path) -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        data_dir: Some(data.to_path_buf()),
        open_tenant_signup: true,
        ..Config::default()
    }
}

fn sign(p: &DefaultProvider) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    |ch| p.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
}

fn key(n: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
}

/// Bob's list: his phone alone.
fn bobs_list(phone: &DefaultProvider) -> SignedList {
    let mut ident = [0x05; 33];
    ident[1..].copy_from_slice(&CryptoProvider::identity_key(phone));
    let body = ListBody {
        deployment: [1; 32],
        account: ACCOUNT,
        user: BOB.into(),
        version: 1,
        issued: 1000,
        account_key: key(10).public(),
        recovery: key(20).public(),
        devices: vec![Device {
            ident,
            role: Role::Phone,
        }],
    };
    let sig = key(10).sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

/// Sign `user` in with the password and bind a device for it.
async fn device(
    accounts: std::net::SocketAddr,
    provisioning: std::net::SocketAddr,
    api_key: &str,
    user: &str,
) -> (DeviceAddr, DefaultProvider) {
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(api_key, user, "hunter2!!").await.unwrap()
    else {
        panic!("expected a session token");
    };
    let handle = format!("acme/{user}");
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut p = DefaultProvider::generate(&handle, 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
        .await
        .unwrap();
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    let outcome = prov
        .provision(
            &token,
            0,
            CryptoProvider::identity_key(&p),
            bundle,
            sign(&p),
        )
        .await
        .unwrap();
    let ProvisionOutcome::Assigned { device, .. } = outcome else {
        panic!("expected a device number, got {outcome:?}");
    };
    (DeviceAddr::new(handle, device), p)
}

/// Every file the server keeps under `data`, subdirectories included, by
/// path relative to `data`.
fn files(data: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut dirs = vec![data.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()) {
            let path = e.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.is_file() {
                let name = path
                    .strip_prefix(data)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(name, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// The bare username in a handle, `alice` in `acme/alice`.
fn username(handle: &str) -> &str {
    handle.rsplit('/').next().unwrap()
}

/// How often each file names Alice: her handle, her bare username (which
/// the handle contains, so a handle counts twice) or her identity key.
fn mentions(data: &Path, handle: &str, key: &[u8]) -> BTreeMap<String, usize> {
    files(data)
        .into_iter()
        .map(|(name, bytes)| {
            let n = count(&bytes, handle.as_bytes())
                + count(&bytes, username(handle).as_bytes())
                + count(&bytes, key);
            (name, n)
        })
        .collect()
}

enum Act {
    /// Alice looks Bob up three ways.
    LookUp,
    /// The control: Alice sends Bob a message.
    Send,
}

struct Outcome {
    /// Journal bytes written while Alice acted.
    written: Vec<u8>,
    /// Mentions of Alice in each file after the first clean stop.
    before: BTreeMap<String, usize>,
    /// The same after the second.
    after: BTreeMap<String, usize>,
    alice: String,
    alice_key: Vec<u8>,
}

async fn run(act: Act) -> Outcome {
    let data = scratch_dir();

    // Set up: a tenant, Alice and Bob each with a device, Bob's list. Then
    // a clean stop, so every snapshot is written.
    let server = Server::bind(&config(&data)).await.unwrap();
    let first_dir = server.directory_addr().unwrap();
    let accounts = server.accounts_addr().unwrap();
    let provisioning = server.provisioning_addr().unwrap();
    let directory = server.directory_for_test();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = acc
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    for user in ["alice", "bob"] {
        acc.sign_up_user(&api_key, user, "hunter2!!").await.unwrap();
    }
    drop(acc);
    let (alice, alice_p) = device(accounts, provisioning, &api_key, "alice").await;
    let (bob, bob_p) = device(accounts, provisioning, &api_key, "bob").await;
    assert!(
        directory.lock().unwrap().set_list(
            BOB,
            Published::first(bobs_list(&bob_p))
                .unwrap()
                .encode()
                .unwrap()
        )
    );
    // Bob stocks one-time bundles, so a lookup takes one and the journal
    // records it (opaque bytes here: the directory never reads them).
    let mut dir = DirConnection::connect(first_dir).await.unwrap();
    let stocked = dir
        .deposit_prekeys(
            &bob,
            CryptoProvider::identity_key(&bob_p).to_vec(),
            vec![b"one-time 1".to_vec(), b"one-time 2".to_vec()],
            sign(&bob_p),
        )
        .await
        .unwrap();
    assert!(
        !matches!(
            stocked,
            DirResponse::PossessionFailed | DirResponse::Unregistered
        ),
        "Bob's deposit is taken: {stocked:?}"
    );
    drop(dir);
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    let alice_key = CryptoProvider::identity_key(&alice_p).to_vec();
    let before = mentions(&data, &alice.user, &alice_key);
    let journal_before = files(&data);

    // Alice acts on a server restarted from those records.
    let server = Server::bind(&config(&data)).await.unwrap();
    let dir_at = server.directory_addr().unwrap();
    let relay = server.relay_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    match act {
        Act::LookUp => {
            let mut dir = DirConnection::connect(dir_at).await.unwrap();
            let found = dir.lookup_as(&bob, &alice, sign(&alice_p)).await.unwrap();
            assert!(
                matches!(found, DirResponse::Found { .. }),
                "Alice finds Bob's keys: {found:?}"
            );
            let devices = dir
                .fetch_devices(BOB, &ACCOUNT, &alice, sign(&alice_p))
                .await
                .unwrap();
            assert!(
                matches!(&devices, DirResponse::Devices { devices } if devices.len() == 1),
                "Alice gets Bob's one device: {devices:?}"
            );
            let list = dir
                .fetch_list(BOB, &ACCOUNT, &alice, sign(&alice_p))
                .await
                .unwrap();
            assert!(
                matches!(list, DirResponse::List { .. }),
                "Alice gets Bob's list: {list:?}"
            );
        }
        Act::Send => {
            let mut conn = Connection::connect_as(relay, &alice, sign(&alice_p))
                .await
                .unwrap();
            let sent = conn
                .request(&encode_request(&Request::Send {
                    to: bob.clone(),
                    envelope: Envelope {
                        kind: Kind::Dm,
                        payload: b"hello".to_vec(),
                    },
                }))
                .await
                .unwrap();
            assert_eq!(decode_response(&sent), Some(Response::Ok));
        }
    }
    // What the journal gained while Alice acted: the journal files only
    // grow, so the new bytes are each file's tail past its old length.
    let mut written = Vec::new();
    for (name, bytes) in files(&data) {
        if !Path::new(&name)
            .file_name()
            .is_some_and(|f| f.to_string_lossy().starts_with("journal-"))
        {
            continue;
        }
        let old = journal_before.get(&name).map_or(0, Vec::len);
        written.extend_from_slice(&bytes[old.min(bytes.len())..]);
    }
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    let after = mentions(&data, &alice.user, &alice_key);
    std::fs::remove_dir_all(&data).ok();
    Outcome {
        written,
        before,
        after,
        alice: alice.user,
        alice_key,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_records_do_not_show_who_looked_someone_up() {
    let o = run(Act::LookUp).await;
    assert!(
        !o.written.is_empty(),
        "taking one of Bob's one-time keys was journaled, so the search had something to read"
    );
    assert_eq!(
        count(&o.written, username(&o.alice).as_bytes()),
        0,
        "no new journal record names Alice, by handle or bare username"
    );
    assert_eq!(
        count(&o.written, &o.alice_key),
        0,
        "no new journal record holds Alice's key"
    );
    for (name, n) in &o.after {
        assert!(
            *n <= o.before.get(name).copied().unwrap_or(0),
            "{name} names Alice more often after her lookups ({} before, {n} after)",
            o.before.get(name).copied().unwrap_or(0)
        );
    }
}

/// The control: a message to a device without a records key is stored with
/// its sender, and the same search finds Alice in the journal and in the
/// relay's snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_search_finds_a_sender_in_plain_records() {
    let o = run(Act::Send).await;
    assert!(
        count(&o.written, o.alice.as_bytes()) > 0,
        "the journal names Alice"
    );
    let relay = |m: &BTreeMap<String, usize>| m.get("relay.snapshot").copied().unwrap_or(0);
    assert!(
        relay(&o.after) > relay(&o.before),
        "the relay snapshot names Alice more often after her message"
    );
}
