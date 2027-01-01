//! Metadata protection, M1, through the client: a device's client gives the
//! server its records key before its first poll, and from then on what the
//! server journals for a message to it holds no sender. The client opens
//! what it is given and reads the messages as before. The control, a
//! message sent before the recipient's first poll, is journaled with its
//! sender, so the search is shown to find one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use tacenta_client::{Config, DefaultClient};
use tacenta_server::{Config as ServerConfig, Server};

fn scratch_dir() -> PathBuf {
    std::env::temp_dir().join(format!("tacenta-client-records-{}", rand::random::<u64>()))
}

async fn start_server(data: &Path) -> (SocketAddr, SocketAddr) {
    serve(bind_server(data).await)
}

fn serve(server: Server) -> (SocketAddr, SocketAddr) {
    let directory = server.directory_addr().unwrap();
    let relay = server.relay_addr().unwrap();
    tokio::spawn(server.serve());
    (directory, relay)
}

async fn bind_server(data: &Path) -> Server {
    Server::bind(&ServerConfig {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        database_url: None,
        data_dir: Some(data.to_path_buf()),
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
    .unwrap()
}

async fn connect(directory: SocketAddr, relay: SocketAddr, user: &str) -> DefaultClient {
    DefaultClient::connect(&Config {
        directory,
        relay,
        user: user.into(),
        device: 1,
    })
    .await
    .unwrap()
}

/// The journal's relay records (kind 1, a request with its sender first;
/// kind 3, a sealed item with its recipient first), in order.
fn relay_records(dir: &Path) -> Vec<(u8, Vec<u8>)> {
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
    let mut out = Vec::new();
    for path in names {
        let bytes = std::fs::read(&path).unwrap();
        let mut at = 0;
        while at + 4 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let body = &bytes[at + 4..at + 4 + len];
            if matches!(body[8], 1 | 3) {
                out.push((body[8], body[9..].to_vec()));
            }
            at += 4 + len + 4;
        }
    }
    out
}

/// Whether a record shows Alice as a sender: a request she made, or a
/// sealed item with her name anywhere in it. A request naming her as the
/// recipient does not count (the relay keeps recipients).
fn names_alice((kind, payload): &(u8, Vec<u8>)) -> bool {
    match kind {
        1 => payload.get(4..10) == Some(b"+alice".as_slice()),
        _ => payload.windows(6).any(|w| w == b"+alice"),
    }
}

#[tokio::test]
async fn after_its_first_poll_a_device_is_stored_for_with_no_sender() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();

    // The control: sent before Bob's first poll, so before his key.
    alice.send(&to_bob, b"before").await.unwrap();
    let before = relay_records(&data);
    assert!(before.iter().any(names_alice), "the search finds a sender");

    // Bob's first poll gives his key (sealing the waiting message) and
    // reads it.
    let got = bob.receive().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].plaintext, b"before");
    let registered = relay_records(&data).len();

    alice.send(&to_bob, b"after one").await.unwrap();
    alice.send(&to_bob, b"after two").await.unwrap();
    let after = relay_records(&data).split_off(registered);
    assert!(!after.is_empty(), "the later sends were journaled");
    assert!(
        !after.iter().any(names_alice),
        "no record after Bob's key names Alice"
    );
    let mut got = Vec::new();
    while got.len() < 2 {
        got.extend(bob.receive().await.unwrap());
    }
    let texts: Vec<&[u8]> = got.iter().map(|m| m.plaintext.as_slice()).collect();
    assert_eq!(texts, [b"after one".as_slice(), b"after two"]);
    assert_eq!(got[0].from.user, "+alice", "Bob still learns who wrote");

    // A reconnect gives the same key again and journals nothing for it.
    let count = relay_records(&data).len();
    bob.reconnect().await.unwrap();
    assert!(bob.drain().await.unwrap().is_empty());
    let added = relay_records(&data).split_off(count);
    assert!(added.iter().all(|r| !names_alice(r)));
    std::fs::remove_dir_all(&data).ok();
}

/// Code read 1, MA-2: more waiting for a device than one frame can carry
/// (17 messages at the size limit, sealed: about 17 MiB) is handed over in
/// pages, and the device reads every message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queue_larger_than_a_frame_is_read_in_pages() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();
    assert!(bob.drain().await.unwrap().is_empty(), "Bob gives his key");
    for i in 0..17u8 {
        let mut text = vec![b'x'; tacenta_client::MAX_MESSAGE_BYTES];
        text[0] = i;
        alice.send(&to_bob, &text).await.unwrap();
    }
    let mut got = Vec::new();
    let mut batches = 0;
    while got.len() < 17 {
        let batch = tokio::time::timeout(std::time::Duration::from_secs(60), bob.receive())
            .await
            .expect("a page arrives")
            .unwrap();
        batches += 1;
        got.extend(batch);
    }
    assert!(batches > 2, "read in pages ({batches})");
    let firsts: Vec<u8> = got.iter().map(|m| m.plaintext[0]).collect();
    assert_eq!(firsts, (0..17).collect::<Vec<u8>>());
    std::fs::remove_dir_all(&data).ok();
}

/// Code read 1, delta DM-2: an app that waits on the mail signal before
/// each drain is woken for the next page by the client itself, since no
/// push comes for messages already waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_waiting_on_mail_is_woken_for_the_next_page() {
    let data = scratch_dir();
    let (directory, relay) = start_server(&data).await;
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, relay, "+bob").await;
    let to_bob = bob.address().clone();
    assert!(bob.drain().await.unwrap().is_empty(), "Bob gives his key");
    for i in 0..17u8 {
        let mut text = vec![b'x'; tacenta_client::MAX_MESSAGE_BYTES];
        text[0] = i;
        alice.send(&to_bob, &text).await.unwrap();
    }
    let mail = bob.mail();
    let mut got = Vec::new();
    while got.len() < 17 {
        tokio::time::timeout(std::time::Duration::from_secs(5), mail.wait())
            .await
            .expect("woken while messages wait");
        got.extend(bob.drain().await.unwrap());
    }
    assert_eq!(got.len(), 17);
    std::fs::remove_dir_all(&data).ok();
}

/// How a connection fails, once the client is signed in and this many of its
/// requests were answered.
#[derive(Clone, Copy)]
enum Fails {
    /// It stays open and carries nothing.
    Silent(usize),
    /// It ends at the next request, as with a server from before M1.
    Closes,
}

/// A port that carries connections to `to`; the first of them fail as `plan`
/// says, in turn.
async fn failing_at_first(to: SocketAddr, plan: &'static [Fails]) -> SocketAddr {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;
    async fn frame(from: &mut TcpStream, to: &mut TcpStream) {
        let len = from.read_u32().await.unwrap();
        let mut frame = vec![0; len as usize];
        from.read_exact(&mut frame).await.unwrap();
        to.write_u32(len).await.unwrap();
        to.write_all(&frame).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut plan = plan.iter();
        while let Ok((mut near, _)) = listener.accept().await {
            let fails = plan.next().copied();
            let mut far = TcpStream::connect(to).await.unwrap();
            tokio::spawn(async move {
                let Some(fails) = fails else {
                    let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                    return;
                };
                // The challenge, the client's answer, and that it is right.
                frame(&mut far, &mut near).await;
                frame(&mut near, &mut far).await;
                frame(&mut far, &mut near).await;
                match fails {
                    Fails::Silent(answered) => {
                        for _ in 0..answered {
                            frame(&mut near, &mut far).await;
                            frame(&mut far, &mut near).await;
                        }
                        std::future::pending::<()>().await;
                    }
                    Fails::Closes => {
                        let _ = near.read_u32().await;
                    }
                }
            });
        }
    });
    at
}

/// Bob's connections fail as `plan` says until he has polled. Whether what
/// the server then stores for him names Alice, who wrote it. With `alerts`
/// his is a phone that gave its push token, and gives it again on each
/// connection, before anything else.
async fn named_after(plan: &'static [Fails], alerts: bool) -> bool {
    use std::sync::Arc;
    use std::time::Duration;
    use tacenta_client::{PushPlatform, PushToken};
    let data = scratch_dir();
    let server = bind_server(&data).await;
    let sink = tacenta_server::push_http::Recording::new(PushPlatform::Apple, None);
    server
        .push()
        .set_sink(PushPlatform::Apple, Some(Arc::new(sink)));
    let known = server.directory_for_test();
    let (directory, relay) = serve(server);
    let mut alice = connect(directory, relay, "+alice").await;
    let mut bob = connect(directory, failing_at_first(relay, plan).await, "+bob").await;
    if alerts {
        name_phone(&mut known.lock().unwrap(), bob.address());
        let push = PushToken {
            platform: PushPlatform::Apple,
            token: "ab".repeat(32),
        };
        assert!(bob.set_push(Some(push)).await.unwrap());
    }

    let polls = async {
        for _ in 0..plan.len() + 1 {
            if bob.drain().await.is_ok() {
                return;
            }
        }
        panic!("no poll went through");
    };
    let silent = plan.iter().filter(|f| matches!(f, Fails::Silent(_)));
    let time_passes = async {
        for _ in silent {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(19)).await;
            tokio::time::resume();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let both = async { tokio::join!(polls, time_passes) };
    tokio::time::timeout(Duration::from_secs(120), both)
        .await
        .expect("it waits for a dead connection");

    alice.send(bob.address(), b"stored").await.unwrap();
    let records = relay_records(&data);
    assert!(!records.is_empty(), "the message was journaled");
    assert_eq!(bob.receive().await.unwrap()[0].plaintext, b"stored");
    std::fs::remove_dir_all(&data).ok();
    records.iter().any(names_alice)
}

/// Publish a list that names `device` as its account's phone.
fn name_phone(directory: &mut tacenta_directory::Directory, device: &tacenta_relay::DeviceAddr) {
    use tacenta_devicelist::{Device, Label, ListBody, Published, Role, SignedList, Signer as _};
    let key = |n| tacenta_devicelist::SoftwareAccountKey::from_scalar(&[n; 32]).unwrap();
    let mut ident = [0x05; tacenta_devicelist::IDENT_LEN];
    ident[1..].copy_from_slice(directory.identity(device).unwrap());
    let body = ListBody {
        deployment: [1; 32],
        account: [2; 16],
        // A list's user has a tenant, which these tests go without. Whose
        // phone it is, the server looks up by the address.
        user: "acme/bob".into(),
        version: 1,
        issued: 1,
        account_key: key(3).public(),
        recovery: key(4).public(),
        devices: vec![Device {
            ident,
            role: Role::Phone,
        }],
    };
    let sig = key(3).sign(Label::List, &body.encode().unwrap()).unwrap();
    let list = Published::first(SignedList { body, sig }).unwrap();
    assert!(directory.set_list(&device.user, list.encode().unwrap()));
}

/// A server from before M1 closes the connection when it is given the key,
/// twice, and is then written to in the old way: the control. A network that
/// goes silent just then is not taken for such a server, however often, nor
/// with one connection closed after that, nor when the silence met the push
/// token given before the key.
#[tokio::test]
async fn silence_is_not_taken_for_an_older_server() {
    use Fails::{Closes, Silent};
    let older = named_after(&[Closes, Closes], false).await;
    assert!(older, "the search finds a sender");
    let silent = named_after(&[Silent(0), Silent(0)], false).await;
    assert!(!silent, "two silences");
    let then_closed = named_after(&[Silent(0), Silent(0), Closes], false).await;
    assert!(!then_closed, "two silences, and one close");
    let with_alerts = named_after(&[Silent(1), Silent(0), Silent(0)], true).await;
    assert!(!with_alerts, "three silences, with alerts on");
}
