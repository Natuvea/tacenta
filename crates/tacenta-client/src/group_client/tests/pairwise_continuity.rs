//! The group receive path keeps a held pairwise session with the identity it
//! was established under, whatever sender label the relay puts on a later
//! message.
//!
//! `GroupClient::receive` decrypts every fetched item through the provider's
//! outcome form before any roster or authority check runs, and it commits the
//! provider state an item changed. So the rule the provider applies has to
//! hold here as well: an initial message under another identity key, labelled
//! with the address of a peer the coordinator already holds a session with, is
//! dropped, and neither the in-memory session nor the committed one changes.
//!
//! Alice is a coordinator whose relay connection goes through a proxy standing
//! in for a relay that does not tell the truth: in a `Delivered` response to
//! her, a message stamped `from = mallory` is re-stamped `from = bob`. Bob and
//! mallory are plain clients with their own identity keys on the real relay.

use super::*;
use crate::Received;
use tacenta_core::crypto::CryptoProvider;
use tacenta_relay::{Response, decode_response, encode_response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.ok()?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    r.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, b: &[u8]) -> Option<()> {
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(b);
    w.write_all(&out).await.ok()
}

fn addr(user: &str) -> DeviceAddr {
    DeviceAddr {
        user: user.into(),
        device: 1,
    }
}

/// The relabelling proxy in front of the real relay. It forwards every frame
/// unchanged except a `Delivered` response, in which mallory's messages are
/// re-stamped as bob's.
async fn relabelling_relay(upstream: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let local = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let server = TcpStream::connect(upstream).await.unwrap();
            let (mut cr, mut cw) = client.into_split();
            let (mut sr, mut sw) = server.into_split();
            // client -> server: the authentication frame, then requests,
            // forwarded as they are.
            tokio::spawn(async move {
                while let Some(frame) = read_frame(&mut cr).await {
                    if write_frame(&mut sw, &frame).await.is_none() {
                        return;
                    }
                }
            });
            // server -> client: the challenge, the accept byte, then tagged
            // frames.
            tokio::spawn(async move {
                for _ in 0..2 {
                    let Some(f) = read_frame(&mut sr).await else {
                        return;
                    };
                    write_frame(&mut cw, &f).await;
                }
                while let Some(frame) = read_frame(&mut sr).await {
                    let out = match frame.split_first() {
                        Some((&0, body)) => match decode_response(body) {
                            Some(Response::Delivered { from, mut messages }) => {
                                for m in &mut messages {
                                    if m.from == addr("+mallory") {
                                        m.from = addr("+bob");
                                    }
                                }
                                let mut f = vec![0u8];
                                f.extend(encode_response(&Response::Delivered { from, messages }));
                                f
                            }
                            _ => frame,
                        },
                        _ => frame,
                    };
                    if write_frame(&mut cw, &out).await.is_none() {
                        return;
                    }
                }
            });
        }
    });
    local
}

struct Scene {
    directory: SocketAddr,
    relay: SocketAddr,
    alice: GroupClient,
    alice_store: SharedStore,
    bob: DefaultClient,
    mallory: DefaultClient,
}

/// Alice is the authority of a group of her own, reached through the
/// relabelling proxy; bob and mallory are plain clients on the real relay.
async fn scene() -> Scene {
    let (directory, relay) = start_server().await;
    let alice_relay = relabelling_relay(relay).await;
    let alice_store = SharedStore::default();
    let alice_client = DefaultClient::connect(&config(directory, alice_relay, "+alice", 1))
        .await
        .unwrap();
    let mut alice = GroupClient::open(alice_client, alice_store.clone())
        .await
        .unwrap();
    alice.create_group(gid()).unwrap();
    let bob = plain(directory, relay, "+bob").await;
    let mallory = plain(directory, relay, "+mallory").await;
    Scene {
        directory,
        relay,
        alice,
        alice_store,
        bob,
        mallory,
    }
}

fn direct_of(inbound: &Inbound) -> Vec<(DeviceAddr, Vec<u8>)> {
    inbound
        .direct
        .iter()
        .map(
            |Received {
                 from, plaintext, ..
             }| (from.clone(), plaintext.clone()),
        )
        .collect()
}

/// The pairwise session alice holds for `peer`, exported, from her live party.
async fn live_session(alice: &GroupClient, peer: &DeviceAddr) -> Vec<u8> {
    let peer = Address::new(peer.user.clone(), u8::try_from(peer.device).unwrap());
    alice.client.party.export_sessions(&[peer]).await.unwrap()
}

/// The sessions part of what alice's store has committed.
fn committed_sessions(store: &SharedStore) -> Vec<u8> {
    let snapshot = store.durable().expect("the store holds a snapshot");
    crate::split_state(&snapshot.provider_state)
        .unwrap()
        .sessions
        .to_vec()
}

/// Bob and alice talk both ways, so alice holds a session with bob that she
/// has both read from and written on.
async fn converse(scene: &mut Scene) {
    let (alice_addr, bob_addr) = (route(&scene.alice), scene.bob.address().clone());
    scene.bob.send(&alice_addr, b"hi alice").await.unwrap();
    let inbound = scene.alice.receive(0).await.unwrap();
    assert_eq!(
        direct_of(&inbound),
        vec![(bob_addr.clone(), b"hi alice".to_vec())]
    );
    scene.alice.client.send(&bob_addr, b"hi bob").await.unwrap();
    let got = scene.bob.receive().await.unwrap();
    assert_eq!(got[0].plaintext, b"hi bob");
}

/// Mallory's ordinary first message to alice, relabelled as bob's, is dropped
/// on the group receive path and leaves bob's session as it was, in memory and
/// in the store; bob's next message still decrypts, and alice's next message
/// to bob is still for bob.
async fn a_relabelled_initial_message_of_kind(kind: Kind, payload: Vec<u8>) {
    let mut scene = scene().await;
    converse(&mut scene).await;
    let (alice_addr, bob_addr) = (route(&scene.alice), scene.bob.address().clone());
    let live_before = live_session(&scene.alice, &bob_addr).await;
    let committed_before = committed_sessions(&scene.alice_store);

    scene
        .mallory
        .send_as(&alice_addr, &payload, kind)
        .await
        .unwrap();
    let inbound = scene.alice.receive(0).await.unwrap();
    assert!(
        inbound.direct.is_empty() && inbound.items.is_empty(),
        "a relabelled initial message was delivered as bob's: direct {:?}, items {:?}",
        direct_of(&inbound),
        inbound.items
    );
    assert_eq!(inbound.dropped, 1);
    assert!(!inbound.frozen);
    assert_eq!(
        live_session(&scene.alice, &bob_addr).await,
        live_before,
        "the relabelled message changed bob's session"
    );
    assert_eq!(
        committed_sessions(&scene.alice_store),
        committed_before,
        "the relabelled message changed the committed sessions"
    );

    scene.bob.send(&alice_addr, b"still me").await.unwrap();
    let inbound = scene.alice.receive(0).await.unwrap();
    assert_eq!(
        direct_of(&inbound),
        vec![(bob_addr.clone(), b"still me".to_vec())]
    );

    scene
        .alice
        .client
        .send(&bob_addr, b"for bob")
        .await
        .unwrap();
    let got = scene.bob.receive().await.unwrap();
    assert_eq!(got[0].plaintext, b"for bob");
}

#[tokio::test]
async fn a_relabelled_direct_initial_message_does_not_replace_a_held_session() {
    a_relabelled_initial_message_of_kind(Kind::Dm, b"it's bob, new phone".to_vec()).await;
}

/// A group-class item reaches the roster checks only after it decrypts; the
/// session it would set up must not replace bob's before those checks run.
#[tokio::test]
async fn a_relabelled_group_initial_message_does_not_replace_a_held_session() {
    let stranger = Member::new(vec![7; 32], vec![1]);
    let control = Roster::new(
        gid(),
        1,
        [3; DIGEST_LEN],
        stranger.clone(),
        POLICY_VERSION_V1,
        false,
        vec![stranger],
    )
    .unwrap();
    let payload = GroupPayload::Roster(control).encode().unwrap();
    a_relabelled_initial_message_of_kind(Kind::Group, payload).await;
}

/// The control: with no session between alice and bob, the same relabelled
/// message is first contact on the group receive path too, and is delivered
/// as bob's. Trust on first use is unchanged, and this is why the tests above
/// can fail.
#[tokio::test]
async fn a_relabelled_first_message_on_the_group_path_is_still_first_contact() {
    let mut scene = scene().await;
    let alice_addr = route(&scene.alice);
    scene.mallory.send(&alice_addr, b"hello").await.unwrap();
    let inbound = scene.alice.receive(0).await.unwrap();
    assert_eq!(direct_of(&inbound), vec![(addr("+bob"), b"hello".to_vec())]);
    assert!(scene.alice.client.has_open_session(&addr("+bob")));
}

/// The same identity re-establishing still replaces on the group receive path:
/// bob, restored from his identity alone, reaches alice again, and alice's
/// reply is readable by him.
#[tokio::test]
async fn a_peer_restored_from_its_identity_alone_reaches_the_group_client_again() {
    let mut scene = scene().await;
    converse(&mut scene).await;
    let (alice_addr, bob_addr) = (route(&scene.alice), scene.bob.address().clone());
    let identity = scene.bob.export_identity();
    let bob_config = config(scene.directory, scene.relay, "+bob", 1);
    let mut bob = DefaultClient::connect_with_identity(&bob_config, &identity)
        .await
        .unwrap();
    bob.send(&alice_addr, b"back again").await.unwrap();
    let inbound = scene.alice.receive(0).await.unwrap();
    assert_eq!(
        direct_of(&inbound),
        vec![(bob_addr.clone(), b"back again".to_vec())]
    );
    scene
        .alice
        .client
        .send(&bob_addr, b"welcome back")
        .await
        .unwrap();
    let got = bob.receive().await.unwrap();
    assert_eq!(got[0].plaintext, b"welcome back");
}
