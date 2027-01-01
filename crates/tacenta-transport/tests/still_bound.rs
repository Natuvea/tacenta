//! A relay connection lasts only while its device is bound to the identity
//! key it proved: once the account is deleted or the key replaced, the
//! connection's next request is not handled and its next notification not
//! written (decision 0177).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_relay::{DeviceAddr, Relay, Request, Response, decode_response, encode_request};
use tacenta_transport::{Authenticator, Connection, Server, serve, server};
use tacenta_wire::{Envelope, Kind};
use tokio::net::TcpListener;

/// Lets everyone in; every device is bound to the one key a test sets.
struct OneKey(Arc<Mutex<Option<Vec<u8>>>>);

impl Authenticator for OneKey {
    fn challenge(&self) -> Vec<u8> {
        vec![0; 32]
    }

    fn verify(&self, _device: &DeviceAddr, _challenge: &[u8], _signature: &[u8]) -> bool {
        true
    }

    fn bound_identity(&self, _device: &DeviceAddr) -> Option<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
}

struct World {
    key: Arc<Mutex<Option<Vec<u8>>>>,
    hub: Arc<Server<OneKey>>,
    addr: std::net::SocketAddr,
}

async fn world() -> World {
    let key = Arc::new(Mutex::new(Some(b"first".to_vec())));
    let hub = server(Relay::new(), OneKey(key.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, hub.clone()));
    World { key, hub, addr }
}

impl World {
    async fn connect(&self, name: &str) -> (DeviceAddr, Connection) {
        let device = DeviceAddr::new(name, 1);
        let conn = Connection::connect_as(self.addr, &device, |_| Vec::new())
            .await
            .unwrap();
        (device, conn)
    }

    fn set_key(&self, key: Option<&[u8]>) {
        *self.key.lock().unwrap() = key.map(<[u8]>::to_vec);
    }

    fn waiting(&self, device: &DeviceAddr) -> usize {
        self.hub.with_relay(|relay| relay.pending(device).len())
    }
}

fn send(to: &DeviceAddr) -> Vec<u8> {
    encode_request(&Request::Send {
        to: to.clone(),
        envelope: Envelope {
            kind: Kind::Dm,
            payload: b"hello".to_vec(),
        },
    })
}

/// Whether the connection ends without having been notified.
async fn ends_unnotified(conn: &mut Connection) -> bool {
    tokio::time::timeout(Duration::from_secs(5), conn.next_notification())
        .await
        .expect("the connection ends")
        .is_none()
}

#[tokio::test]
async fn a_request_after_the_binding_changed_is_not_handled() {
    for after in [None, Some(&b"second"[..])] {
        let w = world().await;
        let (alice, _) = w.connect("alice").await;
        let (_, mut bob) = w.connect("bob").await;
        let answer = bob.request(&send(&alice)).await.unwrap();
        assert_eq!(decode_response(&answer), Some(Response::Ok));
        assert_eq!(w.waiting(&alice), 1);

        w.set_key(after);
        assert!(bob.request(&send(&alice)).await.is_err(), "{after:?}");
        assert_eq!(w.waiting(&alice), 1, "nothing was queued, {after:?}");
    }
}

#[tokio::test]
async fn a_notification_after_the_binding_changed_is_not_written() {
    let w = world().await;
    let (alice, mut conn) = w.connect("alice").await;
    conn.request(&send(&alice)).await.unwrap();
    conn.next_notification().await.unwrap();
    w.hub.wake(&alice);
    conn.next_notification().await.unwrap();

    w.set_key(None);
    w.hub.wake(&alice);
    assert!(ends_unnotified(&mut conn).await);
}

/// Removing a user ends their open connections at once, with what waited for
/// them, and nobody else's.
#[tokio::test]
async fn removing_a_user_ends_their_connections() {
    let w = world().await;
    let (alice, mut hers) = w.connect("alice").await;
    let (bob, mut his) = w.connect("bob").await;
    hers.request(&send(&bob)).await.unwrap();
    his.request(&send(&alice)).await.unwrap();
    hers.next_notification().await.unwrap();
    let mut connected = w.hub.connected_devices();
    connected.sort_by(|a, b| a.user.cmp(&b.user));
    assert_eq!(connected, [alice.clone(), bob.clone()]);

    w.set_key(None);
    w.hub.remove_user("alice");
    assert!(ends_unnotified(&mut hers).await);
    assert_eq!((w.waiting(&alice), w.waiting(&bob)), (0, 1));
    assert!(w.hub.connected_devices().contains(&bob));
}
