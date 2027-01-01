//! What a sender does with messages the relay does not have yet: they go
//! before newer ones, so that a recipient can still read them, and one that
//! the network never carries does not hold up the rest.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tacenta_client::{Config as ClientConfig, DefaultClient};
use tacenta_relay::{Request, decode_request};
use tacenta_server::{Config, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Everything gets through; nothing does; a message over 100,000 bytes, or
/// any at all, ends the connection.
const GOOD: usize = usize::MAX;
const DOWN: usize = 0;
const WEAK: usize = 100_000;
const NO_SENDS: usize = 1;

/// Alice's way to the relay: the longest message it carries, which ends
/// every connection as it changes, and how many it did not carry.
struct Net {
    longest: watch::Sender<usize>,
    lost: AtomicUsize,
}

impl Net {
    async fn to(relay: SocketAddr) -> (SocketAddr, Arc<Net>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let net = Arc::new(Net {
            longest: watch::channel(GOOD).0,
            lost: AtomicUsize::new(0),
        });
        let shared = net.clone();
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let net = shared.clone();
                tokio::spawn(async move {
                    let mut longest = net.longest.subscribe();
                    let most = *longest.borrow_and_update();
                    if most == DOWN {
                        return;
                    }
                    let far = TcpStream::connect(relay).await.unwrap();
                    let (mut from_client, mut to_client) = near.into_split();
                    let (mut from_relay, mut to_relay) = far.into_split();
                    let out = async {
                        while let Ok(len) = from_client.read_u32().await {
                            let mut frame = vec![0; len as usize];
                            from_client.read_exact(&mut frame).await.unwrap();
                            if let Some(Request::Send { envelope, .. }) = decode_request(&frame)
                                && envelope.payload.len() > most
                            {
                                net.lost.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            to_relay.write_u32(len).await.unwrap();
                            to_relay.write_all(&frame).await.unwrap();
                        }
                    };
                    tokio::select! {
                        _ = out => {}
                        _ = tokio::io::copy(&mut from_relay, &mut to_client) => {}
                        _ = longest.changed() => {}
                    }
                });
            }
        });
        (at, net)
    }

    fn set(&self, longest: usize) {
        self.longest.send_replace(longest);
    }
}

/// Alice, on a [`Net`], and the others, who have all talked with her.
async fn world<const N: usize>(others: [&str; N]) -> (DefaultClient, [DefaultClient; N], Arc<Net>) {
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
    let relay = server.relay_addr().unwrap();
    let directory = server.directory_addr().unwrap();
    tokio::spawn(server.serve());
    let (at, net) = Net::to(relay).await;
    let connect = async |name: &str, relay| {
        let user = format!("+order-{name}");
        DefaultClient::connect(&ClientConfig {
            directory,
            relay,
            user,
            device: 1,
        })
        .await
        .unwrap()
    };
    let mut alice = connect("alice", at).await;
    let mut friends = Vec::new();
    for name in others {
        let mut friend = connect(name, relay).await;
        for _ in 0..2 {
            alice.send(friend.address(), b"hi").await.unwrap();
            friend.drain().await.unwrap();
            friend.send(alice.address(), b"hi").await.unwrap();
            alice.drain().await.unwrap();
        }
        for _ in 0..3 {
            alice.drain().await.unwrap();
            friend.drain().await.unwrap();
        }
        assert_eq!(
            (alice.unconfirmed_sends(), friend.unconfirmed_sends()),
            (0, 0)
        );
        friends.push(friend);
    }
    let Ok(friends) = friends.try_into() else {
        unreachable!("as many as were asked for")
    };
    (alice, friends, net)
}

/// Alice writes `texts` texts on the network `bad`. Then it is good again and
/// a busy chat goes on: Bob reads them all, in order.
async fn all_arrive_in_order(texts: usize, bad: usize) {
    let (mut alice, [mut bob], net) = world(["bob"]).await;
    net.set(bad);
    let texts: Vec<_> = (0..texts).map(|n| format!("m{n}")).collect();
    for text in &texts {
        alice.send(bob.address(), text.as_bytes()).await.unwrap();
    }
    net.set(GOOD);
    let mut got = Vec::new();
    for _ in 0..100 {
        alice.send(bob.address(), b"and").await.unwrap();
        for message in bob.drain().await.unwrap() {
            if message.plaintext.starts_with(b"m") {
                got.push(String::from_utf8(message.plaintext).unwrap());
            }
        }
        assert!(bob.undecryptable().is_empty(), "one came too late");
        bob.send(alice.address(), b"so").await.unwrap();
        alice.drain().await.unwrap();
    }
    assert_eq!(got, texts);
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_written_while_the_network_is_down_all_arrive_in_order() {
    let run = all_arrive_in_order(6, DOWN);
    tokio::time::timeout(Duration::from_secs(300), run)
        .await
        .expect("completes");
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_written_while_every_send_fails_all_arrive_in_order() {
    let run = all_arrive_in_order(10, NO_SENDS);
    tokio::time::timeout(Duration::from_secs(300), run)
        .await
        .expect("completes");
}

/// A large message that the network never carries holds up neither what
/// arrives, nor receipts, nor the texts after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_message_that_cannot_go_holds_up_nothing_else() {
    let (mut alice, [mut bob, mut carol], net) = world(["bob", "carol"]).await;
    // Alice has read a message from each, so she owes each a receipt.
    for friend in [&mut bob, &mut carol] {
        friend.send(alice.address(), b"hello").await.unwrap();
    }
    assert_eq!(alice.drain().await.unwrap().len(), 2);
    net.set(WEAK);
    alice.send(bob.address(), &[7; 300_000]).await.unwrap();
    let lost = net.lost.load(Ordering::SeqCst);
    bob.send(alice.address(), b"news").await.unwrap();
    let news = alice.drain().await.unwrap();
    assert_eq!(news.len(), 1, "with the first poll");
    assert_eq!(
        net.lost.load(Ordering::SeqCst),
        lost,
        "and no try before it"
    );
    carol.drain().await.unwrap();
    assert_eq!(carol.unconfirmed_sends(), 0, "Carol has her receipt");
    // Nor does one of many wait.
    for _ in 0..4 {
        alice.send(bob.address(), &[7; 300_000]).await.unwrap();
    }
    bob.drain().await.unwrap();
    for text in ["one", "two", "three", "four", "five", "six"] {
        alice.send(bob.address(), text.as_bytes()).await.unwrap();
        let got = bob.drain().await.unwrap();
        assert_eq!(got.len(), 1, "{text} went at once");
        assert_eq!(got[0].plaintext, text.as_bytes());
        let _ = alice.drain().await;
    }
}
