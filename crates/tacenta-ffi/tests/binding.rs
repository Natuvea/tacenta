//! The binding as a Swift or Kotlin caller drives it (decision 0157):
//! connect to a development server by `host:port`, sign users up and in,
//! find, send, and take what arrives from `messages`; keep state through a
//! sink and a store, resume it, and stop. The gateway's document offers the
//! WebSocket carriage, so every call here goes over it, as it does for every
//! head.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::{AccountResponse, AccountStore, Accounts};
use tacenta_discovery::{ServiceDocument, Tls};
use tacenta_ffi::{
    Client, ClientError, Content, Incoming, KeepState, SecureStore, Tenant, file_state_sink,
    touch_id_store,
};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

/// A server, a gateway publishing its document with the carriage, and a
/// tenant with alice and bob. Returns the gateway's `host:port` and the key.
async fn stack() -> (String, String) {
    let server = Server::bind(&ServerConfig {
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
        open_tenant_signup: true,
    })
    .await
    .unwrap();
    let ports = [
        server.directory_addr().unwrap().port(),
        server.relay_addr().unwrap().port(),
        server.accounts_addr().unwrap().port(),
        server.provisioning_addr().unwrap().port(),
    ];
    let accounts = server.accounts_addr().unwrap();
    tokio::spawn(server.serve());
    let mut admin = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = admin
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let doc = ServiceDocument::on("127.0.0.1", "127.0.0.1", ports, Tls::None)
        .with_ws(&format!("ws://127.0.0.1:{port}/v1/ws"));
    let state = tacenta_gateway::GatewayState::with_service(
        Arc::new(AccountStore::memory(Accounts::new())),
        doc,
    )
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, tacenta_gateway::app(state, &[]))
            .await
            .unwrap();
    });
    (format!("127.0.0.1:{port}"), api_key)
}

async fn tenant() -> Arc<Tenant> {
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    for user in ["alice", "bob"] {
        tenant
            .sign_up_without_phone(user.into(), "correct horse battery".into())
            .await
            .unwrap();
    }
    tenant
}

async fn sign_in(tenant: &Tenant, user: &str, keep: Option<Arc<KeepState>>) -> Arc<Client> {
    tenant
        .sign_in_without_phone(user.into(), "correct horse battery".into(), keep)
        .await
        .unwrap()
}

fn text(text: &str) -> Content {
    Content::Text {
        text: text.to_owned(),
    }
}

/// A message as the test reads it.
#[derive(Debug)]
struct Got {
    from: String,
    body: Vec<u8>,
    id: String,
}

/// The next message's body, within ten seconds.
async fn body(client: &Arc<Client>) -> Vec<u8> {
    next_message(client).await.body
}

async fn next_message(client: &Arc<Client>) -> Got {
    let item = tokio::time::timeout(Duration::from_secs(10), client.clone().messages().next())
        .await
        .expect("nothing arrived in time")
        .unwrap()
        .expect("the client was shut down");
    match item {
        Incoming::Message { from, content, id } => match content {
            Content::Text { text } => Got {
                from,
                body: text.into_bytes(),
                id,
            },
            other => panic!("expected text, got {other:?}"),
        },
        other => panic!("expected a message, got {other:?}"),
    }
}

/// A store implemented "on the foreign side", as the Keychain one is.
struct MemoryStore(AtomicU64);

impl SecureStore for MemoryStore {
    fn wrap_key(&self) -> Result<Vec<u8>, ClientError> {
        Ok(vec![0x5a; 32])
    }
    fn rollback_counter(&self) -> Result<u64, ClientError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
    fn bump_rollback_counter(&self) -> Result<u64, ClientError> {
        Ok(self.0.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

/// Every kind of content crosses the binding as it was sent; content that
/// breaks a rule is refused with `InvalidArgument` and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn every_kind_of_content_crosses_and_a_bad_one_is_refused() {
    let tenant = tenant().await;
    let alice = sign_in(&tenant, "alice", None).await;
    let bob = sign_in(&tenant, "bob", None).await;
    let all = [
        text("plain"),
        Content::Location {
            latitude: 51.5007292,
            longitude: -0.1246254,
            accuracy_meters: Some(12),
            label: Some("Westminster".into()),
        },
        Content::PaymentRequest {
            amount: 1250,
            currency: "EUR".into(),
            memo: Some("dinner".into()),
            reference: None,
        },
        Content::Custom {
            name: "com.example.poll".into(),
            data: vec![0, 1, 255],
        },
    ];
    let bad = [
        Content::Location {
            latitude: 91.0,
            longitude: 0.0,
            accuracy_meters: None,
            label: None,
        },
        Content::PaymentRequest {
            amount: 1,
            currency: "usd".into(),
            memo: None,
            reference: None,
        },
        Content::Custom {
            name: "Not Valid".into(),
            data: Vec::new(),
        },
        Content::Unsupported,
    ];
    for content in bad {
        let refused = alice.send(bob.address().user, content.clone()).await.err();
        assert!(
            matches!(refused, Some(ClientError::InvalidArgument { .. })),
            "{content:?}: {refused:?}"
        );
    }
    for content in &all {
        alice
            .send(bob.address().user, content.clone())
            .await
            .unwrap();
    }
    let stream = bob.clone().messages();
    for want in all {
        let item = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("nothing arrived in time")
            .unwrap()
            .expect("the client was shut down");
        match item {
            Incoming::Message { content, .. } => assert_eq!(content, want),
            other => panic!("expected {want:?}, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_binding_signs_in_finds_sends_and_receives() {
    let tenant = tenant().await;
    let alice = sign_in(&tenant, "alice", None).await;
    let bob = sign_in(&tenant, "bob", None).await;
    assert_eq!(alice.address().user, "acme/alice");

    let refused = tenant
        .sign_in_without_phone("alice".into(), "wrong".into(), None)
        .await
        .err()
        .expect("a wrong password is refused");
    assert!(
        matches!(refused, ClientError::SignInRefused { .. }),
        "{refused:?}"
    );

    let to_bob = alice.find("bob".into()).await.unwrap().expect("bob");
    assert_eq!(to_bob, bob.address().user);
    assert_eq!(alice.find("nobody".into()).await.unwrap(), None);

    alice.send(to_bob, text("hello")).await.unwrap();
    let got = next_message(&bob).await;
    assert_eq!(
        (got.from.clone(), got.body),
        (alice.address().user, b"hello".to_vec())
    );
    bob.send(got.from, text("back")).await.unwrap();
    assert_eq!(body(&alice).await, b"back");
    // A person, never one of their devices.
    let device = format!("{}/1", bob.address().user);
    let refused = alice.send(device, text("no")).await.err();
    assert!(
        matches!(refused, Some(ClientError::InvalidArgument { .. })),
        "{refused:?}"
    );
}

/// What a person wrote on their other device reaches Swift and Kotlin as
/// sent by them, never as a message to them.
#[test]
fn a_message_sent_elsewhere_is_told_apart_from_one_received() {
    let item = Incoming::from(tacenta_client::Incoming::Sent {
        to: "acme/bob".into(),
        content: "hi".into(),
        id: "1f".into(),
    });
    let Incoming::Sent { to, content, id } = item else {
        panic!("expected a sent item, got {item:?}");
    };
    assert_eq!((&*to, content, &*id), ("acme/bob", text("hi"), "1f"));
}

#[tokio::test(flavor = "multi_thread")]
async fn kept_state_resumes_through_a_foreign_store() {
    let tenant = tenant().await;
    let dir = std::env::temp_dir().join(format!("tacenta-ffi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("alice.state");
    let _ = std::fs::remove_file(&path);
    let store = Arc::new(MemoryStore(AtomicU64::new(0)));
    let keep = || {
        Some(KeepState::new(
            file_state_sink(path.to_string_lossy().into_owned()),
            store.clone(),
        ))
    };
    let alice = sign_in(&tenant, "alice", keep()).await;
    let bob = sign_in(&tenant, "bob", None).await;
    alice.send(bob.address().user, text("one")).await.unwrap();
    assert_eq!(body(&bob).await, b"one");
    alice.shutdown().await;
    drop(alice);

    let alice = sign_in(&tenant, "alice", keep()).await;
    bob.send(alice.address().user, text("two")).await.unwrap();
    assert_eq!(body(&alice).await, b"two", "the session did not resume");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stopping a client takes nothing more from the server: the next message
/// goes to the client signed in in its place. Checked for `shutdown` and
/// for an app that lets the client go with a receive still waiting.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_or_released_client_takes_nothing_more() {
    let tenant = tenant().await;
    let alice = sign_in(&tenant, "alice", None).await;
    let dir = std::env::temp_dir().join(format!("tacenta-ffi-stop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bob.state");
    let _ = std::fs::remove_file(&path);
    let store = Arc::new(MemoryStore(AtomicU64::new(0)));
    let keep = || {
        Some(KeepState::new(
            file_state_sink(path.to_string_lossy().into_owned()),
            store.clone(),
        ))
    };

    // A message handed over counts as handled only when the client next
    // asks, so the last one each round reaches the next sign-in again, with
    // the same id: an app that stores by id stores it once.
    let mut unconfirmed: Option<Got> = None;
    for how in ["shutdown", "release"] {
        let bob = sign_in(&tenant, "bob", keep()).await;
        if let Some(earlier) = unconfirmed.take() {
            let again = next_message(&bob).await;
            assert_eq!((again.id, again.body), (earlier.id, earlier.body), "{how}");
        }
        let messages = bob.clone().messages();
        let waiting = tokio::spawn(async move { messages.next().await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        if how == "shutdown" {
            bob.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(10), waiting)
                .await
                .expect("shutdown ends the waiting receive")
                .unwrap()
                .unwrap();
            assert!(ended.is_none(), "{how}: took {ended:?}");
            assert!(bob.send(alice.address().user, text("x")).await.is_err());
        } else {
            // The app drops its client and its loop: the task waiting in
            // `next` must not outlive them.
            waiting.abort();
            drop(bob);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // Nothing of the stopped client may write the state any more: it
        // would overwrite what the next sign-in saves.
        let before = std::fs::read(&path).unwrap();
        alice
            .send("bob".into(), text(&format!("after {how}")))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            std::fs::read(&path).unwrap() == before,
            "{how}: the stopped client took the message and saved"
        );
        let bob = sign_in(&tenant, "bob", keep()).await;
        let got = next_message(&bob).await;
        assert_eq!(got.body, format!("after {how}").into_bytes(), "{how}");
        unconfirmed = Some(got);
        bob.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A paused client takes nothing, and the receive that was waiting goes on
/// once it is resumed: the app neither ends its loop nor signs in again.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_client_takes_nothing_until_it_is_resumed() {
    let tenant = tenant().await;
    let alice = sign_in(&tenant, "alice", None).await;
    let bob = sign_in(&tenant, "bob", None).await;
    let messages = bob.clone().messages();
    let mut waiting = tokio::spawn(async move { messages.next().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    bob.pause().await;
    alice.send(bob.address().user, text("later")).await.unwrap();
    let early = tokio::time::timeout(Duration::from_millis(1500), &mut waiting).await;
    assert!(early.is_err(), "took {early:?}");
    bob.resume().await;
    let got = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("nothing arrived in time")
        .unwrap()
        .unwrap();
    assert!(matches!(got, Some(Incoming::Message { .. })), "{got:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_cannot_be_reached_is_a_discovery_error() {
    let err = Tenant::connect("tct_x".into(), "127.0.0.1:1".into())
        .await
        .err()
        .expect("nothing listens on port 1");
    assert!(matches!(err, ClientError::Discovery { .. }), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_receive_wakes_when_a_message_arrives() {
    let tenant = tenant().await;
    let alice = sign_in(&tenant, "alice", None).await;
    let bob = sign_in(&tenant, "bob", None).await;
    let messages = bob.clone().messages();
    let waiting = tokio::spawn(async move { messages.next().await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = std::time::Instant::now();
    alice.send(bob.address().user, text("wake")).await.unwrap();
    let item = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the waiting receive was not woken")
        .unwrap()
        .unwrap();
    assert!(matches!(item, Some(Incoming::Message { .. })), "{item:?}");
    assert!(
        sent.elapsed() < Duration::from_secs(3),
        "{:?}",
        sent.elapsed()
    );
}

async fn stream_after_a_cancelled_wait(replace: bool) {
    let t = tenant().await;
    let a = sign_in(&t, "alice", None).await;
    let b = sign_in(&t, "bob", None).await;
    let mut stream = b.clone().messages();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), stream.next())
            .await
            .is_err()
    );
    if replace {
        stream = b.clone().messages();
    }
    a.send(b.address().user, text("first")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.send(b.address().user, text("second")).await.unwrap();
    for expected in ["first", "second"] {
        let got = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("item missing")
            .unwrap()
            .unwrap();
        let Incoming::Message { content, .. } = got else {
            panic!("expected message")
        };
        assert_eq!(content, text(expected));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_reused_after_a_cancelled_wait_loses_nothing() {
    stream_after_a_cancelled_wait(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_replaced_after_a_cancelled_wait_loses_nothing() {
    stream_after_a_cancelled_wait(true).await;
}

/// Two streams of one client waiting at once: each message goes to one of
/// them, once, and none is lost.
#[tokio::test(flavor = "multi_thread")]
async fn two_streams_waiting_at_once_share_the_messages_without_copies() {
    let t = tenant().await;
    let a = sign_in(&t, "alice", None).await;
    let b = sign_in(&t, "bob", None).await;
    let one = b.clone().messages();
    let two = b.clone().messages();
    let take = |s: Arc<tacenta_ffi::Messages>| async move {
        match tokio::time::timeout(Duration::from_secs(5), s.next()).await {
            Ok(Ok(Some(Incoming::Message { content, .. }))) => Some(content),
            _ => None,
        }
    };
    let first = tokio::spawn(take(one.clone()));
    let second = tokio::spawn(take(two.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.send(b.address().user, text("first")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.send(b.address().user, text("second")).await.unwrap();
    let mut got: Vec<_> = [first.await.unwrap(), second.await.unwrap()]
        .into_iter()
        .map(|c| c.expect("each stream gets one message"))
        .collect();
    got.sort_by_key(|c| format!("{c:?}"));
    assert_eq!(got, vec![text("first"), text("second")]);
}

/// The Mac computer's store as a binding hands it over. Elsewhere it is
/// refused at once as `DeviceNotSecureEnough`. On a Mac nothing touches the Secure
/// Enclave until the key is asked for, so a damaged key file is refused as
/// `State` before any finger is asked for, and the file is left alone.
#[test]
fn the_touch_id_store_is_refused_off_a_mac_and_keeps_a_damaged_file() {
    let dir = std::env::temp_dir().join(format!("tacenta-ffi-touch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let service = format!("com.example.tacenta-ffi-touch.{}", std::process::id());
    let made = touch_id_store(dir.to_string_lossy().into_owned(), service);
    if !cfg!(target_os = "macos") {
        assert!(
            matches!(&made, Err(ClientError::DeviceNotSecureEnough { reason }) if reason == "unsupportedSystem"),
            "{:?}",
            made.err()
        );
        return;
    }
    let store = made.expect("a Mac makes the store without asking for a finger");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("se-key.v1"), b"\x00").unwrap();
    assert!(
        matches!(store.wrap_key(), Err(ClientError::State { .. })),
        "a damaged key file is refused as State"
    );
    assert_eq!(std::fs::read(dir.join("se-key.v1")).unwrap(), b"\x00");
    std::fs::remove_dir_all(&dir).unwrap();
}
