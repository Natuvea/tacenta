//! A client that keeps asking and never reads an answer is closed after the
//! idle bound, on each of the four services, so it cannot keep one of the
//! listener's slots. It is never idle: only the bound on the reply ends it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::{AccountRequest, AccountStore, Accounts, encode_account_request};
use tacenta_directory::{DirRequest, Directory, encode_dir_request};
use tacenta_relay::{DeviceAddr, Relay, Request, encode_auth, encode_request};
use tacenta_transport::{
    Authenticator, Possession, ProvisionOutcome, ProvisionRequest, Provisioner, ServeLimits,
    account_server, dir_server, encode_provision_request, serve_accounts_with_limits,
    serve_directory_with_limits, serve_provisioning_with_limits, serve_with_limits, server,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Lets everybody in, so the relay's client reaches the request loop.
struct Anybody;
impl Authenticator for Anybody {
    fn challenge(&self) -> Vec<u8> {
        Vec::new()
    }
    fn verify(&self, _: &DeviceAddr, _: &[u8], _: &[u8]) -> bool {
        true
    }
}
impl Possession for Anybody {
    fn challenge(&self) -> Vec<u8> {
        Vec::new()
    }
    fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn verify_record(&self, _: &[u8], _: &DeviceAddr, _: u64, _: &[u8]) -> bool {
        false
    }
}
impl Provisioner for Anybody {
    fn challenge(&self) -> Vec<u8> {
        Vec::new()
    }
    async fn provision(&self, _: &ProvisionRequest, _: &[u8]) -> ProvisionOutcome {
        ProvisionOutcome::BadSession
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

/// Serve one connection at a time; hold the slot by asking `request` over and
/// over without reading; then a new client must be let in and answered.
async fn frees_the_slot<F>(
    first: &[u8],
    request: &[u8],
    serve: impl FnOnce(TcpListener, ServeLimits) -> F,
) where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = ServeLimits {
        max_connections: 1,
        idle: Duration::from_secs(1),
        ..ServeLimits::default()
    };
    tokio::spawn(serve(listener, limits));

    let mut deaf = TcpStream::connect(addr).await.unwrap();
    deaf.write_all(first).await.unwrap();
    let requests = frame(request).repeat(1000);
    // The server stops reading once its reply is stuck, so this write sticks
    // too, and fails only when the server closes the connection.
    let closed = tokio::time::timeout(Duration::from_secs(60), async {
        while deaf.write_all(&requests).await.is_ok() {}
    })
    .await;
    assert!(closed.is_ok(), "a client that reads nothing kept its slot");

    // `deaf` is still open at this end: the server let go of it by itself.
    let mut next = TcpStream::connect(addr).await.unwrap();
    next.write_all(first).await.unwrap();
    next.write_all(&frame(request)).await.unwrap();
    let answered =
        tokio::time::timeout(Duration::from_secs(10), next.read_exact(&mut [0; 5])).await;
    assert!(
        matches!(answered, Ok(Ok(_))),
        "the slot was not freed: {answered:?}"
    );
    drop(deaf);
}

#[tokio::test]
async fn the_relay_closes_a_client_that_reads_nothing() {
    let hub = server(Relay::new(), Anybody);
    let device = DeviceAddr::new("+alice", 1);
    let auth = frame(&encode_auth(&device, b""));
    let poll = encode_request(&Request::Poll { device });
    frees_the_slot(&auth, &poll, |l, b| serve_with_limits(l, hub, b)).await;
}

#[tokio::test]
async fn the_directory_closes_a_client_that_reads_nothing() {
    let hub = dir_server(Arc::new(Mutex::new(Directory::new())), Anybody);
    let lookup = encode_dir_request(&DirRequest::Lookup {
        device: DeviceAddr::new("+nobody", 1),
    });
    frees_the_slot(&[], &lookup, |l, b| serve_directory_with_limits(l, hub, b)).await;
}

#[tokio::test]
async fn the_accounts_service_closes_a_client_that_reads_nothing() {
    let hub = account_server(Arc::new(AccountStore::memory(Accounts::new())));
    let sign_in = encode_account_request(&AccountRequest::SignIn {
        api_key: "none".into(),
        identifier: "nobody".into(),
        password: "none".into(),
    });
    frees_the_slot(&[], &sign_in, |l, b| serve_accounts_with_limits(l, hub, b)).await;
}

#[tokio::test]
async fn provisioning_closes_a_client_that_reads_nothing() {
    let hub = Arc::new(Anybody);
    let request = encode_provision_request(&ProvisionRequest {
        session_token: "none".into(),
        device: 1,
        identity: Vec::new(),
        bundle: Vec::new(),
        possession_sig: Vec::new(),
        assign: false,
        by_recovery: None,
        by_phone: None,
        set_password: None,
        account: None,
    });
    frees_the_slot(&[], &request, |l, b| {
        serve_provisioning_with_limits(l, hub, b)
    })
    .await;
}
