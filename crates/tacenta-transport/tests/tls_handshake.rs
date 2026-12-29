//! A client that connects to a TLS service and never starts the handshake is
//! closed after the handshake bound, on each of the four services, so it
//! cannot keep one of the listener's slots.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::{AccountStore, Accounts};
use tacenta_directory::Directory;
use tacenta_relay::{DeviceAddr, Relay};
use tacenta_transport::{
    Authenticator, Possession, ProvisionOutcome, ProvisionRequest, Provisioner, ServeLimits,
    ServerTls, account_server, dir_server, serve_accounts_tls_with_limits,
    serve_directory_tls_with_limits, serve_provisioning_tls_with_limits, serve_tls_with_limits,
    server,
};
use tokio::io::AsyncReadExt as _;
use tokio::net::{TcpListener, TcpStream};

/// No client here gets as far as an identity.
struct Nobody;
impl Authenticator for Nobody {
    fn challenge(&self) -> Vec<u8> {
        Vec::new()
    }
    fn verify(&self, _: &DeviceAddr, _: &[u8], _: &[u8]) -> bool {
        false
    }
}
impl Possession for Nobody {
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
impl Provisioner for Nobody {
    fn challenge(&self) -> Vec<u8> {
        Vec::new()
    }
    async fn provision(&self, _: &ProvisionRequest, _: &[u8]) -> ProvisionOutcome {
        ProvisionOutcome::BadSession
    }
}

async fn closes_a_silent_client<F>(
    serve: impl FnOnce(TcpListener, ServerTls, ServeLimits) -> F,
) -> bool
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let tls = ServerTls::from_der(
        vec![cert.cert.der().to_vec()],
        cert.key_pair.serialize_der(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // The other bounds stay long, so only the handshake's can close it.
    let limits = ServeLimits {
        handshake: Duration::from_millis(150),
        ..ServeLimits::default()
    };
    tokio::spawn(serve(listener, tls, limits));
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut [0; 1])).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

#[tokio::test]
async fn the_relay_closes_a_silent_tls_client() {
    let hub = server(Relay::new(), Nobody);
    assert!(closes_a_silent_client(|l, t, b| serve_tls_with_limits(l, hub, t, b)).await);
}

#[tokio::test]
async fn the_directory_closes_a_silent_tls_client() {
    let hub = dir_server(Arc::new(Mutex::new(Directory::new())), Nobody);
    assert!(closes_a_silent_client(|l, t, b| serve_directory_tls_with_limits(l, hub, t, b)).await);
}

#[tokio::test]
async fn the_accounts_service_closes_a_silent_tls_client() {
    let hub = account_server(Arc::new(AccountStore::memory(Accounts::new())));
    assert!(closes_a_silent_client(|l, t, b| serve_accounts_tls_with_limits(l, hub, t, b)).await);
}

#[tokio::test]
async fn provisioning_closes_a_silent_tls_client() {
    let hub = Arc::new(Nobody);
    assert!(
        closes_a_silent_client(|l, t, b| serve_provisioning_tls_with_limits(l, hub, t, b)).await
    );
}
