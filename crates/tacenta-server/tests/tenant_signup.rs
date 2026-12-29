//! A server creates no tenant through its account service unless told to
//! (decision 0175): the service cannot limit a caller by address.

use tacenta_accounts::AccountResponse;
use tacenta_server::{Config, Server};
use tacenta_transport::AccountConnection;

async fn accounts(open_tenant_signup: bool) -> AccountConnection {
    let server = Server::bind(&Config {
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        open_tenant_signup,
        ..Config::default()
    })
    .await
    .unwrap();
    let addr = server.accounts_addr().unwrap();
    tokio::spawn(server.serve());
    AccountConnection::connect(addr).await.unwrap()
}

#[tokio::test]
async fn tenant_signup_is_refused_by_default() {
    assert!(!Config::default().open_tenant_signup);
    let refused = accounts(false)
        .await
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await;
    assert!(refused.is_err(), "{refused:?}");
    // The service still answers what apps ask of it.
    let answer = accounts(false)
        .await
        .sign_in("tct_unknown", "alice", "correct horse")
        .await
        .unwrap();
    assert_eq!(answer, AccountResponse::UnknownTenant);
}

#[tokio::test]
async fn tenant_signup_is_served_when_opened() {
    let made = accounts(true)
        .await
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    assert!(matches!(made, AccountResponse::TenantCreated { .. }));
}
