//! The hourly cap on a tenant's new users (decision 0168), end to end: a
//! server configured with a cap answers the signup past it with the account
//! protocol's `RateLimited`, and a client reports it as `ErrorKind::RateLimited`,
//! which every head maps to its own "rate limited" error.

use std::net::{IpAddr, Ipv4Addr};

use tacenta_accounts::AccountResponse;
use tacenta_client::{DefaultClient, ErrorKind};
use tacenta_server::{Config, Server};
use tacenta_transport::AccountConnection;

#[tokio::test]
async fn a_signup_past_the_configured_cap_is_rate_limited() {
    let server = Server::bind(&Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        user_signups_per_tenant_hour: Some(2),
        open_tenant_signup: true,
        ..Config::default()
    })
    .await
    .unwrap();
    let accounts = server.accounts_addr().unwrap();
    tokio::spawn(server.serve());

    let mut conn = AccountConnection::connect(accounts).await.unwrap();
    let mut api_keys = Vec::new();
    for name in ["acme", "globex"] {
        let AccountResponse::TenantCreated { api_key, .. } = conn
            .sign_up_tenant(name, &format!("admin@{name}.example"), "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        api_keys.push(api_key);
    }
    let (acme, globex) = (&api_keys[0], &api_keys[1]);

    for name in ["alice", "bob"] {
        DefaultClient::sign_up(accounts, acme, name, "hunter2!!")
            .await
            .expect("under the cap");
    }
    assert_eq!(
        conn.sign_up_user(acme, "carol", "hunter2!!").await.unwrap(),
        AccountResponse::RateLimited
    );
    let refused = DefaultClient::sign_up(accounts, acme, "dave", "hunter2!!")
        .await
        .expect_err("past the cap");
    assert_eq!(refused.kind(), ErrorKind::RateLimited, "{refused:?}");

    // Another tenant has its own cap.
    DefaultClient::sign_up(accounts, globex, "carol", "hunter2!!")
        .await
        .expect("globex is under its cap");
}
