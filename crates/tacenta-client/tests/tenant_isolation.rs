//! Tenants are isolated: two tenants with the same usernames, and nothing
//! crosses between them, whether a client goes through `find` or addresses
//! another tenant's handle directly.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tacenta_accounts::AccountResponse;
use tacenta_client::{AccountConfig, DefaultClient, DeviceAddr, Error, ErrorKind};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

struct Addrs {
    directory: SocketAddr,
    relay: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
}

async fn server() -> Addrs {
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
    let a = Addrs {
        directory: server.directory_addr().unwrap(),
        relay: server.relay_addr().unwrap(),
        accounts: server.accounts_addr().unwrap(),
        provisioning: server.provisioning_addr().unwrap(),
    };
    tokio::spawn(server.serve());
    a
}

async fn tenant(a: &Addrs, name: &str) -> String {
    let mut admin = AccountConnection::connect(a.accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = admin
        .sign_up_tenant(name, &format!("admin@{name}.example"), "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    for user in ["alice", "bob"] {
        DefaultClient::sign_up(a.accounts, &api_key, user, "hunter2!!")
            .await
            .unwrap();
    }
    api_key
}

fn cfg(a: &Addrs, api_key: &str, user: &str) -> AccountConfig {
    AccountConfig {
        directory: a.directory,
        relay: a.relay,
        accounts: a.accounts,
        provisioning: a.provisioning,
        api_key: api_key.into(),
        identifier: user.into(),
        password: "hunter2!!".into(),
        device: 1,
    }
}

#[tokio::test]
async fn find_stays_inside_the_callers_tenant() {
    let a = server().await;
    let acme = tenant(&a, "acme").await;
    let globex = tenant(&a, "globex").await;
    let mut acme_alice = DefaultClient::sign_in(&cfg(&a, &acme, "alice"))
        .await
        .unwrap();
    let _acme_bob = DefaultClient::sign_in(&cfg(&a, &acme, "bob"))
        .await
        .unwrap();
    let _globex_bob = DefaultClient::sign_in(&cfg(&a, &globex, "bob"))
        .await
        .unwrap();
    let bob = acme_alice.find("bob").await.unwrap().unwrap();
    assert_eq!(bob.address, DeviceAddr::new("acme/bob", 1));
    // A username shaped like another tenant's handle is not that handle.
    assert_eq!(acme_alice.find("globex/bob").await.unwrap(), None);
}

#[tokio::test]
async fn a_key_signs_in_only_its_own_tenants_users() {
    let a = server().await;
    let acme = tenant(&a, "acme").await;
    let globex = tenant(&a, "globex").await;
    DefaultClient::sign_up(a.accounts, &acme, "carol", "hunter2!!")
        .await
        .unwrap();
    // carol exists only under acme: globex's key cannot reach her, and is
    // refused exactly as for a user that does not exist anywhere.
    let theirs = DefaultClient::sign_in(&cfg(&a, &globex, "carol")).await;
    let nobody = DefaultClient::sign_in(&cfg(&a, &globex, "nobody")).await;
    assert!(
        matches!(theirs, Err(Error::Account(AccountResponse::SignInRefused))),
        "{:?}",
        theirs.err()
    );
    assert!(
        matches!(nobody, Err(Error::Account(AccountResponse::SignInRefused))),
        "{:?}",
        nobody.err()
    );
    // And under acme's key she signs in, as acme/carol.
    let me = DefaultClient::sign_in(&cfg(&a, &acme, "carol"))
        .await
        .unwrap();
    assert_eq!(me.address(), &DeviceAddr::new("acme/carol", 1));
}

#[tokio::test]
async fn a_message_addressed_to_another_tenants_handle_is_not_delivered() {
    let a = server().await;
    let acme = tenant(&a, "acme").await;
    let globex = tenant(&a, "globex").await;
    let mut acme_alice = DefaultClient::sign_in(&cfg(&a, &acme, "alice"))
        .await
        .unwrap();
    let mut globex_bob = DefaultClient::sign_in(&cfg(&a, &globex, "bob"))
        .await
        .unwrap();

    let sent = acme_alice
        .send(&DeviceAddr::new("globex/bob", 1), b"across tenants")
        .await;
    // Refused exactly as a handle nobody registered.
    let stranger = acme_alice
        .send(&DeviceAddr::new("globex/nobody", 1), b"to no one")
        .await;
    assert_eq!(
        sent.as_ref().map_err(|e| e.kind()),
        Err(ErrorKind::NotFound),
        "{sent:?}"
    );
    assert_eq!(
        stranger.as_ref().map_err(|e| e.kind()),
        Err(ErrorKind::NotFound)
    );
    let got = tokio::time::timeout(std::time::Duration::from_secs(3), globex_bob.receive()).await;
    let delivered = matches!(&got, Ok(Ok(batch)) if !batch.is_empty());
    assert!(
        !delivered,
        "a message crossed tenants (send: {sent:?}, received: {got:?})"
    );
}
