//! Metadata protection, part M2, against the in-process server: to a
//! checked contact, messages of different lengths within a bucket reach the
//! relay at one size, and the content still arrives whole.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tacenta_accounts::AccountResponse;
use tacenta_client::{AccountConfig, DefaultClient, DeviceAddr};
use tacenta_devicelist::{RecoveryWords, SoftwareAccountKey, deployment_id};
use tacenta_server::{Config, Server};
use tacenta_transport::AccountConnection;

struct Running {
    directory: SocketAddr,
    relay: SocketAddr,
    accounts: SocketAddr,
    provisioning: SocketAddr,
    api_key: String,
}

impl Running {
    async fn start(users: &[&str]) -> Running {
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
            user_signups_per_tenant_hour: None,
            open_tenant_signup: true,
            max_connections: None,
        })
        .await
        .unwrap();
        let run = Running {
            directory: server.directory_addr().unwrap(),
            relay: server.relay_addr().unwrap(),
            accounts: server.accounts_addr().unwrap(),
            provisioning: server.provisioning_addr().unwrap(),
            api_key: String::new(),
        };
        tokio::spawn(server.serve());
        let mut admin = AccountConnection::connect(run.accounts).await.unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        for user in users {
            DefaultClient::sign_up(run.accounts, &api_key, user, "hunter2!!")
                .await
                .unwrap();
        }
        Running { api_key, ..run }
    }

    async fn sign_in(&self, user: &str) -> DefaultClient {
        DefaultClient::sign_in(&AccountConfig {
            directory: self.directory,
            relay: self.relay,
            accounts: self.accounts,
            provisioning: self.provisioning,
            api_key: self.api_key.clone(),
            identifier: user.into(),
            password: "hunter2!!".into(),
            device: 1,
        })
        .await
        .unwrap()
    }
}

const ALICE: &str = "acme/alice";
const BOB: &str = "acme/bob";

async fn sign_up(who: &mut DefaultClient, seed: u8) {
    let (account, words) = who.new_account_words();
    let again = RecoveryWords::parse(&account, &words.words()).unwrap();
    who.publish_first_list(
        deployment_id("test.example"),
        account,
        &again,
        &SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap(),
    )
    .await
    .unwrap();
    who.set_contact_clock(Some(2_000_000));
}

async fn read(who: &mut DefaultClient) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    for _ in 0..6 {
        let batch = tokio::time::timeout(Duration::from_millis(400), who.drain())
            .await
            .ok()
            .transpose()
            .unwrap()
            .unwrap_or_default();
        got.extend(batch.into_iter().map(|m| m.plaintext));
    }
    got
}

/// The sizes of the last `n` ciphertexts Alice's outbox holds for Bob.
fn last(who: &DefaultClient, n: usize) -> Vec<usize> {
    let sizes = who.outbox_sizes();
    sizes[sizes.len() - n..].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lengths_within_a_bucket_reach_the_relay_at_one_size() {
    let run = Running::start(&["alice", "bob"]).await;
    let mut alice = run.sign_in("alice").await;
    let mut bob = run.sign_in("bob").await;
    sign_up(&mut alice, 1).await;
    sign_up(&mut bob, 2).await;
    alice
        .check_by_scan(&bob.verify_code().unwrap(), BOB)
        .unwrap();
    bob.check_by_scan(&alice.verify_code().unwrap(), ALICE)
        .unwrap();
    let to_bob = DeviceAddr::new(BOB, 1);
    // Past the first messages of the session and the list exchange, so
    // what differs below is only the text.
    alice.send(&to_bob, b"hello").await.unwrap();
    read(&mut bob).await;
    bob.send(&DeviceAddr::new(ALICE, 1), b"hi").await.unwrap();
    read(&mut alice).await;
    assert_eq!(alice.attaches_list_to(BOB), Some(false));

    // 178 bytes is the most the first size holds with a name this long.
    let texts: [&[u8]; 3] = [b"y", &[b'n'; 120], &[b'z'; 178]];
    for t in texts {
        alice.send(&to_bob, t).await.unwrap();
    }
    let sizes = last(&alice, 3);
    assert!(
        sizes.iter().all(|&s| s == sizes[0]),
        "1, 120 and 178 bytes left at one size: {sizes:?}"
    );
    // A text past the first bucket is larger, and every one arrives whole.
    alice.send(&to_bob, &[b'w'; 400]).await.unwrap();
    let bigger = last(&alice, 1)[0];
    assert!(bigger > sizes[0], "{bigger} > {}", sizes[0]);
    let got = read(&mut bob).await;
    let mut want: Vec<Vec<u8>> = texts.iter().map(|t| t.to_vec()).collect();
    want.push(vec![b'w'; 400]);
    assert_eq!(got, want);
}
