//! A device its account's list does not name (decision 0162, increment 9),
//! over real sockets: a computer signed in with the password and bound
//! through provisioning exchanges link messages with its own phone, and
//! nothing else, until the phone lists it.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use tacenta_accounts::AccountResponse;
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Label, ListBody, Publish, Published, Role, SignedList, Signer, SoftwareAccountKey,
};
use tacenta_directory::DirResponse;
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server};
use tacenta_transport::{
    AccountConnection, Connection, DirConnection, ProvisionConnection, ProvisionOutcome,
};
use tacenta_wire::{Envelope, Kind};

fn config() -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        directory_port: 0,
        relay_port: 0,
        accounts_port: 0,
        provisioning_port: 0,
        open_tenant_signup: true,
        ..Config::default()
    }
}

fn sign(p: &DefaultProvider) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    |ch| p.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
}

fn send(to: &DeviceAddr, payload: &[u8]) -> Vec<u8> {
    encode_request(&Request::Send {
        to: to.clone(),
        envelope: Envelope {
            kind: Kind::Dm,
            payload: payload.to_vec(),
        },
    })
}

fn ident(p: &DefaultProvider) -> [u8; 33] {
    let mut i = [0x05; 33];
    i[1..].copy_from_slice(&CryptoProvider::identity_key(p));
    i
}

fn signed(version: u64, phone: &DefaultProvider, computer: Option<&DefaultProvider>) -> SignedList {
    // Dated now: the relay unlists a computer 14 days after its list's
    // date, by its own clock.
    signed_at(minutes_now() + version, version, phone, computer)
}

fn minutes_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

fn signed_at(
    issued: u64,
    version: u64,
    phone: &DefaultProvider,
    computer: Option<&DefaultProvider>,
) -> SignedList {
    let key = SoftwareAccountKey::from_scalar(&[10; 32]).unwrap();
    let mut devices = vec![Device {
        ident: ident(phone),
        role: Role::Phone,
    }];
    if let Some(c) = computer {
        devices.push(Device {
            ident: ident(c),
            role: Role::Computer,
        });
    }
    let body = ListBody {
        deployment: [1; 32],
        account: [2; 16],
        user: "acme/alice".into(),
        version,
        issued,
        account_key: key.public(),
        recovery: SoftwareAccountKey::from_scalar(&[20; 32]).unwrap().public(),
        devices,
    };
    let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

/// Sign `user` in and bind a new device for it through provisioning.
async fn device(addrs: &Addrs, api_key: &str, user: &str) -> (DeviceAddr, DefaultProvider) {
    let mut acc = AccountConnection::connect(addrs.accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(api_key, user, "hunter2!!").await.unwrap()
    else {
        panic!("expected a session token");
    };
    let handle = format!("acme/{user}");
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut party = DefaultProvider::generate(&handle, 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut party, &mut rng)
        .await
        .unwrap();
    let mut prov = ProvisionConnection::connect(addrs.provisioning)
        .await
        .unwrap();
    let outcome = prov
        .provision(
            &token,
            0,
            CryptoProvider::identity_key(&party),
            bundle,
            |c| party.sign_challenge(c, &mut rand::rngs::OsRng.unwrap_err()),
        )
        .await
        .unwrap();
    let ProvisionOutcome::Assigned { device, .. } = outcome else {
        panic!("expected a device number, got {outcome:?}");
    };
    (DeviceAddr::new(handle, device), party)
}

struct Addrs {
    accounts: std::net::SocketAddr,
    provisioning: std::net::SocketAddr,
}

#[tokio::test]
async fn an_unlisted_computer_sends_only_link_messages_to_its_own_phone() {
    let server = Server::bind(&config()).await.unwrap();
    let relay_addr = server.relay_addr().unwrap();
    let dir_addr = server.directory_addr();
    let addrs = Addrs {
        accounts: server.accounts_addr().unwrap(),
        provisioning: server.provisioning_addr().unwrap(),
    };
    let directory = server.directory_for_test();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let mut acc = AccountConnection::connect(addrs.accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = acc
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    for user in ["alice", "tom"] {
        acc.sign_up_user(&api_key, user, "hunter2!!").await.unwrap();
    }
    let (phone, phone_p) = device(&addrs, &api_key, "alice").await;
    let (computer, computer_p) = device(&addrs, &api_key, "alice").await;
    let (tom, tom_p) = device(&addrs, &api_key, "tom").await;
    assert_ne!(phone, computer);
    assert!(
        directory.lock().unwrap().set_list(
            "acme/alice",
            Published::first(signed(1, &phone_p, None))
                .unwrap()
                .encode()
                .unwrap()
        )
    );

    let check =
        async |from: &DeviceAddr, p: &DefaultProvider, cases: &[(&DeviceAddr, &[u8], Response)]| {
            let mut conn = Connection::connect_as(relay_addr, from, sign(p))
                .await
                .unwrap();
            for (to, payload, want) in cases {
                let resp = conn.request(&send(to, payload)).await.unwrap();
                assert_eq!(
                    decode_response(&resp).as_ref(),
                    Some(want),
                    "{} to {} with {:?}",
                    from.user,
                    to.user,
                    String::from_utf8_lossy(&payload[..3])
                );
            }
        };
    use Response::{Ok as Sent, UnknownRecipient as Refused};
    check(
        &computer,
        &computer_p,
        &[
            (&phone, b"LK1 open", Sent),
            (&phone, b"MD1 frame", Refused),
            (&phone, b"\x01core", Refused),
            (&tom, b"LK1 open", Refused),
            (&tom, b"\x01core", Refused),
        ],
    )
    .await;
    check(
        &phone,
        &phone_p,
        &[
            (&computer, b"LK1 answer", Sent),
            (&computer, b"\x01core", Refused),
            (&tom, b"\x01core", Sent),
        ],
    )
    .await;
    check(
        &tom,
        &tom_p,
        &[
            (&computer, b"LK1 hi", Refused),
            (&computer, b"\x01core", Refused),
            (&phone, b"\x01core", Sent),
        ],
    )
    .await;

    // Nor does the directory show it to a friend asking for Alice's devices.
    let dir_addr = dir_addr.unwrap();
    let shown = async || {
        let mut conn = DirConnection::connect(dir_addr).await.unwrap();
        let found = conn
            .fetch_devices("acme/alice", &[2; 16], &tom, sign(&tom_p))
            .await
            .unwrap();
        let DirResponse::Devices { devices } = found else {
            panic!("expected devices, got {found:?}");
        };
        devices.into_iter().map(|(d, _)| d).collect::<Vec<_>>()
    };
    assert_eq!(shown().await, [phone.device]);

    // A computer whose list is more than 14 days old, by the server's clock,
    // is held to the same.
    let old = minutes_now() - 15 * 24 * 60;
    let list = |l: SignedList| Published::first(l).unwrap().encode().unwrap();
    let lapsed = list(signed_at(old, 1, &phone_p, Some(&computer_p)));
    assert!(directory.lock().unwrap().set_list("acme/alice", lapsed));
    check(&computer, &computer_p, &[(&tom, b"\x01core", Refused)]).await;

    // Once the phone lists it, the computer is an ordinary device.
    assert!(
        directory.lock().unwrap().set_list(
            "acme/alice",
            Published::first(signed(1, &phone_p, None))
                .unwrap()
                .apply(Publish::List(signed(2, &phone_p, Some(&computer_p))))
                .unwrap()
                .encode()
                .unwrap()
        )
    );
    assert_eq!(shown().await, [phone.device, computer.device]);
    check(&computer, &computer_p, &[(&tom, b"\x01core", Sent)]).await;
    check(&tom, &tom_p, &[(&computer, b"\x01core", Sent)]).await;

    stop.send(()).unwrap();
    handle.await.unwrap().unwrap();
}
