//! Moving to a new phone with the old phone and the recovery words
//! (decision 0162, increment 12), over real sockets: the words bind the new
//! phone with no password; it exchanges only link messages with the old
//! phone; the server publishes the handover only with both signatures and
//! the card the account holds; and the old phone is then cut off.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr};
use tacenta_accounts::AccountResponse;
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Handover, HandoverBody, Label, ListBody, Publish, Published, Role, SignedList, Signer,
    SoftwareAccountKey, provision_message,
};
use tacenta_directory::DirResponse;
use tacenta_relay::{DeviceAddr, Request, Response, decode_response, encode_request};
use tacenta_server::{Config, Server, lists::code};
use tacenta_transport::{
    AccountConnection, Connection, DirConnection, ProvisionConnection, ProvisionOutcome,
};
use tacenta_wire::{Envelope, Kind};

const USER: &str = "acme/alice";
const ACCOUNT: [u8; 16] = [6; 16];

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

fn key(n: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
}

fn sign(p: &DefaultProvider) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    |ch| p.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
}

fn ident(p: &DefaultProvider) -> [u8; 33] {
    let mut i = [0x05; 33];
    i[1..].copy_from_slice(&CryptoProvider::identity_key(p));
    i
}

fn minutes() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

/// A list of `phone` alone, under account key `acc` and card `rec`.
fn list(version: u64, phone: &DefaultProvider, acc: u8, rec: u8) -> SignedList {
    let body = ListBody {
        deployment: [1; 32],
        account: ACCOUNT,
        user: USER.into(),
        version,
        issued: minutes() + version,
        account_key: key(acc).public(),
        recovery: key(rec).public(),
        devices: vec![Device {
            ident: ident(phone),
            role: Role::Phone,
        }],
    };
    let sig = key(acc).sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

/// The handover to `l`, signed by the old account key `old` and the card
/// `rec`.
fn handover(l: &SignedList, old: u8, rec: u8) -> Publish {
    let body = HandoverBody {
        deployment: [1; 32],
        account: ACCOUNT,
        user: USER.into(),
        old_key: key(old).public(),
        new_key: l.body.account_key,
        new_list: l.body.digest().unwrap(),
    };
    let enc = body.encode().unwrap();
    Publish::Handover(
        l.clone(),
        Handover {
            acc_sig: key(old).sign(Label::Handover, &enc).unwrap(),
            rec_sig: key(rec).sign(Label::Handover, &enc).unwrap(),
            body,
        },
    )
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

async fn party(handle: &str) -> (DefaultProvider, Vec<u8>) {
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut p = DefaultProvider::generate(handle, 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
        .await
        .unwrap();
    (p, bundle)
}

/// Sign `user` in with the password and bind a device for it.
async fn by_password(
    accounts: std::net::SocketAddr,
    provisioning: std::net::SocketAddr,
    api_key: &str,
    user: &str,
) -> (DeviceAddr, DefaultProvider) {
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::SignedIn { token, .. } =
        acc.sign_in(api_key, user, "hunter2!!").await.unwrap()
    else {
        panic!("expected a session token");
    };
    let handle = format!("acme/{user}");
    let (p, bundle) = party(&handle).await;
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    let outcome = prov
        .provision(
            &token,
            0,
            CryptoProvider::identity_key(&p),
            bundle,
            sign(&p),
        )
        .await
        .unwrap();
    let ProvisionOutcome::Assigned { device, .. } = outcome else {
        panic!("expected a device number, got {outcome:?}");
    };
    (DeviceAddr::new(handle, device), p)
}

/// Ask to bind `p` as `username` in the tenant `api_key` selects, with the
/// card `rec`'s signature, made over the identity `signed_for` (normally
/// `p`'s own).
#[allow(clippy::too_many_arguments)]
async fn by_card(
    provisioning: std::net::SocketAddr,
    api_key: &str,
    username: &str,
    p: &DefaultProvider,
    bundle: &[u8],
    rec: u8,
    named: [u8; 33],
    signed_for: [u8; 33],
) -> ProvisionOutcome {
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    prov.provision_by_recovery(
        api_key,
        username,
        CryptoProvider::identity_key(p),
        bundle.to_vec(),
        sign(p),
        |ch| {
            key(rec)
                .sign(
                    Label::Provision,
                    &provision_message(&named, ch, &signed_for).unwrap(),
                )
                .unwrap()
                .to_vec()
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_words_bind_a_new_phone_and_the_handover_moves_the_account() {
    let server = Server::bind(&config()).await.unwrap();
    let relay = server.relay_addr().unwrap();
    let dir_at = server.directory_addr().unwrap();
    let accounts = server.accounts_addr().unwrap();
    let provisioning = server.provisioning_addr().unwrap();
    let directory = server.directory_for_test();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async move {
        let _ = stopped.await;
    }));
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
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
    let (old, old_p) = by_password(accounts, provisioning, &api_key, "alice").await;
    let (tom, tom_p) = by_password(accounts, provisioning, &api_key, "tom").await;
    // Alice's account: key 10, card 20.
    assert!(
        directory.lock().unwrap().set_list(
            USER,
            Published::first(list(1, &old_p, 10, 20))
                .unwrap()
                .encode()
                .unwrap()
        )
    );
    let devices = || directory.lock().unwrap().devices_of(USER).len();
    let (new_p, bundle) = party(USER).await;

    // Refused, and nothing bound: another card; the right card over another
    // identity or naming another card; a user with no list; another tenant's
    // key.
    let before = devices();
    let card = key(20).public();
    for (api, user, rec, named, signed_for) in [
        (api_key.as_str(), "alice", 21, card, ident(&new_p)),
        (&api_key, "alice", 20, card, ident(&tom_p)),
        (&api_key, "alice", 20, key(21).public(), ident(&new_p)),
        (&api_key, "tom", 20, card, ident(&new_p)),
        ("tk_nobody", "alice", 20, card, ident(&new_p)),
    ] {
        assert_eq!(
            by_card(
                provisioning,
                api,
                user,
                &new_p,
                &bundle,
                rec,
                named,
                signed_for
            )
            .await,
            ProvisionOutcome::BadSession,
            "{user} by card {rec}"
        );
    }
    assert_eq!(devices(), before);

    // The card binds the new phone under Alice, unlisted.
    let ProvisionOutcome::Assigned { handle, device } = by_card(
        provisioning,
        &api_key,
        " Alice",
        &new_p,
        &bundle,
        20,
        card,
        ident(&new_p),
    )
    .await
    else {
        panic!("the card should bind the new phone");
    };
    assert_eq!(handle, USER);
    let new = DeviceAddr::new(USER, device);
    assert_ne!(new, old);

    let check =
        async |from: &DeviceAddr, p: &DefaultProvider, cases: &[(&DeviceAddr, &[u8], Response)]| {
            let mut conn = Connection::connect_as(relay, from, sign(p)).await.unwrap();
            for (to, payload, want) in cases {
                let resp = conn.request(&send(to, payload)).await.unwrap();
                assert_eq!(
                    decode_response(&resp).as_ref(),
                    Some(want),
                    "device {} to {} {}",
                    from.device,
                    to.user,
                    String::from_utf8_lossy(&payload[..3])
                );
            }
        };
    use Response::{Ok as Sent, UnknownRecipient as Refused};
    check(
        &new,
        &new_p,
        &[
            (&old, b"LK1 code", Sent),
            (&old, b"\x01core", Refused),
            (&tom, b"\x01core", Refused),
        ],
    )
    .await;
    check(&old, &old_p, &[(&new, b"LK1 records", Sent)]).await;

    // The new phone publishes. Its list: key 11, the same card.
    let publish = async |by: &DeviceAddr, p: &DefaultProvider, what: Publish| {
        DirConnection::connect(dir_at)
            .await
            .unwrap()
            .publish_list(by, what.encode().unwrap(), sign(p))
            .await
            .unwrap()
    };
    let next = list(2, &new_p, 11, 20);
    // Only one signature holds (P5): the card's, or the old key's.
    assert_eq!(
        publish(&new, &new_p, handover(&next, 10, 21)).await,
        DirResponse::ListRefused(8)
    );
    assert_eq!(
        publish(&new, &new_p, handover(&next, 12, 20)).await,
        DirResponse::ListRefused(9)
    );
    // A new list with another card (P7).
    let new_card = list(2, &new_p, 11, 22);
    assert_eq!(
        publish(&new, &new_p, handover(&new_card, 10, 20)).await,
        DirResponse::ListRefused(10)
    );
    // Published by the old phone, not the list's.
    assert_eq!(
        publish(&old, &old_p, handover(&next, 10, 20)).await,
        DirResponse::ListRefused(code::NOT_THE_PHONE)
    );
    // None of that changed the record.
    let stored = || Published::decode(directory.lock().unwrap().list(USER).unwrap()).unwrap();
    assert_eq!(stored().current().body.version, 1);
    assert_eq!(
        publish(&new, &new_p, handover(&next, 10, 20)).await,
        DirResponse::ListStored
    );
    assert_eq!(stored().current(), &next);

    // The new phone is the account; the old one sends nothing but link
    // messages to it, and only while its own window is open.
    check(&new, &new_p, &[(&tom, b"\x01core", Sent)]).await;
    check(
        &old,
        &old_p,
        &[(&tom, b"\x01core", Refused), (&new, b"\x01core", Refused)],
    )
    .await;
    check(&tom, &tom_p, &[(&old, b"\x01core", Refused)]).await;

    // On later launches the new phone comes back with no password, as
    // the number it holds; the old phone, a number it does not hold, or a
    // computer cannot.
    // Each refused case is refused before its bundle is read; the new
    // phone's own is sent with every one.
    let again = async |user: &str, device: u32, p: &DefaultProvider| {
        ProvisionConnection::connect(provisioning)
            .await
            .unwrap()
            .provision_phone(
                user,
                device,
                CryptoProvider::identity_key(p),
                bundle.clone(),
                sign(p),
            )
            .await
            .unwrap()
    };
    assert_eq!(
        again(USER, new.device, &new_p).await,
        ProvisionOutcome::Provisioned {
            handle: USER.into()
        }
    );
    assert_eq!(
        again(USER, old.device, &old_p).await,
        ProvisionOutcome::BadSession
    );
    assert_eq!(
        again(USER, old.device, &new_p).await,
        ProvisionOutcome::BadSession
    );
    assert_eq!(
        again("acme/tom", tom.device, &tom_p).await,
        ProvisionOutcome::BadSession,
        "an account with no list"
    );
    let before = devices();
    assert_eq!(again(USER, 77, &new_p).await, ProvisionOutcome::BadSession);
    assert_eq!(devices(), before);
    // A device the list names as its computer is not the phone.
    let mut with_computer = list(3, &new_p, 11, 20).body;
    with_computer.devices.push(Device {
        ident: ident(&old_p),
        role: Role::Computer,
    });
    let sig = key(11)
        .sign(Label::List, &with_computer.encode().unwrap())
        .unwrap();
    assert_eq!(
        publish(
            &new,
            &new_p,
            Publish::List(SignedList {
                body: with_computer,
                sig
            })
        )
        .await,
        DirResponse::ListStored
    );
    assert_eq!(
        again(USER, old.device, &old_p).await,
        ProvisionOutcome::BadSession
    );

    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}
