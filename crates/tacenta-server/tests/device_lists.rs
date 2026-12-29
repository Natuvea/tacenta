//! Device lists over a real socket (decision 0162, increment 2): real
//! identity keys prove possession, the server's own verifier accepts or
//! refuses each publication, and a contact in the same tenant fetches the
//! record and brings itself forward with its own rules.

use futures_util::FutureExt;
use rand::TryRngCore as _;
use std::sync::{Arc, Mutex};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Contact, Device, Label, ListBody, Publish, Published, Role, SignedList, Signer,
    SoftwareAccountKey,
};
use tacenta_directory::{DirResponse, Directory};
use tacenta_relay::DeviceAddr;
use tacenta_server::PossessionCheck;
use tacenta_transport::{DirConnection, dir_server, serve_directory};

struct Person {
    addr: DeviceAddr,
    party: DefaultProvider,
}

impl Person {
    fn new(user: &str, device: u32, dir: &Mutex<Directory>) -> Person {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let mut party = DefaultProvider::generate(user, device as u8, &mut rng).unwrap();
        let bundle = CryptoProvider::publish_bundle(&mut party, &mut rng)
            .now_or_never()
            .unwrap()
            .unwrap();
        let addr = DeviceAddr::new(user, device);
        // Account handles are bound through provisioning; bind directly here.
        dir.lock()
            .unwrap()
            .register(&addr, CryptoProvider::identity_key(&party), bundle);
        Person { addr, party }
    }

    fn ident(&self) -> [u8; 33] {
        let mut i = [0x05; 33];
        i[1..].copy_from_slice(&CryptoProvider::identity_key(&self.party));
        i
    }

    fn sign(&self) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
        |ch| {
            self.party
                .sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
        }
    }
}

fn key(n: u8) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
}

fn list(version: u64, phone: &Person, computer: Option<&Person>) -> SignedList {
    let mut devices = vec![Device {
        ident: phone.ident(),
        role: Role::Phone,
    }];
    if let Some(c) = computer {
        devices.push(Device {
            ident: c.ident(),
            role: Role::Computer,
        });
    }
    let body = ListBody {
        deployment: [1; 32],
        account: [2; 16],
        user: "acme/bob".into(),
        version,
        issued: 1000 + version,
        account_key: key(10).public(),
        recovery: key(20).public(),
        devices,
    };
    let sig = key(10).sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

#[tokio::test]
async fn lists_are_published_by_the_phone_and_fetched_inside_the_tenant() {
    let dir = Arc::new(Mutex::new(Directory::new()));
    let phone = Person::new("acme/bob", 1, &dir);
    let mac = Person::new("acme/bob", 2, &dir);
    let ann = Person::new("acme/ann", 1, &dir);
    let eve = Person::new("other/eve", 1, &dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(serve_directory(
        listener,
        dir_server(dir.clone(), PossessionCheck),
    ));
    let conn = async || DirConnection::connect(at).await.unwrap();

    let v1 = list(1, &phone, None);
    let publish = |l: &SignedList| Publish::List(l.clone()).encode().unwrap();
    // Not the bound key: refused before any check of the list.
    assert_eq!(
        conn()
            .await
            .publish_list(&phone.addr, publish(&v1), mac.sign())
            .await
            .unwrap(),
        DirResponse::PossessionFailed
    );
    assert_eq!(
        conn()
            .await
            .publish_list(&phone.addr, publish(&v1), phone.sign())
            .await
            .unwrap(),
        DirResponse::ListStored
    );

    // Ann checked Bob's first list in person; she fetches and replays.
    let mut contact = Contact::of_check(v1.clone(), 0).unwrap();
    let v2 = list(2, &phone, Some(&mac));
    // The computer may not publish; the phone may.
    assert_eq!(
        conn()
            .await
            .publish_list(&mac.addr, publish(&v2), mac.sign())
            .await
            .unwrap(),
        DirResponse::ListRefused(tacenta_server::lists::code::NOT_THE_PHONE)
    );
    assert_eq!(
        conn()
            .await
            .publish_list(&phone.addr, publish(&v2), phone.sign())
            .await
            .unwrap(),
        DirResponse::ListStored
    );
    match conn()
        .await
        .fetch_list("acme/bob", &[2; 16], &ann.addr, ann.sign())
        .await
        .unwrap()
    {
        DirResponse::List { record } => {
            Published::decode(&record).unwrap().replay(&mut contact, 5);
        }
        r => panic!("{r:?}"),
    }
    assert_eq!(contact.held(), &v2);
    assert!(contact.talks_with(5, &mac.ident()));

    // Another tenant, and another account id, see nothing.
    assert_eq!(
        conn()
            .await
            .fetch_list("acme/bob", &[2; 16], &eve.addr, eve.sign())
            .await
            .unwrap(),
        DirResponse::NotFound
    );
    assert_eq!(
        conn()
            .await
            .fetch_list("acme/bob", &[3; 16], &ann.addr, ann.sign())
            .await
            .unwrap(),
        DirResponse::NotFound
    );
    // By the card's key in place of the account id: only for a device of
    // Bob's own, as a new phone bound by the words is (increment 14).
    let card = v2.body.recovery;
    assert_eq!(
        conn()
            .await
            .fetch_list("acme/bob", &card, &ann.addr, ann.sign())
            .await
            .unwrap(),
        DirResponse::NotFound
    );
    assert!(matches!(
        conn()
            .await
            .fetch_list("acme/bob", &card, &mac.addr, mac.sign())
            .await
            .unwrap(),
        DirResponse::List { .. }
    ));
    assert_eq!(
        conn()
            .await
            .fetch_list("acme/bob", &[9; 33], &mac.addr, mac.sign())
            .await
            .unwrap(),
        DirResponse::NotFound
    );

    // A replayed older list is refused (the contact rule, stale).
    assert_eq!(
        conn()
            .await
            .publish_list(&phone.addr, publish(&v1), phone.sign())
            .await
            .unwrap(),
        DirResponse::ListRefused(3)
    );

    // The old recovery path is closed for a handle with a list.
    assert_eq!(
        conn()
            .await
            .set_recovery(&phone.addr, vec![7; 32], phone.sign())
            .await
            .unwrap(),
        DirResponse::Unauthorized
    );
}
