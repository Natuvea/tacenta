//! Setting a password from the phone (decision 0162, increment 15), over
//! real sockets: the phone its list names, with the account key's
//! signature, changes it given the current one, or sets it when forgotten
//! with the recovery key's signature too. Nothing else sets it: not the
//! words alone, not the phone alone, not another device, not a password
//! alone for a user with a list. Wrong passwords share sign-in's throttle,
//! and every session ends.

use rand::TryRngCore as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tacenta_accounts::AccountResponse;
use tacenta_core::crypto::{CryptoProvider, DefaultProvider};
use tacenta_devicelist::{
    Device, Label, ListBody, Publish, Published, Role, SignedList, Signer, SoftwareAccountKey,
    password_message,
};
use tacenta_server::{Config, Server};
use tacenta_transport::{AccountConnection, ProvisionConnection, ProvisionOutcome};

const USER: &str = "acme/alice";
const ACCOUNT: [u8; 16] = [6; 16];
const OLD: &str = "hunter2!!";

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

fn minutes() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

/// A list naming `phone` as the phone and `computer` as a computer, under
/// account key 10 and card 20.
fn list(phone: &DefaultProvider, computer: &DefaultProvider) -> SignedList {
    let ident = |p: &DefaultProvider| {
        let mut i = [0x05; 33];
        i[1..].copy_from_slice(&CryptoProvider::identity_key(p));
        i
    };
    let body = ListBody {
        deployment: [1; 32],
        account: ACCOUNT,
        user: USER.into(),
        version: 1,
        issued: minutes(),
        account_key: key(10).public(),
        recovery: key(20).public(),
        devices: vec![
            Device {
                ident: ident(phone),
                role: Role::Phone,
            },
            Device {
                ident: ident(computer),
                role: Role::Computer,
            },
        ],
    };
    let sig = key(10).sign(Label::List, &body.encode().unwrap()).unwrap();
    SignedList { body, sig }
}

/// Sign `user` in with `password` and bind a new device for it: its
/// number, its party and the session token.
async fn bind(
    accounts: SocketAddr,
    provisioning: SocketAddr,
    api_key: &str,
    user: &str,
    password: &str,
) -> (u32, DefaultProvider, String) {
    let token = session(accounts, api_key, user, password).await.unwrap();
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut p = DefaultProvider::generate(&format!("acme/{user}"), 1, &mut rng).unwrap();
    let bundle = CryptoProvider::publish_bundle(&mut p, &mut rng)
        .await
        .unwrap();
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
    (device, p, token)
}

/// A session for `user`, or the refusal.
async fn session(
    accounts: SocketAddr,
    api_key: &str,
    user: &str,
    password: &str,
) -> Result<String, AccountResponse> {
    let mut acc = AccountConnection::connect(accounts).await.unwrap();
    match acc.sign_in(api_key, user, password).await.unwrap() {
        AccountResponse::SignedIn { token, .. } => Ok(token),
        other => Err(other),
    }
}

/// One request to set a password, and what signs it.
#[derive(Clone)]
struct Ask<'a> {
    api_key: &'a str,
    username: &'a str,
    device: u32,
    /// The device asking.
    p: &'a DefaultProvider,
    /// Proves possession instead of `p` (normally `p`).
    prover: &'a DefaultProvider,
    /// Signs the password when a list comes with it (normally `p`).
    signer: &'a DefaultProvider,
    new: &'a str,
    current: Option<&'a str>,
    /// The account key that signs, and the card that signs (for a reset).
    acc: u8,
    card: Option<u8>,
    /// What the keys sign: the user and the password (normally `USER` and
    /// `new`), and a challenge to use instead of the connection's.
    signed_user: &'a str,
    signed_new: &'a str,
    signed_challenge: Option<&'a [u8]>,
    /// A list to send too; then `prover` signs the password, not `acc`.
    list: Option<Vec<u8>>,
    /// `signer` signs as it would a challenge.
    unlabelled: bool,
}

impl<'a> Ask<'a> {
    fn new(api_key: &'a str, device: u32, p: &'a DefaultProvider, new: &'a str) -> Ask<'a> {
        Ask {
            api_key,
            username: "alice",
            device,
            p,
            prover: p,
            signer: p,
            new,
            current: Some(OLD),
            acc: 10,
            card: None,
            signed_user: USER,
            signed_new: new,
            signed_challenge: None,
            list: None,
            unlabelled: false,
        }
    }

    async fn send(&self, provisioning: SocketAddr) -> ProvisionOutcome {
        let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
        let ch = prov.challenge().to_vec();
        let possession = sign(self.prover)(&ch);
        let m = password_message(
            &[1; 32],
            &ACCOUNT,
            self.signed_user,
            self.signed_challenge.unwrap_or(&ch),
            self.signed_new,
        )
        .unwrap();
        let by = |k: u8| key(k).sign(Label::Password, &m).unwrap().to_vec();
        prov.set_password(
            self.api_key,
            self.username,
            self.device,
            CryptoProvider::identity_key(self.p),
            self.new,
            self.current,
            possession,
            match self.list {
                Some(_) if self.unlabelled => sign(self.signer)(&m),
                Some(_) => self
                    .signer
                    .sign_password_statement(&m, &mut rand::rngs::OsRng.unwrap_err()),
                None => by(self.acc),
            },
            self.card.map(by),
            self.list.clone(),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn only_the_phone_with_the_account_key_sets_the_password() {
    let server = Server::bind(&config()).await.unwrap();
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
    let AccountResponse::TenantCreated { api_key: other, .. } = acc
        .sign_up_tenant("other", "admin@other.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    for user in ["alice", "tom"] {
        acc.sign_up_user(&api_key, user, OLD).await.unwrap();
    }
    acc.sign_up_user(&other, "alice", OLD).await.unwrap();
    let (phone, phone_p, _) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    let (computer, computer_p, token) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    let (tom, tom_p, _) = bind(accounts, provisioning, &api_key, "tom", OLD).await;
    let mut alone = list(&phone_p, &computer_p);
    alone.body.devices.truncate(1);
    alone.sig = key(10)
        .sign(Label::List, &alone.body.encode().unwrap())
        .unwrap();
    assert!(
        directory
            .lock()
            .unwrap()
            .set_list(USER, Published::first(alone).unwrap().encode().unwrap())
    );

    // A password alone changes nothing for a user with a list: a right one
    // is sent to the phone, a wrong one refused as at sign-in.
    assert_eq!(
        acc.change_password(&api_key, "alice", OLD, "a new good horse")
            .await
            .unwrap(),
        AccountResponse::NeedsPhone
    );
    assert_eq!(
        acc.change_password(&api_key, "alice", "wrong horse", "a new good horse")
            .await
            .unwrap(),
        AccountResponse::SignInRefused
    );
    // A user with no list still changes it with the password (decision 0169).
    assert_eq!(
        acc.change_password(&other, "alice", OLD, "a new good horse")
            .await
            .unwrap(),
        AccountResponse::PasswordChanged
    );

    // Refused, and nothing changes.
    let new = "a new good horse";
    let base = Ask::new(&api_key, phone, &phone_p, new);
    let refused = [
        (
            "another account key",
            Ask {
                acc: 11,
                ..base.clone()
            },
        ),
        (
            "the card for the account key",
            Ask {
                acc: 20,
                ..base.clone()
            },
        ),
        (
            "signed for another password",
            Ask {
                signed_new: "another horse",
                ..base.clone()
            },
        ),
        (
            "signed for another user",
            Ask {
                signed_user: "acme/tom",
                ..base.clone()
            },
        ),
        (
            "signed over another challenge",
            Ask {
                signed_challenge: Some(&[7; 32]),
                ..base.clone()
            },
        ),
        (
            "another device of the account",
            Ask {
                device: computer,
                p: &computer_p,
                prover: &computer_p,
                ..base.clone()
            },
        ),
        (
            "the phone under another number",
            Ask {
                device: computer,
                ..base.clone()
            },
        ),
        (
            "a user with no list",
            Ask {
                username: "tom",
                device: tom,
                p: &tom_p,
                prover: &tom_p,
                ..base.clone()
            },
        ),
        (
            "another tenant",
            Ask {
                api_key: &other,
                ..base.clone()
            },
        ),
        (
            "no such tenant",
            Ask {
                api_key: "tk_nobody",
                ..base.clone()
            },
        ),
        (
            "a reset by the account key alone",
            Ask {
                current: None,
                ..base.clone()
            },
        ),
        (
            "a reset with another card",
            Ask {
                current: None,
                card: Some(21),
                ..base.clone()
            },
        ),
        (
            "a reset by the card alone",
            Ask {
                current: None,
                acc: 20,
                card: Some(20),
                ..base.clone()
            },
        ),
    ];
    for (why, ask) in &refused {
        assert_eq!(
            ask.send(provisioning).await,
            ProvisionOutcome::BadSession,
            "{why}"
        );
    }
    assert_eq!(
        Ask {
            prover: &computer_p,
            ..base.clone()
        }
        .send(provisioning)
        .await,
        ProvisionOutcome::PossessionFailed
    );
    assert_eq!(
        Ask {
            new: "short",
            signed_new: "short",
            ..base.clone()
        }
        .send(provisioning)
        .await,
        ProvisionOutcome::WeakPassword
    );
    assert_eq!(
        Ask {
            current: Some("wrong horse"),
            ..base.clone()
        }
        .send(provisioning)
        .await,
        ProvisionOutcome::WrongPassword
    );
    assert!(session(accounts, &api_key, "alice", OLD).await.is_ok());

    // The phone changes it with the current one; every session ends.
    assert_eq!(base.send(provisioning).await, ProvisionOutcome::PasswordSet);
    assert_eq!(
        session(accounts, &api_key, "alice", OLD).await,
        Err(AccountResponse::SignInRefused)
    );
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    assert_eq!(
        prov.provision(
            &token,
            computer,
            CryptoProvider::identity_key(&computer_p),
            Vec::new(),
            sign(&computer_p)
        )
        .await
        .unwrap(),
        ProvisionOutcome::BadSession,
        "the session from before is over"
    );
    let token = session(accounts, &api_key, "alice", new).await.unwrap();

    // Forgotten: the account key and the card set it with no current one.
    let reset = Ask {
        current: None,
        card: Some(20),
        new: "a forgotten horse",
        signed_new: "a forgotten horse",
        ..base.clone()
    };
    assert_eq!(
        reset.send(provisioning).await,
        ProvisionOutcome::PasswordSet
    );
    assert!(session(accounts, &api_key, "alice", new).await.is_err());
    assert!(
        session(accounts, &api_key, "alice", "a forgotten horse")
            .await
            .is_ok()
    );
    let mut prov = ProvisionConnection::connect(provisioning).await.unwrap();
    assert_eq!(
        prov.provision(
            &token,
            computer,
            CryptoProvider::identity_key(&computer_p),
            Vec::new(),
            sign(&computer_p)
        )
        .await
        .unwrap(),
        ProvisionOutcome::BadSession,
        "the reset ends sessions too"
    );

    // Wrong passwords at sign-in count against the change: the throttle is
    // the same one.
    for _ in 0..5 {
        assert!(
            session(accounts, &api_key, "alice", "wrong horse")
                .await
                .is_err()
        );
    }
    let change = Ask {
        current: Some("a forgotten horse"),
        new: "yet another horse",
        signed_new: "yet another horse",
        ..base.clone()
    };
    assert_eq!(
        change.send(provisioning).await,
        ProvisionOutcome::RateLimited
    );

    let _ = stop.send(());
    serving.await.unwrap().unwrap();
}

/// Asking the account service to change a list's password is no way
/// around the throttle: each wrong password counts, as at sign-in, and
/// then even the right one is refused for a while.
#[tokio::test]
async fn a_password_alone_for_a_list_is_throttled() {
    let server = Server::bind(&config()).await.unwrap();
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
    acc.sign_up_user(&api_key, "alice", OLD).await.unwrap();
    let (_, phone_p, _) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    let (_, computer_p, _) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    assert!(
        directory.lock().unwrap().set_list(
            USER,
            Published::first(list(&phone_p, &computer_p))
                .unwrap()
                .encode()
                .unwrap()
        )
    );
    for _ in 0..5 {
        assert_eq!(
            acc.change_password(&api_key, "alice", "wrong horse", "a new good horse")
                .await
                .unwrap(),
            AccountResponse::SignInRefused
        );
    }
    assert_eq!(
        acc.change_password(&api_key, "alice", OLD, "a new good horse")
            .await
            .unwrap(),
        AccountResponse::RateLimited
    );
    assert_eq!(
        session(accounts, &api_key, "alice", OLD).await,
        Err(AccountResponse::RateLimited),
        "and sign-in counts the same failures"
    );
    let _ = stop.send(());
    serving.await.unwrap().unwrap();
}

/// With a computer listed, the phone sends the list without it, which the
/// account key signed, and its own identity key signs the password. Both are
/// done or neither.
#[tokio::test]
async fn a_new_password_takes_the_computer_off_the_list_or_changes_nothing() {
    let server = Server::bind(&config()).await.unwrap();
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
    acc.sign_up_user(&api_key, "alice", OLD).await.unwrap();
    let (phone, phone_p, _) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    let (computer, computer_p, _) = bind(accounts, provisioning, &api_key, "alice", OLD).await;
    let first = list(&phone_p, &computer_p);
    let stored = Published::first(first.clone()).unwrap().encode().unwrap();
    assert!(directory.lock().unwrap().set_list(USER, stored.clone()));

    // The next list, changed by `edit` and signed by account key `by`.
    let next = |by: u8, edit: &dyn Fn(&mut ListBody)| {
        let mut body = first.body.clone();
        body.version = 2;
        body.devices.retain(|d| d.role == Role::Phone);
        edit(&mut body);
        let sig = key(by).sign(Label::List, &body.encode().unwrap()).unwrap();
        Publish::List(SignedList { body, sig }).encode()
    };
    let new = "a new good horse";
    let base = Ask {
        list: next(10, &|_| ()),
        ..Ask::new(&api_key, phone, &phone_p, new)
    };
    let with = |list| Ask {
        list,
        ..base.clone()
    };
    let refused = [
        ("a list by another key", with(next(11, &|_| ()))),
        (
            "a list that is not newer",
            with(next(10, &|b| b.version = 1)),
        ),
        (
            "a list that keeps the computer",
            with(next(10, &|b| b.devices = first.body.devices.clone())),
        ),
        (
            "a list for another user",
            with(next(10, &|b| b.user = "acme/tom".into())),
        ),
        (
            "a list with another card",
            with(next(10, &|b| b.recovery = key(21).public())),
        ),
        ("bytes that are no list", with(Some(vec![1, 2, 3]))),
        ("no list, which would leave the computer", with(None)),
        (
            "a signature a challenge could have got",
            Ask {
                unlabelled: true,
                ..base.clone()
            },
        ),
        (
            "a password another device signed",
            Ask {
                signer: &computer_p,
                ..base.clone()
            },
        ),
        (
            "signed for another password",
            Ask {
                signed_new: "another horse",
                ..base.clone()
            },
        ),
        (
            "signed over another challenge",
            Ask {
                signed_challenge: Some(&[7; 32]),
                ..base.clone()
            },
        ),
        (
            "sent by the computer",
            Ask {
                device: computer,
                p: &computer_p,
                prover: &computer_p,
                signer: &computer_p,
                ..base.clone()
            },
        ),
        (
            "a reset with no card",
            Ask {
                current: None,
                ..base.clone()
            },
        ),
        (
            "a reset with another card",
            Ask {
                current: None,
                card: Some(21),
                ..base.clone()
            },
        ),
    ];
    for (why, ask) in &refused {
        assert_eq!(
            ask.send(provisioning).await,
            ProvisionOutcome::BadSession,
            "{why}"
        );
    }
    let wrong = Ask {
        current: Some("wrong horse"),
        ..base.clone()
    };
    assert_eq!(
        wrong.send(provisioning).await,
        ProvisionOutcome::WrongPassword
    );
    let weak = Ask {
        new: "short",
        signed_new: "short",
        ..base.clone()
    };
    assert_eq!(
        weak.send(provisioning).await,
        ProvisionOutcome::WeakPassword
    );
    let held = || directory.lock().unwrap().list(USER).map(<[u8]>::to_vec);
    assert_eq!(held(), Some(stored), "the list stays");
    assert!(session(accounts, &api_key, "alice", OLD).await.is_ok());

    // Forgotten: the same with the card and no current password.
    let reset = Ask {
        current: None,
        card: Some(20),
        ..base.clone()
    };
    assert_eq!(
        reset.send(provisioning).await,
        ProvisionOutcome::PasswordSet
    );
    let now = Published::decode(&held().unwrap()).unwrap();
    assert_eq!(now.current().body.version, 2);
    assert_eq!(now.current().body.devices.len(), 1);
    assert!(session(accounts, &api_key, "alice", OLD).await.is_err());
    assert!(session(accounts, &api_key, "alice", new).await.is_ok());

    // The same list again is not newer: a request seen before does nothing.
    let again = Ask {
        current: Some(new),
        new: "yet another horse",
        signed_new: "yet another horse",
        ..base
    };
    assert_eq!(again.send(provisioning).await, ProvisionOutcome::BadSession);
    assert!(session(accounts, &api_key, "alice", new).await.is_ok());

    let _ = stop.send(());
    let _ = serving.await;
}
