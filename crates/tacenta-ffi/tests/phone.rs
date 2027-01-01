//! Decision 0162, increment 4 through the binding (harness builds only):
//! phones sign up with an account key implemented on the foreign side,
//! back their words up, check each other by scanning, and talk; and delete
//! their account (decision 0177).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tacenta_accounts::{AccountResponse, AccountStore, Accounts};
use tacenta_discovery::{ServiceDocument, Tls};
use tacenta_ffi::{
    AccountSigner, CheckedBy, Client, ClientError, Content, DeleteWith, DeletionState, Incoming,
    KeepState, Met, SecureStore, Tenant, file_state_sink, software_account_signer,
};
use tacenta_server::{Config as ServerConfig, Server};
use tacenta_transport::AccountConnection;

/// A server, a gateway publishing its document with the carriage, and a
/// tenant with alice and bob. Returns the gateway's `host:port` and the key.
async fn stack() -> (String, String) {
    let (server, api_key, _) = stack_with_accounts().await;
    (server, api_key)
}

/// As [`stack`], and the server's accounts, for a request made on the web page.
async fn stack_with_accounts() -> (String, String, Arc<AccountStore>) {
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
    let ports = [
        server.directory_addr().unwrap().port(),
        server.relay_addr().unwrap().port(),
        server.accounts_addr().unwrap().port(),
        server.provisioning_addr().unwrap().port(),
    ];
    let accounts = server.accounts_addr().unwrap();
    server.deletions().allow();
    let store = server.accounts_for_test();
    tokio::spawn(server.serve());
    let mut admin = AccountConnection::connect(accounts).await.unwrap();
    let AccountResponse::TenantCreated { api_key, .. } = admin
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap()
    else {
        panic!("expected a tenant");
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let doc = ServiceDocument::on("127.0.0.1", "127.0.0.1", ports, Tls::None)
        .with_ws(&format!("ws://127.0.0.1:{port}/v1/ws"));
    let state = tacenta_gateway::GatewayState::with_service(
        Arc::new(AccountStore::memory(Accounts::new())),
        doc,
    )
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, tacenta_gateway::app(state, &[]))
            .await
            .unwrap();
    });
    (format!("127.0.0.1:{port}"), api_key, store)
}

/// An account key "on the foreign side" that refuses while `cancel` is
/// set, as a chip does when the person cancels the face prompt.
struct Chip {
    key: Arc<dyn AccountSigner>,
    cancel: AtomicBool,
}

impl AccountSigner for Chip {
    fn public_key(&self) -> Vec<u8> {
        self.key.public_key()
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(ClientError::Internal {
                reason: "cancelled".into(),
            });
        }
        self.key.sign(message)
    }
}

async fn phone(tenant: &Tenant, name: &str, n: u8) -> Arc<Client> {
    let key = software_account_signer(vec![n; 32]).unwrap();
    let client = tenant
        .sign_up(
            name.into(),
            "correct horse battery".into(),
            None,
            key.clone(),
        )
        .await
        .unwrap();
    let backup = client.devices().back_up(key).await.unwrap();
    backup.confirm(backup.words()).await.unwrap();
    client
}

async fn text_of(client: &Arc<Client>) -> String {
    loop {
        let item = tokio::time::timeout(Duration::from_secs(10), client.clone().messages().next())
            .await
            .expect("nothing arrived in time")
            .unwrap()
            .expect("shut down");
        match item {
            Incoming::Message {
                content: Content::Text { text },
                ..
            } => return text,
            Incoming::Message { content, .. } => panic!("expected text, got {content:?}"),
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_phones_check_each_other_through_the_binding_and_talk() {
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    let alice = phone(&tenant, "alice", 1).await;
    let bob = phone(&tenant, "bob", 2).await;

    let a = alice.contacts().check("bob".into()).await.unwrap();
    let b = bob.contacts().check("alice".into()).await.unwrap();
    assert_eq!(a.user(), "acme/bob");
    assert!(a.code().starts_with("TACENTA-VERIFY:"));
    let wrong = a.scan(a.code()).await.err().unwrap();
    assert!(
        matches!(wrong, ClientError::InvalidArgument { .. }),
        "{wrong:?}"
    );
    a.scan(b.code()).await.unwrap();
    b.scan(a.code()).await.unwrap();
    a.confirm(Met::InPerson).await.unwrap();
    b.confirm(Met::Video).await.unwrap();
    let listed = alice.contacts().list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].user, "acme/bob");
    assert_eq!(listed[0].by, Some(CheckedBy::Scan));
    assert_eq!(listed[0].met, Some(Met::InPerson));
    assert!(listed[0].on.is_some());
    assert_eq!(
        bob.contacts().list().await.unwrap()[0].met,
        Some(Met::Video)
    );

    alice
        .send(
            "bob".into(),
            Content::Text {
                text: "hi bob".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(text_of(&bob).await, "hi bob");
}

/// The person cancels the face prompt: the sign-up fails and publishes
/// nothing; starting again once they finish it works.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_prompt_publishes_nothing_and_can_be_retried() {
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    let chip = Arc::new(Chip {
        key: software_account_signer(vec![1; 32]).unwrap(),
        cancel: AtomicBool::new(true),
    });
    let refused = tenant
        .sign_up(
            "alice".into(),
            "correct horse battery".into(),
            None,
            chip.clone(),
        )
        .await
        .err()
        .unwrap();
    // A cancel (anything but the two kinds for a key) is storeUnavailable: try again.
    assert!(
        matches!(refused, ClientError::StoreUnavailable { .. }),
        "{refused:?}"
    );
    chip.cancel.store(false, Ordering::SeqCst);
    let alice = tenant
        .resume_sign_up("alice".into(), "correct horse battery".into(), None, chip)
        .await
        .unwrap();
    assert!(alice.contacts().check("bob".into()).await.is_ok());
}

/// A chip that answers once in a given way, then signs.
struct Once {
    key: Arc<dyn AccountSigner>,
    first: std::sync::Mutex<Option<Result<Vec<u8>, ClientError>>>,
}

impl AccountSigner for Once {
    fn public_key(&self) -> Vec<u8> {
        self.key.public_key()
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        match self.first.lock().unwrap().take() {
            Some(answer) => answer,
            None => self.key.sign(message),
        }
    }
}

/// The sign-up's refusal when the chip first answers `first`; then, with
/// the same chip signing, starting again goes through, so the refusal left
/// nothing half done.
async fn refused_then_signed(first: Result<Vec<u8>, ClientError>) -> ClientError {
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    let chip = Arc::new(Once {
        key: software_account_signer(vec![1; 32]).unwrap(),
        first: std::sync::Mutex::new(Some(first)),
    });
    let refused = tenant
        .sign_up(
            "alice".into(),
            "correct horse battery".into(),
            None,
            chip.clone(),
        )
        .await
        .err()
        .unwrap();
    let alice = tenant
        .resume_sign_up("alice".into(), "correct horse battery".into(), None, chip)
        .await
        .unwrap();
    assert!(alice.contacts().check("bob".into()).await.is_ok());
    refused
}

/// A phone that can't keep a key says so, and the app sees that kind with
/// its bare reason, not storeUnavailable: asking again would not help.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_that_cannot_keep_a_key_is_not_secure_enough() {
    let refused = refused_then_signed(Err(ClientError::DeviceNotSecureEnough {
        reason: "no-strong-biometrics".into(),
    }))
    .await;
    assert!(
        matches!(&refused, ClientError::DeviceNotSecureEnough { reason } if reason == "no-strong-biometrics"),
        "{refused:?}"
    );
}

/// A key that ended because the phone's lock changed is a kind of its own:
/// the way out is another one.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_ended_is_a_changed_lock() {
    let refused =
        refused_then_signed(Err(ClientError::DeviceLockChanged { reason: "x".into() })).await;
    assert!(
        matches!(&refused, ClientError::DeviceLockChanged { .. }),
        "{refused:?}"
    );
}

/// A chip that answers with something that is not a DER signature is a
/// fault (internal), not a prompt to try again.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_is_not_a_signature_is_internal() {
    let refused = refused_then_signed(Ok(vec![0x30, 0x01, 0x00])).await;
    assert!(
        matches!(refused, ClientError::Internal { .. }),
        "{refused:?}"
    );
}

/// Through the binding: sign-up shows no words; they are shown once the
/// account key signs, and backed up only when typed back right
/// (increment 14b).
#[tokio::test(flavor = "multi_thread")]
async fn the_words_are_backed_up_through_the_binding() {
    use tacenta_ffi::BackupState;
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    let key = software_account_signer(vec![1; 32]).unwrap();
    let alice = tenant
        .sign_up(
            "alice".into(),
            "correct horse battery".into(),
            None,
            key.clone(),
        )
        .await
        .unwrap();
    let devices = alice.devices();
    assert_eq!(devices.profile().await.unwrap().backup, BackupState::Ready);
    let other = devices
        .back_up(software_account_signer(vec![2; 32]).unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(other, ClientError::InvalidArgument { .. }),
        "{other:?}"
    );
    let backup = devices.back_up(key).await.unwrap();
    let mut wrong = backup.words();
    // The first two of 13 random words are now and then the same one.
    let other = wrong.iter().position(|w| *w != wrong[0]).unwrap();
    wrong.swap(0, other);
    let refused = backup.confirm(wrong).await.err().unwrap();
    assert!(
        matches!(refused, ClientError::InvalidArgument { .. }),
        "{refused:?}"
    );
    assert_eq!(devices.profile().await.unwrap().backup, BackupState::Ready);
    backup.confirm(backup.words()).await.unwrap();
    assert_eq!(
        devices.profile().await.unwrap().backup,
        BackupState::BackedUp
    );
}

/// A phone's secure store, as a foreign side implements it.
struct Counter(AtomicU64);

impl SecureStore for Counter {
    fn wrap_key(&self) -> Result<Vec<u8>, ClientError> {
        Ok(vec![0x5a; 32])
    }
    fn rollback_counter(&self) -> Result<u64, ClientError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
    fn bump_rollback_counter(&self) -> Result<u64, ClientError> {
        Ok(self.0.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

/// What a phone keeps: the state's file and the store's counter.
struct Kept {
    path: std::path::PathBuf,
    counter: Arc<Counter>,
}

impl Kept {
    fn new(name: &str) -> Kept {
        let file = format!("tacenta-ffi-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(file);
        std::fs::remove_file(&path).ok();
        Kept {
            path,
            counter: Arc::new(Counter(AtomicU64::new(0))),
        }
    }

    fn keep(&self) -> Arc<KeepState> {
        KeepState::new(
            file_state_sink(self.path.to_str().unwrap().into()),
            self.counter.clone(),
        )
    }

    fn all(&self) -> (Vec<u8>, u64) {
        let counter = self.counter.0.load(Ordering::SeqCst);
        (std::fs::read(&self.path).unwrap(), counter)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        std::fs::remove_file(&self.path).ok();
    }
}

/// Deleting an account through the binding, with each proof: the key on the
/// foreign side signs it. A refusal changes nothing. Then what is kept is
/// wiped and the client has stopped; a copy of the phone is told and not
/// wiped.
#[tokio::test(flavor = "multi_thread")]
async fn each_proof_deletes_the_account_through_the_binding() {
    let (server, api_key) = stack().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    for (n, name) in [(1, "face"), (2, "password"), (3, "words")] {
        let chip = Arc::new(Chip {
            key: software_account_signer(vec![n; 32]).unwrap(),
            cancel: AtomicBool::new(false),
        });
        let (kept, copy) = (Kept::new(name), Kept::new(&format!("{name}-copy")));
        let password = "correct horse battery";
        let client = tenant
            .sign_up(
                name.into(),
                password.into(),
                Some(kept.keep()),
                chip.clone(),
            )
            .await
            .unwrap();
        let devices = client.devices();
        let backup = devices.back_up(chip.clone()).await.unwrap();
        let words = backup.words();
        backup.confirm(words.clone()).await.unwrap();
        std::fs::copy(&kept.path, &copy.path).unwrap();
        copy.counter.0.store(kept.all().1, Ordering::SeqCst);

        let face = || DeleteWith::AccountKey { key: chip.clone() };
        chip.cancel.store(true, Ordering::SeqCst);
        let cancelled = devices.delete_account(face()).await.unwrap_err();
        assert!(
            matches!(cancelled, ClientError::StoreUnavailable { .. }),
            "{cancelled:?}"
        );
        chip.cancel.store(false, Ordering::SeqCst);
        let wrong = DeleteWith::Current {
            password: "not it".into(),
        };
        let refused = devices.delete_account(wrong).await.unwrap_err();
        assert!(
            matches!(refused, ClientError::SignInRefused { .. }),
            "{refused:?}"
        );
        let short = DeleteWith::Words {
            words: words[..12].to_vec(),
        };
        let refused = devices.delete_account(short).await.unwrap_err();
        assert!(
            matches!(refused, ClientError::InvalidArgument { .. }),
            "{refused:?}"
        );
        assert!(!kept.keep().is_wiped().unwrap());

        let with = match name {
            "face" => face(),
            "password" => DeleteWith::Current {
                password: password.into(),
            },
            _ => DeleteWith::Words { words },
        };
        devices.delete_account(with).await.unwrap();
        assert!(kept.keep().is_wiped().unwrap());
        assert!(client.messages().next().await.unwrap().is_none());
        let state = copy.all().0;
        let told = tenant.sign_in(name.into(), copy.keep()).await.err();
        assert!(
            matches!(told, Some(ClientError::AccountDeleted { .. })),
            "{told:?}"
        );
        assert_eq!(copy.all().0, state);
        assert!(!copy.keep().is_wiped().unwrap());
    }
}

/// A request made on the web page, through the binding: seen without counting
/// as opened, stopped by opening the app, told until the notice was shown. Then
/// the same for an account with no client open, which changes nothing kept.
#[tokio::test(flavor = "multi_thread")]
async fn opening_the_app_stops_a_web_request_through_the_binding() {
    let (server, api_key, accounts) = stack_with_accounts().await;
    let tenant = Tenant::connect(api_key, server).await.unwrap();
    let kept = Kept::new("opened");
    let key = software_account_signer(vec![1; 32]).unwrap();
    let password = "correct horse battery";
    let alice = tenant
        .sign_up("alice".into(), password.into(), Some(kept.keep()), key)
        .await
        .unwrap();
    let devices = alice.devices();
    assert!(!devices.app_opened().await.unwrap());
    assert_eq!(devices.deletion_state().await.unwrap(), DeletionState::None);

    // Day 20,000 is 4 October 2024: the web page gives 30 whole days.
    let ask = async || {
        accounts
            .request_deletion("acme", "alice", password, 20_000)
            .await
            .unwrap()
    };
    ask().await;
    let waiting = DeletionState::Waiting {
        due: "2024-11-04".into(),
    };
    for _ in 0..2 {
        assert_eq!(devices.deletion_state().await.unwrap(), waiting);
    }
    assert!(devices.app_opened().await.unwrap());
    assert_eq!(
        devices.deletion_state().await.unwrap(),
        DeletionState::Stopped
    );
    devices.deletion_notice_shown().await.unwrap();
    assert!(!devices.app_opened().await.unwrap());
    alice.shutdown().await;

    ask().await;
    let before = kept.all();
    for _ in 0..2 {
        assert!(
            tenant
                .app_opened("alice".into(), kept.keep())
                .await
                .unwrap()
        );
    }
    tenant
        .deletion_notice_shown("alice".into(), kept.keep())
        .await
        .unwrap();
    assert!(
        !tenant
            .app_opened("alice".into(), kept.keep())
            .await
            .unwrap()
    );
    assert_eq!(kept.all(), before);
    let nobody = tenant
        .app_opened("alice".into(), Kept::new("nobody").keep())
        .await;
    assert!(
        matches!(nobody, Err(ClientError::SignInRefused { .. })),
        "{nobody:?}"
    );
}
