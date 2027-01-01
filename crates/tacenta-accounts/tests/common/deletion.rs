//! What deleting an account does (decision 0177), said once and run against
//! both stores: `tests/deletion.rs` for the in-memory one, `tests/pg.rs` for
//! PostgreSQL. Each takes an empty store.

use std::time::{Duration, Instant};

use tacenta_accounts::{
    AccountStore, AuthError, DeletionRequested, DeletionState, PendingDeletion, SignupError,
    StoreError, TenantId,
};

const PASSWORD: &str = "correct horse";
const TODAY: u64 = 20_000;
/// The day a request made on `TODAY` falls due: 30 whole days between.
const DUE: u64 = TODAY + 31;
const PHONE: [u8; 32] = [1; 32];
const COMPUTER: [u8; 32] = [2; 32];
const STRANGER: [u8; 32] = [3; 32];

async fn tenant(store: &AccountStore, name: &str) -> TenantId {
    let email = format!("admin@{name}.example");
    let (tenant, _) = store.sign_up_tenant(name, &email, PASSWORD).await.unwrap();
    tenant.id
}

/// An organisation, `acme`, with these users.
async fn acme(store: &AccountStore, users: &[&str]) -> TenantId {
    let acme = tenant(store, "acme").await;
    for user in users {
        store.sign_up_user(&acme, user, PASSWORD).await.unwrap();
    }
    acme
}

async fn ask(store: &AccountStore, today: u64) -> DeletionRequested {
    store
        .request_deletion("acme", "alice", PASSWORD, today)
        .await
        .unwrap()
}

fn is_taken<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::Signup(SignupError::UsernameTaken)))
}

fn is_refused<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::Auth(AuthError::InvalidCredentials)))
}

fn is_throttled<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::Auth(AuthError::RateLimited)))
}

/// The user, their session and request go; the name stays, for good, and
/// nobody else's account is touched.
pub async fn a_deleted_user_is_gone_and_the_name_is_retired(store: &AccountStore) {
    let acme = acme(store, &["alice", "alice2", "ali"]).await;
    let beta = tenant(store, "beta").await;
    store.sign_up_user(&beta, "alice", PASSWORD).await.unwrap();
    let (_, hers) = store.sign_in(&acme, "alice", PASSWORD).await.unwrap();
    let (_, theirs) = store.sign_in(&acme, "alice2", PASSWORD).await.unwrap();
    let (_, namesake) = store.sign_in(&beta, "alice", PASSWORD).await.unwrap();
    ask(store, TODAY).await;

    // A wrong name deletes nothing and retires nothing.
    assert!(!store.delete_user(&acme, "nobody", &[PHONE]).await.unwrap());
    assert!(store.retired().await.unwrap().is_empty());
    assert!(!store.retired_device("acme/alice", &PHONE).await.unwrap());

    let hashes = [COMPUTER, PHONE, PHONE];
    assert!(store.delete_user(&acme, " Alice", &hashes).await.unwrap());

    assert!(is_refused(store.sign_in(&acme, "alice", PASSWORD).await));
    assert_eq!(store.validate_session(hers.as_str()).await.unwrap(), None);
    assert!(store.pending_deletions().await.unwrap().is_empty());
    assert!(!store.opened(&acme, "alice").await.unwrap());
    // Taken, as it would be with the user there, however it is written.
    for name in ["alice", "ALICE"] {
        assert!(is_taken(store.sign_up_user(&acme, name, PASSWORD).await));
    }
    assert!(is_taken(store.sign_up_user(&acme, "ali", PASSWORD).await));

    // Only her devices are told, and only about her.
    assert_eq!(
        store.retired().await.unwrap(),
        [("acme/alice".to_string(), vec![PHONE, COMPUTER])]
    );
    for (handle, hash, told) in [
        ("acme/alice", PHONE, true),
        ("acme/alice", COMPUTER, true),
        ("acme/alice", STRANGER, false),
        ("acme/alice2", PHONE, false),
        ("beta/alice", PHONE, false),
        ("nowhere/alice", PHONE, false),
        ("alice", PHONE, false),
        // PostgreSQL refuses this character in a query.
        ("acme/alice\0", PHONE, false),
        ("acme\0/alice", PHONE, false),
    ] {
        let answer = store.retired_device(handle, &hash).await.unwrap();
        assert_eq!(answer, told, "{handle}");
    }

    // The others are as they were.
    for session in [theirs, namesake] {
        let user = store.validate_session(session.as_str()).await.unwrap();
        assert!(user.is_some());
    }
    store.sign_in(&acme, "ali", PASSWORD).await.unwrap();

    // Again: there is nobody to delete, and the hashes stay as they were.
    assert!(
        !store
            .delete_user(&acme, "alice", &[STRANGER])
            .await
            .unwrap()
    );
    assert!(!store.retired_device("acme/alice", &STRANGER).await.unwrap());
}

/// Only a request that is due and was not stopped deletes, and until then
/// nothing about the account changes.
pub async fn only_a_due_request_that_nobody_stopped_deletes(store: &AccountStore) {
    let acme = acme(store, &["alice"]).await;
    let due = |today| store.delete_user_if_due(&acme, "alice", today, &[PHONE]);

    assert!(!due(u64::from(u16::MAX)).await.unwrap(), "no request");
    assert_eq!(ask(store, TODAY).await.due, DUE);
    assert!(!due(DUE - 1).await.unwrap(), "a day early");
    assert_eq!(store.pending_deletions().await.unwrap().len(), 1);

    store.opened(&acme, "alice").await.unwrap();
    assert!(!due(DUE).await.unwrap(), "stopped");
    store.sign_in(&acme, "alice", PASSWORD).await.unwrap();
    assert!(store.retired().await.unwrap().is_empty());
    assert!(store.opened(&acme, "alice").await.unwrap(), "still stopped");

    assert_eq!(ask(store, TODAY).await.due, DUE);
    assert!(due(DUE).await.unwrap());
    assert!(is_refused(store.sign_in(&acme, "alice", PASSWORD).await));
    assert!(store.retired_device("acme/alice", &PHONE).await.unwrap());
    assert!(!due(DUE).await.unwrap(), "already gone");
}

/// Asking twice does not push the day away, and asking after a stop starts
/// the wait again and says so.
pub async fn asking_again_keeps_the_first_day_until_it_is_stopped(store: &AccountStore) {
    let acme = acme(store, &["alice"]).await;
    let asked = |due, was_stopped| DeletionRequested { due, was_stopped };

    assert_eq!(ask(store, TODAY).await, asked(DUE, false));
    assert_eq!(ask(store, TODAY + 9).await, asked(DUE, false));

    assert!(store.opened(&acme, "alice").await.unwrap());
    assert_eq!(ask(store, TODAY + 9).await, asked(DUE + 9, true));
    assert_eq!(ask(store, TODAY + 12).await, asked(DUE + 9, false));
    let pending = store.pending_deletions().await.unwrap();
    assert_eq!(pending[0].due, DUE + 9);
}

/// The notice is due from the stop until the app has shown it, and showing
/// it cannot remove a request that is waiting.
pub async fn opening_the_app_stops_a_request_until_the_notice_is_shown(store: &AccountStore) {
    let acme = acme(store, &["alice"]).await;
    assert!(!store.opened(&acme, "alice").await.unwrap(), "no request");
    assert!(!store.opened(&acme, "nobody").await.unwrap());

    ask(store, TODAY).await;
    store.notice_shown(&acme, "alice").await.unwrap();
    assert_eq!(store.pending_deletions().await.unwrap().len(), 1);

    // Repeated until the app has shown it, as the app repeats `opened`.
    assert!(store.opened(&acme, "alice").await.unwrap());
    assert!(store.opened(&acme, "alice").await.unwrap());
    assert!(store.pending_deletions().await.unwrap().is_empty());
    store.notice_shown(&acme, "alice").await.unwrap();
    assert!(!store.opened(&acme, "alice").await.unwrap());
}

/// A connection stops a request only for an app that has never said it was
/// opened, and a new phone starts that over.
pub async fn a_connection_counts_until_the_app_says_it_is_opened(store: &AccountStore) {
    let acme = acme(store, &["alice"]).await;
    let waiting = |says_opened| {
        vec![PendingDeletion {
            tenant: acme.clone(),
            username: "alice".into(),
            due: DUE,
            says_opened,
        }]
    };
    ask(store, TODAY).await;
    assert_eq!(store.pending_deletions().await.unwrap(), waiting(false));
    store.phone_connected(&acme, "alice").await.unwrap();
    assert!(store.pending_deletions().await.unwrap().is_empty());

    // It says so now, so only that counts.
    assert!(store.opened(&acme, "alice").await.unwrap());
    ask(store, TODAY).await;
    store.phone_connected(&acme, "alice").await.unwrap();
    assert_eq!(store.pending_deletions().await.unwrap(), waiting(true));

    store.phone_changed(&acme, "alice").await.unwrap();
    assert_eq!(store.pending_deletions().await.unwrap(), waiting(false));
    store.phone_connected(&acme, "alice").await.unwrap();
    assert!(store.pending_deletions().await.unwrap().is_empty());
}

/// After a restore every waiting request has its full wait again, and a
/// stopped one stays stopped.
pub async fn postponing_gives_every_waiting_request_its_full_wait(store: &AccountStore) {
    let acme = acme(store, &["alice", "bob", "carol"]).await;
    for user in ["alice", "bob", "carol"] {
        store
            .request_deletion("acme", user, PASSWORD, TODAY)
            .await
            .unwrap();
    }
    store.opened(&acme, "bob").await.unwrap();

    assert_eq!(store.postpone_all_deletions(DUE).await.unwrap(), 2);
    let pending = store.pending_deletions().await.unwrap();
    let days: Vec<_> = pending.iter().map(|p| (&*p.username, p.due)).collect();
    assert_eq!(days, [("alice", DUE + 31), ("carol", DUE + 31)]);
    assert!(store.opened(&acme, "bob").await.unwrap());
}

/// Whatever was wrong, a web request is refused the same way, after the same
/// work, and is throttled the same way. The throttle is the one sign-in uses.
pub async fn a_refused_request_says_nothing_about_what_was_wrong(store: &AccountStore) {
    let acme = acme(store, &["alice", "bob"]).await;
    const WRONG: &str = "wrong horse";
    // The first use of the dummy hash also makes it, so make it now.
    let _ = store.sign_in(&acme, "nobody0", PASSWORD).await;

    let guesses = [
        ("acme", "alice"),
        ("acme", "nobody"),
        ("nowhere", "alice"),
        // An email is an organisation's sign-in name, not its name here.
        ("admin@acme.example", "alice"),
        // PostgreSQL refuses this character in a query.
        ("acme", "alice\0"),
        ("acme\0", "alice"),
        ("nowhere", "alice\0"),
    ];
    let mut fastest = Vec::new();
    for (org, name) in guesses {
        let mut best = Duration::MAX;
        for _ in 0..5 {
            let started = Instant::now();
            let answer = store.request_deletion(org, name, WRONG, TODAY).await;
            best = best.min(started.elapsed());
            assert!(is_refused(answer), "{org}/{name}");
        }
        let sixth = store.request_deletion(org, name, PASSWORD, TODAY).await;
        assert!(is_throttled(sixth), "{org}/{name}");
        fastest.push(best);
    }
    // A password check is nearly all of it. A path that skipped it would be
    // many times faster, so this is no fine measurement (see `timing.rs`).
    let slowest = *fastest.iter().max().unwrap();
    assert!(
        fastest.iter().all(|&t| t * 4 > slowest),
        "one refusal skips the password check: {fastest:?}"
    );

    assert!(is_throttled(store.sign_in(&acme, "alice", PASSWORD).await));
    assert!(store.pending_deletions().await.unwrap().is_empty());
    // One name's guesses do not lock another out.
    store
        .request_deletion(" Acme", "Bob", PASSWORD, TODAY)
        .await
        .unwrap();
}

/// Hashes found later go to a name that is already retired, and to no other.
pub async fn hashes_are_added_only_to_a_retired_name(store: &AccountStore) {
    let acme = acme(store, &["alice", "bob"]).await;
    let handle = "acme/alice";
    let add = |handle| store.add_retired_devices(handle, &[COMPUTER, PHONE]);

    assert!(!add(handle).await.unwrap(), "not deleted yet");
    assert!(store.retired().await.unwrap().is_empty());

    store.delete_user(&acme, "alice", &[PHONE]).await.unwrap();
    for other in ["acme/bob", "nowhere/alice", "alice", "acme/alice\0"] {
        assert!(!add(other).await.unwrap(), "{other:?}");
    }
    for _ in 0..2 {
        assert!(add(handle).await.unwrap());
        assert_eq!(
            store.retired().await.unwrap(),
            [(handle.to_string(), vec![PHONE, COMPUTER])]
        );
    }
}

/// Asking where a request stands says it, and is not an opening.
pub async fn asking_where_a_request_stands_changes_nothing(store: &AccountStore) {
    let acme = acme(store, &["alice"]).await;
    let is = async |state| {
        for _ in 0..2 {
            assert_eq!(store.deletion_state(&acme, "alice").await.unwrap(), state);
        }
    };
    is(DeletionState::None).await;
    ask(store, TODAY).await;
    is(DeletionState::Waiting { due: DUE }).await;
    assert!(!store.pending_deletions().await.unwrap()[0].says_opened);

    store.opened(&acme, "alice").await.unwrap();
    is(DeletionState::Stopped).await;
    store.notice_shown(&acme, "alice").await.unwrap();
    is(DeletionState::None).await;
}

pub async fn a_tenant_is_found_by_its_username(store: &AccountStore) {
    let acme = acme(store, &[]).await;
    for (name, found) in [
        ("acme", Some(&acme)),
        (" ACME", Some(&acme)),
        ("acm", None),
        ("acme\0", None),
    ] {
        let tenant = store.tenant_by_username(name).await.unwrap();
        assert_eq!(tenant.as_ref(), found, "{name}");
    }
}
