//! The Postgres-backed store, exercised against a real database. Runs only
//! when `TACENTA_TEST_DATABASE_URL` is set (and the `postgres` feature is on);
//! it skips cleanly otherwise, so the default `cargo test` needs no database.
//!
//!   TACENTA_TEST_DATABASE_URL=postgres://user:pw@host/db \
//!     cargo test -p tacenta-accounts --features postgres --test pg
#![cfg(feature = "postgres")]
// The serialization guard (`db_serial`) is intentionally held across awaits:
// its whole job is to keep these shared-database tests from overlapping, and
// each runs on its own current-thread runtime, so there is no re-entrancy or
// deadlock for the lint to protect against.
#![allow(clippy::await_holding_lock)]

use tacenta_accounts::pg::{PgAccounts, PgError};
use tacenta_accounts::{AccountStore, AuthError, SignupError};

#[path = "common/deletion.rs"]
mod deletion;

/// Serialize the Postgres tests: they share one database and each starts by
/// truncating it, so they must not run concurrently. Held for the whole test.
fn db_serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Connect, migrate, and start from a clean slate — or `None` to skip.
async fn store() -> Option<PgAccounts> {
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").ok()?;
    let store = PgAccounts::connect(&url)
        .await
        .expect("connect to test database");
    store.migrate().await.expect("run migrations");
    store.truncate().await.expect("clean slate");
    Some(store)
}

#[tokio::test]
async fn the_account_flow_works_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };

    // Tenant signup returns a tenant and an API key that resolves it.
    let (tenant, api_key) = store
        .sign_up_tenant("Acme", "Admin@Acme.example", "correct horse")
        .await
        .unwrap();
    assert_eq!(tenant.username, "acme", "normalized");
    assert!(tenant.id.as_str().starts_with("ten_"));
    assert_eq!(
        store.tenant_by_api_key(api_key.as_str()).await.unwrap(),
        Some(tenant.id.clone()),
    );

    // Tenant username/email uniqueness is a database constraint.
    assert!(matches!(
        store
            .sign_up_tenant("acme", "x@y.example", "correct horse")
            .await,
        Err(PgError::Signup(SignupError::UsernameTaken)),
    ));
    assert!(matches!(
        store
            .sign_up_tenant("other", "admin@acme.example", "correct horse")
            .await,
        Err(PgError::Signup(SignupError::EmailTaken)),
    ));

    // Tenant sign-in.
    assert_eq!(
        store
            .authenticate_tenant("acme", "correct horse")
            .await
            .unwrap(),
        tenant.id,
    );
    assert!(matches!(
        store.authenticate_tenant("acme", "wrong").await,
        Err(PgError::Auth(AuthError::InvalidCredentials)),
    ));

    // A user under the tenant; per-tenant username uniqueness is a constraint.
    store
        .sign_up_user(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    assert!(matches!(
        store.sign_up_user(&tenant.id, "Alice", "hunter2!!").await,
        Err(PgError::Signup(SignupError::UsernameTaken)),
    ));

    // Sign in issues a session that validates; the handle resolves.
    let (_, token) = store
        .sign_in(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    assert_eq!(
        store.validate_session(token.as_str()).await.unwrap(),
        Some((tenant.id.clone(), "alice".to_string())),
    );
    assert_eq!(store.validate_session("ses_nope").await.unwrap(), None);
    assert!(matches!(
        store.sign_in(&tenant.id, "alice", "wrong").await,
        Err(PgError::Auth(AuthError::InvalidCredentials)),
    ));
    assert_eq!(
        store.handle(&tenant.id, "alice").await.unwrap().as_deref(),
        Some("acme/alice"),
    );

    // Tenant isolation: the same username lives in another tenant.
    let (t2, _) = store
        .sign_up_tenant("beta", "admin@beta.example", "correct horse")
        .await
        .unwrap();
    assert!(
        store
            .sign_up_user(&t2.id, "alice", "hunter2!!")
            .await
            .is_ok()
    );

    // `tenant` fetch, and `authenticate_user` directly (by username).
    assert_eq!(store.tenant(&tenant.id).await.unwrap().unwrap(), tenant);
    assert!(
        store
            .authenticate_user(&tenant.id, "alice", "hunter2!!")
            .await
            .is_ok()
    );

    // Input validation on tenant signup (beyond the username case above).
    assert!(matches!(
        store
            .sign_up_tenant("gamma", "not-an-email", "correct horse")
            .await,
        Err(PgError::Signup(SignupError::InvalidEmail)),
    ));
    assert!(matches!(
        store
            .sign_up_tenant("gamma", "gamma@x.example", "short")
            .await,
        Err(PgError::Signup(SignupError::WeakPassword)),
    ));
    assert!(matches!(
        store.sign_up_user(&tenant.id, "ab", "hunter2!!").await,
        Err(PgError::Signup(SignupError::InvalidUsername)),
    ));

    // The "not found" and "unknown tenant" branches.
    let ghost = tacenta_accounts::TenantId::from_string("ten_does_not_exist");
    assert_eq!(store.tenant(&ghost).await.unwrap(), None);
    assert_eq!(store.tenant_by_api_key("tct_nope").await.unwrap(), None);
    assert_eq!(store.handle(&ghost, "alice").await.unwrap(), None);
    assert!(matches!(
        store.authenticate_tenant("nobody", "correct horse").await,
        Err(PgError::Auth(AuthError::InvalidCredentials)),
    ));
    assert!(matches!(
        store.sign_up_user(&ghost, "carol", "hunter2!!").await,
        Err(PgError::Signup(SignupError::UnknownTenant)),
    ));
    assert!(matches!(
        store.authenticate_user(&ghost, "carol", "hunter2!!").await,
        Err(PgError::Auth(AuthError::UnknownTenant)),
    ));
}

#[tokio::test]
async fn sessions_expire_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();

    let (tenant, _key) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    store
        .sign_up_user(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    let (_, token) = store
        .sign_in(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();

    // A fresh session validates.
    assert!(
        store
            .validate_session(token.as_str())
            .await
            .unwrap()
            .is_some()
    );

    // Backdate the (only) session's expiry directly, then it no longer
    // validates — exactly as an unknown token does. (The database clock cannot
    // be fast-forwarded, so the row is moved into the past instead.)
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("update sessions set expires_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store.validate_session(token.as_str()).await.unwrap(),
        None,
        "an expired session must not validate"
    );
}

#[tokio::test]
async fn sessions_can_be_revoked_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };

    let (tenant, _key) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    for name in ["alice", "bob"] {
        store
            .sign_up_user(&tenant.id, name, "hunter2!!")
            .await
            .unwrap();
    }
    // Alice on two devices, Bob on one.
    let (_, a1) = store
        .sign_in(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    let (_, a2) = store
        .sign_in(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    let (_, b1) = store.sign_in(&tenant.id, "bob", "hunter2!!").await.unwrap();

    // Revoke one of Alice's sessions: it stops validating, her other stays.
    assert!(store.revoke_session(a1.as_str()).await.unwrap());
    assert!(store.validate_session(a1.as_str()).await.unwrap().is_none());
    assert!(store.validate_session(a2.as_str()).await.unwrap().is_some());
    // Revoking it again removes nothing.
    assert!(!store.revoke_session(a1.as_str()).await.unwrap());

    // Sign Alice out everywhere: her remaining session goes, Bob's is intact.
    assert_eq!(
        store
            .revoke_user_sessions(&tenant.id, "alice")
            .await
            .unwrap(),
        1
    );
    assert!(store.validate_session(a2.as_str()).await.unwrap().is_none());
    assert!(store.validate_session(b1.as_str()).await.unwrap().is_some());
}

#[tokio::test]
async fn sweep_removes_expired_sessions_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();

    let (tenant, _key) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    store
        .sign_up_user(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    store
        .sign_up_user(&tenant.id, "bob", "hunter2!!")
        .await
        .unwrap();
    let (_, live) = store
        .sign_in(&tenant.id, "alice", "hunter2!!")
        .await
        .unwrap();
    let (_, doomed) = store.sign_in(&tenant.id, "bob", "hunter2!!").await.unwrap();

    // Backdate only bob's session, then sweep: exactly it is removed, alice's
    // stays, and the row is actually gone (a re-sweep removes nothing).
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let doomed_hash = {
        use sha2::{Digest, Sha256};
        let d: [u8; 32] = Sha256::digest(doomed.as_str().as_bytes()).into();
        d
    };
    sqlx::query("update sessions set expires_at = now() - interval '1 hour' where token_hash = $1")
        .bind(&doomed_hash[..])
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(store.sweep_expired_sessions().await.unwrap(), 1);
    assert!(
        store
            .validate_session(live.as_str())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .validate_session(doomed.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.sweep_expired_sessions().await.unwrap(), 0);
}

/// Sign-in on Postgres is throttled as on the in-memory store (decision
/// 0042): five failures in the window block the identifier before the
/// password is checked, an unknown account counts like a wrong password, the
/// block ends with the window, and one identifier's failures leave another's
/// alone.
#[tokio::test]
async fn sign_in_is_rate_limited_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let (tenant, _) = store
        .sign_up_tenant("Acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    let t = tenant.id;
    store
        .sign_up_user(&t, "alice", "alice correct horse")
        .await
        .unwrap();
    store
        .sign_up_user(&t, "bob", "bob correct horse")
        .await
        .unwrap();
    let now = 1_000_000;
    for _ in 0..5 {
        assert!(matches!(
            store.sign_in_at(now, &t, "alice", "wrong").await,
            Err(PgError::Auth(AuthError::InvalidCredentials))
        ));
    }
    // Blocked, even with the right password.
    assert!(matches!(
        store
            .sign_in_at(now, &t, "alice", "alice correct horse")
            .await,
        Err(PgError::Auth(AuthError::RateLimited))
    ));
    // Another user is untouched.
    assert!(
        store
            .sign_in_at(now, &t, "bob", "bob correct horse")
            .await
            .is_ok()
    );
    // An unknown account is throttled the same way.
    for _ in 0..5 {
        let _ = store.sign_in_at(now, &t, "nobody", "guess").await;
    }
    assert!(matches!(
        store.sign_in_at(now, &t, "nobody", "guess").await,
        Err(PgError::Auth(AuthError::RateLimited))
    ));
    // Past the window, the right password works again.
    assert!(
        store
            .sign_in_at(now + 120, &t, "alice", "alice correct horse")
            .await
            .is_ok()
    );
}

/// The hourly cap on a tenant's new users (decision 0168), counted from the
/// `users` table: ten signups at once under a cap of three create exactly
/// three, another tenant is not held back, and a user created more than an
/// hour ago no longer counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_user_signup_cap_holds_under_concurrent_signups_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    store.set_user_signups_per_hour(3);
    let store = std::sync::Arc::new(store);
    let (acme, _) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    let (globex, _) = store
        .sign_up_tenant("globex", "admin@globex.example", "correct horse")
        .await
        .unwrap();

    let tasks: Vec<_> = (0..10)
        .map(|i| {
            let store = store.clone();
            let tenant = acme.id.clone();
            tokio::spawn(async move {
                store
                    .sign_up_user(&tenant, &format!("user{i}"), "correct horse")
                    .await
            })
        })
        .collect();
    let mut created = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => created += 1,
            Err(PgError::Signup(SignupError::RateLimited)) => {}
            Err(other) => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!(created, 3, "exactly the cap, even all at once");
    // Past the cap a taken name is refused as rate limited, as the
    // in-memory store refuses it.
    assert!(matches!(
        store.sign_up_user(&acme.id, "user0", "correct horse").await,
        Err(PgError::Signup(SignupError::RateLimited))
    ));

    store
        .sign_up_user(&globex.id, "alice", "correct horse")
        .await
        .expect("another tenant has its own cap");

    // Move acme's sign-ups back past the hour: they no longer count. (The
    // cap counts `user_signups`, which keeps the exact time for an hour;
    // users are kept to the hour, decision 0172.)
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("update user_signups set at = now() - interval '61 minutes' where tenant_id = $1")
        .bind(acme.id.as_str())
        .execute(&pool)
        .await
        .unwrap();
    store
        .sign_up_user(&acme.id, "late", "correct horse")
        .await
        .expect("the earlier signups aged out");
}

/// Changing a password on PostgreSQL (decision 0169): the old one stops
/// working, the user's sessions are deleted, a wrong current one or a weak
/// new one changes nothing, and guesses are throttled with sign-in.
#[tokio::test]
async fn a_password_change_works_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let (acme, _) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    let t = acme.id;
    for name in ["alice", "bob"] {
        store.sign_up_user(&t, name, "correct horse").await.unwrap();
    }
    let (_, alices) = store.sign_in(&t, "alice", "correct horse").await.unwrap();
    let (_, bobs) = store.sign_in(&t, "bob", "correct horse").await.unwrap();

    assert!(matches!(
        store
            .change_password(&t, "alice", "wrong horse", "a new and longer one")
            .await,
        Err(PgError::Auth(AuthError::InvalidCredentials))
    ));
    assert!(matches!(
        store
            .change_password(&t, "alice", "correct horse", "short")
            .await,
        Err(PgError::Signup(SignupError::WeakPassword))
    ));
    assert!(
        store
            .validate_session(alices.as_str())
            .await
            .unwrap()
            .is_some()
    );

    store
        .change_password(&t, "alice", "correct horse", "a new and longer one")
        .await
        .expect("the change");
    assert!(matches!(
        store.sign_in(&t, "alice", "correct horse").await,
        Err(PgError::Auth(AuthError::InvalidCredentials))
    ));
    assert!(
        store
            .sign_in(&t, "alice", "a new and longer one")
            .await
            .is_ok()
    );
    assert!(
        store
            .validate_session(alices.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .validate_session(bobs.as_str())
            .await
            .unwrap()
            .is_some()
    );

    let now = 1_000;
    for _ in 0..5 {
        let _ = store
            .change_password_at(now, &t, "bob", "guess guess", "a new and longer one")
            .await;
    }
    assert!(matches!(
        store.sign_in_at(now, &t, "bob", "correct horse").await,
        Err(PgError::Auth(AuthError::RateLimited))
    ));
}

/// The two halves of the phone setting a password (decision 0162, increment
/// 15). The check says yes only to the right password, starts no session, and
/// is throttled with sign-in. The reset, for a caller that has checked the
/// phone's keys, changes one user's password and ends that user's sessions; a
/// weak password or an unknown name changes nothing.
#[tokio::test]
async fn the_phone_sets_the_password_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let mut tenants = Vec::new();
    for name in ["acme", "other"] {
        let (tenant, _) = store
            .sign_up_tenant(name, &format!("admin@{name}.example"), "correct horse")
            .await
            .unwrap();
        for user in ["alice", "bob"] {
            store
                .sign_up_user(&tenant.id, user, "correct horse")
                .await
                .unwrap();
        }
        tenants.push(tenant.id);
    }
    let (t, other) = (&tenants[0], &tenants[1]);
    let session = async |tenant, user, password| {
        store
            .sign_in(tenant, user, password)
            .await
            .map(|(_, token)| token)
    };
    let live = async |token: &tacenta_accounts::SessionToken| {
        let found = store.validate_session(token.as_str()).await.unwrap();
        found.is_some()
    };
    let refused =
        |r: Result<(), PgError>| matches!(r, Err(PgError::Auth(AuthError::InvalidCredentials)));

    store
        .check_password(t, "alice", "correct horse")
        .await
        .unwrap();
    assert!(refused(
        store.check_password(t, "alice", "wrong horse").await
    ));
    assert!(refused(
        store.check_password(t, "nobody", "correct horse").await
    ));

    let alices = session(t, "alice", "correct horse").await.unwrap();
    let bobs = session(t, "bob", "correct horse").await.unwrap();
    let elsewhere = session(other, "alice", "correct horse").await.unwrap();
    assert!(matches!(
        store.reset_password(t, "alice", "short").await,
        Err(PgError::Signup(SignupError::WeakPassword))
    ));
    assert!(refused(
        store
            .reset_password(t, "nobody", "a new and longer one")
            .await
    ));
    assert!(live(&alices).await, "a refusal ends nothing");

    store
        .reset_password(t, "Alice", "a new and longer one")
        .await
        .expect("the reset");
    assert!(!live(&alices).await, "her sessions end");
    assert!(
        live(&bobs).await && live(&elsewhere).await,
        "no one else's do"
    );
    assert!(session(t, "alice", "correct horse").await.is_err());
    assert!(session(t, "alice", "a new and longer one").await.is_ok());
    assert!(session(t, "bob", "correct horse").await.is_ok());
    assert!(session(other, "alice", "correct horse").await.is_ok());

    // Guesses at the check count against sign-in.
    for _ in 0..5 {
        let _ = store.check_password(t, "bob", "guess guess").await;
    }
    assert!(matches!(
        session(t, "bob", "correct horse").await,
        Err(PgError::Auth(AuthError::RateLimited))
    ));
}

/// A password change that lands while a sign-in or another change with the
/// old password is in flight wins (decision 0169): the sign-in checked the
/// old password before the change committed, and is still refused rather
/// than given a session the change never ended; a second change made with
/// the same old password is refused. The change is held open in a
/// transaction of the test's own while the two run, so the order is forced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_change_wins_over_a_sign_in_already_in_flight_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let (acme, _) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    let t = acme.id;
    store
        .sign_up_user(&t, "alice", "correct horse")
        .await
        .unwrap();
    let store = std::sync::Arc::new(store);

    // Another change, committed only after the sign-in and the second change
    // have read the old hash.
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let mut change = pool.begin().await.unwrap();
    sqlx::query(
        "update users set password_hash = 'changed elsewhere' \
         where tenant_id = $1 and username = 'alice'",
    )
    .bind(t.as_str())
    .execute(&mut *change)
    .await
    .unwrap();

    let sign_in = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move { store.sign_in(&t, "alice", "correct horse").await })
    };
    let second = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move {
            store
                .change_password(&t, "alice", "correct horse", "another good horse")
                .await
        })
    };
    // Both read the old hash at once (a row lock does not block a read), then
    // spend argon2's time checking the password against it.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    change.commit().await.unwrap();

    assert!(
        matches!(
            sign_in.await.unwrap(),
            Err(PgError::Auth(AuthError::InvalidCredentials))
        ),
        "a sign-in with the old password got a session after the change"
    );
    assert!(
        matches!(
            second.await.unwrap(),
            Err(PgError::Auth(AuthError::InvalidCredentials))
        ),
        "a second change with the old password replaced the first"
    );
    let sessions: i64 = sqlx::query_scalar("select count(*) from sessions where tenant_id = $1")
        .bind(t.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
}

/// Decision 0172: the account records keep no time finer than the hour. A
/// user's creation and a session's expiry are on the hour, a session keeps no
/// creation time, and the sign-up cap counts a true sliding hour, as the
/// in-memory store does, from rows that hold no name and go after the hour.
#[tokio::test]
async fn account_records_keep_times_to_the_hour_on_postgres() {
    let _serial = db_serial();
    let Some(store) = store().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (acme, _) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    let (globex, _) = store
        .sign_up_tenant("globex", "admin@globex.example", "correct horse")
        .await
        .unwrap();
    store
        .sign_up_user(&acme.id, "alice", "correct horse")
        .await
        .unwrap();
    store
        .sign_in(&acme.id, "alice", "correct horse")
        .await
        .unwrap();

    let user_secs: f64 =
        sqlx::query_scalar("select extract(epoch from created_at)::float8 from users")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(user_secs % 3600.0, 0.0, "a user is kept to the hour");
    let (expiry_secs, lead): (f64, f64) = sqlx::query_as(
        "select extract(epoch from expires_at)::float8, \
                extract(epoch from expires_at - now())::float8 from sessions",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(expiry_secs % 3600.0, 0.0, "a session expires on the hour");
    // At least a day from sign-in, less than an hour more (a minute's slack
    // for the time between the sign-in and this read).
    assert!(
        (86_400.0 - 60.0..=86_400.0 + 3600.0).contains(&lead),
        "a session lasts a day and less than an hour more: {lead}"
    );
    for (table, column) in [("sessions", "created_at"), ("user_signups", "username")] {
        let n: i64 = sqlx::query_scalar(
            "select count(*) from information_schema.columns \
             where table_name = $1 and column_name = $2",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "{table} keeps no {column}");
    }

    // A sign-up's time for the cap is exact, not rounded.
    let behind: f64 =
        sqlx::query_scalar("select abs(extract(epoch from now() - at))::float8 from user_signups")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(behind < 60.0, "the cap counts the exact time: {behind}s");
    let on_the_hour: bool =
        sqlx::query_scalar("select at = date_trunc('hour', at) from user_signups")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!on_the_hour, "the cap's time is not rounded to the hour");

    // The cap: a sign-up 59 minutes ago counts, one 61 minutes ago does not,
    // as in the in-memory store (tests/user_signup_cap.rs).
    store.set_user_signups_per_hour(1);
    let age = |minutes: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query("update user_signups set at = now() - make_interval(mins => $1)")
                .bind(minutes)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    age(59).await;
    assert!(matches!(
        store.sign_up_user(&acme.id, "bob", "correct horse").await,
        Err(PgError::Signup(SignupError::RateLimited))
    ));
    age(61).await;
    store
        .sign_up_user(&acme.id, "bob", "correct horse")
        .await
        .unwrap();
    // Bob's sign-up prunes the rows it aged out, in the background; let that
    // prune finish, so Carol's sign-up starts one of its own.
    let count = || async {
        sqlx::query_scalar::<_, i64>("select count(*) from user_signups")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    for _ in 0..100 {
        if count().await == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Rows past the hour go at the next sign-up, whatever the tenant.
    age(61).await;
    store
        .sign_up_user(&globex.id, "carol", "correct horse")
        .await
        .unwrap();
    // The prune runs in the background, so wait for it, up to ten seconds.
    let mut left = -1i64;
    for _ in 0..100 {
        left = count().await;
        if left == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(left, 1, "only the sign-up of the last hour is kept");
}

macro_rules! deletion_on_postgres {
    ($($scenario:ident,)*) => {
        /// Account deletion (decision 0177): the scenarios `tests/deletion.rs`
        /// runs on the in-memory store.
        mod deletion_on_postgres {
            use super::*;
            $(
                #[tokio::test]
                async fn $scenario() {
                    let _serial = db_serial();
                    let Some(store) = store().await else {
                        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
                        return;
                    };
                    deletion::$scenario(&AccountStore::postgres(store)).await;
                }
            )*
        }
    };
}

deletion_on_postgres! {
    a_deleted_user_is_gone_and_the_name_is_retired,
    only_a_due_request_that_nobody_stopped_deletes,
    asking_again_keeps_the_first_day_until_it_is_stopped,
    opening_the_app_stops_a_request_until_the_notice_is_shown,
    a_connection_counts_until_the_app_says_it_is_opened,
    postponing_gives_every_waiting_request_its_full_wait,
    a_refused_request_says_nothing_about_what_was_wrong,
    a_tenant_is_found_by_its_username,
    hashes_are_added_only_to_a_retired_name,
    asking_where_a_request_stands_changes_nothing,
}

/// A store with `acme/alice`, shared so that calls on it can overlap, and a
/// pool of the test's own to hold locks with.
async fn acme_alice() -> Option<(
    std::sync::Arc<PgAccounts>,
    sqlx::PgPool,
    tacenta_accounts::TenantId,
)> {
    let store = store().await?;
    let (acme, _) = store
        .sign_up_tenant("acme", "admin@acme.example", "correct horse")
        .await
        .unwrap();
    store
        .sign_up_user(&acme.id, "alice", "correct horse")
        .await
        .unwrap();
    let url = std::env::var("TACENTA_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    Some((std::sync::Arc::new(store), pool, acme.id))
}

/// Wait until `n` of the database's sessions are waiting for a lock.
async fn wait_for_blocked(pool: &sqlx::PgPool, n: i64) {
    for _ in 0..200 {
        let blocked: i64 = sqlx::query_scalar(
            "select count(*) from pg_stat_activity \
             where datname = current_database() and wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{n} calls never waited for each other");
}

/// A sign-up at the moment a name is deleted loses (decision 0177). The
/// deletion is held after it removed the user and before it retired the
/// name; the sign-up then starts, and must not take the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_wins_over_a_sign_up_in_flight_on_postgres() {
    let _serial = db_serial();
    let Some((store, pool, t)) = acme_alice().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    // Lets the names be read, and holds back whoever writes one.
    let mut hold = pool.begin().await.unwrap();
    sqlx::query("lock table retired_names in share mode")
        .execute(&mut *hold)
        .await
        .unwrap();
    let deletion = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move { store.delete_user(&t, "alice", &[[1; 32]]).await })
    };
    wait_for_blocked(&pool, 1).await;
    let sign_up = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move { store.sign_up_user(&t, "alice", "another horse").await })
    };
    wait_for_blocked(&pool, 2).await;
    hold.commit().await.unwrap();

    assert!(deletion.await.unwrap().unwrap());
    assert!(
        matches!(
            sign_up.await.unwrap(),
            Err(PgError::Signup(SignupError::UsernameTaken))
        ),
        "a sign-up took the name of an account being deleted"
    );
    let users: i64 = sqlx::query_scalar("select count(*) from users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

/// Opening the app at the moment the request is carried out: whichever
/// reaches the request first wins, whole. Here it is the person, whose
/// `opened` is held after it stopped the request and before it is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_the_app_wins_over_a_due_deletion_in_flight_on_postgres() {
    let _serial = db_serial();
    let Some((store, pool, t)) = acme_alice().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    store
        .request_deletion("acme", "alice", "correct horse", 0)
        .await
        .unwrap();
    let mut hold = pool.begin().await.unwrap();
    sqlx::query("select 1 from users for update")
        .execute(&mut *hold)
        .await
        .unwrap();
    let opened = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move { store.opened(&t, "alice").await })
    };
    wait_for_blocked(&pool, 1).await;
    let deletion = {
        let (store, t) = (store.clone(), t.clone());
        tokio::spawn(async move { store.delete_user_if_due(&t, "alice", 31, &[]).await })
    };
    wait_for_blocked(&pool, 2).await;
    hold.commit().await.unwrap();

    assert!(opened.await.unwrap().unwrap(), "the notice is owed");
    assert!(
        !deletion.await.unwrap().unwrap(),
        "a stopped request deleted"
    );
    store
        .sign_in(&t, "alice", "correct horse")
        .await
        .expect("the account is still there");
}

/// Opening the app while the account is deleted or purged: each takes the web
/// request before the user, so one waits for the other and none is broken off
/// as a deadlock. The deletion is held on the user's session, which goes with
/// the user, while the app says it was opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_the_app_and_a_deletion_never_deadlock_on_postgres() {
    for purge in [false, true] {
        let _serial = db_serial();
        let Some((store, pool, t)) = acme_alice().await else {
            eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
            return;
        };
        store.sign_in(&t, "alice", "correct horse").await.unwrap();
        store
            .request_deletion("acme", "alice", "correct horse", 0)
            .await
            .unwrap();
        if purge {
            sqlx::query("insert into retired_names values ($1, 'alice')")
                .bind(t.as_str())
                .execute(&pool)
                .await
                .unwrap();
        }
        let mut hold = pool.begin().await.unwrap();
        sqlx::query("select 1 from sessions for update")
            .execute(&mut *hold)
            .await
            .unwrap();
        let deletion = {
            let (store, t) = (store.clone(), t.clone());
            tokio::spawn(async move {
                match purge {
                    false => store.delete_user(&t, "alice", &[]).await,
                    true => store.purge_retired().await.map(|users| users == 1),
                }
            })
        };
        wait_for_blocked(&pool, 1).await;
        let opened = {
            let (store, t) = (store.clone(), t.clone());
            tokio::spawn(async move { store.opened(&t, "alice").await })
        };
        wait_for_blocked(&pool, 2).await;
        hold.commit().await.unwrap();

        assert!(deletion.await.unwrap().unwrap(), "purge: {purge}");
        assert!(!opened.await.unwrap().unwrap(), "purge: {purge}");
    }
}

/// A web request made with a password that is changed, or for an account that
/// is deleted, while it is being checked leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_loses_to_a_password_change_or_a_deletion_in_flight_on_postgres() {
    for change in [
        "update users set password_hash = 'changed elsewhere'",
        "delete from users",
    ] {
        let _serial = db_serial();
        let Some((store, pool, _)) = acme_alice().await else {
            eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
            return;
        };
        let mut hold = pool.begin().await.unwrap();
        sqlx::query(change).execute(&mut *hold).await.unwrap();
        let request = tokio::spawn(async move {
            store
                .request_deletion("acme", "alice", "correct horse", 0)
                .await
        });
        // It has read the old password hash, and waits to use the user's row.
        wait_for_blocked(&pool, 1).await;
        hold.commit().await.unwrap();
        assert!(
            matches!(
                request.await.unwrap(),
                Err(PgError::Auth(AuthError::InvalidCredentials))
            ),
            "{change}"
        );
        let left: i64 = sqlx::query_scalar("select count(*) from deletion_requests")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0, "{change}");
    }
}

/// Restoring a backup brings a deleted user back; the purge removes them
/// again, with their session and request, and leaves everyone else. A
/// deletion of the restored user adds to the hashes already kept.
#[tokio::test]
async fn a_restored_user_under_a_retired_name_is_purged_on_postgres() {
    let _serial = db_serial();
    let Some((store, pool, t)) = acme_alice().await else {
        eprintln!("skipping: set TACENTA_TEST_DATABASE_URL to run the Postgres tests");
        return;
    };
    store
        .sign_up_user(&t, "bob", "correct horse")
        .await
        .unwrap();
    for user in ["alice", "bob"] {
        store.sign_in(&t, user, "correct horse").await.unwrap();
        store
            .request_deletion("acme", user, "correct horse", 0)
            .await
            .unwrap();
    }
    assert_eq!(store.purge_retired().await.unwrap(), 0);

    // The names come from the live database, the users from the backup.
    sqlx::query("insert into retired_names values ($1, 'alice', array[$2])")
        .bind(t.as_str())
        .bind(&[1u8; 32][..])
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(store.purge_retired().await.unwrap(), 1);
    for table in ["users", "sessions", "deletion_requests"] {
        let left: Vec<String> = sqlx::query_scalar(&format!("select username from {table}"))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(left, ["bob"], "{table}");
    }

    sqlx::query("insert into users values ($1, 'alice', 'hash')")
        .bind(t.as_str())
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.delete_user(&t, "alice", &[[2; 32]]).await.unwrap());
    assert_eq!(
        store.retired().await.unwrap(),
        [("acme/alice".to_string(), vec![[1; 32], [2; 32]])]
    );
}
