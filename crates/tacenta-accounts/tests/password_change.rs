//! Changing a password (decision 0169), through the real in-memory store:
//! the current password is needed and is checked under the sign-in
//! throttle, the new one passes the signup check, and every session ends.

use tacenta_accounts::{Accounts, AuthError, PasswordChangeError, TenantId};

const OLD: &str = "correct-horse-battery";
const NEW: &str = "a-new-and-longer-one";

fn setup() -> (Accounts, TenantId) {
    let mut accounts = Accounts::new();
    let (tenant, _key) = accounts
        .sign_up_tenant("acme", "admin@acme.example", OLD)
        .expect("tenant signup");
    accounts
        .sign_up_user(&tenant.id, "alice", OLD)
        .expect("user signup");
    accounts
        .sign_up_user(&tenant.id, "bob", OLD)
        .expect("user signup");
    (accounts, tenant.id)
}

#[test]
fn the_new_password_signs_in_the_old_one_does_not_and_sessions_end() {
    let (mut accounts, tenant) = setup();
    let (_, alices) = accounts.sign_in_at(0, &tenant, "alice", OLD).unwrap();
    let (_, bobs) = accounts.sign_in_at(0, &tenant, "bob", OLD).unwrap();

    accounts
        .change_password_at(1, &tenant, "Alice", OLD, NEW)
        .expect("the change");

    assert_eq!(
        accounts.sign_in_at(2, &tenant, "alice", OLD).err(),
        Some(AuthError::InvalidCredentials)
    );
    assert!(accounts.sign_in_at(2, &tenant, "alice", NEW).is_ok());
    assert!(
        accounts.validate_session_at(2, alices.as_str()).is_none(),
        "alice's earlier session ended"
    );
    assert!(
        accounts.validate_session_at(2, bobs.as_str()).is_some(),
        "bob's did not"
    );
    assert!(accounts.sign_in_at(2, &tenant, "bob", OLD).is_ok());
}

#[test]
fn a_wrong_current_password_or_a_weak_new_one_changes_nothing() {
    let (mut accounts, tenant) = setup();
    let (_, session) = accounts.sign_in_at(0, &tenant, "alice", OLD).unwrap();
    assert_eq!(
        accounts
            .change_password_at(1, &tenant, "alice", "not-the-password", NEW)
            .err(),
        Some(PasswordChangeError::Auth(AuthError::InvalidCredentials))
    );
    assert_eq!(
        accounts
            .change_password_at(1, &tenant, "alice", OLD, "short")
            .err(),
        Some(PasswordChangeError::WeakPassword)
    );
    assert_eq!(
        accounts
            .change_password_at(1, &tenant, "nobody", OLD, NEW)
            .err(),
        Some(PasswordChangeError::Auth(AuthError::InvalidCredentials))
    );
    assert!(accounts.sign_in_at(2, &tenant, "alice", OLD).is_ok());
    assert!(accounts.validate_session_at(2, session.as_str()).is_some());
}

#[test]
fn guessing_through_a_change_is_throttled_with_sign_in() {
    let (mut accounts, tenant) = setup();
    // Five wrong guesses through password change...
    for _ in 0..5 {
        assert_eq!(
            accounts
                .change_password_at(0, &tenant, "alice", "guess-guess", NEW)
                .err(),
            Some(PasswordChangeError::Auth(AuthError::InvalidCredentials))
        );
    }
    // ...block both a change and a sign-in, even with the right password.
    assert_eq!(
        accounts
            .change_password_at(0, &tenant, "alice", OLD, NEW)
            .err(),
        Some(PasswordChangeError::Auth(AuthError::RateLimited))
    );
    assert_eq!(
        accounts.sign_in_at(0, &tenant, "alice", OLD).err(),
        Some(AuthError::RateLimited)
    );
    // And the other way: guesses through sign-in block a change.
    for _ in 0..5 {
        let _ = accounts.sign_in_at(0, &tenant, "bob", "guess-guess");
    }
    assert_eq!(
        accounts
            .change_password_at(0, &tenant, "bob", OLD, NEW)
            .err(),
        Some(PasswordChangeError::Auth(AuthError::RateLimited))
    );
    // Past the window, the change goes through.
    assert!(
        accounts
            .change_password_at(120, &tenant, "alice", OLD, NEW)
            .is_ok()
    );
}
