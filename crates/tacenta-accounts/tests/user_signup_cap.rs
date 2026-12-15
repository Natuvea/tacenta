//! The hourly cap on a tenant's new users (decision 0168), through the real
//! in-memory store with an explicit clock. Each created user costs an argon2
//! hash, so the cap is set low.

use tacenta_accounts::{Accounts, SignupError, TenantId};

const PASSWORD: &str = "correct-horse-battery";
const HOUR: u64 = 60 * 60;

fn tenant(accounts: &mut Accounts, name: &str) -> TenantId {
    let (tenant, _key) = accounts
        .sign_up_tenant(name, &format!("admin@{name}.example"), PASSWORD)
        .expect("tenant signup");
    tenant.id
}

#[test]
fn a_tenant_past_its_hourly_cap_is_refused_until_the_hour_has_passed() {
    let mut accounts = Accounts::new();
    accounts.set_user_signups_per_hour(3);
    let acme = tenant(&mut accounts, "acme");

    for (at, name) in [(0, "alice"), (10, "bobby"), (20, "carol")] {
        accounts
            .sign_up_user_at(at, &acme, name, PASSWORD)
            .expect("under the cap");
    }
    assert_eq!(
        accounts.sign_up_user_at(30, &acme, "daisy", PASSWORD).err(),
        Some(SignupError::RateLimited)
    );
    // The first signup is still inside the hour one second before it ends.
    assert_eq!(
        accounts
            .sign_up_user_at(HOUR - 1, &acme, "daisy", PASSWORD)
            .err(),
        Some(SignupError::RateLimited)
    );
    // An hour after the first, one place is free, and only one.
    accounts
        .sign_up_user_at(HOUR, &acme, "daisy", PASSWORD)
        .expect("the first signup aged out");
    assert_eq!(
        accounts
            .sign_up_user_at(HOUR, &acme, "ethan", PASSWORD)
            .err(),
        Some(SignupError::RateLimited)
    );
    // The refused name was never created.
    assert!(
        accounts
            .authenticate_user(&acme, "ethan", PASSWORD)
            .is_err()
    );
}

/// Past the cap, a taken name is refused as rate limited, as the PostgreSQL
/// store refuses it: both stores answer the same request the same way.
#[test]
fn past_the_cap_a_taken_name_is_refused_as_rate_limited() {
    let mut accounts = Accounts::new();
    accounts.set_user_signups_per_hour(1);
    let acme = tenant(&mut accounts, "acme");
    accounts
        .sign_up_user_at(0, &acme, "alice", PASSWORD)
        .expect("under the cap");
    assert_eq!(
        accounts.sign_up_user_at(1, &acme, "alice", PASSWORD).err(),
        Some(SignupError::RateLimited)
    );
}

#[test]
fn refused_signups_do_not_use_up_the_cap() {
    let mut accounts = Accounts::new();
    accounts.set_user_signups_per_hour(2);
    let acme = tenant(&mut accounts, "acme");
    accounts
        .sign_up_user_at(0, &acme, "alice", PASSWORD)
        .expect("first");
    for _ in 0..5 {
        assert_eq!(
            accounts.sign_up_user_at(1, &acme, "alice", PASSWORD).err(),
            Some(SignupError::UsernameTaken)
        );
        assert_eq!(
            accounts.sign_up_user_at(1, &acme, "bob", "short").err(),
            Some(SignupError::WeakPassword)
        );
    }
    accounts
        .sign_up_user_at(2, &acme, "bob", PASSWORD)
        .expect("the refusals did not count");
}

#[test]
fn one_tenant_at_its_cap_does_not_hold_back_another() {
    let mut accounts = Accounts::new();
    accounts.set_user_signups_per_hour(1);
    let acme = tenant(&mut accounts, "acme");
    let globex = tenant(&mut accounts, "globex");
    accounts
        .sign_up_user_at(0, &acme, "alice", PASSWORD)
        .expect("acme's one");
    assert_eq!(
        accounts.sign_up_user_at(0, &acme, "bob", PASSWORD).err(),
        Some(SignupError::RateLimited)
    );
    accounts
        .sign_up_user_at(0, &globex, "bob", PASSWORD)
        .expect("globex has its own cap");
}

#[test]
fn a_cap_of_zero_refuses_every_user_signup_but_not_a_tenant() {
    let mut accounts = Accounts::new();
    accounts.set_user_signups_per_hour(0);
    let acme = tenant(&mut accounts, "acme");
    assert_eq!(
        accounts.sign_up_user_at(0, &acme, "alice", PASSWORD).err(),
        Some(SignupError::RateLimited)
    );
}

#[test]
fn the_default_cap_is_two_hundred_an_hour() {
    assert_eq!(tacenta_accounts::USER_SIGNUPS_PER_TENANT_HOUR, 200);
}
