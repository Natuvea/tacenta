//! A PostgreSQL-backed account store (decision records 0030, 0039).
//!
//! [`PgAccounts`] mirrors the in-memory [`Accounts`](crate::Accounts) surface —
//! sign up, authenticate, sign in, validate a session, resolve a handle or an
//! API key — but against a database, so the state is durable and the uniqueness
//! rules are enforced by database constraints rather than in-memory index maps.
//! It reuses the same crypto and validation as the in-memory store (argon2id
//! hashing, the coarse errors, the dummy-verify against timing, the prefixed
//! sortable ids), so the two behave identically where it matters.
//!
//! The queries are runtime `sqlx` (no compile-time database), so the crate
//! builds without a database; only the tests need one.

use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};

use crate::{ApiKey, ApiKeyInfo, AuthError, SessionToken, SignupError, Tenant, TenantId, User};

mod deletion;

/// What can go wrong against the database: an infrastructure error, or one of
/// the domain refusals the in-memory store also returns.
#[derive(Debug)]
pub enum PgError {
    /// A database or connection error.
    Database(sqlx::Error),
    /// A signup was refused (bad input, or a uniqueness collision the database
    /// reported).
    Signup(SignupError),
    /// Authentication failed.
    Auth(AuthError),
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PgError::Database(e) => write!(f, "database error: {e}"),
            PgError::Signup(e) => write!(f, "signup refused: {e:?}"),
            PgError::Auth(e) => write!(f, "authentication failed: {e:?}"),
        }
    }
}

impl std::error::Error for PgError {}

impl From<sqlx::Error> for PgError {
    fn from(e: sqlx::Error) -> PgError {
        PgError::Database(e)
    }
}

/// Map an insert error to a domain signup error when it is a named uniqueness
/// (or foreign-key) violation; otherwise keep it as a database error.
fn signup_error(error: sqlx::Error) -> PgError {
    if let sqlx::Error::Database(db) = &error {
        if db.is_unique_violation() {
            return match db.constraint() {
                Some("tenants_username_key" | "users_pkey") => {
                    PgError::Signup(SignupError::UsernameTaken)
                }
                // Only tenants have an email; users are unique by username.
                Some("tenants_email_key") => PgError::Signup(SignupError::EmailTaken),
                _ => PgError::Database(error),
            };
        }
        if db.is_foreign_key_violation() {
            return PgError::Signup(SignupError::UnknownTenant);
        }
    }
    PgError::Database(error)
}

/// A name or an id someone typed, as a query can take it. PostgreSQL text
/// cannot hold U+0000 and answers with an error, so such a value is looked up
/// as the empty one, which nothing here has: it is not found, for the same
/// work as any other unknown one.
fn bindable(typed: impl Into<String>) -> String {
    let typed = typed.into();
    if typed.contains('\0') {
        return String::new();
    }
    typed
}

/// Delete the sign-up times past the hour (decision 0172): the cap never
/// counts them, and they are not kept.
async fn prune_user_signups(pool: &PgPool) -> Result<u64, PgError> {
    let res = sqlx::query("delete from user_signups where at <= now() - interval '1 hour'")
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// A PostgreSQL-backed account store.
pub struct PgAccounts {
    pool: PgPool,
    /// The sign-in throttle, as the in-memory store keeps it (decision 0042).
    /// In this process's memory: it bounds guessing against one server, and
    /// a restart clears it, as it does the in-memory store's.
    limiter: std::sync::Mutex<crate::ratelimit::RateLimiter>,
    /// The cap on users one tenant may create in an hour (decision 0168).
    /// Counted from the `user_signups` table (decision 0172), so every
    /// process sharing the database sees the same count, and a restart does
    /// not reset it.
    user_signup_cap: std::sync::atomic::AtomicU32,
    /// Whether a background prune of `user_signups` is running, so a burst
    /// of sign-ups starts one at a time.
    pruning: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl PgAccounts {
    /// Connect a pool to `database_url`.
    pub async fn connect(database_url: &str) -> Result<PgAccounts, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await?;
        Ok(PgAccounts::from_pool(pool))
    }

    /// Wrap an existing pool.
    pub fn from_pool(pool: PgPool) -> PgAccounts {
        PgAccounts {
            pool,
            limiter: std::sync::Mutex::default(),
            user_signup_cap: std::sync::atomic::AtomicU32::new(crate::USER_SIGNUPS_PER_TENANT_HOUR),
            pruning: std::sync::Arc::default(),
        }
    }

    /// Apply the embedded migrations. Idempotent — safe to call on every start.
    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError> {
        sqlx::migrate!("./migrations").run(&self.pool).await
    }

    /// Remove all data. For tests and dev reset only.
    pub async fn truncate(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "truncate tenants, api_keys, users, sessions, user_signups, \
             retired_names, deletion_requests cascade",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Sign up a tenant. Username and email are unique across all tenants (the
    /// `tenants_username_key` / `tenants_email_key` constraints). Returns the
    /// tenant and its API key.
    pub async fn sign_up_tenant(
        &self,
        username: &str,
        email: &str,
        password: &str,
    ) -> Result<(Tenant, ApiKey), PgError> {
        let username = crate::normalize_username(username).map_err(PgError::Signup)?;
        let email = crate::normalize_email(email).map_err(PgError::Signup)?;
        crate::validate_password(password).map_err(PgError::Signup)?;

        let id = crate::id::prefixed("ten");
        let (api_key, api_key_hash) = crate::generate_api_key();
        let password_hash = crate::hash_password(password);

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "insert into tenants (id, username, email, password_hash) values ($1, $2, $3, $4)",
        )
        .bind(&id)
        .bind(&username)
        .bind(&email)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await
        .map_err(signup_error)?;
        sqlx::query("insert into api_keys (key_hash, tenant_id, key_prefix) values ($1, $2, $3)")
            .bind(&api_key_hash[..])
            .bind(&id)
            .bind(api_key.prefix())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok((
            Tenant {
                id: TenantId(id),
                username,
                email,
            },
            api_key,
        ))
    }

    /// Authenticate a tenant by username or email plus password.
    pub async fn authenticate_tenant(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<TenantId, PgError> {
        let key = crate::normalize(identifier);
        let row =
            sqlx::query("select id, password_hash from tenants where username = $1 or email = $1")
                .bind(&key)
                .fetch_optional(&self.pool)
                .await?;
        match row {
            Some(row) => {
                let id: String = row.get("id");
                let password_hash: String = row.get("password_hash");
                if crate::verify_password(password, &password_hash) {
                    Ok(TenantId(id))
                } else {
                    Err(PgError::Auth(AuthError::InvalidCredentials))
                }
            }
            None => {
                let _ = crate::verify_password(password, crate::dummy_hash());
                Err(PgError::Auth(AuthError::InvalidCredentials))
            }
        }
    }

    /// The tenant an API key belongs to, if any.
    pub async fn tenant_by_api_key(&self, api_key: &str) -> Result<Option<TenantId>, PgError> {
        let hash = crate::sha256(api_key.as_bytes());
        let id: Option<String> =
            sqlx::query_scalar("select tenant_id from api_keys where key_hash = $1")
                .bind(&hash[..])
                .fetch_optional(&self.pool)
                .await?;
        Ok(id.map(TenantId))
    }

    /// Mint an additional API key for a tenant, returned once (only its hash is
    /// stored). This is the rotation primitive (decision record 0048).
    pub async fn create_api_key(
        &self,
        tenant: &TenantId,
        label: Option<&str>,
    ) -> Result<ApiKey, PgError> {
        if !self.tenant_exists(tenant).await? {
            return Err(PgError::Auth(AuthError::UnknownTenant));
        }
        let (api_key, api_key_hash) = crate::generate_api_key();
        sqlx::query(
            "insert into api_keys (key_hash, tenant_id, key_prefix, label) \
             values ($1, $2, $3, $4)",
        )
        .bind(&api_key_hash[..])
        .bind(tenant.as_str())
        .bind(api_key.prefix())
        .bind(label)
        .execute(&self.pool)
        .await?;
        Ok(api_key)
    }

    /// The API keys a tenant holds — prefix, label, and creation time (unix
    /// seconds), never the secret — newest first. Keys created before the
    /// metadata migration have a null prefix, surfaced as an empty string.
    pub async fn list_api_keys(&self, tenant: &TenantId) -> Result<Vec<ApiKeyInfo>, PgError> {
        let rows = sqlx::query(
            "select key_prefix, label, extract(epoch from created_at)::bigint as created_at \
             from api_keys where tenant_id = $1 order by created_at desc, key_prefix",
        )
        .bind(tenant.as_str())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| ApiKeyInfo {
                prefix: row
                    .get::<Option<String>, _>("key_prefix")
                    .unwrap_or_default(),
                label: row.get("label"),
                created_at: row.get::<i64, _>("created_at").max(0) as u64,
            })
            .collect())
    }

    /// Revoke a tenant's API key by prefix, so it stops resolving at once.
    /// Returns whether a row was removed.
    pub async fn revoke_api_key(&self, tenant: &TenantId, prefix: &str) -> Result<bool, PgError> {
        let res = sqlx::query("delete from api_keys where tenant_id = $1 and key_prefix = $2")
            .bind(tenant.as_str())
            .bind(prefix)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Fetch a tenant by id.
    pub async fn tenant(&self, id: &TenantId) -> Result<Option<Tenant>, PgError> {
        let row = sqlx::query("select username, email from tenants where id = $1")
            .bind(id.as_str())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| Tenant {
            id: id.clone(),
            username: row.get("username"),
            email: row.get("email"),
        }))
    }

    /// Set the cap on users one tenant may create in an hour (decision 0168),
    /// in place of [`USER_SIGNUPS_PER_TENANT_HOUR`](crate::USER_SIGNUPS_PER_TENANT_HOUR).
    /// Zero refuses every user signup.
    pub fn set_user_signups_per_hour(&self, cap: u32) {
        self.user_signup_cap
            .store(cap, std::sync::atomic::Ordering::Relaxed);
    }

    /// Sign up a user within a tenant. Username and email are unique within the
    /// tenant (the `users_pkey` / `users_tenant_email_key` constraints). A
    /// tenant that created its hourly allowance of users is refused with
    /// [`SignupError::RateLimited`] (decision 0168).
    pub async fn sign_up_user(
        &self,
        tenant: &TenantId,
        username: &str,
        password: &str,
    ) -> Result<User, PgError> {
        if !self.tenant_exists(tenant).await? {
            return Err(PgError::Signup(SignupError::UnknownTenant));
        }
        let username = crate::normalize_username(username).map_err(PgError::Signup)?;
        crate::validate_password(password).map_err(PgError::Signup)?;

        let cap = self
            .user_signup_cap
            .load(std::sync::atomic::Ordering::Relaxed);
        // A first count without the lock refuses a tenant past its cap before
        // argon2 runs, so refused signups stay cheap. The hash is then made
        // with no lock or connection held: a burst of signups must not hold
        // the pool while each one hashes.
        if self.recent_user_signups(&self.pool, tenant).await? >= i64::from(cap) {
            return Err(PgError::Signup(SignupError::RateLimited));
        }
        let password_hash = crate::hash_password(password);
        // The count that decides, and the insert, run under a per-tenant lock
        // held to the end of the transaction, so concurrent signups cannot
        // all see room.
        let mut tx = self.pool.begin().await?;
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("tacenta user signups {}", tenant.as_str()))
            .execute(&mut *tx)
            .await?;
        if self.recent_user_signups(&mut *tx, tenant).await? >= i64::from(cap) {
            return Err(PgError::Signup(SignupError::RateLimited));
        }
        // The hour the user was made, not the second (decision 0172).
        sqlx::query(
            "insert into users (tenant_id, username, password_hash, created_at) \
             values ($1, $2, $3, to_timestamp(floor(extract(epoch from now()) / 3600) * 3600))",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await
        .map_err(signup_error)?;
        // A retired name is refused as a taken one (decision 0177). Looked up
        // after the insert: the insert waits for a deletion of the same name
        // that is still under way, and this then sees the name it retired.
        // Before the insert it would see nothing, and the name would be taken.
        if self.is_retired(&mut tx, tenant, &username).await? {
            return Err(PgError::Signup(SignupError::UsernameTaken));
        }
        // The exact time, for the cap (decision 0172).
        sqlx::query("insert into user_signups (tenant_id, at) values ($1, now())")
            .bind(tenant.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        // Rows past the hour, of any tenant, go now, in the background: no
        // sign-up waits on it, and one runs at a time. The count never reads
        // them, so a failed prune changes nothing for the cap; the sweep
        // prunes too. A failure is logged: exact times outliving the hour
        // break decision 0172's promise.
        use std::sync::atomic::Ordering::SeqCst;
        if !self.pruning.swap(true, SeqCst) {
            /// Clears the flag however the prune ends, a panic or a
            /// runtime dropping it at shutdown included.
            struct Done(std::sync::Arc<std::sync::atomic::AtomicBool>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.store(false, SeqCst);
                }
            }
            let (pool, done) = (self.pool.clone(), Done(self.pruning.clone()));
            tokio::spawn(async move {
                let _done = done;
                if let Err(e) = prune_user_signups(&pool).await {
                    eprintln!("tacenta-accounts: pruning sign-up times failed: {e}");
                }
            });
        }

        Ok(User {
            tenant: tenant.clone(),
            username,
        })
    }

    /// The users `tenant` created in the last hour (decision 0168), counted
    /// by the database's clock. Users are kept to the hour (decision 0172),
    /// so the count reads `user_signups`, which holds the exact time and the
    /// tenant (no name) for an hour only: the same sliding hour the
    /// in-memory store counts.
    async fn recent_user_signups<'e, E>(&self, db: E, tenant: &TenantId) -> Result<i64, PgError>
    where
        E: sqlx::PgExecutor<'e>,
    {
        Ok(sqlx::query_scalar(
            "select count(*) from user_signups \
             where tenant_id = $1 and at > now() - interval '1 hour'",
        )
        .bind(tenant.as_str())
        .fetch_one(db)
        .await?)
    }

    /// Authenticate a user within a tenant by username plus password.
    pub async fn authenticate_user(
        &self,
        tenant: &TenantId,
        username: &str,
        password: &str,
    ) -> Result<User, PgError> {
        Ok(self.verify_user(tenant, username, password).await?.0)
    }

    /// [`authenticate_user`](Self::authenticate_user), also giving the hash the
    /// password was checked against, so a later write can insist it is still
    /// the stored one (decision 0169: a password change between the check and
    /// the write wins).
    async fn verify_user(
        &self,
        tenant: &TenantId,
        username: &str,
        password: &str,
    ) -> Result<(User, String), PgError> {
        if !self.tenant_exists(tenant).await? {
            return Err(PgError::Auth(AuthError::UnknownTenant));
        }
        let username = bindable(crate::normalize(username));
        let row = sqlx::query(
            "select username, password_hash from users where tenant_id = $1 and username = $2",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => {
                let password_hash: String = row.get("password_hash");
                if crate::verify_password(password, &password_hash) {
                    let user = User {
                        tenant: tenant.clone(),
                        username: row.get("username"),
                    };
                    Ok((user, password_hash))
                } else {
                    Err(PgError::Auth(AuthError::InvalidCredentials))
                }
            }
            None => {
                let _ = crate::verify_password(password, crate::dummy_hash());
                Err(PgError::Auth(AuthError::InvalidCredentials))
            }
        }
    }

    /// Change a user's password (decision 0169), as
    /// [`Accounts::change_password`](crate::Accounts::change_password) does:
    /// the current password under the sign-in throttle, the new one under the
    /// signup check (refused as `Signup(WeakPassword)`), and every session the
    /// user holds ended.
    pub async fn change_password(
        &self,
        tenant: &TenantId,
        identifier: &str,
        current: &str,
        new: &str,
    ) -> Result<(), PgError> {
        self.change_password_at(crate::current_unix(), tenant, identifier, current, new)
            .await
    }

    /// [`change_password`](Self::change_password) with an explicit clock.
    pub async fn change_password_at(
        &self,
        now: u64,
        tenant: &TenantId,
        identifier: &str,
        current: &str,
        new: &str,
    ) -> Result<(), PgError> {
        crate::validate_password(new).map_err(|_| PgError::Signup(SignupError::WeakPassword))?;
        let limiter = || self.limiter.lock().expect("sign-in limiter poisoned");
        let key = limiter()
            .admit(tenant, identifier, now)
            .map_err(PgError::Auth)?;
        let (user, checked) = match self.verify_user(tenant, identifier, current).await {
            Ok(verified) => {
                limiter().settle(&key, true, now);
                verified
            }
            Err(e) => {
                if matches!(e, PgError::Auth(_)) {
                    limiter().settle(&key, false, now);
                }
                return Err(e);
            }
        };
        let password_hash = crate::hash_password(new);
        let mut tx = self.pool.begin().await?;
        // Only over the hash just checked: of two changes made with the same
        // current password, the second finds it gone and is refused.
        let changed = sqlx::query(
            "update users set password_hash = $3 \
             where tenant_id = $1 and username = $2 and password_hash = $4",
        )
        .bind(tenant.as_str())
        .bind(&user.username)
        .bind(&password_hash)
        .bind(&checked)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(PgError::Auth(AuthError::InvalidCredentials));
        }
        sqlx::query("delete from sessions where tenant_id = $1 and username = $2")
            .bind(tenant.as_str())
            .bind(&user.username)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Check a user's password under the sign-in throttle and change
    /// nothing, as
    /// [`Accounts::check_password_at`](crate::Accounts::check_password_at)
    /// does (increment 15).
    pub async fn check_password(
        &self,
        tenant: &TenantId,
        identifier: &str,
        password: &str,
    ) -> Result<(), PgError> {
        let now = crate::current_unix();
        let limiter = || self.limiter.lock().expect("sign-in limiter poisoned");
        let key = limiter()
            .admit(tenant, identifier, now)
            .map_err(PgError::Auth)?;
        match self.verify_user(tenant, identifier, password).await {
            Ok(_) => {
                limiter().settle(&key, true, now);
                Ok(())
            }
            Err(e) => {
                if matches!(e, PgError::Auth(_)) {
                    limiter().settle(&key, false, now);
                }
                Err(e)
            }
        }
    }

    /// Set a user's password without the current one, as
    /// [`Accounts::reset_password`](crate::Accounts::reset_password) does
    /// (increment 15): the new one under the signup check (refused as
    /// `Signup(WeakPassword)`), and every session the user holds ended, in
    /// one transaction.
    pub async fn reset_password(
        &self,
        tenant: &TenantId,
        username: &str,
        new: &str,
    ) -> Result<(), PgError> {
        crate::validate_password(new).map_err(|_| PgError::Signup(SignupError::WeakPassword))?;
        if !self.tenant_exists(tenant).await? {
            return Err(PgError::Auth(AuthError::UnknownTenant));
        }
        let username = crate::normalize(username);
        let password_hash = crate::hash_password(new);
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query(
            "update users set password_hash = $3 where tenant_id = $1 and username = $2",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(PgError::Auth(AuthError::InvalidCredentials));
        }
        sqlx::query("delete from sessions where tenant_id = $1 and username = $2")
            .bind(tenant.as_str())
            .bind(&username)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Authenticate a user and, on success, issue a session token.
    pub async fn sign_in(
        &self,
        tenant: &TenantId,
        identifier: &str,
        password: &str,
    ) -> Result<(User, SessionToken), PgError> {
        self.sign_in_at(crate::current_unix(), tenant, identifier, password)
            .await
    }

    /// [`sign_in`](PgAccounts::sign_in) at `now` (unix seconds) for the
    /// throttle, so its policy is testable. Throttled exactly as the
    /// in-memory store is: the same checks, before argon2 runs.
    pub async fn sign_in_at(
        &self,
        now: u64,
        tenant: &TenantId,
        identifier: &str,
        password: &str,
    ) -> Result<(User, SessionToken), PgError> {
        let limiter = || self.limiter.lock().expect("sign-in limiter poisoned");
        let key = limiter()
            .admit(tenant, identifier, now)
            .map_err(PgError::Auth)?;
        let (user, checked) = match self.verify_user(tenant, identifier, password).await {
            Ok(verified) => {
                limiter().settle(&key, true, now);
                verified
            }
            Err(PgError::Auth(e)) => {
                limiter().settle(&key, false, now);
                return Err(PgError::Auth(e));
            }
            // The database failed: not a guess, so not counted.
            Err(e) => return Err(e),
        };
        let token = crate::random_token("ses");
        let token_hash = crate::sha256(token.as_bytes());
        // The session is written only while the password just checked is
        // still the user's, under a share lock on their row (decision 0169). A
        // password change either waits for this to commit, and then ends the
        // session with the others, or commits first, and this sees the new
        // hash and is refused.
        let mut tx = self.pool.begin().await?;
        let current: Option<i32> = sqlx::query_scalar(
            "select 1 from users \
             where tenant_id = $1 and username = $2 and password_hash = $3 for share",
        )
        .bind(user.tenant.as_str())
        .bind(&user.username)
        .bind(&checked)
        .fetch_optional(&mut *tx)
        .await?;
        if current.is_none() {
            return Err(PgError::Auth(AuthError::InvalidCredentials));
        }
        // expires_at is set from the database clock plus the shared session TTL,
        // rounded up to the hour, so the durable store expires sessions as the
        // in-memory one does (decision records 0043 and 0172).
        sqlx::query(
            "insert into sessions (token_hash, tenant_id, username, expires_at) \
             values ($1, $2, $3, to_timestamp(ceil(extract(epoch from \
             now() + make_interval(secs => $4)) / 3600) * 3600))",
        )
        .bind(&token_hash[..])
        .bind(user.tenant.as_str())
        .bind(&user.username)
        .bind(crate::SESSION_TTL_SECS as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((user, SessionToken(token)))
    }

    /// The user a session token authorises — its tenant and username — or
    /// `None` if the token is unknown **or has expired**.
    pub async fn validate_session(
        &self,
        token: &str,
    ) -> Result<Option<(TenantId, String)>, PgError> {
        let hash = crate::sha256(token.as_bytes());
        let row = sqlx::query(
            "select tenant_id, username from sessions \
             where token_hash = $1 and expires_at > now()",
        )
        .bind(&hash[..])
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| (TenantId(row.get("tenant_id")), row.get("username"))))
    }

    /// Revoke a single session before its TTL (sign-out / stolen token,
    /// decision record 0044). Returns whether a row was removed.
    pub async fn revoke_session(&self, token: &str) -> Result<bool, PgError> {
        let hash = crate::sha256(token.as_bytes());
        let res = sqlx::query("delete from sessions where token_hash = $1")
            .bind(&hash[..])
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Revoke every session for a user (sign-out-everywhere / compromise
    /// response). Returns how many were removed.
    pub async fn revoke_user_sessions(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<u64, PgError> {
        let username = crate::normalize(username);
        let res = sqlx::query("delete from sessions where tenant_id = $1 and username = $2")
            .bind(tenant.as_str())
            .bind(&username)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Delete every session whose expiry has passed (the database clock decides).
    /// Memory hygiene — `validate_session` already refuses expired rows. Returns
    /// how many were removed.
    pub async fn sweep_expired_sessions(&self) -> Result<u64, PgError> {
        // Both run whatever the other did; the prune's error is returned
        // first, then the sessions'.
        let pruned = prune_user_signups(&self.pool).await;
        let res = sqlx::query("delete from sessions where expires_at <= now()")
            .execute(&self.pool)
            .await;
        pruned?;
        Ok(res?.rows_affected())
    }

    /// The directory handle for a `(tenant, username)`,
    /// `"<tenant-username>/<username>"`, or `None` if the tenant is unknown.
    pub async fn handle(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<String>, PgError> {
        let tenant_username: Option<String> =
            sqlx::query_scalar("select username from tenants where id = $1")
                .bind(tenant.as_str())
                .fetch_optional(&self.pool)
                .await?;
        Ok(tenant_username.map(|t| format!("{t}/{username}")))
    }

    async fn tenant_exists(&self, tenant: &TenantId) -> Result<bool, PgError> {
        let id: Option<String> = sqlx::query_scalar("select id from tenants where id = $1")
            .bind(bindable(tenant.as_str()))
            .fetch_optional(&self.pool)
            .await?;
        Ok(id.is_some())
    }
}
