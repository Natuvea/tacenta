//! A backend-agnostic account store: the in-memory store (snapshot-persisted)
//! or the Postgres store, behind one async surface, so the server can run on
//! either without the transport or the provisioner knowing which.
//!
//! The in-memory backend is synchronous under a lock; the async methods here
//! wrap it (they never hold the lock across an await). The Postgres backend is
//! naturally async. Errors unify to [`StoreError`].

use std::sync::Mutex;

use crate::{
    Accounts, ApiKey, ApiKeyInfo, AuthError, DeletionRequested, DeletionState, PasswordChangeError,
    PendingDeletion, SessionToken, SignupError, Tenant, TenantId, User,
};

/// What can go wrong at the store: a domain refusal (the same the in-memory
/// store returns) or a backend failure (only a database backend produces
/// these — the in-memory one cannot fail infrastructurally).
#[derive(Debug)]
pub enum StoreError {
    /// A signup was refused.
    Signup(SignupError),
    /// Authentication failed.
    Auth(AuthError),
    /// The backend (a database) failed.
    Backend(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Signup(e) => write!(f, "signup refused: {e:?}"),
            StoreError::Auth(e) => write!(f, "authentication failed: {e:?}"),
            StoreError::Backend(e) => write!(f, "store backend error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[cfg(feature = "postgres")]
impl From<crate::pg::PgError> for StoreError {
    fn from(e: crate::pg::PgError) -> StoreError {
        match e {
            crate::pg::PgError::Database(db) => StoreError::Backend(db.to_string()),
            crate::pg::PgError::Signup(s) => StoreError::Signup(s),
            crate::pg::PgError::Auth(a) => StoreError::Auth(a),
        }
    }
}

/// The account store the server runs on — either in memory or PostgreSQL.
pub enum AccountStore {
    /// The in-memory store, persisted by whole-state snapshot. Boxed so the
    /// (much larger) in-memory maps do not inflate the enum's size against the
    /// pool-sized Postgres variant.
    Memory(Box<Mutex<Accounts>>),
    /// The PostgreSQL store, durable in the database.
    #[cfg(feature = "postgres")]
    Postgres(crate::pg::PgAccounts),
}

impl AccountStore {
    /// An in-memory backend around `accounts`.
    pub fn memory(accounts: Accounts) -> AccountStore {
        AccountStore::Memory(Box::new(Mutex::new(accounts)))
    }

    /// A PostgreSQL backend.
    #[cfg(feature = "postgres")]
    pub fn postgres(store: crate::pg::PgAccounts) -> AccountStore {
        AccountStore::Postgres(store)
    }

    /// Sign up a tenant.
    pub async fn sign_up_tenant(
        &self,
        username: &str,
        email: &str,
        password: &str,
    ) -> Result<(Tenant, ApiKey), StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .sign_up_tenant(username, email, password)
                .map_err(StoreError::Signup),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .sign_up_tenant(username, email, password)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Set the cap on users one tenant may create in an hour (decision 0168).
    pub fn set_user_signups_per_hour(&self, cap: u32) {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .set_user_signups_per_hour(cap),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.set_user_signups_per_hour(cap),
        }
    }

    /// Sign up a user within a tenant.
    pub async fn sign_up_user(
        &self,
        tenant: &TenantId,
        username: &str,
        password: &str,
    ) -> Result<User, StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .sign_up_user(tenant, username, password)
                .map_err(StoreError::Signup),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .sign_up_user(tenant, username, password)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Authenticate a user and issue a session token.
    pub async fn sign_in(
        &self,
        tenant: &TenantId,
        identifier: &str,
        password: &str,
    ) -> Result<(User, SessionToken), StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .sign_in(tenant, identifier, password)
                .map_err(StoreError::Auth),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .sign_in(tenant, identifier, password)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Change a user's password (decision 0169). A wrong current password is
    /// `Auth`, as at sign-in; a weak new one is `Signup(WeakPassword)`.
    pub async fn change_password(
        &self,
        tenant: &TenantId,
        identifier: &str,
        current: &str,
        new: &str,
    ) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .change_password(tenant, identifier, current, new)
                .map_err(|e| match e {
                    PasswordChangeError::Auth(a) => StoreError::Auth(a),
                    PasswordChangeError::WeakPassword => {
                        StoreError::Signup(SignupError::WeakPassword)
                    }
                }),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .change_password(tenant, identifier, current, new)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Check a user's password under the sign-in throttle and change
    /// nothing (increment 15). A wrong one is `Auth`, as at sign-in.
    pub async fn check_password(
        &self,
        tenant: &TenantId,
        identifier: &str,
        password: &str,
    ) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .check_password_at(crate::current_unix(), tenant, identifier, password)
                .map_err(StoreError::Auth),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .check_password(tenant, identifier, password)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Set a user's password without the current one (decision 0162,
    /// increment 15): only for a caller that has checked the phone's account
    /// key and recovery key. A weak new one is `Signup(WeakPassword)`; an
    /// unknown user `Auth`.
    pub async fn reset_password(
        &self,
        tenant: &TenantId,
        username: &str,
        new: &str,
    ) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .reset_password(tenant, username, new)
                .map_err(|e| match e {
                    PasswordChangeError::Auth(a) => StoreError::Auth(a),
                    PasswordChangeError::WeakPassword => {
                        StoreError::Signup(SignupError::WeakPassword)
                    }
                }),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .reset_password(tenant, username, new)
                .await
                .map_err(StoreError::from),
        }
    }

    /// The tenant an API key belongs to, if any.
    pub async fn tenant_by_api_key(&self, api_key: &str) -> Result<Option<TenantId>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .tenant_by_api_key(api_key)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => {
                s.tenant_by_api_key(api_key).await.map_err(StoreError::from)
            }
        }
    }

    /// Authenticate a tenant by its username or email plus password — the gate
    /// in front of key management (decision record 0048).
    pub async fn authenticate_tenant(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<TenantId, StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .authenticate_tenant(identifier, password)
                .map_err(StoreError::Auth),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .authenticate_tenant(identifier, password)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Mint an additional API key for a tenant, returned once.
    pub async fn create_api_key(
        &self,
        tenant: &TenantId,
        label: Option<String>,
    ) -> Result<ApiKey, StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .create_api_key(tenant, label)
                .map_err(StoreError::Auth),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .create_api_key(tenant, label.as_deref())
                .await
                .map_err(StoreError::from),
        }
    }

    /// The API keys a tenant holds (prefix, label, creation time), never the
    /// secret.
    pub async fn list_api_keys(&self, tenant: &TenantId) -> Result<Vec<ApiKeyInfo>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .list_api_keys(tenant)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.list_api_keys(tenant).await.map_err(StoreError::from),
        }
    }

    /// Revoke a tenant's API key by prefix. Returns whether one was removed.
    pub async fn revoke_api_key(
        &self,
        tenant: &TenantId,
        prefix: &str,
    ) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .revoke_api_key(tenant, prefix)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .revoke_api_key(tenant, prefix)
                .await
                .map_err(StoreError::from),
        }
    }

    /// The user a session token authorises, if any.
    pub async fn validate_session(
        &self,
        token: &str,
    ) -> Result<Option<(TenantId, String)>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .validate_session(token)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.validate_session(token).await.map_err(StoreError::from),
        }
    }

    /// Revoke a single session before its TTL. Returns whether one was removed.
    pub async fn revoke_session(&self, token: &str) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .revoke_session(token)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.revoke_session(token).await.map_err(StoreError::from),
        }
    }

    /// Revoke every session for a user. Returns how many were removed.
    pub async fn revoke_user_sessions(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<usize, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .revoke_user_sessions(tenant, username)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .revoke_user_sessions(tenant, username)
                .await
                .map(|n| n as usize)
                .map_err(StoreError::from),
        }
    }

    /// Drop expired sessions (memory hygiene). Returns how many were removed.
    pub async fn sweep_expired_sessions(&self) -> Result<usize, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .sweep_expired_sessions()),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .sweep_expired_sessions()
                .await
                .map(|n| n as usize)
                .map_err(StoreError::from),
        }
    }

    /// The directory handle for a `(tenant, username)`, if the tenant exists.
    pub async fn handle(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<String>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .handle(tenant, username)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.handle(tenant, username).await.map_err(StoreError::from),
        }
    }

    /// The tenant with this username, if any.
    pub async fn tenant_by_username(
        &self,
        tenant_username: &str,
    ) -> Result<Option<TenantId>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .tenant_by_username(tenant_username)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .tenant_by_username(tenant_username)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Delete a user, their sessions and any web request, and retire the name
    /// with the hashes of its devices' public keys, all or nothing (decision
    /// 0177). Returns whether there was a user; if not, nothing is retired.
    pub async fn delete_user(
        &self,
        tenant: &TenantId,
        username: &str,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m.lock().expect("accounts mutex poisoned").delete_user(
                tenant,
                username,
                device_key_hashes,
            )),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .delete_user(tenant, username, device_key_hashes)
                .await
                .map_err(StoreError::from),
        }
    }

    /// [`delete_user`](Self::delete_user), only if the user's web request is
    /// due by `today` (days since the Unix epoch) and not stopped. Returns
    /// whether it deleted.
    pub async fn delete_user_if_due(
        &self,
        tenant: &TenantId,
        username: &str,
        today: u64,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .delete_user_if_due(tenant, username, today, device_key_hashes)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .delete_user_if_due(tenant, username, today, device_key_hashes)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Every retired name, as its handle and the hashes of its devices'
    /// public keys, by handle.
    pub async fn retired(&self) -> Result<Vec<(String, Vec<[u8; 32]>)>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m.lock().expect("accounts mutex poisoned").retired()),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.retired().await.map_err(StoreError::from),
        }
    }

    /// Whether `handle` is retired and a device with this key hash was one of
    /// its devices.
    pub async fn retired_device(
        &self,
        handle: &str,
        device_key_hash: &[u8; 32],
    ) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .retired_device(handle, device_key_hash)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .retired_device(handle, device_key_hash)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Add the key hashes of devices found after the deletion to a name that
    /// is already retired. Returns whether it was; if not, nothing changes.
    pub async fn add_retired_devices(
        &self,
        handle: &str,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .add_retired_devices(handle, device_key_hashes)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .add_retired_devices(handle, device_key_hashes)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Remove every user, session and web request under a retired name:
    /// restoring a backup brings them back. Returns how many users were
    /// removed.
    pub async fn purge_retired(&self) -> Result<usize, StoreError> {
        match self {
            AccountStore::Memory(m) => {
                Ok(m.lock().expect("accounts mutex poisoned").purge_retired())
            }
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .purge_retired()
                .await
                .map(|n| n as usize)
                .map_err(StoreError::from),
        }
    }

    /// Ask on the web page for an account to be deleted (decision 0177),
    /// `today` in days since the Unix epoch. The password is checked under the
    /// sign-in throttle. An unknown organisation, an unknown name and a wrong
    /// password are all `Auth(InvalidCredentials)`, for the same work.
    pub async fn request_deletion(
        &self,
        tenant_username: &str,
        username: &str,
        password: &str,
        today: u64,
    ) -> Result<DeletionRequested, StoreError> {
        match self {
            AccountStore::Memory(m) => m
                .lock()
                .expect("accounts mutex poisoned")
                .request_deletion_at(
                    crate::current_unix(),
                    tenant_username,
                    username,
                    password,
                    today,
                )
                .map_err(StoreError::Auth),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .request_deletion(tenant_username, username, password, today)
                .await
                .map_err(StoreError::from),
        }
    }

    /// A person opened the account's app: stop a waiting web request, and
    /// remember that this app says when it is opened. Returns whether there is
    /// a stopped request whose notice the app has not shown yet.
    pub async fn opened(&self, tenant: &TenantId, username: &str) -> Result<bool, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .opened(tenant, username)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.opened(tenant, username).await.map_err(StoreError::from),
        }
    }

    /// The app has shown the notice of a stopped request, so it goes. A
    /// request that is waiting stays.
    pub async fn notice_shown(&self, tenant: &TenantId, username: &str) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => {
                m.lock()
                    .expect("accounts mutex poisoned")
                    .notice_shown(tenant, username);
                Ok(())
            }
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .notice_shown(tenant, username)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Where the account's web request stands. Asking changes nothing.
    pub async fn deletion_state(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<DeletionState, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .deletion_state(tenant, username)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .deletion_state(tenant, username)
                .await
                .map_err(StoreError::from),
        }
    }

    /// The account's phone connected: stop a waiting web request, but only
    /// while its app has never said that it was opened.
    pub async fn phone_connected(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => {
                m.lock()
                    .expect("accounts mutex poisoned")
                    .phone_connected(tenant, username);
                Ok(())
            }
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .phone_connected(tenant, username)
                .await
                .map_err(StoreError::from),
        }
    }

    /// The account moved to a new phone, whose app has yet to say that it was
    /// opened.
    pub async fn phone_changed(&self, tenant: &TenantId, username: &str) -> Result<(), StoreError> {
        match self {
            AccountStore::Memory(m) => {
                m.lock()
                    .expect("accounts mutex poisoned")
                    .phone_changed(tenant, username);
                Ok(())
            }
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .phone_changed(tenant, username)
                .await
                .map_err(StoreError::from),
        }
    }

    /// Every web request that is waiting and not stopped, due or not.
    pub async fn pending_deletions(&self) -> Result<Vec<PendingDeletion>, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .pending_deletions()),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s.pending_deletions().await.map_err(StoreError::from),
        }
    }

    /// Give every request that is not stopped a new full wait from `today`,
    /// after a restore. Returns how many there were.
    pub async fn postpone_all_deletions(&self, today: u64) -> Result<usize, StoreError> {
        match self {
            AccountStore::Memory(m) => Ok(m
                .lock()
                .expect("accounts mutex poisoned")
                .postpone_all_deletions(today)),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(s) => s
                .postpone_all_deletions(today)
                .await
                .map(|n| n as usize)
                .map_err(StoreError::from),
        }
    }

    /// A whole-state snapshot for the snapshot-persisted in-memory backend, or
    /// `None` for a durable backend (Postgres persists itself, so the server
    /// writes no snapshot for it).
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        match self {
            AccountStore::Memory(m) => Some(m.lock().expect("accounts mutex poisoned").snapshot()),
            #[cfg(feature = "postgres")]
            AccountStore::Postgres(_) => None,
        }
    }
}
