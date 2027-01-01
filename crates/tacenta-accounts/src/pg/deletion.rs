//! Deleting an account (decision 0177), as [`Accounts`](crate::Accounts) does
//! it, in the database. See `crate::deletion` for what each step means.
//!
//! A transaction that touches both a user and their web request touches the
//! request first, so that no two of them can wait for each other.

use sqlx::{PgConnection, Row as _};

use super::{PgAccounts, PgError, bindable};
use crate::deletion::{DeviceKeyHashes, due_from, one_refusal, unknown_tenant};
use crate::{AuthError, DeletionRequested, DeletionState, PendingDeletion, TenantId, split_handle};

/// A day as the queries here take it: added to the epoch's date. One past
/// what a date holds makes the query fail, which changes nothing.
fn pg_day(day: u64) -> i32 {
    i32::try_from(day).unwrap_or(i32::MAX)
}

/// A day as the queries here give it: the days since the epoch's date.
fn day(days: i32) -> u64 {
    days.max(0) as u64
}

impl PgAccounts {
    /// The tenant with this username, if any.
    pub async fn tenant_by_username(
        &self,
        tenant_username: &str,
    ) -> Result<Option<TenantId>, PgError> {
        let id: Option<String> = sqlx::query_scalar("select id from tenants where username = $1")
            .bind(bindable(crate::normalize(tenant_username)))
            .fetch_optional(&self.pool)
            .await?;
        Ok(id.map(TenantId))
    }

    /// Whether the name of a deleted account is `username`.
    pub(super) async fn is_retired(
        &self,
        db: &mut PgConnection,
        tenant: &TenantId,
        username: &str,
    ) -> Result<bool, PgError> {
        Ok(sqlx::query_scalar(
            "select exists (select 1 from retired_names where tenant_id = $1 and username = $2)",
        )
        .bind(tenant.as_str())
        .bind(username)
        .fetch_one(db)
        .await?)
    }

    /// Delete a user, their sessions and any web request, and retire the
    /// name, in one transaction. Returns whether there was a user.
    pub async fn delete_user(
        &self,
        tenant: &TenantId,
        username: &str,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, PgError> {
        let username = crate::normalize(username);
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from deletion_requests where tenant_id = $1 and username = $2")
            .bind(tenant.as_str())
            .bind(&username)
            .execute(&mut *tx)
            .await?;
        if !retire(&mut tx, tenant, &username, device_key_hashes).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// [`delete_user`](Self::delete_user), only if the user's web request is
    /// due by `today` and not stopped. Returns whether it deleted.
    pub async fn delete_user_if_due(
        &self,
        tenant: &TenantId,
        username: &str,
        today: u64,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, PgError> {
        let username = crate::normalize(username);
        let mut tx = self.pool.begin().await?;
        // First, and deciding: a person who opens the app at this moment
        // either stopped the request already, and this finds none, or waits
        // for this and finds the account gone.
        let request = sqlx::query(
            "delete from deletion_requests \
             where tenant_id = $1 and username = $2 \
               and due <= date '1970-01-01' + $3 and not stopped",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .bind(pg_day(today))
        .execute(&mut *tx)
        .await?;
        if request.rows_affected() == 0
            || !retire(&mut tx, tenant, &username, device_key_hashes).await?
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Every retired name, as its handle and the hashes of its devices'
    /// public keys, by handle.
    pub async fn retired(&self) -> Result<Vec<(String, Vec<[u8; 32]>)>, PgError> {
        let rows = sqlx::query(
            "select t.username || '/' || r.username as handle, r.device_keys \
             from retired_names r join tenants t on t.id = r.tenant_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut all: Vec<_> = rows
            .iter()
            .map(|row| {
                let mut hashes: Vec<[u8; 32]> = row
                    .get::<Vec<Vec<u8>>, _>("device_keys")
                    .into_iter()
                    .filter_map(|hash| hash.try_into().ok())
                    .collect();
                hashes.sort_unstable();
                (row.get::<String, _>("handle"), hashes)
            })
            .collect();
        // Sorted here, not by the database, whose order depends on its locale.
        all.sort();
        Ok(all)
    }

    /// Whether `handle` is retired and a device with this key hash was one of
    /// its devices.
    pub async fn retired_device(
        &self,
        handle: &str,
        device_key_hash: &[u8; 32],
    ) -> Result<bool, PgError> {
        let Some((tenant, username)) = split_handle(handle) else {
            return Ok(false);
        };
        Ok(sqlx::query_scalar(
            "select exists (select 1 from retired_names r join tenants t on t.id = r.tenant_id \
             where t.username = $1 and r.username = $2 and $3 = any (r.device_keys))",
        )
        .bind(bindable(crate::normalize(tenant)))
        .bind(bindable(crate::normalize(username)))
        .bind(&device_key_hash[..])
        .fetch_one(&self.pool)
        .await?)
    }

    /// Add the key hashes of devices found after the deletion to a name that
    /// is already retired. Returns whether it was; if not, nothing changes.
    pub async fn add_retired_devices(
        &self,
        handle: &str,
        device_key_hashes: &[[u8; 32]],
    ) -> Result<bool, PgError> {
        let Some((tenant, username)) = split_handle(handle) else {
            return Ok(false);
        };
        let hashes: Vec<Vec<u8>> = device_key_hashes.iter().map(|h| h.to_vec()).collect();
        let retired = sqlx::query(
            "update retired_names r set device_keys = array( \
                 select distinct unnest(r.device_keys || $3)) \
             from tenants t \
             where t.id = r.tenant_id and t.username = $1 and r.username = $2",
        )
        .bind(bindable(crate::normalize(tenant)))
        .bind(bindable(crate::normalize(username)))
        .bind(&hashes)
        .execute(&self.pool)
        .await?;
        Ok(retired.rows_affected() > 0)
    }

    /// Remove every user, session and web request under a retired name:
    /// restoring a backup brings them back. Returns how many users were
    /// removed.
    pub async fn purge_retired(&self) -> Result<u64, PgError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "delete from deletion_requests d using retired_names r \
             where d.tenant_id = r.tenant_id and d.username = r.username",
        )
        .execute(&mut *tx)
        .await?;
        // The sessions go with the user (`on delete cascade`).
        let users = sqlx::query(
            "delete from users u using retired_names r \
             where u.tenant_id = r.tenant_id and u.username = r.username",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(users.rows_affected())
    }

    /// Ask on the web page for an account to be deleted, `today`, as
    /// [`Accounts::request_deletion_at`](crate::Accounts::request_deletion_at)
    /// does: the password under the sign-in throttle, and the one same error
    /// for the same work whatever was wrong.
    pub async fn request_deletion(
        &self,
        tenant_username: &str,
        username: &str,
        password: &str,
        today: u64,
    ) -> Result<DeletionRequested, PgError> {
        let tenant = self
            .tenant_by_username(tenant_username)
            .await?
            .unwrap_or_else(|| unknown_tenant(tenant_username));
        let now = crate::current_unix();
        let limiter = || self.limiter.lock().expect("sign-in limiter poisoned");
        let key = limiter()
            .admit(&tenant, username, now)
            .map_err(PgError::Auth)?;
        let (user, checked) = match self.verify_user(&tenant, username, password).await {
            Ok(verified) => {
                limiter().settle(&key, true, now);
                verified
            }
            Err(PgError::Auth(e)) => {
                limiter().settle(&key, false, now);
                return Err(PgError::Auth(one_refusal(e, password)));
            }
            // The database failed: not a guess, so not counted.
            Err(e) => return Err(e),
        };

        let mut tx = self.pool.begin().await?;
        // The update changes nothing. It locks the row that is there and
        // gives it back, whether or not this made it.
        let row = sqlx::query(
            "insert into deletion_requests (tenant_id, username, due) \
             values ($1, $2, date '1970-01-01' + $3) \
             on conflict (tenant_id, username) do update set due = deletion_requests.due \
             returning due - date '1970-01-01' as due, stopped",
        )
        .bind(tenant.as_str())
        .bind(&user.username)
        .bind(pg_day(due_from(today)))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match &e {
            // The user was deleted since the password was checked.
            sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                PgError::Auth(AuthError::InvalidCredentials)
            }
            _ => PgError::Database(e),
        })?;
        let mut due = day(row.get("due"));
        let was_stopped: bool = row.get("stopped");
        if was_stopped {
            due = due_from(today);
            sqlx::query(
                "update deletion_requests set due = date '1970-01-01' + $3, stopped = false \
                 where tenant_id = $1 and username = $2",
            )
            .bind(tenant.as_str())
            .bind(&user.username)
            .bind(pg_day(due))
            .execute(&mut *tx)
            .await?;
        }
        // Only while the password just checked is still the user's: a change
        // of password at this moment wins, as it does over a sign-in.
        let current: Option<i32> = sqlx::query_scalar(
            "select 1 from users \
             where tenant_id = $1 and username = $2 and password_hash = $3 for share",
        )
        .bind(tenant.as_str())
        .bind(&user.username)
        .bind(&checked)
        .fetch_optional(&mut *tx)
        .await?;
        if current.is_none() {
            return Err(PgError::Auth(AuthError::InvalidCredentials));
        }
        tx.commit().await?;
        Ok(DeletionRequested { due, was_stopped })
    }

    /// A person opened the account's app: stop a waiting web request, and
    /// remember that this app says when it is opened. Returns whether there
    /// is a stopped request whose notice the app has not shown yet.
    pub async fn opened(&self, tenant: &TenantId, username: &str) -> Result<bool, PgError> {
        let username = crate::normalize(username);
        let mut tx = self.pool.begin().await?;
        let stopped = sqlx::query(
            "update deletion_requests set stopped = true where tenant_id = $1 and username = $2",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "update users set says_opened = true \
             where tenant_id = $1 and username = $2 and not says_opened",
        )
        .bind(tenant.as_str())
        .bind(&username)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(stopped.rows_affected() > 0)
    }

    /// The app has shown the notice of a stopped request, so it goes. A
    /// request that is waiting stays.
    pub async fn notice_shown(&self, tenant: &TenantId, username: &str) -> Result<(), PgError> {
        sqlx::query(
            "delete from deletion_requests where tenant_id = $1 and username = $2 and stopped",
        )
        .bind(tenant.as_str())
        .bind(crate::normalize(username))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Where the account's web request stands. Asking changes nothing.
    pub async fn deletion_state(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<DeletionState, PgError> {
        let row = sqlx::query(
            "select due - date '1970-01-01' as due, stopped from deletion_requests \
             where tenant_id = $1 and username = $2",
        )
        .bind(tenant.as_str())
        .bind(crate::normalize(username))
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            None => DeletionState::None,
            Some(row) if row.get("stopped") => DeletionState::Stopped,
            Some(row) => DeletionState::Waiting {
                due: day(row.get("due")),
            },
        })
    }

    /// The account's phone connected: stop a waiting web request, but only
    /// while its app has never said that it was opened.
    pub async fn phone_connected(&self, tenant: &TenantId, username: &str) -> Result<(), PgError> {
        sqlx::query(
            "update deletion_requests d set stopped = true from users u \
             where d.tenant_id = $1 and d.username = $2 and not d.stopped \
               and u.tenant_id = d.tenant_id and u.username = d.username \
               and not u.says_opened",
        )
        .bind(tenant.as_str())
        .bind(crate::normalize(username))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The account moved to a new phone, whose app has yet to say that it was
    /// opened.
    pub async fn phone_changed(&self, tenant: &TenantId, username: &str) -> Result<(), PgError> {
        sqlx::query("update users set says_opened = false where tenant_id = $1 and username = $2")
            .bind(tenant.as_str())
            .bind(crate::normalize(username))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Every web request that is waiting and not stopped, due or not.
    pub async fn pending_deletions(&self) -> Result<Vec<PendingDeletion>, PgError> {
        let rows = sqlx::query(
            "select d.tenant_id, d.username, d.due - date '1970-01-01' as due, u.says_opened \
             from deletion_requests d join users u using (tenant_id, username) \
             where not d.stopped \
             order by d.tenant_id collate \"C\", d.username collate \"C\"",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| PendingDeletion {
                tenant: TenantId(row.get("tenant_id")),
                username: row.get("username"),
                due: day(row.get("due")),
                says_opened: row.get("says_opened"),
            })
            .collect())
    }

    /// Give every request that is not stopped a new full wait from `today`,
    /// after a restore. Returns how many there were.
    pub async fn postpone_all_deletions(&self, today: u64) -> Result<u64, PgError> {
        let res = sqlx::query(
            "update deletion_requests set due = date '1970-01-01' + $1 where not stopped",
        )
        .bind(pg_day(due_from(today)))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}

/// Delete the user row, and the sessions with it (`on delete cascade`), and
/// retire the name. Returns whether there was a user; if not, nothing is
/// retired. A name already retired, whose user a restore brought back, keeps
/// the hashes it had as well.
async fn retire(
    db: &mut PgConnection,
    tenant: &TenantId,
    username: &str,
    device_key_hashes: &[[u8; 32]],
) -> Result<bool, PgError> {
    let user = sqlx::query("delete from users where tenant_id = $1 and username = $2")
        .bind(tenant.as_str())
        .bind(username)
        .execute(&mut *db)
        .await?;
    if user.rows_affected() == 0 {
        return Ok(false);
    }
    let hashes: DeviceKeyHashes = device_key_hashes.iter().copied().collect();
    let hashes: Vec<Vec<u8>> = hashes.iter().map(|hash| hash.to_vec()).collect();
    sqlx::query(
        "insert into retired_names (tenant_id, username, device_keys) values ($1, $2, $3) \
         on conflict (tenant_id, username) do update set device_keys = array( \
             select distinct unnest(retired_names.device_keys || excluded.device_keys))",
    )
    .bind(tenant.as_str())
    .bind(username)
    .bind(&hashes)
    .execute(&mut *db)
    .await?;
    Ok(true)
}
