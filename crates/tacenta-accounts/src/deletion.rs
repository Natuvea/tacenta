//! Deleting an account (decision 0177): the deletion itself, the names it
//! retires, and the requests made on the web page, which wait for their day.
//!
//! Days are whole days since the Unix epoch, given by the caller, so nothing
//! here keeps or reads a finer time.

use std::collections::BTreeSet;

use crate::{Accounts, AuthError, DeletionRow, TenantId, dummy_hash, normalize, verify_password};

/// How long a web request waits: 30 whole days, so the day it was made does
/// not count and it falls due on the 31st.
const DELETION_WAIT_DAYS: u64 = 31;

/// The day a request made or put off on `today` falls due.
pub(crate) fn due_from(today: u64) -> u64 {
    today.saturating_add(DELETION_WAIT_DAYS)
}

/// A web request that was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletionRequested {
    /// The day the account is deleted, unless the request is stopped first.
    pub due: u64,
    /// Whether an earlier request had been stopped, which the page says.
    pub was_stopped: bool,
}

/// A web request that is waiting and has not been stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDeletion {
    pub tenant: TenantId,
    pub username: String,
    /// The day it falls due.
    pub due: u64,
    /// Whether the account's app says when a person opens it, so that the
    /// server's daily wake shows them an alert.
    pub says_opened: bool,
}

/// Where an account's web request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletionState {
    /// There is none, or no such account.
    None,
    /// It is waiting, and the account is deleted on day `due`.
    Waiting { due: u64 },
    /// It was stopped, and the app has yet to show the notice.
    Stopped,
}

/// The hashes of a retired name's devices' public keys, in order, each once.
pub(crate) type DeviceKeyHashes = BTreeSet<[u8; 32]>;

/// Split a directory handle, `"<tenant-username>/<username>"`, into its two
/// parts. `None` if it is not one: neither part can be empty or hold a slash.
pub fn split_handle(handle: &str) -> Option<(&str, &str)> {
    handle.split_once('/').filter(|(tenant, username)| {
        !tenant.is_empty() && !username.is_empty() && !username.contains('/')
    })
}

/// Stands in for the id of an organisation that does not exist, so that
/// guesses at one are throttled exactly as guesses at a real one. A real id
/// starts `ten_`.
pub(crate) fn unknown_tenant(tenant_username: &str) -> TenantId {
    TenantId(format!("?{}", normalize(tenant_username)))
}

impl Accounts {
    /// The tenant with this username, if any.
    pub fn tenant_by_username(&self, tenant_username: &str) -> Option<TenantId> {
        self.tenant_by_username
            .get(&normalize(tenant_username))
            .cloned()
    }

    /// Delete a user, their sessions and any web request, and retire the
    /// name with the hashes of its devices' public keys. Returns whether
    /// there was a user; if not, nothing is retired.
    pub fn delete_user(
        &mut self,
        tenant: &TenantId,
        username: &str,
        device_key_hashes: &[[u8; 32]],
    ) -> bool {
        let user = (tenant.clone(), normalize(username));
        // The web request is part of the record, so it goes too.
        if self.users.remove(&user).is_none() {
            return false;
        }
        self.revoke_user_sessions(tenant, username);
        self.retired
            .entry(user)
            .or_default()
            .extend(device_key_hashes);
        true
    }

    /// [`delete_user`](Accounts::delete_user), only if the user's web request
    /// is due by `today` and not stopped. Returns whether it deleted.
    pub fn delete_user_if_due(
        &mut self,
        tenant: &TenantId,
        username: &str,
        today: u64,
        device_key_hashes: &[[u8; 32]],
    ) -> bool {
        let due = self
            .users
            .get(&(tenant.clone(), normalize(username)))
            .and_then(|user| user.deletion.as_ref())
            .is_some_and(|d| !d.stopped && d.due <= today);
        due && self.delete_user(tenant, username, device_key_hashes)
    }

    /// Every retired name, as its handle and the hashes of its devices'
    /// public keys, by handle.
    pub fn retired(&self) -> Vec<(String, Vec<[u8; 32]>)> {
        let mut all: Vec<_> = self
            .retired
            .iter()
            .filter_map(|((tenant, username), hashes)| {
                Some((
                    self.handle(tenant, username)?,
                    hashes.iter().copied().collect(),
                ))
            })
            .collect();
        all.sort();
        all
    }

    /// Whether `handle` is retired and a device with this key hash was one of
    /// its devices.
    pub fn retired_device(&self, handle: &str, device_key_hash: &[u8; 32]) -> bool {
        split_handle(handle)
            .and_then(|(tenant, username)| {
                let tenant = self.tenant_by_username(tenant)?;
                self.retired.get(&(tenant, normalize(username)))
            })
            .is_some_and(|hashes| hashes.contains(device_key_hash))
    }

    /// Add the key hashes of devices found after the deletion to a name that
    /// is already retired. Returns whether it was; if not, nothing changes.
    pub fn add_retired_devices(&mut self, handle: &str, device_key_hashes: &[[u8; 32]]) -> bool {
        let retired = split_handle(handle).and_then(|(tenant, username)| {
            let tenant = self.tenant_by_username(tenant)?;
            self.retired.get_mut(&(tenant, normalize(username)))
        });
        match retired {
            Some(hashes) => {
                hashes.extend(device_key_hashes);
                true
            }
            None => false,
        }
    }

    /// Remove every user and session under a retired name: restoring a backup
    /// brings them back. Returns how many users were removed.
    pub fn purge_retired(&mut self) -> usize {
        let retired = &self.retired;
        let before = self.users.len();
        self.users.retain(|user, _| !retired.contains_key(user));
        self.sessions.retain(|_, (tenant, username, _)| {
            !retired.contains_key(&(tenant.clone(), username.clone()))
        });
        before - self.users.len()
    }

    /// Ask on the web page for an account to be deleted, `today`. The
    /// password is checked under the sign-in throttle at `now` (unix
    /// seconds). An organisation, a name or a password that is wrong gives
    /// the one same error for the same work, so the answer tells a caller
    /// nothing about which accounts exist.
    ///
    /// Asking again while a request waits keeps its first day. After one was
    /// stopped, it starts a new wait.
    pub fn request_deletion_at(
        &mut self,
        now: u64,
        tenant_username: &str,
        username: &str,
        password: &str,
        today: u64,
    ) -> Result<DeletionRequested, AuthError> {
        let tenant = self
            .tenant_by_username(tenant_username)
            .unwrap_or_else(|| unknown_tenant(tenant_username));
        let key = self.limiter.admit(&tenant, username, now)?;
        let checked = self.authenticate_user(&tenant, username, password);
        self.limiter.settle(&key, checked.is_ok(), now);
        checked.map_err(|e| one_refusal(e, password))?;

        let record = self
            .users
            .get_mut(&(tenant, normalize(username)))
            .expect("the user just authenticated");
        let was_stopped = record.deletion.as_ref().is_some_and(|d| d.stopped);
        if was_stopped {
            record.deletion = None;
        }
        let waiting = record.deletion.get_or_insert(DeletionRow {
            due: due_from(today),
            stopped: false,
        });
        Ok(DeletionRequested {
            due: waiting.due,
            was_stopped,
        })
    }

    /// A person opened the account's app: stop a waiting web request, and
    /// remember that this app says when it is opened. Returns whether there
    /// is a stopped request whose notice the app has not shown yet.
    pub fn opened(&mut self, tenant: &TenantId, username: &str) -> bool {
        let user = (tenant.clone(), normalize(username));
        let Some(record) = self.users.get_mut(&user) else {
            return false;
        };
        record.says_opened = true;
        if let Some(deletion) = &mut record.deletion {
            deletion.stopped = true;
        }
        record.deletion.is_some()
    }

    /// The app has shown the notice of a stopped request, so it goes. A
    /// request that is waiting stays.
    pub fn notice_shown(&mut self, tenant: &TenantId, username: &str) {
        if let Some(record) = self.users.get_mut(&(tenant.clone(), normalize(username))) {
            record.deletion.take_if(|d| d.stopped);
        }
    }

    /// Where the account's web request stands. Asking changes nothing.
    pub fn deletion_state(&self, tenant: &TenantId, username: &str) -> DeletionState {
        let user = self.users.get(&(tenant.clone(), normalize(username)));
        match user.and_then(|user| user.deletion.as_ref()) {
            None => DeletionState::None,
            Some(d) if d.stopped => DeletionState::Stopped,
            Some(d) => DeletionState::Waiting { due: d.due },
        }
    }

    /// The account's phone connected. For an app that does not say when it is
    /// opened, this is the only sign of its person, so it stops a waiting
    /// request; for one that does, it means nothing.
    pub fn phone_connected(&mut self, tenant: &TenantId, username: &str) {
        if let Some(record) = self.users.get_mut(&(tenant.clone(), normalize(username)))
            && !record.says_opened
            && let Some(deletion) = &mut record.deletion
        {
            deletion.stopped = true;
        }
    }

    /// The account moved to a new phone, whose app has yet to say that it was
    /// opened.
    pub fn phone_changed(&mut self, tenant: &TenantId, username: &str) {
        if let Some(record) = self.users.get_mut(&(tenant.clone(), normalize(username))) {
            record.says_opened = false;
        }
    }

    /// Every web request that is waiting and not stopped, due or not.
    pub fn pending_deletions(&self) -> Vec<PendingDeletion> {
        let mut pending: Vec<PendingDeletion> = self
            .users
            .values()
            .filter_map(|user| {
                let deletion = user.deletion.as_ref().filter(|d| !d.stopped)?;
                Some(PendingDeletion {
                    tenant: user.tenant.clone(),
                    username: user.username.clone(),
                    due: deletion.due,
                    says_opened: user.says_opened,
                })
            })
            .collect();
        pending.sort_by(|a, b| {
            (a.tenant.as_str(), &a.username).cmp(&(b.tenant.as_str(), &b.username))
        });
        pending
    }

    /// Give every request that is not stopped a new full wait from `today`:
    /// after a restore, the backup may lack that a person stopped it. Returns
    /// how many there were.
    pub fn postpone_all_deletions(&mut self, today: u64) -> usize {
        let mut postponed = 0;
        for deletion in self.users.values_mut().filter_map(|u| u.deletion.as_mut()) {
            if !deletion.stopped {
                deletion.due = due_from(today);
                postponed += 1;
            }
        }
        postponed
    }
}

/// The one refusal a web request gives. An unknown organisation is refused
/// before any password is checked, so it does the same work here.
pub(crate) fn one_refusal(error: AuthError, password: &str) -> AuthError {
    if error == AuthError::UnknownTenant {
        let _ = verify_password(password, dummy_hash());
    }
    AuthError::InvalidCredentials
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restore can bring a user and a session back under a retired name:
    /// the purge removes both, and nobody else's.
    #[test]
    fn a_restored_user_under_a_retired_name_is_purged() {
        const PASSWORD: &str = "correct horse";
        let mut a = Accounts::new();
        let (tenant, _) = a
            .sign_up_tenant("acme", "admin@acme.example", PASSWORD)
            .unwrap();
        let mut tokens = Vec::new();
        for name in ["alice", "bob"] {
            a.sign_up_user(&tenant.id, name, PASSWORD).unwrap();
            tokens.push(a.sign_in(&tenant.id, name, PASSWORD).unwrap().1);
            a.request_deletion_at(0, "acme", name, PASSWORD, 0).unwrap();
        }
        assert_eq!(a.purge_retired(), 0);

        a.retired
            .insert((tenant.id.clone(), "alice".into()), [[1; 32]].into());
        assert_eq!(a.purge_retired(), 1);
        assert_eq!(a.validate_session(tokens[0].as_str()), None);
        assert!(a.validate_session(tokens[1].as_str()).is_some());
        assert_eq!(a.pending_deletions().len(), 1);
        assert_eq!(a.pending_deletions()[0].username, "bob");
    }
}
