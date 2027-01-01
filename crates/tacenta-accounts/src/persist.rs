//! Whole-state snapshot and restore for the account store, so tenants, users,
//! API keys, and sessions survive a server restart — the same
//! snapshot-on-shutdown / load-on-start posture the directory and relay use
//! (decision record 0022), until the durable store (decision record 0030)
//! replaces all three snapshots at once.
//!
//! The bytes carry password hashes (argon2id) and the SHA-256 digests of API
//! keys and session tokens — never a plaintext secret, but still sensitive at
//! rest, exactly as the directory snapshot carries identity keys.
//!
//! Only the authoritative records and the two hash-keyed indexes (API keys,
//! sessions) are stored; the tenant username/email lookup indexes are rebuilt
//! on restore, so they cannot drift from the records.

use crate::protocol::{put_str, put_u32, put_u64, take_str, take_u32, take_u64};
use crate::{Accounts, ApiKeyRecord, DeletionRow, TenantId, TenantRecord, UserRecord};

/// The first byte of a snapshot that carries account deletion (decision
/// 0177). A snapshot written before that has no version: it begins with its
/// count of tenants, whose first byte is zero below sixteen million.
const SNAPSHOT_VERSION: u8 = 2;

fn put_hash(out: &mut Vec<u8>, hash: &[u8; 32]) {
    out.extend_from_slice(hash);
}

fn take_hash(bytes: &[u8]) -> Option<([u8; 32], &[u8])> {
    let (head, rest) = bytes.split_at_checked(32)?;
    Some((head.try_into().ok()?, rest))
}

impl Accounts {
    /// Serialize the whole store to bytes a caller can persist and later hand
    /// to [`restore`](Accounts::restore).
    pub fn snapshot(&self) -> Vec<u8> {
        let mut out = vec![SNAPSHOT_VERSION];

        put_u32(&mut out, self.tenants.len() as u32);
        for tenant in self.tenants.values() {
            put_str(&mut out, tenant.id.as_str());
            put_str(&mut out, &tenant.username);
            put_str(&mut out, &tenant.email);
            put_str(&mut out, &tenant.password_hash);
        }

        put_u32(&mut out, self.api_keys.len() as u32);
        for (hash, record) in &self.api_keys {
            put_hash(&mut out, hash);
            put_str(&mut out, record.tenant.as_str());
            put_str(&mut out, &record.prefix);
            // Empty string encodes "no label"; a real label is never empty.
            put_str(&mut out, record.label.as_deref().unwrap_or(""));
            put_u64(&mut out, record.created_at);
        }

        put_u32(&mut out, self.users.len() as u32);
        for user in self.users.values() {
            put_str(&mut out, user.tenant.as_str());
            put_str(&mut out, &user.username);
            put_str(&mut out, &user.password_hash);
        }

        // Account deletion (decision 0177). Lost across a restart, a deleted
        // name could be taken again and a stopped request would be forgotten.
        put_u32(&mut out, self.retired.len() as u32);
        for ((tenant, username), hashes) in &self.retired {
            put_str(&mut out, tenant.as_str());
            put_str(&mut out, username);
            put_u32(&mut out, hashes.len() as u32);
            for hash in hashes {
                put_hash(&mut out, hash);
            }
        }

        let requests: Vec<(&UserRecord, &DeletionRow)> = self
            .users
            .values()
            .filter_map(|user| Some((user, user.deletion.as_ref()?)))
            .collect();
        put_u32(&mut out, requests.len() as u32);
        for (user, request) in requests {
            put_str(&mut out, user.tenant.as_str());
            put_str(&mut out, &user.username);
            put_u64(&mut out, request.due);
            out.push(u8::from(request.stopped));
        }

        let opened: Vec<&UserRecord> = self.users.values().filter(|u| u.says_opened).collect();
        put_u32(&mut out, opened.len() as u32);
        for user in opened {
            put_str(&mut out, user.tenant.as_str());
            put_str(&mut out, &user.username);
        }

        put_u32(&mut out, self.sessions.len() as u32);
        for (hash, (tenant, username, expires_at)) in &self.sessions {
            put_hash(&mut out, hash);
            put_str(&mut out, tenant.as_str());
            put_str(&mut out, username);
            put_u64(&mut out, *expires_at);
        }

        out
    }

    /// Reconstruct a store from [`snapshot`](Accounts::snapshot) bytes; `None`
    /// on any malformation. The tenant username/email indexes are rebuilt from
    /// the records. A snapshot from before account deletion still opens.
    pub fn restore(bytes: &[u8]) -> Option<Accounts> {
        let mut accounts = Accounts::new();
        let (has_deletion, mut rest) = match bytes.split_first()? {
            (&SNAPSHOT_VERSION, rest) => (true, rest),
            (0, _) => (false, bytes),
            _ => return None,
        };

        let (tenants, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..tenants {
            let (id, r) = take_str(rest)?;
            let (username, r) = take_str(r)?;
            let (email, r) = take_str(r)?;
            let (password_hash, r) = take_str(r)?;
            rest = r;
            let id = TenantId(id);
            accounts
                .tenant_by_username
                .insert(username.clone(), id.clone());
            accounts.tenant_by_email.insert(email.clone(), id.clone());
            accounts.tenants.insert(
                id.clone(),
                TenantRecord {
                    id,
                    username,
                    email,
                    password_hash,
                },
            );
        }

        let (api_keys, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..api_keys {
            let (hash, r) = take_hash(rest)?;
            let (tenant, r) = take_str(r)?;
            let (prefix, r) = take_str(r)?;
            let (label, r) = take_str(r)?;
            let (created_at, r) = take_u64(r)?;
            rest = r;
            accounts.api_keys.insert(
                hash,
                ApiKeyRecord {
                    tenant: TenantId(tenant),
                    prefix,
                    label: (!label.is_empty()).then_some(label),
                    created_at,
                },
            );
        }

        let (users, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..users {
            let (tenant, r) = take_str(rest)?;
            let (username, r) = take_str(r)?;
            let (password_hash, r) = take_str(r)?;
            rest = r;
            let tenant = TenantId(tenant);
            accounts.users.insert(
                (tenant.clone(), username.clone()),
                UserRecord {
                    tenant,
                    username,
                    password_hash,
                    says_opened: false,
                    deletion: None,
                },
            );
        }

        if has_deletion {
            rest = accounts.restore_deletion(rest)?;
        }

        let (sessions, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..sessions {
            let (hash, r) = take_hash(rest)?;
            let (tenant, r) = take_str(r)?;
            let (username, r) = take_str(r)?;
            let (expires_at, r) = take_u64(r)?;
            rest = r;
            accounts
                .sessions
                .insert(hash, (TenantId(tenant), username, expires_at));
        }

        rest.is_empty().then_some(accounts)
    }

    /// Read the account-deletion sections of a snapshot into a store that
    /// already has its users. Returns the bytes after them.
    fn restore_deletion<'a>(&mut self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let (retired, mut rest) = take_u32(bytes)?;
        for _ in 0..retired {
            let (tenant, r) = take_str(rest)?;
            let (username, r) = take_str(r)?;
            let (hashes, r) = take_u32(r)?;
            rest = r;
            let kept = self
                .retired
                .entry((TenantId(tenant), username))
                .or_default();
            for _ in 0..hashes {
                let (hash, r) = take_hash(rest)?;
                rest = r;
                kept.insert(hash);
            }
        }

        let (requests, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..requests {
            let (tenant, r) = take_str(rest)?;
            let (username, r) = take_str(r)?;
            let (due, r) = take_u64(r)?;
            let (&stopped, r) = r.split_first()?;
            rest = r;
            let stopped = match stopped {
                0 => false,
                1 => true,
                _ => return None,
            };
            self.users.get_mut(&(TenantId(tenant), username))?.deletion =
                Some(DeletionRow { due, stopped });
        }

        let (opened, r) = take_u32(rest)?;
        rest = r;
        for _ in 0..opened {
            let (tenant, r) = take_str(rest)?;
            let (username, r) = take_str(r)?;
            rest = r;
            self.users
                .get_mut(&(TenantId(tenant), username))?
                .says_opened = true;
        }
        Some(rest)
    }
}

#[cfg(test)]
mod tests {
    use crate::Accounts;

    #[test]
    fn a_snapshot_round_trips_tenants_users_keys_and_sessions() {
        let mut a = Accounts::new();
        let (tenant, api_key) = a
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .unwrap();
        a.sign_up_user(&tenant.id, "alice", "hunter2!!").unwrap();
        let (_, token) = a.sign_in(&tenant.id, "alice", "hunter2!!").unwrap();

        let restored = Accounts::restore(&a.snapshot()).expect("snapshot restores");

        // The API key still resolves its tenant.
        assert_eq!(
            restored.tenant_by_api_key(api_key.as_str()),
            Some(tenant.id.clone())
        );
        // The user still authenticates, and its handle is intact.
        assert!(
            restored
                .authenticate_user(&tenant.id, "alice", "hunter2!!")
                .is_ok()
        );
        assert_eq!(
            restored.handle(&tenant.id, "alice").as_deref(),
            Some("acme/alice")
        );
        // The session still validates.
        assert_eq!(
            restored.validate_session(token.as_str()),
            Some((tenant.id.clone(), "alice".to_string())),
        );
        // A bogus API key still resolves to nothing after restore.
        assert!(restored.tenant_by_api_key("tct_nope").is_none());
    }

    #[test]
    fn a_snapshot_keeps_retired_names_and_web_requests() {
        const TODAY: u64 = 20_000;
        let mut a = Accounts::new();
        let (tenant, _) = a
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .unwrap();
        for name in ["alice", "bob", "carol", "dan"] {
            a.sign_up_user(&tenant.id, name, "hunter2!!").unwrap();
        }
        // Alice is deleted, Bob waits, Carol stopped hers, Dan did nothing.
        a.delete_user(&tenant.id, "alice", &[[2; 32], [1; 32]]);
        for name in ["bob", "carol"] {
            a.request_deletion_at(0, "acme", name, "hunter2!!", TODAY)
                .unwrap();
        }
        a.opened(&tenant.id, "carol");

        let mut restored = Accounts::restore(&a.snapshot()).expect("snapshot restores");
        assert_eq!(
            restored.retired(),
            [("acme/alice".to_string(), vec![[1; 32], [2; 32]])]
        );
        assert_eq!(restored.pending_deletions(), a.pending_deletions());
        assert_eq!(restored.pending_deletions()[0].due, TODAY + 31);
        let says_opened =
            |name: &str| restored.users[&(tenant.id.clone(), name.to_string())].says_opened;
        assert_eq!(
            ["bob", "carol", "dan"].map(says_opened),
            [false, true, false]
        );
        assert!(restored.opened(&tenant.id, "carol"), "the notice is owed");

        // Cut short anywhere, it is refused rather than read as less.
        let whole = a.snapshot();
        for end in 0..whole.len() {
            assert!(Accounts::restore(&whole[..end]).is_none(), "{end}");
        }
    }

    /// A server that is upgraded opens the snapshot the version before wrote:
    /// no version byte, and nothing between the users and the sessions.
    #[test]
    fn a_snapshot_from_before_account_deletion_still_opens() {
        use crate::protocol::{put_str, put_u32, put_u64};
        let mut old = Vec::new();
        put_u32(&mut old, 1);
        for part in ["ten_1", "acme", "admin@acme.example", "hash"] {
            put_str(&mut old, part);
        }
        put_u32(&mut old, 1);
        old.extend_from_slice(&[7; 32]);
        for part in ["ten_1", "tct_12345678", ""] {
            put_str(&mut old, part);
        }
        put_u64(&mut old, 5);
        put_u32(&mut old, 1);
        for part in ["ten_1", "alice", &crate::hash_password("hunter2!!")] {
            put_str(&mut old, part);
        }
        put_u32(&mut old, 1);
        old.extend_from_slice(&crate::sha256(b"ses_token"));
        for part in ["ten_1", "alice"] {
            put_str(&mut old, part);
        }
        put_u64(&mut old, 100);

        let mut restored = Accounts::restore(&old).expect("an older snapshot opens");
        let tenant = crate::TenantId::from_string("ten_1");
        assert_eq!(
            restored.validate_session_at(99, "ses_token"),
            Some((tenant.clone(), "alice".to_string()))
        );
        assert!(restored.retired().is_empty());
        assert!(restored.pending_deletions().is_empty());
        assert!(
            restored
                .request_deletion_at(0, "acme", "alice", "hunter2!!", 0)
                .is_ok()
        );
        assert!(Accounts::restore(&restored.snapshot()).is_some());
    }

    #[test]
    fn garbage_does_not_restore() {
        assert!(Accounts::restore(&[]).is_none());
        assert!(Accounts::restore(&[0, 0, 0, 1]).is_none()); // claims a tenant, no body
    }
}
