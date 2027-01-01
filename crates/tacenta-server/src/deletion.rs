//! Deleting an account (decision 0177): at once, from its phone, or on the
//! day a request made on the web page falls due.
//!
//! The accounts store is the truth. It deletes the user and retires the name
//! in one step; whatever the directory, the relay, the push tokens and the
//! link windows still hold under a retired name is then removed by one
//! clean-up ([`Deletions::clean_up`]). It runs with the deletion, before the
//! answer, at each start before anything listens, and in the hourly round. So
//! a crash, a message that slips in at that moment, or a database whose
//! answer was lost is put right without a journal record of its own.
//!
//! A web request is stopped by a person who opens the app, or, for an app
//! that never says so, by its phone connecting. What could not be stored of
//! that is kept here and tried again in the next round, and a round that
//! could not store or clean up everything deletes nobody.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tacenta_accounts::{AccountStore, AuthError, StoreError, TenantId, split_handle};
use tacenta_core::crypto::verify_challenge;
use tacenta_directory::Directory;
use tacenta_relay::{DeviceAddr, PushToken};
use tacenta_transport::{
    AccountAsk, AccountRequest, DeletionProof, DeletionState, ProvisionOutcome, ProvisionRequest,
    Server as RelayServer, Waker,
};

use crate::{IdentityAuth, SavedAccounts, link, lists, push};

/// How often the round runs.
const ROUND: Duration = Duration::from_secs(60 * 60);

const HOUR_SECS: u64 = 60 * 60;
const DAY_SECS: u64 = 24 * HOUR_SECS;

/// The hour (UTC) from which a day's wake is sent, so that the alert it leads
/// to does not come at midnight.
const WAKE_FROM_HOUR: u64 = 12;

/// The one refusal: what an unknown name gets. Which part was wrong, and
/// whether there is such an account, is not said.
const REFUSED: ProvisionOutcome = ProvisionOutcome::BadSession;

/// What a retired name keeps of a device: SHA-256, under a label of its own,
/// of the identity key it was bound with. A key is random, so the hash says
/// nothing to someone who does not have it.
pub fn device_hash(identity: &[u8]) -> [u8; 32] {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    hash.update(b"tacenta:retired-device:v1\xff");
    hash.update(identity);
    hash.finish().as_ref().try_into().expect("SHA-256")
}

/// What has yet to be stored, by handle or by device. In memory only: a phone
/// connects again after a restart, and an app that got no answer says again
/// that it was opened.
#[derive(Default)]
struct Kept {
    /// Devices that connected since the store last heard of any.
    connected: HashSet<DeviceAddr>,
    /// Accounts that moved to a new phone.
    changed: HashSet<String>,
    /// Accounts whose app was opened when the store could not take it.
    opened: HashSet<String>,
    /// Key hashes of devices the directory still held under a retired name.
    found: HashMap<String, Vec<[u8; 32]>>,
}

/// Takes note of what a connection or a list says about an account, without
/// making it wait for the store.
#[derive(Default)]
pub(crate) struct Signs {
    kept: Mutex<Kept>,
    arrived: tokio::sync::Notify,
}

impl Signs {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().expect("deletion mutex poisoned")
    }

    fn connected(&self, device: &DeviceAddr) {
        self.kept().connected.insert(device.clone());
        self.arrived.notify_one();
    }

    /// The account of `handle` moved to a new phone, whose app has yet to say
    /// that it was opened.
    pub(crate) fn phone_changed(&self, handle: &str) {
        let mut kept = self.kept();
        kept.opened.remove(handle);
        kept.changed.insert(handle.to_owned());
        drop(kept);
        self.arrived.notify_one();
    }

    /// Devices of `handle` whose connection is still to be stored, and
    /// whether an opening or a move is.
    fn about(&self, handle: &str) -> (Vec<DeviceAddr>, bool) {
        let kept = self.kept();
        let connected = kept.connected.iter().filter(|d| d.user == handle);
        (
            connected.cloned().collect(),
            kept.changed.contains(handle) || kept.opened.contains(handle),
        )
    }
}

/// The relay's waker: the push service, and note of who connects.
pub(crate) struct Connections {
    pub(crate) push: Arc<push::PushWaker>,
    pub(crate) signs: Arc<Signs>,
}

impl Waker for Connections {
    fn set_push(&self, device: &DeviceAddr, push: Option<PushToken>) -> bool {
        self.push.set_push(device, push)
    }

    fn connected(&self, device: &DeviceAddr) {
        self.push.connected(device);
        self.signs.connected(device);
    }

    fn wake(&self, device: &DeviceAddr) {
        self.push.wake(device);
    }
}

/// Everything a deleted account is removed from, and the requests that wait.
pub struct Deletions {
    accounts: Arc<SavedAccounts>,
    directory: Arc<Mutex<Directory>>,
    relay: Arc<RelayServer<IdentityAuth>>,
    push: Arc<push::PushWaker>,
    windows: Arc<link::LinkWindows>,
    signs: Arc<Signs>,
    /// Whether anything may be deleted ([`allow`](Self::allow)).
    allowed: AtomicBool,
    /// Held by whoever stores what is kept, and for the whole of a round, so
    /// that what arrives meanwhile stays where the round sees it.
    storing: tokio::sync::Mutex<()>,
    clock: Mutex<Arc<dyn Fn() -> u64 + Send + Sync>>,
    started: u64,
    /// The last day the phones of waiting requests were woken. A restart
    /// forgets it, and may wake them twice in one day.
    woken_on: Mutex<Option<u64>>,
    /// A test's failing store, for what is kept.
    #[cfg(test)]
    failing: AtomicBool,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Deletions {
    pub(crate) fn new(
        accounts: Arc<SavedAccounts>,
        directory: Arc<Mutex<Directory>>,
        relay: Arc<RelayServer<IdentityAuth>>,
        push: Arc<push::PushWaker>,
        windows: Arc<link::LinkWindows>,
        signs: Arc<Signs>,
    ) -> Deletions {
        Deletions {
            accounts,
            directory,
            relay,
            push,
            windows,
            signs,
            allowed: AtomicBool::new(false),
            storing: tokio::sync::Mutex::default(),
            clock: Mutex::new(Arc::new(now_secs)),
            started: now_secs(),
            woken_on: Mutex::default(),
            #[cfg(test)]
            failing: AtomicBool::new(false),
        }
    }

    /// Let accounts be deleted (`TACENTA_ACCOUNT_DELETION=on`). Until then a
    /// phone's request is refused and no web request is carried out; all the
    /// rest works, so that a release that knows about deleted accounts can
    /// run before one that deletes any.
    pub fn allow(&self) {
        self.allowed.store(true, Ordering::SeqCst);
    }

    /// Read the time (seconds) from `clock`, for tests.
    #[doc(hidden)]
    pub fn set_clock(&self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.clock.lock().expect("deletion mutex poisoned") = clock;
    }

    fn now(&self) -> u64 {
        let clock = self.clock.lock().expect("deletion mutex poisoned").clone();
        clock()
    }

    fn directory(&self) -> std::sync::MutexGuard<'_, Directory> {
        self.directory.lock().expect("directory mutex poisoned")
    }

    /// Whether `device` has a relay connection now, for tests.
    #[doc(hidden)]
    pub fn is_connected_for_test(&self, device: &DeviceAddr) -> bool {
        self.relay.connected_devices().contains(device)
    }

    /// The store, to tell it what a person or a connection did.
    fn store(&self) -> Result<&AccountStore, StoreError> {
        #[cfg(test)]
        if self.failing.load(Ordering::SeqCst) {
            return Err(StoreError::Backend("injected: no answer".into()));
        }
        Ok(&self.accounts.store)
    }

    /// The tenant and username a handle names, if the tenant exists.
    async fn user(&self, handle: &str) -> Result<Option<(TenantId, String)>, StoreError> {
        let Some((tenant, username)) = split_handle(handle) else {
            return Ok(None);
        };
        let tenant = self.store()?.tenant_by_username(tenant).await?;
        Ok(tenant.map(|tenant| (tenant, username.to_owned())))
    }

    /// Answer what a device asks about its account. All but `IsDeleted` is
    /// only for the phone the account's list names, bound as the number it
    /// gives.
    pub(crate) async fn answer(
        &self,
        request: &ProvisionRequest,
        account: &AccountRequest,
        challenge: &[u8],
    ) -> ProvisionOutcome {
        let handle = &account.user;
        // Before anything else, so that a password spends no try.
        let deletes = matches!(account.ask, AccountAsk::Delete(_));
        if deletes && !self.allowed.load(Ordering::SeqCst) {
            return REFUSED;
        }
        if !verify_challenge(&request.identity, challenge, &request.possession_sig) {
            return REFUSED;
        }
        if account.ask == AccountAsk::IsDeleted {
            let hash = device_hash(&request.identity);
            return match self.accounts.store.retired_device(handle, &hash).await {
                Ok(true) => ProvisionOutcome::Deleted,
                Ok(false) => REFUSED,
                Err(_) => ProvisionOutcome::ServerError,
            };
        }
        let asked = {
            let directory = self.directory();
            let addr = DeviceAddr::new(handle.clone(), request.device);
            directory.identity(&addr) == Some(request.identity.as_slice())
                && directory.list(handle).is_some_and(|record| {
                    let signed = |sig, by_recovery| {
                        lists::deletion_signed(record, challenge, sig, by_recovery)
                    };
                    lists::names_phone(record, &request.identity)
                        && match &account.ask {
                            AccountAsk::Delete(DeletionProof::AccountKey(sig)) => {
                                signed(sig, false)
                            }
                            AccountAsk::Delete(DeletionProof::Recovery(sig)) => signed(sig, true),
                            // The password is checked below.
                            _ => true,
                        }
                })
        };
        if !asked {
            return REFUSED;
        }
        if account.ask == AccountAsk::Opened {
            return match self.opened(handle).await {
                Ok(outcome) => self.stored(outcome),
                Err(_) => ProvisionOutcome::ServerError,
            };
        }
        let (tenant, username) = match self.user(handle).await {
            Ok(Some(user)) => user,
            Ok(None) => return REFUSED,
            Err(_) => return ProvisionOutcome::ServerError,
        };
        let store = &self.accounts.store;
        match &account.ask {
            AccountAsk::Delete(proof) => {
                if let DeletionProof::Password(password) = proof {
                    match store.check_password(&tenant, &username, password).await {
                        Ok(()) => {}
                        Err(StoreError::Auth(AuthError::RateLimited)) => {
                            return ProvisionOutcome::RateLimited;
                        }
                        Err(StoreError::Auth(_)) => return REFUSED,
                        Err(_) => return ProvisionOutcome::ServerError,
                    }
                }
                let hash = device_hash(&request.identity);
                self.delete(handle, &tenant, &username, &hash).await
            }
            AccountAsk::NoticeShown => match store.notice_shown(&tenant, &username).await {
                Ok(()) => self.stored(ProvisionOutcome::NoticeShown),
                Err(_) => ProvisionOutcome::ServerError,
            },
            AccountAsk::DeletionState => match store.deletion_state(&tenant, &username).await {
                Ok(state) => ProvisionOutcome::DeletionState(on_the_wire(state)),
                Err(_) => ProvisionOutcome::ServerError,
            },
            AccountAsk::Opened | AccountAsk::IsDeleted => unreachable!("answered above"),
        }
    }

    /// `outcome`, which says that something is stored, once it is.
    fn stored(&self, outcome: ProvisionOutcome) -> ProvisionOutcome {
        match self.accounts.save() {
            Ok(()) => outcome,
            Err(_) => ProvisionOutcome::ServerError,
        }
    }

    /// A person opened the app of `handle`. Kept if the store can't take it,
    /// whichever step of it fails: they may not open it again before the next
    /// round.
    async fn opened(&self, handle: &str) -> Result<ProvisionOutcome, StoreError> {
        let stopped = async {
            // A move to this phone that is still to be stored comes first:
            // after this, it would undo it.
            if self.signs.kept().changed.contains(handle) {
                let _storing = self.storing.lock().await;
                self.store_phone_changes().await?;
            }
            match self.user(handle).await? {
                Some((tenant, username)) => {
                    let stopped = self.store()?.opened(&tenant, &username).await?;
                    Ok(Some(stopped))
                }
                None => Ok(None),
            }
        };
        match stopped.await {
            Ok(stopped) => {
                self.signs.kept().opened.remove(handle);
                Ok(
                    stopped.map_or(REFUSED, |stopped| ProvisionOutcome::AccountNotice {
                        stopped,
                    }),
                )
            }
            Err(e) => {
                self.signs.kept().opened.insert(handle.to_owned());
                Err(e)
            }
        }
    }

    /// The hashes of the identity keys bound under `handle` now.
    fn bound_hashes(&self, handle: &str) -> Vec<[u8; 32]> {
        let directory = self.directory();
        let bound = directory
            .devices_of(handle)
            .iter()
            .filter_map(|&device| directory.identity(&DeviceAddr::new(handle.to_owned(), device)));
        bound.map(device_hash).collect()
    }

    /// Delete the account, asked for and proved by the device `asker`.
    async fn delete(
        &self,
        handle: &str,
        tenant: &TenantId,
        username: &str,
        asker: &[u8; 32],
    ) -> ProvisionOutcome {
        let hashes = self.bound_hashes(handle);
        let store = &self.accounts.store;
        let deleted = async { self.store()?.delete_user(tenant, username, &hashes).await };
        match deleted.await {
            Ok(true) => {}
            // Someone else's request, or this one sent twice, came first.
            Ok(false) => match store.retired_device(handle, asker).await {
                Ok(true) => {}
                Ok(false) => return REFUSED,
                Err(_) => return ProvisionOutcome::ServerError,
            },
            // It may have been deleted all the same. The hourly clean-up
            // settles it, and the phone asks whether it was.
            Err(_) => return ProvisionOutcome::ServerError,
        }
        match self.finish(handle, &hashes).await {
            Ok(()) => ProvisionOutcome::Deleted,
            Err(_) => ProvisionOutcome::ServerError,
        }
    }

    /// Remove what is left of an account the store has just deleted.
    async fn finish(&self, handle: &str, hashes: &[[u8; 32]]) -> std::io::Result<()> {
        // First, for accounts kept in memory: a crash from here on finds the
        // name retired, and the next start removes the rest.
        let saved = self.accounts.save();
        self.remove(handle, hashes);
        // If this fails, the next round tries it again.
        if let Err(e) = self.store_found().await {
            log("a deleted account's device hashes wait", &e);
        }
        saved
    }

    /// Remove what is held under the retired name `handle` outside the
    /// accounts store, whose record of it has the key hashes `known`.
    fn remove(&self, handle: &str, known: &[[u8; 32]]) {
        let held = self.directory().retire(handle);
        let missing: Vec<_> = held
            .iter()
            .map(|identity| device_hash(identity))
            .filter(|hash| !known.contains(hash))
            .collect();
        if !missing.is_empty() {
            let mut kept = self.signs.kept();
            kept.found
                .entry(handle.to_owned())
                .or_default()
                .extend(missing);
        }
        self.relay.remove_user(handle);
        self.push.remove_user(handle);
        self.windows.remove_user(handle);
    }

    /// Store the hashes [`remove`](Self::remove) found missing.
    async fn store_found(&self) -> Result<(), StoreError> {
        let found: Vec<_> = {
            let kept = self.signs.kept();
            let found = kept.found.iter();
            found
                .map(|(h, hashes)| (h.clone(), hashes.clone()))
                .collect()
        };
        for (handle, hashes) in found {
            let store = &self.accounts.store;
            store.add_retired_devices(&handle, &hashes).await?;
            self.accounts
                .save()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            self.signs.kept().found.remove(&handle);
        }
        Ok(())
    }

    /// Remove everything that is still, or again, under a retired name, from
    /// the accounts store (a restored backup brings the user back) and from
    /// everywhere else.
    #[doc(hidden)]
    pub async fn clean_up(&self) -> Result<(), StoreError> {
        self.accounts.store.purge_retired().await?;
        for (handle, hashes) in self.accounts.store.retired().await? {
            self.remove(&handle, &hashes);
            // Each name is a search through the relay's queues: let requests
            // in between.
            tokio::task::yield_now().await;
        }
        self.store_found().await
    }

    /// Whether a connection by `device` counts as its person's, for an app
    /// that does not say when it is opened: the phone the account's list
    /// names, or any device of an account with no list.
    fn counts(&self, device: &DeviceAddr) -> bool {
        let directory = self.directory();
        let Some(identity) = directory.identity(device) else {
            return false;
        };
        directory
            .list(&device.user)
            .is_none_or(|record| lists::names_phone(record, identity))
    }

    /// Stop the waiting requests of the accounts these devices stand for, if
    /// their app does not say when it is opened.
    ///
    /// The gateway writes requests from another process, so no view kept here
    /// could say that there is none. One query reads those that wait, for
    /// however many devices connected meanwhile; almost always there are
    /// none, and nothing else is read or written.
    async fn stop_for(&self, devices: &HashSet<DeviceAddr>) -> Result<(), StoreError> {
        if devices.is_empty() {
            return Ok(());
        }
        let store = self.store()?;
        for request in store.pending_deletions().await? {
            if request.says_opened {
                continue;
            }
            let Some(handle) = store.handle(&request.tenant, &request.username).await? else {
                continue;
            };
            let mut of_account = devices.iter().filter(|device| device.user == handle);
            if of_account.any(|device| self.counts(device)) {
                store
                    .phone_connected(&request.tenant, &request.username)
                    .await?;
            }
        }
        Ok(())
    }

    /// Store that accounts moved to a new phone. The caller holds `storing`.
    async fn store_phone_changes(&self) -> Result<(), StoreError> {
        let changed: Vec<String> = self.signs.kept().changed.iter().cloned().collect();
        for handle in changed {
            if let Some((tenant, username)) = self.user(&handle).await? {
                self.store()?.phone_changed(&tenant, &username).await?;
            }
            self.signs.kept().changed.remove(&handle);
        }
        Ok(())
    }

    /// Store everything that is kept. What fails stays. The caller holds
    /// `storing`.
    async fn store_kept(&self) -> Result<(), StoreError> {
        self.store_phone_changes().await?;
        let opened: Vec<String> = self.signs.kept().opened.iter().cloned().collect();
        for handle in opened {
            if let Some((tenant, username)) = self.user(&handle).await? {
                self.store()?.opened(&tenant, &username).await?;
            }
            self.signs.kept().opened.remove(&handle);
        }
        // Taken out, not copied: a device that connects while this runs is
        // new, and is looked at again.
        let connected = std::mem::take(&mut self.signs.kept().connected);
        let stopped = self.stop_for(&connected).await;
        if stopped.is_err() {
            self.signs.kept().connected.extend(connected);
        }
        stopped
    }

    /// Run the round every hour, and store what connections say as they come.
    pub(crate) async fn run(self: Arc<Self>) {
        let mut hourly = tokio::time::interval(ROUND);
        hourly.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hourly.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                _ = hourly.tick() => self.round().await,
                () = self.signs.arrived.notified() => {
                    let _storing = self.storing.lock().await;
                    if let Err(e) = self.store_kept().await {
                        log("what connections say waits for the next round", &e);
                    }
                }
            }
        }
    }

    /// The hourly round: clean up, store what is kept, stop the requests of
    /// phones that are connected now, wake the phones whose person must open
    /// the app, and delete the accounts whose request is due. Before all that,
    /// and whatever the store answers, push tokens past their life go.
    ///
    /// It deletes nobody if any of the first three failed, for a request may
    /// then wait that a person has stopped; nor in the first day after a
    /// start, for phones that could not connect while the server was away.
    #[doc(hidden)]
    pub async fn round(&self) {
        let _storing = self.storing.lock().await;
        self.push.drop_expired();
        let ready = async {
            self.clean_up().await?;
            self.store_kept().await?;
            // Connected since before the request was made.
            let connected = self.relay.connected_devices().into_iter().collect();
            self.stop_for(&connected).await
        };
        let ready = ready.await;
        let requests = match self.accounts.store.pending_deletions().await {
            Ok(requests) => requests,
            Err(e) => return log("the deletion round failed", &e),
        };
        let now = self.now();
        if let Err(e) = self.wake(now, &requests).await {
            log("the daily wake failed", &e);
        }
        if let Err(e) = ready {
            return log("the deletion round deletes nobody", &e);
        }
        if !self.allowed.load(Ordering::SeqCst) || now.saturating_sub(self.started) < DAY_SECS {
            return;
        }
        let today = now / DAY_SECS;
        for request in requests.iter().filter(|request| request.due <= today) {
            if let Err(e) = self.carry_out(request, today).await {
                return log("a due deletion waits for the next round", &e);
            }
        }
    }

    /// Delete the account of a request that is due, if it still is.
    async fn carry_out(
        &self,
        request: &tacenta_accounts::PendingDeletion,
        today: u64,
    ) -> Result<(), StoreError> {
        let store = &self.accounts.store;
        let (tenant, username) = (&request.tenant, &request.username);
        let Some(handle) = store.handle(tenant, username).await? else {
            return Ok(());
        };
        // Its person was heard from just now: the next round decides. Only a
        // connection that can stop a request counts, or any device of the
        // account could put the day off for ever by connecting again.
        let (connected, told) = self.signs.about(&handle);
        if told || (!request.says_opened && connected.iter().any(|d| self.counts(d))) {
            return Ok(());
        }
        let hashes = self.bound_hashes(&handle);
        if store
            .delete_user_if_due(tenant, username, today, &hashes)
            .await?
        {
            self.finish(&handle, &hashes)
                .await
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        Ok(())
    }

    /// Once a day, wake the phone of each account with a waiting request
    /// whose app says when it is opened: the app then asks how the request
    /// stands and tells the person. The wake is the one a message sends.
    async fn wake(
        &self,
        now: u64,
        requests: &[tacenta_accounts::PendingDeletion],
    ) -> Result<(), StoreError> {
        let today = now / DAY_SECS;
        if now % DAY_SECS / HOUR_SECS < WAKE_FROM_HOUR {
            return Ok(());
        }
        if *self.woken_on.lock().expect("deletion mutex poisoned") == Some(today) {
            return Ok(());
        }
        for request in requests.iter().filter(|request| request.says_opened) {
            let store = &self.accounts.store;
            let Some(handle) = store.handle(&request.tenant, &request.username).await? else {
                continue;
            };
            if let Some(phone) = self.phone_of(&handle) {
                self.relay.wake(&phone);
            }
        }
        *self.woken_on.lock().expect("deletion mutex poisoned") = Some(today);
        Ok(())
    }

    /// The device the list of `handle` names as its phone.
    fn phone_of(&self, handle: &str) -> Option<DeviceAddr> {
        let directory = self.directory();
        let record = directory.list(handle)?;
        directory
            .devices_of(handle)
            .iter()
            .map(|&device| DeviceAddr::new(handle.to_owned(), device))
            .find(|addr| {
                directory
                    .identity(addr)
                    .is_some_and(|identity| lists::names_phone(record, identity))
            })
    }
}

fn on_the_wire(state: tacenta_accounts::DeletionState) -> DeletionState {
    match state {
        tacenta_accounts::DeletionState::None => DeletionState::None,
        tacenta_accounts::DeletionState::Waiting { due } => DeletionState::Waiting { due },
        tacenta_accounts::DeletionState::Stopped => DeletionState::Stopped,
    }
}

/// Says what failed. It names no account.
fn log(what: &str, e: &StoreError) {
    eprintln!("tacenta-server: {what}: {e}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Server};
    use tacenta_accounts::DeletionState::{Stopped, Waiting};

    const PASSWORD: &str = "correct horse";

    /// A server with `acme` and these users, 40 days after each made a web
    /// request.
    async fn due(users: &[&str]) -> (Server, TenantId) {
        due_in(None, users).await
    }

    async fn due_in(data_dir: Option<std::path::PathBuf>, users: &[&str]) -> (Server, TenantId) {
        let config = Config {
            data_dir,
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            ..Config::default()
        };
        let server = Server::bind(&config).await.unwrap();
        let store = server.accounts_for_test();
        let (acme, _) = store
            .sign_up_tenant("acme", "admin@acme.example", PASSWORD)
            .await
            .unwrap();
        for user in users {
            store.sign_up_user(&acme.id, user, PASSWORD).await.unwrap();
            store
                .request_deletion("acme", user, PASSWORD, now_secs() / DAY_SECS)
                .await
                .unwrap();
        }
        let later = now_secs() + 40 * DAY_SECS;
        server.deletions().allow();
        server.deletions().set_clock(Arc::new(move || later));
        (server, acme.id)
    }

    /// What the store could not take is kept and tried again, and until all
    /// of it is stored a round deletes nobody: a stop may be among it.
    #[tokio::test]
    async fn a_round_that_could_not_store_everything_deletes_nobody() {
        for what in ["an opening", "a new phone", "a connection"] {
            let (server, acme) = due(&["alice", "carol"]).await;
            let (d, store) = (server.deletions(), server.accounts_for_test());
            let device = DeviceAddr::new("acme/carol", 1);
            d.directory()
                .register(&device, vec![1; 32], b"bundle".to_vec());
            d.failing.store(true, Ordering::SeqCst);
            match what {
                "an opening" => {
                    d.opened("acme/carol").await.unwrap_err();
                }
                "a new phone" => d.signs.phone_changed("acme/carol"),
                _ => d.signs.connected(&device),
            }
            d.round().await;
            for user in ["alice", "carol"] {
                let state = store.deletion_state(&acme, user).await.unwrap();
                assert!(matches!(state, Waiting { .. }), "{what}, {user}: {state:?}");
            }

            // It does now: the next round stores that and carries out the
            // rest.
            d.failing.store(false, Ordering::SeqCst);
            d.round().await;
            let mut gone = vec!["acme/alice"];
            if what == "a new phone" {
                gone.push("acme/carol");
            } else {
                let state = store.deletion_state(&acme, "carol").await.unwrap();
                assert_eq!(state, Stopped, "{what}");
            }
            let retired = store.retired().await.unwrap();
            let retired: Vec<_> = retired.iter().map(|(handle, _)| handle).collect();
            assert_eq!(retired, gone, "{what}");
        }
    }

    /// A push token goes 60 days after its phone last gave it, though nobody
    /// writes to it and the store does not answer.
    #[tokio::test]
    async fn a_round_drops_the_push_tokens_past_their_life() {
        let (server, _) = due(&[]).await;
        let phone = |device| DeviceAddr::new("acme/alice", device);
        let mut tokens = vec![1, 0, 0, 0, 2];
        for (device, day) in [(1, 100), (2, 101)] {
            let token = "ab".repeat(32);
            tokens.extend(10u32.to_be_bytes());
            tokens.extend(b"acme/alice");
            tokens.extend(u32::to_be_bytes(device));
            tokens.push(1);
            tokens.extend(64u32.to_be_bytes());
            tokens.extend(token.as_bytes());
            tokens.extend(u64::to_be_bytes(day * DAY_SECS));
        }
        assert!(server.push().restore(&tokens));
        server.push().set_clock(Arc::new(|| 160 * DAY_SECS + 1));
        let d = server.deletions();
        d.signs.phone_changed("acme/alice");
        d.failing.store(true, Ordering::SeqCst);
        d.round().await;
        assert!(!server.push().holds(&phone(1)), "60 days and a second");
        assert!(server.push().holds(&phone(2)), "a day younger");
    }

    /// Of two requests for one account the later is told the same, if one of
    /// the account's own devices sent it, and nothing more otherwise.
    #[tokio::test]
    async fn a_second_request_is_told_the_account_is_gone() {
        let (server, acme) = due(&["alice"]).await;
        let d = server.deletions();
        let device = DeviceAddr::new("acme/alice", 1);
        d.directory()
            .register(&device, vec![1; 32], b"bundle".to_vec());
        d.windows.opened(&device);
        let hers = device_hash(&[1; 32]);

        // With no answer from the store it says neither yes nor no.
        d.failing.store(true, Ordering::SeqCst);
        let outcome = d.delete("acme/alice", &acme, "alice", &hers).await;
        assert_eq!(outcome, ProvisionOutcome::ServerError);
        assert_eq!(d.directory().identity(&device), Some(&[1; 32][..]));
        d.failing.store(false, Ordering::SeqCst);

        for (asker, answer) in [
            (hers, ProvisionOutcome::Deleted),
            (hers, ProvisionOutcome::Deleted),
            (device_hash(&[2; 32]), REFUSED),
        ] {
            let outcome = d.delete("acme/alice", &acme, "alice", &asker).await;
            assert_eq!(outcome, answer);
        }
        // Its open link window went with it.
        assert!(!d.windows.is_open(&device, std::time::Instant::now()));
    }

    /// What a device said while a round runs is stored by the next one, so
    /// this one leaves its account.
    #[tokio::test]
    async fn an_account_heard_from_during_the_round_waits() {
        let (server, acme) = due(&["alice"]).await;
        let (d, store) = (server.deletions(), server.accounts_for_test());
        let request = store.pending_deletions().await.unwrap().remove(0);
        let today = d.now() / DAY_SECS;
        let device = DeviceAddr::new("acme/alice", 1);
        d.directory()
            .register(&device, vec![1; 32], b"bundle".to_vec());
        d.signs.connected(&device);
        d.carry_out(&request, today).await.unwrap();
        let state = store.deletion_state(&acme, "alice").await.unwrap();
        assert!(matches!(state, Waiting { .. }), "{state:?}");

        d.signs.kept().connected.clear();
        d.signs.phone_changed("acme/alice");
        d.carry_out(&request, today).await.unwrap();
        assert!(store.retired().await.unwrap().is_empty(), "a move");
        d.signs.kept().changed.clear();
        d.signs.kept().opened.insert("acme/alice".into());
        d.carry_out(&request, today).await.unwrap();
        assert!(store.retired().await.unwrap().is_empty(), "an opening");

        d.signs.kept().opened.clear();
        d.carry_out(&request, today).await.unwrap();
        assert_eq!(store.retired().await.unwrap().len(), 1);
    }

    /// A connection that can't stop a request doesn't put its day off either,
    /// or a device that is not the phone could keep the account for ever.
    #[tokio::test]
    async fn only_a_connection_that_could_stop_a_request_delays_it() {
        for says_opened in [false, true] {
            let (server, acme) = due(&["alice"]).await;
            let (d, store) = (server.deletions(), server.accounts_for_test());
            let device = DeviceAddr::new("acme/alice", 1);
            if says_opened {
                // Bound, so it would count for an app that says nothing.
                d.directory()
                    .register(&device, vec![1; 32], b"bundle".to_vec());
                store.opened(&acme, "alice").await.unwrap();
                store
                    .request_deletion("acme", "alice", PASSWORD, 0)
                    .await
                    .unwrap();
            }
            let request = store.pending_deletions().await.unwrap().remove(0);
            assert_eq!(request.says_opened, says_opened);
            d.signs.connected(&device);
            d.carry_out(&request, d.now() / DAY_SECS).await.unwrap();
            assert_eq!(store.retired().await.unwrap().len(), 1, "{says_opened}");
        }
    }

    /// The phone is told "deleted" only once a crash can't undo it.
    #[tokio::test]
    async fn an_account_that_could_not_be_saved_is_not_called_deleted() {
        let dir = std::env::temp_dir().join(format!("tacenta-unsaved-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (server, acme) = due_in(Some(dir.clone()), &["alice"]).await;
        // A directory where the file goes: the rename onto it fails.
        std::fs::create_dir_all(dir.join(crate::ACCOUNTS_SNAPSHOT).join("full")).unwrap();
        let hers = device_hash(&[1; 32]);
        let outcome = server
            .deletions()
            .delete("acme/alice", &acme, "alice", &hers)
            .await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(outcome, ProvisionOutcome::ServerError);
    }

    /// An opening of the old phone that is still to be stored goes with the
    /// move, or the new phone's app would seem to say when it is opened.
    #[tokio::test]
    async fn a_move_drops_the_old_phones_opening() {
        let (server, _) = due(&["alice"]).await;
        let (d, store) = (server.deletions(), server.accounts_for_test());
        d.failing.store(true, Ordering::SeqCst);
        d.opened("acme/alice").await.unwrap_err();
        d.signs.phone_changed("acme/alice");
        d.failing.store(false, Ordering::SeqCst);
        store
            .postpone_all_deletions(d.now() / DAY_SECS)
            .await
            .unwrap();
        d.round().await;
        let waiting = store.pending_deletions().await.unwrap();
        assert!(!waiting[0].says_opened);
    }

    /// A move to a new phone that is still to be stored goes before that
    /// phone's opening, or it would undo it.
    #[tokio::test]
    async fn an_opening_comes_after_the_move_to_its_phone() {
        let (server, _) = due(&["alice"]).await;
        let (d, store) = (server.deletions(), server.accounts_for_test());
        d.signs.phone_changed("acme/alice");
        d.opened("acme/alice").await.unwrap();
        d.round().await;
        store
            .request_deletion("acme", "alice", PASSWORD, 0)
            .await
            .unwrap();
        assert!(store.pending_deletions().await.unwrap()[0].says_opened);
    }

    /// The hash names the key, under a label that nothing else hashes with.
    #[test]
    fn a_device_hash_is_labelled_sha_256() {
        let plain = ring::digest::digest(&ring::digest::SHA256, &[1; 32]);
        assert_ne!(device_hash(&[1; 32])[..], *plain.as_ref());
        assert_ne!(device_hash(&[1; 32]), device_hash(&[2; 32]));
        let labelled = [&b"tacenta:retired-device:v1\xff"[..], &[1; 32]].concat();
        let labelled = ring::digest::digest(&ring::digest::SHA256, &labelled);
        assert_eq!(device_hash(&[1; 32])[..], *labelled.as_ref());
    }
}
