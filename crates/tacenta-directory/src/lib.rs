//! A directory of public key material.
//!
//! Devices register their public identity key and prekey bundle here so
//! others can find them: a client looks up a peer's bundle to open an
//! encrypted session, and the server looks up a device's identity key to
//! authenticate its connection. Everything stored is *public* — no
//! secrets, no message contents, no cryptography in this crate. It holds
//! opaque blobs (the client does the serialization and the crypto), so,
//! like the relay, it never touches a private key or a plaintext.
//!
//! In-memory today; a persistent, networked directory service is later
//! work.
//!
//! Registration trust here is *trust on first use*: the first registration
//! of a device address binds it to an identity key, and that binding is
//! sticky — a later registration must present the same identity key (it
//! may refresh the prekey bundle) or it is rejected. So an address cannot
//! be silently reassigned to a different identity, and a live registration
//! cannot be hijacked by a third party. This is the crypto-free half of
//! the trust model (a byte comparison); the other half — proving the
//! registrant holds the private key for the identity it submits — is
//! cryptographic and belongs to the caller admitting the registration
//! (decision record 0019). Authorized identity *rotation* (replacing the
//! bound key, signed by the old one) is deliberately not offered yet.

use std::collections::{HashMap, HashSet, VecDeque};
use tacenta_relay::DeviceAddr;

mod journal;
mod persist;
mod protocol;

pub use journal::{Change, ChangeSink};
mod registration_limit;
pub use protocol::{
    DirRequest, DirResponse, decode_dir_request, decode_dir_response, encode_dir_request,
    encode_dir_response,
};
pub use registration_limit::{
    DEFAULT_LOOKUPS_PER_WINDOW, DEFAULT_MAX_PER_WINDOW, RegistrationLimiter,
};

// The trust-on-first-use registration decision and the rotation decision live
// in the leaf `tacenta-directory-core` crate as pure functions of one device's
// current binding — the part a Charon/Aeneas refinement translates and proves.
// `Directory` below is the container glue around them. `Registration` /
// `Rotation` are re-exported so this crate's public API is unchanged.
pub use tacenta_directory_core::{Registration, Rotation, register_core, rotate_core};

/// The outcome of setting a device's recovery key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deposit {
    /// The bundles became the device's pool, replacing what was left; the
    /// count is the pool's new depth.
    Deposited(usize),
    /// The presented identity is not the one bound to this address, so the
    /// deposit was refused. Anyone may *fetch* a bundle; only the device may
    /// stock the pool it is served from.
    Rejected,
    /// The address is not registered, so there is no pool to stock.
    Unregistered,
}

/// What a dispensing lookup returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoverySet {
    /// The recovery key was stored (or replaced).
    Set,
    /// The address is not registered — no binding to attach recovery to.
    Unregistered,
}

/// A device's published public material: its identity key, its current
/// prekey bundle, and a pool of one-time bundles, all as the opaque bytes
/// the client produced.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Entry {
    identity: Vec<u8>,
    /// Served when the pool is empty. Carries no one-time prekey, which is
    /// sound: the signed prekey and the KEM prekey are multi-use by design
    /// (decision 0050).
    bundle: Vec<u8>,
    /// Complete bundles, each carrying a distinct one-time prekey, each
    /// served at most once (decision 0074).
    ///
    /// **A pool of whole bundles rather than of bare prekeys**, which is a
    /// refinement of what 0074 wrote and the record says why: splicing a
    /// prekey into a stored bundle would make the directory parse and rebuild
    /// a cryptographic blob, and it holds opaque bytes precisely so it cannot
    /// (decision 0018). Whole bundles keep it from ever looking inside, work
    /// for either provider's format, and dispense the one-time curve prekey
    /// and the one-time KEM prekey together, which is what open-tacenta needs
    /// and a bare-prekey pool would have had to special-case.
    pool: VecDeque<Vec<u8>>,
}

/// The directory: a lookup from device to its published material, a
/// per-user index of devices (for multi-device fan-out), and an optional
/// per-device recovery key. The recovery key is stored separately from the
/// entry because it is orthogonal — set and used rarely, and not every
/// device has one — so `register` / `rotate` need not carry it.
#[derive(Debug, Default)]
pub struct Directory {
    entries: HashMap<DeviceAddr, Entry>,
    devices: HashMap<String, Vec<u32>>,
    recovery: HashMap<DeviceAddr, Vec<u8>>,
    /// The highest persisted-state generation the directory has witnessed for
    /// each device — the anti-rollback anchor of decision 0078.
    ///
    /// **Stored here, apart from the `Entry`, on purpose.** `register` rebuilds
    /// the entry on every refresh (a reconnecting client refreshes), which would
    /// reset a generation held inside it to zero and blind the rollback check
    /// exactly when a client reconnects. The generation is orthogonal to the
    /// identity binding — the same reason `recovery` lives apart — so it lives
    /// apart too, untouched by `register`, and only [`Directory::witness`]
    /// reads or advances it. Monotone: it never decreases while the device is
    /// bound.
    generations: HashMap<DeviceAddr, u64>,
    /// The highest generation each device has *signed* for, with its record
    /// (decision 0163): the anchor of [`Directory::witness_record`]. Apart from
    /// `generations`, which answers clients that predate records, so that an
    /// unsigned anchor never stands behind a signed verdict. Like
    /// `generations`, untouched by `register`, cleared by `rotate`, and it
    /// never decreases otherwise.
    records: HashMap<DeviceAddr, (u64, Vec<u8>)>,
    /// Each account's device list record (decision 0162): the current signed
    /// list and its key log, opaque here. Keyed by the user handle. The
    /// transport has the server check a publication before it is stored;
    /// contacts check every list themselves, so nothing rests on this store's
    /// honesty.
    lists: HashMap<String, Vec<u8>>,
    /// The highest device number ever bound under each user handle (decision
    /// 0162, G1), so a number the server hands out is never handed out again,
    /// even after the device it named is unbound. Only ever increases, until
    /// [`Directory::retire`] drops it with the handle, which then gets no
    /// number at all.
    highest_device: HashMap<String, u32>,
    /// Handles of deleted accounts (decision 0177). Nothing is bound or
    /// stored under one again. In memory only, never in a snapshot or the
    /// journal: the accounts store holds the truth, and the server retires
    /// each name again at start.
    retired: HashSet<String>,
    /// Told of every change as it is made, under the same `&mut self`, so the
    /// server can write it to its journal before it replies (crash
    /// durability). None in tests and when nothing is persisted.
    sink: journal::Sink,
}

/// The verdict of witnessing a device's presented persisted-state generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    /// At or ahead of the highest generation seen. The state is current;
    /// resume normally.
    Fresh,
    /// Below the highest generation already seen for this device: an older
    /// state is being presented. Decision 0078's rollback signal — the client
    /// keeps its identity and discards its sessions rather than resuming a
    /// ratchet from a rewound point.
    RolledBack,
    /// No binding exists to witness against. A client witnesses only after
    /// registering, so this is a misuse or an unknown device rather than a
    /// normal outcome.
    Unregistered,
}

/// The verdict of witnessing a device's generation with its signed record
/// (decision 0163).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// At or ahead of the highest record held; the presented record is now
    /// the one held.
    Fresh,
    /// Below the highest record held, which is returned as the proof: the
    /// device signed `record` for `generation`, so a copy of it was there.
    Older { generation: u64, record: Vec<u8> },
    /// No binding exists to witness against.
    Unregistered,
}

/// The rollback decision, as a pure function of the highest generation stored
/// and the one offered. Fresh iff the offer does not go backwards; the returned
/// `u64` is the new highest, which never decreases.
///
/// **Tested, not yet Lean-refined.** `register_core`/`rotate_core` live in
/// `tacenta-directory-core` and are mechanically refined to the spec. This rule
/// belongs there too and should move once it carries a matching Lean lemma;
/// until then it is a monotone-max the tests pin, kept in the glue crate so it
/// does not perturb the refined core's translation. (`docs/decisions/0078`.)
fn witness_core(stored: Option<u64>, offered: u64) -> (Witness, u64) {
    match stored {
        None => (Witness::Fresh, offered),
        Some(highest) if offered >= highest => (Witness::Fresh, offered),
        Some(highest) => (Witness::RolledBack, highest),
    }
}

impl Directory {
    pub fn new() -> Directory {
        Directory::default()
    }

    /// Whether this device already has a binding. Used by the registration
    /// throttle (0079) to tell a *new* handle from a re-confirm: only a new
    /// binding is rate-limited, so a returning client is never throttled out of
    /// its own handle.
    pub fn contains_device(&self, device: &DeviceAddr) -> bool {
        self.entries.contains_key(device)
    }

    /// Remove everything held for `handle`, a deleted account, and refuse
    /// the handle from now on (decision 0177). Returns the identity keys its
    /// devices were bound to, by device number; empty when the handle held
    /// nothing or was retired before.
    ///
    /// Not recorded in the journal: replay can bring the handle back, so the
    /// server retires every deleted name again after it replays.
    pub fn retire(&mut self, handle: &str) -> Vec<Vec<u8>> {
        // Retired before: every change since was refused, so nothing is left
        // to look for.
        if !self.retired.insert(handle.to_owned()) {
            return Vec::new();
        }
        // Each map is searched, not only the devices the index names, so
        // nothing left behind by a device without a binding stays.
        let mut held: Vec<(u32, Vec<u8>)> = self
            .entries
            .extract_if(|device, _| device.user == handle)
            .map(|(device, entry)| (device.device, entry.identity))
            .collect();
        held.sort_unstable();
        self.recovery.retain(|device, _| device.user != handle);
        self.generations.retain(|device, _| device.user != handle);
        self.records.retain(|device, _| device.user != handle);
        self.devices.remove(handle);
        self.lists.remove(handle);
        self.highest_device.remove(handle);
        held.into_iter().map(|(_, identity)| identity).collect()
    }

    /// Whether `handle` belonged to a deleted account
    /// ([`retire`](Directory::retire)).
    pub fn is_retired(&self, handle: &str) -> bool {
        self.retired.contains(handle)
    }

    /// Publish a device's identity key and prekey bundle (both opaque
    /// bytes), under trust on first use. The first registration of an
    /// address binds it to `identity` and returns `Registered`. A later
    /// registration presenting the same `identity` refreshes the bundle
    /// and returns `Refreshed`; one presenting a different `identity`
    /// changes nothing and returns `Rejected`, as does any registration
    /// under a retired handle.
    pub fn register(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
    ) -> Registration {
        // In front of the modelled rule, which knows no retired handles.
        if self.is_retired(&device.user) {
            return Registration::Rejected;
        }
        let change = self.sink.wants().then(|| Change::Register {
            device: device.clone(),
            identity: identity.clone(),
            bundle: bundle.clone(),
        });
        let outcome = self.register_unrecorded(device, identity, bundle);
        if matches!(outcome, Registration::Registered | Registration::Refreshed) {
            self.sink.record(change);
        }
        outcome
    }

    fn register_unrecorded(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
    ) -> Registration {
        let current = self.entries.get(device).map(|e| e.identity.clone());
        let (outcome, binding) = register_core(current, identity);
        match outcome {
            // Trust on first use rejected the change; `binding` is the
            // unchanged existing key, so there is nothing to store.
            Registration::Rejected => Registration::Rejected,
            // Refresh: same key, new bundle — replace the entry, leave the
            // device index alone (the device is already indexed).
            Registration::Refreshed => {
                // A new bundle carries a new signed prekey, so every pooled
                // bundle built against the old one is stale: replacing it
                // is decision 0074's rotation rule. The same bundle again
                // (a device signing in from its saved state) changes no key,
                // so the pool it stocked stays (decision 0165).
                let pool = match self.entries.remove(device) {
                    Some(old) if old.bundle == bundle => old.pool,
                    _ => VecDeque::new(),
                };
                self.entries.insert(
                    device.clone(),
                    Entry {
                        identity: binding,
                        bundle,
                        pool,
                    },
                );
                Registration::Refreshed
            }
            // Fresh registration: index the new device, then store the entry.
            Registration::Registered => {
                let highest = self.highest_device.entry(device.user.clone()).or_default();
                *highest = (*highest).max(device.device);
                let list = self.devices.entry(device.user.clone()).or_default();
                if !list.contains(&device.device) {
                    list.push(device.device);
                    list.sort_unstable();
                }
                self.entries.insert(
                    device.clone(),
                    Entry {
                        identity: binding,
                        bundle,
                        // A new bundle carries a new signed prekey, so every
                        // pooled bundle built against the old one is stale.
                        // Replacing rather than keeping is decision 0074's
                        // rotation rule.
                        pool: VecDeque::new(),
                    },
                );
                Registration::Registered
            }
        }
    }

    /// Replace the identity key and prekey bundle bound to `device` — the
    /// authorized-rotation path, as opposed to `register`'s trust on first
    /// use. The caller must have verified that the change is authorized by
    /// the *currently bound* key before calling (key continuity), exactly
    /// as it verifies possession before `register`; the directory performs
    /// only the crypto-free replacement, and only for an address that is
    /// already bound. Rotating an unregistered address, or one under a
    /// retired handle, changes nothing.
    pub fn rotate(
        &mut self,
        device: &DeviceAddr,
        new_identity: Vec<u8>,
        new_bundle: Vec<u8>,
    ) -> Rotation {
        if self.is_retired(&device.user) {
            return Rotation::Unregistered;
        }
        let change = self.sink.wants().then(|| Change::Rotate {
            device: device.clone(),
            identity: new_identity.clone(),
            bundle: new_bundle.clone(),
        });
        let outcome = self.rotate_unrecorded(device, new_identity, new_bundle);
        if matches!(outcome, Rotation::Rotated) {
            self.sink.record(change);
        }
        outcome
    }

    fn rotate_unrecorded(
        &mut self,
        device: &DeviceAddr,
        new_identity: Vec<u8>,
        new_bundle: Vec<u8>,
    ) -> Rotation {
        let current = self.entries.get(device).map(|e| e.identity.clone());
        let (outcome, binding) = rotate_core(current, new_identity);
        match (outcome, binding) {
            (Rotation::Rotated, Some(identity)) => {
                self.entries.insert(
                    device.clone(),
                    Entry {
                        identity,
                        bundle: new_bundle,
                        // Rotation replaces the identity as well as the
                        // bundle, so the pool is doubly stale.
                        pool: VecDeque::new(),
                    },
                );
                // Rotation is a fresh trust epoch, so the rollback anchor resets
                // Without this, a generation anchor an attacker poisoned
                // to u64::MAX under the old key would outlive the rotation and
                // keep the recovered device rolled back on every reconnect —
                // rotation is the recovery path from that poisoning, and it must
                // actually recover.
                self.generations.remove(device);
                self.records.remove(device);
                Rotation::Rotated
            }
            // Unregistered: no binding to replace, nothing stored.
            _ => Rotation::Unregistered,
        }
    }

    /// Attach (or replace) a recovery key for `device` — a key whose private
    /// half the owner keeps offline, so it survives the loss of the identity
    /// key. The caller must have verified that this is authorized by the
    /// *currently bound* identity key (as for `rotate`); the directory only
    /// stores the bytes, and only for an address that is already bound.
    /// Recovery then goes through `rotate`, authorized by this key.
    pub fn set_recovery(&mut self, device: &DeviceAddr, key: Vec<u8>) -> RecoverySet {
        if self.is_retired(&device.user) || !self.entries.contains_key(device) {
            return RecoverySet::Unregistered;
        }
        if self.sink.wants() {
            self.sink.record(Some(Change::SetRecovery {
                device: device.clone(),
                key: key.clone(),
            }));
        }
        self.recovery.insert(device.clone(), key);
        RecoverySet::Set
    }

    /// A device's recovery key bytes, if one is set. The admitting server
    /// verifies a recovery authorization against this before rotating.
    pub fn recovery_key(&self, device: &DeviceAddr) -> Option<&[u8]> {
        self.recovery.get(device).map(Vec::as_slice)
    }

    /// A device's public identity key bytes, for authenticating its
    /// connection. `None` if the device is not registered.
    pub fn identity(&self, device: &DeviceAddr) -> Option<&[u8]> {
        self.entries.get(device).map(|e| e.identity.as_slice())
    }

    /// Witness a device's presented persisted-state `generation`, the
    /// anti-rollback anchor of decision 0078. Unsigned: kept for clients
    /// released before decision 0163, which use
    /// [`witness_record`](Directory::witness_record) instead.
    ///
    /// Records the highest generation seen for the device and reports whether
    /// this one goes backwards. The stored value only ever increases, so a
    /// later, genuine state advances it and an older, replayed state is caught
    /// as [`Witness::RolledBack`]. Possession of the device's identity key is
    /// proven at the transport before this is reached — the same gate `register`
    /// sits behind — so only the device that owns the binding can advance its
    /// own anchor.
    ///
    /// Only a registered device can be witnessed; an unknown one returns
    /// [`Witness::Unregistered`], which also bounds this map to devices that
    /// exist rather than to anything an unauthenticated caller names.
    pub fn witness(&mut self, device: &DeviceAddr, generation: u64) -> Witness {
        self.witness_with_highest(device, generation).0
    }

    /// [`witness`](Directory::witness), also returning the highest generation
    /// recorded for the device after this witness (decision 0078, decision 3b
    /// rule 4), so a client told `RolledBack` can adopt that generation in the
    /// same round trip. The highest is `0` for an unregistered device, where
    /// nothing is recorded.
    pub fn witness_with_highest(&mut self, device: &DeviceAddr, generation: u64) -> (Witness, u64) {
        if self.is_retired(&device.user) || !self.entries.contains_key(device) {
            return (Witness::Unregistered, 0);
        }
        let (verdict, highest) = witness_core(self.generations.get(device).copied(), generation);
        if self.generations.get(device) != Some(&highest) {
            self.sink.record(self.sink.wants().then(|| Change::Witness {
                device: device.clone(),
                generation: highest,
            }));
        }
        self.generations.insert(device.clone(), highest);
        (verdict, highest)
    }

    /// Witness a device's presented `generation` together with `record`, the
    /// device's signature over its generation record (decision 0163).
    ///
    /// The caller has verified possession of the bound identity over the
    /// connection's challenge and that `record` verifies under it; this crate
    /// holds no cryptography. Keeps the record of the highest generation
    /// presented and returns it with every [`Recorded::Older`], so a client
    /// can check the verdict instead of trusting it. A record for an equal
    /// generation replaces the one held.
    pub fn witness_record(
        &mut self,
        device: &DeviceAddr,
        generation: u64,
        record: Vec<u8>,
    ) -> Recorded {
        if self.is_retired(&device.user) || !self.entries.contains_key(device) {
            return Recorded::Unregistered;
        }
        if let Some((highest, held)) = self.records.get(device)
            && generation < *highest
        {
            return Recorded::Older {
                generation: *highest,
                record: held.clone(),
            };
        }
        self.sink.record(self.sink.wants().then(|| Change::Record {
            device: device.clone(),
            generation,
            record: record.clone(),
        }));
        self.records.insert(device.clone(), (generation, record));
        Recorded::Fresh
    }

    /// The device number to give `user`'s next device (decision 0162, G1):
    /// one above the highest ever bound under the handle, so no number is
    /// reused. `None` once 255 is used, the most a device address carries, and
    /// for a retired handle.
    pub fn next_device(&self, user: &str) -> Option<u32> {
        if self.is_retired(user) {
            return None;
        }
        let next = self.highest_device.get(user).copied().unwrap_or(0) + 1;
        (next <= 255).then_some(next)
    }

    /// Restore a handle's highest device number on load, never lowering it.
    pub(crate) fn restore_highest_device(&mut self, user: &str, highest: u32) {
        let h = self.highest_device.entry(user.to_owned()).or_default();
        *h = (*h).max(highest);
    }

    /// The device list record stored for `user` (decision 0162), if any.
    pub fn list(&self, user: &str) -> Option<&[u8]> {
        self.lists.get(user).map(Vec::as_slice)
    }

    /// Whether `user` has a device list. Such a handle's keys change only
    /// through its list, so the transport refuses `Rotate`, `SetRecovery` and
    /// `Recover` for it (gap G5).
    pub fn has_list(&self, user: &str) -> bool {
        self.lists.contains_key(user)
    }

    /// Store `record` as `user`'s device list record, replacing any. The
    /// caller has had the server accept it (this crate holds no
    /// cryptography). Only a user with a registered device has a list, which
    /// bounds the map to handles that exist, and never a retired one; `false`
    /// stores nothing.
    pub fn set_list(&mut self, user: &str, record: Vec<u8>) -> bool {
        if self.is_retired(user) || !self.devices.get(user).is_some_and(|d| !d.is_empty()) {
            return false;
        }
        self.sink.record(self.sink.wants().then(|| Change::List {
            user: user.to_owned(),
            record: record.clone(),
        }));
        self.lists.insert(user.to_owned(), record);
        true
    }

    /// Restore a list record on load, unchecked, like
    /// [`restore_record`](Directory::restore_record).
    pub(crate) fn restore_list(&mut self, user: &str, record: Vec<u8>) {
        self.lists.insert(user.to_owned(), record);
    }

    /// Restore a held record on load (decision 0163), like
    /// [`restore_generation`](Directory::restore_generation).
    pub(crate) fn restore_record(&mut self, device: &DeviceAddr, generation: u64, record: Vec<u8>) {
        self.records.insert(device.clone(), (generation, record));
    }

    /// The highest generation witnessed for a device. Test-only: snapshotting
    /// iterates the map directly, and no shipping path reads a single device's
    /// anchor back.
    #[cfg(test)]
    pub(crate) fn generation(&self, device: &DeviceAddr) -> Option<u64> {
        self.generations.get(device).copied()
    }

    /// Restore a witnessed generation on load, without the monotone check —
    /// the snapshot is trusted, and this is the value the check will run
    /// against next.
    pub(crate) fn restore_generation(&mut self, device: &DeviceAddr, generation: u64) {
        self.generations.insert(device.clone(), generation);
    }

    /// Stock a device's one-time bundle pool (decision 0074).
    ///
    /// Each entry is a complete bundle carrying a one-time prekey that no
    /// other entry carries, produced by the device itself. `identity` must be
    /// the key currently bound to the address: anyone may *fetch* a bundle,
    /// but only the device may stock the pool it is served from, or a third
    /// party could feed prekeys it holds the private halves of.
    ///
    /// Replaces the pool rather than adding to it (decision 0165). A device
    /// keeps each key it offered only until a later deposit retires it, and
    /// keeps a bounded number of retired keys (decision 0161), so a pool that
    /// outlived its deposit could hand out keys the device no longer holds.
    /// Every deposit therefore retires the pool before it, whether or not a
    /// registration emptied it first.
    pub fn deposit_prekeys(
        &mut self,
        device: &DeviceAddr,
        identity: &[u8],
        bundles: Vec<Vec<u8>>,
    ) -> Deposit {
        if self.is_retired(&device.user) {
            return Deposit::Unregistered;
        }
        let Some(entry) = self.entries.get_mut(device) else {
            return Deposit::Unregistered;
        };
        if entry.identity != identity {
            return Deposit::Rejected;
        }
        if self.sink.wants() {
            self.sink.record(Some(Change::Deposit {
                device: device.clone(),
                identity: identity.to_vec(),
                bundles: bundles.clone(),
            }));
        }
        let entry = self.entries.get_mut(device).expect("checked above");
        entry.pool = bundles.into();
        Deposit::Deposited(entry.pool.len())
    }

    /// How many one-time bundles remain for `device`. What a client polls to
    /// decide whether to replenish, and what a test asserts on.
    pub fn pool_depth(&self, device: &DeviceAddr) -> usize {
        self.entries.get(device).map_or(0, |e| e.pool.len())
    }

    /// Take a bundle for a peer opening a session, consuming a one-time
    /// bundle if one remains (decision 0074).
    ///
    /// **This is the dispensing lookup, and the only one a peer should get.**
    /// It removes what it returns, so two callers cannot be handed the same
    /// one-time prekey. When the pool is empty it falls back to the stored
    /// multi-use bundle, which is sound rather than an error: the signed
    /// prekey and the KEM prekey are multi-use by design (decision 0050), and
    /// only the extra forward secrecy of a one-time key is lost.
    ///
    /// **The atomicity is the substance of 0074**, and here it is structural:
    /// `&mut self` means the borrow checker will not let a read and a write
    /// straddle anything, and the server holds the directory behind a mutex,
    /// so the pop is indivisible. A read-then-write dispenser would serve
    /// duplicates under concurrency, which is the defect this closes wearing
    /// a server's hat rather than a client's.
    pub fn take_bundle(&mut self, device: &DeviceAddr) -> Option<Vec<u8>> {
        // Dispensing a one-time bundle is a change, and the one that matters
        // most after a crash: restored into the pool, it could be handed out
        // twice. Recorded before it leaves.
        if self.entries.get(device).is_some_and(|e| !e.pool.is_empty()) {
            self.sink.record(self.sink.wants().then(|| Change::Take {
                device: device.clone(),
            }));
        }
        let entry = self.entries.get_mut(device)?;
        Some(match entry.pool.pop_front() {
            Some(one_time) => one_time,
            None => entry.bundle.clone(),
        })
    }

    /// Send every later change to `sink` (crash durability: the server's
    /// journal). Set after restoring, so a restore is not recorded again.
    pub fn record_changes(&mut self, sink: std::sync::Arc<dyn ChangeSink>) {
        self.sink = journal::Sink(Some(sink));
    }

    /// Apply a recorded change, as replay after a restart does. Unrecorded:
    /// it is already in the journal.
    pub fn apply(&mut self, change: Change) {
        let sink = std::mem::take(&mut self.sink);
        match change {
            Change::Register {
                device,
                identity,
                bundle,
            } => {
                self.register(&device, identity, bundle);
            }
            Change::Rotate {
                device,
                identity,
                bundle,
            } => {
                self.rotate(&device, identity, bundle);
            }
            Change::SetRecovery { device, key } => {
                self.set_recovery(&device, key);
            }
            Change::Witness { device, generation } => {
                self.witness_with_highest(&device, generation);
            }
            Change::Record {
                device,
                generation,
                record,
            } => {
                self.witness_record(&device, generation, record);
            }
            Change::Deposit {
                device,
                identity,
                bundles,
            } => {
                self.deposit_prekeys(&device, &identity, bundles);
            }
            Change::Take { device } => {
                self.take_bundle(&device);
            }
            Change::List { user, record } => {
                self.set_list(&user, record);
            }
        }
        self.sink = sink;
    }

    /// A device's published prekey bundle bytes **without dispensing**.
    ///
    /// The multi-use fallback as stored, for callers that need to see what is
    /// published without consuming anything: persistence, diagnostics, tests.
    /// A peer opening a session wants [`take_bundle`](Self::take_bundle) instead; this one hands
    /// the same bytes to everybody, which is what decision 0074 exists to stop
    /// happening on the session path. `None` if the device is not registered.
    pub fn bundle(&self, device: &DeviceAddr) -> Option<&[u8]> {
        self.entries.get(device).map(|e| e.bundle.as_slice())
    }

    /// The device ids registered for a user, sorted. Empty for an unknown user.
    ///
    /// **Nothing calls this yet.** It said "a sender fans a message out to all
    /// of these", which described an intention rather than a behaviour: the
    /// client's `send` takes a single `DeviceAddr`, so a message reaches the one
    /// device the caller named and no other. The index is here and the fan-out
    /// is not. See the backlog.
    pub fn devices_of(&self, user: &str) -> &[u32] {
        self.devices.get(user).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_witness_is_monotone_and_catches_a_rollback() {
        let bob = DeviceAddr::new("+bob", 1);
        let mut dir = Directory::new();

        // An unregistered device cannot be witnessed.
        assert_eq!(dir.witness(&bob, 5), Witness::Unregistered);

        dir.register(&bob, b"bob-id".to_vec(), b"bundle".to_vec());

        // First witness sets the anchor; equal and higher stay fresh.
        assert_eq!(dir.witness(&bob, 5), Witness::Fresh);
        assert_eq!(dir.witness(&bob, 5), Witness::Fresh);
        assert_eq!(dir.witness(&bob, 7), Witness::Fresh);

        // A lower generation is a rollback, and the anchor does not drop.
        assert_eq!(dir.witness(&bob, 6), Witness::RolledBack);
        assert_eq!(dir.generation(&bob), Some(7), "the anchor never decreases");
        // ...so even after the rollback attempt, 7 is still the floor.
        assert_eq!(dir.witness(&bob, 6), Witness::RolledBack);
        assert_eq!(dir.witness(&bob, 8), Witness::Fresh);
        // The highest comes back with the verdict, and it is the new anchor.
        assert_eq!(dir.witness_with_highest(&bob, 3), (Witness::RolledBack, 8));
        assert_eq!(dir.witness_with_highest(&bob, 9), (Witness::Fresh, 9));
        assert_eq!(
            dir.witness_with_highest(&DeviceAddr::new("+nobody", 1), 4),
            (Witness::Unregistered, 0)
        );
    }

    /// Decision 0163: the record of the highest generation is kept and comes
    /// back with every older verdict; a refresh keeps it, a rotation clears
    /// it, and the unsigned anchor plays no part.
    #[test]
    fn the_highest_record_is_kept_and_shown_with_an_older_verdict() {
        let bob = DeviceAddr::new("+bob", 1);
        let mut dir = Directory::new();
        assert_eq!(
            dir.witness_record(&bob, 1, b"r1".to_vec()),
            Recorded::Unregistered
        );
        dir.register(&bob, b"bob-id".to_vec(), b"bundle".to_vec());
        assert_eq!(dir.witness(&bob, 50), Witness::Fresh); // unsigned anchor
        assert_eq!(dir.witness_record(&bob, 5, b"r5".to_vec()), Recorded::Fresh);
        assert_eq!(
            dir.witness_record(&bob, 5, b"r5b".to_vec()),
            Recorded::Fresh
        );
        assert_eq!(dir.witness_record(&bob, 9, b"r9".to_vec()), Recorded::Fresh);
        let older = Recorded::Older {
            generation: 9,
            record: b"r9".to_vec(),
        };
        assert_eq!(dir.witness_record(&bob, 8, b"r8".to_vec()), older);
        assert_eq!(dir.witness_record(&bob, 0, Vec::new()), older);
        dir.register(&bob, b"bob-id".to_vec(), b"newer".to_vec());
        assert_eq!(dir.witness_record(&bob, 8, b"r8".to_vec()), older);
        dir.rotate(&bob, b"new-id".to_vec(), b"bundle".to_vec());
        assert_eq!(dir.witness_record(&bob, 1, b"r1".to_vec()), Recorded::Fresh);
    }

    #[test]
    fn a_refresh_does_not_reset_the_witnessed_generation() {
        // A reconnecting client refreshes its registration; the anchor must
        // survive that, or a rollback would go undetected right after reconnect.
        let bob = DeviceAddr::new("+bob", 1);
        let mut dir = Directory::new();
        dir.register(&bob, b"bob-id".to_vec(), b"bundle".to_vec());
        assert_eq!(dir.witness(&bob, 9), Witness::Fresh);

        // Refresh (same identity, new bundle) rebuilds the Entry.
        assert_eq!(
            dir.register(&bob, b"bob-id".to_vec(), b"newer-bundle".to_vec()),
            Registration::Refreshed
        );

        // The anchor is intact: an old generation is still a rollback.
        assert_eq!(dir.generation(&bob), Some(9));
        assert_eq!(dir.witness(&bob, 4), Witness::RolledBack);
    }

    #[test]
    fn rotation_resets_the_witnessed_generation() {
        // A rotation is a fresh trust epoch: the anchor must reset, or a
        // poisoned one (say u64::MAX) would outlive the rotation and keep a
        // recovered device permanently rolled back.
        let bob = DeviceAddr::new("+bob", 1);
        let mut dir = Directory::new();
        dir.register(&bob, b"old-id".to_vec(), b"bundle".to_vec());
        assert_eq!(dir.witness(&bob, u64::MAX), Witness::Fresh); // anchor poisoned
        assert_eq!(dir.witness(&bob, 1), Witness::RolledBack);

        // Rotate to a new key: the anchor is cleared.
        assert_eq!(
            dir.rotate(&bob, b"new-id".to_vec(), b"new-bundle".to_vec()),
            Rotation::Rotated
        );
        assert_eq!(dir.generation(&bob), None, "the anchor resets on rotation");
        // The recovered device witnesses from scratch again.
        assert_eq!(dir.witness(&bob, 1), Witness::Fresh);
    }

    #[test]
    fn register_and_look_up() {
        let mut dir = Directory::new();
        let bob1 = DeviceAddr::new("+bob", 1);
        let bob2 = DeviceAddr::new("+bob", 2);

        assert_eq!(
            dir.register(&bob1, b"bob1-identity".to_vec(), b"bob1-bundle".to_vec()),
            Registration::Registered
        );
        assert_eq!(
            dir.register(&bob2, b"bob2-identity".to_vec(), b"bob2-bundle".to_vec()),
            Registration::Registered
        );

        assert_eq!(dir.identity(&bob1), Some(&b"bob1-identity"[..]));
        assert_eq!(dir.bundle(&bob2), Some(&b"bob2-bundle"[..]));
        assert_eq!(dir.devices_of("+bob"), &[1, 2]);

        // Unknown lookups.
        assert_eq!(dir.identity(&DeviceAddr::new("+nobody", 1)), None);
        assert_eq!(dir.devices_of("+nobody"), &[] as &[u32]);
    }

    #[test]
    fn same_identity_refreshes_the_bundle() {
        let mut dir = Directory::new();
        let bob1 = DeviceAddr::new("+bob", 1);
        dir.register(&bob1, b"bob-identity".to_vec(), b"old-bundle".to_vec());

        // A re-registration under the same identity key refreshes the
        // bundle and does not duplicate the device.
        assert_eq!(
            dir.register(&bob1, b"bob-identity".to_vec(), b"new-bundle".to_vec()),
            Registration::Refreshed
        );
        assert_eq!(dir.bundle(&bob1), Some(&b"new-bundle"[..]));
        assert_eq!(dir.devices_of("+bob"), &[1]);
    }

    #[test]
    fn a_different_identity_cannot_take_a_bound_address() {
        let mut dir = Directory::new();
        let bob1 = DeviceAddr::new("+bob", 1);
        dir.register(&bob1, b"bob-identity".to_vec(), b"bob-bundle".to_vec());

        // Trust on first use: the address is bound to Bob's identity, so a
        // registration presenting a different identity key is rejected and
        // nothing changes.
        assert_eq!(
            dir.register(
                &bob1,
                b"mallory-identity".to_vec(),
                b"mallory-bundle".to_vec()
            ),
            Registration::Rejected
        );
        assert_eq!(dir.identity(&bob1), Some(&b"bob-identity"[..]));
        assert_eq!(dir.bundle(&bob1), Some(&b"bob-bundle"[..]));
    }

    #[test]
    fn rotate_replaces_a_bound_identity() {
        let mut dir = Directory::new();
        let bob1 = DeviceAddr::new("+bob", 1);

        // Rotating an unregistered address does nothing.
        assert_eq!(
            dir.rotate(&bob1, b"new-id".to_vec(), b"new-bundle".to_vec()),
            Rotation::Unregistered
        );
        assert_eq!(dir.identity(&bob1), None);

        // Once bound, rotation replaces the identity key and bundle without
        // disturbing the device index.
        dir.register(&bob1, b"old-id".to_vec(), b"old-bundle".to_vec());
        assert_eq!(
            dir.rotate(&bob1, b"new-id".to_vec(), b"new-bundle".to_vec()),
            Rotation::Rotated
        );
        assert_eq!(dir.identity(&bob1), Some(&b"new-id"[..]));
        assert_eq!(dir.bundle(&bob1), Some(&b"new-bundle"[..]));
        assert_eq!(dir.devices_of("+bob"), &[1]);

        // After rotation the new identity is the bound one: trust on first
        // use now protects it, and re-presenting the old identity via
        // register is rejected.
        assert_eq!(
            dir.register(&bob1, b"old-id".to_vec(), b"old-bundle".to_vec()),
            Registration::Rejected
        );
    }
}

#[cfg(test)]
mod dispensing_tests {
    use super::*;

    fn addr(user: &str, device: u32) -> DeviceAddr {
        DeviceAddr::new(user, device)
    }

    /// The property the whole of decision 0074 exists for: a one-time bundle
    /// is served to at most one peer.
    #[test]
    fn each_one_time_bundle_is_served_once() {
        let mut dir = Directory::new();
        let bob = addr("+bob", 1);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());
        dir.deposit_prekeys(
            &bob,
            b"bob-id",
            vec![b"otp-1".to_vec(), b"otp-2".to_vec(), b"otp-3".to_vec()],
        );

        let served: Vec<Vec<u8>> = (0..3).filter_map(|_| dir.take_bundle(&bob)).collect();
        let mut sorted = served.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 3, "a one-time bundle was served twice");
        assert_eq!(dir.pool_depth(&bob), 0);

        // Exhaustion is a fallback, not an error.
        assert_eq!(dir.take_bundle(&bob), Some(b"fallback".to_vec()));
        assert_eq!(dir.take_bundle(&bob), Some(b"fallback".to_vec()));
    }

    /// Only the bound device may stock the pool it is served from. Otherwise a
    /// third party could feed prekeys whose private halves it holds.
    #[test]
    fn only_the_bound_identity_may_deposit() {
        let mut dir = Directory::new();
        let bob = addr("+bob", 1);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());

        assert_eq!(
            dir.deposit_prekeys(&bob, b"mallory-id", vec![b"evil".to_vec()]),
            Deposit::Rejected
        );
        assert_eq!(dir.pool_depth(&bob), 0);
        assert_eq!(
            dir.deposit_prekeys(&addr("+nobody", 1), b"any", vec![b"x".to_vec()]),
            Deposit::Unregistered
        );
        assert_eq!(
            dir.deposit_prekeys(&bob, b"bob-id", vec![b"good".to_vec()]),
            Deposit::Deposited(1)
        );
    }

    /// A new bundle carries a new signed prekey, so bundles pooled against the
    /// old one are stale and must not be served.
    #[test]
    fn republishing_and_rotating_clear_the_pool() {
        let mut dir = Directory::new();
        let bob = addr("+bob", 1);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());
        dir.deposit_prekeys(&bob, b"bob-id", vec![b"otp".to_vec()]);
        assert_eq!(dir.pool_depth(&bob), 1);

        dir.register(&bob, b"bob-id".to_vec(), b"fresher".to_vec());
        assert_eq!(dir.pool_depth(&bob), 0, "a refresh kept a stale pool");

        dir.deposit_prekeys(&bob, b"bob-id", vec![b"otp".to_vec()]);
        dir.rotate(&bob, b"bob-id-2".to_vec(), b"rotated".to_vec());
        assert_eq!(dir.pool_depth(&bob), 0, "a rotation kept a stale pool");
    }

    /// Decision 0165: the same bundle registered again (a device signing in
    /// from its saved state) changes no key, so the pool it stocked stays,
    /// minus what was handed out. A deposit replaces the pool, so a device
    /// that registers the same bundle and deposits (a connect, a republish
    /// retried) is never served a key from before its deposit.
    #[test]
    fn registering_the_same_bundle_again_keeps_the_pool() {
        let mut dir = Directory::new();
        let bob = addr("+bob", 1);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());
        dir.deposit_prekeys(&bob, b"bob-id", vec![b"otp1".to_vec(), b"otp2".to_vec()]);
        assert_eq!(dir.take_bundle(&bob).as_deref(), Some(&b"otp1"[..]));

        assert_eq!(
            dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec()),
            Registration::Refreshed
        );
        assert_eq!(dir.pool_depth(&bob), 1);
        assert_eq!(dir.take_bundle(&bob).as_deref(), Some(&b"otp2"[..]));
        assert_eq!(dir.take_bundle(&bob).as_deref(), Some(&b"fallback"[..]));

        dir.deposit_prekeys(&bob, b"bob-id", vec![b"old1".to_vec(), b"old2".to_vec()]);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());
        assert_eq!(
            dir.deposit_prekeys(&bob, b"bob-id", vec![b"new".to_vec()]),
            Deposit::Deposited(1)
        );
        assert_eq!(dir.take_bundle(&bob).as_deref(), Some(&b"new"[..]));
        assert_eq!(dir.take_bundle(&bob).as_deref(), Some(&b"fallback"[..]));
    }

    /// Concurrent lookups through the mutex the server actually uses. A
    /// dispenser that is correct single-threaded and duplicates under load has
    /// fixed nothing, which is why this test exists rather than a comment
    /// saying the pop is atomic.
    #[test]
    fn concurrent_lookups_never_serve_the_same_bundle_twice() {
        use std::sync::{Arc, Mutex};

        const POOL: usize = 200;
        const THREADS: usize = 8;

        let mut dir = Directory::new();
        let bob = addr("+bob", 1);
        dir.register(&bob, b"bob-id".to_vec(), b"fallback".to_vec());
        dir.deposit_prekeys(
            &bob,
            b"bob-id",
            (0..POOL).map(|i| format!("otp-{i}").into_bytes()).collect(),
        );

        let dir = Arc::new(Mutex::new(dir));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let dir = Arc::clone(&dir);
                let bob = bob.clone();
                std::thread::spawn(move || {
                    let mut got = Vec::new();
                    for _ in 0..(POOL / THREADS) {
                        let b = dir.lock().expect("directory mutex").take_bundle(&bob);
                        got.push(b.expect("registered"));
                    }
                    got
                })
            })
            .collect();

        let mut all: Vec<Vec<u8>> = handles
            .into_iter()
            .flat_map(|h| h.join().expect("thread panicked"))
            .collect();
        let total = all.len();
        all.sort();
        all.dedup();
        assert_eq!(
            all.len(),
            total,
            "a one-time bundle was served to two peers concurrently"
        );
        assert!(
            !all.contains(&b"fallback".to_vec()),
            "the pool should have covered every request"
        );
    }
}

#[cfg(test)]
mod retire_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Collect(Mutex<Vec<Change>>);
    impl ChangeSink for Collect {
        fn record(&self, change: Change) {
            self.0.lock().unwrap().push(change);
        }
    }

    fn addr(user: &str, device: u32) -> DeviceAddr {
        DeviceAddr::new(user, device)
    }

    fn key(device: &DeviceAddr) -> Vec<u8> {
        format!("id of {device}").into_bytes()
    }

    /// Give `user` two devices with one of everything the directory holds.
    fn fill(dir: &mut Directory, user: &str) {
        for n in [2, 1] {
            let device = addr(user, n);
            dir.register(&device, key(&device), b"bundle".to_vec());
            dir.deposit_prekeys(&device, &key(&device), vec![b"otp".to_vec()]);
            dir.set_recovery(&device, b"recovery".to_vec());
            dir.witness(&device, 5);
            dir.witness_record(&device, 6, b"record".to_vec());
        }
        assert!(dir.set_list(user, b"list".to_vec()));
    }

    /// Retiring a handle leaves the directory as if it had never been there,
    /// and every other handle as it was, one that starts with it included.
    #[test]
    fn retiring_removes_one_handle_and_nothing_else() {
        let others = ["acme/alice", "acme/a", "acme", "acme/al/1", "other/al"];
        let mut without = Directory::new();
        let mut dir = Directory::new();
        for user in others {
            fill(&mut without, user);
            fill(&mut dir, user);
        }
        fill(&mut dir, "acme/al");
        // Left by a device that has no binding any more.
        let gone = addr("acme/al", 9);
        dir.recovery.insert(gone.clone(), b"r".to_vec());
        dir.restore_generation(&gone, 3);
        dir.restore_record(&gone, 3, b"r".to_vec());

        let keys = vec![key(&addr("acme/al", 1)), key(&addr("acme/al", 2))];
        assert_eq!(dir.retire("acme/al"), keys);
        assert!(dir.is_retired("acme/al"));
        assert_eq!(dir.snapshot(), without.snapshot());
        // The index is in no snapshot.
        assert_eq!(dir.devices, without.devices);
        assert!(others.iter().all(|user| !dir.is_retired(user)));

        // Again, and for a handle that held nothing: no keys, no change.
        assert!(dir.retire("acme/al").is_empty());
        assert!(dir.retire("acme/nobody").is_empty());
        assert!(dir.is_retired("acme/nobody"));
        assert_eq!(dir.snapshot(), without.snapshot());

        // The others still work.
        let alice = addr("acme/alice", 1);
        assert_eq!(
            dir.register(&alice, key(&alice), b"new".to_vec()),
            Registration::Refreshed
        );
        assert_eq!(dir.next_device("acme/alice"), Some(3));
    }

    /// Ask for every change under `user`; each must be refused, change
    /// nothing and reach no journal.
    fn refuses_every_change(dir: &mut Directory, user: &str) {
        let sink = Arc::new(Collect::default());
        dir.record_changes(sink.clone());
        let before = dir.snapshot();
        let device = addr(user, 1);
        let id = key(&device);
        assert_eq!(
            dir.register(&device, id.clone(), b"new".to_vec()),
            Registration::Rejected
        );
        assert_eq!(
            dir.register(&addr(user, 3), b"new".to_vec(), b"new".to_vec()),
            Registration::Rejected
        );
        assert_eq!(
            dir.rotate(&device, b"new".to_vec(), b"new".to_vec()),
            Rotation::Unregistered
        );
        assert_eq!(
            dir.set_recovery(&device, b"new".to_vec()),
            RecoverySet::Unregistered
        );
        assert_eq!(dir.witness(&device, 50), Witness::Unregistered);
        assert_eq!(
            dir.witness_with_highest(&device, 50),
            (Witness::Unregistered, 0)
        );
        assert_eq!(
            dir.witness_record(&device, 50, b"new".to_vec()),
            Recorded::Unregistered
        );
        assert_eq!(
            dir.deposit_prekeys(&device, &id, vec![b"new".to_vec()]),
            Deposit::Unregistered
        );
        assert!(!dir.set_list(user, b"new".to_vec()));
        assert_eq!(dir.next_device(user), None);
        assert_eq!(dir.snapshot(), before);
        assert!(sink.0.lock().unwrap().is_empty());
    }

    /// Nothing is bound or stored under a retired handle. Each refusal is
    /// its own: it holds even where the handle's entries are still there, so
    /// none rests on the removal having gone right.
    #[test]
    fn a_retired_handle_is_refused_everywhere() {
        let mut dir = Directory::new();
        fill(&mut dir, "acme/al");
        fill(&mut dir, "acme/alice");
        dir.retired.insert("acme/al".to_owned());
        refuses_every_change(&mut dir, "acme/al");

        let mut dir = Directory::new();
        fill(&mut dir, "acme/al");
        dir.retire("acme/al");
        refuses_every_change(&mut dir, "acme/al");
    }

    /// A start with a snapshot and a journal from before the deletion ends
    /// without the account, whether the server retires the handle before it
    /// replays or after. Neither a snapshot nor the journal names it.
    #[test]
    fn a_restart_does_not_bring_a_retired_handle_back() {
        let sink = Arc::new(Collect::default());
        let mut live = Directory::new();
        fill(&mut live, "acme/alice");
        let old = live.snapshot();
        live.record_changes(sink.clone());
        fill(&mut live, "acme/al");
        let changes = sink.0.lock().unwrap().clone();
        live.retire("acme/al");
        assert_eq!(*sink.0.lock().unwrap(), changes, "not in the journal");
        assert_eq!(live.snapshot(), old);
        assert!(
            !Directory::restore(&live.snapshot())
                .unwrap()
                .is_retired("acme/al"),
            "not in a snapshot"
        );

        for before_replay in [true, false] {
            let mut dir = Directory::restore(&old).unwrap();
            if before_replay {
                dir.retire("acme/al");
            }
            for change in changes.clone() {
                dir.apply(change);
            }
            dir.retire("acme/al");
            assert_eq!(dir.snapshot(), old, "before replay: {before_replay}");
        }
    }
}
