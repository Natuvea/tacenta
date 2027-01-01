//! Checked contacts in the engine (decision 0162, increment 3).
//!
//! With the rules on, a client sends only to an account a person has checked,
//! and opens a session only under a key that account's held list names; it
//! decrypts a message only under such a key, and drops any other before a key
//! is touched. Off by default: until the switch-over release every head runs
//! without them, as v1.14.0 does. Turning them on is the client's own act,
//! never a server's: a per-account switch would let the server choose the
//! weaker path by hiding a list.
//!
//! The records are kept in the sealed state, encrypted like the inbox.

use std::collections::{BTreeMap, BTreeSet};

use tacenta_core::crypto::IdentityEc;
use tacenta_devicelist::{
    ACCOUNT_LEN, Contact, Device, Handover, HandoverBody, ListBody, Published, Refusal, SIG_LEN,
    SignedList,
};

/// Keys an account's lists named before and no longer do, kept per contact
/// so a session under one is refused as retired rather than unknown. Bounded:
/// the oldest is dropped first, and a dropped key is still refused, as
/// unknown.
const RETIRED_KEPT: usize = 16;

/// Messages kept for one person while they are held after a recovery
/// (increment 13). Past it a send is refused as the outbox's is, full.
pub(crate) const WAITING_KEPT: usize = 32;

/// An app's message typed while its person was held, under the id the app
/// was given: sent once a person checks them again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Waiting {
    pub(crate) id: [u8; 16],
    pub(crate) message: Vec<u8>,
}

/// One checked account: the contact record and the keys it retired.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    contact: Contact,
    retired: Vec<IdentityEc>,
}

impl Held {
    /// The keys the held list names.
    fn keys(&self) -> Vec<IdentityEc> {
        self.contact
            .held()
            .body
            .devices
            .iter()
            .map(|d| d.ident)
            .collect()
    }

    /// Retires each of `before` the held list no longer names, keeping the
    /// newest [`RETIRED_KEPT`].
    fn retire(&mut self, before: Vec<IdentityEc>) {
        let now = &self.contact.held().body.devices;
        for key in before {
            if !now.iter().any(|d| d.ident == key) && !self.retired.contains(&key) {
                self.retired.push(key);
            }
        }
        let over = self.retired.len().saturating_sub(RETIRED_KEPT);
        self.retired.drain(..over);
    }
}

/// This device's own list once published, every checked account by
/// `tenant/username`, and how many messages were dropped for coming from a
/// key no checked list names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Contacts {
    /// This device's own signed list (a phone's, from sign-up).
    pub(crate) own: Option<SignedList>,
    /// Whether the directory is known to hold [`own`](Self::own). A list
    /// is saved before it is published, so a device that stopped in
    /// between finds it and finishes, rather than lose the account id the
    /// directory's copy is fetched by.
    pub(crate) own_stored: bool,
    held: BTreeMap<String, Held>,
    /// Messages dropped unread. In memory only, for diagnostics and tests.
    pub(crate) dropped: u64,
    /// Per contact, the version of this device's list they last said they
    /// hold (increment 6). In memory: unknown means attach.
    pub(crate) their_view: BTreeMap<String, u64>,
    /// Per contact, the highest version of their list they have claimed
    /// above the one held, still to fetch. In memory.
    pub(crate) claimed: BTreeMap<String, u64>,
    /// Per contact, the minute of the last fetch, so a fetch happens at most
    /// once an hour whatever the frames claim. In memory.
    pub(crate) fetched_at: BTreeMap<String, u64>,
    /// Contacts' lists fetched because a message claimed a newer one. In
    /// memory, for diagnostics and tests.
    pub(crate) fetches: u64,
    /// Per person, the call-check runs since they were last checked: each
    /// run this phone started or answered, finished or not, is one more
    /// one-in-a-million chance for a server in the middle. At
    /// [`MAX_CALL_RUNS`] (also set at once by a mismatch or a broken
    /// commitment) only scanning works for them, until a scan checks them
    /// (decision 0162, path B). Saved.
    pub(crate) call_runs: BTreeMap<String, u8>,
    /// How and when each person was last checked. Shown only: nothing
    /// trusts it. Saved.
    pub(crate) notes: BTreeMap<String, CheckNote>,
    /// On a phone: the device number of the computer it linked, so it can
    /// send it the records (decision 0162, increment 9). In the records,
    /// and on a computer: the number of the records, which only goes up
    /// (decision 0176). Computers before that skip it. Saved.
    pub(crate) own_computer: Option<u32>,
    /// The handover that moved the account to this device's list, carried
    /// with the list until each friend holds it (decision 0162, increment
    /// 12). Saved; carried only while the own list is the one it names.
    pub(crate) own_handover: Option<Handover>,
    /// Per held person, the app's messages typed during the hold, oldest
    /// first (decision 0162, increment 13). Saved; never copied to the
    /// other device, which keeps what was typed there.
    pub(crate) waiting: BTreeMap<String, Vec<Waiting>>,
    /// On a phone, the seed of the card its sign-up made, kept until the
    /// person backs it up (increment 14b). Saved, inside the encrypted
    /// state; never copied to the other device.
    pub(crate) kept_card: Option<KeptCard>,
    /// On a phone: the checked people its person blocked (decision 0176).
    /// Treated as nobody checked: nothing is sent to them and nothing of
    /// theirs is opened. Saved; the computer is not told of them at all.
    blocked: BTreeSet<String>,
    /// On a phone: its person asked to delete the account, and no answer has
    /// said yet whether it was (decision 0177). Only then does the server's
    /// word that the account is deleted wipe this phone. Saved; the computer
    /// is not told.
    pub(crate) deleting: bool,
}

/// The seed of a card not yet backed up. Wiped when dropped; never shown
/// in debug output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeptCard(pub(crate) zeroize::Zeroizing<[u8; tacenta_devicelist::SEED_LEN]>);

impl std::fmt::Debug for KeptCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeptCard(..)")
    }
}

/// How a person was checked (decision 0162), as shown in the contact list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum CheckedBy {
    /// Codes scanned.
    Scan,
    /// Six numbers read out on a video call.
    Call,
}

/// Where the two people were when checking, as the person said. A note
/// only: the software cannot tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum Met {
    /// Together.
    InPerson,
    /// On a video call.
    Video,
}

/// The note kept with a checked person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CheckNote {
    pub(crate) by: CheckedBy,
    pub(crate) met: Met,
    /// Days since the Unix epoch, UTC, by the contacts' clock.
    pub(crate) day: u32,
}

impl CheckNote {
    fn byte(&self) -> u8 {
        let by = match self.by {
            CheckedBy::Scan => 0,
            CheckedBy::Call => 1,
        };
        let met = match self.met {
            Met::InPerson => 0,
            Met::Video => 2,
        };
        by | met
    }

    fn from_byte(b: u8, day: u32) -> Option<CheckNote> {
        let by = match b & 1 {
            0 => CheckedBy::Scan,
            _ => CheckedBy::Call,
        };
        let met = match b & 2 {
            0 => Met::InPerson,
            _ => Met::Video,
        };
        // A call check is on a call; nothing else may be set.
        (b < 4 && !(by == CheckedBy::Call && met == Met::InPerson)).then_some(CheckNote {
            by,
            met,
            day,
        })
    }
}

impl Contacts {
    /// A person's check of `list` at `clk`, for a new contact or one already
    /// held (which then adopts `list`, as [`Contact::check`] says). Keys the
    /// earlier list named and this one does not are retired.
    pub(crate) fn check(&mut self, list: SignedList, clk: u64) -> Result<(), Refusal> {
        let user = list.body.user.clone();
        match self.held.get_mut(&user) {
            Some(held) => {
                let before = held.keys();
                held.contact.check(list, clk)?;
                held.retire(before);
            }
            None => {
                let contact = Contact::of_check(list, clk)?;
                self.held.insert(
                    user,
                    Held {
                        contact,
                        retired: Vec::new(),
                    },
                );
            }
        }
        Ok(())
    }

    /// A list `user`'s message carried (increment 6): taken under the held
    /// account key if its version is higher, or under a new key with a
    /// handover both held keys signed. `Ok(true)` if it was taken. Anything
    /// else changes nothing: an older list replayed (`StaleVersion`), or a
    /// list under a key nothing moved to (`UnknownKey`), which says nothing
    /// to the person, as a new phone would need a check.
    pub(crate) fn take_attached(
        &mut self,
        user: &str,
        list: SignedList,
        handover: Option<&Handover>,
        clk: u64,
    ) -> Result<bool, Refusal> {
        let Some(held) = self.held.get_mut(user) else {
            return Ok(false);
        };
        let before = held.keys();
        match handover {
            Some(h) => held.contact.accept_handover(list, h, clk)?,
            None => held.contact.accept_list(list, None, clk)?,
        }
        held.retire(before);
        Ok(true)
    }

    /// The directory's record of `user`'s list and its steps, replayed onto
    /// the held contact: each step the contact can check is taken, the rest
    /// ignored. Whether the held version moved.
    pub(crate) fn replay(&mut self, user: &str, published: &Published, clk: u64) -> bool {
        let Some(held) = self.held.get_mut(user) else {
            return false;
        };
        let before = held.keys();
        let version = held.contact.held().body.version;
        let key = *held.contact.account_key();
        published.replay(&mut held.contact, clk);
        held.retire(before);
        held.contact.held().body.version != version || *held.contact.account_key() != key
    }

    /// The account id and list version `user` is held under: this
    /// device's own list for its own account, else the checked contact's.
    pub(crate) fn account_of(&self, user: &str) -> Option<([u8; ACCOUNT_LEN], u64)> {
        if let Some(own) = self
            .own
            .as_ref()
            .filter(|l| self.own_stored && l.body.user == user)
        {
            return Some((own.body.account, own.body.version));
        }
        let held = self.held.get(user)?.contact.held();
        Some((held.body.account, held.body.version))
    }

    /// The computers `user`'s held list names.
    pub(crate) fn computers(&self, user: &str) -> Vec<IdentityEc> {
        self.held
            .get(user)
            .map(|h| {
                h.contact
                    .held()
                    .body
                    .devices
                    .iter()
                    .filter(|d| d.role == tacenta_devicelist::Role::Computer)
                    .map(|d| d.ident)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The version of `user`'s list held, if they are checked.
    pub(crate) fn held_version(&self, user: &str) -> Option<u64> {
        self.held.get(user).map(|h| h.contact.held().body.version)
    }

    /// The keys `user` sends from and is sent to at `clk`, or `None` for an
    /// account nobody checked. Empty while the contact is held after a
    /// recovery. This device's own account is held by its own stored list,
    /// under the same rules (a computer lapses 14 days after the list).
    pub(crate) fn current(&self, user: &str, clk: u64) -> Option<Vec<IdentityEc>> {
        if let Some(own) = self.own_contact(user, clk) {
            return Some(own.current(clk));
        }
        if self.is_blocked(user) {
            return Some(Vec::new());
        }
        self.held.get(user).map(|h| h.contact.current(clk))
    }

    /// This device's own account as a contact, if `user` is it and its list
    /// is stored.
    fn own_contact(&self, user: &str, clk: u64) -> Option<Contact> {
        let own = self
            .own
            .as_ref()
            .filter(|l| self.own_stored && l.body.user == user)?;
        Contact::of_check(own.clone(), clk).ok()
    }

    /// The records a phone copies to its computer, or hands to a new phone,
    /// under `number`: every checked person, the call-check runs and the
    /// notes, and the phone's own list. A blocked person is left out, so a
    /// computer of any version drops what they send and sends them nothing
    /// (decision 0176). Their call-check runs stay in, as when forgotten.
    pub(crate) fn records(&self, number: u32) -> Option<Vec<u8>> {
        let mut out = Contacts {
            own: self.own.clone(),
            own_stored: self.own_stored,
            held: self.held.clone(),
            call_runs: self.call_runs.clone(),
            notes: self.notes.clone(),
            own_computer: Some(number),
            ..Contacts::default()
        };
        for user in &self.blocked {
            out.held.remove(user);
            out.notes.remove(user);
        }
        out.encode()
    }

    /// Block a checked person, and let go of what waits for them. `false`
    /// if nobody checked them.
    pub(crate) fn block(&mut self, user: &str) -> bool {
        if !self.held.contains_key(user) {
            return false;
        }
        self.waiting.remove(user);
        self.blocked.insert(user.to_owned());
        true
    }

    /// Forget a checked person: from now on nobody checked them. Their
    /// call-check runs stay, or forgetting them would give a server in the
    /// middle new chances. `false` if nobody checked them.
    pub(crate) fn forget(&mut self, user: &str) -> bool {
        self.waiting.remove(user);
        self.notes.remove(user);
        self.blocked.remove(user);
        self.their_view.remove(user);
        self.claimed.remove(user);
        self.held.remove(user).is_some()
    }

    /// Undo [`block`](Self::block): they are checked as they were.
    pub(crate) fn unblock(&mut self, user: &str) {
        self.blocked.remove(user);
    }

    /// Whether this phone's person blocked `user`.
    pub(crate) fn is_blocked(&self, user: &str) -> bool {
        self.blocked.contains(user)
    }

    /// The handover to attach with the own list: the held one, while the
    /// own list is the list it names.
    pub(crate) fn handover_for_own(&self) -> Option<&Handover> {
        let own = self.own.as_ref()?;
        self.own_handover
            .as_ref()
            .filter(|h| own.body.digest() == Some(h.body.new_list))
    }

    /// On a new phone (increment 12): take the records the old phone sent,
    /// once this device's own list is the one the handover published. Its
    /// checked people, runs and notes replace this device's; the old
    /// phone's list in them is not taken. `false` if they do not read, or are
    /// for another account or another key than the one handed over.
    pub(crate) fn adopt_moved_records(&mut self, bytes: &[u8], old_key: &[u8; 33]) -> bool {
        let Some(theirs) = Contacts::decode(bytes) else {
            return false;
        };
        let (Some(mine), Some(old)) = (self.own.as_ref(), theirs.own.as_ref()) else {
            return false;
        };
        let same = old.body.account == mine.body.account
            && old.body.user == mine.body.user
            && old.body.deployment == mine.body.deployment
            && old.body.account_key == *old_key;
        if !same {
            return false;
        }
        self.held = theirs.held;
        self.call_runs = theirs.call_runs;
        self.notes = theirs.notes;
        true
    }

    /// On a computer: take the records its phone sent. They replace this
    /// device's checked people, runs and notes. The phone's list in them is
    /// taken as this device's own only if the held account key signed it,
    /// at a higher version, with the held card, still naming `me` as the
    /// computer; otherwise the held list stays. A new card comes only from
    /// the directory's record, where the old card's signature is checked
    /// (increment 14). `false` if the records do not read, are for another
    /// account, or are older than those taken last: a server that kept some
    /// back can't bring a blocked person back with them (decision 0176).
    pub(crate) fn adopt_records(&mut self, bytes: &[u8], me: &IdentityEc) -> bool {
        use tacenta_devicelist::Role;
        let Some(theirs) = Contacts::decode(bytes) else {
            return false;
        };
        let Some(held) = self.own.as_ref() else {
            return false;
        };
        let Some(list) = theirs.own.filter(|_| theirs.own_stored) else {
            return false;
        };
        let b = &list.body;
        let same_account = b.account == held.body.account
            && b.user == held.body.user
            && b.deployment == held.body.deployment;
        // `None`, from an earlier phone, comes before every number.
        if !same_account || theirs.own_computer < self.own_computer {
            return false;
        }
        self.own_computer = theirs.own_computer;
        if b.version > held.body.version
            // Read, the list is signed by the key it names (`decode`):
            // so by the held key.
            && b.account_key == held.body.account_key
            && b.recovery == held.body.recovery
            && b.devices
                .iter()
                .any(|d| d.ident == *me && d.role == Role::Computer)
        {
            self.own = Some(list);
        }
        self.held = theirs.held;
        self.call_runs = theirs.call_runs;
        self.notes = theirs.notes;
        let held = &self.held;
        self.waiting.retain(|user, _| held.contains_key(user));
        true
    }

    /// Keys `user`'s lists named before and no longer do.
    pub(crate) fn retired(&self, user: &str) -> &[IdentityEc] {
        self.held.get(user).map_or(&[], |h| &h.retired)
    }

    /// Whether `user` may send `key` at `clk`: checked, not held, and listed.
    /// For this device's own account, listed in its own stored list.
    pub(crate) fn accepts(&self, user: &str, key: &IdentityEc, clk: u64) -> bool {
        if let Some(own) = self.own_contact(user, clk) {
            return own.talks_with(clk, key);
        }
        !self.is_blocked(user)
            && self
                .held
                .get(user)
                .is_some_and(|h| h.contact.talks_with(clk, key))
    }

    /// The other device of this person, by this device's own stored list:
    /// the computer if `me` is the phone, the phone if `me` is the computer.
    /// `None` if the list does not name `me`, or names it alone.
    pub(crate) fn other_device(&self, me: &IdentityEc) -> Option<&Device> {
        let list = self.own.as_ref().filter(|_| self.own_stored)?;
        let role = list.body.devices.iter().find(|d| d.ident == *me)?.role;
        list.body.devices.iter().find(|d| d.role != role)
    }

    /// Whether `key` is this person's other device, signed in at `clk`. The
    /// server has no say in it.
    pub(crate) fn is_other_device(&self, me: &IdentityEc, key: &IdentityEc, clk: u64) -> bool {
        match (&self.own, self.other_device(me)) {
            (Some(own), Some(d)) => d.ident == *key && self.accepts(&own.body.user, key, clk),
            _ => false,
        }
    }

    /// The contact held for `user`.
    pub(crate) fn contact(&self, user: &str) -> Option<&Contact> {
        self.held.get(user).map(|h| &h.contact)
    }

    /// Whether `user` is checked and held after a recovery, until a person
    /// checks them again (increment 13).
    pub(crate) fn is_held(&self, user: &str) -> bool {
        self.contact(user)
            .is_some_and(|c| c.status() == tacenta_devicelist::Status::Held)
    }

    /// Keep `message` for held `user` under `id`; `false` if
    /// [`WAITING_KEPT`] are kept already.
    pub(crate) fn wait(&mut self, user: &str, id: [u8; 16], message: &[u8]) -> bool {
        let kept = self.waiting.entry(user.to_owned()).or_default();
        if kept.len() >= WAITING_KEPT {
            return false;
        }
        kept.push(Waiting {
            id,
            message: message.to_vec(),
        });
        true
    }

    /// The message `id`, kept for `user` before and then sent, did not go:
    /// keep it again, before those typed after it.
    pub(crate) fn wait_again(&mut self, user: &str, id: [u8; 16], message: &[u8]) {
        let kept = self.waiting.entry(user.to_owned()).or_default();
        if !kept.iter().any(|m| m.id == id) {
            let message = message.to_vec();
            kept.insert(0, Waiting { id, message });
        }
    }

    /// The message kept for `user` under `id` was sent, or is not to be.
    pub(crate) fn stop_waiting(&mut self, user: &str, id: [u8; 16]) {
        if let Some(kept) = self.waiting.get_mut(user) {
            kept.retain(|m| m.id != id);
            if kept.is_empty() {
                self.waiting.remove(user);
            }
        }
    }

    /// Every checked account, in order.
    pub(crate) fn users(&self) -> impl Iterator<Item = &String> {
        self.held.keys()
    }

    /// The own list: `0`, or `1` (stored) or `2` (saved, not yet known to be
    /// stored), `lp(body)` and the signature. Then `count
    /// u32`, then per contact: `lp(contact)`, `retired count u8`, the retired
    /// keys. `None` if a list or a contact does not encode.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        match &self.own {
            None => out.push(0),
            Some(list) => {
                let body = list.body.encode()?;
                out.push(if self.own_stored { 1 } else { 2 });
                out.extend_from_slice(&u32::try_from(body.len()).ok()?.to_be_bytes());
                out.extend_from_slice(&body);
                out.extend_from_slice(&list.sig);
            }
        }
        out.extend_from_slice(&u32::try_from(self.held.len()).ok()?.to_be_bytes());
        for held in self.held.values() {
            let c = held.contact.encode()?;
            out.extend_from_slice(&u32::try_from(c.len()).ok()?.to_be_bytes());
            out.extend_from_slice(&c);
            out.push(u8::try_from(held.retired.len()).ok()?);
            for key in &held.retired {
                out.extend_from_slice(key);
            }
        }
        // Then the call-check runs: a count, then each name and its runs
        // (1 to MAX_CALL_RUNS). A record written before this part ends
        // here, and reads as none.
        out.extend_from_slice(&u32::try_from(self.call_runs.len()).ok()?.to_be_bytes());
        for (user, runs) in &self.call_runs {
            out.push(u8::try_from(user.len()).ok()?);
            out.extend_from_slice(user.as_bytes());
            out.push(*runs);
        }
        // Then the notes, one per checked person at most: the name, the
        // day (u32) and one byte (bit 0 a call, bit 1 on video).
        out.extend_from_slice(&u32::try_from(self.notes.len()).ok()?.to_be_bytes());
        for (user, note) in &self.notes {
            out.push(u8::try_from(user.len()).ok()?);
            out.extend_from_slice(user.as_bytes());
            out.extend_from_slice(&note.day.to_be_bytes());
            out.push(note.byte());
        }
        // Then the linked computer's number: `0`, or `1` and a u32. A
        // record written before this part ends here, and reads as none.
        // With anyone blocked the tag is 2 more, and a count of them and
        // each name follow the number (decision 0176). While the account is
        // being deleted it is 4 more, with nothing after (decision 0177).
        let blocked = if self.blocked.is_empty() { 0 } else { 2 };
        let flags = blocked | if self.deleting { 4 } else { 0 };
        match self.own_computer {
            None => out.push(flags),
            Some(d) => {
                out.push(flags | 1);
                out.extend_from_slice(&d.to_be_bytes());
            }
        }
        if !self.blocked.is_empty() {
            out.extend_from_slice(&u32::try_from(self.blocked.len()).ok()?.to_be_bytes());
            for user in &self.blocked {
                out.push(u8::try_from(user.len()).ok()?);
                out.extend_from_slice(user.as_bytes());
            }
        }
        // Only for someone still checked: records taken from the phone may
        // have dropped them, and their messages go with them.
        let waiting: Vec<_> = self
            .waiting
            .iter()
            .filter(|(user, w)| !w.is_empty() && self.held.contains_key(*user))
            .collect();
        // Then the handover: `1`, `lp(body)` and both signatures, or `0`
        // when messages wait and there is none. A record written before
        // this part ends here, and reads as none.
        let card = self.kept_card.as_ref();
        match &self.own_handover {
            None if waiting.is_empty() && card.is_none() => {}
            None => out.push(0),
            Some(h) => {
                let body = h.body.encode()?;
                out.push(1);
                out.extend_from_slice(&u32::try_from(body.len()).ok()?.to_be_bytes());
                out.extend_from_slice(&body);
                out.extend_from_slice(&h.acc_sig);
                out.extend_from_slice(&h.rec_sig);
            }
        }
        // Then, if any, the messages kept for held people: a count of
        // people, then each name, a count of messages, and each id and
        // `lp(message)`. A record with none ends before this part, unless
        // a kept card follows, when the count is 0.
        if waiting.is_empty() && card.is_none() {
            return Some(out);
        }
        out.extend_from_slice(&u32::try_from(waiting.len()).ok()?.to_be_bytes());
        for (user, kept) in waiting {
            out.push(u8::try_from(user.len()).ok()?);
            out.extend_from_slice(user.as_bytes());
            out.push(u8::try_from(kept.len()).ok()?);
            for w in kept {
                out.extend_from_slice(&w.id);
                out.extend_from_slice(&u32::try_from(w.message.len()).ok()?.to_be_bytes());
                out.extend_from_slice(&w.message);
            }
        }
        // Then the kept card's seed, if any: 16 bytes, last.
        if let Some(card) = card {
            out.extend_from_slice(&card.0[..]);
        }
        Some(out)
    }

    /// Read back exactly what [`encode`](Self::encode) wrote; `None` on
    /// anything else. Panic-free.
    pub(crate) fn decode(mut b: &[u8]) -> Option<Contacts> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (a, rest) = b.split_at_checked(n)?;
            *b = rest;
            Some(a)
        }
        let tag = take(&mut b, 1)?[0];
        let own = match tag {
            0 => None,
            1 | 2 => {
                let len = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?) as usize;
                let body = ListBody::decode(take(&mut b, len)?).ok()?;
                let sig: [u8; SIG_LEN] = take(&mut b, SIG_LEN)?.try_into().ok()?;
                let list = SignedList { body, sig };
                if !list.self_signed() || !list.body.shaped() {
                    return None;
                }
                Some(list)
            }
            _ => return None,
        };
        let count = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
        let mut held = BTreeMap::new();
        for _ in 0..count {
            let len = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?) as usize;
            let contact = Contact::decode(take(&mut b, len)?).ok()?;
            let n = take(&mut b, 1)?[0] as usize;
            if n > RETIRED_KEPT {
                return None;
            }
            let mut retired = Vec::with_capacity(n);
            for _ in 0..n {
                retired.push(take(&mut b, 33)?.try_into().ok()?);
            }
            let user = contact.held().body.user.clone();
            if held.insert(user, Held { contact, retired }).is_some() {
                return None;
            }
        }
        let mut call_runs = BTreeMap::new();
        if !b.is_empty() {
            let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
            if n > MAX_CALL_PEOPLE {
                return None;
            }
            for _ in 0..n {
                let len = take(&mut b, 1)?[0] as usize;
                let user = std::str::from_utf8(take(&mut b, len)?).ok()?;
                let runs = take(&mut b, 1)?[0];
                if user.is_empty()
                    || !(1..=MAX_CALL_RUNS).contains(&runs)
                    || call_runs.insert(user.to_owned(), runs).is_some()
                {
                    return None;
                }
            }
        }
        let mut notes = BTreeMap::new();
        if !b.is_empty() {
            let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
            if n as usize > held.len() {
                return None;
            }
            for _ in 0..n {
                let len = take(&mut b, 1)?[0] as usize;
                let user = std::str::from_utf8(take(&mut b, len)?).ok()?.to_owned();
                let day = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
                let note = CheckNote::from_byte(take(&mut b, 1)?[0], day)?;
                // Only for someone held, once each.
                if !held.contains_key(&user) || notes.insert(user, note).is_some() {
                    return None;
                }
            }
        }
        let mut own_computer = None;
        let mut blocked = BTreeSet::new();
        let mut deleting = false;
        if !b.is_empty() {
            let tag = take(&mut b, 1)?[0];
            if tag > 7 {
                return None;
            }
            deleting = tag & 4 != 0;
            if tag & 1 != 0 {
                own_computer = Some(u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?));
            }
            if tag & 2 != 0 {
                let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
                if n == 0 || n as usize > held.len() {
                    return None;
                }
                for _ in 0..n {
                    let len = take(&mut b, 1)?[0] as usize;
                    let user = std::str::from_utf8(take(&mut b, len)?).ok()?.to_owned();
                    // Only someone checked, once each.
                    if !held.contains_key(&user) || !blocked.insert(user) {
                        return None;
                    }
                }
            }
        }
        let mut own_handover = None;
        if !b.is_empty() {
            match take(&mut b, 1)?[0] {
                0 => {}
                1 => {
                    let len = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?) as usize;
                    let body = HandoverBody::decode(take(&mut b, len)?).ok()?;
                    own_handover = Some(Handover {
                        body,
                        acc_sig: take(&mut b, SIG_LEN)?.try_into().ok()?,
                        rec_sig: take(&mut b, SIG_LEN)?.try_into().ok()?,
                    });
                }
                _ => return None,
            }
        }
        let mut waiting = BTreeMap::new();
        if !b.is_empty() {
            let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
            // None only when a kept card follows.
            if (n == 0 && b.is_empty()) || n as usize > held.len() {
                return None;
            }
            for _ in 0..n {
                let len = take(&mut b, 1)?[0] as usize;
                let user = std::str::from_utf8(take(&mut b, len)?).ok()?.to_owned();
                let count = take(&mut b, 1)?[0] as usize;
                if count == 0 || count > WAITING_KEPT {
                    return None;
                }
                let mut kept = Vec::with_capacity(count);
                for _ in 0..count {
                    let id: [u8; 16] = take(&mut b, 16)?.try_into().ok()?;
                    let len = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?) as usize;
                    kept.push(Waiting {
                        id,
                        message: take(&mut b, len)?.to_vec(),
                    });
                }
                // Only for someone checked, once each.
                if !held.contains_key(&user) || waiting.insert(user, kept).is_some() {
                    return None;
                }
            }
        }
        let mut kept_card = None;
        if !b.is_empty() {
            let seed: [u8; tacenta_devicelist::SEED_LEN] =
                take(&mut b, tacenta_devicelist::SEED_LEN)?
                    .try_into()
                    .ok()?;
            kept_card = Some(KeptCard(zeroize::Zeroizing::new(seed)));
        }
        b.is_empty().then_some(Contacts {
            own_stored: tag == 1,
            own,
            held,
            call_runs,
            notes,
            own_computer,
            own_handover,
            waiting,
            kept_card,
            blocked,
            deleting,
            ..Contacts::default()
        })
    }
}

/// At most this many people have call-check runs kept: past it, the first
/// by name is let go, which costs only the extra protection for that one
/// (its runs start again from none).
pub(crate) const MAX_CALL_PEOPLE: u32 = 4096;

/// Call-check runs with one person before only scanning works for them.
pub(crate) const MAX_CALL_RUNS: u8 = 3;

/// The contacts' clock: whole minutes since the Unix epoch, UTC.
pub(crate) fn minutes_now() -> u64 {
    seconds_now() / 60
}

/// Whole seconds since the Unix epoch, UTC.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whole seconds since the Unix epoch, UTC.
#[cfg(target_arch = "wasm32")]
pub(crate) fn seconds_now() -> u64 {
    (js_sys::Date::now() / 1_000.0) as u64
}

#[cfg(all(test, feature = "test-signer"))]
mod tests {
    use super::*;
    use tacenta_devicelist::{Device, Label, Role, Signer, SoftwareAccountKey};

    fn own() -> SignedList {
        signed("acme/alice")
    }

    fn signed(user: &str) -> SignedList {
        let key = SoftwareAccountKey::from_scalar(&[7; 32]).unwrap();
        let mut ident = [9; 33];
        ident[0] = 0x05;
        let body = ListBody {
            deployment: [1; 32],
            account: [2; 16],
            user: user.to_owned(),
            version: 1,
            issued: 29_000_000,
            account_key: key.public(),
            recovery: SoftwareAccountKey::from_scalar(&[8; 32]).unwrap().public(),
            devices: vec![Device {
                ident,
                role: Role::Phone,
            }],
        };
        let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
        SignedList { body, sig }
    }

    const COMPUTER: IdentityEc = {
        let mut i = [3; 33];
        i[0] = 0x05;
        i
    };

    /// Alice's list at `version`, with the computer if `with_computer`,
    /// signed by key `signer`.
    fn alice(version: u64, with_computer: bool, signer: u8) -> SignedList {
        let mut l = own();
        l.body.version = version;
        if with_computer {
            l.body.devices.push(Device {
                ident: COMPUTER,
                role: Role::Computer,
            });
        }
        let key = SoftwareAccountKey::from_scalar(&[signer; 32]).unwrap();
        l.body.account_key = key.public();
        l.sig = key.sign(Label::List, &l.body.encode().unwrap()).unwrap();
        l
    }

    /// Whom this phone blocked round-trips with and without a computer, is
    /// not in the records, and reads only as written; with nobody blocked
    /// the bytes are as before.
    #[test]
    fn the_blocked_round_trip_and_stay_on_the_phone() {
        for own_computer in [None, Some(7)] {
            let mut c = Contacts {
                own: Some(own()),
                own_stored: true,
                own_computer,
                ..Contacts::default()
            };
            c.check(signed("acme/bob"), 29_000_000).unwrap();
            c.check(signed("acme/carol"), 29_000_000).unwrap();
            let before = c.encode().unwrap();
            assert!(!c.block("acme/dave"));
            assert!(c.wait("acme/bob", [1; 16], b"hi"));
            assert!(c.block("acme/bob"));
            assert!(c.waiting.is_empty());
            let bytes = c.encode().unwrap();
            let mut back = Contacts::decode(&bytes).unwrap();
            assert_eq!(back, c);
            let bob = own().body.devices[0].ident;
            assert!(!back.accepts("acme/bob", &bob, 29_000_000));
            assert!(back.accepts("acme/carol", &bob, 29_000_000));
            assert_eq!(back.current("acme/bob", 29_000_000), Some(vec![]));
            back.call_runs.insert("acme/bob".into(), 2);
            let records = Contacts::decode(&back.records(1).unwrap()).unwrap();
            assert_eq!(records.call_runs, back.call_runs, "no new guesses");
            assert!(records.contact("acme/bob").is_none() && records.blocked.is_empty());
            assert!(records.contact("acme/carol").is_some());
            for cut in before.len()..bytes.len() {
                assert!(Contacts::decode(&bytes[..cut]).is_none(), "cut at {cut}");
            }
            // The same name twice, a name nobody checked, and a new tag.
            let at = before.len() - own_computer.map_or(1, |_| 5);
            assert_eq!(bytes[at], if own_computer.is_some() { 3 } else { 2 });
            let mut unknown = bytes.clone();
            *unknown.last_mut().unwrap() = b'x';
            let mut twice = bytes.clone();
            let count = before.len() + 3;
            twice[count] = 2;
            twice.extend_from_slice(&bytes[before.len() + 4..]);
            let mut tag = before.clone();
            tag[at] = 8;
            for bad in [unknown, twice, tag] {
                assert!(Contacts::decode(&bad).is_none());
            }
            c.unblock("acme/bob");
            assert_eq!(c.encode().unwrap(), before);
            // Forgotten, only the call-check runs stay.
            c.call_runs.insert("acme/bob".into(), 2);
            assert!(c.block("acme/bob") && c.forget("acme/bob") && !c.forget("acme/bob"));
            let back = Contacts::decode(&c.encode().unwrap()).unwrap();
            assert!(back.contact("acme/bob").is_none() && !back.is_blocked("acme/bob"));
            assert_eq!(back.call_runs.get("acme/bob"), Some(&2));
        }
    }

    /// That the account is being deleted round-trips beside a computer and
    /// people blocked, and is not in the records; without it the bytes are as
    /// before, which an SDK that does not know of it reads.
    #[test]
    fn a_deletion_under_way_round_trips_and_stays_on_the_phone() {
        for (own_computer, blocks) in [(None, false), (Some(7), false), (Some(7), true)] {
            let mut c = Contacts {
                own: Some(own()),
                own_stored: true,
                own_computer,
                ..Contacts::default()
            };
            c.check(signed("acme/bob"), 29_000_000).unwrap();
            assert!(!blocks || c.block("acme/bob"));
            let before = c.encode().unwrap();
            assert!(!Contacts::decode(&before).unwrap().deleting);
            c.deleting = true;
            let bytes = c.encode().unwrap();
            assert_eq!(Contacts::decode(&bytes).unwrap(), c);
            assert_eq!(bytes.len(), before.len());
            let changed: Vec<_> = (0..bytes.len())
                .filter(|&i| bytes[i] != before[i])
                .collect();
            assert_eq!(changed.len(), 1);
            assert_eq!(bytes[changed[0]], before[changed[0]] | 4);
            let records = Contacts::decode(&c.records(1).unwrap()).unwrap();
            assert!(!records.deleting);
            c.deleting = false;
            assert_eq!(c.encode().unwrap(), before);
        }
    }

    /// Test 3 of sent copies: only the device of the other role is this
    /// person's other device, not this one itself, nobody else, and not a
    /// computer that has lapsed or a list not published.
    #[test]
    fn the_other_device_is_the_one_of_the_other_role() {
        let phone = own().body.devices[0].ident;
        let stranger = [0x05; 33];
        let mut c = Contacts {
            own: Some(alice(2, true, 7)),
            own_stored: true,
            ..Contacts::default()
        };
        let clk = own().body.issued;
        assert!(c.is_other_device(&phone, &COMPUTER, clk));
        assert!(c.is_other_device(&COMPUTER, &phone, clk));
        for (me, key) in [
            (phone, phone),
            (COMPUTER, COMPUTER),
            (phone, stranger),
            (stranger, phone),
            (stranger, COMPUTER),
        ] {
            assert!(!c.is_other_device(&me, &key, clk), "{me:?} {key:?}");
        }
        let lapsed = clk + tacenta_devicelist::LAPSE_MINUTES;
        assert!(!c.is_other_device(&phone, &COMPUTER, lapsed));
        assert!(c.is_other_device(&COMPUTER, &phone, lapsed));
        c.own_stored = false;
        assert!(!c.is_other_device(&phone, &COMPUTER, clk));
        c.own = Some(own());
        c.own_stored = true;
        assert!(c.other_device(&phone).is_none(), "a phone alone");
    }

    /// The linked computer's number round-trips; a record saved before it
    /// was kept reads as none.
    #[test]
    fn the_linked_computer_round_trips() {
        let c = Contacts {
            own: Some(own()),
            own_stored: true,
            own_computer: Some(7),
            ..Contacts::default()
        };
        let bytes = c.encode().unwrap();
        assert_eq!(Contacts::decode(&bytes).unwrap().own_computer, Some(7));
        let older = &bytes[..bytes.len() - 5];
        assert_eq!(Contacts::decode(older).unwrap().own_computer, None);
        let mut bad = bytes.clone();
        let n = bad.len() - 5;
        bad[n] = 2;
        assert!(Contacts::decode(&bad).is_none());
    }

    /// The handover round-trips after the computer's number, and is
    /// carried only while the own list is the one it names.
    #[test]
    fn the_handover_round_trips_and_goes_with_its_list_only() {
        let list = own();
        let h = Handover {
            body: HandoverBody {
                deployment: list.body.deployment,
                account: list.body.account,
                user: list.body.user.clone(),
                old_key: [2; 33],
                new_key: list.body.account_key,
                new_list: list.body.digest().unwrap(),
            },
            acc_sig: [3; SIG_LEN],
            rec_sig: [4; SIG_LEN],
        };
        let c = Contacts {
            own: Some(list.clone()),
            own_stored: true,
            own_computer: Some(7),
            own_handover: Some(h.clone()),
            ..Contacts::default()
        };
        let bytes = c.encode().unwrap();
        let back = Contacts::decode(&bytes).unwrap();
        assert_eq!(back.own_handover, Some(h.clone()));
        assert_eq!(back.handover_for_own(), Some(&h));
        assert!(Contacts::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(Contacts::decode(&bad).is_none());
        let mut next = back;
        let mut later = list.body.clone();
        later.version += 1;
        next.own = Some(SignedList {
            body: later,
            sig: list.sig,
        });
        assert_eq!(next.handover_for_own(), None);
    }

    /// The computer takes the phone's checked people, and the phone's list
    /// only when the held account key signed it, at a higher version, still
    /// naming this computer.
    #[test]
    fn a_computer_takes_the_phones_records_and_only_a_good_newer_list() {
        let held = alice(2, true, 7);
        let mut computer = Contacts {
            own: Some(held.clone()),
            own_stored: true,
            ..Contacts::default()
        };
        let records = |own: SignedList| {
            let mut phone = Contacts {
                own: Some(own),
                own_stored: true,
                own_computer: Some(2),
                ..Contacts::default()
            };
            phone.check(signed("acme/bob"), 29_000_001).unwrap();
            phone.records(5).unwrap()
        };
        for (why, list) in [
            ("another key", alice(3, true, 6)),
            ("without the computer", alice(3, false, 7)),
            ("not newer", alice(2, true, 7)),
        ] {
            assert!(computer.adopt_records(&records(list), &COMPUTER), "{why}");
            assert_eq!(computer.own.as_ref(), Some(&held), "{why}");
        }
        assert_eq!(computer.users().collect::<Vec<_>>(), vec!["acme/bob"]);
        // Older records, or ones with no number, are not taken again.
        let older = |number| {
            let mut c = computer.clone();
            c.own_computer = number;
            c.held.clear();
            c.encode().unwrap()
        };
        for number in [Some(4), None] {
            assert!(!computer.clone().adopt_records(&older(number), &COMPUTER));
        }
        assert!(computer.clone().adopt_records(&older(Some(5)), &COMPUTER));
        let kept = Contacts::decode(&computer.encode().unwrap()).unwrap();
        assert!(
            !kept.clone().adopt_records(&older(Some(4)), &COMPUTER),
            "after a restart"
        );
        // What waits for someone they no longer name goes.
        let mut waits = computer.clone();
        assert!(waits.wait("acme/bob", [1; 16], b"hi"));
        assert!(waits.adopt_records(&older(Some(6)), &COMPUTER));
        assert!(waits.waiting.is_empty());
        assert!(computer.adopt_records(&records(alice(3, true, 7)), &COMPUTER));
        assert_eq!(computer.own.as_ref().unwrap().body.version, 3);
        // Records for another account, or that do not read, change nothing.
        let mut other = alice(4, true, 7);
        other.body.account = [9; 16];
        other.sig = SoftwareAccountKey::from_scalar(&[7; 32])
            .unwrap()
            .sign(Label::List, &other.body.encode().unwrap())
            .unwrap();
        assert!(!computer.adopt_records(&records(other), &COMPUTER));
        assert!(!computer.adopt_records(b"junk", &COMPUTER));
        assert_eq!(computer.own.as_ref().unwrap().body.version, 3);
    }

    /// What waits for a held person is saved with the records, in order,
    /// up to [`WAITING_KEPT`] each; it is not copied to the other device,
    /// and it goes with the person if the person goes.
    #[test]
    fn what_waits_round_trips_and_stays_on_this_device() {
        let mut c = Contacts::default();
        c.check(signed("acme/bob"), 29_000_000).unwrap();
        for n in 0..WAITING_KEPT {
            assert!(c.wait("acme/bob", [n as u8; 16], &[n as u8; 3]));
        }
        assert!(!c.wait("acme/bob", [0xff; 16], b"one too many"));
        let back = Contacts::decode(&c.encode().unwrap()).unwrap();
        assert_eq!(back.waiting, c.waiting);
        assert_eq!(back.waiting["acme/bob"][1].id, [1; 16]);
        // Not in what a phone copies to its computer.
        let copied = Contacts::decode(&c.records(1).unwrap()).unwrap();
        assert!(copied.waiting.is_empty());
        // Kept for someone no longer checked: not saved.
        let mut gone = c.clone();
        gone.held.clear();
        let back = Contacts::decode(&gone.encode().unwrap()).unwrap();
        assert!(back.waiting.is_empty());
        // A record that keeps messages for someone not checked, or an
        // empty list of them, does not read.
        let mut one = Contacts::default();
        one.check(signed("acme/bob"), 29_000_000).unwrap();
        assert!(one.wait("acme/bob", [7; 16], b"hi"));
        let bytes = one.encode().unwrap();
        let at = bytes.windows(8).rposition(|w| w == b"acme/bob").unwrap();
        let mut other = bytes.clone();
        other[at..at + 8].copy_from_slice(b"acme/zed");
        assert!(Contacts::decode(&bytes).is_some());
        assert!(Contacts::decode(&other).is_none(), "not checked");
        // The name, then a count of none and nothing after it.
        let mut empty = bytes[..at + 9].to_vec();
        empty[at + 8] = 0;
        assert!(Contacts::decode(&empty).is_none(), "an empty list");
    }

    /// A kept card's seed comes back, with or without messages waiting and
    /// a handover; it is not in what a phone copies to its computer; a
    /// record cut inside it, or with a count of none and nothing after,
    /// does not read.
    #[test]
    fn a_kept_card_round_trips_and_stays_on_this_device() {
        let card = Some(KeptCard(zeroize::Zeroizing::new([5; 16])));
        let mut c = Contacts {
            own: Some(own()),
            own_stored: true,
            kept_card: card.clone(),
            ..Contacts::default()
        };
        let bytes = c.encode().unwrap();
        assert_eq!(Contacts::decode(&bytes).unwrap().kept_card, card);
        assert!(
            Contacts::decode(&c.records(1).unwrap())
                .unwrap()
                .kept_card
                .is_none()
        );
        assert!(Contacts::decode(&bytes[..bytes.len() - 1]).is_none());
        assert!(
            Contacts::decode(&bytes[..bytes.len() - 16]).is_none(),
            "none and nothing after"
        );
        c.check(signed("acme/bob"), 29_000_000).unwrap();
        assert!(c.wait("acme/bob", [1; 16], b"hi"));
        let back = Contacts::decode(&c.encode().unwrap()).unwrap();
        assert_eq!(back.kept_card, card);
        assert_eq!(back.waiting, c.waiting);
        c.kept_card = None;
        assert!(
            Contacts::decode(&c.encode().unwrap())
                .unwrap()
                .kept_card
                .is_none()
        );
        assert!(!format!("{card:?}").contains('5'));
    }

    /// This device's own account is talked with under its own stored list.
    #[test]
    fn the_own_account_is_held_by_the_own_list() {
        let mut c = Contacts {
            own: Some(alice(2, true, 7)),
            own_stored: false,
            ..Contacts::default()
        };
        assert_eq!(c.current("acme/alice", 29_000_001), None, "not stored");
        c.own_stored = true;
        let keys = c.current("acme/alice", 29_000_001).unwrap();
        assert!(keys.contains(&COMPUTER));
        assert!(c.accepts("acme/alice", &COMPUTER, 29_000_001));
        assert!(!c.accepts("acme/bob", &COMPUTER, 29_000_001));
        // The computer lapses 14 days after the list, as with any contact.
        let later = 29_000_000 + tacenta_devicelist::LAPSE_MINUTES;
        assert!(!c.accepts("acme/alice", &COMPUTER, later));
    }

    /// The own list comes back with whether the directory was known to
    /// hold it: a list saved before publishing stays unfinished.
    /// Keys a friend's earlier lists named are remembered, once each and only
    /// the newest few, and forgotten when a list names one again: a removed
    /// device offered again by the directory is refused, not taken as new.
    #[test]
    fn a_friends_removed_keys_are_remembered() {
        let mut held = Held {
            contact: Contact::of_check(alice(1, true, 7), 0).unwrap(),
            retired: Vec::new(),
        };
        let phone = held.contact.held().body.devices[0].ident;
        assert_eq!(held.keys(), [phone, COMPUTER]);
        held.retire(vec![phone, COMPUTER]);
        assert!(held.retired.is_empty(), "both are still named");

        let gone = |n: u8| [n; 33];
        held.retire(vec![phone, gone(1), gone(2), gone(1)]);
        assert_eq!(held.retired, [gone(1), gone(2)]);
        let many: Vec<_> = (0..RETIRED_KEPT as u8).map(|n| gone(100 + n)).collect();
        held.retire(many.clone());
        assert_eq!(held.retired, many, "the newest are kept");
        let mut contacts = Contacts::default();
        contacts.held.insert("acme/alice".into(), held);
        assert_eq!(contacts.retired("acme/alice"), many);
        assert!(contacts.retired("acme/bob").is_empty());
        // A full memory reads back.
        let again = Contacts::decode(&contacts.encode().unwrap()).unwrap();
        assert_eq!(again.retired("acme/alice"), many);
    }

    /// The checks a friend's new list removes a device from remember it.
    #[test]
    fn a_new_list_retires_the_device_it_drops() {
        let mut contacts = Contacts::default();
        contacts.check(alice(1, true, 7), 0).unwrap();
        contacts.check(alice(2, false, 7), 1).unwrap();
        assert_eq!(contacts.retired("acme/alice"), [COMPUTER]);
    }

    /// The records an old phone hands over are taken only from the account,
    /// user, server and key the handover came from.
    #[test]
    fn a_new_phone_takes_only_its_own_accounts_records() {
        let old_key = alice(1, true, 7).body.account_key;
        let records = |own: SignedList| {
            let mut c = Contacts {
                own: Some(own),
                own_stored: true,
                ..Contacts::default()
            };
            c.check(signed("acme/bob"), 0).unwrap();
            c.records(9).unwrap()
        };
        // Signed again under its own key, since records with a list its key
        // did not sign do not read at all.
        let changed = |change: fn(&mut ListBody)| {
            let mut l = alice(1, true, 7);
            change(&mut l.body);
            l.sig = SoftwareAccountKey::from_scalar(&[7; 32])
                .unwrap()
                .sign(Label::List, &l.body.encode().unwrap())
                .unwrap();
            l
        };
        let new = || Contacts {
            own: Some(alice(2, true, 6)),
            own_stored: true,
            ..Contacts::default()
        };
        let mut taken = new();
        assert!(taken.adopt_moved_records(&records(alice(1, true, 7)), &old_key));
        assert_eq!(taken.users().collect::<Vec<_>>(), ["acme/bob"]);
        assert_eq!(taken.own, new().own, "its own list stays");
        for (why, own) in [
            ("another account", changed(|b| b.account[0] ^= 1)),
            ("another user", changed(|b| b.user = "acme/alicf".into())),
            ("another server", changed(|b| b.deployment[0] ^= 1)),
            ("another key", alice(1, true, 6)),
        ] {
            let mut c = new();
            assert!(!c.adopt_moved_records(&records(own), &old_key), "{why}");
            assert_eq!(c, new(), "{why}");
        }
    }

    #[test]
    fn the_own_list_and_its_stored_mark_round_trip() {
        for stored in [true, false] {
            let c = Contacts {
                own: Some(own()),
                own_stored: stored,
                ..Contacts::default()
            };
            let back = Contacts::decode(&c.encode().unwrap()).unwrap();
            assert_eq!(back.own, c.own);
            assert_eq!(back.own_stored, stored);
        }
        let none = Contacts::decode(&Contacts::default().encode().unwrap()).unwrap();
        assert!(none.own.is_none() && !none.own_stored);
    }

    /// The call-check runs are kept; a record saved before they were
    /// (ending after the held lists) reads as none; a repeated or empty
    /// name, a count of none or above the most, and too many people are
    /// refused.
    #[test]
    fn call_check_runs_round_trip() {
        let c = Contacts {
            own: Some(own()),
            own_stored: true,
            call_runs: [
                ("acme/bob".to_owned(), 1),
                ("acme/eve".to_owned(), MAX_CALL_RUNS),
            ]
            .into(),
            ..Contacts::default()
        };
        let bytes = c.encode().unwrap();
        assert_eq!(Contacts::decode(&bytes).unwrap().call_runs, c.call_runs);

        let older = Contacts::default().encode().unwrap();
        // Without the runs, the notes and the computer's number.
        let older = &older[..older.len() - 9];
        let back = Contacts::decode(older).unwrap();
        assert!(back.call_runs.is_empty());

        let with = |entries: &[(&[u8], u8)], count: u32| {
            let mut b = Contacts::default().encode().unwrap();
            b.truncate(b.len() - 9);
            b.extend_from_slice(&count.to_be_bytes());
            for (name, runs) in entries {
                b.push(name.len() as u8);
                b.extend_from_slice(name);
                b.push(*runs);
            }
            b.extend_from_slice(&0u32.to_be_bytes());
            b
        };
        assert!(Contacts::decode(&with(&[(b"a/b", 2)], 1)).is_some());
        assert!(Contacts::decode(&with(&[(b"a/b", 1), (b"a/b", 2)], 2)).is_none());
        assert!(Contacts::decode(&with(&[(b"", 1)], 1)).is_none());
        assert!(Contacts::decode(&with(&[(b"a/b", 0)], 1)).is_none());
        assert!(Contacts::decode(&with(&[(b"a/b", MAX_CALL_RUNS + 1)], 1)).is_none());
        let names: Vec<String> = (0..=MAX_CALL_PEOPLE).map(|i| format!("a/{i}")).collect();
        let many: Vec<(&[u8], u8)> = names.iter().map(|n| (n.as_bytes(), 1)).collect();
        assert!(
            Contacts::decode(&with(&many[..MAX_CALL_PEOPLE as usize], MAX_CALL_PEOPLE)).is_some()
        );
        assert!(Contacts::decode(&with(&many, MAX_CALL_PEOPLE + 1)).is_none());
    }

    /// How, where and when each person was checked round-trips; a record
    /// that ends before the notes reads as none; a note for someone not
    /// held, a repeated one, a call "in person" and an unknown bit are
    /// refused.
    #[test]
    fn check_notes_round_trip() {
        let mut c = Contacts {
            own: Some(own()),
            own_stored: true,
            ..Contacts::default()
        };
        c.check(signed("acme/bob"), 29_000_000).unwrap();
        c.check(signed("acme/eve"), 29_000_000).unwrap();
        let bob = CheckNote {
            by: CheckedBy::Scan,
            met: Met::Video,
            day: 20_437,
        };
        let eve = CheckNote {
            by: CheckedBy::Call,
            met: Met::Video,
            day: 20_438,
        };
        c.notes.insert("acme/bob".to_owned(), bob);
        c.notes.insert("acme/eve".to_owned(), eve);
        let bytes = c.encode().unwrap();
        assert_eq!(Contacts::decode(&bytes).unwrap().notes, c.notes);

        let without = {
            let mut c = Contacts::decode(&bytes).unwrap();
            c.notes.clear();
            c.encode().unwrap()
        };
        // Without the notes and the computer's number.
        let older = Contacts::decode(&without[..without.len() - 5]).unwrap();
        assert!(older.notes.is_empty());
        assert_eq!(older.users().count(), 2);

        let base = &without[..without.len() - 5];
        let note = |count: u32, entries: &[(&str, u8)]| {
            let mut b = base.to_vec();
            b.extend_from_slice(&count.to_be_bytes());
            for (user, byte) in entries {
                b.push(user.len() as u8);
                b.extend_from_slice(user.as_bytes());
                b.extend_from_slice(&1u32.to_be_bytes());
                b.push(*byte);
            }
            b
        };
        assert!(Contacts::decode(&note(1, &[("acme/bob", 2)])).is_some());
        assert!(
            Contacts::decode(&note(1, &[("acme/zed", 0)])).is_none(),
            "not held"
        );
        assert!(
            Contacts::decode(&note(2, &[("acme/bob", 0), ("acme/bob", 2)])).is_none(),
            "twice"
        );
        assert!(
            Contacts::decode(&note(1, &[("acme/bob", 1)])).is_none(),
            "a call in person"
        );
        assert!(
            Contacts::decode(&note(1, &[("acme/bob", 4)])).is_none(),
            "an unknown bit"
        );
        assert!(
            Contacts::decode(&note(3, &[])).is_none(),
            "more notes than people"
        );
    }

    /// An own list its account key did not sign does not read, nor one the
    /// contact rules would refuse for its shape: the sealed state is
    /// authenticated, and this is a second line behind it.
    #[test]
    fn an_own_list_not_signed_by_its_key_does_not_read() {
        let mut forged = own();
        forged.sig[10] ^= 1;
        let c = Contacts {
            own: Some(forged),
            own_stored: true,
            ..Contacts::default()
        };
        assert!(Contacts::decode(&c.encode().unwrap()).is_none());

        let mut two_phones = own();
        two_phones
            .body
            .devices
            .push(two_phones.body.devices[0].clone());
        two_phones.body.devices[1].ident[1] = 3;
        let key = SoftwareAccountKey::from_scalar(&[7; 32]).unwrap();
        two_phones.sig = key
            .sign(Label::List, &two_phones.body.encode().unwrap())
            .unwrap();
        let c = Contacts {
            own: Some(two_phones),
            own_stored: true,
            ..Contacts::default()
        };
        assert!(Contacts::decode(&c.encode().unwrap()).is_none());
    }
}
