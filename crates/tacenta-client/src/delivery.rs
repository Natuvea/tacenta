//! Exactly-once delivery (decision 0156): the frame inside the encryption, the outbox a sender
//! keeps until the recipient confirms, the recipient's record of what it
//! has already decrypted, and the receipts it owes.
//!
//! Nothing here touches the network or the session: `lib.rs` drives it.

use std::collections::{HashMap, VecDeque};

use tacenta_relay::DeviceAddr;

/// A framed message's id: 16 random bytes, made by the sender.
pub(crate) type MsgId = [u8; 16];

/// The first bytes of every framed plaintext. It starts with a zero byte,
/// which no text message does, and ends in a version byte.
pub(crate) const MAGIC: [u8; 16] = *b"\x00tacenta-frame\x00\x01";

const TYPE_MESSAGE: u8 = 1;
const TYPE_RECEIPT: u8 = 2;

/// The most ids one receipt carries; more go in another.
pub(crate) const RECEIPT_IDS_MAX: usize = 256;

/// A decrypted plaintext, read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    /// No frame: every client frames, but a plaintext without one is handed
    /// over as is rather than dropped (the tests' raw peers send these).
    Raw(&'a [u8]),
    Message {
        id: MsgId,
        body: &'a [u8],
    },
    Receipt(Vec<MsgId>),
    /// Framed, but a type this client does not know or a malformed body:
    /// never handed to the app as text.
    Unknown,
}

pub(crate) fn message(id: &MsgId, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 16 + body.len());
    out.extend_from_slice(&MAGIC);
    out.push(TYPE_MESSAGE);
    out.extend_from_slice(id);
    out.extend_from_slice(body);
    out
}

/// A receipt for at most [`RECEIPT_IDS_MAX`] ids.
pub(crate) fn receipt(ids: &[MsgId]) -> Vec<u8> {
    debug_assert!(ids.len() <= RECEIPT_IDS_MAX);
    let mut out = MAGIC.to_vec();
    out.push(TYPE_RECEIPT);
    out.extend_from_slice(&(ids.len() as u16).to_be_bytes());
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

/// Read a plaintext. Panic-free on any input.
pub(crate) fn parse(plaintext: &[u8]) -> Frame<'_> {
    let Some(rest) = plaintext.strip_prefix(&MAGIC) else {
        return Frame::Raw(plaintext);
    };
    let Some((&kind, rest)) = rest.split_first() else {
        return Frame::Unknown;
    };
    match kind {
        TYPE_MESSAGE => match rest.split_first_chunk::<16>() {
            Some((id, body)) => Frame::Message { id: *id, body },
            None => Frame::Unknown,
        },
        TYPE_RECEIPT => {
            let Some((count, mut rest)) = rest.split_first_chunk::<2>() else {
                return Frame::Unknown;
            };
            let count = usize::from(u16::from_be_bytes(*count));
            if count > RECEIPT_IDS_MAX || rest.len() != count * 16 {
                return Frame::Unknown;
            }
            let mut ids = Vec::with_capacity(count);
            while let Some((id, r)) = rest.split_first_chunk::<16>() {
                ids.push(*id);
                rest = r;
            }
            Frame::Receipt(ids)
        }
        _ => Frame::Unknown,
    }
}

/// A framed message sent and not yet confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub to: DeviceAddr,
    pub id: MsgId,
    /// The ciphertext as first sent. A resend sends these same bytes: the
    /// relay stores a copy still waiting once (decision 0155), the ratchet
    /// advances once, and the recipient drops a copy it already decrypted.
    pub ciphertext: Vec<u8>,
    /// Resends so far.
    pub attempts: u32,
    /// The poll at or after which it is resent; 0 after a restore, so the
    /// first poll resends everything still waiting.
    pub due: u64,
}

/// The resends a message gets before it is left waiting, reported in
/// [`Delivery::unconfirmed`] but sent no more until a restore.
pub(crate) const RESENDS_MAX: u32 = 10;

/// The most messages kept waiting. When it is reached, the oldest that has
/// used up its resends stops being kept (its id is remembered, so a late
/// receipt still reports it); if every one is still being resent, a send is
/// refused instead (decision 0166). One recipient may hold at most a quarter
/// of it, so a contact who never comes online cannot stop sends to others.
pub(crate) const OUTBOX_MAX: usize = 4096;

/// The ids of messages no longer kept, remembered so that a receipt that
/// arrives later still gives a delivered notice.
pub(crate) const GIVEN_UP_MAX: usize = 1024;

/// The delivered notices kept until the app has had them: one for every
/// message kept or remembered, so a poll that confirms all of them loses
/// none. Only a caller that never takes them reaches it, and then the
/// oldest goes.
pub(crate) const NOTICES_MAX: usize = OUTBOX_MAX + GIVEN_UP_MAX;

/// The ciphertexts remembered as decrypted, to drop a resent copy.
pub(crate) const SEEN_MAX: usize = 8192;

/// Polls before the first resend, doubling with each one up to
/// [`BACKOFF_MAX_POLLS`].
const BACKOFF_FIRST_POLLS: u64 = 4;
const BACKOFF_MAX_POLLS: u64 = 512;

#[derive(Clone, Debug, Default)]
pub(crate) struct Delivery {
    pub outbox: Vec<Pending>,
    /// Ciphertext ids (the per-device keyed id of decision 0153) this state
    /// decrypted or failed to (reported once), oldest first, with the framed message's id when it was
    /// one, so a resent copy is dropped and its receipt sent again.
    seen: VecDeque<(String, Option<(DeviceAddr, MsgId)>)>,
    seen_index: HashMap<String, Option<(DeviceAddr, MsgId)>>,
    /// Receipts owed, sent with the next poll (not at once, so their timing
    /// does not mark when each message was read).
    pub receipts_due: Vec<(DeviceAddr, MsgId)>,
    /// Polls this process has made: the outbox's clock. There is no clock
    /// here that every head (Rust, Swift, Kotlin, the Node module) shares.
    pub polls: u64,
    /// Messages the outbox stopped keeping, oldest first (decision 0166).
    given_up: VecDeque<(DeviceAddr, MsgId)>,
    /// Delivered notices not yet handed to the app, oldest first.
    notices: Vec<(DeviceAddr, MsgId)>,
    /// Delivered notices handed over at the last poll, kept until the next
    /// one so a crash in between hands them over again, as messages are
    /// (decision 0153).
    notices_handed: Vec<(DeviceAddr, MsgId)>,
    /// A smaller outbox for tests; [`OUTBOX_MAX`] otherwise. Not saved.
    pub cap: Option<usize>,
}

impl Delivery {
    fn cap(&self) -> usize {
        self.cap.unwrap_or(OUTBOX_MAX)
    }

    /// The most messages one recipient may have waiting.
    fn peer_cap(&self) -> usize {
        (self.cap() / 4).max(1)
    }

    /// Where a message to `to` would make room, if it must: among `to`'s own
    /// messages when it has its share, else among all when the outbox is
    /// full; `None` when there is room already.
    fn crowded(&self, to: &DeviceAddr) -> Option<bool> {
        if self.outbox.iter().filter(|p| &p.to == to).count() >= self.peer_cap() {
            Some(true)
        } else if self.outbox.len() >= self.cap() {
            Some(false)
        } else {
            None
        }
    }

    /// The oldest message that has used up its resends, among `to`'s own
    /// or among all.
    fn exhausted(&self, to: &DeviceAddr, own: bool) -> Option<usize> {
        self.outbox
            .iter()
            .position(|p| p.attempts >= RESENDS_MAX && (!own || &p.to == to))
    }

    /// Whether another message to `to` can be kept: there is room, or a
    /// message that has used up its resends can make way. Checked before a
    /// send advances anything, so a refused send costs nothing (decision
    /// 0166).
    pub fn has_room(&self, to: &DeviceAddr) -> bool {
        match self.crowded(to) {
            None => true,
            Some(own) => self.exhausted(to, own).is_some(),
        }
    }

    /// Whether a notice handed over is still to be released.
    pub fn has_handed_notices(&self) -> bool {
        !self.notices_handed.is_empty()
    }

    /// Keep a sent framed message until it is confirmed. Without room, the
    /// oldest message that has used up its resends stops being kept;
    /// [`has_room`](Self::has_room) said there is one.
    pub fn keep(&mut self, to: DeviceAddr, id: MsgId, ciphertext: Vec<u8>) {
        if let Some(own) = self.crowded(&to)
            && let Some(at) = self.exhausted(&to, own)
        {
            let gone = self.outbox.remove(at);
            if self.given_up.len() >= GIVEN_UP_MAX {
                self.given_up.pop_front();
            }
            self.given_up.push_back((gone.to, gone.id));
        }
        self.outbox.push(Pending {
            to,
            id,
            ciphertext,
            attempts: 0,
            due: self.polls + BACKOFF_FIRST_POLLS,
        });
    }

    /// Forget a message the relay refused outright; it was never queued.
    pub fn forget(&mut self, to: &DeviceAddr, id: &MsgId) {
        self.outbox.retain(|p| !(&p.to == to && &p.id == id));
    }

    /// A receipt from `from`: those of its ids sent to it are delivered, and
    /// each gives one notice. Ids it was not sent are ignored, so a peer can
    /// confirm only its own. Returns whether anything changed.
    pub fn confirm(&mut self, from: &DeviceAddr, ids: &[MsgId]) -> bool {
        let mut done = Vec::new();
        self.outbox.retain(|p| {
            let hit = &p.to == from && ids.contains(&p.id);
            if hit {
                done.push(p.id);
            }
            !hit
        });
        self.given_up.retain(|(to, id)| {
            let hit = to == from && ids.contains(id);
            if hit {
                done.push(*id);
            }
            !hit
        });
        let changed = !done.is_empty();
        for id in done {
            if self.notices.len() >= NOTICES_MAX {
                self.notices.remove(0);
            }
            self.notices.push((from.clone(), id));
        }
        changed
    }

    /// The delivered notices not yet handed over, oldest first. They are
    /// kept (and saved) until [`release_notices`](Self::release_notices).
    pub fn take_notices(&mut self) -> Vec<(DeviceAddr, MsgId)> {
        let out = std::mem::take(&mut self.notices);
        self.notices_handed.extend(out.iter().cloned());
        out
    }

    /// The app has had the notices handed over before: forget them. Returns
    /// whether there were any.
    pub fn release_notices(&mut self) -> bool {
        let had = !self.notices_handed.is_empty();
        self.notices_handed.clear();
        had
    }

    /// The messages to resend at this poll, each marked as sent again.
    pub fn due(&mut self) -> Vec<(DeviceAddr, Vec<u8>)> {
        let now = self.polls;
        let mut out = Vec::new();
        for p in self.outbox.iter_mut() {
            if p.attempts < RESENDS_MAX && p.due <= now {
                p.attempts += 1;
                let wait = BACKOFF_FIRST_POLLS
                    .saturating_mul(1u64 << p.attempts.min(16))
                    .min(BACKOFF_MAX_POLLS);
                p.due = now + wait;
                out.push((p.to.clone(), p.ciphertext.clone()));
            }
        }
        out
    }

    /// Sent and not confirmed, oldest first.
    pub fn unconfirmed(&self) -> usize {
        self.outbox.len()
    }

    /// Was this ciphertext decrypted here before? If it was a framed
    /// message, its receipt is owed again: the sender resent it because the
    /// first receipt did not arrive.
    pub fn seen_before(&mut self, cid: &str) -> bool {
        match self.seen_index.get(cid) {
            None => false,
            Some(framed) => {
                if let Some((from, id)) = framed.clone() {
                    self.owe_receipt(from, id);
                }
                true
            }
        }
    }

    /// Record a decrypted ciphertext.
    pub fn saw(&mut self, cid: String, framed: Option<(DeviceAddr, MsgId)>) {
        if self.seen_index.contains_key(&cid) {
            return;
        }
        if self.seen.len() >= SEEN_MAX
            && let Some((old, _)) = self.seen.pop_front()
        {
            self.seen_index.remove(&old);
        }
        self.seen_index.insert(cid.clone(), framed.clone());
        self.seen.push_back((cid, framed));
    }

    pub fn owe_receipt(&mut self, to: DeviceAddr, id: MsgId) {
        if !self.receipts_due.iter().any(|(t, i)| t == &to && i == &id) {
            self.receipts_due.push((to, id));
        }
    }

    /// The receipts owed, grouped by peer, at most [`RECEIPT_IDS_MAX`] ids
    /// each, and cleared: a receipt that does not arrive is owed again when
    /// the sender resends.
    pub fn take_receipts(&mut self) -> Vec<(DeviceAddr, Vec<MsgId>)> {
        let mut out: Vec<(DeviceAddr, Vec<MsgId>)> = Vec::new();
        for (to, id) in std::mem::take(&mut self.receipts_due) {
            match out
                .iter_mut()
                .find(|(t, ids)| t == &to && ids.len() < RECEIPT_IDS_MAX)
            {
                Some((_, ids)) => ids.push(id),
                None => out.push((to, vec![id])),
            }
        }
        out
    }

    /// The saved form, appended to the state's (encrypted, when sealed)
    /// inbox section: `u32` count of outbox entries, each `lp(user) ||
    /// device (u32) || id (16) || attempts (u32) || lp(ciphertext)`; then
    /// `u32` count of seen entries, each `lp(cid) || flag (u8)` and, when
    /// the flag is 1, `lp(user) || device (u32) || id (16)`. Then, only
    /// when either is non-empty (so a state with neither reads in older
    /// clients), `u32` count of ids no longer kept and `u32` count of
    /// delivered notices (those handed over first), each `lp(user) ||
    /// device (u32) || id (16)` (decision 0166). Receipts owed are not
    /// saved: the sender's resend makes them owed again. Notices already
    /// handed over are left out of an app's own export (`handed` false),
    /// which says the app has had them, as for messages (decision 0153).
    pub fn encode(&self, out: &mut Vec<u8>, handed: bool) {
        out.extend_from_slice(&(self.outbox.len() as u32).to_be_bytes());
        for p in &self.outbox {
            put_lp(out, p.to.user.as_bytes());
            out.extend_from_slice(&p.to.device.to_be_bytes());
            out.extend_from_slice(&p.id);
            out.extend_from_slice(&p.attempts.to_be_bytes());
            put_lp(out, &p.ciphertext);
        }
        out.extend_from_slice(&(self.seen.len() as u32).to_be_bytes());
        for (cid, framed) in &self.seen {
            put_lp(out, cid.as_bytes());
            match framed {
                None => out.push(0),
                Some((from, id)) => {
                    out.push(1);
                    put_lp(out, from.user.as_bytes());
                    out.extend_from_slice(&from.device.to_be_bytes());
                    out.extend_from_slice(id);
                }
            }
        }
        let handed: &[(DeviceAddr, MsgId)] = if handed { &self.notices_handed } else { &[] };
        let notices: Vec<&(DeviceAddr, MsgId)> = handed.iter().chain(self.notices.iter()).collect();
        if !self.given_up.is_empty() || !notices.is_empty() {
            out.extend_from_slice(&(self.given_up.len() as u32).to_be_bytes());
            for (to, id) in &self.given_up {
                put_addr_id(out, to, id);
            }
            out.extend_from_slice(&(notices.len() as u32).to_be_bytes());
            for (to, id) in notices {
                put_addr_id(out, to, id);
            }
        }
    }

    /// Read the saved form; `None` on anything malformed or trailing.
    /// Panic-free. Every restored message is due at the first poll.
    pub fn decode(b: &[u8]) -> Option<Delivery> {
        let mut d = Delivery::default();
        let (count, mut rest) = take_u32(b)?;
        for _ in 0..count {
            let (user, r) = take_lp(rest)?;
            let (device, r) = take_u32(r)?;
            let (id, r) = r.split_first_chunk::<16>()?;
            // Saved for the record; a restore gives each message its
            // resends again, since the state may predate a receipt that
            // never came.
            let (_attempts, r) = take_u32(r)?;
            let (ciphertext, r) = take_lp(r)?;
            d.outbox.push(Pending {
                to: DeviceAddr::new(std::str::from_utf8(user).ok()?.to_owned(), device),
                id: *id,
                ciphertext: ciphertext.to_vec(),
                attempts: 0,
                due: 0,
            });
            rest = r;
        }
        let (count, mut r0) = take_u32(rest)?;
        for _ in 0..count {
            let (cid, r) = take_lp(r0)?;
            let cid = std::str::from_utf8(cid).ok()?.to_owned();
            let (&flag, r) = r.split_first()?;
            let (framed, r) = match flag {
                0 => (None, r),
                1 => {
                    let (user, r) = take_lp(r)?;
                    let (device, r) = take_u32(r)?;
                    let (id, r) = r.split_first_chunk::<16>()?;
                    let from = DeviceAddr::new(std::str::from_utf8(user).ok()?.to_owned(), device);
                    (Some((from, *id)), r)
                }
                _ => return None,
            };
            d.saw(cid, framed);
            r0 = r;
        }
        if r0.is_empty() {
            return Some(d);
        }
        // Restored notices are all handed over again: the app may not have
        // had them.
        let (count, mut r) = take_u32(r0)?;
        for _ in 0..count {
            let (entry, rest) = take_addr_id(r)?;
            if d.given_up.len() >= GIVEN_UP_MAX {
                return None;
            }
            d.given_up.push_back(entry);
            r = rest;
        }
        // Handed and new together may be up to twice the bound; past that
        // the oldest go, as in `confirm`, rather than the whole state.
        let (count, mut r) = take_u32(r)?;
        for _ in 0..count {
            let (entry, rest) = take_addr_id(r)?;
            if d.notices.len() >= 2 * NOTICES_MAX {
                d.notices.remove(0);
            }
            d.notices.push(entry);
            r = rest;
        }
        r.is_empty().then_some(d)
    }
}

fn put_addr_id(out: &mut Vec<u8>, to: &DeviceAddr, id: &MsgId) {
    put_lp(out, to.user.as_bytes());
    out.extend_from_slice(&to.device.to_be_bytes());
    out.extend_from_slice(id);
}

fn take_addr_id(b: &[u8]) -> Option<((DeviceAddr, MsgId), &[u8])> {
    let (user, r) = take_lp(b)?;
    let (device, r) = take_u32(r)?;
    let (id, r) = r.split_first_chunk::<16>()?;
    let to = DeviceAddr::new(std::str::from_utf8(user).ok()?.to_owned(), device);
    Some(((to, *id), r))
}

fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_u32(b: &[u8]) -> Option<(u32, &[u8])> {
    let (n, rest) = b.split_first_chunk::<4>()?;
    Some((u32::from_be_bytes(*n), rest))
}

fn take_lp(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = take_u32(b)?;
    rest.split_at_checked(usize::try_from(len).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(u: &str) -> DeviceAddr {
        DeviceAddr::new(u, 1)
    }

    #[test]
    fn frames_round_trip_and_anything_else_is_raw_or_unknown() {
        let id = [7u8; 16];
        let m = message(&id, b"hello");
        assert_eq!(parse(&m), Frame::Message { id, body: b"hello" });
        assert_eq!(parse(&message(&id, b"")), Frame::Message { id, body: b"" });
        let r = receipt(&[[1; 16], [2; 16]]);
        assert_eq!(parse(&r), Frame::Receipt(vec![[1; 16], [2; 16]]));
        assert_eq!(parse(b"hello"), Frame::Raw(b"hello"));
        assert_eq!(parse(b""), Frame::Raw(b""));
        // Framed but cut short, extended, or of a later type: never text.
        assert_eq!(parse(&MAGIC), Frame::Unknown);
        assert_eq!(parse(&m[..MAGIC.len() + 10]), Frame::Unknown);
        assert_eq!(parse(&r[..r.len() - 1]), Frame::Unknown);
        let mut long = r.clone();
        long.push(0);
        assert_eq!(parse(&long), Frame::Unknown);
        let mut later = m.clone();
        later[MAGIC.len()] = 9;
        assert_eq!(parse(&later), Frame::Unknown);
        // Every prefix of a valid frame is handled without a panic.
        for n in 0..m.len() {
            let _ = parse(&m[..n]);
        }
    }

    #[test]
    fn a_receipt_confirms_only_what_was_sent_to_its_sender() {
        let mut d = Delivery::default();
        d.keep(addr("+bob"), [1; 16], b"c1".to_vec());
        d.keep(addr("+carol"), [1; 16], b"c2".to_vec());
        d.confirm(&addr("+carol"), &[[1; 16], [9; 16]]);
        assert_eq!(d.unconfirmed(), 1);
        assert_eq!(d.outbox[0].to, addr("+bob"));
        d.confirm(&addr("+bob"), &[[1; 16]]);
        assert_eq!(d.unconfirmed(), 0);
    }

    #[test]
    fn resends_back_off_and_stop_and_a_restore_starts_them_again() {
        let mut d = Delivery::default();
        d.keep(addr("+bob"), [1; 16], b"c".to_vec());
        let mut sent_at = Vec::new();
        for poll in 0..20_000u64 {
            d.polls = poll;
            if !d.due().is_empty() {
                sent_at.push(poll);
            }
        }
        assert_eq!(sent_at.len(), RESENDS_MAX as usize, "{sent_at:?}");
        assert_eq!(sent_at[0], BACKOFF_FIRST_POLLS);
        let gaps: Vec<u64> = sent_at.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|w| w[1] >= w[0]), "{gaps:?}");
        assert!(gaps.iter().all(|&g| g <= BACKOFF_MAX_POLLS), "{gaps:?}");
        assert_eq!(d.unconfirmed(), 1, "kept, though no longer resent");

        let mut saved = Vec::new();
        d.encode(&mut saved, true);
        let mut restored = Delivery::decode(&saved).expect("decodes");
        assert_eq!(
            restored.due().len(),
            1,
            "due at the first poll after a restore"
        );
    }

    #[test]
    fn a_ciphertext_decrypted_before_is_dropped_and_its_receipt_owed_again() {
        let mut d = Delivery::default();
        d.saw("cid-1".into(), Some((addr("+alice"), [3; 16])));
        d.saw("cid-2".into(), None);
        assert!(!d.seen_before("cid-3"));
        assert!(d.seen_before("cid-2"));
        assert!(d.receipts_due.is_empty(), "a raw message has no receipt");
        assert!(d.seen_before("cid-1"));
        assert!(d.seen_before("cid-1"));
        assert_eq!(d.take_receipts(), vec![(addr("+alice"), vec![[3; 16]])]);
        assert!(d.take_receipts().is_empty());
    }

    #[test]
    fn the_seen_record_is_bounded_and_survives_a_restore() {
        let mut d = Delivery::default();
        for i in 0..SEEN_MAX + 10 {
            d.saw(format!("c{i}"), None);
        }
        assert!(!d.seen_before("c0"), "the oldest is forgotten");
        assert!(d.seen_before(&format!("c{}", SEEN_MAX + 9)));
        d.saw("framed".into(), Some((addr("+a"), [5; 16])));
        let mut saved = Vec::new();
        d.encode(&mut saved, true);
        let mut restored = Delivery::decode(&saved).expect("decodes");
        assert!(restored.seen_before("framed"));
        assert_eq!(restored.take_receipts(), vec![(addr("+a"), vec![[5; 16]])]);
        assert!(Delivery::decode(&saved[..saved.len() - 1]).is_none());
        let mut trailing = saved.clone();
        trailing.push(0);
        assert!(Delivery::decode(&trailing).is_none());
        for n in 0..saved.len().min(4096) {
            let _ = Delivery::decode(&saved[..n]);
        }
    }

    #[test]
    fn receipts_are_grouped_by_peer_and_capped() {
        let mut d = Delivery::default();
        for i in 0..(RECEIPT_IDS_MAX + 3) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.owe_receipt(addr("+a"), id);
        }
        d.owe_receipt(addr("+b"), [1; 16]);
        d.owe_receipt(addr("+b"), [1; 16]);
        let r = d.take_receipts();
        let sizes: Vec<(String, usize)> = r
            .iter()
            .map(|(t, ids)| (t.user.clone(), ids.len()))
            .collect();
        assert_eq!(
            sizes,
            vec![
                ("+a".into(), RECEIPT_IDS_MAX),
                ("+a".into(), 3),
                ("+b".into(), 1)
            ]
        );
        for (_, ids) in &r {
            assert!(matches!(parse(&receipt(ids)), Frame::Receipt(v) if v == *ids));
        }
    }

    fn nth(i: usize) -> MsgId {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        id
    }

    #[test]
    fn the_outbox_is_bounded_dropping_what_stopped_resending_first() {
        let mut d = Delivery::default();
        let peers = ["+a", "+b", "+c", "+d"];
        for i in 0..OUTBOX_MAX {
            d.keep(addr(peers[i % 4]), nth(i), vec![]);
        }
        d.outbox[5].attempts = RESENDS_MAX;
        let five = d.outbox[5].id;
        let to_five = d.outbox[5].to.clone();
        let first = d.outbox[0].id;
        assert!(d.has_room(&addr("+e")));
        d.keep(addr("+e"), [0xff; 16], vec![]);
        assert_eq!(d.unconfirmed(), OUTBOX_MAX);
        assert!(!d.outbox.iter().any(|p| p.id == five));
        // Decision 0166: nothing still being resent is dropped; a send is
        // refused instead.
        assert!(
            !d.has_room(&addr("+e")),
            "full of messages still being resent"
        );
        assert!(d.outbox.iter().any(|p| p.id == first));
        // A late receipt for the one no longer kept still reports it.
        assert!(d.confirm(&to_five, &[five]));
        assert_eq!(d.take_notices(), vec![(to_five, five)]);
    }

    /// One recipient holds at most a quarter of the outbox: a contact who
    /// never comes online stops sends to itself, not to anyone else.
    #[test]
    fn one_recipient_cannot_fill_the_outbox() {
        let mut d = Delivery::default();
        for i in 0..OUTBOX_MAX / 4 {
            assert!(d.has_room(&addr("+silent")));
            d.keep(addr("+silent"), nth(i), vec![]);
        }
        assert!(!d.has_room(&addr("+silent")), "its share is used");
        assert!(d.has_room(&addr("+other")), "others are not blocked");
        // One of its own that stopped resending makes way, and only for it.
        d.outbox[3].attempts = RESENDS_MAX;
        let three = d.outbox[3].id;
        assert!(d.has_room(&addr("+silent")));
        d.keep(addr("+silent"), [0xff; 16], vec![]);
        assert!(!d.outbox.iter().any(|p| p.id == three));
        assert_eq!(d.unconfirmed(), OUTBOX_MAX / 4);
    }

    /// Every message the outbox can hold, confirmed at once, gives its
    /// notice: none is dropped for the bound.
    #[test]
    fn a_whole_outbox_confirmed_at_once_loses_no_notice() {
        let mut d = Delivery::default();
        let peers = ["+a", "+b", "+c", "+d"];
        for i in 0..OUTBOX_MAX {
            d.keep(addr(peers[i % 4]), nth(i), vec![]);
        }
        for p in peers {
            let ids: Vec<MsgId> = (0..OUTBOX_MAX)
                .filter(|i| peers[i % 4] == p)
                .map(nth)
                .collect();
            for chunk in ids.chunks(RECEIPT_IDS_MAX) {
                d.confirm(&addr(p), chunk);
            }
        }
        assert_eq!(d.take_notices().len(), OUTBOX_MAX);
        let mut saved = Vec::new();
        d.encode(&mut saved, true);
        assert_eq!(
            Delivery::decode(&saved).unwrap().take_notices().len(),
            OUTBOX_MAX
        );
    }

    /// Decision 0166: each confirmed message gives one notice, handed over
    /// and then kept until released, and a restore hands over again what
    /// was not released.
    #[test]
    fn delivered_notices_are_kept_until_released_and_survive_a_restore() {
        let mut d = Delivery::default();
        d.keep(addr("+bob"), [1; 16], b"c1".to_vec());
        d.keep(addr("+bob"), [2; 16], b"c2".to_vec());
        assert!(
            !d.confirm(&addr("+carol"), &[[1; 16]]),
            "not carol's to confirm"
        );
        assert!(d.confirm(&addr("+bob"), &[[1; 16]]));
        assert!(
            !d.confirm(&addr("+bob"), &[[1; 16]]),
            "one notice per message"
        );
        assert_eq!(d.take_notices(), vec![(addr("+bob"), [1; 16])]);
        assert!(d.take_notices().is_empty());

        let mut saved = Vec::new();
        d.encode(&mut saved, true);
        let mut back = Delivery::decode(&saved).expect("decodes");
        assert_eq!(
            back.take_notices(),
            vec![(addr("+bob"), [1; 16])],
            "handed over again"
        );

        // An app's own export says it has had what it was handed.
        let mut exported = Vec::new();
        d.encode(&mut exported, false);
        assert!(
            Delivery::decode(&exported)
                .unwrap()
                .take_notices()
                .is_empty()
        );

        assert!(d.release_notices());
        let mut saved = Vec::new();
        d.encode(&mut saved, true);
        let mut empty = Delivery::default();
        empty.keep(addr("+bob"), [2; 16], b"c2".to_vec());
        let mut plain = Vec::new();
        empty.encode(&mut plain, true);
        assert_eq!(saved, plain, "nothing to report adds no section");
        assert!(Delivery::decode(&saved).unwrap().take_notices().is_empty());
    }
}
