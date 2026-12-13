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

/// The most messages kept waiting; beyond it the oldest that has used up
/// its resends is dropped, then the oldest of all.
pub(crate) const OUTBOX_MAX: usize = 4096;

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
}

impl Delivery {
    /// Keep a sent framed message until it is confirmed.
    pub fn keep(&mut self, to: DeviceAddr, id: MsgId, ciphertext: Vec<u8>) {
        if self.outbox.len() >= OUTBOX_MAX {
            let drop_at = self
                .outbox
                .iter()
                .position(|p| p.attempts >= RESENDS_MAX)
                .unwrap_or(0);
            self.outbox.remove(drop_at);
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

    /// A receipt from `from`: those of its ids sent to it are delivered.
    /// Ids it was not sent are ignored, so a peer can confirm only its own.
    pub fn confirm(&mut self, from: &DeviceAddr, ids: &[MsgId]) {
        self.outbox
            .retain(|p| !(&p.to == from && ids.contains(&p.id)));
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
    /// the flag is 1, `lp(user) || device (u32) || id (16)`. Receipts owed
    /// are not saved: the sender's resend makes them owed again.
    pub fn encode(&self, out: &mut Vec<u8>) {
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
        r0.is_empty().then_some(d)
    }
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
        d.encode(&mut saved);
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
        d.encode(&mut saved);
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

    #[test]
    fn the_outbox_is_bounded_dropping_what_stopped_resending_first() {
        let mut d = Delivery::default();
        for i in 0..OUTBOX_MAX {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.keep(addr("+a"), id, vec![]);
        }
        d.outbox[5].attempts = RESENDS_MAX;
        let five = d.outbox[5].id;
        let first = d.outbox[0].id;
        d.keep(addr("+a"), [0xff; 16], vec![]);
        assert_eq!(d.unconfirmed(), OUTBOX_MAX);
        assert!(!d.outbox.iter().any(|p| p.id == five));
        d.keep(addr("+a"), [0xfe; 16], vec![]);
        assert!(!d.outbox.iter().any(|p| p.id == first), "then the oldest");
    }
}
