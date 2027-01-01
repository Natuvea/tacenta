//! Exactly-once delivery (decision 0156): the frame inside the encryption, the outbox a sender
//! keeps until the recipient confirms, the recipient's record of what it
//! has already decrypted, and the receipts it owes.
//!
//! Nothing here touches the network or the session: `lib.rs` drives it.

use std::collections::{HashMap, VecDeque};

use tacenta_core::crypto::IdentityEc;
use tacenta_devicelist::valid_user;
use tacenta_relay::DeviceAddr;

/// A framed message's id: 16 random bytes, made by the sender.
pub(crate) type MsgId = [u8; 16];

/// The first bytes of every framed plaintext. It starts with a zero byte,
/// which no text message does, and ends in a version byte.
pub(crate) const MAGIC: [u8; 16] = *b"\x00tacenta-frame\x00\x01";

/// The first bytes of a padded frame (metadata protection, part M2): a
/// frame as above, its length, then zero bytes up to [`padded_len`], so the
/// size the relay sees says little about the content. It differs from
/// [`MAGIC`] only in the version byte.
pub(crate) const MAGIC_PADDED: [u8; 16] = *b"\x00tacenta-frame\x00\x02";

/// The smallest padded plaintext: a short text, a receipt and a list of
/// records below it all look alike.
pub(crate) const PAD_MIN: usize = 256;

/// The largest padded plaintext: a message of [`crate::MAX_MESSAGE_BYTES`]
/// in its frame, in a padded frame (just under 1 MiB). Everything above
/// 512 KiB pads to it.
pub(crate) const PAD_MAX: usize =
    crate::MAX_MESSAGE_BYTES + MAGIC.len() + 1 + 16 + MAGIC_PADDED.len() + 4;

const TYPE_MESSAGE: u8 = 1;
const TYPE_RECEIPT: u8 = 2;
/// A phone's checked-contact records for its own computer (decision 0162).
const TYPE_RECORDS: u8 = 3;
/// A copy of a message this person sent, for their other device.
const TYPE_SENT: u8 = 4;

/// The id a receipt carries when it answers no message: its sender opened a
/// new session with this person's other device, the old one being broken.
pub(crate) const NEW_SESSION: MsgId = [0; 16];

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
    /// A phone's records, for its computer.
    Records(&'a [u8]),
    /// What this person sent to `user` from their other device.
    Sent {
        /// The run the number belongs to.
        run: RunId,
        /// Counts the copies that device owed this one in this run, from 1,
        /// so a missing one shows.
        number: u64,
        /// What `send` returned there.
        id: MsgId,
        user: &'a str,
        body: &'a [u8],
    },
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

/// A copy of the message `id` sent to `user`, for this person's other
/// device: the message's frame with a run, a number and the name added.
pub(crate) fn sent(
    (run, number): (&RunId, u64),
    id: &MsgId,
    user: &str,
    body: &[u8],
) -> Option<Vec<u8>> {
    let len = u8::try_from(user.len()).ok()?;
    let mut out = MAGIC.to_vec();
    out.push(TYPE_SENT);
    out.extend_from_slice(run);
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(id);
    out.push(len);
    out.extend_from_slice(user.as_bytes());
    out.extend_from_slice(body);
    Some(out)
}

/// The bytes [`sent`] adds to a message's frame, for a message to `user`.
pub(crate) fn sent_extra(user: &str) -> usize {
    8 + 8 + 1 + user.len()
}

/// A phone's records for its computer.
pub(crate) fn records(bytes: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(TYPE_RECORDS);
    out.extend_from_slice(bytes);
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

/// The size a padded frame of `n` bytes is padded to: the next power of
/// two, at least [`PAD_MIN`], at most [`PAD_MAX`] (and never below `n`).
pub(crate) fn padded_len(n: usize) -> usize {
    n.max(PAD_MIN).next_power_of_two().min(PAD_MAX).max(n)
}

/// `frame` (a frame made above) in a padded frame.
pub(crate) fn pad(frame: &[u8]) -> Vec<u8> {
    pad_with(frame, 0)
}

/// [`pad`], sized as if `frame` were `extra` bytes longer. A friend's
/// message leaves room for what its copy adds ([`sent_extra`]), so the two
/// are always the same size and the size does not tell which is which.
pub(crate) fn pad_with(frame: &[u8], extra: usize) -> Vec<u8> {
    let n = MAGIC_PADDED.len() + 4 + frame.len();
    // Never past the largest size: a message that only just fits still goes.
    let size = padded_len(n + extra).min(PAD_MAX).max(n);
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&MAGIC_PADDED);
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    out.extend_from_slice(frame);
    out.resize(size, 0);
    out
}

/// Read a plaintext. Panic-free on any input.
pub(crate) fn parse(plaintext: &[u8]) -> Frame<'_> {
    if let Some(rest) = plaintext.strip_prefix(&MAGIC_PADDED) {
        // One encoding only: the stated length within, zeros after, and a
        // frame inside (not text, not another padded frame).
        let Some((len, rest)) = rest.split_first_chunk::<4>() else {
            return Frame::Unknown;
        };
        let len = u32::from_be_bytes(*len) as usize;
        if len > rest.len() || rest[len..].iter().any(|&b| b != 0) {
            return Frame::Unknown;
        }
        return match parse_frame(&rest[..len]) {
            Frame::Raw(_) => Frame::Unknown,
            frame => frame,
        };
    }
    parse_frame(plaintext)
}

fn parse_frame(plaintext: &[u8]) -> Frame<'_> {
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
        TYPE_RECORDS => Frame::Records(rest),
        TYPE_SENT => parse_sent(rest).unwrap_or(Frame::Unknown),
        _ => Frame::Unknown,
    }
}

fn parse_sent(b: &[u8]) -> Option<Frame<'_>> {
    let (run, b) = b.split_first_chunk::<8>()?;
    let (number, b) = b.split_first_chunk::<8>()?;
    let (id, b) = b.split_first_chunk::<16>()?;
    let (&len, b) = b.split_first()?;
    let (user, body) = b.split_at_checked(usize::from(len))?;
    let user = std::str::from_utf8(user).ok()?;
    valid_user(user).then_some(Frame::Sent {
        run: *run,
        number: u64::from_be_bytes(*number),
        id: *id,
        user,
        body,
    })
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
    /// The relay said that it has it. Until then it goes ahead of anything
    /// newer to the same device ([`Delivery::next_unsent`]). Not saved.
    pub taken: bool,
}

impl Pending {
    /// Count a try at poll `now`. One that the relay does not have stays due
    /// for a few more tries, so that newer messages do not overtake it.
    fn try_again(&mut self, now: u64) {
        self.attempts += 1;
        self.due = now + self.wait();
    }

    /// How many polls until the next try.
    fn wait(&self) -> u64 {
        if self.taken {
            backoff(self.attempts)
        } else if self.attempts > self.in_place() {
            backoff(self.attempts - self.in_place() - 1)
        } else {
            0
        }
    }

    /// The tries it keeps its place for.
    fn in_place(&self) -> u32 {
        if self.taken || self.large() {
            0
        } else {
            TRIES_IN_PLACE
        }
    }

    /// Whether it has used up its resends.
    fn spent(&self) -> bool {
        self.attempts >= RESENDS_MAX + self.in_place()
    }

    fn large(&self) -> bool {
        self.ciphertext.len() > LARGE
    }
}

/// Names one run of numbered copies: 8 random bytes.
pub(crate) type RunId = [u8; 8];

/// The copies this device makes for the other one, counted. The count starts
/// again at 1, under a new id, when the other device is a new one or the
/// sessions were dropped: a phone started from an older state would otherwise
/// use numbers a second time, and copies lost then would not show.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Run {
    /// The key of the device the copies are for.
    to: IdentityEc,
    id: RunId,
    /// The number of the last copy owed.
    made: u64,
}

impl Run {
    fn new(to: IdentityEc) -> Run {
        use rand::{RngCore as _, TryRngCore as _};
        let mut id = RunId::default();
        rand::rngs::OsRng.unwrap_err().fill_bytes(&mut id);
        Run { to, id, made: 0 }
    }
}

/// What is known of this person's other device from what it sent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Heard {
    /// It is told by its key: the server gives the device numbers.
    key: IdentityEc,
    /// Where it last sent from.
    device: u32,
    /// The run of its last copy and the highest number in it.
    run: RunId,
    highest: u64,
}

/// Something waiting to go to this person's other device: a copy of a sent
/// message, or a receipt for [`NEW_SESSION`]. It leaves as soon as the server
/// takes it: no receipt is awaited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WaitingCopy {
    /// The device it is encrypted for. `None` while there was no session to
    /// encrypt it on: a poll opens one.
    pub device: Option<u32>,
    pub id: MsgId,
    /// What goes to the server; the padded frame while `device` is `None`.
    /// Encrypted once, and saved before it goes.
    pub bytes: Vec<u8>,
}

/// What a send owes this person's other device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OwnCopy {
    Made(WaitingCopy),
    /// It could not be made. It still takes a number, so the other device
    /// can tell that a message is missing there.
    Skipped,
}

/// The most copies waiting, and their most bytes in all: they are written
/// with every save.
pub(crate) const COPIES_MAX: usize = 256;
pub(crate) const COPIES_BYTES_MAX: usize = 4 * 1024 * 1024;

/// The copies one poll sends, so that a long queue does not hold up what
/// arrives.
pub(crate) const COPIES_PER_POLL: usize = 16;

/// For each message in the saved inbox that is a copy: its place there, and
/// the friend it was sent to.
pub(crate) type SentTo = Vec<(u32, String)>;

/// The resends a message gets before it is left waiting, reported in
/// [`Delivery::unconfirmed`] but sent no more until a restore.
pub(crate) const RESENDS_MAX: u32 = 10;

/// The failed resends after which a message that the relay does not have
/// waits like any other, and newer ones may go before it. They come on top of
/// [`RESENDS_MAX`]. A [`LARGE`] one has none, and no send waits for it: a slow
/// network may never carry it, and each try takes long.
const TRIES_IN_PLACE: u32 = 3;

/// A ciphertext over this many bytes is large.
const LARGE: usize = 64 * 1024;

/// How many polls to wait after try number `tries`.
pub(crate) fn backoff(tries: u32) -> u64 {
    BACKOFF_FIRST_POLLS
        .saturating_mul(1u64 << tries.min(16))
        .min(BACKOFF_MAX_POLLS)
}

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
    /// decrypted or failed to (reported once), oldest first, with the framed
    /// message's id when it was one, so a resent copy is dropped and its
    /// receipt sent again.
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
    /// Copies for this person's other device, oldest first. Apart from the
    /// outbox: a copy takes no room from messages, and gives no notice.
    pub copies: VecDeque<WaitingCopy>,
    /// The run of the copies made here.
    run: Option<Run>,
    /// The other device, as last heard from.
    heard: Option<Heard>,
    /// A resend got no answer: polls resend nothing until one has fetched,
    /// so failing resends do not hold back what arrives. Not saved.
    pub resend_failed: bool,
    /// Times in a row the first copy could not go, and the poll to try
    /// again at. Not saved.
    pub copies_tries: u32,
    pub copies_due: u64,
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
            .position(|p| p.spent() && (!own || &p.to == to))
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
    ///
    /// Due at once until the relay has it ([`answered`](Self::answered)); a
    /// [`LARGE`] one after a while, so that short ones go before it is tried
    /// again.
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
        let large = ciphertext.len() > LARGE;
        let wait = if large { BACKOFF_FIRST_POLLS } else { 0 };
        self.outbox.push(Pending {
            to,
            id,
            ciphertext,
            attempts: 0,
            due: self.polls + wait,
            taken: false,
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

    /// The oldest message to resend at this poll, marked as sent again. One
    /// at a time: if its request fails, those after it have not used up a try
    /// and are still due at the next poll. Waiting longer, they could be
    /// overtaken by so many new ones that they no longer decrypt.
    pub fn next_due(&mut self) -> Option<(DeviceAddr, MsgId, Vec<u8>)> {
        let now = self.polls;
        let mut waiting = self.outbox.iter_mut();
        let p = waiting.find(|p| !p.spent() && p.due <= now)?;
        p.try_again(now);
        Some((p.to.clone(), p.id, p.ciphertext.clone()))
    }

    /// The oldest message to `to`, before the message `new`, that the relay
    /// never said it has. It goes first: a device keeps the keys of a few
    /// steps of the session only, so a message that many newer ones overtake
    /// can no longer be read. One that failed often, or is [`LARGE`], waits for
    /// its poll.
    pub fn next_unsent(&mut self, to: &DeviceAddr, new: &MsgId) -> Option<(MsgId, Vec<u8>)> {
        let now = self.polls;
        let p = self
            .outbox
            .iter_mut()
            .take_while(|p| &p.to != to || &p.id != new)
            .find(|p| &p.to == to && !p.taken && !p.large() && !p.spent() && p.due <= now)?;
        p.try_again(now);
        Some((p.id, p.ciphertext.clone()))
    }

    /// The relay answered for the message `id` to `to`: it has it (`taken`),
    /// or it has no room now. Either way the next try waits.
    pub fn answered(&mut self, to: &DeviceAddr, id: &MsgId, taken: bool) {
        let now = self.polls;
        if let Some(p) = self.waiting(to, id) {
            p.taken |= taken;
            p.due = now + p.wait().max(1);
        }
    }

    /// The try of the message `id` to `to` does not count: it was not sent,
    /// since the client is paused or could not connect, or another has failed
    /// since the last poll that fetched, so that one outage counts once.
    pub fn not_tried(&mut self, to: &DeviceAddr, id: &MsgId) {
        let now = self.polls;
        if let Some(p) = self.waiting(to, id) {
            p.attempts = p.attempts.saturating_sub(1);
            p.due = now;
        }
    }

    fn waiting(&mut self, to: &DeviceAddr, id: &MsgId) -> Option<&mut Pending> {
        self.outbox.iter_mut().find(|p| &p.to == to && &p.id == id)
    }

    /// Sent and not confirmed, oldest first.
    pub fn unconfirmed(&self) -> usize {
        self.outbox.len()
    }

    /// Copies are for the device with key `to` from now on. What waits for
    /// another one is dropped, and the numbers start again.
    pub fn copies_for(&mut self, to: &IdentityEc) {
        if self.run.as_ref().is_some_and(|r| r.to == *to) {
            return;
        }
        if self.run.replace(Run::new(*to)).is_some() {
            self.copies.clear();
        }
    }

    /// There is no other device any more.
    pub fn no_copies(&mut self) {
        self.run = None;
        self.copies.clear();
    }

    /// The sessions were dropped: number the copies anew.
    pub fn restart_run(&mut self) {
        self.run = self.run.take().map(|r| Run::new(r.to));
    }

    /// The run and number the next copy takes.
    pub fn next_copy(&self) -> Option<(&RunId, u64)> {
        let run = self.run.as_ref()?;
        Some((&run.id, run.made.saturating_add(1)))
    }

    /// Owe the other device a new session: a receipt that names no message
    /// goes on one. It goes after the copies already encrypted, all on the
    /// old session: a device answers on the session it last read, so one of
    /// those read later would bring the old session back. It goes before the
    /// copies not yet encrypted. It stays owed until the server takes it, and
    /// is saved, so nothing that stops a poll loses it.
    pub fn owe_session(&mut self) {
        self.copies.retain(|c| c.id != NEW_SESSION);
        let encrypted = self.copies.iter().take_while(|c| c.device.is_some());
        self.copies.insert(
            encrypted.count(),
            WaitingCopy {
                device: None,
                id: NEW_SESSION,
                bytes: pad(&receipt(&[NEW_SESSION])),
            },
        );
        self.copies_soon();
    }

    /// Whether the new session that is owed has still to be opened.
    pub fn session_to_open(&self) -> bool {
        let mut waiting = self.copies.iter();
        waiting.any(|c| c.id == NEW_SESSION && c.device.is_none())
    }

    /// Try the first copy again with the next poll.
    pub fn copies_soon(&mut self) {
        self.copies_tries = 0;
        self.copies_due = 0;
    }

    pub fn owes_session(&self) -> bool {
        self.copies.iter().any(|c| c.id == NEW_SESSION)
    }

    /// The first copy could not go now: try again later, and later still
    /// each time.
    pub fn copies_wait(&mut self) {
        self.copies_tries = self.copies_tries.saturating_add(1);
        self.copies_due = self.polls + backoff(self.copies_tries);
    }

    /// Whether another copy, of `len` bytes, can wait.
    pub fn has_copy_room(&self, len: usize) -> bool {
        let waiting: usize = self.copies.iter().map(|c| c.bytes.len()).sum();
        self.copies.len() < COPIES_MAX && waiting.saturating_add(len) <= COPIES_BYTES_MAX
    }

    /// Keep what a send owes the other device. Called where the friend's
    /// message is kept, so one save holds both or neither.
    pub fn keep_copy(&mut self, copy: OwnCopy) {
        if let Some(run) = &mut self.run {
            run.made = run.made.saturating_add(1);
        }
        if let OwnCopy::Made(copy) = copy {
            self.copies.push_back(copy);
        }
    }

    /// Undo the last [`keep_copy`](Self::keep_copy), of the message `id`:
    /// that message was not sent.
    pub fn take_back_copy(&mut self, id: &MsgId) {
        if let Some(run) = &mut self.run {
            run.made = run.made.saturating_sub(1);
        }
        let _ = self.copies.pop_back_if(|c| c.id == *id);
    }

    /// The other device, whose key is `key`, sent something from `device`.
    pub fn heard_from(&mut self, key: &IdentityEc, device: u32) {
        match &mut self.heard {
            Some(h) if h.key == *key => h.device = device,
            other => {
                *other = Some(Heard {
                    key: *key,
                    device,
                    run: RunId::default(),
                    highest: 0,
                });
            }
        }
    }

    /// Where the device with key `key` last sent from.
    pub fn heard_at(&self, key: &IdentityEc) -> Option<u32> {
        self.heard
            .as_ref()
            .filter(|h| h.key == *key)
            .map(|h| h.device)
    }

    /// Copy `number` of `run` came from the other device
    /// ([`heard_from`](Self::heard_from) is called first). Whether one before
    /// it in that run is missing; every run starts at 1.
    pub fn saw_copy(&mut self, run: &RunId, number: u64) -> bool {
        let Some(heard) = &mut self.heard else {
            return false;
        };
        if heard.run != *run {
            heard.run = *run;
            heard.highest = 0;
        }
        let missing = number > heard.highest.saturating_add(1);
        heard.highest = heard.highest.max(number);
        missing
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
    ///
    /// Then, only when there is anything of it, the copies: a flag and, when
    /// 1, the run made here (key (33), run (8), last number (`u64`)); a flag
    /// and, when 1, the other device (key (33), device (`u32`), run (8),
    /// highest number (`u64`)); `u32` count of copies waiting, each a flag
    /// and, when 1 (encrypted), the device (`u32`), then `id (16) ||
    /// lp(bytes)`; and `u32` count of `sent`, each a place in the inbox
    /// (`u32`) and `lp(user)`. The two counts before it are then always
    /// written.
    pub fn encode(&self, out: &mut Vec<u8>, handed: bool, sent: &[(u32, String)]) {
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
        let copies = self.run.is_some()
            || self.heard.is_some()
            || !self.copies.is_empty()
            || !sent.is_empty();
        if !self.given_up.is_empty() || !notices.is_empty() || copies {
            out.extend_from_slice(&(self.given_up.len() as u32).to_be_bytes());
            for (to, id) in &self.given_up {
                put_addr_id(out, to, id);
            }
            out.extend_from_slice(&(notices.len() as u32).to_be_bytes());
            for (to, id) in notices {
                put_addr_id(out, to, id);
            }
        }
        if !copies {
            return;
        }
        out.push(u8::from(self.run.is_some()));
        if let Some(run) = &self.run {
            out.extend_from_slice(&run.to);
            out.extend_from_slice(&run.id);
            out.extend_from_slice(&run.made.to_be_bytes());
        }
        out.push(u8::from(self.heard.is_some()));
        if let Some(heard) = &self.heard {
            out.extend_from_slice(&heard.key);
            out.extend_from_slice(&heard.device.to_be_bytes());
            out.extend_from_slice(&heard.run);
            out.extend_from_slice(&heard.highest.to_be_bytes());
        }
        out.extend_from_slice(&(self.copies.len() as u32).to_be_bytes());
        for c in &self.copies {
            out.push(u8::from(c.device.is_some()));
            if let Some(device) = c.device {
                out.extend_from_slice(&device.to_be_bytes());
            }
            out.extend_from_slice(&c.id);
            put_lp(out, &c.bytes);
        }
        out.extend_from_slice(&(sent.len() as u32).to_be_bytes());
        for (at, user) in sent {
            out.extend_from_slice(&at.to_be_bytes());
            put_lp(out, user.as_bytes());
        }
    }

    /// Read the saved form, after an inbox of `inbox` messages: this, and
    /// which of those messages are copies. `None` on anything malformed or
    /// trailing. Panic-free. Every restored message is due at the first
    /// poll.
    pub fn decode(b: &[u8], inbox: u32) -> Option<(Delivery, SentTo)> {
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
                taken: false,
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
            return Some((d, Vec::new()));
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
        if r.is_empty() {
            return Some((d, Vec::new()));
        }
        let (there, mut r) = take_flag(r)?;
        if there {
            let (to, rest) = r.split_first_chunk::<33>()?;
            let (id, rest) = rest.split_first_chunk::<8>()?;
            let (made, rest) = rest.split_first_chunk::<8>()?;
            d.run = Some(Run {
                to: *to,
                id: *id,
                made: u64::from_be_bytes(*made),
            });
            r = rest;
        }
        let (there, mut r) = take_flag(r)?;
        if there {
            let (key, rest) = r.split_first_chunk::<33>()?;
            let (device, rest) = take_u32(rest)?;
            let (run, rest) = rest.split_first_chunk::<8>()?;
            let (highest, rest) = rest.split_first_chunk::<8>()?;
            d.heard = Some(Heard {
                key: *key,
                device,
                run: *run,
                highest: u64::from_be_bytes(*highest),
            });
            r = rest;
        }
        // The copies, and one receipt for a new session.
        let (count, mut r) = take_u32(r)?;
        if count as usize > COPIES_MAX + 1 {
            return None;
        }
        for _ in 0..count {
            let (encrypted, mut rest) = take_flag(r)?;
            let mut device = None;
            if encrypted {
                let (number, after) = take_u32(rest)?;
                device = Some(number);
                rest = after;
            }
            let (id, rest) = rest.split_first_chunk::<16>()?;
            let (bytes, rest) = take_lp(rest)?;
            d.copies.push_back(WaitingCopy {
                device,
                id: *id,
                bytes: bytes.to_vec(),
            });
            r = rest;
        }
        let (count, mut r) = take_u32(r)?;
        let mut sent: SentTo = Vec::new();
        for _ in 0..count {
            let (at, rest) = take_u32(r)?;
            let (user, rest) = take_lp(rest)?;
            let user = std::str::from_utf8(user).ok()?;
            // In order, each once, and only of messages that are there.
            if at >= inbox || sent.last().is_some_and(|(last, _)| at <= *last) || !valid_user(user)
            {
                return None;
            }
            sent.push((at, user.to_owned()));
            r = rest;
        }
        r.is_empty().then_some((d, sent))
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

fn take_flag(b: &[u8]) -> Option<(bool, &[u8])> {
    match b.split_first()? {
        (0, rest) => Some((false, rest)),
        (1, rest) => Some((true, rest)),
        _ => None,
    }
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

    /// A saved form with no copies in its inbox.
    fn decode(b: &[u8]) -> Option<Delivery> {
        Delivery::decode(b, 0).map(|(d, _)| d)
    }

    fn addr(u: &str) -> DeviceAddr {
        DeviceAddr::new(u, 1)
    }

    #[test]
    fn padded_frames_hide_the_length_within_a_bucket() {
        let id = [7u8; 16];
        let short = pad(&message(&id, b"hi"));
        let longer = pad(&message(&id, &[b'x'; 200]));
        let receipt_one = pad(&receipt(&[[1; 16]]));
        let records_some = pad(&records(&[3; 100]));
        // Exact: one bucket for all four.
        assert_eq!(short.len(), PAD_MIN);
        assert_eq!(longer.len(), PAD_MIN);
        assert_eq!(receipt_one.len(), PAD_MIN);
        assert_eq!(records_some.len(), PAD_MIN);
        assert_eq!(parse(&short), Frame::Message { id, body: b"hi" });
        assert_eq!(parse(&receipt_one), Frame::Receipt(vec![[1; 16]]));
        assert_eq!(parse(&records_some), Frame::Records(&[3; 100]));
        // The bucket edges: a frame that fills 256 stays there, one byte
        // more goes to 512.
        let edge = PAD_MIN - MAGIC_PADDED.len() - 4 - MAGIC.len() - 1 - 16;
        assert_eq!(pad(&message(&id, &vec![0; edge])).len(), 256);
        assert_eq!(pad(&message(&id, &vec![0; edge + 1])).len(), 512);
        // The largest message pads to the cap, and so does one whose frame
        // is just over 512 KiB; one just under stays at 512 KiB.
        let max = crate::MAX_MESSAGE_BYTES;
        let head = MAGIC_PADDED.len() + 4 + MAGIC.len() + 1 + 16;
        assert_eq!(pad(&message(&id, &vec![0; max])).len(), PAD_MAX);
        assert_eq!(
            pad(&message(&id, &vec![0; 512 * 1024 - head + 1])).len(),
            PAD_MAX
        );
        assert_eq!(
            pad(&message(&id, &vec![0; 512 * 1024 - head])).len(),
            512 * 1024
        );
    }

    #[test]
    fn a_padded_frame_has_one_encoding() {
        let id = [7u8; 16];
        let good = pad(&message(&id, b"hi"));
        // A nonzero byte in the padding.
        let mut dirty = good.clone();
        *dirty.last_mut().unwrap() = 1;
        assert_eq!(parse(&dirty), Frame::Unknown);
        // A length past the end.
        let mut past = good.clone();
        past[16..20].copy_from_slice(&(good.len() as u32).to_be_bytes());
        assert_eq!(parse(&past), Frame::Unknown);
        // Text, or another padded frame, inside.
        assert_eq!(parse(&pad(b"plain text")), Frame::Unknown);
        assert_eq!(parse(&pad(&good)), Frame::Unknown);
        // Cut short anywhere, without a panic; short of the length is Unknown.
        for n in 0..good.len() {
            let got = parse(&good[..n]);
            if n < MAGIC_PADDED.len() + 4 + MAGIC.len() + 1 + 16 + 2 {
                assert!(matches!(got, Frame::Unknown | Frame::Raw(_)), "{n}");
            }
        }
        // Not padded at all still parses as before.
        assert_eq!(
            parse(&message(&id, b"hi")),
            Frame::Message { id, body: b"hi" }
        );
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
        d.answered(&addr("+bob"), &[1; 16], true);
        let mut sent_at = Vec::new();
        for poll in 0..20_000u64 {
            d.polls = poll;
            if d.next_due().is_some() {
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
        d.encode(&mut saved, true, &[]);
        let mut restored = decode(&saved).expect("decodes");
        assert!(
            restored.next_due().is_some(),
            "due at the first poll after a restore"
        );
        restored.answered(&addr("+bob"), &[1; 16], true);
        assert!(restored.next_due().is_none(), "once a poll");
    }

    /// The tries in place come on top: refused each time, a message is tried
    /// for about as long as one that the relay has.
    #[test]
    fn what_the_relay_never_had_is_tried_as_long_as_the_rest() {
        let bob = addr("+bob");
        let mut last = [0, 0];
        for (n, taken) in [(0, true), (1, false)] {
            let mut d = Delivery::default();
            d.keep(bob.clone(), [1; 16], vec![1]);
            d.answered(&bob, &[1; 16], taken);
            for poll in 0..20_000 {
                d.polls = poll;
                if let Some((to, id, _)) = d.next_due() {
                    d.answered(&to, &id, taken);
                    last[n] = poll;
                }
            }
        }
        assert!(last[1] > 1_000 && last[0] > 1_000, "{last:?}");
    }

    #[test]
    fn what_the_relay_never_had_goes_before_anything_newer() {
        let bob = addr("+bob");
        let mut d = Delivery::default();
        for n in 1..=3 {
            d.keep(bob.clone(), [n; 16], vec![n]);
        }
        d.keep(addr("+carol"), [9; 16], vec![9]);
        d.answered(&bob, &[1; 16], true);
        // Sending the third: the first is at the relay, the second is not.
        let (id, _) = d.next_unsent(&bob, &[3; 16]).unwrap();
        assert_eq!(id, [2; 16]);
        d.not_tried(&bob, &id);
        // It keeps its place while it fails, a few times.
        for _ in 0..TRIES_IN_PLACE {
            assert_eq!(d.next_unsent(&bob, &[3; 16]).unwrap().0, id);
        }
        d.next_unsent(&bob, &[3; 16]).unwrap();
        assert!(d.next_unsent(&bob, &[3; 16]).is_none(), "then waits");
        d.answered(&bob, &[3; 16], true);
        // It comes back soon: the tries in place do not count for the wait.
        for _ in 0..BACKOFF_FIRST_POLLS {
            assert!(d.next_unsent(&bob, &[4; 16]).is_none());
            d.polls += 1;
        }
        assert_eq!(d.next_unsent(&bob, &[4; 16]).unwrap().0, id);
        // Refused for now, it is not far behind the newer ones.
        d.keep(bob.clone(), [7; 16], vec![7]);
        d.next_unsent(&bob, &[8; 16]).unwrap();
        d.answered(&bob, &[7; 16], false);
        d.polls += 1;
        assert_eq!(d.next_unsent(&bob, &[8; 16]).unwrap().0, [7; 16]);
        d.forget(&bob, &[7; 16]);
        // One outage counts once, however many are written in it.
        d.keep(bob.clone(), [8; 16], vec![8]);
        for _ in 0..20 {
            assert_eq!(d.next_unsent(&bob, &[9; 16]).unwrap().0, [8; 16]);
            d.not_tried(&bob, &[8; 16]);
        }
        d.forget(&bob, &[8; 16]);
        // No send waits for a large one: it goes with a later poll.
        d.keep(bob.clone(), [5; 16], vec![0; LARGE + 1]);
        assert!(d.next_unsent(&bob, &[6; 16]).is_none());
        assert!(std::iter::from_fn(|| d.next_due()).all(|(_, id, _)| id != [5; 16]));
        d.polls += BACKOFF_FIRST_POLLS;
        assert!(std::iter::from_fn(|| d.next_due()).any(|(_, id, _)| id == [5; 16]));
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
        d.encode(&mut saved, true, &[]);
        let mut restored = decode(&saved).expect("decodes");
        assert!(restored.seen_before("framed"));
        assert_eq!(restored.take_receipts(), vec![(addr("+a"), vec![[5; 16]])]);
        assert!(decode(&saved[..saved.len() - 1]).is_none());
        let mut trailing = saved.clone();
        trailing.push(0);
        assert!(decode(&trailing).is_none());
        for n in 0..saved.len().min(4096) {
            let _ = decode(&saved[..n]);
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
        d.outbox[5].taken = true;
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
        d.outbox[3].taken = true;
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
        d.encode(&mut saved, true, &[]);
        assert_eq!(decode(&saved).unwrap().take_notices().len(), OUTBOX_MAX);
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
        d.encode(&mut saved, true, &[]);
        let mut back = decode(&saved).expect("decodes");
        assert_eq!(
            back.take_notices(),
            vec![(addr("+bob"), [1; 16])],
            "handed over again"
        );

        // An app's own export says it has had what it was handed.
        let mut exported = Vec::new();
        d.encode(&mut exported, false, &[]);
        assert!(decode(&exported).unwrap().take_notices().is_empty());

        assert!(d.release_notices());
        let mut saved = Vec::new();
        d.encode(&mut saved, true, &[]);
        let mut empty = Delivery::default();
        empty.keep(addr("+bob"), [2; 16], b"c2".to_vec());
        let mut plain = Vec::new();
        empty.encode(&mut plain, true, &[]);
        assert_eq!(saved, plain, "nothing to report adds no section");
        assert!(decode(&saved).unwrap().take_notices().is_empty());
    }

    /// Test 28: what parses as a copy, and what does not.
    #[test]
    fn a_copy_frame_reads_back_and_a_bad_one_is_unknown() {
        let id = [7u8; 16];
        let good = sent((&[5; 8], 9), &id, "acme/bob", b"hello").unwrap();
        let read = Frame::Sent {
            run: [5; 8],
            number: 9,
            id,
            user: "acme/bob",
            body: b"hello",
        };
        assert_eq!(parse(&good), read);
        assert_eq!(parse(&pad(&good)), read);
        assert!(matches!(
            parse(&sent((&[5; 8], 1), &id, "acme/bob", b"").unwrap()),
            Frame::Sent { body: b"", .. }
        ));
        let name_ends = MAGIC.len() + 1 + 8 + 8 + 16 + 1 + "acme/bob".len();
        for n in MAGIC.len()..name_ends {
            assert_eq!(parse(&good[..n]), Frame::Unknown, "{n}");
        }
        for user in ["", "bob", "acme/", "/bob", "acme/bob/1", "acme/bo"] {
            let bad = sent((&[5; 8], 1), &id, user, b"hello").unwrap();
            assert_eq!(parse(&bad), Frame::Unknown, "{user}");
        }
        let mut not_utf8 = good.clone();
        not_utf8[name_ends - 1] = 0xff;
        assert_eq!(parse(&not_utf8), Frame::Unknown);
        assert_eq!(sent((&[5; 8], 1), &id, &"x".repeat(256), b""), None);
    }

    /// Test 28: a friend's message and its copy are of one size, whatever the
    /// name and the text, so the size does not say which is which.
    #[test]
    fn a_message_and_its_copy_are_the_same_size() {
        let id = [7u8; 16];
        let head = MAGIC_PADDED.len() + 4 + MAGIC.len() + 1 + 16;
        for name in 1..=64usize {
            let user = "n".repeat(name);
            // Around each edge where the size steps up.
            for step in [256, 512, 4096, 512 * 1024] {
                let edge = step - head - sent_extra(&user);
                for len in [edge - 1, edge, edge + 1, edge + sent_extra(&user) + 1] {
                    let body = vec![b'x'; len];
                    let friend = pad_with(&message(&id, &body), sent_extra(&user));
                    let copy = pad(&sent((&[5; 8], 1), &id, &user, &body).unwrap());
                    assert_eq!(friend.len(), copy.len(), "{name} {len}");
                }
            }
            // The largest message still goes; its copy is too big to make.
            let body = vec![b'x'; crate::MAX_MESSAGE_BYTES];
            let friend = pad_with(&message(&id, &body), sent_extra(&user));
            assert_eq!(friend.len(), PAD_MAX);
            assert!(pad(&sent((&[5; 8], 1), &id, &user, &body).unwrap()).len() > PAD_MAX);
        }
    }

    fn a_copy(n: u8, len: usize) -> OwnCopy {
        OwnCopy::Made(WaitingCopy {
            device: Some(2),
            id: [n; 16],
            bytes: vec![n; len],
        })
    }

    #[test]
    fn copies_have_a_limit_in_number_and_in_bytes() {
        let mut d = Delivery::default();
        for _ in 0..COPIES_MAX {
            assert!(d.has_copy_room(10));
            d.keep_copy(a_copy(1, 10));
        }
        assert!(!d.has_copy_room(10));
        let mut d = Delivery::default();
        d.keep_copy(a_copy(1, COPIES_BYTES_MAX - 10));
        assert!(d.has_copy_room(10));
        assert!(!d.has_copy_room(11));
        // They take no room from messages and are not messages in waiting.
        assert_eq!(d.unconfirmed(), 0);
        assert!(!d.confirm(&DeviceAddr::new("acme/alice", 2), &[[1; 16]]));
    }

    /// The number the next copy takes.
    fn next(d: &Delivery) -> u64 {
        d.next_copy().unwrap().1
    }

    /// The other device's keys in these tests.
    const ONE: IdentityEc = [1; 33];
    const OTHER: IdentityEc = [2; 33];

    #[test]
    fn a_copy_taken_back_gives_its_number_back() {
        let mut d = Delivery::default();
        assert_eq!(d.next_copy(), None, "no other device yet");
        d.copies_for(&ONE);
        d.keep_copy(a_copy(1, 1));
        d.keep_copy(a_copy(2, 1));
        assert_eq!(next(&d), 3);
        d.take_back_copy(&[2; 16]);
        assert_eq!((next(&d), d.copies.len()), (2, 1));
        // One that could not be made leaves the copy before it alone.
        d.keep_copy(OwnCopy::Skipped);
        assert_eq!((next(&d), d.copies.len()), (3, 1));
        d.take_back_copy(&[2; 16]);
        assert_eq!((next(&d), d.copies.len()), (2, 1));
    }

    /// The numbers start again, under a new id, for another device and when
    /// the sessions were dropped; what waits stays only for the same device.
    #[test]
    fn a_run_is_for_one_device_and_one_set_of_sessions() {
        let mut d = Delivery::default();
        d.copies_for(&ONE);
        d.keep_copy(a_copy(1, 1));
        let first = *d.next_copy().unwrap().0;
        d.copies_for(&ONE);
        assert_eq!((d.next_copy(), d.copies.len()), (Some((&first, 2)), 1));
        d.restart_run();
        let (second, number) = d.next_copy().map(|(id, n)| (*id, n)).unwrap();
        assert_eq!((number, d.copies.len()), (1, 1));
        assert_ne!(first, second);
        d.keep_copy(a_copy(2, 1));
        d.copies_for(&OTHER);
        assert_eq!((next(&d), d.copies.len()), (1, 0));
        assert_ne!(*d.next_copy().unwrap().0, second);
        d.no_copies();
        assert_eq!(d.next_copy(), None);
    }

    /// One new session is owed at a time, after the copies made on the old
    /// one and before the others, and it takes no number and no room from
    /// them.
    #[test]
    fn a_new_session_owed_goes_between_the_copies_and_is_owed_once() {
        let mut d = Delivery::default();
        d.copies_for(&ONE);
        for i in 0..COPIES_MAX {
            let OwnCopy::Made(mut copy) = a_copy(1, 0) else {
                unreachable!()
            };
            copy.device = copy.device.filter(|_| i < 3);
            d.keep_copy(OwnCopy::Made(copy));
        }
        assert!(!d.session_to_open());
        d.owe_session();
        d.owe_session();
        assert_eq!(d.copies.len(), COPIES_MAX + 1);
        assert_eq!(d.copies[3].id, NEW_SESSION);
        assert_eq!(parse(&d.copies[3].bytes), Frame::Receipt(vec![NEW_SESSION]));
        assert!(d.owes_session() && d.session_to_open());
        assert_eq!(next(&d), COPIES_MAX as u64 + 1);
        // Saved with the full queue behind it.
        let mut saved = Vec::new();
        d.encode(&mut saved, true, &[]);
        assert!(decode(&saved).unwrap().owes_session());
        // Opened, it is still owed until the server takes it. Another one
        // owed by then goes after it all.
        d.copies.iter_mut().for_each(|c| c.device = Some(2));
        assert!(d.owes_session() && !d.session_to_open());
        d.owe_session();
        assert_eq!(d.copies.back().unwrap().id, NEW_SESSION);
    }

    /// Test 25: a skipped number shows once, and each run starts at 1.
    #[test]
    fn a_missing_copy_number_shows() {
        let (run, later) = ([7; 8], [8; 8]);
        let mut d = Delivery::default();
        d.heard_from(&ONE, 2);
        assert!(!d.saw_copy(&run, 1));
        assert!(!d.saw_copy(&run, 2));
        assert!(d.saw_copy(&run, 4), "3 is missing");
        assert!(!d.saw_copy(&run, 3), "late");
        assert!(!d.saw_copy(&run, 5));
        // A new run: its first copy is number 1, or one is missing.
        assert!(!d.saw_copy(&later, 1));
        assert!(d.saw_copy(&run, 3), "the first of a run is above 1");
        // Another address, the same device: the run goes on.
        d.heard_from(&ONE, 9);
        assert!(!d.saw_copy(&run, 4));
        assert_eq!((d.heard_at(&ONE), d.heard_at(&OTHER)), (Some(9), None));
        // Another device.
        d.heard_from(&OTHER, 9);
        assert!(d.saw_copy(&run, 2), "its first");
        // At the end of the numbers, without a panic.
        assert!(d.saw_copy(&run, u64::MAX));
        assert!(!d.saw_copy(&run, u64::MAX));
    }

    /// Test 27: the copies come back as saved, a state saved before them
    /// still reads, and a bad section is refused without a panic.
    #[test]
    fn copies_survive_a_restore_and_a_bad_section_is_refused() {
        let mut d = Delivery::default();
        d.keep(addr("+bob"), [1; 16], b"c1".to_vec());
        let mut before = Vec::new();
        d.encode(&mut before, true, &[]);
        let read = Delivery::decode(&before, 3).expect("no copies, as before");
        assert_eq!((read.0.next_copy(), read.1.len()), (None, 0));

        d.copies_for(&ONE);

        d.keep_copy(a_copy(1, 5));
        d.keep_copy(OwnCopy::Skipped);
        d.keep_copy(a_copy(3, 5));
        d.owe_session();
        d.heard_from(&OTHER, 3);
        d.saw_copy(&[9; 8], 1);
        d.saw_copy(&[9; 8], 2);
        let sent = vec![(0, "acme/bob".to_owned()), (2, "acme/carol".to_owned())];
        let mut saved = Vec::new();
        d.encode(&mut saved, true, &sent);
        assert!(saved.starts_with(&before), "after what was there before");
        let (mut back, at) = Delivery::decode(&saved, 3).expect("decodes");
        assert_eq!(at, sent);
        assert_eq!(back.copies, d.copies);
        assert_eq!(back.next_copy(), d.next_copy());
        assert_eq!(next(&back), 4);
        assert_eq!(back.heard_at(&OTHER), Some(3));
        assert!(!back.saw_copy(&[9; 8], 3));
        assert!(back.saw_copy(&[9; 8], 5));

        // Only the places: also a section of its own.
        let mut only = Vec::new();
        Delivery::default().encode(&mut only, true, &sent);
        assert_eq!(Delivery::decode(&only, 3).unwrap().1, sent);

        assert!(Delivery::decode(&saved, 2).is_none(), "place 2 of 2");
        for bad in [
            vec![(1, "acme/bob".to_owned()), (1, "acme/bob".to_owned())],
            vec![(2, "acme/bob".to_owned()), (0, "acme/bob".to_owned())],
            vec![(0, "bob".to_owned())],
        ] {
            let mut saved = Vec::new();
            d.encode(&mut saved, true, &bad);
            assert!(Delivery::decode(&saved, 3).is_none(), "{bad:?}");
        }
        // The only shorter form that reads is the state before copies, with
        // or without the two counts.
        for n in 0..saved.len() {
            let reads = Delivery::decode(&saved[..n], 3).is_some();
            assert_eq!(reads, n == before.len() || n == before.len() + 8, "{n}");
        }
        saved.push(0);
        assert!(Delivery::decode(&saved, 3).is_none());
        // More copies than are ever kept (the new session is one more).
        for _ in 0..COPIES_MAX {
            d.keep_copy(a_copy(1, 0));
        }
        let mut many = Vec::new();
        d.encode(&mut many, true, &[]);
        assert!(Delivery::decode(&many, 0).is_none());
    }
}
