//! Checking someone on a call: six numbers (decision 0162, path B).
//!
//! Both people start a check for each other while on a video call. Their
//! phones swap signed lists in three messages, then each shows the same six
//! digits, which one reads aloud and the other types. If the server put its
//! own lists in between, the two phones see different digits.
//!
//! The order is what makes it hold. The initiator (the one whose
//! `tenant/username` sorts first) sends its list and a commitment to a
//! random `r_a`; the responder answers with its list and a random `r_b`; only
//! then does the initiator reveal `r_a`, which must open the commitment. So
//! someone in the middle fixes `r_a` before seeing `r_b` and cannot steer the
//! digits: one guess in a million per run.
//!
//! Either person may start again. The answer names the commitment it
//! answers and the reveal names the `r_b` it was made for, so a message of
//! an earlier run is ignored, not taken as an attack; the responder answers
//! each new open with a new `r_b`. A server can still stop a run it would
//! lose, unseen, so each run is a fresh chance for it: the caller counts
//! [`CallCheck::runs`] and stops after a few.
//!
//! The messages are not sealed. Nothing in them is secret from the server,
//! which holds the lists and sees `r_a` and `r_b` only when they no longer
//! help it; the order above, not secrecy, is what bounds its guess.
//!
//! Pure, like the rest of the crate: the random values are passed in.

use sha2::{Digest, Sha256};

use crate::published::{put_list, take_list};
use crate::{ACCOUNT_LEN, DEPLOYMENT_LEN, SignedList};

/// Bytes in each random value.
pub const NONCE_LEN: usize = 32;

const OPEN: u8 = 1;
const ANSWER: u8 = 2;
const REVEAL: u8 = 3;
const READY: u8 = 4;

/// Which side of a check this phone is, fixed by the two names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Its name sorts first: it commits, then reveals.
    Initiator,
    /// Its name sorts second: it answers.
    Responder,
}

/// This phone's side when `me` checks `them` (both `tenant/username`), or
/// `None` if they are the same name.
pub fn side(me: &str, them: &str) -> Option<Side> {
    match me.as_bytes().cmp(them.as_bytes()) {
        core::cmp::Ordering::Less => Some(Side::Initiator),
        core::cmp::Ordering::Greater => Some(Side::Responder),
        core::cmp::Ordering::Equal => None,
    }
}

/// One message of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallMessage {
    /// Initiator to responder: its list and the commitment to `r_a`.
    Open {
        list: SignedList,
        commitment: [u8; 32],
    },
    /// Responder to initiator: its list, the commitment it answers (so an
    /// answer to an earlier run is told apart), and `r_b`.
    Answer {
        list: SignedList,
        commitment: [u8; 32],
        r_b: [u8; NONCE_LEN],
    },
    /// Initiator to responder: `r_a`, and the `r_b` it was revealed for
    /// (so a reveal for an earlier answer is told apart).
    Reveal {
        r_a: [u8; NONCE_LEN],
        r_b: [u8; NONCE_LEN],
    },
    /// Responder to initiator, when its person starts: "I'm here". An
    /// initiator that opened earlier, while the responder's phone was not
    /// yet listening, sends the same open again.
    Ready,
}

impl CallMessage {
    /// The bytes, or `None` if a list does not encode.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            CallMessage::Open { list, commitment } => {
                out.push(OPEN);
                put_list(&mut out, list)?;
                out.extend_from_slice(commitment);
            }
            CallMessage::Answer {
                list,
                commitment,
                r_b,
            } => {
                out.push(ANSWER);
                put_list(&mut out, list)?;
                out.extend_from_slice(commitment);
                out.extend_from_slice(r_b);
            }
            CallMessage::Reveal { r_a, r_b } => {
                out.push(REVEAL);
                out.extend_from_slice(r_a);
                out.extend_from_slice(r_b);
            }
            CallMessage::Ready => out.push(READY),
        }
        Some(out)
    }

    /// The message in `bytes`, or `None`: exact lengths, nothing after.
    pub fn decode(bytes: &[u8]) -> Option<CallMessage> {
        let (&kind, mut r) = bytes.split_first()?;
        let msg = match kind {
            OPEN => CallMessage::Open {
                list: take_list(&mut r).ok()?,
                commitment: take32(&mut r)?,
            },
            ANSWER => CallMessage::Answer {
                list: take_list(&mut r).ok()?,
                commitment: take32(&mut r)?,
                r_b: take32(&mut r)?,
            },
            REVEAL => CallMessage::Reveal {
                r_a: take32(&mut r)?,
                r_b: take32(&mut r)?,
            },
            READY => CallMessage::Ready,
            _ => return None,
        };
        r.is_empty().then_some(msg)
    }
}

fn take32(r: &mut &[u8]) -> Option<[u8; 32]> {
    if r.len() < 32 {
        return None;
    }
    let (head, rest) = r.split_at(32);
    *r = rest;
    head.try_into().ok()
}

/// What `r_a` commits to: `SHA-256("verify-commit" || r_a)`.
pub fn commitment(r_a: &[u8; NONCE_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"verify-commit");
    h.update(r_a);
    h.finalize().into()
}

/// The six digits both phones show: the first 8 bytes, big-endian, of
/// `SHA-256("verify-sas" || deployment || both account ids || both
/// usernames || both list digests || r_a || r_b)`, modulo 10^6, with the
/// initiator's values first. A username is its length (one byte) then its
/// bytes. `None` if a list does not encode.
pub fn code(
    deployment: &[u8; DEPLOYMENT_LEN],
    initiator: &SignedList,
    responder: &SignedList,
    r_a: &[u8; NONCE_LEN],
    r_b: &[u8; NONCE_LEN],
) -> Option<u32> {
    Some(code_prefix(deployment, initiator, responder)?.finish(r_a, r_b))
}

/// The code's hash over everything but the two random values.
#[derive(Clone)]
struct CodePrefix(Sha256);

fn code_prefix(
    deployment: &[u8; DEPLOYMENT_LEN],
    initiator: &SignedList,
    responder: &SignedList,
) -> Option<CodePrefix> {
    let mut h = Sha256::new();
    h.update(b"verify-sas");
    h.update(deployment);
    let accounts: [&[u8; ACCOUNT_LEN]; 2] = [&initiator.body.account, &responder.body.account];
    for a in accounts {
        h.update(a);
    }
    for user in [&initiator.body.user, &responder.body.user] {
        h.update([u8::try_from(user.len()).ok()?]);
        h.update(user.as_bytes());
    }
    h.update(initiator.body.digest()?);
    h.update(responder.body.digest()?);
    Some(CodePrefix(h))
}

impl CodePrefix {
    fn finish(&self, r_a: &[u8; NONCE_LEN], r_b: &[u8; NONCE_LEN]) -> u32 {
        let mut h = self.0.clone();
        h.update(r_a);
        h.update(r_b);
        let d: [u8; 32] = h.finalize().into();
        let mut first = [0u8; 8];
        first.copy_from_slice(&d[..8]);
        (u64::from_be_bytes(first) % 1_000_000) as u32
    }
}

/// The digits as six characters, with leading zeros.
pub fn show_code(code: u32) -> String {
    format!("{code:06}")
}

/// Why a check stopped. Each one ends it: start again, or scan codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// A message out of order: a reveal before an answer, a second open.
    OutOfOrder,
    /// A list whose signature is not by the account key it names.
    BadSignature,
    /// A list for an account on another server.
    OtherServer,
    /// A list for someone other than the person being checked.
    WrongUser,
    /// The revealed value does not open the commitment: someone in the
    /// middle tried to choose it late.
    CommitmentBroken,
    /// The typed digits are not six digits.
    NotSixDigits,
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CallError::OutOfOrder => "the check's messages came out of order",
            CallError::BadSignature => "the list has been changed, so it cannot be trusted",
            CallError::OtherServer => "the list is for an account on another server",
            CallError::WrongUser => "the list is for someone else",
            CallError::CommitmentBroken => "something is wrong with this call",
            CallError::NotSixDigits => "type the six numbers you heard",
        })
    }
}

impl std::error::Error for CallError {}

/// A check in progress on one phone, for one other person.
#[derive(Clone, Debug)]
pub struct CallCheck {
    deployment: [u8; DEPLOYMENT_LEN],
    own: SignedList,
    them: String,
    side: Side,
    nonce: [u8; NONCE_LEN],
    state: State,
    /// Runs this phone has taken part in: opens sent (initiator, always
    /// one) or opens answered (responder). Each is one more one-in-a-million
    /// chance for a server in the middle, so the caller counts them.
    runs: u32,
    /// Responder: the commitments of every open answered. An old one again
    /// (a late copy, or a replay) starts no new run.
    answered: Vec<[u8; 32]>,
}

/// The responder's `r_b` for its `run`-th answer: the first is the nonce,
/// later ones are derived from it, so each run has its own secret value.
fn run_value(nonce: &[u8; NONCE_LEN], run: u32) -> [u8; NONCE_LEN] {
    if run == 0 {
        return *nonce;
    }
    let mut h = Sha256::new();
    h.update(b"verify-run");
    h.update(nonce);
    h.update(run.to_be_bytes());
    h.finalize().into()
}

#[derive(Clone, Debug)]
enum State {
    /// Initiator: sent the open, waiting for the answer.
    Opened,
    /// Responder: waiting for the open.
    Waiting,
    /// Responder: answered the open committing to `commitment` with
    /// `r_b`, waiting for the reveal.
    Answered {
        theirs: SignedList,
        commitment: [u8; 32],
        r_b: [u8; NONCE_LEN],
    },
    /// Both: the digits are known.
    Done { theirs: SignedList, code: u32 },
}

impl CallCheck {
    /// Start checking `them` (`tenant/username`) with this phone's list
    /// `own`, on the server `deployment` names, with a fresh random
    /// `nonce`. The first message to send comes back with it: the
    /// initiator's open, or the responder's ready. `None` if `them` is
    /// this phone's own user, or the list does not encode.
    pub fn start(
        deployment: [u8; DEPLOYMENT_LEN],
        own: SignedList,
        them: &str,
        nonce: [u8; NONCE_LEN],
    ) -> Option<(CallCheck, CallMessage)> {
        own.body.encode()?;
        let side = side(&own.body.user, them)?;
        let (state, first) = match side {
            Side::Initiator => (
                State::Opened,
                CallMessage::Open {
                    list: own.clone(),
                    commitment: commitment(&nonce),
                },
            ),
            Side::Responder => (State::Waiting, CallMessage::Ready),
        };
        Some((
            CallCheck {
                deployment,
                own,
                them: them.to_owned(),
                side,
                nonce,
                state,
                runs: u32::from(side == Side::Initiator),
                answered: Vec::new(),
            },
            first,
        ))
    }

    /// Which side this phone is.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Runs this phone has taken part in (see the field): a responder's
    /// count grows when the initiator starts again with a new commitment.
    pub fn runs(&self) -> u32 {
        self.runs
    }

    /// Take the other phone's message. A reply to send may come back.
    ///
    /// [`CallError::OutOfOrder`] is a repeat or a message for an earlier
    /// run, from a phone that started again: ignore it, the check goes on.
    /// Any other error ends the check. Nothing changes on an error.
    ///
    /// An initiator never takes a second answer once it has revealed: a
    /// server that has seen `r_a` could choose that answer's `r_b`.
    pub fn receive(&mut self, msg: CallMessage) -> Result<Option<CallMessage>, CallError> {
        match (&self.state, self.side, msg) {
            // A responder takes an open while waiting, and a new open (the
            // initiator started again) at any point: a new run, with its
            // own r_b. The same open again gets the same answer again.
            (State::Waiting, Side::Responder, CallMessage::Open { list, commitment }) => {
                self.answer(list, commitment)
            }
            (
                State::Answered {
                    commitment: c, r_b, ..
                },
                Side::Responder,
                CallMessage::Open { list, commitment },
            ) if *c == commitment => {
                self.accept(&list)?;
                Ok(Some(CallMessage::Answer {
                    list: self.own.clone(),
                    commitment,
                    r_b: *r_b,
                }))
            }
            (
                State::Answered { .. } | State::Done { .. },
                Side::Responder,
                CallMessage::Open { list, commitment },
            ) if !self.answered.contains(&commitment) => self.answer(list, commitment),
            // The same open again: the commitment does not change.
            (State::Opened, Side::Initiator, CallMessage::Ready) => Ok(Some(CallMessage::Open {
                list: self.own.clone(),
                commitment: commitment(&self.nonce),
            })),
            (
                State::Opened,
                Side::Initiator,
                CallMessage::Answer {
                    list,
                    commitment: c,
                    r_b,
                },
            ) if c == commitment(&self.nonce) => {
                self.accept(&list)?;
                let code = code(&self.deployment, &self.own, &list, &self.nonce, &r_b)
                    .ok_or(CallError::BadSignature)?;
                self.state = State::Done { theirs: list, code };
                Ok(Some(CallMessage::Reveal {
                    r_a: self.nonce,
                    r_b,
                }))
            }
            (
                State::Answered {
                    theirs,
                    commitment: c,
                    r_b: mine,
                },
                Side::Responder,
                CallMessage::Reveal { r_a, r_b },
            ) if r_b == *mine => {
                if commitment(&r_a) != *c {
                    return Err(CallError::CommitmentBroken);
                }
                let code = code(&self.deployment, theirs, &self.own, &r_a, mine)
                    .ok_or(CallError::BadSignature)?;
                self.state = State::Done {
                    theirs: theirs.clone(),
                    code,
                };
                Ok(None)
            }
            _ => Err(CallError::OutOfOrder),
        }
    }

    /// The responder answers the open committing to `commitment`: a new
    /// run with its own r_b.
    fn answer(
        &mut self,
        list: SignedList,
        commitment: [u8; 32],
    ) -> Result<Option<CallMessage>, CallError> {
        self.accept(&list)?;
        let r_b = run_value(&self.nonce, self.runs);
        self.runs = self.runs.saturating_add(1);
        self.answered.push(commitment);
        self.state = State::Answered {
            theirs: list,
            commitment,
            r_b,
        };
        Ok(Some(CallMessage::Answer {
            list: self.own.clone(),
            commitment,
            r_b,
        }))
    }

    fn accept(&self, list: &SignedList) -> Result<(), CallError> {
        if !list.self_signed() {
            return Err(CallError::BadSignature);
        }
        if list.body.deployment != self.deployment {
            return Err(CallError::OtherServer);
        }
        if list.body.user != self.them {
            return Err(CallError::WrongUser);
        }
        Ok(())
    }

    /// The six digits to read aloud, once both lists and both values are
    /// in.
    pub fn code(&self) -> Option<u32> {
        match &self.state {
            State::Done { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// The other person's list, once the digits are known.
    pub fn their_list(&self) -> Option<&SignedList> {
        match &self.state {
            State::Done { theirs, .. } => Some(theirs),
            _ => None,
        }
    }

    /// Whether `typed` (what this person heard) is the code. Spaces and
    /// hyphens are ignored; anything else but exactly six ASCII digits is
    /// [`CallError::NotSixDigits`], as is asking before the digits are
    /// known.
    pub fn matches(&self, typed: &str) -> Result<bool, CallError> {
        let code = self.code().ok_or(CallError::OutOfOrder)?;
        let digits: String = typed.chars().filter(|c| *c != ' ' && *c != '-').collect();
        if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CallError::NotSixDigits);
        }
        Ok(digits == show_code(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Device, Label, ListBody, Role, Signer, SoftwareAccountKey};

    const D: [u8; DEPLOYMENT_LEN] = [1; DEPLOYMENT_LEN];

    fn list(user: &str, seed: u8, deployment: [u8; DEPLOYMENT_LEN]) -> SignedList {
        let key = SoftwareAccountKey::from_scalar(&[seed; 32]).unwrap();
        let recovery = SoftwareAccountKey::from_scalar(&[seed + 100; 32]).unwrap();
        let mut ident = [seed; 33];
        ident[0] = 0x05;
        let body = ListBody {
            deployment,
            account: [seed; ACCOUNT_LEN],
            user: user.into(),
            version: 1,
            issued: 10,
            account_key: key.public(),
            recovery: recovery.public(),
            devices: vec![Device {
                ident,
                role: Role::Phone,
            }],
        };
        let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
        SignedList { body, sig }
    }

    const ALICE: &str = "acme/alice";
    const BOB: &str = "acme/bob";

    /// Alice (initiator) and Bob (responder) run a check through `wire`,
    /// which may change each message on the way.
    fn run(
        mut wire: impl FnMut(CallMessage) -> CallMessage,
    ) -> (CallCheck, CallCheck, Result<(), CallError>) {
        let (mut a, open) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let (mut b, ready) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        assert_eq!(
            ready,
            CallMessage::Ready,
            "the responder says it is listening"
        );
        let outcome = (|| {
            let answer = b.receive(wire(open))?.unwrap();
            let reveal = a.receive(wire(answer))?.unwrap();
            assert!(b.receive(wire(reveal))?.is_none());
            Ok(())
        })();
        (a, b, outcome)
    }

    #[test]
    fn honest_phones_show_the_same_six_digits() {
        let (a, b, outcome) = run(|m| m);
        outcome.unwrap();
        let code = a.code().unwrap();
        assert_eq!(b.code(), Some(code));
        assert!(code < 1_000_000);
        assert_eq!(a.their_list().unwrap().body.user, BOB);
        assert_eq!(b.their_list().unwrap().body.user, ALICE);
        let shown = show_code(code);
        assert!(b.matches(&shown).unwrap());
        assert!(
            b.matches(&format!("{}-{} ", &shown[..3], &shown[3..]))
                .unwrap()
        );
        let wrong = show_code((code + 1) % 1_000_000);
        assert!(!b.matches(&wrong).unwrap());
        for bad in ["12345", "1234567", "12a456", "１２３４５６", ""] {
            assert_eq!(b.matches(bad), Err(CallError::NotSixDigits), "{bad:?}");
        }
    }

    /// Alice opened before Bob's phone was listening, so her open was not
    /// taken. Bob's ready brings the same open again, and the check runs.
    #[test]
    fn a_ready_brings_the_same_open_again() {
        let (mut a, open) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let (mut b, ready) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let again = a.receive(ready).unwrap().unwrap();
        assert_eq!(again, open, "the same commitment");
        let answer = b.receive(again).unwrap().unwrap();
        let reveal = a.receive(answer).unwrap().unwrap();
        b.receive(reveal).unwrap();
        assert_eq!(a.code(), b.code());
        assert!(a.code().is_some());
        // Once answered, a ready is out of order, and a responder never
        // takes one.
        assert_eq!(a.receive(CallMessage::Ready), Err(CallError::OutOfOrder));
        assert_eq!(b.receive(CallMessage::Ready), Err(CallError::OutOfOrder));
    }

    #[test]
    fn the_sides_follow_the_names() {
        assert_eq!(side(ALICE, BOB), Some(Side::Initiator));
        assert_eq!(side(BOB, ALICE), Some(Side::Responder));
        assert_eq!(side(ALICE, ALICE), None);
        assert!(CallCheck::start(D, list(ALICE, 1, D), ALICE, [0; 32]).is_none());
    }

    #[test]
    fn every_message_reads_back_and_nothing_else_does() {
        let (_, _, _) = run(|m| {
            let bytes = m.encode().unwrap();
            assert_eq!(CallMessage::decode(&bytes), Some(m.clone()));
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(CallMessage::decode(&longer), None);
            assert_eq!(CallMessage::decode(&bytes[..bytes.len() - 1]), None);
            let mut kind = bytes;
            kind[0] = 9;
            assert_eq!(CallMessage::decode(&kind), None);
            m
        });
    }

    #[test]
    fn a_ready_reads_back_and_carries_nothing() {
        assert_eq!(CallMessage::Ready.encode().unwrap(), vec![READY]);
        assert_eq!(CallMessage::decode(&[READY]), Some(CallMessage::Ready));
        assert_eq!(CallMessage::decode(&[READY, 0]), None);
        assert_eq!(CallMessage::decode(&[]), None);
    }

    #[test]
    fn a_list_for_someone_else_or_another_server_is_refused() {
        let carol = list("acme/carol", 3, D);
        let (_, _, outcome) = run(|m| match m {
            CallMessage::Open { commitment, .. } => CallMessage::Open {
                list: carol.clone(),
                commitment,
            },
            m => m,
        });
        assert_eq!(outcome, Err(CallError::WrongUser));
        let elsewhere = list(BOB, 2, [9; DEPLOYMENT_LEN]);
        let (_, _, outcome) = run(|m| match m {
            CallMessage::Answer {
                commitment, r_b, ..
            } => CallMessage::Answer {
                list: elsewhere.clone(),
                commitment,
                r_b,
            },
            m => m,
        });
        assert_eq!(outcome, Err(CallError::OtherServer));
        let mut changed = list(BOB, 2, D);
        changed.body.version = 2;
        let (_, _, outcome) = run(|m| match m {
            CallMessage::Answer {
                commitment, r_b, ..
            } => CallMessage::Answer {
                list: changed.clone(),
                commitment,
                r_b,
            },
            m => m,
        });
        assert_eq!(outcome, Err(CallError::BadSignature));
    }

    #[test]
    fn a_message_out_of_order_is_refused_and_changes_nothing() {
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        // A reveal before any open: the commit came first or not at all.
        assert_eq!(
            b.receive(CallMessage::Reveal {
                r_a: [0xa; 32],
                r_b: [0xb; 32]
            }),
            Err(CallError::OutOfOrder)
        );
        assert_eq!(b.code(), None);
        let (mut a, _) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        // An initiator is never opened to.
        assert_eq!(
            a.receive(CallMessage::Open {
                list: list(BOB, 2, D),
                commitment: [0; 32]
            }),
            Err(CallError::OutOfOrder)
        );
        assert_eq!(b.matches("000000"), Err(CallError::OutOfOrder));
    }

    /// Someone in the middle (the server) speaks to each phone with its own
    /// list. Against Bob it plays the initiator: it must commit before Bob's
    /// `r_b` arrives. If it could choose `r_a` after, it would search for one
    /// that gives Bob the digits Alice already shows; the commitment check
    /// refuses that reveal.
    #[test]
    fn the_server_cannot_choose_r_a_after_seeing_r_b() {
        let fake_bob = list(BOB, 7, D);
        let fake_alice = list(ALICE, 8, D);
        // Alice's side, with the server answering as Bob.
        let (mut a, open) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let CallMessage::Open { commitment: c, .. } = open else {
            panic!("an open");
        };
        a.receive(CallMessage::Answer {
            list: fake_bob.clone(),
            commitment: c,
            r_b: [0xee; 32],
        })
        .unwrap();
        let target = a.code().unwrap();
        // Bob's side, with the server opening as Alice under a commitment
        // to a value it will not use.
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let Some(CallMessage::Answer { r_b, .. }) = b
            .receive(CallMessage::Open {
                list: fake_alice.clone(),
                commitment: commitment(&[0; 32]),
            })
            .unwrap()
        else {
            panic!("an answer");
        };
        // Now that it knows r_b, it searches for an r_a giving Bob `target`.
        let prefix = code_prefix(&D, &fake_alice, &list(BOB, 2, D)).unwrap();
        let mut chosen = None;
        for i in 0u32..20_000_000 {
            let mut r_a = [0u8; 32];
            r_a[..4].copy_from_slice(&i.to_be_bytes());
            if prefix.finish(&r_a, &r_b) == target {
                chosen = Some(r_a);
                break;
            }
        }
        let r_a = chosen.expect("a late choice exists, about one in a million");
        assert_eq!(
            b.receive(CallMessage::Reveal { r_a, r_b }),
            Err(CallError::CommitmentBroken)
        );
        assert_eq!(b.code(), None, "no digits to compare");
    }

    /// Alice starts again after Bob answered her first open (her app
    /// restarted, or she tapped twice). Bob's answer to the first open and
    /// her reveal for it are told apart from the new run: nothing breaks,
    /// and both phones show the same numbers (finding 1 of the read of
    /// increments 5-7).
    #[test]
    fn an_initiator_starting_again_breaks_nothing() {
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let (_, open1) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let answer1 = b.receive(open1.clone()).unwrap().unwrap();
        assert_eq!(b.runs(), 1);
        // Alice again, with a new value.
        let (mut a, open2) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xc; 32]).unwrap();
        // Her new check ignores the answer to the first open.
        assert_eq!(a.receive(answer1), Err(CallError::OutOfOrder));
        assert_eq!(a.code(), None);
        // Bob answers the new open: a new run, with a new value of his.
        let answer2 = b.receive(open2).unwrap().unwrap();
        assert_eq!(b.runs(), 2);
        let reveal = a.receive(answer2).unwrap().unwrap();
        b.receive(reveal).unwrap();
        assert!(a.code().is_some());
        assert_eq!(a.code(), b.code());
        // The first open again (a late copy) is out of order once done.
        assert_eq!(b.receive(open1), Err(CallError::OutOfOrder));
        assert_eq!(b.runs(), 2);
        assert_eq!(a.code(), b.code(), "a late copy changes nothing");
    }

    /// Bob starts again after answering. His new check ignores Alice's
    /// reveal for his old answer, so his phone shows no numbers rather than
    /// different ones; Alice starting again then gives both the same
    /// numbers (finding 2 of the read of increments 5-7).
    #[test]
    fn a_responder_starting_again_never_shows_other_numbers() {
        let (mut a, open1) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let (mut b1, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let answer1 = b1.receive(open1).unwrap().unwrap();
        let (mut b2, ready) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xd; 32]).unwrap();
        let reveal1 = a.receive(answer1).unwrap().unwrap();
        // Alice has her numbers and takes no new answer now.
        assert_eq!(a.receive(ready), Err(CallError::OutOfOrder));
        assert_eq!(b2.receive(reveal1), Err(CallError::OutOfOrder));
        assert_eq!(b2.code(), None, "no numbers, never other ones");
        // Alice starts again.
        let (mut a2, open2) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xe; 32]).unwrap();
        let answer2 = b2.receive(open2).unwrap().unwrap();
        let reveal2 = a2.receive(answer2).unwrap().unwrap();
        b2.receive(reveal2).unwrap();
        assert!(a2.code().is_some());
        assert_eq!(a2.code(), b2.code());
    }

    /// Each run gets a new `r_b`. Were it reused, a server in the middle
    /// would learn it in one run, finish Alice's side to learn her numbers,
    /// then choose (and commit to) an `r_a` toward Bob in the next run that
    /// gives him the same numbers.
    #[test]
    fn a_new_run_gets_a_new_r_b() {
        let fake_alice = list(ALICE, 8, D);
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let Some(CallMessage::Answer { r_b: first, .. }) = b
            .receive(CallMessage::Open {
                list: fake_alice.clone(),
                commitment: commitment(&[0; 32]),
            })
            .unwrap()
        else {
            panic!("an answer");
        };
        // The numbers Alice was shown, which the server learned meanwhile.
        let target = 123_456;
        let prefix = code_prefix(&D, &fake_alice, &list(BOB, 2, D)).unwrap();
        let r_a = (0u32..20_000_000)
            .map(|i| {
                let mut r = [0u8; 32];
                r[..4].copy_from_slice(&i.to_be_bytes());
                r
            })
            .find(|r| prefix.finish(r, &first) == target)
            .expect("a match exists, about one in a million");
        let Some(CallMessage::Answer { r_b, .. }) = b
            .receive(CallMessage::Open {
                list: fake_alice,
                commitment: commitment(&r_a),
            })
            .unwrap()
        else {
            panic!("an answer");
        };
        assert_ne!(r_b, first);
        b.receive(CallMessage::Reveal { r_a, r_b }).unwrap();
        assert_ne!(b.code(), Some(target), "the earlier r_b is no help");
    }

    /// Every run has its own `r_b`, not only the second: were a later one
    /// ever the same as an earlier one, the server would know it in advance.
    #[test]
    fn no_two_runs_share_an_r_b() {
        let nonce = [0xb; 32];
        let all: Vec<_> = (0..20).map(|run| run_value(&nonce, run)).collect();
        assert_eq!(all[0], nonce, "the first is the nonce itself");
        for (i, a) in all.iter().enumerate() {
            assert!(!all[..i].contains(a), "run {i}");
        }
    }

    /// An answer is taken only for this check's open, and a reveal only
    /// for the answer sent: messages of another run are ignored, never a
    /// broken commitment. Once revealed, an initiator takes no other answer
    /// (whoever saw `r_a` could choose its `r_b`).
    #[test]
    fn messages_of_another_run_are_ignored() {
        let (mut a, open) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0xa; 32]).unwrap();
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0xb; 32]).unwrap();
        let other = CallMessage::Answer {
            list: list(BOB, 2, D),
            commitment: commitment(&[0xf; 32]),
            r_b: [1; 32],
        };
        assert_eq!(a.receive(other), Err(CallError::OutOfOrder));
        let answer = b.receive(open).unwrap().unwrap();
        let CallMessage::Reveal { r_a, r_b } = a.receive(answer.clone()).unwrap().unwrap() else {
            panic!("a reveal");
        };
        // A second answer, even one for this open, is not taken.
        let late = CallMessage::Answer {
            list: list(BOB, 2, D),
            commitment: commitment(&r_a),
            r_b: [2; 32],
        };
        let code = a.code();
        assert_eq!(a.receive(late), Err(CallError::OutOfOrder));
        assert_eq!(a.code(), code);
        // A reveal for an r_b Bob did not send is ignored, even if wrong.
        let stale = CallMessage::Reveal {
            r_a: [0; 32],
            r_b: [3; 32],
        };
        assert_eq!(b.receive(stale), Err(CallError::OutOfOrder));
        assert_eq!(b.code(), None);
        b.receive(CallMessage::Reveal { r_a, r_b }).unwrap();
        assert_eq!(a.code(), b.code());
        // The same open again before the reveal gets the same answer: shown
        // by a check where the open is repeated.
        let (_, open) = CallCheck::start(D, list(ALICE, 1, D), BOB, [0x1; 32]).unwrap();
        let (mut b, _) = CallCheck::start(D, list(BOB, 2, D), ALICE, [0x2; 32]).unwrap();
        let first = b.receive(open.clone()).unwrap();
        assert_eq!(b.receive(open).unwrap(), first);
        assert_eq!(b.runs(), 1, "a repeat is no new run");
    }

    #[test]
    fn the_digits_depend_on_every_input() {
        let (a, b) = (list(ALICE, 1, D), list(BOB, 2, D));
        let base = code(&D, &a, &b, &[1; 32], &[2; 32]).unwrap();
        let other_server = list(ALICE, 1, [3; DEPLOYMENT_LEN]);
        let differs = [
            code(&[3; DEPLOYMENT_LEN], &a, &b, &[1; 32], &[2; 32]),
            code(&D, &b, &a, &[1; 32], &[2; 32]),
            code(&D, &list(ALICE, 5, D), &b, &[1; 32], &[2; 32]),
            code(&D, &other_server, &b, &[1; 32], &[2; 32]),
            code(&D, &a, &b, &[9; 32], &[2; 32]),
            code(&D, &a, &b, &[1; 32], &[9; 32]),
        ];
        for (i, c) in differs.into_iter().enumerate() {
            assert_ne!(c.unwrap(), base, "input {i}");
        }
    }
}
