//! What the directory keeps for one account: the current signed list and a
//! key log (gap G10).
//!
//! A rotation signature covers one list, and a handover or recovery names one
//! list, so a contact that missed a key change and the lists after it cannot
//! reach the current list from the current list alone. The log keeps each
//! key change with the list it introduced, newest last, at most
//! [`MAX_LOG`]. A fetch answers the log then the current list, and the
//! contact replays them through its own rules ([`Published::replay`]); the
//! steps it already passed are refused without effect. A contact further
//! behind than the log reaches checks again in person.
//!
//! The server accepts a publication by the same [`Contact`] rules a contact
//! runs, from the current list, except that a recovery is adopted at once
//! (a contact holds until a person checks). These checks are defence in
//! depth: nothing a contact accepts depends on them.

use crate::contact::{Contact, Refusal};
use crate::list::{
    DecodeError, Handover, HandoverBody, ListBody, Recover, RecoverBody, SignedList,
};
use crate::sig::SIG_LEN;

/// The most key changes the log keeps.
pub const MAX_LOG: usize = 32;

/// The largest encoded record [`Published::decode`] accepts.
const MAX_RECORD: usize = 64 * 1024;

const FORMAT: u8 = 1;

/// One key change, with the list it introduced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// A new account key, signed by both held keys.
    Handover(SignedList, Handover),
    /// A new account key, signed by the recovery key alone.
    Recover(SignedList, Recover),
    /// A new recovery key: the list and the old recovery key's signature
    /// over its body under the rotate label.
    Rotate(SignedList, [u8; SIG_LEN]),
}

/// A publication: a list, and what authorises it if it changes a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Publish {
    /// A list under the current keys.
    List(SignedList),
    /// A list with a new recovery key.
    Rotate(SignedList, [u8; SIG_LEN]),
    /// A list under a new account key, with the old phone and the words.
    Handover(SignedList, Handover),
    /// A list under a new account key, with the words alone.
    Recover(SignedList, Recover),
}

impl Publish {
    /// The list being published.
    pub fn list(&self) -> &SignedList {
        match self {
            Publish::List(l)
            | Publish::Rotate(l, _)
            | Publish::Handover(l, _)
            | Publish::Recover(l, _) => l,
        }
    }

    /// The canonical encoding: `1 | kind | signed list | companion`, kind 0
    /// a list, 1 a rotation (then its signature), 2 a handover (its body,
    /// length u16, and both signatures), 3 a recovery (its body and
    /// signature). `None` if a part does not encode.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = vec![FORMAT];
        match self {
            Publish::List(l) => {
                out.push(0);
                put_list(&mut out, l)?;
            }
            Publish::Rotate(l, sig) => {
                out.push(1);
                put_list(&mut out, l)?;
                out.extend_from_slice(sig);
            }
            Publish::Handover(l, h) => {
                out.push(2);
                put_list(&mut out, l)?;
                put_bytes(&mut out, &h.body.encode()?)?;
                out.extend_from_slice(&h.acc_sig);
                out.extend_from_slice(&h.rec_sig);
            }
            Publish::Recover(l, r) => {
                out.push(3);
                put_list(&mut out, l)?;
                put_bytes(&mut out, &r.body.encode()?)?;
                out.extend_from_slice(&r.sig);
            }
        }
        Some(out)
    }

    /// Decode exactly one publication.
    pub fn decode(bytes: &[u8]) -> Result<Publish, DecodeError> {
        if bytes.len() > MAX_RECORD {
            return Err(DecodeError::Length);
        }
        let mut r = bytes;
        if take(&mut r, 1)?[0] != FORMAT {
            return Err(DecodeError::Format);
        }
        let kind = take(&mut r, 1)?[0];
        let l = take_list(&mut r)?;
        let p = match kind {
            0 => Publish::List(l),
            1 => Publish::Rotate(l, take_sig(&mut r)?),
            2 => {
                let body = HandoverBody::decode(take_bytes(&mut r)?)?;
                let acc_sig = take_sig(&mut r)?;
                let rec_sig = take_sig(&mut r)?;
                Publish::Handover(
                    l,
                    Handover {
                        body,
                        acc_sig,
                        rec_sig,
                    },
                )
            }
            3 => {
                let body = RecoverBody::decode(take_bytes(&mut r)?)?;
                let sig = take_sig(&mut r)?;
                Publish::Recover(l, Recover { body, sig })
            }
            _ => return Err(DecodeError::Format),
        };
        if !r.is_empty() {
            return Err(DecodeError::Length);
        }
        Ok(p)
    }
}

/// The current list and the key log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    current: SignedList,
    log: Vec<Step>,
}

impl Published {
    /// An account's first list, at sign-up: well formed, the right shape,
    /// version 1, and signed by the account key it names.
    pub fn first(l: SignedList) -> Result<Published, Refusal> {
        Contact::of_check(l.clone(), 0)?;
        if l.body.version != 1 {
            return Err(Refusal::StaleVersion);
        }
        Ok(Published {
            current: l,
            log: Vec::new(),
        })
    }

    /// The current list.
    pub fn current(&self) -> &SignedList {
        &self.current
    }

    /// The key log, oldest first.
    pub fn log(&self) -> &[Step] {
        &self.log
    }

    /// The record after accepting `p`, by the contact rules from the current
    /// list. A refusal leaves the record as it was.
    pub fn apply(&self, p: Publish) -> Result<Published, Refusal> {
        let mut c = Contact::of_check(self.current.clone(), 0)?;
        let mut next = self.clone();
        match p {
            Publish::List(l) => {
                c.accept_list(l.clone(), None, 0)?;
                next.current = l;
            }
            Publish::Rotate(l, sig) => {
                let rotates = l.body.recovery != self.current.body.recovery;
                c.accept_list(l.clone(), Some(&sig), 0)?;
                if rotates {
                    next.log.push(Step::Rotate(l.clone(), sig));
                }
                next.current = l;
            }
            Publish::Handover(l, h) => {
                c.accept_handover(l.clone(), &h, 0)?;
                next.log.push(Step::Handover(l.clone(), h));
                next.current = l;
            }
            Publish::Recover(l, r) => {
                // A list under the current key arriving this way is only a
                // list; the contact rules say so too.
                let new_key = l.body.account_key != self.current.body.account_key;
                c.accept_recover(l.clone(), &r, 0)?;
                if new_key {
                    next.log.push(Step::Recover(l.clone(), r));
                }
                next.current = l;
            }
        }
        if next.log.len() > MAX_LOG {
            next.log.drain(..next.log.len() - MAX_LOG);
        }
        Ok(next)
    }

    /// Bring `c` as far forward as the record allows: each logged key change,
    /// then the current list, through `c`'s own rules at its clock `clk`.
    /// Refusals are expected (steps `c` already passed) and change nothing.
    /// After a logged recovery `c` is held until a person checks.
    pub fn replay(&self, c: &mut Contact, clk: u64) {
        for step in &self.log {
            let _ = match step {
                Step::Handover(l, h) => c.accept_handover(l.clone(), h, clk),
                Step::Recover(l, r) => c.accept_recover(l.clone(), r, clk),
                Step::Rotate(l, sig) => c.accept_list(l.clone(), Some(sig), clk),
            };
        }
        let _ = c.accept_list(self.current.clone(), None, clk);
    }

    /// The canonical encoding:
    /// `1 | current | log count u8 | steps`, where a signed list is
    /// `body length u16 | body | signature`, and a step is a kind byte (1
    /// handover, 2 recover, 3 rotate), its signed list, then the handover
    /// body (length u16) and both signatures, the recovery body (length u16)
    /// and its signature, or the rotate signature. `None` if a list does not
    /// encode.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = vec![FORMAT];
        put_list(&mut out, &self.current)?;
        out.push(u8::try_from(self.log.len()).ok()?);
        for step in &self.log {
            match step {
                Step::Handover(l, h) => {
                    out.push(1);
                    put_list(&mut out, l)?;
                    put_bytes(&mut out, &h.body.encode()?)?;
                    out.extend_from_slice(&h.acc_sig);
                    out.extend_from_slice(&h.rec_sig);
                }
                Step::Recover(l, r) => {
                    out.push(2);
                    put_list(&mut out, l)?;
                    put_bytes(&mut out, &r.body.encode()?)?;
                    out.extend_from_slice(&r.sig);
                }
                Step::Rotate(l, sig) => {
                    out.push(3);
                    put_list(&mut out, l)?;
                    out.extend_from_slice(sig);
                }
            }
        }
        Some(out)
    }

    /// Decode exactly one record. Structure only: signatures are checked by
    /// whoever replays or extends it.
    pub fn decode(bytes: &[u8]) -> Result<Published, DecodeError> {
        if bytes.len() > MAX_RECORD {
            return Err(DecodeError::Length);
        }
        let mut r = bytes;
        if take(&mut r, 1)?[0] != FORMAT {
            return Err(DecodeError::Format);
        }
        let current = take_list(&mut r)?;
        let n = take(&mut r, 1)?[0] as usize;
        if n > MAX_LOG {
            return Err(DecodeError::Length);
        }
        let mut log = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = take(&mut r, 1)?[0];
            let l = take_list(&mut r)?;
            log.push(match kind {
                1 => {
                    let body = HandoverBody::decode(take_bytes(&mut r)?)?;
                    let acc_sig = take_sig(&mut r)?;
                    let rec_sig = take_sig(&mut r)?;
                    Step::Handover(
                        l,
                        Handover {
                            body,
                            acc_sig,
                            rec_sig,
                        },
                    )
                }
                2 => {
                    let body = RecoverBody::decode(take_bytes(&mut r)?)?;
                    let sig = take_sig(&mut r)?;
                    Step::Recover(l, Recover { body, sig })
                }
                3 => Step::Rotate(l, take_sig(&mut r)?),
                _ => return Err(DecodeError::Format),
            });
        }
        if !r.is_empty() {
            return Err(DecodeError::Length);
        }
        Ok(Published { current, log })
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Option<()> {
    out.extend_from_slice(&u16::try_from(b.len()).ok()?.to_be_bytes());
    out.extend_from_slice(b);
    Some(())
}

pub(crate) fn put_list(out: &mut Vec<u8>, l: &SignedList) -> Option<()> {
    put_bytes(out, &l.body.encode()?)?;
    out.extend_from_slice(&l.sig);
    Some(())
}

pub(crate) fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], DecodeError> {
    let (a, b) = r.split_at_checked(n).ok_or(DecodeError::Length)?;
    *r = b;
    Ok(a)
}

fn take_bytes<'a>(r: &mut &'a [u8]) -> Result<&'a [u8], DecodeError> {
    let len = take(r, 2)?;
    let n = u16::from_be_bytes([len[0], len[1]]) as usize;
    take(r, n)
}

fn take_sig(r: &mut &[u8]) -> Result<[u8; SIG_LEN], DecodeError> {
    let mut s = [0u8; SIG_LEN];
    s.copy_from_slice(take(r, SIG_LEN)?);
    Ok(s)
}

pub(crate) fn take_list(r: &mut &[u8]) -> Result<SignedList, DecodeError> {
    let body = ListBody::decode(take_bytes(r)?)?;
    let sig = take_sig(r)?;
    Ok(SignedList { body, sig })
}

#[cfg(all(test, feature = "test-signer"))]
mod tests {
    use super::*;
    use crate::contact::{Contact, LAPSE_MINUTES, Status};
    use crate::list::{Device, Role};
    use crate::sig::{Label, Signer, SoftwareAccountKey};

    fn k(n: u8) -> SoftwareAccountKey {
        SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
    }

    fn ident(n: u8) -> [u8; 33] {
        let mut i = [n; 33];
        i[0] = 0x05;
        i
    }

    fn body(v: u64, acc: u8, rec: u8, phone: u8, computer: Option<u8>) -> ListBody {
        let mut devices = vec![Device {
            ident: ident(phone),
            role: Role::Phone,
        }];
        if let Some(c) = computer {
            devices.push(Device {
                ident: ident(c),
                role: Role::Computer,
            });
        }
        ListBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sammy".into(),
            version: v,
            issued: 1000 + v,
            account_key: k(acc).public(),
            recovery: k(rec).public(),
            devices,
        }
    }

    fn signed(b: ListBody, by: u8) -> SignedList {
        let sig = k(by).sign(Label::List, &b.encode().unwrap()).unwrap();
        SignedList { body: b, sig }
    }

    fn own(b: ListBody) -> SignedList {
        let by = (1..=60).find(|&n| k(n).public() == b.account_key).unwrap();
        signed(b, by)
    }

    fn handover(l: &SignedList, old: u8, rec: u8) -> Handover {
        let body = HandoverBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sammy".into(),
            old_key: k(old).public(),
            new_key: l.body.account_key,
            new_list: l.body.digest().unwrap(),
        };
        let enc = body.encode().unwrap();
        Handover {
            acc_sig: k(old).sign(Label::Handover, &enc).unwrap(),
            rec_sig: k(rec).sign(Label::Handover, &enc).unwrap(),
            body,
        }
    }

    fn recover(l: &SignedList, old: u8, rec: u8) -> Recover {
        let body = RecoverBody {
            deployment: [1; 32],
            account: [2; 16],
            user: "acme/sammy".into(),
            old_key: k(old).public(),
            new_list: l.body.digest().unwrap(),
        };
        Recover {
            sig: k(rec)
                .sign(Label::Recover, &body.encode().unwrap())
                .unwrap(),
            body,
        }
    }

    fn rotate(l: &SignedList, old_rec: u8) -> [u8; SIG_LEN] {
        k(old_rec)
            .sign(Label::Rotate, &l.body.encode().unwrap())
            .unwrap()
    }

    /// A contact survives its saved form exactly, held with a pending
    /// recovered list too; a cut or extended encoding is refused, and every
    /// prefix decodes without a panic.
    #[test]
    fn a_contact_survives_its_saved_form() {
        let first = own(body(1, 10, 20, 100, Some(200)));
        let mut c = Contact::of_check(first, 1005).unwrap();
        let enc = c.encode().unwrap();
        assert_eq!(Contact::decode(&enc).unwrap(), c);
        assert_eq!(c.current(1005), vec![ident(100), ident(200)]);
        assert_eq!(c.current(1001 + LAPSE_MINUTES), vec![ident(100)]);

        let rec = own(body(1, 12, 20, 102, None));
        c.accept_recover(rec.clone(), &recover(&rec, 10, 20), 1006)
            .unwrap();
        assert_eq!(c.status(), Status::Held);
        assert!(c.current(1006).is_empty());
        let enc = c.encode().unwrap();
        let back = Contact::decode(&enc).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.pending(), Some(&rec));

        for n in 0..enc.len() {
            assert!(Contact::decode(&enc[..n]).is_err(), "prefix {n}");
        }
        let mut longer = enc.clone();
        longer.push(0);
        assert_eq!(Contact::decode(&longer), Err(DecodeError::Length));
        let mut other = enc;
        other[0] = 2;
        assert_eq!(Contact::decode(&other), Err(DecodeError::Format));
    }

    /// Account key 10, recovery 20; then: a computer added, a rotation to
    /// recovery 21, a handover to account key 11 (phone 101), and two more
    /// lists under key 11.
    fn history() -> (SignedList, Published) {
        let first = own(body(1, 10, 20, 100, None));
        let mut p = Published::first(first.clone()).unwrap();
        p = p
            .apply(Publish::List(own(body(2, 10, 20, 100, Some(200)))))
            .unwrap();
        let rot = own(body(3, 10, 21, 100, Some(200)));
        p = p
            .apply(Publish::Rotate(rot.clone(), rotate(&rot, 20)))
            .unwrap();
        let ho = own(body(1, 11, 21, 101, Some(200)));
        p = p
            .apply(Publish::Handover(ho.clone(), handover(&ho, 10, 21)))
            .unwrap();
        p = p
            .apply(Publish::List(own(body(2, 11, 21, 101, None))))
            .unwrap();
        p = p
            .apply(Publish::List(own(body(3, 11, 21, 101, Some(201)))))
            .unwrap();
        (first, p)
    }

    #[test]
    fn a_contact_far_behind_reaches_the_current_list_by_replaying_the_log() {
        let (first, p) = history();
        assert_eq!(p.log().len(), 2);
        let mut c = Contact::of_check(first, 0).unwrap();
        p.replay(&mut c, 5);
        assert_eq!(c.held(), p.current());
        assert_eq!(c.status(), Status::Ok);
        // Replaying again changes nothing.
        let before = c.clone();
        p.replay(&mut c, 6);
        assert_eq!(c, before);
    }

    #[test]
    fn without_the_log_that_contact_is_stuck() {
        let (first, p) = history();
        let mut c = Contact::of_check(first.clone(), 0).unwrap();
        let bare = Published {
            current: p.current().clone(),
            log: Vec::new(),
        };
        bare.replay(&mut c, 5);
        assert_eq!(c.held(), &first);
    }

    #[test]
    fn a_logged_recovery_holds_a_contact_and_is_adopted_by_the_server() {
        let first = own(body(1, 10, 20, 100, None));
        let p = Published::first(first.clone()).unwrap();
        let rl = own(body(1, 12, 20, 102, None));
        let p = p
            .apply(Publish::Recover(rl.clone(), recover(&rl, 10, 20)))
            .unwrap();
        assert_eq!(p.current(), &rl);
        let mut c = Contact::of_check(first, 0).unwrap();
        p.replay(&mut c, 5);
        assert_eq!(c.status(), Status::Held);
        assert_eq!(c.pending(), Some(&rl));
    }

    #[test]
    fn the_server_refuses_what_a_contact_refuses() {
        let (_, p) = history();
        let cur = p.current().clone();
        // Same version again.
        assert_eq!(
            p.apply(Publish::List(cur.clone())),
            Err(Refusal::StaleVersion)
        );
        // Not signed by the current account key.
        let forged = signed(body(4, 11, 21, 101, None), 10);
        assert_eq!(
            p.apply(Publish::List(forged)),
            Err(Refusal::BadListSignature)
        );
        // A new account key without authority.
        let other = own(body(1, 12, 21, 102, None));
        assert_eq!(
            p.apply(Publish::List(other.clone())),
            Err(Refusal::UnknownKey)
        );
        // A handover signed by the old recovery key (20, rotated away).
        assert_eq!(
            p.apply(Publish::Handover(other.clone(), handover(&other, 11, 20))),
            Err(Refusal::HandoverUnchecked)
        );
        // A recovery by the old recovery key.
        assert_eq!(
            p.apply(Publish::Recover(other.clone(), recover(&other, 11, 20))),
            Err(Refusal::BadRecover)
        );
        // A rotation not signed by the current recovery key.
        let rot = own(body(4, 11, 22, 101, None));
        assert_eq!(
            p.apply(Publish::Rotate(rot.clone(), rotate(&rot, 20))),
            Err(Refusal::BadRotate)
        );
        // Two phones.
        let mut two = body(4, 11, 21, 101, None);
        two.devices.push(Device {
            ident: ident(103),
            role: Role::Phone,
        });
        assert_eq!(p.apply(Publish::List(own(two))), Err(Refusal::BadShape));
        // A first list must be version 1.
        assert_eq!(
            Published::first(own(body(2, 10, 20, 100, None))),
            Err(Refusal::StaleVersion)
        );
    }

    #[test]
    fn the_log_keeps_the_newest_32() {
        let mut p = Published::first(own(body(1, 10, 20, 100, None))).unwrap();
        let mut rec = 20u8;
        for v in 2..=40u64 {
            let next = if rec == 20 { 21 } else { 20 };
            let l = own(body(v, 10, next, 100, None));
            p = p
                .apply(Publish::Rotate(l.clone(), rotate(&l, rec)))
                .unwrap();
            rec = next;
        }
        assert_eq!(p.log().len(), MAX_LOG);
        match &p.log()[0] {
            Step::Rotate(l, _) => assert_eq!(l.body.version, 40 - MAX_LOG as u64 + 1),
            s => panic!("{s:?}"),
        }
    }

    #[test]
    fn a_publication_round_trips_and_decodes_strictly() {
        let l = own(body(1, 11, 21, 101, None));
        for p in [
            Publish::List(l.clone()),
            Publish::Rotate(l.clone(), rotate(&l, 20)),
            Publish::Handover(l.clone(), handover(&l, 10, 20)),
            Publish::Recover(l.clone(), recover(&l, 10, 20)),
        ] {
            let enc = p.encode().unwrap();
            assert_eq!(Publish::decode(&enc).unwrap(), p);
            let mut longer = enc.clone();
            longer.push(0);
            assert_eq!(Publish::decode(&longer), Err(DecodeError::Length));
            assert_eq!(
                Publish::decode(&enc[..enc.len() - 1]),
                Err(DecodeError::Length)
            );
            let mut kind = enc.clone();
            kind[1] = 4;
            assert_eq!(Publish::decode(&kind), Err(DecodeError::Format));
        }
    }

    #[test]
    fn a_record_round_trips_and_decodes_strictly() {
        let (_, p) = history();
        let rl = own(body(1, 12, 21, 102, None));
        let p = p
            .apply(Publish::Recover(rl.clone(), recover(&rl, 11, 21)))
            .unwrap();
        let enc = p.encode().unwrap();
        assert_eq!(Published::decode(&enc).unwrap(), p);
        let mut longer = enc.clone();
        longer.push(0);
        assert_eq!(Published::decode(&longer), Err(DecodeError::Length));
        assert_eq!(
            Published::decode(&enc[..enc.len() - 1]),
            Err(DecodeError::Length)
        );
        let mut bad_kind = enc.clone();
        let first_step = 1 + 2 + p.current().body.encode().unwrap().len() + SIG_LEN + 1;
        bad_kind[first_step] = 9;
        assert_eq!(Published::decode(&bad_kind), Err(DecodeError::Format));
    }

    /// What the server stores and hands out is bounded: a full log reads
    /// back, one step more or a byte past the size limit does not.
    #[test]
    fn a_record_and_a_publication_are_bounded() {
        let l = own(body(1, 10, 20, 100, None));
        let with = |n: usize| Published {
            current: l.clone(),
            log: vec![Step::Rotate(l.clone(), rotate(&l, 20)); n],
        };
        let full = with(MAX_LOG);
        assert_eq!(Published::decode(&full.encode().unwrap()).unwrap(), full);
        for n in [MAX_LOG + 1, MAX_LOG + 2] {
            assert_eq!(
                Published::decode(&with(n).encode().unwrap()),
                Err(DecodeError::Length)
            );
        }
        // Not the format byte's error: the size is looked at first.
        for n in [MAX_RECORD + 1, MAX_RECORD + 2] {
            assert_eq!(Published::decode(&vec![0; n]), Err(DecodeError::Length));
            assert_eq!(Publish::decode(&vec![0; n]), Err(DecodeError::Length));
        }
        assert_eq!(
            Published::decode(&vec![0; MAX_RECORD]),
            Err(DecodeError::Format)
        );
        assert_eq!(
            Publish::decode(&vec![0; MAX_RECORD]),
            Err(DecodeError::Format)
        );
    }

    /// Increment 12's handover rules, as the server applies them to a
    /// record (and every contact the same way): both signatures (P5), the
    /// card the record holds (P7), the same card in the new list, a new
    /// key, and any version.
    #[test]
    fn a_handover_needs_both_signatures_the_held_card_and_a_new_key() {
        // Phone 5 under key 1, card 9, with computer 6.
        let first = Published::first(own(body(1, 1, 9, 5, Some(6))))
            .unwrap()
            .apply(Publish::List(own(body(4, 1, 9, 5, Some(6)))))
            .unwrap();
        let next = own(body(5, 2, 9, 7, Some(6)));
        let ok = handover(&next, 1, 9);
        // Only one signature: the other one is by the wrong key.
        let mut one = ok.clone();
        one.rec_sig = handover(&next, 1, 8).rec_sig;
        assert_eq!(
            first
                .apply(Publish::Handover(next.clone(), one))
                .unwrap_err(),
            Refusal::HandoverUnchecked
        );
        let mut other = ok.clone();
        other.acc_sig = handover(&next, 3, 9).acc_sig;
        assert_eq!(
            first
                .apply(Publish::Handover(next.clone(), other))
                .unwrap_err(),
            Refusal::BadHandover
        );
        // The wrong card changes nothing.
        let wrong = handover(&next, 1, 8);
        let before = first.clone();
        assert!(first.apply(Publish::Handover(next.clone(), wrong)).is_err());
        assert_eq!(first, before);
        // A new list that changes the card is refused.
        let new_card = own(body(5, 2, 8, 7, Some(6)));
        assert_eq!(
            first
                .apply(Publish::Handover(
                    new_card.clone(),
                    handover(&new_card, 1, 9)
                ))
                .unwrap_err(),
            Refusal::RecoveryChanged
        );
        // A "handover" to the held key itself is refused.
        let same_key = own(body(5, 1, 9, 7, Some(6)));
        assert_eq!(
            first
                .apply(Publish::Handover(
                    same_key.clone(),
                    handover(&same_key, 1, 9)
                ))
                .unwrap_err(),
            Refusal::BadHandover
        );
        // At a lower version than the held list: accepted, under the new key.
        let lower = own(body(2, 2, 9, 7, Some(6)));
        let after = first
            .apply(Publish::Handover(lower.clone(), handover(&lower, 1, 9)))
            .unwrap();
        assert_eq!(after.current(), &lower);
        assert!(matches!(after.log().last(), Some(Step::Handover(..))));
        // The right one.
        let after = first.apply(Publish::Handover(next.clone(), ok)).unwrap();
        assert_eq!(after.current(), &next);
    }
}
