//! The frame lists travel in (decision 0162, increment 6).
//!
//! With checked contacts on, every message to a checked contact goes in this
//! frame, outside the encryption, so a contact can take a newer list before
//! it decrypts a message from a device that list adds:
//!
//! `"MD1" | sender list version u64 | version held of the recipient u64 |
//! flags u8 | [lp(list body) | list signature] | [lp(handover body) |
//! account signature | recovery signature] | core ciphertext`
//!
//! `lp` is a `u32` big-endian length. Flag bit 0: a list follows; bit 1: a
//! handover follows (only with a list). Other bits are refused.
//!
//! Nothing here is trusted for itself: the relay can rewrite the versions or
//! strip the attachments. A list is taken only if the held account key
//! signed it (or a valid handover moves to its key), and the versions only
//! decide when to fetch or attach. So a rewrite can cost a fetch, an extra
//! attachment or an alert, and nothing more.

use tacenta_devicelist::{Handover, HandoverBody, ListBody, SIG_LEN, SignedList};

const MAGIC: &[u8; 3] = b"MD1";
const HAS_LIST: u8 = 1;
const HAS_HANDOVER: u8 = 2;

/// One message as it travels between checked contacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    /// The version of the sender's own list.
    pub(crate) sender_version: u64,
    /// The version of the recipient's list the sender holds.
    pub(crate) held_of_recipient: u64,
    /// The sender's list, when the recipient may be behind.
    pub(crate) list: Option<SignedList>,
    /// A handover to the list's key, when the list moved to a new key.
    pub(crate) handover: Option<Handover>,
    /// The core ciphertext, as the session made it.
    pub(crate) core: Vec<u8>,
}

impl Frame {
    /// The bytes, or `None` if the list or handover does not encode, or a
    /// handover comes without a list.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        if self.handover.is_some() && self.list.is_none() {
            return None;
        }
        let mut out = Vec::with_capacity(self.core.len() + 64);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.sender_version.to_be_bytes());
        out.extend_from_slice(&self.held_of_recipient.to_be_bytes());
        let mut flags = 0;
        if self.list.is_some() {
            flags |= HAS_LIST;
        }
        if self.handover.is_some() {
            flags |= HAS_HANDOVER;
        }
        out.push(flags);
        if let Some(list) = &self.list {
            lp(&mut out, &list.body.encode()?)?;
            out.extend_from_slice(&list.sig);
        }
        if let Some(h) = &self.handover {
            lp(&mut out, &h.body.encode()?)?;
            out.extend_from_slice(&h.acc_sig);
            out.extend_from_slice(&h.rec_sig);
        }
        out.extend_from_slice(&self.core);
        Some(out)
    }

    /// The frame in `bytes`, or `None` if it is not one: another magic, a
    /// flag it does not know, a handover without a list, a body that does
    /// not decode, or nothing left for the ciphertext.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Frame> {
        let mut b = bytes.strip_prefix(MAGIC.as_slice())?;
        let sender_version = u64::from_be_bytes(take(&mut b, 8)?.try_into().ok()?);
        let held_of_recipient = u64::from_be_bytes(take(&mut b, 8)?.try_into().ok()?);
        let flags = take(&mut b, 1)?[0];
        if flags & !(HAS_LIST | HAS_HANDOVER) != 0 || flags == HAS_HANDOVER {
            return None;
        }
        let list = if flags & HAS_LIST != 0 {
            let body = ListBody::decode(take_lp(&mut b)?).ok()?;
            let sig: [u8; SIG_LEN] = take(&mut b, SIG_LEN)?.try_into().ok()?;
            Some(SignedList { body, sig })
        } else {
            None
        };
        let handover = if flags & HAS_HANDOVER != 0 {
            let body = HandoverBody::decode(take_lp(&mut b)?).ok()?;
            let acc_sig = take(&mut b, SIG_LEN)?.try_into().ok()?;
            let rec_sig = take(&mut b, SIG_LEN)?.try_into().ok()?;
            Some(Handover {
                body,
                acc_sig,
                rec_sig,
            })
        } else {
            None
        };
        if b.is_empty() {
            return None;
        }
        Some(Frame {
            sender_version,
            held_of_recipient,
            list,
            handover,
            core: b.to_vec(),
        })
    }
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    out.extend_from_slice(&u32::try_from(bytes.len()).ok()?.to_be_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (head, rest) = b.split_at(n);
    *b = rest;
    Some(head)
}

fn take_lp<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(take(b, 4)?.try_into().ok()?) as usize;
    take(b, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacenta_devicelist::{Device, Label, Role, Signer, SoftwareAccountKey};

    fn list(version: u64) -> SignedList {
        let key = SoftwareAccountKey::from_scalar(&[7; 32]).unwrap();
        let recovery = SoftwareAccountKey::from_scalar(&[8; 32]).unwrap();
        let body = ListBody {
            deployment: [1; tacenta_devicelist::DEPLOYMENT_LEN],
            account: [2; tacenta_devicelist::ACCOUNT_LEN],
            user: "acme/sam".into(),
            version,
            issued: 10,
            account_key: key.public(),
            recovery: recovery.public(),
            devices: vec![Device {
                // An identity key in EncodeEC form starts 0x05.
                ident: {
                    let mut i = [3; 33];
                    i[0] = 0x05;
                    i
                },
                role: Role::Phone,
            }],
        };
        let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
        SignedList { body, sig }
    }

    fn frame(list: Option<SignedList>) -> Frame {
        Frame {
            sender_version: 4,
            held_of_recipient: 2,
            list,
            handover: None,
            core: vec![9, 9, 9],
        }
    }

    #[test]
    fn a_frame_reads_back_with_and_without_a_list() {
        for f in [frame(None), frame(Some(list(4)))] {
            assert_eq!(Frame::decode(&f.encode().unwrap()), Some(f));
        }
    }

    #[test]
    fn anything_else_is_not_a_frame() {
        let good = frame(Some(list(4))).encode().unwrap();
        // Another magic, as a core ciphertext would start.
        let mut other = good.clone();
        other[0] = b'X';
        assert_eq!(Frame::decode(&other), None);
        // An unknown flag, and a handover without a list.
        for flags in [4u8, HAS_HANDOVER] {
            let mut f = frame(None).encode().unwrap();
            f[3 + 16] = flags;
            assert_eq!(Frame::decode(&f), None, "flags {flags}");
        }
        // No ciphertext after the header, and every cut inside the list.
        let bare = frame(None).encode().unwrap();
        assert_eq!(Frame::decode(&bare[..bare.len() - 3]), None);
        let header = 3 + 16 + 1;
        let list_end = good.len() - 3;
        for cut in header..list_end {
            assert_eq!(Frame::decode(&good[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn a_handover_needs_a_list_to_encode() {
        let keys = list(1).body;
        let h = Handover {
            body: HandoverBody {
                deployment: [1; tacenta_devicelist::DEPLOYMENT_LEN],
                account: [2; tacenta_devicelist::ACCOUNT_LEN],
                user: "acme/sam".into(),
                old_key: keys.recovery,
                new_key: keys.account_key,
                new_list: [4; 32],
            },
            acc_sig: [5; SIG_LEN],
            rec_sig: [6; SIG_LEN],
        };
        let mut f = frame(None);
        f.handover = Some(h.clone());
        assert_eq!(f.encode(), None);
        f.list = Some(list(1));
        assert_eq!(Frame::decode(&f.encode().unwrap()), Some(f));
    }
}
