//! What a contact holds for one checked account, and the steps that change it.
//!
//! Each step mirrors the function of the same name in
//! `spec/Tacenta/MultiDevice.lean`, check for check and in the same order, so
//! a refusal names the same reason as the model. A refused step changes
//! nothing. Clocks are the contact's own, in minutes.

use crate::list::{
    ACCOUNT_LEN, DEPLOYMENT_LEN, DecodeError, Handover, IDENT_LEN, KEY_LEN, Recover, SignedList,
};
use crate::published::{put_list, take, take_list};

/// The format byte of an encoded [`Contact`].
const CONTACT_FORMAT: u8 = 1;
use crate::sig::{Label, verify};

/// How long a computer stays signed in after the newest list naming it: 14
/// days, in minutes.
pub const LAPSE_MINUTES: u64 = 14 * 24 * 60;

/// Whether the contact talks with the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Sending and receiving as the held list allows.
    Ok,
    /// A recovery arrived: nothing is sent to the account and nothing new
    /// from it is shown until a person checks again (or a valid handover
    /// arrives).
    Held,
}

/// Why a step was refused. The names are the model's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another deployment, account id or user.
    OtherAccount,
    /// Not exactly one phone and at most one computer.
    BadShape,
    /// Under the held key, a version not above the held one.
    StaleVersion,
    /// The list's signature is not valid under the key it must be.
    BadListSignature,
    /// A new recovery key without a rotation signature by the held one.
    BadRotate,
    /// A new account key without a valid handover or recovery: ignored.
    UnknownKey,
    /// A recovery not signed by the held recovery key, or not naming the
    /// held account key and the list, or not the new key's first list.
    BadRecover,
    /// A handover whose recovery signature is not by the held recovery key:
    /// the contact cannot check it, and stays as it was.
    HandoverUnchecked,
    /// A handover not signed by the held account key, or not naming the held
    /// key, the list's key and the list, or naming the held key as new.
    BadHandover,
    /// A handover or recovered list must keep the held recovery key.
    RecoveryChanged,
    /// The list or its companion does not encode (a field out of range).
    Malformed,
}

/// What a contact holds for one checked account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    deployment: [u8; DEPLOYMENT_LEN],
    account: [u8; ACCOUNT_LEN],
    user: String,
    account_key: [u8; KEY_LEN],
    recovery: [u8; KEY_LEN],
    held: SignedList,
    rec_issued: u64,
    received_at: u64,
    status: Status,
    pending: Option<SignedList>,
}

impl Contact {
    /// A contact made by a person's check of `l` at clock `clk`: comparing
    /// it in person or on a call is what makes its account key trusted. The
    /// list must be well formed and signed by the key it names.
    pub fn of_check(l: SignedList, clk: u64) -> Result<Contact, Refusal> {
        if l.body.encode().is_none() {
            return Err(Refusal::Malformed);
        }
        if !l.body.shaped() {
            return Err(Refusal::BadShape);
        }
        if !l.self_signed() {
            return Err(Refusal::BadListSignature);
        }
        Ok(Contact {
            deployment: l.body.deployment,
            account: l.body.account,
            user: l.body.user.clone(),
            account_key: l.body.account_key,
            recovery: l.body.recovery,
            rec_issued: l.body.issued.min(clk),
            received_at: clk,
            held: l,
            status: Status::Ok,
            pending: None,
        })
    }

    /// The account key the contact trusts.
    pub fn account_key(&self) -> &[u8; KEY_LEN] {
        &self.account_key
    }
    /// The recovery key the contact trusts.
    pub fn recovery(&self) -> &[u8; KEY_LEN] {
        &self.recovery
    }
    /// The newest list accepted under the held key.
    pub fn held(&self) -> &SignedList {
        &self.held
    }
    /// The held list's issued time, clamped to the clock at receipt.
    pub fn rec_issued(&self) -> u64 {
        self.rec_issued
    }
    /// The contact's clock when the held list was accepted.
    pub fn received_at(&self) -> u64 {
        self.received_at
    }
    /// Ok, or held after a recovery.
    pub fn status(&self) -> Status {
        self.status
    }
    /// The recovered list that put the contact on hold.
    pub fn pending(&self) -> Option<&SignedList> {
        self.pending.as_ref()
    }

    fn same_account(&self, l: &SignedList) -> bool {
        l.body.deployment == self.deployment
            && l.body.account == self.account
            && l.body.user == self.user
    }

    fn install(&mut self, l: SignedList, clk: u64) {
        self.account_key = l.body.account_key;
        self.recovery = l.body.recovery;
        self.rec_issued = l.body.issued.min(clk);
        self.received_at = clk;
        self.held = l;
    }

    /// A list under the held key with a higher version (steps 1 and 6). A
    /// new recovery key needs `rotate`, the held recovery key's signature
    /// over the list body. The status is kept; a rotation drops any pending
    /// recovered list.
    pub fn accept_list(
        &mut self,
        l: SignedList,
        rotate: Option<&[u8]>,
        clk: u64,
    ) -> Result<(), Refusal> {
        let Some(body) = l.body.encode() else {
            return Err(Refusal::Malformed);
        };
        if !self.same_account(&l) {
            return Err(Refusal::OtherAccount);
        }
        if !l.body.shaped() {
            return Err(Refusal::BadShape);
        }
        if l.body.account_key != self.account_key {
            return Err(Refusal::UnknownKey);
        }
        if l.body.version <= self.held.body.version {
            return Err(Refusal::StaleVersion);
        }
        if !verify(&self.account_key, Label::List, &body, &l.sig) {
            return Err(Refusal::BadListSignature);
        }
        if l.body.recovery == self.recovery {
            self.install(l, clk);
            return Ok(());
        }
        match rotate {
            Some(s) if verify(&self.recovery, Label::Rotate, &body, s) => {
                self.install(l, clk);
                self.pending = None;
                Ok(())
            }
            _ => Err(Refusal::BadRotate),
        }
    }

    /// A handover to a new account key (step 3): both held keys signed it,
    /// it names the held key, the list's key and the list, and the list
    /// keeps the held recovery key. Installs the list at its own version and
    /// clears a hold.
    pub fn accept_handover(
        &mut self,
        l: SignedList,
        h: &Handover,
        clk: u64,
    ) -> Result<(), Refusal> {
        let (Some(list_digest), Some(hb)) = (l.body.digest(), h.body.encode()) else {
            return Err(Refusal::Malformed);
        };
        if !self.same_account(&l) {
            return Err(Refusal::OtherAccount);
        }
        if !l.body.shaped() {
            return Err(Refusal::BadShape);
        }
        if !verify(&self.recovery, Label::Handover, &hb, &h.rec_sig) {
            return Err(Refusal::HandoverUnchecked);
        }
        let valid = h.body.deployment == self.deployment
            && h.body.account == self.account
            && h.body.user == self.user
            && h.body.old_key == self.account_key
            && h.body.new_key == l.body.account_key
            && h.body.new_list == list_digest
            && verify(&self.account_key, Label::Handover, &hb, &h.acc_sig);
        if !valid || l.body.account_key == self.account_key {
            return Err(Refusal::BadHandover);
        }
        if !l.self_signed() {
            return Err(Refusal::BadListSignature);
        }
        if l.body.recovery != self.recovery {
            return Err(Refusal::RecoveryChanged);
        }
        self.install(l, clk);
        self.status = Status::Ok;
        self.pending = None;
        Ok(())
    }

    /// A recovery (step 4). Under the held key it is only a list. Under a
    /// new key, signed by the held recovery key and naming the held account
    /// key and the list, it puts the contact on hold until a person checks.
    /// The recovered list is the new key's first (version 1), well shaped,
    /// and keeps the held recovery key.
    pub fn accept_recover(&mut self, l: SignedList, r: &Recover, clk: u64) -> Result<(), Refusal> {
        if l.body.account_key == self.account_key {
            return self.accept_list(l, None, clk);
        }
        let (Some(list_digest), Some(rb)) = (l.body.digest(), r.body.encode()) else {
            return Err(Refusal::Malformed);
        };
        if !self.same_account(&l) {
            return Err(Refusal::OtherAccount);
        }
        if !l.body.shaped() {
            return Err(Refusal::BadShape);
        }
        let valid = r.body.deployment == self.deployment
            && r.body.account == self.account
            && r.body.user == self.user
            && r.body.old_key == self.account_key
            && r.body.new_list == list_digest
            && verify(&self.recovery, Label::Recover, &rb, &r.sig);
        if !valid || l.body.version != 1 {
            return Err(Refusal::BadRecover);
        }
        if l.body.recovery != self.recovery {
            return Err(Refusal::RecoveryChanged);
        }
        if !l.self_signed() {
            return Err(Refusal::BadListSignature);
        }
        self.status = Status::Held;
        self.pending = Some(l);
        Ok(())
    }

    /// A person's check of `l` (a scan, or six digits on a call). It adopts
    /// `l` at its own version: the person is the authority here.
    pub fn check(&mut self, l: SignedList, clk: u64) -> Result<(), Refusal> {
        if l.body.encode().is_none() {
            return Err(Refusal::Malformed);
        }
        if !self.same_account(&l) {
            return Err(Refusal::OtherAccount);
        }
        if !l.body.shaped() {
            return Err(Refusal::BadShape);
        }
        if !l.self_signed() {
            return Err(Refusal::BadListSignature);
        }
        self.install(l, clk);
        self.status = Status::Ok;
        self.pending = None;
        Ok(())
    }

    /// Whether the computer `d` is signed in at this contact at its clock
    /// `clk`: the contact is not held, `d` is the listed computer, and the
    /// clock is before the recorded issued time plus 14 days.
    pub fn computer_on(&self, clk: u64, d: &[u8; IDENT_LEN]) -> bool {
        self.status == Status::Ok
            && self.held.body.computers().any(|c| c == d)
            && clk < self.rec_issued.saturating_add(LAPSE_MINUTES)
    }

    /// The contact as a device keeps it in its saved state: `format (1) |
    /// held list | rec_issued u64 | received_at u64 | status (0 ok, 1 held)
    /// | pending (0, or 1 and a list)`, lists as in [`Published`]. The
    /// account fields are the held list's, so they are not stored twice.
    /// `None` if a list does not encode.
    ///
    /// [`Published`]: crate::Published
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = vec![CONTACT_FORMAT];
        put_list(&mut out, &self.held)?;
        out.extend_from_slice(&self.rec_issued.to_be_bytes());
        out.extend_from_slice(&self.received_at.to_be_bytes());
        out.push(match self.status {
            Status::Ok => 0,
            Status::Held => 1,
        });
        match &self.pending {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                put_list(&mut out, l)?;
            }
        }
        Some(out)
    }

    /// Read back exactly one [`encode`](Self::encode)d contact. Structure
    /// only, like [`Published::decode`](crate::Published::decode): the
    /// bytes come from the device's own authenticated state. Panic-free.
    pub fn decode(bytes: &[u8]) -> Result<Contact, DecodeError> {
        let mut r = bytes;
        if take(&mut r, 1)?[0] != CONTACT_FORMAT {
            return Err(DecodeError::Format);
        }
        let held = take_list(&mut r)?;
        let u64_at = |r: &mut &[u8]| -> Result<u64, DecodeError> {
            Ok(u64::from_be_bytes(take(r, 8)?.try_into().expect("8 bytes")))
        };
        let rec_issued = u64_at(&mut r)?;
        let received_at = u64_at(&mut r)?;
        let status = match take(&mut r, 1)?[0] {
            0 => Status::Ok,
            1 => Status::Held,
            _ => return Err(DecodeError::Format),
        };
        let pending = match take(&mut r, 1)?[0] {
            0 => None,
            1 => Some(take_list(&mut r)?),
            _ => return Err(DecodeError::Format),
        };
        if !r.is_empty() {
            return Err(DecodeError::Length);
        }
        Ok(Contact {
            deployment: held.body.deployment,
            account: held.body.account,
            user: held.body.user.clone(),
            account_key: held.body.account_key,
            recovery: held.body.recovery,
            held,
            rec_issued,
            received_at,
            status,
            pending,
        })
    }

    /// The identities of the devices the contact talks with at `clk`, in
    /// the held list's order: what a sender may be, and whom a message may
    /// go to.
    pub fn current(&self, clk: u64) -> Vec<[u8; IDENT_LEN]> {
        self.held
            .body
            .devices
            .iter()
            .map(|d| d.ident)
            .filter(|d| self.talks_with(clk, d))
            .collect()
    }

    /// Whether the contact sends to, and accepts from, device `d` at `clk`.
    /// The phone never lapses; nothing is exchanged while held.
    pub fn talks_with(&self, clk: u64, d: &[u8; IDENT_LEN]) -> bool {
        (self.status == Status::Ok && self.held.body.phones().any(|p| p == d))
            || self.computer_on(clk, d)
    }
}
