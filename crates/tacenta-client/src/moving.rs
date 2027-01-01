//! Moving the account to a new phone with the old phone and the secret
//! words (decision 0162, increment 12).
//!
//! The new phone is bound by the words ([`crate::SignInBy::Words`]) and
//! shows a `phone` link code. The old phone scans it; the link runs as for a
//! computer, and once the old phone's person types the six numbers both
//! phones hold one key from the code's secret ([`tacenta_devicelist::PhoneLink::seal_key`]).
//! Two sealed link messages then carry the move:
//!
//! 1. New to old, the **proposal**: the new list (version + 1, the new
//!    phone, the computer kept, the same card), signed by the new account
//!    key, with the `Handover` for it signed by the recovery key.
//! 2. Old to new, the **approval**: the old account key's signature on the
//!    same `Handover`, the computer's number and the records.
//!
//! The new phone publishes the list with both signatures; the server
//! accepts it only then. The old phone wipes itself only when it fetches
//! its own account's record and a handover there has moved the account
//! away from it. Each friend, and the computer, take the `Handover` with
//! the list from the new phone's messages, or replay it from the record.
//!
//! The proposal is sealed before the numbers are typed, and the old phone
//! opens it only after: a server in the middle has the sealed bytes but not
//! the code's secret, so it can neither read the records nor make either
//! phone take a message of its own.
//!
//! With the words alone (the old phone lost, increment 13), the new phone
//! signs a first list naming only itself and the card signs a `Recover`
//! naming the old account key ([`Engine::recover_here`]). The server then
//! lists only the new phone; the old phone and the computer find the
//! recovery in the record and stop. Friends hold, sending nothing and
//! showing nothing new, until a person checks again; nothing is copied, so
//! the new phone starts with nobody checked.

use std::sync::Arc;

use rand::TryRngCore as _;

use tacenta_core::crypto::CryptoProvider;
use tacenta_devicelist::{
    Contact, Handover, HandoverBody, KEY_LEN, Label, LinkKind, ListBody, Publish, Published,
    Recover, RecoverBody, RecoveryKey, Role, SEAL_KEY_LEN, SIG_LEN, SignedList, Signer as _,
};
use tacenta_directory::DirResponse;

use crate::{ChipSigner, DeviceAddr, Engine, Error, Result};

/// What the proposal is sealed with: its own associated data, so an
/// approval can never be opened as a proposal.
const PROPOSAL_AD: &[u8] = b"tacenta:link-seal:proposal:v1";
/// What the approval is sealed with.
const APPROVAL_AD: &[u8] = b"tacenta:link-seal:approval:v1";

/// The new phone's side of a move: the recovery key until the handover is
/// published, what it proposed, and the old phone's sealed answer.
pub(crate) struct MoveIn {
    pub(crate) account: [u8; tacenta_devicelist::ACCOUNT_LEN],
    pub(crate) recovery: Arc<RecoveryKey>,
    proposal: Option<Proposal>,
    pub(crate) approval: Option<Vec<u8>>,
}

impl MoveIn {
    pub(crate) fn new(
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        recovery: Arc<RecoveryKey>,
    ) -> MoveIn {
        MoveIn {
            account,
            recovery,
            proposal: None,
            approval: None,
        }
    }
}

/// The new list and the handover for it, signed by the card.
#[derive(Clone)]
struct Proposal {
    list: SignedList,
    body: HandoverBody,
    rec_sig: [u8; SIG_LEN],
}

impl Proposal {
    fn encode(&self) -> Option<Vec<u8>> {
        let list = self.list.body.encode()?;
        let body = self.body.encode()?;
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(list.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&list);
        out.extend_from_slice(&self.list.sig);
        out.extend_from_slice(&u32::try_from(body.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&self.rec_sig);
        Some(out)
    }

    fn decode(mut b: &[u8]) -> Option<Proposal> {
        let list = ListBody::decode(take_lp(&mut b)?).ok()?;
        let sig = take(&mut b, SIG_LEN)?.try_into().ok()?;
        let body = HandoverBody::decode(take_lp(&mut b)?).ok()?;
        let rec_sig = take(&mut b, SIG_LEN)?.try_into().ok()?;
        b.is_empty().then_some(Proposal {
            list: SignedList { body: list, sig },
            body,
            rec_sig,
        })
    }
}

/// The old phone's answer: its signature, its computer and its records.
struct Approval {
    acc_sig: [u8; SIG_LEN],
    computer: Option<u32>,
    records: Vec<u8>,
}

impl Approval {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.acc_sig.to_vec();
        out.extend_from_slice(&self.computer.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.records);
        out
    }

    fn decode(mut b: &[u8]) -> Option<Approval> {
        let acc_sig = take(&mut b, SIG_LEN)?.try_into().ok()?;
        let computer = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
        Some(Approval {
            acc_sig,
            computer: (computer != 0).then_some(computer),
            records: b.to_vec(),
        })
    }
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(a)
}

fn take_lp<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(take(b, 4)?.try_into().ok()?) as usize;
    take(b, n)
}

pub(crate) fn sign_error(e: tacenta_devicelist::SignError) -> Error {
    use tacenta_devicelist::SignError;
    match e {
        SignError::Declined(_) => Error::StoreUnavailable(e.to_string()),
        SignError::DeviceNotSecureEnough(reason) => Error::DeviceNotSecureEnough(reason),
        SignError::DeviceLockChanged => Error::DeviceLockChanged,
        SignError::Malformed(_) => Error::Crypto(e.to_string()),
    }
}

/// Whether `list` moves the account from `held` to `phone` as a handover
/// may: one version on, a new key, the same card, `phone` as the phone and
/// the same computer.
fn moves_to(held: &ListBody, list: &ListBody, phone: &[u8; 33]) -> bool {
    let computers = |b: &ListBody| -> Vec<[u8; 33]> {
        b.devices
            .iter()
            .filter(|d| d.role == Role::Computer)
            .map(|d| d.ident)
            .collect()
    };
    let phones: Vec<_> = list
        .devices
        .iter()
        .filter(|d| d.role == Role::Phone)
        .collect();
    list.deployment == held.deployment
        && list.account == held.account
        && list.user == held.user
        && Some(list.version) == held.version.checked_add(1)
        && list.account_key != held.account_key
        && list.recovery == held.recovery
        && phones.len() == 1
        && phones[0].ident == *phone
        && computers(list) == computers(held)
        && list.shaped()
}

/// Whether `contact`, made from the `own` list and brought forward by the
/// directory's record, shows the account moved away from the device `me`:
/// a handover the held keys accept to a list not naming `me`, or a recovery
/// the held card signed (increment 13), whose list names only the new
/// phone.
pub(crate) fn moved_from(contact: &Contact, own: &SignedList, me: &[u8; 33]) -> bool {
    let names_me = |l: &SignedList| l.body.devices.iter().any(|d| d.ident == *me);
    let handed_over = *contact.account_key() != own.body.account_key && !names_me(contact.held());
    let recovered = contact.pending().is_some_and(|l| !names_me(l));
    handed_over || recovered
}

/// Whether the handover `h`, which the old phone is asked to sign, is from its
/// `held` list to `list` and nothing else.
fn hands_over(h: &HandoverBody, held: &ListBody, list: &ListBody) -> bool {
    h.deployment == held.deployment
        && h.account == held.account
        && h.user == held.user
        && h.old_key == held.account_key
        && h.new_key == list.account_key
        && Some(h.new_list) == list.digest()
}

/// Whether `list`, as the directory gave it for this card, is this account's:
/// for this server and `user`, naming `card`. The directory could give any.
fn is_cards_list(
    list: &ListBody,
    deployment: &[u8; tacenta_devicelist::DEPLOYMENT_LEN],
    user: &str,
    card: &[u8; KEY_LEN],
) -> bool {
    list.deployment == *deployment && list.user == user && list.recovery == *card
}

/// Whether `list` is the one the phone `me` published itself: signed by its
/// account key `mine`, which it names, with `me` as the phone.
pub(crate) fn is_own_publication(list: &SignedList, mine: &[u8; KEY_LEN], me: &[u8; 33]) -> bool {
    list.body.account_key == *mine
        && list.self_signed()
        && list
            .body
            .devices
            .iter()
            .any(|d| d.ident == *me && d.role == Role::Phone)
}

/// The identity of the computer `list` names, if any.
pub(crate) fn computer_in(list: &SignedList) -> Option<[u8; 33]> {
    let mut devices = list.body.devices.iter();
    devices.find(|d| d.role == Role::Computer).map(|d| d.ident)
}

impl<P: CryptoProvider> Engine<P> {
    /// The new phone, bound by the words: start waiting for the old phone,
    /// on the server `deployment` names, and return the `phone` code to
    /// show. Good for one use and five minutes; a new call makes a new
    /// code. `recovery` signs the handover; it is dropped once the move is
    /// published, or with this client.
    #[doc(hidden)]
    pub fn begin_move(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        recovery: Arc<RecoveryKey>,
    ) -> Result<String> {
        let code = self.begin_link_kind(deployment, LinkKind::Phone)?;
        self.move_in = Some(MoveIn::new(account, recovery));
        Ok(code)
    }

    /// The new phone: carry the move on. Once the old phone's hello is in,
    /// signs the new list with `key` (one glance) and sends the proposal;
    /// once the old phone approved, publishes the handover, takes the
    /// records and becomes the account: `true`, and `true` again when asked
    /// again (a save that failed is made again). `false` while it waits;
    /// `invalidArgument` once the old phone stopped the link, or its time is
    /// over.
    #[doc(hidden)]
    pub async fn finish_move(&mut self, key: &dyn crate::AccountSigner) -> Result<bool> {
        self.ensure_signed_in()?;
        let Some(link) = self.device_link.as_ref() else {
            // Done already: never "start again", which would drop the only
            // phone that holds the account.
            if self.is_listed_phone() {
                self.save_now().await?;
                return Ok(true);
            }
            return Err(Error::InvalidArgument("no move is running: start it again"));
        };
        // "Not yet", until nothing more can come of the link.
        let waiting = match link.link.ended(self.contact_minutes()) {
            Some(why) => Err(Error::Link(why)),
            None => Ok(false),
        };
        let (Some(account), Some((old_key, old_phone)), Some(seal), Some(to)) = (
            link.link.account(),
            link.link.phone(),
            link.link.seal_key(),
            link.phone.clone(),
        ) else {
            return waiting;
        };
        let Some(moving) = self.move_in.as_ref() else {
            return Err(Error::InvalidArgument("no move is running: start it again"));
        };
        if account != moving.account {
            return Err(Error::InvalidArgument(
                "this phone is another account's: check the username and the words",
            ));
        }
        if moving.proposal.is_none() {
            self.propose(&to, account, old_key, old_phone, &seal, key)
                .await?;
            return Ok(false);
        }
        // An approval in hand is carried on whatever the clock says: the
        // move may be published already, and only its answer lost.
        let Some(sealed) = self.move_in.as_ref().and_then(|m| m.approval.clone()) else {
            return waiting;
        };
        self.take_approval(&sealed, &seal).await
    }

    /// Fetch the account's list, sign the next one with `key`, have the
    /// card sign the handover, and send both sealed to the old phone.
    async fn propose(
        &mut self,
        to: &DeviceAddr,
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        old_key: [u8; KEY_LEN],
        old_phone: [u8; 33],
        seal: &[u8; SEAL_KEY_LEN],
        key: &dyn crate::AccountSigner,
    ) -> Result<()> {
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        let DirResponse::List { record } = found else {
            return Err(Error::Directory(found));
        };
        let held = Published::decode(&record)
            .map_err(|_| Error::Protocol("the account's list does not read"))?
            .current()
            .body
            .clone();
        let Some(moving) = self.move_in.as_ref() else {
            return Err(Error::InvalidArgument("no move is running: start it again"));
        };
        // The list the old phone's hello stands for, under the card these
        // words make; the server has checked the card already.
        let is_that_phone = held
            .devices
            .iter()
            .any(|d| d.ident == old_phone && d.role == Role::Phone);
        if held.account_key != old_key
            || !is_that_phone
            || held.recovery != moving.recovery.public()
        {
            return Err(Error::InvalidArgument(
                "the old phone is not this account's phone",
            ));
        }
        let mut body = held.clone();
        body.version = held
            .version
            .checked_add(1)
            .ok_or(Error::InvalidArgument("the list's version is at its end"))?;
        body.issued = self.list_date().max(held.issued);
        body.account_key = ChipSigner(key).public();
        let me = self.party.identity_ec();
        body.devices.retain(|d| d.role == Role::Computer);
        #[cfg(feature = "test-signer")]
        if self.tamper.move_drop_computer {
            body.devices.clear();
        }
        body.devices.insert(
            0,
            tacenta_devicelist::Device {
                ident: me,
                role: Role::Phone,
            },
        );
        #[cfg(not(feature = "test-signer"))]
        let checked = moves_to(&held, &body, &me);
        // A tampered proposal goes out as it is, for the old phone to refuse.
        #[cfg(feature = "test-signer")]
        let checked = moves_to(&held, &body, &me) || self.tamper.move_drop_computer;
        if !checked {
            return Err(Error::InvalidArgument(
                "this phone's key is already the account's key",
            ));
        }
        let encoded = body
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        let sig = ChipSigner(key)
            .sign(Label::List, &encoded)
            .map_err(sign_error)?;
        let list = SignedList { body, sig };
        if !list.self_signed() {
            return Err(Error::Crypto(
                "the account key did not sign the list as its key says".into(),
            ));
        }
        let handover = HandoverBody {
            deployment: held.deployment,
            account: held.account,
            user: held.user.clone(),
            old_key,
            new_key: list.body.account_key,
            new_list: list
                .body
                .digest()
                .ok_or(Error::InvalidArgument("the list does not encode"))?,
        };
        let encoded_handover = handover
            .encode()
            .ok_or(Error::InvalidArgument("the handover does not encode"))?;
        let rec_sig = moving
            .recovery
            .sign(Label::Handover, &encoded_handover)
            .map_err(sign_error)?;
        #[cfg(feature = "test-signer")]
        let rec_sig = match &self.tamper.move_card {
            Some(scalar) => tacenta_devicelist::SoftwareAccountKey::from_scalar(scalar)
                .ok_or(Error::InvalidArgument("not a key"))?
                .sign(Label::Handover, &encoded_handover)
                .map_err(sign_error)?,
            None => rec_sig,
        };
        let proposal = Proposal {
            list,
            body: handover,
            rec_sig,
        };
        let plain = proposal
            .encode()
            .ok_or(Error::InvalidArgument("the proposal does not encode"))?;
        let sealed = crate::encrypt_under(seal, PROPOSAL_AD, &plain);
        self.send_sealed(to, sealed).await?;
        if let Some(m) = self.move_in.as_mut() {
            m.proposal = Some(proposal);
        }
        Ok(())
    }

    /// Open the old phone's approval, publish the handover, and take the
    /// records: this phone is then the account.
    async fn take_approval(&mut self, sealed: &[u8], seal: &[u8; SEAL_KEY_LEN]) -> Result<bool> {
        let Some(proposal) = self.move_in.as_ref().and_then(|m| m.proposal.clone()) else {
            return Ok(false);
        };
        let approval = crate::decrypt_under(seal, APPROVAL_AD, sealed)
            .and_then(|plain| Approval::decode(&plain))
            .ok_or(Error::Protocol("the old phone's answer does not read"))?;
        let body = proposal
            .body
            .encode()
            .ok_or(Error::InvalidArgument("the handover does not encode"))?;
        if !tacenta_devicelist::verify(
            &proposal.body.old_key,
            Label::Handover,
            &body,
            &approval.acc_sig,
        ) {
            return Err(Error::Protocol("the old phone's signature does not check"));
        }
        let handover = Handover {
            body: proposal.body.clone(),
            acc_sig: approval.acc_sig,
            rec_sig: proposal.rec_sig,
        };
        let publish = Publish::Handover(proposal.list.clone(), handover.clone())
            .encode()
            .ok_or(Error::InvalidArgument("the handover does not encode"))?;
        // Saved before it is published: an app that stops in between comes
        // back as the account, records and all, or is refused and starts
        // the move afresh.
        self.require_checked_contacts();
        if let Some(c) = self.contacts.as_mut() {
            c.own = Some(proposal.list.clone());
            c.own_stored = true;
            c.own_handover = Some(handover);
            c.own_computer = approval.computer;
            c.adopt_moved_records(&approval.records, &proposal.body.old_key);
        }
        self.forget_records_sent();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await?;
        // On an error the link and the approval stay, so asked again it
        // tries again; what was saved stays too: the move may be done.
        self.publish_move(publish, &proposal.list).await?;
        self.device_link = None;
        self.move_in = None;
        let _ = self.send_records_if_due().await;
        Ok(true)
    }

    /// Publish the handover to `list`, and once more if there was no answer:
    /// the connection held may have been dead.
    async fn publish_move(&mut self, publish: Vec<u8>, list: &SignedList) -> Result<()> {
        match self.publish_handover(publish.clone(), list).await {
            Err(Error::Io(_)) => self.publish_handover(publish, list).await?,
            done => done?,
        }
        #[cfg(feature = "test-signer")]
        self.lose_answer()?;
        Ok(())
    }

    /// One try at it; done too if the directory holds `list`. A refusal
    /// (the old phone made new words since) ends this move.
    async fn publish_handover(&mut self, publish: Vec<u8>, list: &SignedList) -> Result<()> {
        let party = &self.party;
        let outcome = self
            .directory
            .publish_list(&self.me, publish, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        if outcome == DirResponse::ListStored || self.holds_published(list).await? {
            return Ok(());
        }
        Err(match outcome {
            DirResponse::ListRefused(_) => {
                Error::InvalidArgument("the server refused the move: start it again")
            }
            other => Error::Directory(other),
        })
    }

    /// Whether the directory's current list is `list`: a publication whose
    /// answer was lost, made again, is refused as stale and is still done.
    async fn holds_published(&mut self, list: &SignedList) -> Result<bool> {
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &list.body.account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        Ok(matches!(found, DirResponse::List { record }
            if Published::decode(&record).is_ok_and(|p| p.current() == list)))
    }

    /// This account's record as the directory gives it, followed from this
    /// device's own list `own` by the held keys: only what they signed
    /// counts, not the server's word.
    async fn followed(&mut self, own: &SignedList) -> Result<Contact> {
        Ok(self.followed_and_current(own).await?.0)
    }

    /// As [`followed`](Self::followed), with the list the directory gives as
    /// the current one, which may be older than `own`.
    pub(crate) async fn followed_and_current(
        &mut self,
        own: &SignedList,
    ) -> Result<(Contact, SignedList)> {
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &own.body.account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        // Not an answer, so not a "nothing new": the caller asks again.
        let DirResponse::List { record } = found else {
            return Err(Error::Directory(found));
        };
        let published = Published::decode(&record)
            .map_err(|_| Error::Protocol("the directory's list does not read"))?;
        let clk = self.contact_minutes();
        let mut contact = Contact::of_check(own.clone(), clk)
            .map_err(|_| Error::Protocol("this device's own list does not check"))?;
        published.replay(&mut contact, clk);
        Ok((contact, published.current().clone()))
    }

    /// The phone: take up a list it signed and published but did not keep
    /// (the answer was lost, the save failed, or the app closed). Until it
    /// does, a computer that list names is one the person cannot see or
    /// remove, and every later list is refused as stale.
    pub(crate) async fn catch_up_own_list(&mut self) -> Result<()> {
        if self.is_linked_computer() {
            return Ok(());
        }
        let Some(own) = self.own_list().cloned() else {
            return Ok(());
        };
        let contact = self.followed(&own).await?;
        self.take_newer_own(&own, &contact).await
    }

    /// A phone that stopped after its list was saved, before it heard that
    /// the list was stored: take it, or a later one it signed, as the
    /// directory's record shows. It publishes nothing, and an answer without
    /// the list changes nothing kept, so asking again can still succeed.
    pub(crate) async fn take_published_list(&mut self) -> Result<()> {
        let own = self.contacts.as_ref().and_then(|c| c.own.clone());
        let Some(own) = own.filter(|_| self.first_list_pending()) else {
            return Ok(());
        };
        let refused = Err(Error::Account(
            tacenta_accounts::AccountResponse::SignInRefused,
        ));
        let (contact, current) = match self.followed_and_current(&own).await {
            Err(Error::Directory(DirResponse::NotFound)) => return refused,
            other => other?,
        };
        if let Some(newest) = self.newer_own(&own, &contact) {
            self.forget_computer_unless_in(&own, &newest);
            self.find_computer_number(&newest).await;
            return self.keep_own_list(newest).await;
        }
        if current != own {
            return refused;
        }
        self.keep_own_list(own).await
    }

    /// Take `contact`'s list as this phone's own if it is newer than `own`,
    /// under the same account key, and names this phone; then find the
    /// number of a computer it names, if that is not known.
    async fn take_newer_own(&mut self, own: &SignedList, contact: &Contact) -> Result<()> {
        if let Some(newest) = self.newer_own(own, contact) {
            self.forget_computer_unless_in(own, &newest);
            self.find_computer_number(&newest).await;
            return self.keep_own_list(newest).await;
        }
        if self.find_computer_number(own).await {
            self.forget_records_sent();
            self.save_due = true;
            // The next poll sends the records there.
            self.mail.notify_one();
            return self.save_now().await;
        }
        Ok(())
    }

    /// `contact`'s list, if it is this phone's own and newer than `own`.
    pub(crate) fn newer_own(&self, own: &SignedList, contact: &Contact) -> Option<SignedList> {
        let newest = contact.held();
        let me = self.party.identity_ec();
        (newest.body.version > own.body.version
            && newest.body.account_key == own.body.account_key
            && newest
                .body
                .devices
                .iter()
                .any(|d| d.ident == me && d.role == Role::Phone))
        .then(|| newest.clone())
    }

    /// Before `newest` is kept in place of `own`: the number known is for
    /// `own`'s computer, and what was sent to it is not for another.
    pub(crate) fn forget_computer_unless_in(&mut self, own: &SignedList, newest: &SignedList) {
        if computer_in(newest) != computer_in(own)
            && let Some(c) = self.contacts.as_mut()
        {
            c.own_computer = None;
        }
        self.forget_records_sent();
    }

    /// Ask the directory for the number of the computer `list` names, if it
    /// is not known; whether it was found. The directory is not trusted for
    /// it: what is sent there goes only to the identity the list names. A
    /// wrong number keeps the friends from the computer, as a server that
    /// drops the messages would.
    async fn find_computer_number(&mut self, list: &SignedList) -> bool {
        let known = self
            .contacts
            .as_ref()
            .is_none_or(|c| c.own_computer.is_some());
        let Some(ident) = computer_in(list).filter(|_| !known) else {
            return false;
        };
        let party = &self.party;
        let answer = self
            .directory
            .fetch_devices(&self.me.user, &list.body.account, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await;
        let Ok(DirResponse::Devices { devices }) = answer else {
            return false;
        };
        let number = devices
            .into_iter()
            .find(|(d, identity)| *d != self.me.device && identity[..] == ident[1..])
            .map(|(d, _)| d);
        #[cfg(feature = "test-signer")]
        let number = number.filter(|_| !self.tamper.hide_computer_number);
        if let Some(c) = self.contacts.as_mut() {
            c.own_computer = number;
        }
        number.is_some()
    }

    /// The old phone, once the numbers matched on a `phone` link: open the
    /// new phone's proposal, check it against this phone's own list, sign
    /// the handover with `key` (one glance) and send the approval with the
    /// records. This phone then waits to see the move published.
    pub(crate) async fn approve_move(&mut self, key: &dyn crate::AccountSigner) -> Result<()> {
        let Some(pending) = self.phone_link.as_ref() else {
            return Err(Error::InvalidArgument("no link is running"));
        };
        let (Some(seal), Some(sealed)) = (pending.link.seal_key(), pending.sealed_in.clone())
        else {
            return Err(Error::InvalidArgument(
                "the new phone has not answered yet: wait for it",
            ));
        };
        let to = pending.computer.clone();
        let new_phone = pending.link.linked();
        let Some(held) = self.own_list().cloned() else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        let refused = || {
            Error::InvalidArgument(
                "the new phone's request does not match this account: nothing was moved",
            )
        };
        let proposal = crate::decrypt_under(&seal, PROPOSAL_AD, &sealed)
            .and_then(|plain| Proposal::decode(&plain))
            .ok_or_else(refused)?;
        let body = proposal.body.encode().ok_or_else(refused)?;
        let list = &proposal.list;
        let h = &proposal.body;
        let names = hands_over(h, &held.body, &list.body);
        // The card signed it: the person on the new phone has the words.
        let carded = tacenta_devicelist::verify(
            &held.body.recovery,
            Label::Handover,
            &body,
            &proposal.rec_sig,
        );
        if !names || !carded || !list.self_signed() || !moves_to(&held.body, &list.body, &new_phone)
        {
            self.phone_link = None;
            return Err(refused());
        }
        let acc_sig = ChipSigner(key)
            .sign(Label::Handover, &body)
            .map_err(sign_error)?;
        let contacts = self.contacts.as_ref();
        let approval = Approval {
            acc_sig,
            computer: contacts.and_then(|c| c.own_computer),
            records: contacts.and_then(|c| c.records(0)).unwrap_or_default(),
        };
        let sealed = crate::encrypt_under(&seal, APPROVAL_AD, &approval.encode());
        self.send_sealed(&to, sealed).await?;
        self.phone_link = None;
        self.moving_out = Some(list.body.account_key);
        Ok(())
    }

    async fn send_sealed(&mut self, to: &DeviceAddr, sealed: Vec<u8>) -> Result<()> {
        let link_id = match (&self.phone_link, &self.device_link) {
            (Some(p), _) => p.link.link_id(),
            (None, Some(d)) => d.link.link_id(),
            (None, None) => return Err(Error::InvalidArgument("no link is running")),
        };
        self.send_link(
            to,
            &tacenta_devicelist::LinkMessage::Sealed { link_id, sealed },
        )
        .await
    }

    /// On a phone: fetch this account's record and, if a handover or a
    /// recovery the held keys accept has moved the account to a list that
    /// does not name this phone, wipe it: it saves only the signed-out
    /// marker and sends nothing. "This phone isn't your account any more."
    /// Only the held keys decide; a list the server made up changes
    /// nothing. At most once a minute, except while this phone has just
    /// approved a move. Otherwise it takes up a newer list of its own.
    #[doc(hidden)]
    pub async fn check_moved(&mut self) -> Result<()> {
        if self.signed_out || self.is_linked_computer() {
            return Ok(());
        }
        let clk = self.contact_minutes();
        if self.moving_out.is_none()
            && self
                .moved_checked_at
                .is_some_and(|at| clk.saturating_sub(at) < crate::LISTED_CHECK_MINUTES)
        {
            return Ok(());
        }
        let Some(own) = self.own_list().cloned() else {
            return Ok(());
        };
        let followed = self.followed(&own).await;
        // Counted once it is over: a poll dropped meanwhile asks again.
        self.moved_checked_at = Some(clk);
        let contact = followed?;
        let me = self.party.identity_ec();
        if !moved_from(&contact, &own, &me) {
            return self.take_newer_own(&own, &contact).await;
        }
        self.moving_out = None;
        self.moved_away = true;
        self.signed_out = true;
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await
    }

    /// The new phone, bound by the words: the account's current list, as
    /// the directory holds it, fetched by the card's key (increment 14).
    /// The words make the card, not the account id: after a new card they
    /// no longer make the account id, so it is taken from here. Refused as
    /// "these are not your secret words" unless the list is for this
    /// server (`deployment`) and this user and names this card.
    #[doc(hidden)]
    pub async fn list_by_card(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        recovery: &RecoveryKey,
    ) -> Result<SignedList> {
        self.ensure_signed_in()?;
        let card = recovery.public();
        let party = &self.party;
        let found = self
            .directory
            .fetch_list(&self.me.user, &card, &self.me, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        let not_yours = Error::InvalidArgument("these are not your secret words");
        let record = match found {
            DirResponse::List { record } => record,
            DirResponse::NotFound => return Err(not_yours),
            other => return Err(Error::Directory(other)),
        };
        let held = Published::decode(&record)
            .map_err(|_| Error::Protocol("the account's list does not read"))?
            .current()
            .clone();
        if !is_cards_list(&held.body, &deployment, &self.me.user, &card) {
            return Err(not_yours);
        }
        Ok(held)
    }

    /// The new phone, bound by the words with the old phone lost
    /// (increment 13): sign a first list naming only this phone with `key`
    /// (one glance), have the card (`recovery`) sign the `Recover` naming
    /// the account key the directory holds, and publish both. This phone is
    /// then the account, with nobody checked: friends hold until a person
    /// checks again. Refused if this device already has a list, and if the
    /// directory's list does not name this card. Done once: called again
    /// after the answer was lost, it takes the list it published.
    #[doc(hidden)]
    pub async fn recover_here(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        recovery: &RecoveryKey,
        key: &dyn crate::AccountSigner,
    ) -> Result<()> {
        self.ensure_signed_in()?;
        if self.own_list().is_some() {
            return Err(Error::InvalidArgument(
                "this phone is already the account's phone",
            ));
        }
        let held = self.list_by_card(deployment, recovery).await?;
        let account = held.body.account;
        let me = self.party.identity_ec();
        let mine = ChipSigner(key).public();
        // Published already, the answer lost: the directory holds this
        // phone's own list, signed by this key.
        let published = is_own_publication(&held, &mine, &me);
        let list = if published {
            held
        } else {
            self.publish_recovery(&held.body, account, recovery, key, me)
                .await?
        };
        self.require_checked_contacts();
        if let Some(c) = self.contacts.as_mut() {
            c.own = Some(list);
            c.own_stored = true;
            c.own_handover = None;
            c.own_computer = None;
        }
        self.forget_records_sent();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await
    }

    /// Sign the recovered list and the `Recover`, and publish them.
    async fn publish_recovery(
        &mut self,
        held: &ListBody,
        account: [u8; tacenta_devicelist::ACCOUNT_LEN],
        recovery: &RecoveryKey,
        key: &dyn crate::AccountSigner,
        me: [u8; 33],
    ) -> Result<SignedList> {
        let body = ListBody {
            deployment: held.deployment,
            account,
            user: held.user.clone(),
            version: 1,
            issued: self.list_date(),
            account_key: ChipSigner(key).public(),
            recovery: held.recovery,
            devices: vec![tacenta_devicelist::Device {
                ident: me,
                role: Role::Phone,
            }],
        };
        if body.account_key == held.account_key {
            return Err(Error::InvalidArgument(
                "this phone's key is already the account's key",
            ));
        }
        let encoded = body
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        let sig = ChipSigner(key)
            .sign(Label::List, &encoded)
            .map_err(sign_error)?;
        let list = SignedList { body, sig };
        if !list.self_signed() || !list.body.shaped() {
            return Err(Error::Crypto(
                "the account key did not sign the list as its key says".into(),
            ));
        }
        let rb = RecoverBody {
            deployment: held.deployment,
            account,
            user: held.user.clone(),
            old_key: held.account_key,
            new_list: list
                .body
                .digest()
                .ok_or(Error::InvalidArgument("the list does not encode"))?,
        };
        let encoded_recover = rb
            .encode()
            .ok_or(Error::InvalidArgument("the recovery does not encode"))?;
        let rec_sig = recovery
            .sign(Label::Recover, &encoded_recover)
            .map_err(sign_error)?;
        #[cfg(feature = "test-signer")]
        let rec_sig = match &self.tamper.move_card {
            Some(scalar) => tacenta_devicelist::SoftwareAccountKey::from_scalar(scalar)
                .ok_or(Error::InvalidArgument("not a key"))?
                .sign(Label::Recover, &encoded_recover)
                .map_err(sign_error)?,
            None => rec_sig,
        };
        // Saved with the rules on before it is published: an app stopped
        // after publishing signs in with this, as the account's phone. Not
        // stored yet, so a second try here starts as the first did.
        self.require_checked_contacts();
        if let Some(c) = self.contacts.as_mut() {
            c.own = Some(list.clone());
            c.own_stored = false;
            c.own_handover = None;
            c.own_computer = None;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await?;
        let publish = Publish::Recover(
            list.clone(),
            Recover {
                body: rb,
                sig: rec_sig,
            },
        )
        .encode()
        .ok_or(Error::InvalidArgument("the recovery does not encode"))?;
        let party = &self.party;
        let outcome = self
            .directory
            .publish_list(&self.me, publish, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        #[cfg(feature = "test-signer")]
        self.lose_answer()?;
        if outcome != DirResponse::ListStored && !self.holds_published(&list).await? {
            return Err(Error::Directory(outcome));
        }
        Ok(list)
    }

    /// Whether this phone's account moved to another phone, and this one
    /// wiped itself.
    #[doc(hidden)]
    pub fn moved_away(&self) -> bool {
        self.moved_away
    }

    /// On a computer: follow a handover of its own account, from the new
    /// phone's message or the directory's record, if the held keys accept
    /// it and the new list still names this computer. `true` if taken.
    pub(crate) fn follow_handover(&mut self, list: SignedList, h: &Handover) -> bool {
        let clk = self.contact_minutes();
        let Some(own) = self.own_list().cloned() else {
            return false;
        };
        let me = self.party.identity_ec();
        let Ok(mut contact) = Contact::of_check(own, clk) else {
            return false;
        };
        let still_here = list
            .body
            .devices
            .iter()
            .any(|d| d.ident == me && d.role == Role::Computer);
        if !still_here || contact.accept_handover(list.clone(), h, clk).is_err() {
            return false;
        }
        if let Some(c) = self.contacts.as_mut() {
            c.own = Some(list);
            c.own_handover = Some(h.clone());
            // The new phone numbers its records afresh, or not at all if its
            // SDK is an earlier one. From the old phone none are taken now.
            c.own_computer = None;
        }
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        true
    }
}

#[cfg(all(test, feature = "test-signer"))]
mod tests {
    use super::*;
    use tacenta_devicelist::{Device, SoftwareAccountKey};

    const PHONE: [u8; 33] = ident(1);
    const COMPUTER: [u8; 33] = ident(2);
    const NEW: [u8; 33] = ident(3);

    const fn ident(n: u8) -> [u8; 33] {
        let mut i = [n; 33];
        i[0] = 0x05;
        i
    }

    fn key(n: u8) -> SoftwareAccountKey {
        SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
    }

    fn device(ident: [u8; 33], role: Role) -> Device {
        Device { ident, role }
    }

    /// Alice's list under the account key `n`, from the phone `phone`.
    fn body(version: u64, n: u8, phone: [u8; 33]) -> ListBody {
        ListBody {
            deployment: [1; tacenta_devicelist::DEPLOYMENT_LEN],
            account: [2; tacenta_devicelist::ACCOUNT_LEN],
            user: "acme/alice".into(),
            version,
            issued: 100,
            account_key: key(n).public(),
            recovery: key(20).public(),
            devices: vec![device(phone, Role::Phone), device(COMPUTER, Role::Computer)],
        }
    }

    fn signed(body: ListBody, n: u8) -> SignedList {
        let sig = key(n).sign(Label::List, &body.encode().unwrap()).unwrap();
        SignedList { body, sig }
    }

    /// Each change to a good list, alone, and why it is not good any more.
    type Changes = Vec<(&'static str, fn(&mut ListBody))>;

    /// What the old phone signs away is exactly itself: any other difference
    /// in the list the new phone proposes is refused.
    #[test]
    fn a_move_changes_the_phone_and_its_key_and_nothing_else() {
        let held = body(3, 10, PHONE);
        assert!(moves_to(&held, &body(4, 11, NEW), &NEW));
        let changes: Changes = vec![
            ("another server", |b| b.deployment[0] ^= 1),
            ("another account", |b| b.account[0] ^= 1),
            ("another user", |b| b.user = "acme/alicf".into()),
            ("the same version", |b| b.version = 3),
            ("two versions on", |b| b.version = 5),
            ("the same key", |b| b.account_key = key(10).public()),
            ("another card", |b| b.recovery = key(21).public()),
            ("another phone", |b| b.devices[0].ident = PHONE),
            ("no phone", |b| {
                b.devices.remove(0);
            }),
            ("two phones", |b| b.devices.push(device(PHONE, Role::Phone))),
            ("no computer", |b| {
                b.devices.pop();
            }),
            ("another computer", |b| b.devices[1].ident = ident(9)),
        ];
        for (why, change) in changes {
            let mut b = body(4, 11, NEW);
            change(&mut b);
            assert!(!moves_to(&held, &b, &NEW), "{why}");
        }
    }

    /// The old phone signs only a handover from its own list to the list shown
    /// with it.
    #[test]
    fn a_handover_names_both_lists_exactly() {
        let (held, list) = (body(3, 10, PHONE), body(4, 11, NEW));
        let good = HandoverBody {
            deployment: held.deployment,
            account: held.account,
            user: held.user.clone(),
            old_key: held.account_key,
            new_key: list.account_key,
            new_list: list.digest().unwrap(),
        };
        assert!(hands_over(&good, &held, &list));
        type Change = fn(&mut HandoverBody);
        let changes: [(&str, Change); 6] = [
            ("another server", |h| h.deployment[0] ^= 1),
            ("another account", |h| h.account[0] ^= 1),
            ("another user", |h| h.user = "acme/bob".into()),
            ("another old key", |h| h.old_key = key(12).public()),
            ("another new key", |h| h.new_key = key(12).public()),
            ("another list", |h| h.new_list[0] ^= 1),
        ];
        for (why, change) in changes {
            let mut h = good.clone();
            change(&mut h);
            assert!(!hands_over(&h, &held, &list), "{why}");
        }
    }

    /// The directory can answer the words' question with any list it holds;
    /// only this account's own, by all three, is taken.
    #[test]
    fn the_words_take_only_their_own_accounts_list() {
        let (server, card) = ([1; tacenta_devicelist::DEPLOYMENT_LEN], key(20).public());
        let good = body(3, 10, PHONE);
        assert!(is_cards_list(&good, &server, "acme/alice", &card));
        let changes: Changes = vec![
            ("another server", |b| b.deployment[0] ^= 1),
            ("another user", |b| b.user = "acme/bob".into()),
            ("another card", |b| b.recovery = key(21).public()),
        ];
        for (why, change) in changes {
            let mut b = good.clone();
            change(&mut b);
            assert!(!is_cards_list(&b, &server, "acme/alice", &card), "{why}");
        }
    }

    /// Only a list this phone signed, naming it as the phone, is taken for a
    /// publication whose answer was lost.
    #[test]
    fn only_this_phones_own_list_counts_as_published() {
        let mine = key(11).public();
        assert!(is_own_publication(
            &signed(body(4, 11, NEW), 11),
            &mine,
            &NEW
        ));
        let mut as_computer = body(4, 11, PHONE);
        as_computer.devices[1].ident = NEW;
        for (why, list) in [
            ("another key's", signed(body(4, 10, NEW), 10)),
            ("signed by another key", signed(body(4, 11, NEW), 10)),
            ("another phone's", signed(body(4, 11, PHONE), 11)),
            ("this one as a computer", signed(as_computer, 11)),
        ] {
            assert!(!is_own_publication(&list, &mine, &NEW), "{why}");
        }
    }
}
