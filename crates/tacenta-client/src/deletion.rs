//! Deleting the account from its phone, and asking the server about it
//! (decision 0177).
//!
//! The phone keeps a note, in its saved state, that its person asked: from
//! just before the deletion is sent until an answer says what became of it.
//! The server's word that the account is deleted wipes this device only with
//! that note, or a server could wipe anyone. Without it the word is passed on
//! to the app, and nothing here changes.

use std::net::SocketAddr;

use rand::TryRngCore as _;
use tacenta_core::crypto::CryptoProvider;
use tacenta_devicelist::{Label, RecoveryKey, Signer, delete_message};
use tacenta_relay::DeviceAddr;
use tacenta_transport::{DeletionProof, DeletionState, ProvisionConnection, ProvisionOutcome};

use crate::dial::Dialer;
use crate::password::within_limit;
use crate::{AccountSigner, ChipSigner, Engine, Error, ErrorKind, Result};

/// This device's identity key, and where to prove it: enough to ask the
/// server about its account, and nothing that a state would be saved for.
pub(crate) struct Asking<P> {
    pub(crate) me: DeviceAddr,
    pub(crate) party: P,
    pub(crate) provisioning: SocketAddr,
    pub(crate) dialer: Dialer,
}

impl<P: CryptoProvider> Asking<P> {
    /// A connection, and the identity key's signature over its challenge.
    async fn connect(&self) -> Result<(ProvisionConnection, Vec<u8>)> {
        let conn = self.dialer.provisioning(self.provisioning).await?;
        let possession = self
            .party
            .sign_challenge(conn.challenge(), &mut rand::rngs::OsRng.unwrap_err());
        Ok((conn, possession))
    }

    /// A person opened the app. Whether they must be told that a web request
    /// was stopped.
    pub(crate) async fn opened(&self) -> Result<bool> {
        let (mut conn, sig) = self.connect().await?;
        let (DeviceAddr { user, device }, key) = (&self.me, self.party.identity_key());
        match within_limit(conn.opened(user, *device, key, sig)).await? {
            ProvisionOutcome::AccountNotice { stopped } => Ok(stopped),
            other => Err(Error::Provision(other)),
        }
    }

    /// They were told.
    pub(crate) async fn notice_shown(&self) -> Result<()> {
        let (mut conn, sig) = self.connect().await?;
        let (DeviceAddr { user, device }, key) = (&self.me, self.party.identity_key());
        match within_limit(conn.notice_shown(user, *device, key, sig)).await? {
            ProvisionOutcome::NoticeShown => Ok(()),
            other => Err(Error::Provision(other)),
        }
    }

    /// How a web request stands.
    pub(crate) async fn state(&self) -> Result<DeletionState> {
        let (mut conn, sig) = self.connect().await?;
        let (DeviceAddr { user, device }, key) = (&self.me, self.party.identity_key());
        match within_limit(conn.deletion_state(user, *device, key, sig)).await? {
            ProvisionOutcome::DeletionState(state) => Ok(state),
            other => Err(Error::Provision(other)),
        }
    }

    /// Whether the account is deleted. The server says so only to a device
    /// that was one of its own.
    async fn is_deleted(&self) -> Result<bool> {
        let (mut conn, sig) = self.connect().await?;
        let (DeviceAddr { user, device }, key) = (&self.me, self.party.identity_key());
        match within_limit(conn.is_deleted(user, *device, key, sig)).await? {
            ProvisionOutcome::Deleted => Ok(true),
            ProvisionOutcome::BadSession => Ok(false),
            other => Err(Error::Provision(other)),
        }
    }

    /// [`is_deleted`](Self::is_deleted), where a server too old for the
    /// question, which closes the connection, has deleted nothing.
    async fn says_deleted(&self) -> Result<bool> {
        match self.is_deleted().await {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            said => said,
        }
    }

    /// Why the server refused this device with `refused`:
    /// [`Error::AccountDeleted`] if it says so now, else `refused`. With
    /// `deleting`, this phone's note, a question that got no answer is the
    /// error, so that nobody takes the refusal for "not deleted"; not so from
    /// a server too old for the question, which closes the connection.
    pub(crate) async fn why_refused(&self, refused: Error, deleting: bool) -> Error {
        if !matches!(
            refused.kind(),
            ErrorKind::SignInRefused | ErrorKind::IdentityMismatch
        ) {
            return refused;
        }
        match self.says_deleted().await {
            Ok(true) => Error::AccountDeleted,
            Err(unasked) if deleting => unasked,
            _ => refused,
        }
    }
}

/// What proves, beside the phone itself, that its person wants the account
/// deleted.
pub(crate) enum Proof<'a> {
    AccountKey(&'a dyn AccountSigner),
    /// The card the 13 words make.
    Card(&'a RecoveryKey),
    Password(&'a str),
}

impl<P: CryptoProvider> Engine<P> {
    /// To ask about this account; `None` for a client that has none.
    pub(crate) fn asking(&self) -> Option<Asking<P>> {
        let device = u8::try_from(self.me.device).ok()?;
        let identity = zeroize::Zeroizing::new(self.party.export_identity());
        Some(Asking {
            me: self.me.clone(),
            party: P::from_identity(&self.me.user, device, &identity).ok()?,
            provisioning: self.endpoints.provisioning?,
            dialer: self.endpoints.dialer.clone(),
        })
    }

    /// [`asking`](Self::asking), for what only the phone asks.
    pub(crate) fn asking_as_phone(&self) -> Result<Asking<P>> {
        self.refuse_on_computer()?;
        self.asking().ok_or(Error::InvalidArgument(
            "this client is not signed in to an account",
        ))
    }

    /// On the phone: delete the account, for good
    /// ([`Devices::delete_account`](crate::Devices::delete_account)).
    pub(crate) async fn delete_account(&mut self, proof: Proof<'_>) -> Result<()> {
        self.ensure_signed_in()?;
        let asking = self.asking_as_phone()?;
        match &proof {
            Proof::AccountKey(key) => self.check_first_list_key(*key)?,
            Proof::Card(card) => {
                self.refuse_before_backup()?;
                if !self.holds_card(card).await {
                    return Err(Error::InvalidArgument("these are not your secret words"));
                }
            }
            Proof::Password(_) => {}
        }
        let Some(list) = self.own_list().cloned() else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        let body = &list.body;
        let (mut conn, possession) = asking.connect().await?;
        let message = delete_message(
            &body.deployment,
            &body.account,
            &body.user,
            conn.challenge(),
        )
        .ok_or(Error::InvalidArgument("the user or challenge is too long"))?;
        let signed = |by: &dyn Signer| {
            by.sign(Label::Delete, &message)
                .map_err(crate::moving::sign_error)
        };
        let proof = match proof {
            Proof::AccountKey(key) => {
                let sig = signed(&ChipSigner(key))?;
                if !tacenta_devicelist::verify(&body.account_key, Label::Delete, &message, &sig) {
                    return Err(Error::Crypto(
                        "the account key did not sign as its key says".into(),
                    ));
                }
                DeletionProof::AccountKey(sig.to_vec())
            }
            Proof::Card(card) => DeletionProof::Recovery(signed(card)?.to_vec()),
            Proof::Password(password) => DeletionProof::Password(password.to_owned()),
        };
        // All that can fail before anything is sent is done: from here on the
        // account may be deleted, and this phone must know that it asked.
        let earlier = self.is_deleting();
        if let Err(unsaved) = self.note_deleting(true).await {
            self.set_deleting(earlier);
            return Err(unsaved);
        }
        let outcome = within_limit(conn.delete_account(
            &body.user,
            self.me.device,
            asking.party.identity_key(),
            possession,
            proof,
        ))
        .await;
        let refused = match outcome? {
            ProvisionOutcome::Deleted => return self.wipe_deleted().await,
            // Deleted already, by an earlier try whose answer was lost say:
            // the server then refuses in the same words.
            refused @ ProvisionOutcome::BadSession => match asking.is_deleted().await {
                Ok(true) => return self.wipe_deleted().await,
                Err(unasked) if earlier => return Err(unasked),
                _ => refused,
            },
            refused @ ProvisionOutcome::RateLimited => refused,
            // Not an answer to rely on: the account may be gone.
            other => return Err(Error::Provision(other)),
        };
        // Not saved here (a full phone), a later save brings it.
        let _ = self.note_deleting(false).await;
        // An old phone, whose account moved, is told that instead.
        self.refuse_if_signed_out().await?;
        Err(Error::Provision(refused))
    }

    fn is_deleting(&self) -> bool {
        self.contacts.as_ref().is_some_and(|c| c.deleting)
    }

    fn set_deleting(&mut self, on: bool) {
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.deleting = on;
        }
    }

    /// Note that this phone's person asked to delete the account, or that it
    /// was not deleted, and save that.
    async fn note_deleting(&mut self, on: bool) -> Result<()> {
        self.set_deleting(on);
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await
    }

    /// The server refused this device's connection with `refused`: that, or
    /// why. If the account is deleted and this phone asked for it, it is wiped
    /// first.
    pub(crate) async fn why_refused(&mut self, refused: Error) -> Error {
        let Some(asking) = self.asking() else {
            return refused;
        };
        match asking.why_refused(refused, self.is_deleting()).await {
            Error::AccountDeleted => self.told_deleted().await,
            other => other,
        }
    }

    /// Refuse with [`Error::AccountDeleted`] if the server says this account
    /// is deleted, wiping first as [`told_deleted`](Self::told_deleted) does.
    /// If it could not say, that is the error.
    pub(crate) async fn refuse_if_deleted(&mut self) -> Result<()> {
        let Some(asking) = self.asking() else {
            return Ok(());
        };
        match asking.says_deleted().await? {
            true => Err(self.told_deleted().await),
            false => Ok(()),
        }
    }

    /// The account is deleted, says the server. Wipes this phone only if its
    /// person asked for it.
    pub(crate) async fn told_deleted(&mut self) -> Error {
        if self.is_deleting()
            && let Err(unsaved) = self.wipe_deleted().await
        {
            return unsaved;
        }
        Error::AccountDeleted
    }

    /// The account this phone asked to delete is deleted: from now on it
    /// saves only the signed-out marker and sends nothing, as after a move. If
    /// that cannot be saved, it is not wiped yet, and asks and tries again.
    async fn wipe_deleted(&mut self) -> Result<()> {
        self.signed_out = true;
        self.delivery = Default::default();
        self.undelivered.clear();
        self.unconfirmed.clear();
        self.state_generation = self.state_generation.saturating_add(1);
        self.save_due = true;
        self.save_now().await?;
        self.wiped = true;
        Ok(())
    }

    /// The error for a phone that knows its account is deleted, as its person
    /// asked, after trying again to save the wipe if that failed before.
    pub(crate) async fn wipe_again(&mut self) -> Option<Error> {
        if self.signed_out && self.is_deleting() {
            return Some(self.told_deleted().await);
        }
        None
    }

    /// Whether the account was deleted, as this phone's person asked, and
    /// this phone is wiped.
    pub(crate) fn is_wiped(&self) -> bool {
        self.wiped
    }
}
