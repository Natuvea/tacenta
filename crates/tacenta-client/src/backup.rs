//! The secret words backup after sign-up (decision 0162, increment 14b).
//!
//! Sign-up shows no words. The phone makes the card as before and puts its
//! public key in the first list, so the server and every friend see a card
//! from the start; the card's seed stays in this phone's saved state,
//! which is encrypted under the secure store's key, until the person backs
//! it up. From the first checked friend the app asks them to ("Back up
//! your account"). Backing up shows the 13 words after one face or finger,
//! has them typed back, and then the phone forgets the seed. Until then a
//! computer is not added, the account does not move to a new phone and no
//! new card is made: each needs the words written down.

use crate::contact_rules::KeptCard;
use crate::{AccountSigner, ChipSigner, Engine, Error, Result};
use tacenta_core::crypto::CryptoProvider;
use tacenta_devicelist::{Label, RecoveryWords, Signer as _};

/// Where the backup of this phone's secret words stands
/// ([`Devices::profile`](crate::Devices::profile)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum BackupState {
    /// Backed up, or nothing to back up (a computer, or no list yet).
    BackedUp,
    /// The words are still only on this phone: offer "Back up now".
    Ready,
    /// As `Ready`, and the account now has a checked friend to lose: show
    /// "Back up your account" until it is done.
    Due,
}

/// Why something waits for the backup.
pub(crate) const BACK_UP_FIRST: &str = "back up your secret words first";

impl<P: CryptoProvider> Engine<P> {
    /// Make the card, sign this phone's first list with `key`, keep the
    /// card's seed and publish (sign-up without words). If this phone has
    /// a list already, only checks `key` and finishes publishing it.
    #[doc(hidden)]
    pub async fn sign_up_first_list(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        key: &dyn AccountSigner,
    ) -> Result<()> {
        self.begin_sign_up_by(deployment, key)?;
        self.finish_first_list().await
    }

    /// The first half of [`sign_up_first_list`](Self::sign_up_first_list):
    /// make the card and sign the list, held with the seed, not yet saved
    /// or published; or, if this phone has a list, only check `key`. A head
    /// that keeps state some other way saves before
    /// [`finish_first_list`](Self::finish_first_list).
    #[doc(hidden)]
    pub fn begin_sign_up_by(
        &mut self,
        deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
        key: &dyn AccountSigner,
    ) -> Result<()> {
        if self.first_list_key().is_some() {
            return self.check_first_list_key(key);
        }
        use rand::TryRngCore as _;
        let mut seed = zeroize::Zeroizing::new([0u8; tacenta_devicelist::SEED_LEN]);
        rand::rngs::OsRng
            .try_fill_bytes(&mut seed[..])
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let words = RecoveryWords::new_account(*seed);
        self.begin_first_list_by(deployment, words.account(), &words, key)?;
        if let Some(contacts) = self.contacts.as_mut() {
            contacts.kept_card = Some(KeptCard(seed));
        }
        Ok(())
    }

    /// Where the backup stands.
    #[doc(hidden)]
    pub fn backup_state(&self) -> BackupState {
        match self.contacts.as_ref() {
            Some(c) if c.kept_card.is_some() && c.users().next().is_some() => BackupState::Due,
            Some(c) if c.kept_card.is_some() => BackupState::Ready,
            _ => BackupState::BackedUp,
        }
    }

    /// Refused while the words are only on this phone.
    pub(crate) fn refuse_before_backup(&self) -> Result<()> {
        if self.backup_state() == BackupState::BackedUp {
            Ok(())
        } else {
            Err(Error::InvalidArgument(BACK_UP_FIRST))
        }
    }

    /// The kept words, once `key`, the account key the stored list names,
    /// has signed a fresh challenge (one face or finger). Refused if they
    /// are backed up already, on a computer, and before the list is stored.
    #[doc(hidden)]
    pub fn kept_words(&self, key: &dyn AccountSigner) -> Result<RecoveryWords> {
        use rand::TryRngCore as _;
        self.refuse_on_computer()?;
        let list = self
            .own_list()
            .ok_or(Error::InvalidArgument("this phone has no list yet"))?;
        let seed = self
            .contacts
            .as_ref()
            .and_then(|c| c.kept_card.as_ref())
            .ok_or(Error::InvalidArgument(
                "the secret words are backed up already",
            ))?;
        self.check_first_list_key(key)?;
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let sig = ChipSigner(key)
            .sign(Label::ShowWords, &challenge)
            .map_err(crate::moving::sign_error)?;
        if !tacenta_devicelist::verify(&list.body.account_key, Label::ShowWords, &challenge, &sig) {
            return Err(Error::Crypto(
                "the account key did not sign as its key says".into(),
            ));
        }
        let words = RecoveryWords::new_account(*seed.0);
        if words.recovery_key().public() != list.body.recovery {
            return Err(Error::Crypto(
                "the kept words are not this account's card".into(),
            ));
        }
        Ok(words)
    }

    /// Forget the kept seed once the person typed the words back, and save.
    #[doc(hidden)]
    pub async fn forget_kept_words(&mut self) -> Result<()> {
        if let Some(contacts) = self.contacts.as_mut()
            && contacts.kept_card.take().is_some()
        {
            self.state_generation = self.state_generation.saturating_add(1);
            self.save_due = true;
        }
        self.save_now().await
    }
}
