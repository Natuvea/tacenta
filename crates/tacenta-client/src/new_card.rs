//! A new secret words card (decision 0162, increment 14).
//!
//! On the phone, in Settings: the person types the old words, writes down
//! the new ones and types them back. The phone then signs the next list,
//! with the new card's key in it, by the account key (one face or finger),
//! and the old card signs that list under `rotate`. The server stores it
//! only with the old card's signature, and every friend and the computer
//! take it only then, by the card they hold. So someone with the phone
//! open but not the card cannot take the card's power away, and someone
//! with the card but not the phone cannot make a new one either (R2, R8).
//!
//! A new card makes a new seed, so the words no longer make the account id
//! (increment 12 made the first card's id from its seed): a new phone binds
//! by the card's key alone and learns the account id from its own list
//! ([`Engine::list_by_card`]).

use rand::TryRngCore as _;

use tacenta_core::crypto::CryptoProvider;
use tacenta_devicelist::{Label, Publish, RecoveryKey, RecoveryWords, SignedList, Signer as _};
use tacenta_directory::DirResponse;

use crate::{ChipSigner, Engine, Error, Result};

impl<P: CryptoProvider> Engine<P> {
    /// The phone: whether `old` is the card its list names. Checked as the
    /// old words are typed, before new ones are shown.
    #[doc(hidden)]
    pub async fn holds_card(&mut self, old: &RecoveryKey) -> bool {
        // A new card whose answer was lost is the account's already: these
        // words are then the old ones, and a third card must not be shown.
        let _ = self.catch_up_own_list().await;
        self.own_list()
            .is_some_and(|l| l.body.recovery == old.public())
    }

    /// The phone: make `fresh` the account's card, with the old card `old`
    /// and the account key `key` (one face or finger). Refused on a
    /// computer (`NeedsPhone`), before the first list is stored, with
    /// another account key, with words that are not the card the list
    /// names ("these are not your secret words"), and with the same card
    /// again. Called again after the answer was lost, it takes the list the
    /// directory holds if that list moved to `fresh` under this phone's key.
    #[doc(hidden)]
    pub async fn new_card(
        &mut self,
        old: &RecoveryKey,
        fresh: &RecoveryWords,
        key: &dyn crate::AccountSigner,
    ) -> Result<()> {
        self.ensure_signed_in()?;
        if self.is_linked_computer() {
            return Err(Error::NeedsPhone);
        }
        self.refuse_before_backup()?;
        self.check_first_list_key(key)?;
        // An earlier try may have changed the card and lost the answer. The
        // old words are then no longer the account's, and this is done.
        let _ = self.catch_up_own_list().await;
        let Some(held) = self.own_list().cloned() else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        let card = fresh.recovery_key().public();
        if card == old.public() {
            return Err(Error::InvalidArgument("this is the card you have"));
        }
        if held.body.recovery == card {
            return self.save_now().await;
        }
        if held.body.recovery != old.public() {
            return Err(Error::InvalidArgument("these are not your secret words"));
        }
        let mut body = held.body.clone();
        body.version = body
            .version
            .checked_add(1)
            .ok_or(Error::InvalidArgument("the list's version is at its end"))?;
        body.issued = self.list_date().max(held.body.issued);
        body.recovery = card;
        let encoded = body
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        let sig = ChipSigner(key)
            .sign(Label::List, &encoded)
            .map_err(crate::moving::sign_error)?;
        let list = SignedList { body, sig };
        if !list.self_signed() {
            return Err(Error::Crypto(
                "the account key did not sign the list as its key says".into(),
            ));
        }
        let rotate = old
            .sign(Label::Rotate, &encoded)
            .map_err(crate::moving::sign_error)?;
        #[cfg(feature = "test-signer")]
        let rotate = match &self.tamper.move_card {
            Some(scalar) => tacenta_devicelist::SoftwareAccountKey::from_scalar(scalar)
                .ok_or(Error::InvalidArgument("not a key"))?
                .sign(Label::Rotate, &encoded)
                .map_err(crate::moving::sign_error)?,
            None => rotate,
        };
        let publish = Publish::Rotate(list.clone(), rotate)
            .encode()
            .ok_or(Error::InvalidArgument("the list does not encode"))?;
        let party = &self.party;
        let outcome = self
            .directory
            .publish_list(&self.me, publish, |ch| {
                party.sign_challenge(ch, &mut rand::rngs::OsRng.unwrap_err())
            })
            .await?;
        #[cfg(feature = "test-signer")]
        self.lose_answer()?;
        if outcome != DirResponse::ListStored {
            return Err(Error::Directory(outcome));
        }
        self.keep_own_list(list).await
    }
}
