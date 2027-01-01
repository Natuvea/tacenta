//! Setting the password from the phone (decision 0162, increment 15).
//!
//! The password guards a computer's sign-in and nothing else. For an
//! account with a device list only its phone sets it, with the account
//! key's signature: given the current password to change it, or with the
//! 13 words (the recovery key's signature too) when it is forgotten. The
//! server checks both keys against the list it holds and ends every
//! session. A password alone, the phone alone or the words alone set
//! nothing; a server made to set one anyway changes nothing a contact
//! checks, since devices are added only by the phone's signed list.
//!
//! An added computer works with its own key, not with the password, so a new
//! password alone would leave it signed in. Where there is one, the same
//! request takes it off the list: the account key signs the new list, once,
//! and the phone's identity key signs the password.

use crate::{AccountSigner, ChipSigner, Engine, Error, Result};
use rand::TryRngCore as _;
use std::net::SocketAddr;
use tacenta_core::crypto::CryptoProvider;
use tacenta_devicelist::{Label, ListBody, RecoveryKey, Role, Signer as _, password_message};
use tacenta_transport::ProvisionOutcome;

/// How long the server may take to answer a request to the accounts or the
/// provisioning service, once connected: signing in again, setting the
/// password or deleting the account holds up every other call. Checking or
/// making a password hash takes the server well under a second.
const ANSWER_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

/// `answer`, or `TimedOut` past [`ANSWER_LIMIT`]. An answer that is there is
/// taken however late it is: an app that was suspended after it asked finds
/// both, and the account may have been made.
pub(crate) async fn within_limit<T>(
    answer: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    tokio::select! {
        biased;
        answer = answer => answer,
        () = crate::sleep(ANSWER_LIMIT) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

/// Where the phone asks: the provisioning service, and its tenant and user.
pub(crate) struct PasswordAt<'a> {
    pub provisioning: SocketAddr,
    pub api_key: &'a str,
    pub username: &'a str,
}

/// How the phone vouches for the new password: the current one, or the
/// card the 13 words make.
enum Vouch<'a> {
    Current(&'a str),
    Words(&'a RecoveryKey),
}

impl<P: CryptoProvider> Engine<P> {
    /// On the phone: change the password `username` signs in with on a
    /// computer, given the `current` one, signed by the account key `key`
    /// ([`Devices::change_password`](crate::Devices::change_password)).
    #[doc(hidden)]
    pub async fn change_password_by_phone(
        &mut self,
        handle: &crate::TenantHandle,
        username: &str,
        key: &dyn AccountSigner,
        current: &str,
        new: &str,
    ) -> Result<bool> {
        self.set_password(
            handle.password_at(username),
            key,
            Vouch::Current(current),
            new,
        )
        .await
    }

    /// On the phone: set a forgotten password with the card the 13 words
    /// make and the account key `key`
    /// ([`Devices::change_password`](crate::Devices::change_password)).
    #[doc(hidden)]
    pub async fn reset_password_by_phone(
        &mut self,
        handle: &crate::TenantHandle,
        username: &str,
        key: &dyn AccountSigner,
        card: &RecoveryKey,
        new: &str,
    ) -> Result<bool> {
        self.set_password(handle.password_at(username), key, Vouch::Words(card), new)
            .await
    }

    /// Set this account's password to `new` from its phone, signed by
    /// `key`, the account key, and sign its computer out if it has one. With
    /// [`Vouch::Words`] only once the words are backed up, and only with the
    /// words of the card the list names. Whether there was a computer.
    async fn set_password(
        &mut self,
        at: PasswordAt<'_>,
        key: &dyn AccountSigner,
        vouch: Vouch<'_>,
        new: &str,
    ) -> Result<bool> {
        self.ensure_signed_in()?;
        self.refuse_on_computer()?;
        // A computer added or taken off as an answer was lost: the list to
        // follow is the one the directory holds. Without knowing it, this
        // could leave a computer signed in and not say so.
        let listed = self.catch_up_freshly().await?;
        let Some(list) = self.own_list().cloned() else {
            return Err(Error::InvalidArgument("there is no stored list to follow"));
        };
        self.check_first_list_key(key)?;
        let (current, card) = match vouch {
            Vouch::Current(current) => (Some(current), None),
            Vouch::Words(card) => {
                self.refuse_before_backup()?;
                if card.public() != list.body.recovery {
                    return Err(Error::InvalidArgument("these are not your secret words"));
                }
                (None, Some(card))
            }
        };
        let mut conn = self.endpoints.dialer.provisioning(at.provisioning).await?;
        let challenge = conn.challenge().to_vec();
        let body = &list.body;
        let message =
            password_message(&body.deployment, &body.account, &body.user, &challenge, new)
                .ok_or(Error::InvalidArgument("the user or challenge is too long"))?;
        // The directory's list may be older than this phone's (a server
        // restored from a copy) and still name a computer taken off since.
        let has_computer = listed || names_computer(body);
        let (sig, next) = if has_computer {
            let next = Self::sign_list(key, self.without_computer(body)?)?;
            let sig = self
                .party
                .sign_password_statement(&message, &mut rand::rngs::OsRng.unwrap_err());
            (sig, Some(next))
        } else {
            let sig = ChipSigner(key)
                .sign(Label::Password, &message)
                .map_err(crate::moving::sign_error)?;
            if !tacenta_devicelist::verify(&body.account_key, Label::Password, &message, &sig) {
                return Err(Error::Crypto(
                    "the account key did not sign as its key says".into(),
                ));
            }
            (sig.to_vec(), None)
        };
        let card_sig = match card {
            Some(card) => Some(
                card.sign(Label::Password, &message)
                    .map_err(crate::moving::sign_error)?
                    .to_vec(),
            ),
            None => None,
        };
        let possession = self
            .party
            .sign_challenge(&challenge, &mut rand::rngs::OsRng.unwrap_err());
        let outcome = within_limit(conn.set_password(
            at.api_key,
            at.username,
            self.me.device,
            self.party.identity_key(),
            new,
            current,
            possession,
            sig,
            card_sig,
            next.as_ref().map(|(_, publish)| publish.clone()),
        ))
        .await;
        #[cfg(feature = "test-signer")]
        let outcome = if std::mem::take(&mut self.tamper.lose_answer) {
            Err(std::io::ErrorKind::ConnectionReset.into())
        } else {
            outcome
        };
        let refused = match outcome {
            Ok(ProvisionOutcome::PasswordSet) => {
                let Some((list, _)) = next else {
                    return Ok(false);
                };
                // Done, though it may not be saved here (a full phone): a
                // later save, or the directory's list, brings it.
                let _ = self.keep_own_list(list).await;
                let _ = self.computer_gone().await;
                return Ok(true);
            }
            Ok(other) => Error::Provision(other),
            Err(e) => e.into(),
        };
        // The answer was lost, or never came. The server stores this list
        // only once the password is set, so if it holds this very one,
        // signature included, both are done.
        if let Some((list, _)) = next
            && matches!(
                refused,
                Error::Io(_) | Error::Provision(ProvisionOutcome::ServerError)
            )
            && {
                let _ = self.catch_up_freshly().await;
                self.own_list() == Some(&list)
            }
        {
            let _ = self.computer_gone().await;
            return Ok(true);
        }
        self.or_signed_out(Err(refused)).await
    }

    /// Take up the list the directory holds, asked over a new connection:
    /// the kept one may be dead without a sign.
    /// Whether that list names a computer. The computer's number is not
    /// looked up: it is about to be signed out.
    async fn catch_up_freshly(&mut self) -> Result<bool> {
        let Some(own) = self.own_list().cloned() else {
            return Ok(false);
        };
        self.directory.hang_up();
        let (contact, current) = self.followed_and_current(&own).await?;
        if let Some(newest) = self.newer_own(&own, &contact) {
            self.forget_computer_unless_in(&own, &newest);
            self.keep_own_list(newest).await?;
        }
        Ok(names_computer(&current.body))
    }
}

fn names_computer(list: &ListBody) -> bool {
    list.devices.iter().any(|d| d.role == Role::Computer)
}
