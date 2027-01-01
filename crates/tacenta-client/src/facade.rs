//! What an app uses: a [`Tenant`] that signs users in, and a [`Client`] that
//! finds people, sends, and yields what arrives. Nothing else is part of the
//! surface: state is kept as [`KeepState`] says, always sealed; delivery,
//! resends, reconnects and recovery from an older state happen inside.
//!
//! Every language (Swift and Kotlin through the FFI crate, Node through the
//! WebAssembly crate) wraps these types, so a call means the same thing in
//! each language.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{Mutex, watch};

use crate::content::{self, Content};
use crate::deletion::{Asking, Proof};
use crate::dial::{self, Net, Online};
use crate::tenant::TenantHandle;
use crate::{
    CallOutcome, DefaultClient, DirResponse, Error, Result, SecureStore, StateSink, sleep,
};
use tacenta_core::crypto::DefaultProvider;

/// A device's address: the user's handle (for example `acme/alice`) and
/// the device number.
pub use tacenta_relay::DeviceAddr as Address;

/// One tenant on one server, from its API key: signs users up and in.
/// Cheap to clone; hold one per tenant.
#[derive(Clone, Debug)]
pub struct Tenant {
    handle: TenantHandle,
}

/// How a signed-in client keeps its state: where it is saved, and the secure
/// store it is sealed under. The client resumes from what `sink` loads, or
/// starts fresh and saves at once; from then on it saves through `sink`
/// itself.
///
/// Sealed, a changed copy is refused and an older one is caught, and the
/// client recovers from it by itself. The state is encrypted as well as
/// authenticated under the store's key, so a copy of the bytes alone reads
/// nothing; the file sink still writes them readable by their owner only.
///
/// Each language has both halves: on a phone, the Keychain in Swift and the
/// Keystore on Android; on a computer, [`FileStateSink`] with [`TpmStore`] (a
/// key in the TPM chip, opened with a PIN) or, on a Mac, [`TouchIdStore`] (a
/// key in the Secure Enclave, opened with a finger), and the TPM store's twin
/// in the Node module. A computer whose chip can't hold the key keeps nothing
/// (`None`); the operating system's keychain alone is not enough for a
/// computer's state.
///
/// [`FileStateSink`]: crate::FileStateSink
/// [`TpmStore`]: crate::TpmStore
/// [`TouchIdStore`]: crate::TouchIdStore
#[derive(Clone)]
pub struct KeepState {
    pub sink: Arc<dyn StateSink>,
    pub store: Arc<dyn SecureStore + Send + Sync>,
}

impl KeepState {
    /// Whether the SDK wiped what is kept here: the account was deleted from
    /// this phone or moved to another, or this computer signed out. For an app
    /// that stopped just after [`Devices::delete_account`] and must know, when
    /// it starts again, whether to clear its own chats.
    pub fn is_wiped(&self) -> Result<bool> {
        let kept = self.sink.load().map_err(Error::StateSink)?;
        Ok(kept.is_some_and(|state| crate::is_signed_out_state(&state)))
    }
}

impl Tenant {
    /// Connect to hosted Tacenta with the tenant's API key. A wrong key is
    /// noticed at the first sign-up, or when a computer signs in.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(api_key: &str) -> Result<Tenant> {
        Ok(Tenant::from_handle(
            TenantHandle::connect(api_key).await?.preferred_carriage(),
        ))
    }

    /// Connect to a self-hosted Tacenta server by its host name, or to a
    /// development server on this machine (`localhost:4780`). A wrong key is
    /// noticed at the first sign-up, or when a computer signs in.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_to(api_key: &str, server: &str) -> Result<Tenant> {
        Ok(Tenant::from_handle(
            TenantHandle::connect_to(api_key, server)
                .await?
                .preferred_carriage(),
        ))
    }

    /// Wrap a handle built another way (the WebAssembly module's own
    /// streams, tests). Not part of the app surface.
    #[doc(hidden)]
    pub fn from_handle(handle: TenantHandle) -> Tenant {
        Tenant { handle }
    }

    /// Test builds only: an account with no phone, which no shipped build can
    /// make.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn sign_up_without_phone(&self, username: &str, password: &str) -> Result<()> {
        self.handle.sign_up(username, password).await
    }

    /// Sign a user with no phone in on this device, keeping its state as
    /// `keep` says. With `None` nothing is kept: the next sign-in is a new
    /// device identity.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn sign_in_without_phone(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
    ) -> Result<Client> {
        self.sign_in_on(username, password, keep, 1).await
    }

    async fn sign_in_on(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
        device: u8,
    ) -> Result<Client> {
        let signer = Signer {
            handle: self.handle.clone(),
            username: username.to_owned(),
            password: std::sync::Mutex::new(zeroize::Zeroizing::new(password.to_owned())),
            unconfirmed: std::sync::Mutex::new(None),
            keep,
            device,
        };
        let engine = signer.sign_in().await?;
        Ok(Client::new(engine, signer))
    }

    /// Create a user whose phone is this device: the account is created, this
    /// device signed in under a number the server assigns, and its first
    /// device list signed with `account_key` (one face or finger) and
    /// published. No words are shown: the phone keeps the secret words card
    /// until the person backs it up ([`Devices::profile`]). Returns the
    /// signed-in client.
    ///
    /// If the app stops before the sign-up finishes, call
    /// [`resume_sign_up`](Self::resume_sign_up) when it starts again.
    pub async fn sign_up(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Client> {
        self.handle.sign_up(username, password).await?;
        let client = self.sign_in_on(username, password, keep, 0).await?;
        client
            .inner
            .engine
            .lock()
            .await
            .sign_up_first_list(self.handle.deployment_id(), &*account_key)
            .await?;
        Ok(client)
    }

    /// Carry on a phone's sign-up after the app stopped part way: signs in
    /// with the kept state, as [`sign_up`](Self::sign_up) left it, and
    /// finishes the first list: a saved list is published (or the directory's
    /// copy of it adopted), and one never signed is made now. Once a list is
    /// published, this is a plain sign-in. Refused, as `invalidArgument`, if
    /// `account_key` is not the key the saved list names.
    pub async fn resume_sign_up(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Client> {
        let client = self.sign_in_on(username, password, keep, 0).await?;
        client
            .inner
            .engine
            .lock()
            .await
            .sign_up_first_list(self.handle.deployment_id(), &*account_key)
            .await?;
        Ok(client)
    }
}

impl Tenant {
    /// Sign a computer in as a second device of an account whose phone adds
    /// it: signed in under a number the server assigns, then
    /// [`ComputerSignIn::Link`] with the code to show for the phone to scan. A
    /// computer the phone already added (a kept state) is
    /// [`ComputerSignIn::Ready`], once the directory is asked whether the
    /// phone's list still names it: one the phone removed while it was away is
    /// signed out here and shows a code again. If the directory can't be
    /// asked, a kept computer is ready. Until the phone adds it, the server
    /// lets it talk only to its own phone, for ten minutes.
    pub async fn sign_in_computer(
        &self,
        username: &str,
        password: &str,
        keep: Option<KeepState>,
    ) -> Result<ComputerSignIn> {
        let mut client = self.sign_in_on(username, password, keep.clone(), 0).await?;
        let deployment = self.handle.deployment_id();
        let mut engine = client.inner.engine.lock().await;
        if engine.own_list().is_some() {
            // Removed by the phone while away: this signs it out and saves
            // that, and the sign-in below starts again with a code.
            let _ = engine.check_still_listed().await;
            if engine.computer_state() != Some(crate::ComputerState::Removed) {
                drop(engine);
                return Ok(ComputerSignIn::Ready(client));
            }
            drop(engine);
            client.shutdown().await;
            client = self.sign_in_on(username, password, keep, 0).await?;
            engine = client.inner.engine.lock().await;
        }
        let code = engine.begin_link(deployment)?;
        drop(engine);
        Ok(ComputerSignIn::Link(ComputerLink {
            client,
            code: std::sync::Mutex::new(code),
            deployment,
        }))
    }
}

impl Tenant {
    /// "I have a new phone", with the old phone in hand: the person types
    /// their username and the 13 secret words from their card; this phone is
    /// bound by the words, with no password, and [`PhoneMove::code`] gives the
    /// code to show for the old phone to scan at "Move to a new phone". Words
    /// that are not 13, have a word not on the list, or fail their check are
    /// refused as `invalidArgument` with nothing sent; words for another
    /// account are refused by the server, and nothing is bound.
    ///
    /// If the app stopped during an earlier move, call
    /// [`sign_in`](Self::sign_in) first: that move may be done. If `keep`
    /// holds a phone the server signs in, this is refused as
    /// `invalidArgument`, and what is kept stays.
    pub async fn move_to_this_phone(
        &self,
        username: &str,
        words: &[String],
        keep: Option<KeepState>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<PhoneMove> {
        let recovery = parse_words(words)?;
        if let Some(keep) = &keep {
            self.not_the_phone_already(username, keep).await?;
        }
        let mut engine = self
            .sign_in_by_words(username, recovery.clone(), keep.clone())
            .await?;
        let deployment = self.handle.deployment_id();
        let account = engine
            .list_by_card(deployment, &recovery)
            .await?
            .body
            .account;
        let code = engine.begin_move(deployment, account, recovery.clone())?;
        Ok(PhoneMove {
            client: Client::new(engine, self.phone_signer(username, keep)),
            code: std::sync::Mutex::new(code),
            deployment,
            account,
            recovery,
            account_key,
            ended: std::sync::Mutex::default(),
        })
    }

    /// "I have a new phone", with the old phone lost: the person types their
    /// username and the 13 secret words; this phone is bound by the words,
    /// signs a first list naming only itself (one face or finger), and the
    /// card moves the account to it. The old phone and the computer stop;
    /// friends are told "Sam has a new phone." and wait for a check, and this
    /// phone starts with nobody checked ("Your friends will scan your code
    /// again next time you meet."). What `keep` held is replaced: if the app
    /// stopped during a move or a recovery, call [`sign_in`](Self::sign_in)
    /// first. If `keep` already holds this account under `account_key`, and
    /// these are its current words, that phone is signed in, with its friends,
    /// and nobody is told anything; if the server refuses it, what `keep` held
    /// is replaced.
    /// Words that are not 13, have a word not on the list, or fail
    /// their check are refused as `invalidArgument` with nothing sent; words
    /// for another account are refused by the server, and nothing is bound.
    pub async fn recover_on_this_phone(
        &self,
        username: &str,
        words: &[String],
        keep: Option<KeepState>,
        account_key: Arc<dyn AccountSigner>,
    ) -> Result<Client> {
        let recovery = parse_words(words)?;
        // Recovered already with this key, the answer lost: what is kept is
        // the account's phone, and a second recovery by its key is refused.
        if let Some(keep) = &keep
            && let Some(state) = keep.sink.load().map_err(Error::StateSink)?
            && crate::kept_phone_is(&*keep.store, &state, &recovery, &*account_key)?
        {
            match self.sign_in(username, keep.clone()).await {
                Err(e) if e.kind() == crate::ErrorKind::SignInRefused => {}
                other => return other,
            }
        }
        let mut engine = self
            .sign_in_by_words(username, recovery.clone(), keep.clone())
            .await?;
        let deployment = self.handle.deployment_id();
        engine
            .recover_here(deployment, &recovery, &*account_key)
            .await?;
        drop(recovery);
        Ok(Client::new(engine, self.phone_signer(username, keep)))
    }

    /// Sign a phone in again with no password, keeping its state: the phone
    /// its account's list names, as the device it is bound as. The password
    /// guards a computer's sign-in; the phone is the account. Refused as
    /// `signInRefused` if the kept state is not the listed phone's, or is from
    /// before its sign-up was finished or from version 1. For a sign-up that
    /// was not finished, call [`resume_sign_up`](Self::resume_sign_up);
    /// otherwise the 13 words bring the account here
    /// ([`recover_on_this_phone`](Self::recover_on_this_phone)).
    ///
    /// `accountDeleted` if the account was deleted. If this phone had asked
    /// for it and the answer never came, `keep` is wiped first
    /// ([`KeepState::is_wiped`]); if not, nothing kept here changes. If the
    /// phone had asked and the server could not say whether the account was
    /// deleted, this is `network` or `serverFailure`: sign in again later.
    pub async fn sign_in(&self, username: &str, keep: KeepState) -> Result<Client> {
        let client = self.sign_in_on(username, "", Some(keep), 0).await?;
        let mut engine = client.inner.engine.lock().await;
        // The app may have stopped as its list was published.
        engine.take_published_list().await?;
        drop(engine);
        Ok(client)
    }

    /// For the other account an app keeps on this phone, which has no client
    /// open: as [`Devices::app_opened`], from what `keep` holds. Nothing else
    /// happens: it connects to nothing but the service that answers, takes no
    /// messages, and changes neither what is kept nor the store's counter.
    /// `signInRefused` if `keep` holds no phone the account's list names.
    pub async fn app_opened(&self, username: &str, keep: &KeepState) -> Result<bool> {
        self.asking(username, keep)?.opened().await
    }

    /// For the other account an app keeps on this phone: as
    /// [`Devices::deletion_notice_shown`], in the way
    /// [`app_opened`](Self::app_opened) does it.
    pub async fn deletion_notice_shown(&self, username: &str, keep: &KeepState) -> Result<()> {
        self.asking(username, keep)?.notice_shown().await
    }

    fn asking(&self, username: &str, keep: &KeepState) -> Result<Asking<DefaultProvider>> {
        let state = keep.sink.load().map_err(Error::StateSink)?;
        let Some(state) =
            state.filter(|s| !crate::is_pending_identity(s) && !crate::is_signed_out_state(s))
        else {
            return Err(Error::Account(
                tacenta_accounts::AccountResponse::SignInRefused,
            ));
        };
        let (asking, _) = self.handle.asking_kept(username, &state, &*keep.store)?;
        Ok(asking)
    }

    /// A move starts by replacing what is kept, which may be the only copy
    /// of a move that was published and whose answer was lost. So try it
    /// first, and replace it only if the server refuses it or it cannot be
    /// used at all.
    async fn not_the_phone_already(&self, username: &str, keep: &KeepState) -> Result<()> {
        let kept = keep.sink.load().map_err(Error::StateSink)?;
        if !kept.is_some_and(|s| !crate::is_pending_identity(&s) && !crate::is_signed_out_state(&s))
        {
            return Ok(());
        }
        match self.sign_in(username, keep.clone()).await {
            Ok(client) => {
                client.shutdown().await;
                Err(Error::InvalidArgument(
                    "this phone already has the account: sign in",
                ))
            }
            Err(e) => match e.kind() {
                crate::ErrorKind::Network
                | crate::ErrorKind::AccountDeleted
                | crate::ErrorKind::Discovery
                | crate::ErrorKind::RateLimited
                | crate::ErrorKind::ServerFailure
                | crate::ErrorKind::StoreUnavailable => Err(e),
                _ => Ok(()),
            },
        }
    }

    /// Bind this phone by the words' card, keeping state if asked.
    async fn sign_in_by_words(
        &self,
        username: &str,
        recovery: Arc<tacenta_devicelist::RecoveryKey>,
        keep: Option<KeepState>,
    ) -> Result<DefaultClient> {
        match keep {
            Some(KeepState { sink, store }) => {
                let loaded = sink.load().map_err(Error::StateSink)?;
                let pending = sink.clone();
                let mut engine = self
                    .handle
                    .sign_in_by_words_kept(username, recovery, loaded, store, |bytes| async move {
                        pending.save(&bytes).map_err(Error::StateSink)
                    })
                    .await?;
                engine.set_state_sink(sink).await?;
                Ok(engine)
            }
            None => self.handle.sign_in_by_words(username, recovery).await,
        }
    }

    /// Signs a phone bound by the words in again with no password: as the
    /// phone its list names.
    fn phone_signer(&self, username: &str, keep: Option<KeepState>) -> Signer {
        Signer {
            handle: self.handle.clone(),
            username: username.to_owned(),
            password: std::sync::Mutex::new(zeroize::Zeroizing::new(String::new())),
            unconfirmed: std::sync::Mutex::new(None),
            keep,
            device: 0,
        }
    }
}

/// The card the 13 words make, or why they are refused. The words name the
/// card, not the account: after a new card the account id is learnt from the
/// list the card is in.
fn parse_words(words: &[String]) -> Result<Arc<tacenta_devicelist::RecoveryKey>> {
    use tacenta_devicelist::{RecoveryWords, WordsError};
    let parsed = RecoveryWords::parse_alone(words).map_err(|e| {
        Error::InvalidArgument(match e {
            WordsError::Count(_) => "type all 13 words",
            WordsError::NotOnList(_) => "a word is not on the list: check its spelling",
            _ => "these are not your secret words",
        })
    })?;
    Ok(Arc::new(parsed.recovery_key()))
}

/// A new phone taking the account over from the old one, from
/// [`Tenant::move_to_this_phone`]. Show [`code`](Self::code) as a QR code with
/// "On your old phone, go to Devices and tap Move to a new phone."; once the
/// old phone scanned it, [`numbers`](Self::numbers) gives six numbers to show
/// ("Type these numbers on your old phone."); call [`finish`](Self::finish) as
/// messages arrive: once the old phone's hello is in it signs this phone's
/// list (one face or finger), and once the old phone approved it gives the
/// signed-in client.
pub struct PhoneMove {
    client: Client,
    code: std::sync::Mutex<String>,
    deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
    account: [u8; tacenta_devicelist::ACCOUNT_LEN],
    recovery: Arc<tacenta_devicelist::RecoveryKey>,
    account_key: Arc<dyn AccountSigner>,
    ended: std::sync::Mutex<Ended>,
}

impl PhoneMove {
    /// The client before the move is done, to move its clock.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub fn client_for_tests(&self) -> &Client {
        &self.client
    }

    /// The code to show. Good for one use and five minutes.
    pub fn code(&self) -> String {
        self.code.lock().expect("code lock").clone()
    }

    /// A new code, after five minutes or after the link stopped; after a
    /// stop, refused as `invalidArgument` for a minute or two.
    pub async fn new_code(&self) -> Result<String> {
        self.client.open()?;
        let code = self.client.inner.engine.lock().await.begin_move(
            self.deployment,
            self.account,
            self.recovery.clone(),
        )?;
        self.code.lock().expect("code lock").clone_from(&code);
        Ok(code)
    }

    /// The six numbers to show once the old phone has scanned the code;
    /// `None` before. Reads what has arrived: until the move is published,
    /// only the old phone's link messages can reach this phone.
    pub async fn numbers(&self) -> Result<Option<String>> {
        self.client.open()?;
        if self.client.inner.engine.lock().await.is_on_a_list() {
            return Ok(None);
        }
        let (items, _, _) = self.client.poll().await?;
        self.client.inner.pending.lock().await.extend(items);
        Ok(self.client.inner.engine.lock().await.link_digits())
    }

    /// Carry the move on: `None` while it waits. The first call after the
    /// old phone scanned the code signs this phone's list with the account
    /// key (one face or finger); once the old phone approved, the move is
    /// published, the records taken, and the signed-in client returned.
    /// Refused as [`InvalidArgument`](crate::ErrorKind::InvalidArgument)
    /// once the old phone stopped the link (the numbers did not match
    /// twice), or the time for it is over. Asked again once done, it gives
    /// the client again.
    pub async fn finish(&self) -> Result<Option<Client>> {
        self.client.open()?;
        {
            // Done already, or only its publication is left: the app may be
            // reading messages, and a poll here would take some from it.
            let mut engine = self.client.inner.engine.lock().await;
            if engine.is_listed_phone() {
                let done = engine.finish_move(self.account_key.as_ref()).await?;
                return self.given(done);
            }
        }
        let (items, _, _) = self.client.poll().await?;
        self.client.inner.pending.lock().await.extend(items);
        let done = self
            .client
            .inner
            .engine
            .lock()
            .await
            .finish_move(self.account_key.as_ref())
            .await?;
        self.given(done)
    }

    /// The client, once done; not after [`stop`](Self::stop), which ends it.
    fn given(&self, done: bool) -> Result<Option<Client>> {
        let mut state = self.ended.lock().expect("ended lock");
        if state.stopped {
            return self.client.open().map(|()| None);
        }
        state.given |= done;
        Ok(done.then(|| self.client.clone()))
    }

    /// The person leaves the move, or starts it again: whatever is under way
    /// ends within seconds, and nothing is published after this returns.
    /// Then call [`Tenant::sign_in`] with what was kept: the move may have
    /// been published just before. Does nothing once
    /// [`finish`](Self::finish) gave the client.
    pub async fn stop(&self) {
        {
            let mut state = self.ended.lock().expect("ended lock");
            if state.given {
                return;
            }
            state.stopped = true;
        }
        self.client.shutdown().await;
    }
}

/// How a [`PhoneMove`] ended, if it did.
#[derive(Default)]
struct Ended {
    given: bool,
    stopped: bool,
}

/// Where a computer's sign-in stands ([`Tenant::sign_in_computer`]).
pub enum ComputerSignIn {
    /// The phone added this computer earlier: ready to use.
    Ready(Client),
    /// Show the code for the phone to scan.
    Link(ComputerLink),
}

/// A computer waiting for its phone. Show [`code`](Self::code) as a QR code
/// with "Scan the code on your computer." on the phone; once the phone has
/// scanned it, [`numbers`](Self::numbers) gives six numbers to show ("Type the
/// numbers on your computer." on the phone); once the person typed them there,
/// [`finish`](Self::finish) gives the signed-in client.
pub struct ComputerLink {
    client: Client,
    code: std::sync::Mutex<String>,
    deployment: [u8; tacenta_devicelist::DEPLOYMENT_LEN],
}

impl ComputerLink {
    /// The client before the phone added it, to move its clock.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub fn client_for_tests(&self) -> &Client {
        &self.client
    }

    /// The code to show. Good for one use and five minutes.
    pub fn code(&self) -> String {
        self.code.lock().expect("code lock").clone()
    }

    /// A new code, after five minutes or after the link stopped (the
    /// numbers did not match twice). After a stop it is refused as
    /// `invalidArgument` for a minute or two.
    pub async fn new_code(&self) -> Result<String> {
        self.client.open()?;
        let code = self
            .client
            .inner
            .engine
            .lock()
            .await
            .begin_link(self.deployment)?;
        self.code.lock().expect("code lock").clone_from(&code);
        Ok(code)
    }

    /// The six numbers to show once the phone has scanned the code; `None`
    /// before. Reads what has arrived: until the phone adds it, this
    /// computer reads nothing but its link messages, whatever the server
    /// delivers.
    pub async fn numbers(&self) -> Result<Option<String>> {
        self.client.open()?;
        if self.client.inner.engine.lock().await.is_on_a_list() {
            return Ok(None);
        }
        let (items, _, _) = self.client.poll().await?;
        self.client.inner.pending.lock().await.extend(items);
        Ok(self.client.inner.engine.lock().await.link_digits())
    }

    /// The signed-in client once the phone has added this computer;
    /// `None` while it has not. The account key is taken only from the
    /// account's own list, fetched from the server, that shows this
    /// account's phone adding this computer. Once the numbers did not match
    /// twice the phone stops the link, and this is refused as
    /// [`InvalidArgument`](crate::ErrorKind::InvalidArgument), as it is once
    /// the time for it is over: say so, and start again with a new sign-in.
    /// (A [`new_code`](Self::new_code) does within ten minutes of signing
    /// in: the server carries no link message for longer.) Asked again once
    /// added, it gives the client again.
    pub async fn finish(&self) -> Result<Option<Client>> {
        self.client.open()?;
        {
            // Added already: as for a phone's move.
            let mut engine = self.client.inner.engine.lock().await;
            if engine.is_linked_computer() {
                engine.finish_link().await?;
                return Ok(Some(self.client.clone()));
            }
        }
        let (items, _, _) = self.client.poll().await?;
        self.client.inner.pending.lock().await.extend(items);
        let linked = self.client.inner.engine.lock().await.finish_link().await?;
        Ok(linked.then(|| self.client.clone()))
    }
}

/// The account key: a P-256 key in the phone's security chip, used only after
/// the owner's face or finger. The Swift and Kotlin packages implement it over
/// the platform's chip (the Secure Enclave, StrongBox).
pub trait AccountSigner: Send + Sync {
    /// The public key, 33 bytes, compressed.
    fn public_key(&self) -> Vec<u8>;
    /// An ECDSA P-256 SHA-256 signature over `message`, X9.62 DER, as the chip
    /// returns it. [`SignError::Declined`] if the person cancels or the chip
    /// is busy; [`SignError::DeviceLockChanged`] if the key ended because the
    /// faces, fingers or screen lock changed;
    /// [`SignError::DeviceNotSecureEnough`], with a reason, if the phone can't
    /// keep one the way it is now.
    ///
    /// [`SignError::Declined`]: tacenta_devicelist::SignError::Declined
    /// [`SignError::DeviceLockChanged`]: tacenta_devicelist::SignError::DeviceLockChanged
    /// [`SignError::DeviceNotSecureEnough`]: tacenta_devicelist::SignError::DeviceNotSecureEnough
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, tacenta_devicelist::SignError>;
}

/// An account key held in memory, for tests and the harness builds only:
/// a shipped build has no such key.
#[cfg(feature = "test-signer")]
#[doc(hidden)]
pub struct SoftwareAccountSigner(p256_signer::Key);

#[cfg(feature = "test-signer")]
mod p256_signer {
    /// The devicelist crate's software key, signing whole messages.
    pub struct Key(pub tacenta_devicelist::SoftwareAccountKey);
}

#[cfg(feature = "test-signer")]
impl SoftwareAccountSigner {
    /// The key with private scalar `scalar`; `None` if it is not one.
    pub fn from_scalar(scalar: &[u8; 32]) -> Option<SoftwareAccountSigner> {
        tacenta_devicelist::SoftwareAccountKey::from_scalar(scalar)
            .map(|k| SoftwareAccountSigner(p256_signer::Key(k)))
    }
}

#[cfg(feature = "test-signer")]
impl AccountSigner for SoftwareAccountSigner {
    fn public_key(&self) -> Vec<u8> {
        use tacenta_devicelist::Signer as _;
        self.0.0.public().to_vec()
    }
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, tacenta_devicelist::SignError> {
        self.0
            .0
            .sign_message_der(message)
            .map_err(tacenta_devicelist::SignError::Declined)
    }
}

/// The secret words this phone kept since sign-up, shown to be written down
/// and typed back, from [`Devices::back_up`]. Nothing changes until they are
/// typed back.
pub struct Backup {
    client: Client,
    words: tacenta_devicelist::RecoveryWords,
}

impl Backup {
    /// The 13 words, in order, for the person to write down.
    pub fn words(&self) -> Vec<String> {
        self.words.words().iter().map(|w| (*w).to_owned()).collect()
    }

    /// The words as the person typed them back (each word, or its first
    /// four letters). If they match, the phone forgets them and the
    /// account is backed up; if not, `invalidArgument` and nothing changes.
    pub async fn confirm(&self, typed: &[String]) -> Result<()> {
        self.client.open()?;
        crate::confirm_words(&self.words.account(), &self.words, typed)?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .forget_kept_words()
            .await
    }
}

/// A new secret words card, waiting for the person to write the words down and
/// type them back, from [`Devices::new_words`]. Nothing changes until then;
/// the old card stays the account's.
pub struct NewWords {
    client: Client,
    old: Arc<tacenta_devicelist::RecoveryKey>,
    fresh: tacenta_devicelist::RecoveryWords,
}

impl NewWords {
    /// The 13 new words, in order, for the person to write down.
    pub fn words(&self) -> Vec<String> {
        self.fresh.words().iter().map(|w| (*w).to_owned()).collect()
    }

    /// The new words as the person typed them back. If they match, the
    /// phone signs the next list with the new card in it, with
    /// `account_key` (one face or finger), and the old card signs the
    /// change; from then on only the new words move the account. If not,
    /// `invalidArgument` and nothing changes. If the network failed, trying
    /// again finishes the same card.
    pub async fn confirm(&self, typed: &[String], account_key: &dyn AccountSigner) -> Result<()> {
        self.client.open()?;
        crate::confirm_words(&self.fresh.account(), &self.fresh, typed)?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .new_card(&self.old, &self.fresh, account_key)
            .await
    }
}

/// What a sign-in needs, kept so the client can sign in again by itself.
/// The engine keeps the same credentials to reconnect, so this adds no copy
/// that outlives the client.
struct Signer {
    handle: TenantHandle,
    username: String,
    /// Replaced by [`Client::change_password`].
    password: std::sync::Mutex<zeroize::Zeroizing<String>>,
    /// A new password whose change ended without an answer (the network
    /// failed after asking): the server may hold it. Tried if `password` is
    /// refused, and kept as the password if it signs in.
    unconfirmed: std::sync::Mutex<Option<zeroize::Zeroizing<String>>>,
    keep: Option<KeepState>,
    /// The device number to sign in on; `0` has the server assign one,
    /// and a kept state goes on under its own.
    device: u8,
}

impl Signer {
    async fn sign_in(&self) -> Result<DefaultClient> {
        let password = self.password.lock().expect("password lock").clone();
        let refused = match Box::pin(self.sign_in_as(&password)).await {
            Err(e) if e.kind() == crate::ErrorKind::SignInRefused => e,
            other => return other,
        };
        let Some(candidate) = self.unconfirmed.lock().expect("password lock").take() else {
            return Err(refused);
        };
        let engine = Box::pin(self.sign_in_as(&candidate)).await?;
        *self.password.lock().expect("password lock") = candidate;
        Ok(engine)
    }

    /// The change's outcome is unknown unless the server answered: a
    /// refusal means nothing changed, any other failure may have come after
    /// the change was made.
    fn note_change<T>(&self, new: &str, outcome: &Result<T>) {
        use crate::ErrorKind::{
            InvalidArgument, NeedsPhone, RateLimited, SignInRefused, StoreUnavailable, WeakPassword,
        };
        let new = zeroize::Zeroizing::new(new.to_owned());
        match outcome {
            Ok(_) => {
                *self.password.lock().expect("password lock") = new;
                *self.unconfirmed.lock().expect("password lock") = None;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    SignInRefused
                        | WeakPassword
                        | RateLimited
                        | InvalidArgument
                        | NeedsPhone
                        | StoreUnavailable
                ) => {}
            Err(_) => *self.unconfirmed.lock().expect("password lock") = Some(new),
        }
    }

    async fn sign_in_as(&self, password: &str) -> Result<DefaultClient> {
        let username = self.username.as_str();
        let Some(KeepState { sink, store }) = self.keep.clone() else {
            return self
                .handle
                .sign_in_device(username, password, self.device)
                .await;
        };
        let loaded = sink.load().map_err(Error::StateSink)?;
        let pending = sink.clone();
        let mut engine = self
            .handle
            .sign_in_kept_device(
                username,
                password,
                self.device,
                loaded,
                store,
                |bytes| async move { pending.save(&bytes).map_err(Error::StateSink) },
            )
            .await?;
        // Saves now: a fresh identity, or the state a recovery from an older
        // one left, replaces what the sink held before anything is sent.
        engine.set_state_sink(sink).await?;
        Ok(engine)
    }
}

/// How often a receive that is waiting wakes while a sent message awaits its
/// receipt, so resends go on without other traffic. Resends are paced in
/// polls; this only makes sure polls happen.
pub(crate) const RESEND_TICK: std::time::Duration = std::time::Duration::from_secs(2);

/// How often a receive that is only waiting asks the server whether anything
/// is there. A network can forget a connection and say nothing. Without a
/// question no answer is owed, so nobody would notice, and messages would not
/// come in until the app is opened again.
const LISTEN_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// The directory found this device's state older than one it had seen,
/// after sign-in: the engine refuses until signed in again.
fn rolled_back(e: &Error) -> bool {
    matches!(e, Error::Directory(DirResponse::RolledBack))
}

/// What arrives, in order.
///
/// - `Message`: someone wrote to you.
/// - `Sent`: you wrote it on your other device.
/// - `Delivered`: it arrived.
///
/// People are named as `tenant/name` everywhere here, the same as
/// `contacts.list` gives and [`Client::send`] takes. Within one delivery,
/// `Unreadable` notices come first, then messages and sent items in the
/// order they arrived, then the `Delivered` notices.
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    /// Someone wrote to you.
    Message(Message),
    /// You wrote it on your other device: on the computer, what you sent
    /// from the phone, and the other way round. Show it in `to`'s chat as
    /// your own message, with no alert.
    ///
    /// `id` is what [`Client::send`] returned on that device, and an item
    /// may be given again, so store it by id. It does not say that the
    /// friend has the message: only the device that sent it is told that.
    Sent {
        to: String,
        content: Content,
        id: String,
    },
    /// It arrived: a message this device sent is on one of `to`'s devices.
    /// `id` is what [`Client::send`] returned.
    ///
    /// It comes once for each device the friend has, and again if the app
    /// restarts before it asks for the next item, so mark the message by id.
    /// Until this, the message is on its way, and the server keeps it until
    /// the friend's device takes it.
    Delivered { to: String, id: String },
    /// A message from `from` arrived and could not be read: its content is
    /// lost to this device, for instance after an older backup was
    /// restored. Given once per device it came from, until a message from
    /// there reads again.
    ///
    /// If `from` is this user, some messages they sent from their other
    /// device may be missing here, and it is given again when more may be.
    /// Show one line that says so ("may be": it can also be something the
    /// two devices tell each other), and open no chat with oneself.
    Unreadable { from: String },
    /// This device's sessions were discarded: its saved state was found older
    /// than one already seen, by the secure store's counter or by a record
    /// this device signed that the server showed, so the client kept its
    /// identity and dropped every session. The server cannot cause this by
    /// itself. Contacts' next messages start new sessions, and messages sent
    /// under the old ones are lost. Show one quiet line, such as "Some earlier
    /// messages can't be shown on this phone.", in the chats it affects (the
    /// `Unreadable` notices that follow name them); there is nothing for the
    /// user to do.
    SessionsReset,
}

/// Someone wrote to you: a message, decrypted.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    /// Who wrote it, `tenant/name`. To answer, send to this.
    pub from: String,
    pub content: Content,
    /// Stable across redelivery: a message handed over again after a crash
    /// has the same id, so an app that stores by id stores it once. It is
    /// this device's own id for it, not the one `send` gave the sender.
    pub id: String,
}

/// One user signed in on one device. Cheap to clone; every clone is the
/// same client.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    address: Address,
    engine: Mutex<DefaultClient>,
    signer: Signer,
    /// What a poll returned and `next` has not yet given. Kept here rather
    /// than in a [`Messages`], so a dropped stream loses nothing: the
    /// engine counts a batch as handed over only once it is asked again.
    pending: Mutex<VecDeque<Incoming>>,
    /// A [`Incoming::SessionsReset`] owed to the stream: set at sign-in
    /// and on each sign-in again that discarded the sessions. A flag, not a
    /// push onto `pending`, which a waiting stream holds.
    reset_owed: std::sync::atomic::AtomicBool,
    closed: watch::Sender<bool>,
    /// Whether the client uses the network, outside the engine's lock: a
    /// pause must reach a call that holds it.
    net: Net,
}

impl Client {
    fn new(engine: DefaultClient, mut signer: Signer) -> Client {
        let reset = discarded(&engine);
        let net = engine.net();
        signer.handle.belong_to(net.clone());
        Client {
            inner: Arc::new(Inner {
                reset_owed: std::sync::atomic::AtomicBool::new(reset),
                address: engine.address().clone(),
                engine: Mutex::new(engine),
                signer,
                pending: Mutex::new(VecDeque::new()),
                closed: watch::channel(false).0,
                net,
            }),
        }
    }

    /// The engine underneath, for tests and the other languages.
    #[doc(hidden)]
    pub fn engine(&self) -> &Mutex<DefaultClient> {
        &self.inner.engine
    }

    fn open(&self) -> Result<()> {
        if *self.inner.closed.borrow() {
            return Err(Error::InvalidArgument("the client is shut down"));
        }
        Ok(())
    }

    /// Change this user's password. Ask the person for their current password
    /// as well as the new one, so someone holding an unlocked phone cannot
    /// change it. Every other session ends: another device signing in needs
    /// the new password. A wrong `current` is
    /// [`SignInRefused`](crate::ErrorKind::SignInRefused) (or
    /// [`RateLimited`](crate::ErrorKind::RateLimited) after too many), a weak
    /// `new` is [`WeakPassword`](crate::ErrorKind::WeakPassword). This device
    /// carries on as it was; when it signs in again by itself it uses the new
    /// password. If the change fails without an answer (a network failure),
    /// the server may have made it: the device then tries the new password
    /// when the old one is refused, and the person should try the change again
    /// (refused as `SignInRefused` if it had gone through). An account with a
    /// phone list answers [`NeedsPhone`](crate::ErrorKind::NeedsPhone) once
    /// `current` is right: its phone changes it, with
    /// [`Devices::change_password`](crate::Devices::change_password).
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn change_password(&self, current: &str, new: &str) -> Result<()> {
        self.open()?;
        let signer = &self.inner.signer;
        let outcome = signer
            .handle
            .change_password(&signer.username, current, new)
            .await;
        signer.note_change(new, &outcome);
        outcome
    }

    /// On the phone: wake this app through Apple's or Google's push service
    /// when a message waits and the app is closed; `None` stops it. The wake
    /// says only that something waits: not who from, not how many, not what.
    /// Give the token at each start, since the server drops one not given
    /// again for 60 days. On a computer, or with a token that is not one, or
    /// where the server has no push service for the platform,
    /// [`InvalidArgument`](crate::ErrorKind::InvalidArgument): the computer is
    /// woken only while it is connected. If the account is on a new phone now,
    /// [`SignInRefused`](crate::ErrorKind::SignInRefused); on a computer the
    /// phone removed, [`NeedsPhone`](crate::ErrorKind::NeedsPhone). After
    /// [`Network`](crate::ErrorKind::Network) or
    /// [`RateLimited`](crate::ErrorKind::RateLimited), try again later. `None`
    /// is accepted from any device.
    pub async fn set_push(&self, push: Option<crate::PushToken>) -> Result<()> {
        self.open()?;
        let accepted = self.inner.engine.lock().await.set_push(push).await?;
        if accepted {
            Ok(())
        } else {
            Err(crate::Error::InvalidArgument(
                "this device cannot be woken by push",
            ))
        }
    }

    /// Sign in again in place of `engine`, after the directory caught an
    /// older state: the sink now holds the recovered one.
    async fn renew(&self, engine: &mut DefaultClient) -> Result<()> {
        // The last one may have found the account deleted and saved only half
        // of the wipe. A sign-in then would put a new key over the mark.
        if let Some(deleted) = engine.wipe_again().await {
            return Err(deleted);
        }
        let push = engine.push().cloned();
        let renewed = match self.inner.signer.sign_in().await {
            // This client is wiped with what was kept, or its next save
            // would bring that back.
            Err(Error::AccountDeleted) => return Err(engine.told_deleted().await),
            renewed => renewed?,
        };
        // A client that writes only to checked people stays one.
        if engine.checks_contacts() && !renewed.checks_contacts() {
            return Err(Error::Account(
                tacenta_accounts::AccountResponse::SignInRefused,
            ));
        }
        *engine = renewed;
        if push.is_some() {
            // Best-effort, as on a reconnect.
            let _ = engine.set_push(push).await;
        }
        if discarded(engine) {
            self.inner
                .reset_owed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// This device's address: who is signed in (`user`), and on which of
    /// their devices.
    pub fn address(&self) -> &Address {
        &self.inner.address
    }

    /// What to tell the person, oldest first, until each is acknowledged:
    /// someone's devices changed and the change could not be fetched,
    /// someone added a computer, or someone has a new phone ([`Alert`]
    /// names each kind). Kept in memory only.
    pub async fn alerts(&self) -> Result<Vec<Alert>> {
        self.open()?;
        Ok(self
            .inner
            .engine
            .lock()
            .await
            .alerts()
            .into_iter()
            .map(Alert::from)
            .collect())
    }

    /// The person saw alert `id`: it is not returned again. An id that is
    /// not waiting is ignored.
    pub async fn acknowledge_alert(&self, id: &str) -> Result<()> {
        self.open()?;
        if let Ok(id) = id.parse() {
            self.inner.engine.lock().await.acknowledge_alert(id);
        }
        Ok(())
    }

    /// Publish this phone's list again at the next version, signed by
    /// `account_key`, with the same devices: how the cross-language harness
    /// makes a contact's copy fall behind until linking publishes lists.
    /// Not for apps.
    #[doc(hidden)]
    pub async fn publish_next_list(&self, account_key: &dyn AccountSigner) -> Result<()> {
        self.open()?;
        self.inner
            .engine
            .lock()
            .await
            .publish_next_list_by(account_key)
            .await
    }

    /// Move this client's clock for the contact rules on by `minutes`; it
    /// then stands still. For the cross-language harness's lapse scenario;
    /// built only with `test-signer`.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn advance_clock(&self, minutes: u64) -> Result<()> {
        self.open()?;
        self.inner
            .engine
            .lock()
            .await
            .advance_contact_clock(minutes);
        Ok(())
    }

    /// The people this user has checked.
    pub fn contacts(&self) -> ContactChecks {
        ContactChecks {
            client: self.clone(),
        }
    }

    /// This account's devices: the phone and its computer.
    pub fn devices(&self) -> Devices {
        Devices {
            client: self.clone(),
        }
    }

    /// `username` in this user's tenant, or as given if it names one.
    fn in_tenant(&self, username: &str) -> String {
        crate::contact_handle(&self.inner.address.user, username)
    }

    /// Look a username up in this tenant: the person, as [`send`](Self::send)
    /// takes them, or `None`. Test builds only: `contacts.check` looks a
    /// person up.
    #[cfg(feature = "test-signer")]
    #[doc(hidden)]
    pub async fn find(&self, username: &str) -> Result<Option<String>> {
        self.open()?;
        let found = self.inner.engine.lock().await.find(username).await?;
        Ok(found.map(|contact| contact.address.user))
    }

    /// Send a message to a person: `client.send("bob", "hi")`.
    ///
    /// `to` is a person, not a device: a name such as `bob`, or `acme/bob`
    /// as `contacts.list` gives it. To answer a message, send to its
    /// [`from`](Message::from). It goes to every device they have, and this
    /// user's own other device shows it too, as [`Incoming::Sent`]. A
    /// device's address (`acme/bob/1`) is refused with `InvalidArgument`,
    /// and so is this user's own name.
    ///
    /// Someone not checked is refused with `NotChecked`, and someone who has
    /// deleted their account with `NotFound`. On a computer, the
    /// friends the phone checked arrive while messages are read, so start
    /// reading [`messages`](Self::messages) before the first send.
    ///
    /// `content` is text, a location, a payment request or an app's own named
    /// data. Content that breaks a rule is refused with `InvalidArgument` and
    /// nothing is sent.
    ///
    /// Returns the message's id. [`Incoming::Delivered`] names it when it
    /// arrives. The message is kept and sent again until then: once this
    /// returns `Ok`, do not send it again, even after a network failure. If
    /// the person has a new phone and must be checked again, the message is
    /// kept and goes once they are checked: `contacts().list()` shows them as
    /// `held`.
    ///
    /// Refused with `RateLimited` while too many sent messages still await
    /// their receipts, or if one of the person's devices must be looked up
    /// after too many lookups in an hour; nothing is sent, so retry later.
    pub async fn send(&self, to: impl AsRef<str>, content: impl Into<Content>) -> Result<String> {
        let to = crate::person_to_send_to(&self.inner.address.user, to.as_ref())?;
        let body = content::encode(&content.into()).map_err(Error::InvalidArgument)?;
        let body = body.as_slice();
        self.open()?;
        let mut engine = self.inner.engine.lock().await;
        match engine.send(&to, body).await {
            Err(e) if rolled_back(&e) => {
                // Refused before anything was kept: send it on the new one.
                self.renew(&mut engine).await?;
                engine.send(&to, body).await
            }
            other => other,
        }
    }

    /// What arrives, one at a time, in order. Run one loop per client; a
    /// send on the same client goes through while it waits.
    pub fn messages(&self) -> Messages {
        Messages {
            client: self.clone(),
        }
    }

    /// The app went to the background: close the connection to the server,
    /// which then counts this device as gone, so a phone is woken by push for
    /// its next message ([`set_push`](Self::set_push)). The client stays as it
    /// is, and with it every step the person has not finished: a check, the
    /// words being written down, a computer or a new phone being added.
    ///
    /// Until [`resume`](Self::resume) a wait in [`Messages::next`] goes on,
    /// quietly, and a call that needs the server may fail as
    /// [`Network`](crate::ErrorKind::Network). A message is kept, and goes
    /// then, if [`send`](Self::send) returned its id. The first message to a
    /// friend after the app starts, or to a device they just added, may need
    /// the server: that send may fail, and then nothing is kept. A request
    /// has 5 seconds to end, and then fails too.
    /// Returns once the connection is closed.
    pub async fn pause(&self) {
        let close = async { self.inner.engine.lock().await.close_relay().await };
        dial::leave(&self.inner.net, close).await;
    }

    /// The app is back, or was woken by push: connect again, and take what
    /// came meanwhile. Does nothing unless [`pause`](Self::pause)d.
    pub async fn resume(&self) {
        // A wait in `Messages::next` watches this, and connects.
        self.inner
            .net
            .send_if_modified(|now| std::mem::replace(now, Online::Yes) != Online::Yes);
    }

    /// Stop: a wait in [`Messages::next`] ends, later calls are refused,
    /// and the connection to the server closes. Returns once nothing more
    /// can be taken from the server.
    pub async fn shutdown(&self) {
        self.inner.closed.send_replace(true);
        // The connection goes too: a stopped client is not a connected
        // device (a phone is then woken by push).
        self.pause().await;
    }

    /// One poll: what it returned, or nothing; the signal to wait on; and
    /// whether anything sent awaits a receipt. With the server out of reach
    /// it tries for about 15 seconds, and between tries other calls go on.
    async fn poll(&self) -> Result<(Vec<Incoming>, crate::MailSignal, bool)> {
        let mut net = self.inner.net.subscribe();
        for delay in crate::retry_delays() {
            match self.poll_once().await {
                Err(Error::Io(_)) => {}
                other => return other,
            }
            tokio::select! {
                () = sleep(delay) => {}
                _ = net.changed() => {}
            }
        }
        self.poll_once().await
    }

    async fn poll_once(&self) -> Result<(Vec<Incoming>, crate::MailSignal, bool)> {
        let mut engine = self.inner.engine.lock().await;
        let quiet = |engine: &DefaultClient| Ok((Vec::new(), engine.mail(), false));
        if self.offline() {
            return quiet(&engine);
        }
        let batch = match engine.drain_once().await {
            Err(e) if rolled_back(&e) => {
                self.renew(&mut engine).await?;
                engine.drain_once().await?
            }
            // Paused under way: no failure to tell of.
            Err(Error::Io(_)) if self.offline() => return quiet(&engine),
            other => other?,
        };
        let mut items: Vec<Incoming> = engine
            .undecryptable()
            .into_iter()
            .map(|u| Incoming::Unreadable { from: u.from.user })
            .collect();
        items.extend(batch.into_iter().map(|m| {
            let content = content::decode(&m.plaintext);
            match m.sent_to {
                Some(to) => Incoming::Sent {
                    to,
                    content,
                    id: m.id,
                },
                None => Incoming::Message(Message {
                    from: m.from.user,
                    content,
                    id: m.id,
                }),
            }
        }));
        items.extend(
            engine
                .delivered()
                .into_iter()
                .map(|(to, id)| Incoming::Delivered { to: to.user, id }),
        );
        Ok((items, engine.mail(), engine.resends_wait()))
    }

    /// The account was deleted and this phone wiped: this client is done.
    fn stop_if_wiped(&self, engine: &DefaultClient) {
        if engine.is_wiped() {
            self.inner.closed.send_replace(true);
        }
    }

    /// Paused, or stopped.
    fn offline(&self) -> bool {
        *self.inner.net.borrow() != Online::Yes || *self.inner.closed.borrow()
    }
}

/// Whether signing in discarded the sessions.
fn discarded(engine: &DefaultClient) -> bool {
    engine.restore_outcome() == crate::RestoreOutcome::SessionsDiscarded
}

/// What arrives at a [`Client`]; from [`Client::messages`].
pub struct Messages {
    client: Client,
}

impl Messages {
    /// The next thing to arrive, waiting for it; `None` once the client is
    /// shut down. An error (the network, say) is given once, and the next
    /// call tries again. After `accountDeleted`, `None` follows if this phone
    /// had asked for it; a device that had not may go on asking, so stop at
    /// that error.
    pub async fn next(&mut self) -> Option<Result<Incoming>> {
        let inner = &self.client.inner;
        // Held across the wait, so two loops take turns.
        let mut pending = inner.pending.lock().await;
        let mut closed = inner.closed.subscribe();
        let mut net = inner.net.subscribe();
        loop {
            net.borrow_and_update();
            if *closed.borrow_and_update() {
                return None;
            }
            // Before anything else: what arrives after a reset is read
            // under new sessions.
            if inner
                .reset_owed
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Some(Ok(Incoming::SessionsReset));
            }
            // Read with others, and the person may have blocked or removed
            // the sender since. Looked at before it is taken: a call dropped
            // while it waits for the engine loses nothing.
            if let Some(item) = pending.front() {
                let wanted = match item {
                    Incoming::Message(Message { from, .. }) | Incoming::Unreadable { from } => {
                        inner.engine.lock().await.hears(from)
                    }
                    Incoming::Sent { to, .. } => inner.engine.lock().await.keeps_copies(to),
                    _ => true,
                };
                let item = pending.pop_front();
                if let Some(item) = item.filter(|_| wanted) {
                    return Some(Ok(item));
                }
                continue;
            }
            // Poll under the engine's lock; wait for mail outside it.
            // Boxed: an app awaits this inside futures of its own, and before
            // Rust 1.100 the compiler refuses a type nested this deep.
            let (mail, awaiting) = match Box::pin(self.client.poll()).await {
                Err(e) => {
                    // The account this phone asked to delete is gone: the
                    // app is told once, and the stream ends.
                    if matches!(e, Error::AccountDeleted) {
                        self.client.stop_if_wiped(&*inner.engine.lock().await);
                    }
                    return Some(Err(e));
                }
                Ok((items, mail, awaiting)) => {
                    pending.extend(items);
                    (mail, awaiting)
                }
            };
            if pending.is_empty() {
                let tick = sleep(if awaiting { RESEND_TICK } else { LISTEN_TICK });
                tokio::select! {
                    _ = mail.wait() => {}
                    _ = closed.changed() => {}
                    _ = net.changed() => {}
                    _ = tick => {}
                }
            }
        }
    }
}

/// Checking people: a person is checked once, by scanning codes when together
/// or on a video call, and from then on only their listed devices are talked
/// with.
pub struct ContactChecks {
    client: Client,
}

impl ContactChecks {
    /// Start checking `username` (in this tenant): show the returned
    /// [`PendingCheck::code`] for them to scan, and scan theirs with
    /// [`PendingCheck::scan`]. Both people must check each other before
    /// either can send.
    pub async fn check(&self, username: &str) -> Result<PendingCheck> {
        self.client.open()?;
        let code =
            self.client
                .inner
                .engine
                .lock()
                .await
                .verify_code()
                .ok_or(Error::InvalidArgument(
                    "this account has no device list yet",
                ))?;
        Ok(PendingCheck {
            client: self.client.clone(),
            user: self.client.in_tenant(username),
            code,
            scanned: std::sync::Mutex::new(None),
        })
    }

    /// Everyone checked, in order, with how, where (as the person said)
    /// and the day: for showing "Checked in person, 15 Dec".
    pub async fn list(&self) -> Result<Vec<crate::Checked>> {
        self.client.open()?;
        Ok(self.client.inner.engine.lock().await.checked())
    }

    /// Block `username` (in this tenant), whom this phone's person checked.
    /// Nothing they send is opened or handed to the app any more, nothing
    /// is sent to them, and a message still on its way to them is not tried
    /// again. They are not told: to them it looks as if this phone were
    /// off. The phone's computer stops too, once it next hears from the
    /// phone. [`list`](Self::list) shows them as `blocked`. Only on a phone.
    pub async fn block(&self, username: &str) -> Result<()> {
        self.set_blocked(username, true).await
    }

    /// Undo [`block`](Self::block): they are checked as they were, with no
    /// new scan. What they sent meanwhile is lost, but for a message their
    /// phone is still trying to send.
    pub async fn unblock(&self, username: &str) -> Result<()> {
        self.set_blocked(username, false).await
    }

    /// Forget `username` (in this tenant), whom this phone's person checked,
    /// blocked or not. Nothing they send is opened any more, and to talk
    /// again both people check each other again. They are not told. The
    /// phone's computer forgets them too, once it next hears from the
    /// phone. Someone not checked stays so, and that is no error. If the
    /// save fails they are forgotten all the same, and a later save keeps it.
    /// Only on a phone.
    pub async fn remove(&self, username: &str) -> Result<()> {
        self.client.open()?;
        let user = self.client.in_tenant(username);
        let mut engine = self.client.inner.engine.lock().await;
        engine.forget_contact(&user)?;
        engine.save_now().await
    }

    async fn set_blocked(&self, username: &str, on: bool) -> Result<()> {
        self.client.open()?;
        let user = self.client.in_tenant(username);
        let mut engine = self.client.inner.engine.lock().await;
        engine.set_blocked(&user, on)?;
        engine.save_now().await
    }

    /// Start checking `username` (in this tenant) on a video call. Both
    /// people start within 10 minutes; while messages are received the
    /// phones swap what they need, and then [`CallCheck::numbers`] gives
    /// six numbers for one person to read aloud and the other to type into
    /// [`CallCheck::confirm`]. Refused for someone whose call check did not
    /// match: scan codes instead.
    pub async fn check_by_call(&self, username: &str) -> Result<CallCheck> {
        self.client.open()?;
        let user = self.client.in_tenant(username);
        self.client
            .inner
            .engine
            .lock()
            .await
            .start_call_check(&user)
            .await?;
        Ok(CallCheck {
            client: self.client.clone(),
            user,
        })
    }
}

/// A call check in progress, from [`ContactChecks::check_by_call`].
pub struct CallCheck {
    client: Client,
    user: String,
}

impl CallCheck {
    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The six numbers to read aloud, once both phones have swapped what
    /// they need; `None` before (and after the check ends).
    pub async fn numbers(&self) -> Result<Option<String>> {
        self.client.open()?;
        Ok(self
            .client
            .inner
            .engine
            .lock()
            .await
            .call_check_code(&self.user))
    }

    /// The numbers the other person read aloud, as typed (spaces and
    /// hyphens allowed). `Checked` keeps them as checked, saved before this
    /// returns; `TryAgain` lets the person type once more; `NoMatch` ends
    /// the check: "Something is wrong with this call. Meet up and scan
    /// codes instead."
    pub async fn confirm(&self, typed: &str) -> Result<CallOutcome> {
        self.client.open()?;
        let mut engine = self.client.inner.engine.lock().await;
        let outcome = engine.confirm_call_check(&self.user, typed)?;
        engine.save_now().await?;
        engine.send_waiting().await;
        engine.save_now().await?;
        Ok(outcome)
    }
}

/// This account's devices, from [`Client::devices`].
pub struct Devices {
    client: Client,
}

impl Devices {
    /// Add the computer whose code the person scanned ("Only add a
    /// computer that only you use."; on the scan screen, "Scan only the code
    /// on your own computer's screen."). The phone answers the computer; once
    /// the computer's answer has arrived (while messages are received),
    /// [`PendingLink::ready`] is true and the person types the numbers the
    /// computer shows into [`PendingLink::confirm`]. A code of another kind,
    /// or for another account, is refused as `invalidArgument`; on a
    /// computer, `needsPhone`.
    pub async fn add(&self, code: &str) -> Result<PendingLink> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .start_link(code)
            .await?;
        Ok(PendingLink {
            client: self.client.clone(),
        })
    }

    /// On the old phone, at "Move to a new phone": take the code the new phone
    /// shows ("Scan the code on your new phone."). Once the new phone has
    /// answered (while messages are received), [`PendingLink::ready`] is true
    /// and the person types the numbers the new phone shows into
    /// [`PendingLink::confirm`]; `Linked` then means this phone approved the
    /// move and sent its records. A computer's code is refused here as
    /// `invalidArgument`, as a new phone's is at [`add`](Self::add); on a
    /// computer, `needsPhone`.
    pub async fn move_to(&self, code: &str) -> Result<PendingLink> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .start_move(code)
            .await?;
        Ok(PendingLink {
            client: self.client.clone(),
        })
    }

    /// On the phone: keep the computer signed in for 14 days from today,
    /// signed with `account_key` (one face or finger). `invalidArgument`
    /// if there is no computer; on a computer, `needsPhone`.
    pub async fn keep_signed_in(&self, account_key: &dyn AccountSigner) -> Result<()> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .keep_computer_signed_in(account_key)
            .await
    }

    /// On the phone: remove the computer, signed with `account_key`. Every
    /// friend stops talking with it as soon as they see the change, and
    /// within 14 days by their own clock whatever the server does; the
    /// computer signs itself out. `invalidArgument` if there is none; on a
    /// computer, `needsPhone`.
    pub async fn remove(&self, account_key: &dyn AccountSigner) -> Result<()> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .remove_computer(account_key)
            .await
    }

    /// On the phone: show the secret words to back them up, once
    /// `account_key` has signed (one face or finger). Show
    /// [`Backup::words`], then have them typed back into
    /// [`Backup::confirm`]. `invalidArgument` if they are backed up already;
    /// on a computer, `needsPhone`.
    pub async fn back_up(&self, account_key: &dyn AccountSigner) -> Result<Backup> {
        self.client.open()?;
        let words = self
            .client
            .inner
            .engine
            .lock()
            .await
            .kept_words(account_key)?;
        Ok(Backup {
            client: self.client.clone(),
            words,
        })
    }

    /// What the Devices screen shows, in one read: on the phone, the computer
    /// it has (a line it always shows, so a computer someone else added cannot
    /// go unseen), whether to ask "Stay signed in on \[name\]?", and whether
    /// the words are backed up; on a computer, its
    /// [`ComputerState`](crate::ComputerState); on either, whether push is on.
    /// It also asks the directory, at most once a minute, whether the account
    /// moved away from this phone (then `moved`, and this client stops: "This
    /// phone isn't your account any more.") or whether the phone still lists
    /// this computer (else `Removed`, and it signs out here). A failed check
    /// changes nothing. `moved` is given again however often it is asked,
    /// though the client has stopped: the first answer may not have reached
    /// the app.
    pub async fn profile(&self) -> Result<Profile> {
        let mut engine = self.client.inner.engine.lock().await;
        if !engine.moved_away() {
            self.client.open()?;
            let _ = engine.check_moved().await;
            let _ = engine.check_still_listed().await;
        }
        let profile = Profile {
            moved: engine.moved_away(),
            computer: engine.linked_computer(),
            computer_state: engine.computer_state(),
            renewal_due: engine.renewal_due(),
            backup: engine.backup_state(),
            push: engine.push().is_some(),
        };
        drop(engine);
        if profile.moved {
            self.client.inner.closed.send_replace(true);
        }
        Ok(profile)
    }

    /// On the phone: set the password a computer signs in with,
    /// signed by `account_key` (one face or finger), `with` the
    /// password now ("Change password") or the 13 secret words as typed
    /// ("Forgot password?"). The words alone, or the phone alone, cannot.
    /// The computer, if there is one, is signed out by the same request, as
    /// by [`remove`](Self::remove), with the same one face or finger, and
    /// is added again with the new password. `true` if there was one. A
    /// refusal changes nothing; after `network` or `serverFailure` the
    /// password may be new and the computer still signed in: ask again, with
    /// the new password as the one now if the old one is refused. A wrong
    /// current password is `signInRefused` (`rateLimited` after too many,
    /// counted with sign-in), and so is a phone the account is no longer on;
    /// words that are not 13, have a
    /// word not on the list, or are not this account's card are
    /// `invalidArgument`, as is using them before the words are backed up;
    /// a weak `new` is `weakPassword`; on a computer, `needsPhone`.
    pub async fn change_password(
        &self,
        account_key: &dyn AccountSigner,
        with: &PasswordWith,
        new: &str,
    ) -> Result<bool> {
        self.client.open()?;
        let signer = &self.client.inner.signer;
        let outcome = match with {
            PasswordWith::Current(current) => {
                let mut engine = self.client.inner.engine.lock().await;
                engine
                    .change_password_by_phone(
                        &signer.handle,
                        &signer.username,
                        account_key,
                        current,
                        new,
                    )
                    .await
            }
            PasswordWith::Words(words) => {
                let card = parse_words(words)?;
                let mut engine = self.client.inner.engine.lock().await;
                engine
                    .reset_password_by_phone(
                        &signer.handle,
                        &signer.username,
                        account_key,
                        &card,
                        new,
                    )
                    .await
            }
        };
        signer.note_change(new, &outcome);
        outcome
    }

    /// On the phone, in Settings, "Make a new secret words card": `old` is the
    /// old card's 13 words as typed. Show the new words ([`NewWords::words`]),
    /// then have them typed back ([`NewWords::confirm`]). Needs the old card:
    /// with it lost, there is no new card ("You can make a new secret words
    /// card only with the old one."). Words that are not 13, have a word not
    /// on the list, or are not this account's card are refused as
    /// `invalidArgument`, and nothing changes; on a computer, `needsPhone`.
    pub async fn new_words(&self, old: &[String]) -> Result<NewWords> {
        self.client.open()?;
        let mut engine = self.client.inner.engine.lock().await;
        engine.refuse_on_computer()?;
        engine.refuse_before_backup()?;
        let old = parse_words(old)?;
        if !engine.holds_card(&old).await {
            return Err(Error::InvalidArgument("these are not your secret words"));
        }
        let (_, fresh) = engine.new_account_words();
        Ok(NewWords {
            client: self.client.clone(),
            old,
            fresh,
        })
    }

    /// On the phone: delete this account, for good and at once: the username,
    /// which nobody can use again, the devices, the messages waiting. `with`
    /// says how the person proves it is them. Ask them to confirm first.
    ///
    /// Once this returns, what this phone kept is wiped and this client has
    /// stopped: clear the app's own chats, pictures and settings of the
    /// account. If there is a computer, it stops working too.
    ///
    /// A wrong password is `signInRefused`; so is a phone the account is no
    /// longer on, and a server that does not let accounts be deleted, for the
    /// server refuses all of them in the same words (`rateLimited` after too
    /// many passwords, counted with sign-in). Words that are not 13, have a
    /// word not on the list, or are not this account's card are
    /// `invalidArgument`, as is using them before the words are backed up; an
    /// `account_key` that does not sign says why, as everywhere
    /// (`storeUnavailable` if the person cancelled, `deviceLockChanged` if
    /// their faces or fingers changed: ask for the password or the words
    /// then); on a computer, `needsPhone`. After any of these the account is
    /// as it was.
    ///
    /// After `network`, `serverFailure` or `state` the account may be deleted:
    /// this does not ask again by itself. The next
    /// [`Tenant::sign_in`] says: it signs in if the account is there, and is
    /// `accountDeleted`, with what this phone kept wiped, if it is not. A
    /// client left running finds out as it connects again, and gives
    /// `accountDeleted` from [`Messages::next`] once.
    pub async fn delete_account(&self, with: &DeleteWith) -> Result<()> {
        self.client.open()?;
        let card;
        let proof = match with {
            DeleteWith::AccountKey(key) => Proof::AccountKey(&**key),
            DeleteWith::Current(password) => Proof::Password(password),
            DeleteWith::Words(words) => {
                card = parse_words(words)?;
                Proof::Card(&card)
            }
        };
        let mut engine = self.client.inner.engine.lock().await;
        let deleted = Box::pin(engine.delete_account(proof)).await;
        self.client.stop_if_wiped(&engine);
        deleted
    }

    /// On the phone, each time a person opens the app (not when the app is
    /// woken in the background): tell the server so. It stops a request to
    /// delete this account that somebody made on the web page with the
    /// password. `true` if the person must be told: "Someone who knows your
    /// password asked to delete this account. Opening the app stopped it."
    /// Then call [`deletion_notice_shown`](Self::deletion_notice_shown); until
    /// then it is `true` each time.
    ///
    /// Only an answer means that the server has it. After an error, ask again,
    /// at the latest when the app is next opened. A server from before this is
    /// `network`; on a computer, `needsPhone`. For another account kept on
    /// this phone, [`Tenant::app_opened`].
    pub async fn app_opened(&self) -> Result<bool> {
        self.asking().await?.opened().await
    }

    /// On the phone: the person has seen the notice
    /// [`app_opened`](Self::app_opened) asked for. If this fails, the notice
    /// is asked for again.
    pub async fn deletion_notice_shown(&self) -> Result<()> {
        self.asking().await?.notice_shown().await
    }

    /// On the phone, for an app woken in the background: whether somebody
    /// asked, on the web page, to delete this account. It does not count as
    /// opening the app, so it stops nothing: if one is
    /// [`Waiting`](DeletionState::Waiting), show an alert that asks the person
    /// to open the app.
    pub async fn deletion_state(&self) -> Result<DeletionState> {
        use tacenta_transport::DeletionState as Told;
        Ok(match self.asking().await?.state().await? {
            Told::None => DeletionState::None,
            Told::Waiting { due } => DeletionState::Waiting {
                due: u32::try_from(due)
                    .map(crate::civil_date)
                    .map_err(|_| Error::Protocol("a due day out of range"))?,
            },
            Told::Stopped => DeletionState::Stopped,
        })
    }

    /// What asks about this account, apart from the engine: no other call
    /// waits for the answer.
    async fn asking(&self) -> Result<Asking<DefaultProvider>> {
        self.client.open()?;
        self.client.inner.engine.lock().await.asking_as_phone()
    }

    /// On a computer: sign out here. Nothing of the account stays on it,
    /// and this client shuts down; signing in again makes a new computer
    /// for the phone to add. Friends stop talking with this computer when
    /// the phone removes it or after 14 days. On a phone, `invalidArgument`:
    /// the phone is the account.
    pub async fn sign_out(&self) -> Result<()> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .sign_out_computer()
            .await?;
        self.client.inner.closed.send_replace(true);
        Ok(())
    }
}

/// What [`Devices::profile`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    /// On a phone: the account moved to another phone, and this client
    /// has stopped.
    pub moved: bool,
    /// On the phone: the computer its list names.
    pub computer: Option<Address>,
    /// On a computer: whether it is signed in. `None` on a phone.
    pub computer_state: Option<crate::ComputerState>,
    /// On the phone: show "Stay signed in on \[name\]?".
    pub renewal_due: bool,
    /// Whether the secret words are backed up (`BackedUp` on a computer).
    pub backup: crate::BackupState,
    /// Whether this device gave a push token the server took.
    pub push: bool,
}

/// What a new password is set with, in [`Devices::change_password`].
#[derive(Clone, Debug)]
pub enum PasswordWith {
    /// The password now.
    Current(String),
    /// The 13 secret words, as typed (each in full or its first four
    /// letters).
    Words(Vec<String>),
}

/// How a person proves that they want their account deleted, in
/// [`Devices::delete_account`]. No `Debug`: it holds a password or the words.
#[derive(Clone)]
pub enum DeleteWith {
    /// One face or finger: the account key this phone signed up with.
    AccountKey(Arc<dyn AccountSigner>),
    /// The password now.
    Current(String),
    /// The 13 secret words, as typed (each in full or its first four
    /// letters).
    Words(Vec<String>),
}

/// Whether somebody asked on the web page to delete the account, from
/// [`Devices::deletion_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeletionState {
    /// Nobody did.
    None,
    /// Somebody did, and unless a person opens the app before `due`
    /// (`YYYY-MM-DD`, UTC), the account is deleted that day.
    Waiting { due: String },
    /// A person opened the app and so stopped it. They have yet to be told
    /// ([`Devices::app_opened`]).
    Stopped,
}

/// A computer being added, from [`Devices::add`].
pub struct PendingLink {
    client: Client,
}

impl PendingLink {
    /// Whether the numbers can be typed: the computer has answered, or the
    /// link's time is over and typing any six digits says so.
    pub async fn ready(&self) -> Result<bool> {
        self.client.open()?;
        Ok(self.client.inner.engine.lock().await.link_ready())
    }

    /// The numbers the computer shows, as typed (spaces and hyphens
    /// allowed). `Linked`: the phone signed, with `account_key`, the new
    /// list naming the computer (in place of any other) and published it.
    /// `TryAgain`: let the person type once more. `Stopped`: they did not
    /// match twice, or were typed after ten minutes, and the link is over;
    /// the computer makes a new code. After an error, call it again with
    /// the same numbers.
    pub async fn confirm(
        &self,
        typed: &str,
        account_key: &dyn AccountSigner,
    ) -> Result<crate::LinkOutcome> {
        self.client.open()?;
        self.client
            .inner
            .engine
            .lock()
            .await
            .confirm_link(typed, account_key)
            .await
    }
}

/// Something to tell the person, from [`Client::alerts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    /// Names it for [`Client::acknowledge_alert`].
    pub id: String,
    /// `"listUpdateMissed"`: `user`'s devices changed and the change could
    /// not be fetched. `"computerAdded"`: `user` added a computer ("Sam
    /// added a computer. Not Sam? Tell Sam."). `"newPhone"`: `user` moved
    /// to a new phone with their secret words alone ("Sam has a new phone.
    /// Scan codes with Sam next time you're together, or on a video
    /// call." [Check now]); until then what is sent to them waits. A kind
    /// may be added: treat others as the first.
    pub kind: String,
    /// Who it is about, `tenant/username`.
    pub user: String,
}

impl From<crate::EngineAlert> for Alert {
    fn from(a: crate::EngineAlert) -> Self {
        let (kind, user) = match a.kind {
            crate::AlertKind::ListUpdateMissed { user } => ("listUpdateMissed", user),
            crate::AlertKind::ComputerAdded { user } => ("computerAdded", user),
            crate::AlertKind::NewPhone { user } => ("newPhone", user),
        };
        Alert {
            id: a.id.to_string(),
            kind: kind.to_owned(),
            user,
        }
    }
}

/// A check in progress: this user's code to show, and the other person's
/// code once scanned. Nothing is kept until [`confirm`](Self::confirm).
pub struct PendingCheck {
    client: Client,
    user: String,
    code: String,
    scanned: std::sync::Mutex<Option<tacenta_devicelist::SignedList>>,
}

impl PendingCheck {
    /// This user's code, for the other person to scan (`TACENTA-VERIFY:`).
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Who is being checked, `tenant/username`.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The other person's code as the camera read it. Refused, with the
    /// reason, if it is another kind of code, not signed by its account,
    /// for another server, or for someone else ("this code is for
    /// acme/bob"). Then show "This is really Sam." and ask to confirm.
    pub async fn scan(&self, text: &str) -> Result<()> {
        let list = self
            .client
            .inner
            .engine
            .lock()
            .await
            .read_check_code(text, &self.user)?;
        *self.scanned.lock().expect("check lock") = Some(list);
        Ok(())
    }

    /// The person confirmed it is them, and said whether they were
    /// together or on a video call (a note only): keep the scanned list,
    /// saved before this returns. Refused if nothing was scanned.
    pub async fn confirm(&self, met: crate::Met) -> Result<()> {
        let list = self
            .scanned
            .lock()
            .expect("check lock")
            .clone()
            .ok_or(Error::InvalidArgument("scan their code first"))?;
        self.client.open()?;
        let mut engine = self.client.inner.engine.lock().await;
        engine.check_contact_as(list, crate::CheckedBy::Scan, met)?;
        engine.save_now().await?;
        // What waited for them while they were held goes now (increment 13).
        engine.send_waiting().await;
        engine.save_now().await
    }
}

/// What the client keeps when a password change ends without an answer. A lost
/// answer cannot be made on demand over a real server, so the change is made
/// at the server directly and the client is told its own attempt failed the
/// way a lost answer fails.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    async fn tenant() -> Tenant {
        let server = tacenta_server::Server::bind(&tacenta_server::Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            close_tenant_lookup: true,
            open_tenant_signup: true,
            ..tacenta_server::Config::default()
        })
        .await
        .unwrap();
        let endpoints = crate::Endpoints {
            directory: server.directory_addr().unwrap(),
            relay: server.relay_addr().unwrap(),
            accounts: server.accounts_addr().unwrap(),
            provisioning: server.provisioning_addr().unwrap(),
        };
        tokio::spawn(server.serve());
        let mut admin = tacenta_transport::AccountConnection::connect(endpoints.accounts)
            .await
            .unwrap();
        let tacenta_accounts::AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None))
    }

    /// A keychain in memory, and the state file in a temporary directory of
    /// its own, as a device keeps them.
    struct MemoryStore(std::sync::atomic::AtomicU64);

    impl crate::SecureStore for MemoryStore {
        fn wrap_key(&self) -> std::result::Result<[u8; 32], crate::SecureStoreError> {
            Ok([0x5a; 32])
        }
        fn rollback_counter(&self) -> std::result::Result<u64, crate::SecureStoreError> {
            Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn bump_rollback_counter(&self) -> std::result::Result<u64, crate::SecureStoreError> {
            Ok(self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
    }

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kept() -> (Dir, Option<KeepState>) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Dir(std::env::temp_dir().join(format!(
            "tacenta-facade-unit-{}-{nanos}",
            std::process::id()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        let keep = KeepState {
            sink: std::sync::Arc::new(crate::FileStateSink::new(dir.0.join("state"))),
            store: std::sync::Arc::new(MemoryStore(std::sync::atomic::AtomicU64::new(0))),
        };
        (dir, Some(keep))
    }

    fn lost_answer() -> Error {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "the answer was lost",
        ))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_change_with_no_answer_the_client_still_signs_itself_in() {
        let tenant = tenant().await;
        tenant
            .sign_up_without_phone("alice", "alice old horse")
            .await
            .unwrap();
        let (_dir, keep) = kept();
        let alice = tenant
            .sign_in_without_phone("alice", "alice old horse", keep)
            .await
            .unwrap();
        let signer = &alice.inner.signer;

        // The server made the change; the client heard nothing back.
        signer
            .handle
            .change_password("alice", "alice old horse", "alice new horse")
            .await
            .unwrap();
        signer.note_change::<()>("alice new horse", &Err(lost_answer()));

        // Signing in again by itself (after a rollback, say), the stored
        // password is refused and the unconfirmed one is tried and kept.
        signer
            .sign_in()
            .await
            .expect("signed in with the new password");
        assert_eq!(signer.password.lock().unwrap().as_str(), "alice new horse");
        assert!(signer.unconfirmed.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_change_leaves_nothing_unconfirmed() {
        let tenant = tenant().await;
        tenant
            .sign_up_without_phone("alice", "alice old horse")
            .await
            .unwrap();
        let alice = tenant
            .sign_in_without_phone("alice", "alice old horse", None)
            .await
            .unwrap();
        let refused = alice
            .change_password("not alice's password", "alice new horse")
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), crate::ErrorKind::SignInRefused);
        let signer = &alice.inner.signer;
        assert!(signer.unconfirmed.lock().unwrap().is_none());
        assert_eq!(signer.password.lock().unwrap().as_str(), "alice old horse");
    }
}
