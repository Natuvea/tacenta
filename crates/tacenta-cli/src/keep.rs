//! Keeping this terminal signed in as the phone's computer (decision 0162,
//! increment 8). Its state is sealed under a key in the computer's security
//! chip: on Linux and Windows the TPM, opened with a PIN the chip limits
//! guesses on ([`TpmStore`]); on a Mac the Secure Enclave, opened with a
//! finger ([`TouchIdStore`]). Any other computer, or one whose chip cannot
//! hold the key, keeps nothing, as before: no weaker store is offered (G7).
//!
//! What is kept sits in one folder per server and name, under the CLI's
//! config folder (`computers/<hash>/`): the sealed state, the chip's
//! wrapped key, and the name of the keychain item that holds the rollback
//! counter. `--fresh` deletes the folder, and the next sign-in links this
//! terminal again.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use tacenta_client::{
    FileStateSink, KeepState, SecureStore, SecureStoreError, TouchIdStore, TpmStore,
    tpm_shortest_pin, valid_pin,
};
use zeroize::Zeroizing;

/// The sealed state, saved from the moment the password is accepted, so also
/// by a run that showed a code nobody scanned.
const STATE_FILE: &str = "state";
/// The keychain item the rollback counter is kept under.
const SERVICE_FILE: &str = "service";
/// The chip's files.
const CHIP_DIR: &str = "chip";
/// Wrong PINs allowed in one run before it stops and says what to do.
const PIN_TRIES: usize = 3;

pub(crate) enum Keep {
    /// Kept under the chip.
    Kept(KeepState),
    /// Nothing is kept, and why, in words for the person.
    Nothing(String),
}

type Store = Arc<dyn SecureStore + Send + Sync>;

/// This computer's TPM and the person at the keyboard, as [`open_with_pin`]
/// uses them; tests put their own in.
struct Pins<'a> {
    /// The shortest PIN the chip takes.
    shortest: &'a dyn Fn() -> Result<usize, SecureStoreError>,
    /// The store in a folder, under a keychain item name, opened with a PIN.
    store: &'a dyn Fn(&Path, &str, &str) -> Result<Store, SecureStoreError>,
    /// Ask for a PIN without showing it.
    ask: &'a dyn Fn(&str) -> Result<Zeroizing<String>, String>,
}

/// The folder for this server and name.
pub(crate) fn folder(deployment: &[u8], name: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(b"tacenta-cli computer v1\0");
    h.update((deployment.len() as u32).to_be_bytes());
    h.update(deployment);
    h.update(name.trim().to_lowercase().as_bytes());
    let digest = h.finalize();
    let tag: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    crate::config::base().join("computers").join(tag)
}

/// Open what this computer keeps for `name` on this server, asking for the
/// PIN, or say why nothing can be kept. `fresh` forgets what was kept.
pub(crate) fn open(deployment: &[u8], name: &str, fresh: bool) -> Result<Keep, String> {
    let dir = folder(deployment, name);
    if fresh {
        forget(&dir)?;
    }
    if cfg!(target_os = "macos") {
        return open_with_finger(&dir, &|chip, service| {
            Ok(Arc::new(TouchIdStore::new(chip, service)?))
        });
    }
    open_with_pin(
        &dir,
        &Pins {
            shortest: &tpm_shortest_pin,
            store: &|chip, service, pin| Ok(Arc::new(TpmStore::new(chip, service, pin)?)),
            ask: &ask_pin,
        },
    )
}

/// Linux and Windows: the key in the TPM, used with a PIN.
fn open_with_pin(dir: &Path, pins: &Pins) -> Result<Keep, String> {
    let again = is_kept(dir)?;
    let shortest = match (pins.shortest)() {
        Ok(n) => n,
        // A kept sign-in the chip can't open now is not given up for a new
        // computer: that would take its place on the phone.
        Err(e) if again => return Err(cannot_open_now(&e.to_string())),
        Err(e) => return Ok(Keep::Nothing(not_now(&e))),
    };
    if !again {
        // A run that stopped before its first save may have left a chip key
        // under a PIN nobody remembers: start clean.
        if let Err(e) = forget(dir) {
            return Ok(Keep::Nothing(e));
        }
    }
    let service = match service(dir) {
        Err(e) if !again => return Ok(Keep::Nothing(e)),
        other => other?,
    };
    let mut tries = 0;
    let store = loop {
        let pin = if again {
            let pin = (pins.ask)("  your PIN for this computer: ")?;
            if !valid_pin(&pin) {
                // Not sent to the chip, so it costs no guess.
                eprintln!("  a PIN is 6 to 32 digits, numbers only. Try again.");
                continue;
            }
            pin
        } else {
            choose_pin(shortest, pins.ask)?
        };
        let store = (pins.store)(&dir.join(CHIP_DIR), &service, &pin).map_err(|e| e.to_string())?;
        match open_key(&*store) {
            Ok(()) => break store,
            // Nothing was kept, so nothing is lost: this run only. One such
            // refusal is a computer with a chip but no keyring, as over ssh.
            Err(e) if !again => return Ok(Keep::Nothing(not_now(&e))),
            Err(SecureStoreError::Unavailable(r)) if r == "wrongPin" => {
                tries += 1;
                if tries >= PIN_TRIES {
                    return Err(format!(
                        "that PIN is wrong. The chip counts wrong PINs, so this stops here. \
                         If you forgot it, run this again with --fresh: your phone adds \
                         this computer again{}.",
                        lost_note()
                    ));
                }
                eprintln!("  that PIN is wrong. Try again.");
            }
            Err(SecureStoreError::Unavailable(r)) if r == "pinLocked" => {
                return Err(format!(
                    "this computer's chip has stopped taking PINs for a while, after too many \
                     wrong ones. Try again later, or run this again with --fresh: your phone \
                     adds this computer again{}.",
                    lost_note()
                ));
            }
            Err(SecureStoreError::Unavailable(r)) if r.starts_with("keyringLocked") => {
                return Err(cannot_open_now(KEYRING));
            }
            Err(e) => return Err(cannot_open_now(&e.to_string())),
        }
    };
    Ok(Keep::Kept(KeepState {
        sink: Arc::new(FileStateSink::new(dir.join(STATE_FILE))),
        store,
    }))
}

/// A Mac: the key in its Secure Enclave, used after a finger.
fn open_with_finger(
    dir: &Path,
    store: &dyn Fn(&Path, &str) -> Result<Store, SecureStoreError>,
) -> Result<Keep, String> {
    let again = is_kept(dir)?;
    if !again && let Err(e) = forget(dir) {
        return Ok(Keep::Nothing(e));
    }
    let service = match service(dir) {
        Err(e) if !again => return Ok(Keep::Nothing(e)),
        other => other?,
    };
    let store = store(&dir.join(CHIP_DIR), &service).map_err(|e| e.to_string())?;
    if again {
        eprintln!("  touch the sensor to open your saved sign-in.");
    } else {
        eprintln!("  touch the sensor: this Mac keeps you signed in, and asks for your");
        eprintln!("  finger each time it opens.");
    }
    match open_key(&*store) {
        Ok(()) => {}
        Err(SecureStoreError::Unavailable(r)) if r.starts_with("keyringLocked") => {
            return match again {
                true => Err(format!("{MAC_KEYCHAIN}, then run this again.")),
                false => Ok(Keep::Nothing(MAC_KEYCHAIN.into())),
            };
        }
        // The first time nothing was kept, so nothing is lost: this run only.
        Err(SecureStoreError::DeviceNotSecureEnough(reason)) if !again => {
            return Ok(Keep::Nothing(mac_why(&reason)));
        }
        Err(SecureStoreError::Unavailable(_)) if !again => {
            return Ok(Keep::Nothing(
                "Touch ID wasn't used (it needs you at this Mac)".into(),
            ));
        }
        Err(e) if !again => {
            return Ok(Keep::Nothing(format!(
                "this Mac's chip can't be used now ({e})"
            )));
        }
        Err(SecureStoreError::Unavailable(r)) if r == "cancelled" => {
            return Err(
                "Touch ID wasn't used, so nothing was opened. Run this again at \
                        this Mac."
                    .into(),
            );
        }
        Err(SecureStoreError::Unavailable(r)) if r == "fingerLocked" => {
            return Err(
                "Touch ID has stopped taking fingers after too many tries. Unlock \
                        your Mac with its password, then run this again."
                    .into(),
            );
        }
        Err(SecureStoreError::DeviceNotSecureEnough(_)) => {
            return Err(cannot_open_now("Touch ID can't be used"));
        }
        Err(SecureStoreError::DeviceLockChanged) => {
            return Err(format!(
                "the fingers on this Mac changed, so the key to your saved sign-in no \
                 longer works. Run this again with --fresh: your phone adds this \
                 computer again{}.",
                lost_note()
            ));
        }
        Err(e) => {
            return Err(format!(
                "this Mac's saved sign-in can't be opened ({e}). If you added or removed \
                 a finger since it was saved, run this again with --fresh: your phone \
                 adds this computer again{}.",
                lost_note()
            ));
        }
    }
    Ok(Keep::Kept(KeepState {
        sink: Arc::new(FileStateSink::new(dir.join(STATE_FILE))),
        store,
    }))
}

/// Ask the chip for its key, then the keyring for the counter: with a key
/// made before, only the counter shows that the keyring is locked.
fn open_key(store: &dyn SecureStore) -> Result<(), SecureStoreError> {
    store.wrap_key()?;
    store.rollback_counter().map(|_| ())
}

/// The reasons [`TouchIdStore`] gives, in words for the person.
fn mac_why(reason: &str) -> String {
    if reason.starts_with("noSecureEnclave") {
        "this Mac can't make the key it needs".into()
    } else if reason == "noTouchId" {
        "this Mac needs Touch ID, with a finger set up, to keep you signed in".into()
    } else {
        format!("this Mac's chip can't hold the key ({reason})")
    }
}

/// A kept sign-in that can't be opened now: say so, rather than sign in as
/// a new computer that would take its place on the phone.
fn cannot_open_now(why: &str) -> String {
    format!(
        "this computer's saved sign-in can't be opened right now ({why}). Try again \
         when it can be, or run this again with --fresh: your phone adds this computer \
         again{}.",
        lost_note()
    )
}

fn lost_note() -> &'static str {
    ", and what was kept here is lost"
}

const KEYRING: &str = "your keyring is locked or not running. Sign in on the computer's own screen, \
                       not over ssh, and unlock it";

const MAC_KEYCHAIN: &str =
    "your Mac's login keychain is locked. Unlock it in the Keychain Access app";

/// Why the TPM can't keep a first sign-in, in words for the person.
fn not_now(e: &SecureStoreError) -> String {
    match e {
        SecureStoreError::DeviceNotSecureEnough(reason) => why(reason),
        SecureStoreError::Unavailable(r) if r.starts_with("keyringLocked") => KEYRING.into(),
        e => format!("this computer can't hold the key now ({e})"),
    }
}

/// The reasons [`TpmStore`] gives, in words for the person.
fn why(reason: &str) -> String {
    match reason {
        "noTpm" => "this computer has no security chip (TPM 2.0)".into(),
        "tpmNotAllowed" => "you aren't allowed to use this computer's security chip. The person \
                            who looks after it can run Tacenta's TPM setup once"
            .into(),
        "addonMissing" => {
            "a program it needs isn't installed: tpm2-tools, or secret-tool from libsecret".into()
        }
        "tpmChecksFailed" => {
            "this computer's security chip isn't set up to limit PIN guesses".into()
        }
        "softwareTpm" => "this computer's security chip is a software one, as in most virtual \
                          machines"
            .into(),
        "unsupportedSystem" => "this kind of computer can't keep you signed in yet".into(),
        other => format!("this computer's security chip can't hold the key ({other})"),
    }
}

/// The keychain item name, made once per folder.
fn service(dir: &Path) -> Result<String, String> {
    let path = dir.join(SERVICE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(s) if is_service(s.trim()) => return Ok(s.trim().to_owned()),
        Ok(_) => return Err(format!("{} is not what this CLI wrote", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    }
    let mut id = [0u8; 8];
    rand::fill(&mut id);
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let name = format!("com.tacenta.cli.{hex}");
    make_dir(dir)?;
    write_owner_only(&path, name.as_bytes())?;
    Ok(name)
}

fn is_service(s: &str) -> bool {
    s.strip_prefix("com.tacenta.cli.")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a sign-in is kept in `dir`. Only "not there" means no: one that
/// can't be looked at now is not taken for none, which would delete its key.
fn is_kept(dir: &Path) -> Result<bool, String> {
    let path = dir.join(STATE_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        // Under something that isn't a folder there is nothing either.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(format!("could not look at {}: {e}", path.display())),
    }
}

/// Delete the folder. Its counter item stays in the keychain, unused: a
/// fresh folder gets a new one.
fn forget(dir: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not delete {}: {e}", dir.display())),
    }
}

fn choose_pin(
    shortest: usize,
    ask: &dyn Fn(&str) -> Result<Zeroizing<String>, String>,
) -> Result<Zeroizing<String>, String> {
    eprintln!("  choose a PIN for this computer: {shortest} digits or more. The security");
    eprintln!("  chip only allows a few wrong ones, so it can be short.");
    loop {
        let pin = ask("  new PIN: ")?;
        if !valid_pin(&pin) || pin.len() < shortest {
            eprintln!("  use {shortest} to 32 digits, numbers only.");
            continue;
        }
        if *ask("  the same PIN again: ")? != *pin {
            eprintln!("  those don't match. Try again.");
            continue;
        }
        return Ok(pin);
    }
}

/// Wiped from memory when dropped.
fn ask_pin(prompt: &str) -> Result<Zeroizing<String>, String> {
    let typed = Zeroizing::new(
        rpassword::prompt_password(prompt).map_err(|e| format!("could not read the PIN: {e}"))?,
    );
    Ok(Zeroizing::new(typed.trim().to_owned()))
}

fn make_dir(dir: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("could not make {}: {e}", dir.display()))
}

fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    o.open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("could not write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder under the system's temporary one, deleted when dropped.
    struct Temp(PathBuf);

    impl Temp {
        /// `saved`: as a run that signed in leaves it, with a state file, the
        /// chip's file and the keychain item's name.
        fn new(saved: bool) -> Temp {
            let mut id = [0u8; 8];
            rand::fill(&mut id);
            let dir = std::env::temp_dir()
                .join(format!("tacenta-cli-keep-{:016x}", u64::from_ne_bytes(id)));
            if saved {
                std::fs::create_dir_all(dir.join(CHIP_DIR)).unwrap();
                std::fs::write(dir.join(STATE_FILE), b"sealed").unwrap();
                std::fs::write(dir.join(CHIP_DIR).join("key"), b"wrapped").unwrap();
                std::fs::write(dir.join(SERVICE_FILE), SAVED_SERVICE).unwrap();
            }
            Temp(dir)
        }

        /// Everything a saved sign-in needs is still there, unchanged.
        fn untouched(&self) -> bool {
            let is = |p: PathBuf, want: &[u8]| std::fs::read(p).is_ok_and(|b| b == want);
            is(self.0.join(STATE_FILE), b"sealed")
                && is(self.0.join(CHIP_DIR).join("key"), b"wrapped")
                && is(self.0.join(SERVICE_FILE), SAVED_SERVICE.as_bytes())
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    const SAVED_SERVICE: &str = "com.tacenta.cli.0123456789abcdef";

    /// A store that opens, or refuses so. As in a real one with its key
    /// made, a locked keyring shows only when the counter is asked for.
    struct Fake(Option<fn() -> SecureStoreError>);

    impl SecureStore for Fake {
        fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
            match self.0.map(|refuse| refuse()) {
                Some(SecureStoreError::Unavailable(r)) if r.starts_with("keyringLocked") => {
                    Ok([7; 32])
                }
                Some(e) => Err(e),
                None => Ok([7; 32]),
            }
        }
        fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
            self.0.map_or(Ok(0), |refuse| Err(refuse()))
        }
        fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
            Ok(1)
        }
    }

    /// Every way a chip can refuse, whichever chip it is.
    const REFUSALS: [fn() -> SecureStoreError; 10] = [
        || SecureStoreError::DeviceNotSecureEnough("noTouchId".into()),
        || SecureStoreError::DeviceNotSecureEnough("noTpm".into()),
        || SecureStoreError::DeviceLockChanged,
        || SecureStoreError::Unavailable("cancelled".into()),
        || SecureStoreError::Unavailable("fingerLocked".into()),
        || SecureStoreError::Unavailable("fingerNotMatched".into()),
        || SecureStoreError::Unavailable("pinLocked".into()),
        || SecureStoreError::Unavailable("touchIdFailed: x -3".into()),
        || SecureStoreError::Unavailable("keyringLocked: no session bus".into()),
        || SecureStoreError::Backend("the rollback counter is missing".into()),
    ];

    /// Run [`open_with_pin`] with `typed` PINs, one per question, and a store
    /// that takes only `right`: what came of it, the questions asked, and the
    /// PINs that reached the chip.
    fn with_pins(
        dir: &Path,
        shortest: fn() -> Result<usize, SecureStoreError>,
        typed: &[&str],
        right: &'static str,
        refuse: Option<fn() -> SecureStoreError>,
    ) -> (Result<Keep, String>, usize, Vec<String>) {
        let asked = std::cell::Cell::new(0);
        let sent = std::cell::RefCell::new(Vec::new());
        let out = open_with_pin(
            dir,
            &Pins {
                shortest: &shortest,
                store: &|_, _, pin| {
                    sent.borrow_mut().push(pin.to_owned());
                    let wrong: fn() -> SecureStoreError =
                        || SecureStoreError::Unavailable("wrongPin".into());
                    Ok(Arc::new(Fake(if pin == right {
                        refuse
                    } else {
                        Some(wrong)
                    })))
                },
                ask: &|_| {
                    let n = asked.get();
                    asked.set(n + 1);
                    typed
                        .get(n)
                        .map(|p| Zeroizing::new((*p).to_owned()))
                        .ok_or("no more typing".into())
                },
            },
        );
        (out, asked.get(), sent.into_inner())
    }

    fn six() -> Result<usize, SecureStoreError> {
        Ok(6)
    }

    /// A kept sign-in the chip refuses is never given up for a new computer,
    /// which would take its place on the phone: the run stops, and what was
    /// kept is untouched.
    #[test]
    fn a_saved_sign_in_is_never_given_up() {
        for refuse in REFUSALS {
            let t = Temp::new(true);
            let out = open_with_finger(&t.0, &|_, _| Ok(Arc::new(Fake(Some(refuse)))));
            assert!(out.is_err(), "finger: {}", refuse());
            assert!(t.untouched(), "finger: {}", refuse());

            let t = Temp::new(true);
            let (out, ..) = with_pins(&t.0, six, &["123456"], "123456", Some(refuse));
            assert!(out.is_err(), "PIN: {}", refuse());
            assert!(t.untouched(), "PIN: {}", refuse());
        }
        // The chip can't even be asked for its shortest PIN.
        for shortest in [
            (|| Err(SecureStoreError::DeviceNotSecureEnough("noTpm".into()))) as fn() -> _,
            || Err(SecureStoreError::Unavailable("busy".into())),
        ] {
            let t = Temp::new(true);
            let (out, asked, _) = with_pins(&t.0, shortest, &[], "", None);
            assert!(out.is_err());
            assert_eq!(asked, 0);
            assert!(t.untouched());
        }
    }

    /// With nothing kept, nothing can be lost: a computer that can't keep the
    /// key still signs in, for this run only, whatever the refusal.
    #[test]
    fn a_first_run_the_chip_refuses_still_signs_in_once() {
        for refuse in REFUSALS {
            let t = Temp::new(false);
            let out = open_with_finger(&t.0, &|_, _| Ok(Arc::new(Fake(Some(refuse)))));
            assert!(matches!(out, Ok(Keep::Nothing(_))), "finger: {}", refuse());

            let t = Temp::new(false);
            let (out, ..) = with_pins(&t.0, six, &["123456", "123456"], "123456", Some(refuse));
            assert!(matches!(out, Ok(Keep::Nothing(_))), "PIN: {}", refuse());
        }
        for shortest in [
            (|| Err(SecureStoreError::DeviceNotSecureEnough("noTpm".into()))) as fn() -> _,
            || Err(SecureStoreError::Unavailable("busy".into())),
        ] {
            let t = Temp::new(false);
            let (out, asked, _) = with_pins(&t.0, shortest, &[], "", None);
            assert!(matches!(out, Ok(Keep::Nothing(_))));
            assert_eq!(asked, 0);
        }
    }

    /// Opened, a saved sign-in keeps its state and its keychain item's name.
    #[test]
    fn a_saved_sign_in_opens_with_what_it_kept() {
        let t = Temp::new(true);
        let service = std::cell::RefCell::new(String::new());
        let out = open_with_finger(&t.0, &|chip, s| {
            assert_eq!(chip, t.0.join(CHIP_DIR));
            *service.borrow_mut() = s.to_owned();
            Ok(Arc::new(Fake(None)))
        });
        assert!(matches!(out, Ok(Keep::Kept(_))));
        assert_eq!(*service.borrow(), SAVED_SERVICE);
        assert!(t.untouched());

        let (out, asked, _) = with_pins(&t.0, six, &["123456"], "123456", None);
        let Ok(Keep::Kept(keep)) = out else {
            panic!("the right PIN opens it");
        };
        assert_eq!(asked, 1);
        assert_eq!(keep.store.wrap_key().unwrap(), [7; 32]);
        assert_eq!(keep.sink.load().unwrap().unwrap(), b"sealed");
        assert!(t.untouched());
    }

    /// A run that stopped before its first save left a chip key under a PIN
    /// nobody remembers: it goes, and the next run has a counter of its own.
    #[test]
    fn a_half_made_sign_in_starts_clean() {
        for finger in [true, false] {
            let t = Temp::new(true);
            std::fs::remove_file(t.0.join(STATE_FILE)).unwrap();
            let out = if finger {
                open_with_finger(&t.0, &|_, _| Ok(Arc::new(Fake(None))))
            } else {
                with_pins(&t.0, six, &["123456", "123456"], "123456", None).0
            };
            assert!(matches!(out, Ok(Keep::Kept(_))));
            assert!(!t.0.join(CHIP_DIR).exists());
            let service = std::fs::read_to_string(t.0.join(SERVICE_FILE)).unwrap();
            assert!(is_service(&service));
            assert_ne!(service, SAVED_SERVICE);
        }
    }

    /// The chip counts wrong PINs, so this stops after three; what can't be a
    /// PIN is not sent, and costs no guess.
    #[test]
    fn three_wrong_pins_stop_the_run() {
        let t = Temp::new(true);
        let typed = ["111111", "12ab", "222222", "", "333333", "444444"];
        let (out, asked, sent) = with_pins(&t.0, six, &typed, "444444", None);
        assert!(out.is_err_and(|e| e.contains("--fresh")));
        assert_eq!(sent, ["111111", "222222", "333333"]);
        assert_eq!(asked, 5);
        assert!(t.untouched());
        // The third try still opens it.
        let (out, ..) = with_pins(&t.0, six, &["1111111", "222222", "444444"], "444444", None);
        assert!(matches!(out, Ok(Keep::Kept(_))));
    }

    /// A new PIN is long enough for the chip, numbers only, and typed twice.
    #[test]
    fn a_new_pin_is_checked_before_the_chip_sees_it() {
        let t = Temp::new(false);
        let typed = [
            "1234567", "1234567", "123456ab", "123456ab", "12345678", "87654321", "12345678",
            "12345678",
        ];
        let (out, asked, sent) = with_pins(&t.0, || Ok(8), &typed, "12345678", None);
        assert!(matches!(out, Ok(Keep::Kept(_))));
        assert_eq!(asked, typed.len());
        assert_eq!(sent, ["12345678"]);
    }

    /// A sign-in that can't be looked at is not taken for none. A first run
    /// that can't write its folder still signs in, for this run only.
    #[cfg(unix)]
    #[test]
    fn a_folder_in_the_way_deletes_nothing_and_blocks_nobody() {
        // The state is a link to where it can't be read just now.
        let t = Temp::new(true);
        std::fs::remove_file(t.0.join(STATE_FILE)).unwrap();
        std::os::unix::fs::symlink("/nowhere/state", t.0.join(STATE_FILE)).unwrap();
        let out = open_with_finger(&t.0, &|_, _| {
            Ok(Arc::new(Fake(Some(|| {
                SecureStoreError::Unavailable("cancelled".into())
            }))))
        });
        assert!(out.is_err());
        assert!(t.0.join(CHIP_DIR).join("key").exists());

        // A file where the folder's parent should be.
        let t = Temp::new(true);
        let under = t.0.join(STATE_FILE).join("folder");
        let out = open_with_finger(&under, &|_, _| Ok(Arc::new(Fake(None))));
        assert!(matches!(out, Ok(Keep::Nothing(_))));
        assert!(t.untouched());

        // A first run in a folder that can't be written.
        use std::os::unix::fs::PermissionsExt as _;
        let t = Temp::new(false);
        std::fs::create_dir(&t.0).unwrap();
        std::fs::create_dir(t.0.join("shut")).unwrap();
        std::fs::write(t.0.join("shut").join(STATE_FILE), b"sealed").unwrap();
        let shut = |m| {
            let p = std::fs::Permissions::from_mode(m);
            std::fs::set_permissions(t.0.join("shut"), p).unwrap();
        };
        shut(0o000);
        // Root looks anywhere.
        if std::fs::symlink_metadata(t.0.join("shut").join(STATE_FILE)).is_err() {
            assert!(is_kept(&t.0.join("shut")).is_err(), "can't tell is not no");
        }
        shut(0o700);
        let mode = |m| std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        let dir = t.0.join("computer");
        // Root writes anywhere, so nothing is in its way.
        if std::fs::create_dir(t.0.join("probe")).is_err() {
            let out = open_with_finger(&dir, &|_, _| Ok(Arc::new(Fake(None))));
            assert!(matches!(out, Ok(Keep::Nothing(_))));
            let (out, ..) = with_pins(&dir, six, &[], "", None);
            assert!(matches!(out, Ok(Keep::Nothing(_))));
        }
        mode(0o700);
    }

    /// Deleting the folder is what `--fresh` does; nothing to delete is fine.
    #[test]
    fn forgetting_deletes_what_was_kept() {
        let t = Temp::new(true);
        forget(&t.0).unwrap();
        assert!(!t.0.exists());
        forget(&t.0).unwrap();
        // What can't be deleted is said, not passed over.
        std::fs::write(&t.0, b"not a folder").unwrap();
        assert!(forget(&t.0).is_err());
        std::fs::remove_file(&t.0).unwrap();
    }

    /// Why the run stopped or keeps nothing, for a saved sign-in or a first
    /// one.
    fn words(finger: bool, saved: bool, refuse: fn() -> SecureStoreError) -> String {
        let t = Temp::new(saved);
        let out = if finger {
            open_with_finger(&t.0, &|_, _| Ok(Arc::new(Fake(Some(refuse)))))
        } else {
            with_pins(&t.0, six, &["123456", "123456"], "123456", Some(refuse)).0
        };
        match out {
            Err(why) | Ok(Keep::Nothing(why)) => why,
            Ok(Keep::Kept(_)) => panic!("refused, yet kept"),
        }
    }

    /// `--fresh` loses the saved sign-in, so it is offered only where it is
    /// a way out: not when trying again, or unlocking the Mac, is enough.
    #[test]
    fn starting_afresh_is_offered_only_when_it_helps() {
        type Refuse = fn() -> SecureStoreError;
        // The store, its refusal, words the reason carries, and whether
        // `--fresh` is offered.
        let cases: [(bool, Refuse, &str, bool); 8] = [
            (
                true,
                || SecureStoreError::DeviceLockChanged,
                "the fingers on this Mac changed",
                true,
            ),
            (
                true,
                || SecureStoreError::Unavailable("cancelled".into()),
                "Run this again",
                false,
            ),
            (
                true,
                || SecureStoreError::Unavailable("fingerLocked".into()),
                "Unlock",
                false,
            ),
            (
                true,
                || SecureStoreError::Unavailable("touchIdFailed: x -3".into()),
                "a finger",
                true,
            ),
            (
                true,
                || SecureStoreError::DeviceNotSecureEnough("noTouchId".into()),
                "Try again",
                true,
            ),
            (
                false,
                || SecureStoreError::Unavailable("pinLocked".into()),
                "stopped taking PINs",
                true,
            ),
            (
                false,
                || SecureStoreError::Unavailable("keyringLocked: no session bus".into()),
                "your keyring is locked",
                true,
            ),
            (
                true,
                || SecureStoreError::Unavailable("keyringLocked: the Keychain is locked".into()),
                "login keychain is locked",
                false,
            ),
        ];
        for (finger, refuse, says, fresh) in cases {
            let why = words(finger, true, refuse);
            assert!(why.contains(says), "{why}");
            assert_eq!(why.contains("--fresh"), fresh, "{why}");
            // Whoever is told of it is told what it costs.
            assert_eq!(why.contains("is lost"), fresh, "{why}");
            // A first run has nothing to start afresh from.
            assert!(!words(finger, false, refuse).contains("--fresh"));
        }
        assert!(
            words(true, false, || SecureStoreError::Unavailable(
                "cancelled".into()
            ))
            .contains("Touch ID wasn't used")
        );
        assert!(
            words(true, false, || SecureStoreError::DeviceNotSecureEnough(
                "noTouchId".into()
            ))
            .contains("needs Touch ID")
        );
        assert!(
            words(false, false, || SecureStoreError::DeviceNotSecureEnough(
                "noTpm".into()
            ))
            .contains("no security chip")
        );
        assert!(
            words(false, false, || SecureStoreError::Unavailable(
                "keyringLocked: no session bus".into()
            ))
            .contains("your keyring is locked")
        );
        assert!(
            words(true, false, || SecureStoreError::Unavailable(
                "keyringLocked: the Keychain is locked".into()
            ))
            .contains("login keychain is locked")
        );
    }

    /// The name is made once, and one this CLI did not write is refused.
    #[test]
    fn the_keychain_name_is_made_once() {
        let t = Temp::new(false);
        let name = service(&t.0).unwrap();
        assert!(is_service(&name));
        assert_eq!(service(&t.0).unwrap(), name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&t.0), 0o700);
            assert_eq!(mode(&t.0.join(SERVICE_FILE)), 0o600);
        }
        std::fs::write(t.0.join(SERVICE_FILE), "com.example.other").unwrap();
        assert!(service(&t.0).is_err());
        // One that can't be read is not taken as missing.
        std::fs::remove_file(t.0.join(SERVICE_FILE)).unwrap();
        std::fs::create_dir(t.0.join(SERVICE_FILE)).unwrap();
        assert!(service(&t.0).is_err_and(|e| e.contains("could not read")));
    }

    #[test]
    fn a_folder_per_server_and_name() {
        let a = folder(b"server-a", "sam");
        assert_eq!(a, folder(b"server-a", " Sam "));
        assert_ne!(a, folder(b"server-b", "sam"));
        assert_ne!(a, folder(b"server-a", "sami"));
        // The length is in the hash, so the parts can't slide into each other.
        assert_ne!(folder(b"ab", "c"), folder(b"a", "bc"));
    }

    #[test]
    fn only_a_service_name_this_cli_makes() {
        assert!(is_service("com.tacenta.cli.0123456789abcdef"));
        assert!(!is_service("com.tacenta.cli.0123"));
        assert!(!is_service("com.example.other.0123456789abcdef"));
        assert!(!is_service("com.tacenta.cli.0123456789abcdeg"));
    }

    #[test]
    fn every_reason_has_words() {
        for r in [
            "noTpm",
            "tpmNotAllowed",
            "addonMissing",
            "tpmChecksFailed",
            "softwareTpm",
            "unsupportedSystem",
        ] {
            assert!(!why(r).contains(r), "{r} has no words of its own");
        }
        for r in ["noSecureEnclave: x 1", "noTouchId"] {
            assert!(!mac_why(r).contains(r), "{r} has no words of its own");
        }
    }
}
