//! A computer's store key in its TPM security chip. See [`TpmStore`].

use crate::secure_store::{SecureStore, SecureStoreError};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[cfg_attr(not(windows), allow(dead_code))]
mod tbs;

/// The fewest and most digits a PIN may have. Thirty-two is the most a chip
/// takes as a key's password (a SHA-256 digest's length).
const MIN_PIN: usize = 6;
const MAX_PIN: usize = 32;
/// The longest PIN a chip may ask for. A chip that would need more allows
/// so many guesses that its limit is all but off.
const LONGEST_REQUIRED_PIN: usize = 8;

/// What the chip's wrapping key is the HMAC of.
const LABEL: &[u8] = b"tacenta:state-wrap-key:v1";
/// The chip's key, wrapped by the chip: a four-byte big-endian length, the
/// public part, then the private part. One file, so it appears whole or not
/// at all.
const KEY_FILE: &str = "tpm-key.v1";

/// The chip's dictionary-attack settings, as it reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) lockout_auth_set: bool,
    pub(crate) owner_auth_set: bool,
    pub(crate) in_lockout: bool,
    pub(crate) max_auth_fail: u64,
    pub(crate) lockout_interval: u64,
    /// `TPM2_PT_MANUFACTURER`: four ASCII letters as a big-endian number.
    pub(crate) manufacturer: u32,
}

/// The maker code of the software TPMs in common use (swtpm, which virtual
/// machines use, and IBM's reference simulator), with and without its
/// trailing space. IBM makes no TPM for personal computers.
const SOFTWARE_MAKERS: [u32; 2] = [0x4942_4D00, 0x4942_4D20];

impl Limits {
    /// The fewest digits a PIN needs on this chip so that guessing it takes
    /// ten years on average: at most 10^n / 20 guesses a year for n digits
    /// (50,000 for six, 500,000 for seven). `None` if even
    /// [`LONGEST_REQUIRED_PIN`] digits would not, or the limit is off.
    pub(crate) fn shortest_pin(&self) -> Option<usize> {
        if self.max_auth_fail == 0 || self.lockout_interval == 0 {
            return None;
        }
        let a_year = self
            .max_auth_fail
            .saturating_add(365 * 24 * 3600 / self.lockout_interval);
        (MIN_PIN..=LONGEST_REQUIRED_PIN).find(|&n| a_year <= 10u64.pow(n as u32) / 20)
    }

    /// Why these settings are refused, or `None` if they are good enough.
    pub(crate) fn refusal(&self) -> Option<&'static str> {
        if SOFTWARE_MAKERS.contains(&self.manufacturer) {
            return Some("softwareTpm");
        }
        if !self.lockout_auth_set || self.owner_auth_set {
            return Some("tpmChecksFailed");
        }
        if self.shortest_pin().is_none() {
            return Some("tpmChecksFailed");
        }
        None
    }
}

/// The chip, as this store uses it. The real one runs `tpm2-tools` on Linux
/// and talks to Windows' TPM Base Services on Windows; tests use a fake.
pub(crate) trait Chip: Send + Sync {
    /// The guess-limit settings, or why the chip cannot be used at all.
    fn limits(&self) -> Result<Limits, SecureStoreError>;
    /// Make a new PIN-guarded HMAC key; its public and wrapped private parts.
    fn create(&self, pin: &[u8]) -> Result<KeyParts, SecureStoreError>;
    /// The key's HMAC-SHA-256 of `data`, with the PIN.
    fn hmac(
        &self,
        public: &[u8],
        private: &[u8],
        pin: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, SecureStoreError>;
}

/// A chip key's public part and its private part, wrapped by the chip.
type KeyParts = (Vec<u8>, Vec<u8>);

/// Where the counter lives. The real one is a keychain item.
pub(crate) trait CounterCell: Send + Sync {
    fn read(&self) -> Result<Option<u64>, SecureStoreError>;
    fn write(&self, value: u64) -> Result<(), SecureStoreError>;
}

/// A [`SecureStore`] for a computer whose key is held by its TPM 2.0 security
/// chip and opened with a PIN the chip limits guesses on. Linux, through the
/// `tpm2-tools` programs and the kernel's `/dev/tpmrm0`; Windows, through its
/// TPM Base Services. A Mac uses [`TouchIdStore`](crate::TouchIdStore).
///
/// **The key.** On first use the chip makes an HMAC key inside itself, bound
/// to this chip (`fixedTPM`, `fixedParent`), usable only with the PIN, and
/// counted by the chip's dictionary-attack limit (no `noDA`). The chip hands
/// back the key wrapped under its own storage key (on Linux a key it remakes
/// each time; on Windows the storage key Windows keeps in the chip); that file
/// sits in the store's folder and is useless anywhere else. The wrapping key is the
/// chip's HMAC of a fixed label, so it never exists until the right PIN is
/// given to the same chip. The chip's own secret never leaves it.
///
/// **What is checked before the PIN is ever sent.** The chip is reachable; its
/// guess limit is on; it cannot be cleared by anyone without the lockout
/// password (`lockoutAuthSet`); and it allows few enough guesses that the PIN
/// lasts ten years on average: at most 50,000 a year for a six-digit PIN,
/// 500,000 for seven. [`tpm_shortest_pin`] says how many digits this chip
/// needs: six on a Linux chip after the setup step, seven on Windows' usual
/// settings (52,591 a year). A chip that fails is
/// [`SecureStoreError::DeviceNotSecureEnough`], with one of the reasons below,
/// and nothing is created.
///
/// | Reason | Meaning |
/// |---|---|
/// | `noTpm` | no TPM (at `/dev/tpmrm0` on Linux; through TPM Base Services on Windows) |
/// | `tpmNotAllowed` | there is one, but this user may not use it (on most Linux systems, not in the `tss` group) |
/// | `addonMissing` | Linux only: a program it uses is not installed: `tpm2-tools`, or `secret-tool` (in `libsecret-tools` or `libsecret`) |
/// | `tpmChecksFailed` | the guess limit is off, too weak even for an eight-digit PIN, or can be cleared; or the storage owner has a password |
/// | `softwareTpm` | the chip says it is a software one (as in most virtual machines), whose guess limit a copy of its files escapes |
/// | `unsupportedSystem` | this system has no TPM store yet |
///
/// A wrong PIN is [`SecureStoreError::Unavailable`] with the reason exactly
/// `wrongPin`, and it counts against the chip's limit; a chip that has
/// stopped taking guesses is `pinLocked`. Retry with the right PIN, or later.
/// A PIN shorter than this chip needs is `pinTooShort` when the key is first
/// made (a key made before is still opened), and no guess is spent.
///
/// **The counter** is kept in the operating system's keychain under its own
/// item: on Linux in the Secret Service (GNOME Keyring or KWallet, reached by
/// `secret-tool`), on Windows in the user's Credential Manager
/// (`tacenta/<service>/tpm-state-rollback-counter.v1`). While that is locked
/// or not running, as in a plain ssh session, the store is
/// [`SecureStoreError::Unavailable`] with a reason that starts
/// `keyringLocked`. Once the chip's key exists, a missing counter is
/// refused rather than read as zero.
///
/// **What it does not do.** The software-chip check is a tripwire on the
/// maker the chip reports: it catches swtpm and IBM's simulator, not a
/// virtual chip that names another maker, nor one made to lie; the maker's
/// endorsement certificate is not checked. The PIN and the wrapping key cross the bus to the
/// chip unencrypted, which matters only for a chip on its own board
/// (not one inside the processor) and an attacker with the machine open
/// while it runs. Clearing the chip, from the firmware settings, loses the
/// key and with it the saved state. One process at a time per folder. On
/// Windows the folder keeps the permissions it inherits (in the user's
/// profile, the user's own), and the guess limit is Windows' own: Windows
/// keeps no password that resets it (measured: `Unblock-Tpm` asks for one),
/// which this store cannot check on every machine.
pub struct TpmStore {
    dir: PathBuf,
    pin: Zeroizing<Vec<u8>>,
    chip: Box<dyn Chip>,
    counter: Box<dyn CounterCell>,
    key: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

/// Whether `pin` is one this store takes: six to thirty-two digits. A chip
/// may need more than six ([`tpm_shortest_pin`]).
pub fn valid_pin(pin: &str) -> bool {
    (MIN_PIN..=MAX_PIN).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit())
}

/// The fewest digits a new PIN needs on this computer's chip (six to eight),
/// so that guessing it takes ten years on average. Ask before the user
/// chooses one. Spends no guess; refuses as [`TpmStore`] does when the chip
/// cannot hold the key at all.
pub fn tpm_shortest_pin() -> Result<usize, SecureStoreError> {
    shortest_pin_on(platform_chip()?.as_ref())
}

fn shortest_pin_on(chip: &dyn Chip) -> Result<usize, SecureStoreError> {
    let limits = chip.limits()?;
    if let Some(reason) = limits.refusal() {
        return Err(SecureStoreError::DeviceNotSecureEnough(reason.into()));
    }
    limits
        .shortest_pin()
        .ok_or_else(|| SecureStoreError::DeviceNotSecureEnough("tpmChecksFailed".into()))
}

fn platform_chip() -> Result<Box<dyn Chip>, SecureStoreError> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::Tools))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::Tbs))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(SecureStoreError::DeviceNotSecureEnough(
            "unsupportedSystem".into(),
        ))
    }
}

impl TpmStore {
    /// A store whose chip files live in `dir` (created owner-only if absent)
    /// and whose counter is the keychain item under `service` (letters,
    /// digits, `.` and `-`). `pin` is six to thirty-two digits. Nothing
    /// touches the chip until the key is first asked for.
    pub fn new(dir: &Path, service: &str, pin: &str) -> Result<TpmStore, SecureStoreError> {
        #[cfg(any(target_os = "linux", windows))]
        {
            let chip = platform_chip()?;
            let counter = crate::os_keychain::KeychainCounter::new(service)?;
            TpmStore::with_parts(dir, pin, chip, Box::new(counter))
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (dir, service, pin);
            Err(SecureStoreError::DeviceNotSecureEnough(
                "unsupportedSystem".into(),
            ))
        }
    }

    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) fn with_parts(
        dir: &Path,
        pin: &str,
        chip: Box<dyn Chip>,
        counter: Box<dyn CounterCell>,
    ) -> Result<TpmStore, SecureStoreError> {
        if !valid_pin(pin) {
            return Err(SecureStoreError::InvalidArgument(
                "the PIN must be six to thirty-two digits",
            ));
        }
        Ok(TpmStore {
            dir: dir.to_owned(),
            pin: Zeroizing::new(pin.as_bytes().to_vec()),
            chip,
            counter,
            key: Mutex::new(None),
        })
    }

    fn files(&self) -> Result<Option<KeyParts>, SecureStoreError> {
        let Some(bytes) = read_file(&self.dir.join(KEY_FILE))? else {
            return Ok(None);
        };
        let bad = || backend("the chip's key file is malformed");
        let (len, rest) = bytes.split_first_chunk::<4>().ok_or_else(bad)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len == 0 || len >= rest.len() {
            return Err(bad());
        }
        let (public, private) = rest.split_at(len);
        Ok(Some((public.to_vec(), private.to_vec())))
    }

    fn check_chip(&self) -> Result<Limits, SecureStoreError> {
        let limits = self.chip.limits()?;
        if let Some(reason) = limits.refusal() {
            return Err(SecureStoreError::DeviceNotSecureEnough(reason.into()));
        }
        if limits.in_lockout {
            return Err(SecureStoreError::Unavailable("pinLocked".into()));
        }
        Ok(limits)
    }

    fn counter_value(&self) -> Result<u64, SecureStoreError> {
        match self.counter.read()? {
            Some(value) => Ok(value),
            None if self.files()?.is_some() => Err(backend("the rollback counter is missing")),
            None => Ok(0),
        }
    }
}

impl SecureStore for TpmStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        let mut cached = self
            .key
            .lock()
            .map_err(|_| backend("a chip call panicked"))?;
        if let Some(key) = cached.as_ref() {
            return Ok(**key);
        }
        let limits = self.check_chip()?;
        let (public, private) = match self.files()? {
            Some(parts) => parts,
            None => {
                if limits.shortest_pin().is_none_or(|n| self.pin.len() < n) {
                    return Err(SecureStoreError::Unavailable("pinTooShort".into()));
                }
                // The counter first: once the key exists, a missing counter
                // is refused. A counter still at zero is what a first run
                // that stopped before the key file leaves; nothing was ever
                // sealed under a key that was never saved.
                match self.counter.read()? {
                    None => self.counter.write(0)?,
                    Some(0) => {}
                    Some(_) => {
                        return Err(backend("a rollback counter exists without the chip's key"));
                    }
                }
                let (public, private) = self.chip.create(&self.pin)?;
                let len = u32::try_from(public.len())
                    .map_err(|_| backend("the chip's public part is too long"))?;
                let mut file = len.to_be_bytes().to_vec();
                file.extend_from_slice(&public);
                file.extend_from_slice(&private);
                make_dir(&self.dir)?;
                write_file(&self.dir, KEY_FILE, &file)?;
                (public, private)
            }
        };
        let key = self.chip.hmac(&public, &private, &self.pin, LABEL)?;
        let out = *key;
        *cached = Some(key);
        Ok(out)
    }

    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .key
            .lock()
            .map_err(|_| backend("a chip call panicked"))?;
        self.counter_value()
    }

    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .key
            .lock()
            .map_err(|_| backend("a chip call panicked"))?;
        let next = self
            .counter_value()?
            .checked_add(1)
            .ok_or_else(|| backend("the rollback counter is exhausted"))?;
        self.counter.write(next)?;
        if self.counter.read()? != Some(next) {
            return Err(backend("the rollback counter did not advance"));
        }
        Ok(next)
    }
}

fn backend(reason: &str) -> SecureStoreError {
    SecureStoreError::Backend(reason.to_owned())
}

pub(crate) fn read_file(path: &Path) -> Result<Option<Vec<u8>>, SecureStoreError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(backend(&format!("could not read {}: {e}", path.display()))),
    }
}

pub(crate) fn make_dir(dir: &Path) -> Result<(), SecureStoreError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| backend(&format!("could not make {}: {e}", dir.display())))
}

/// Written beside, synced, then renamed into place, owner-only.
pub(crate) fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), SecureStoreError> {
    use std::io::Write;
    let fail = |e: std::io::Error| backend(&format!("could not write {name}: {e}"));
    let temp = dir.join(format!(".{name}.new"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(fail)?;
    file.write_all(bytes).map_err(fail)?;
    file.sync_all().map_err(fail)?;
    std::fs::rename(&temp, dir.join(name)).map_err(fail)?;
    if let Ok(d) = std::fs::File::open(dir) {
        d.sync_all().map_err(fail)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    //! The chip through `tpm2-tools`. The PIN goes to each program on its
    //! standard input (`-p file:-`), never on a command line; the wrapping key
    //! comes back in a file in a private working folder that is removed after.

    use super::{Chip, KeyParts, Limits, backend};
    use crate::secure_store::SecureStoreError;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use zeroize::Zeroizing;

    const DEVICE: &str = "/dev/tpmrm0";
    const TCTI: &str = "device:/dev/tpmrm0";
    const ATTRIBUTES: &str = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign";

    pub(super) struct Tools;

    fn no_key(reason: &str) -> SecureStoreError {
        SecureStoreError::DeviceNotSecureEnough(reason.to_owned())
    }

    /// A private working folder, removed when dropped.
    struct Work(PathBuf);

    impl Work {
        fn new() -> Result<Work, SecureStoreError> {
            use rand::TryRngCore;
            use std::os::unix::fs::DirBuilderExt;
            let mut name = [0u8; 16];
            rand::rngs::OsRng
                .try_fill_bytes(&mut name)
                .map_err(|e| backend(&format!("the system random source failed: {e}")))?;
            let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!("tacenta-tpm-{hex}"));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|e| backend(&format!("could not make a working folder: {e}")))?;
            Ok(Work(path))
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn put(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, SecureStoreError> {
            use std::os::unix::fs::OpenOptionsExt;
            let path = self.file(name);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| backend(&format!("could not write {name}: {e}")))?;
            f.write_all(bytes)
                .map_err(|e| backend(&format!("could not write {name}: {e}")))?;
            Ok(path)
        }
    }

    impl Drop for Work {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Ran {
        ok: bool,
        stdout: String,
        stderr: String,
    }

    fn run(
        program: &str,
        args: &[&Path],
        flags: &[&str],
        input: &[u8],
    ) -> Result<Ran, SecureStoreError> {
        let mut child = Command::new(program)
            .args(flags)
            .args(args)
            .env("TPM2TOOLS_TCTI", TCTI)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => no_key("addonMissing"),
                _ => backend(&format!("could not run {program}: {e}")),
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input)
                .map_err(|e| backend(&format!("could not write to {program}: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| backend(&format!("{program} did not finish: {e}")))?;
        Ok(Ran {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        })
    }

    /// The chip's response code in a tool's error output, if it names one we act on.
    fn refused(program: &str, r: &Ran) -> SecureStoreError {
        let lower = r.stderr.to_ascii_lowercase();
        // TPM_RC_AUTH_FAIL for the first session: a wrong PIN, counted.
        if lower.contains("(0x98e)") || lower.contains("0x0000098e") {
            return SecureStoreError::Unavailable("wrongPin".into());
        }
        // TPM_RC_LOCKOUT: the chip is taking no guesses for now.
        if lower.contains("(0x921)") || lower.contains("0x00000921") {
            return SecureStoreError::Unavailable("pinLocked".into());
        }
        backend(&format!("{program} failed: {}", r.stderr))
    }

    fn primary(work: &Work) -> Result<PathBuf, SecureStoreError> {
        let ctx = work.file("primary.ctx");
        let r = run(
            "tpm2_createprimary",
            &[],
            &[
                "-Q",
                "-C",
                "o",
                "-g",
                "sha256",
                "-G",
                "ecc256",
                "-c",
                &ctx.to_string_lossy(),
            ],
            b"",
        )?;
        if !r.ok {
            return Err(refused("tpm2_createprimary", &r));
        }
        Ok(ctx)
    }

    pub(super) fn parse_limits(text: &str) -> Result<Limits, SecureStoreError> {
        let value = |name: &str| -> Result<u64, SecureStoreError> {
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| l.split(':').next() == Some(name))
                .ok_or_else(|| backend(&format!("the chip did not report {name}")))?;
            let raw = line[name.len() + 1..].trim();
            let parsed = match raw.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => raw.parse(),
            };
            parsed.map_err(|_| backend(&format!("the chip reported {name} as {raw:?}")))
        };
        let flag = |name: &str| -> Result<bool, SecureStoreError> {
            match value(name)? {
                0 => Ok(false),
                1 => Ok(true),
                other => Err(backend(&format!("the chip reported {name} as {other}"))),
            }
        };
        let manufacturer = {
            let mut lines = text.lines().map(str::trim);
            lines
                .find(|l| *l == "TPM2_PT_MANUFACTURER:")
                .and(lines.next())
                .and_then(|l| l.strip_prefix("raw: 0x"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .ok_or_else(|| backend("the chip did not report its maker"))?
        };
        Ok(Limits {
            manufacturer,
            lockout_auth_set: flag("lockoutAuthSet")?,
            owner_auth_set: flag("ownerAuthSet")?,
            in_lockout: flag("inLockout")?,
            max_auth_fail: value("TPM2_PT_MAX_AUTH_FAIL")?,
            lockout_interval: value("TPM2_PT_LOCKOUT_INTERVAL")?,
        })
    }

    impl Chip for Tools {
        fn limits(&self) -> Result<Limits, SecureStoreError> {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(DEVICE)
            {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(no_key("noTpm")),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(no_key("tpmNotAllowed"));
                }
                Err(e) => return Err(backend(&format!("could not open {DEVICE}: {e}"))),
            }
            let mut report = String::new();
            for which in ["properties-variable", "properties-fixed"] {
                let r = run("tpm2_getcap", &[], &[which], b"")?;
                if !r.ok {
                    return Err(refused("tpm2_getcap", &r));
                }
                report.push_str(&r.stdout);
                report.push('\n');
            }
            parse_limits(&report)
        }

        fn create(&self, pin: &[u8]) -> Result<KeyParts, SecureStoreError> {
            let work = Work::new()?;
            let parent = primary(&work)?;
            let (public, private) = (work.file("k.pub"), work.file("k.priv"));
            let r = run(
                "tpm2_create",
                &[],
                &[
                    "-Q",
                    "-C",
                    &parent.to_string_lossy(),
                    "-G",
                    "hmac",
                    "-g",
                    "sha256",
                    "-a",
                    ATTRIBUTES,
                    "-p",
                    "file:-",
                    "-u",
                    &public.to_string_lossy(),
                    "-r",
                    &private.to_string_lossy(),
                ],
                pin,
            )?;
            if !r.ok {
                return Err(refused("tpm2_create", &r));
            }
            let read = |p: &Path| {
                std::fs::read(p).map_err(|e| backend(&format!("tpm2_create left no key: {e}")))
            };
            Ok((read(&public)?, read(&private)?))
        }

        fn hmac(
            &self,
            public: &[u8],
            private: &[u8],
            pin: &[u8],
            data: &[u8],
        ) -> Result<Zeroizing<[u8; 32]>, SecureStoreError> {
            let work = Work::new()?;
            let parent = primary(&work)?;
            let public = work.put("k.pub", public)?;
            let private = work.put("k.priv", private)?;
            let input = work.put("in.bin", data)?;
            let key = work.file("k.ctx");
            let r = run(
                "tpm2_load",
                &[],
                &[
                    "-Q",
                    "-C",
                    &parent.to_string_lossy(),
                    "-u",
                    &public.to_string_lossy(),
                    "-r",
                    &private.to_string_lossy(),
                    "-c",
                    &key.to_string_lossy(),
                ],
                b"",
            )?;
            if !r.ok {
                return Err(refused("tpm2_load", &r));
            }
            let out = work.file("out.bin");
            let r = run(
                "tpm2_hmac",
                &[&input],
                &[
                    "-c",
                    &key.to_string_lossy(),
                    "-p",
                    "file:-",
                    "-g",
                    "sha256",
                    "-o",
                    &out.to_string_lossy(),
                ],
                pin,
            )?;
            if !r.ok {
                return Err(refused("tpm2_hmac", &r));
            }
            let bytes = Zeroizing::new(
                std::fs::read(&out)
                    .map_err(|e| backend(&format!("tpm2_hmac left no output: {e}")))?,
            );
            let _ = std::fs::remove_file(&out);
            let array: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| backend("the chip's HMAC is not 32 bytes"))?;
            Ok(Zeroizing::new(array))
        }
    }
}

#[cfg(windows)]
mod windows {
    //! The chip through Windows' TPM Base Services, one command at a time.
    //! The key is made under the storage key Windows keeps in every chip it
    //! sets up; the PIN goes to the chip as the key's password, in a password
    //! session (unencrypted on the bus, as on Linux).

    use super::tbs::{self, TpmError};
    use super::{Chip, KeyParts, Limits, backend};
    use crate::secure_store::SecureStoreError;
    use zeroize::Zeroizing;

    pub(super) struct Tbs;

    fn mapped(e: TpmError) -> SecureStoreError {
        match e {
            TpmError::Rc(rc) if tbs::is_auth_fail(rc) => {
                SecureStoreError::Unavailable("wrongPin".into())
            }
            TpmError::Rc(tbs::RC_LOCKOUT) => SecureStoreError::Unavailable("pinLocked".into()),
            TpmError::Tbs(tbs::TBS_E_TPM_NOT_FOUND | tbs::TBS_E_SERVICE_NOT_RUNNING) => {
                SecureStoreError::DeviceNotSecureEnough("noTpm".into())
            }
            TpmError::Tbs(tbs::TBS_E_ACCESS_DENIED) => {
                SecureStoreError::DeviceNotSecureEnough("tpmNotAllowed".into())
            }
            TpmError::Rc(rc) => backend(&format!("the chip refused: {rc:#x}")),
            TpmError::Tbs(r) => backend(&format!("TPM Base Services refused: {r:#x}")),
            TpmError::Malformed(why) => backend(why),
        }
    }

    fn open() -> Result<tbs::Tbs, SecureStoreError> {
        tbs::Tbs::open().map_err(mapped)
    }

    pub(super) fn parse_limits(properties: &[(u32, u32)]) -> Result<Limits, SecureStoreError> {
        let value = |p: u32, name: &str| {
            properties
                .iter()
                .find(|(q, _)| *q == p)
                .map(|(_, v)| *v)
                .ok_or_else(|| backend(&format!("the chip did not report {name}")))
        };
        let permanent = value(tbs::PT_PERMANENT, "TPM2_PT_PERMANENT")?;
        Ok(Limits {
            manufacturer: value(tbs::PT_MANUFACTURER, "TPM2_PT_MANUFACTURER")?,
            owner_auth_set: permanent & 1 != 0,
            lockout_auth_set: permanent & (1 << 2) != 0,
            in_lockout: permanent & (1 << 9) != 0,
            max_auth_fail: value(tbs::PT_MAX_AUTH_FAIL, "TPM2_PT_MAX_AUTH_FAIL")?.into(),
            lockout_interval: value(tbs::PT_LOCKOUT_INTERVAL, "TPM2_PT_LOCKOUT_INTERVAL")?.into(),
        })
    }

    impl Chip for Tbs {
        fn limits(&self) -> Result<Limits, SecureStoreError> {
            let t = open()?;
            let mut properties = Vec::new();
            for (first, count) in [(tbs::PT_MANUFACTURER, 1), (tbs::PT_PERMANENT, 18)] {
                let answer = t
                    .submit(&tbs::get_capability(first, count))
                    .map_err(mapped)?;
                properties.extend(tbs::parse_properties(&answer).map_err(mapped)?);
            }
            parse_limits(&properties)
        }

        fn create(&self, pin: &[u8]) -> Result<KeyParts, SecureStoreError> {
            let t = open()?;
            let command = Zeroizing::new(tbs::create(tbs::SRK, pin));
            let answer = t.submit(&command).map_err(mapped)?;
            let (public, private) = tbs::parse_create(&answer).map_err(mapped)?;
            if !tbs::is_one_tpm2b(&public) || !tbs::is_one_tpm2b(&private) {
                return Err(backend("the chip's new key is malformed"));
            }
            Ok((public, private))
        }

        fn hmac(
            &self,
            public: &[u8],
            private: &[u8],
            pin: &[u8],
            data: &[u8],
        ) -> Result<Zeroizing<[u8; 32]>, SecureStoreError> {
            if !tbs::is_one_tpm2b(public) || !tbs::is_one_tpm2b(private) {
                return Err(backend("the chip's key file is malformed"));
            }
            let t = open()?;
            let answer = t
                .submit(&tbs::load(tbs::SRK, public, private))
                .map_err(mapped)?;
            let key = tbs::parse_load(&answer).map_err(mapped)?;
            let command = Zeroizing::new(tbs::hmac(key, pin, data));
            let result = t
                .submit(&command)
                .and_then(|answer| {
                    let answer = Zeroizing::new(answer);
                    tbs::parse_hmac(&answer)
                })
                .map(Zeroizing::new)
                .map_err(mapped);
            // Closing the context flushes it too; this is the polite way.
            let _ = t.submit(&tbs::flush(key));
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A chip in memory: the key is the PIN's and the chip's secret, so the
    /// same files give the same key only with the same PIN.
    struct FakeChip {
        limits: Result<Limits, &'static str>,
        secret: [u8; 32],
        made: Arc<AtomicU32>,
        hmacs: Arc<AtomicU32>,
    }

    const GOOD: Limits = Limits {
        lockout_auth_set: true,
        owner_auth_set: false,
        in_lockout: false,
        max_auth_fail: 32,
        lockout_interval: 7200,
        manufacturer: 0x494E_5443,
    };

    fn fake(limits: Result<Limits, &'static str>) -> FakeChip {
        FakeChip {
            limits,
            secret: [7; 32],
            made: Arc::new(AtomicU32::new(0)),
            hmacs: Arc::new(AtomicU32::new(0)),
        }
    }

    fn mac(parts: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for p in parts {
            h.update((p.len() as u64).to_be_bytes());
            h.update(p);
        }
        h.finalize().into()
    }

    impl Chip for FakeChip {
        fn limits(&self) -> Result<Limits, SecureStoreError> {
            self.limits
                .map_err(|r| SecureStoreError::DeviceNotSecureEnough(r.to_owned()))
        }
        fn create(&self, pin: &[u8]) -> Result<KeyParts, SecureStoreError> {
            let n = self.made.fetch_add(1, Ordering::SeqCst).to_be_bytes();
            let seed = mac(&[&self.secret, &n]);
            // The "wrapped private part" carries the seed and the PIN's hash,
            // readable only by this chip.
            let mut private = seed.to_vec();
            private.extend_from_slice(&mac(&[pin]));
            Ok((b"public".to_vec(), private))
        }
        fn hmac(
            &self,
            public: &[u8],
            private: &[u8],
            pin: &[u8],
            data: &[u8],
        ) -> Result<Zeroizing<[u8; 32]>, SecureStoreError> {
            self.hmacs.fetch_add(1, Ordering::SeqCst);
            assert_eq!(public, b"public");
            if private[32..] != mac(&[pin]) {
                return Err(SecureStoreError::Unavailable("wrongPin".into()));
            }
            Ok(Zeroizing::new(mac(&[&self.secret, &private[..32], data])))
        }
    }

    #[derive(Clone, Default)]
    struct MemoryCounter(Arc<Mutex<Option<u64>>>);

    impl CounterCell for MemoryCounter {
        fn read(&self) -> Result<Option<u64>, SecureStoreError> {
            Ok(*self.0.lock().unwrap())
        }
        fn write(&self, value: u64) -> Result<(), SecureStoreError> {
            *self.0.lock().unwrap() = Some(value);
            Ok(())
        }
    }

    fn temp_dir() -> PathBuf {
        use rand::RngCore;
        let dir = std::env::temp_dir().join(format!("tpm-store-test-{}", rand::rng().next_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn store(dir: &Path, pin: &str, chip: FakeChip, counter: &MemoryCounter) -> TpmStore {
        TpmStore::with_parts(dir, pin, Box::new(chip), Box::new(counter.clone())).unwrap()
    }

    #[test]
    fn the_same_chip_and_pin_give_the_same_key_after_a_restart() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let first = store(&dir, "123456", fake(Ok(GOOD)), &counter);
        let key = first.wrap_key().unwrap();
        assert_eq!(first.wrap_key().unwrap(), key, "cached");
        assert_eq!(first.bump_rollback_counter().unwrap(), 1);
        drop(first);
        let chip = fake(Ok(GOOD));
        let made = chip.made.clone();
        let again = store(&dir, "123456", chip, &counter);
        assert_eq!(again.wrap_key().unwrap(), key);
        assert_eq!(made.load(Ordering::SeqCst), 0, "no second key is made");
        assert_eq!(again.rollback_counter().unwrap(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_wrong_pin_gives_no_key_and_is_not_cached() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let key = store(&dir, "123456", fake(Ok(GOOD)), &counter)
            .wrap_key()
            .unwrap();
        let wrong = store(&dir, "654321", fake(Ok(GOOD)), &counter);
        for _ in 0..2 {
            match wrong.wrap_key() {
                Err(SecureStoreError::Unavailable(r)) => assert_eq!(r, "wrongPin"),
                other => panic!("a wrong PIN gave {other:?}"),
            }
        }
        let right = store(&dir, "123456", fake(Ok(GOOD)), &counter);
        assert_eq!(right.wrap_key().unwrap(), key);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_chip_that_fails_its_checks_makes_nothing() {
        let weak = |change: fn(&mut Limits)| {
            let mut l = GOOD;
            change(&mut l);
            l
        };
        let cases: Vec<(Result<Limits, &'static str>, &str)> = vec![
            (Err("noTpm"), "noTpm"),
            (Err("tpmNotAllowed"), "tpmNotAllowed"),
            (Err("addonMissing"), "addonMissing"),
            (Ok(weak(|l| l.lockout_auth_set = false)), "tpmChecksFailed"),
            (Ok(weak(|l| l.owner_auth_set = true)), "tpmChecksFailed"),
            (Ok(weak(|l| l.max_auth_fail = 0)), "tpmChecksFailed"),
            (Ok(weak(|l| l.lockout_interval = 0)), "tpmChecksFailed"),
            // One guess forgiven every six seconds: over five million a
            // year, too many even for an eight-digit PIN.
            (Ok(weak(|l| l.lockout_interval = 6)), "tpmChecksFailed"),
            (Ok(weak(|l| l.manufacturer = 0x4942_4D00)), "softwareTpm"),
        ];
        for (limits, want) in cases {
            let dir = temp_dir();
            let counter = MemoryCounter::default();
            let chip = fake(limits);
            let made = chip.made.clone();
            let s = store(&dir, "123456", chip, &counter);
            match s.wrap_key() {
                Err(SecureStoreError::DeviceNotSecureEnough(r)) => assert_eq!(r, want),
                other => panic!("{limits:?} gave {other:?}"),
            }
            assert_eq!(made.load(Ordering::SeqCst), 0, "{want}: no key made");
            assert_eq!(counter.read().unwrap(), None, "{want}: no counter");
            assert!(!dir.join(KEY_FILE).exists());
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Windows' usual settings, as measured: 31 wrong PINs, then one
    /// forgiven every ten minutes (52,591 guesses a year).
    const WINDOWS: Limits = Limits {
        max_auth_fail: 31,
        lockout_interval: 600,
        manufacturer: 0x4946_5800,
        ..GOOD
    };

    #[test]
    fn the_limit_sits_where_the_documentation_says() {
        let at = |interval| Limits {
            lockout_interval: interval,
            ..GOOD
        };
        // 32 + 31,536,000 / 632 = 49,931: six digits. At 631: 50,009, seven.
        assert_eq!(at(632).shortest_pin(), Some(6));
        assert_eq!(at(631).shortest_pin(), Some(7));
        // 492,782 a year: seven. At 63 seconds, 500,603: eight.
        assert_eq!(at(64).shortest_pin(), Some(7));
        assert_eq!(at(63).shortest_pin(), Some(8));
        // 4,505,174 a year: eight. At 6 seconds, 5,256,032: refused.
        assert_eq!(at(7).shortest_pin(), Some(8));
        assert_eq!(at(6).shortest_pin(), None);
        assert_eq!(at(6).refusal(), Some("tpmChecksFailed"));
        assert_eq!(at(7).refusal(), None);
        assert_eq!(GOOD.shortest_pin(), Some(6));
        assert_eq!(WINDOWS.shortest_pin(), Some(7));
        assert_eq!(WINDOWS.refusal(), None);
        assert_eq!(GOOD.refusal(), None);
        for maker in [0x4942_4D00, 0x4942_4D20] {
            let soft = Limits {
                manufacturer: maker,
                ..GOOD
            };
            assert_eq!(soft.refusal(), Some("softwareTpm"));
        }
    }

    #[test]
    fn a_pin_shorter_than_the_chip_needs_makes_no_key_but_an_old_key_opens() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let chip = fake(Ok(WINDOWS));
        let (made, hmacs) = (chip.made.clone(), chip.hmacs.clone());
        match store(&dir, "123456", chip, &counter).wrap_key() {
            Err(SecureStoreError::Unavailable(r)) => assert_eq!(r, "pinTooShort"),
            other => panic!("{other:?}"),
        }
        assert_eq!(made.load(Ordering::SeqCst), 0, "no key made");
        assert_eq!(hmacs.load(Ordering::SeqCst), 0, "no guess spent");
        assert_eq!(counter.read().unwrap(), None, "no counter");
        assert!(
            store(&dir, "1234567", fake(Ok(WINDOWS)), &counter)
                .wrap_key()
                .is_ok()
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // A six-digit key made while the chip allowed it still opens.
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let key = store(&dir, "123456", fake(Ok(GOOD)), &counter)
            .wrap_key()
            .unwrap();
        let later = store(&dir, "123456", fake(Ok(WINDOWS)), &counter);
        assert_eq!(later.wrap_key().unwrap(), key);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_shortest_pin_is_read_from_the_chip_without_a_guess() {
        let chip = fake(Ok(GOOD));
        assert_eq!(shortest_pin_on(&chip).unwrap(), 6);
        assert_eq!(chip.hmacs.load(Ordering::SeqCst), 0);
        assert_eq!(shortest_pin_on(&fake(Ok(WINDOWS))).unwrap(), 7);
        let locked = Limits {
            in_lockout: true,
            ..WINDOWS
        };
        assert_eq!(shortest_pin_on(&fake(Ok(locked))).unwrap(), 7);
        let soft = Limits {
            manufacturer: 0x4942_4D00,
            ..GOOD
        };
        let too_weak = Limits {
            lockout_interval: 6,
            ..GOOD
        };
        for (limits, want) in [
            (Ok(soft), "softwareTpm"),
            (Err("noTpm"), "noTpm"),
            (Ok(too_weak), "tpmChecksFailed"),
        ] {
            match shortest_pin_on(&fake(limits)) {
                Err(SecureStoreError::DeviceNotSecureEnough(r)) => assert_eq!(r, want),
                other => panic!("{want}: {other:?}"),
            }
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        assert!(matches!(
            tpm_shortest_pin(),
            Err(SecureStoreError::DeviceNotSecureEnough(r)) if r == "unsupportedSystem"
        ));
    }

    #[test]
    fn a_locked_chip_is_retried_later_not_refused() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let locked = Limits {
            in_lockout: true,
            ..GOOD
        };
        let chip = fake(Ok(locked));
        let hmacs = chip.hmacs.clone();
        match store(&dir, "123456", chip, &counter).wrap_key() {
            Err(SecureStoreError::Unavailable(r)) => assert_eq!(r, "pinLocked"),
            other => panic!("{other:?}"),
        }
        assert_eq!(hmacs.load(Ordering::SeqCst), 0, "no guess is spent");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lost_counter_or_a_lost_key_is_refused() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        let s = store(&dir, "123456", fake(Ok(GOOD)), &counter);
        s.wrap_key().unwrap();
        s.bump_rollback_counter().unwrap();
        // The counter goes missing once the key exists.
        let lost = MemoryCounter::default();
        let s = store(&dir, "123456", fake(Ok(GOOD)), &lost);
        assert!(matches!(
            s.rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        assert!(matches!(
            s.bump_rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        // A counter past zero without the key: not a fresh start.
        std::fs::remove_file(dir.join(KEY_FILE)).unwrap();
        let s = store(&dir, "123456", fake(Ok(GOOD)), &counter);
        assert!(matches!(s.wrap_key(), Err(SecureStoreError::Backend(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Before the key is made the count is zero; and a key file that is there
    /// but can't be read is not taken for none, which would make a new key.
    #[test]
    fn no_key_counts_from_zero_and_an_unreadable_one_is_not_none() {
        let dir = temp_dir();
        let s = store(&dir, "123456", fake(Ok(GOOD)), &MemoryCounter::default());
        assert_eq!(s.rollback_counter().unwrap(), 0);
        // A folder stands in for a file that can't be read.
        std::fs::create_dir_all(dir.join(KEY_FILE)).unwrap();
        assert!(matches!(s.wrap_key(), Err(SecureStoreError::Backend(_))));
        assert!(matches!(
            s.rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_first_run_that_stopped_before_the_key_file_starts_again() {
        let dir = temp_dir();
        let counter = MemoryCounter::default();
        counter.write(0).unwrap();
        let s = store(&dir, "123456", fake(Ok(GOOD)), &counter);
        assert!(s.wrap_key().is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_malformed_key_file_is_refused() {
        for bytes in [
            &b""[..],
            b"\0\0\0",
            b"\0\0\0\0xy",
            b"\0\0\0\x02xy",
            b"\0\0\0\x09xy",
        ] {
            let dir = temp_dir();
            std::fs::write(dir.join(KEY_FILE), bytes).unwrap();
            let counter = MemoryCounter::default();
            let s = store(&dir, "123456", fake(Ok(GOOD)), &counter);
            assert!(
                matches!(s.wrap_key(), Err(SecureStoreError::Backend(_))),
                "{bytes:?}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn only_digit_pins_of_six_to_thirty_two_are_taken() {
        let longest = "9".repeat(32);
        for good in ["123456", "0000000000", longest.as_str()] {
            assert!(valid_pin(good), "{good}");
        }
        for bad in ["", "12345", "12345a", "123 456", "１２３４５６"] {
            assert!(!valid_pin(bad), "{bad:?}");
            let r = TpmStore::with_parts(
                Path::new("/nonexistent"),
                bad,
                Box::new(fake(Ok(GOOD))),
                Box::new(MemoryCounter::default()),
            );
            assert!(
                matches!(r, Err(SecureStoreError::InvalidArgument(_))),
                "{bad:?}"
            );
        }
        assert!(!valid_pin(&"1".repeat(33)));
        assert!(!valid_pin(&"1".repeat(65)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_chip_report_is_read_strictly() {
        let report = "TPM2_PT_PERMANENT:\n  ownerAuthSet:              0\n  lockoutAuthSet:            1\n  inLockout:                 0\nTPM2_PT_MAX_AUTH_FAIL: 0x20\nTPM2_PT_LOCKOUT_INTERVAL: 0x1C20\nTPM2_PT_MANUFACTURER:\n  raw: 0x494E5443\n  value: \"INTC\"\n";
        assert_eq!(linux::parse_limits(report).unwrap(), GOOD);
        let no_maker = report.replace("  raw: 0x494E5443\n", "");
        assert!(
            linux::parse_limits(&no_maker).is_err(),
            "a report without the maker"
        );
        assert!(
            linux::parse_limits(&report.replace("  lockoutAuthSet:            1\n", "")).is_err()
        );
        assert!(
            linux::parse_limits(
                &report.replace("lockoutAuthSet:            1", "lockoutAuthSet: 2")
            )
            .is_err()
        );
        assert!(linux::parse_limits(&report.replace("0x1C20", "zz")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn the_chip_report_is_read_strictly() {
        let report = [
            (0x105, 0x4946_5800),
            (0x200, 0b100),
            (0x20E, 0),
            (0x20F, 31),
            (0x210, 600),
        ];
        assert_eq!(windows::parse_limits(&report).unwrap(), WINDOWS);
        let flags = |permanent: u32| {
            let mut r = report;
            r[1].1 = permanent;
            windows::parse_limits(&r).unwrap()
        };
        assert!(flags(0b001).owner_auth_set && !flags(0b001).lockout_auth_set);
        assert!(flags(1 << 9).in_lockout);
        for missing in 0..report.len() {
            if report[missing].0 == 0x20E {
                continue;
            }
            let mut r = report.to_vec();
            r.remove(missing);
            assert!(windows::parse_limits(&r).is_err(), "{missing}");
        }
    }

    /// On a machine with a TPM this user may use: `TACENTA_REAL_TPM=1 cargo
    /// test -p tacenta-client tpm_store -- --ignored`. Spends one guess.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    #[ignore]
    fn on_a_real_chip() {
        if std::env::var_os("TACENTA_REAL_TPM").is_none() {
            return;
        }
        // TACENTA_TPM_KEEP=<folder> keeps the key file there and prints the
        // key, for the TypeScript head to open the same file.
        let keep = std::env::var_os("TACENTA_TPM_KEEP").map(PathBuf::from);
        let dir = keep.clone().unwrap_or_else(temp_dir);
        let counter = MemoryCounter::default();
        let make = |pin: &str| {
            TpmStore::with_parts(
                &dir,
                pin,
                platform_chip().unwrap(),
                Box::new(counter.clone()),
            )
            .unwrap()
        };
        let key = make("24681357").wrap_key().unwrap();
        assert_eq!(
            make("24681357").wrap_key().unwrap(),
            key,
            "same chip, same PIN"
        );
        match make("13572468").wrap_key() {
            Err(SecureStoreError::Unavailable(r)) => assert_eq!(r, "wrongPin"),
            other => panic!("a wrong PIN gave {other:?}"),
        }
        let file = std::fs::read(dir.join(KEY_FILE)).unwrap();
        assert!(
            !file.windows(8).any(|w| w == b"24681357"),
            "the PIN is not in the key file"
        );
        // TACENTA_TPM_SERVICE=<prefix> also runs the whole store, with the
        // counter in the system's keychain under `<prefix>-<random>` (needs a
        // logged-in session; on Windows the item is removed after).
        if let Some(prefix) = std::env::var_os("TACENTA_TPM_SERVICE") {
            use rand::RngCore;
            let whole = temp_dir();
            let service = format!("{}-{}", prefix.to_string_lossy(), rand::rng().next_u64());
            let real = || TpmStore::new(&whole, &service, "24681357").unwrap();
            let first = real().wrap_key().unwrap();
            assert_eq!(real().wrap_key().unwrap(), first, "after a restart");
            assert_eq!(real().rollback_counter().unwrap(), 0);
            assert_eq!(real().bump_rollback_counter().unwrap(), 1);
            assert_eq!(real().rollback_counter().unwrap(), 1);
            std::fs::remove_dir_all(&whole).unwrap();
            #[cfg(windows)]
            assert!(crate::os_keychain::delete_counter_for_tests(&service));
        }
        if keep.is_some() {
            println!(
                "key {}",
                key.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        } else {
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
