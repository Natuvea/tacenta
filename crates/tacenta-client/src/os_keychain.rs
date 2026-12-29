//! The rollback counter of a store whose key is elsewhere (the TPM and
//! Touch ID stores), as one item in the operating system's keychain, through
//! the tools the system ships: `security` on macOS (the login Keychain),
//! `secret-tool` on Linux (the Secret Service, as GNOME Keyring and KWallet
//! provide it), and the user's Credential Manager on Windows. Values reach
//! those tools on standard input, never on a command line another process
//! could read. A keychain that is locked or not running is
//! [`SecureStoreError::Unavailable`], the reason starting `keyringLocked`; one
//! whose tool is not installed is [`SecureStoreError::DeviceNotSecureEnough`]
//! `addonMissing`.
//!
//! No store keeps its key here: a key in the keychain is readable by any
//! program running as the user, which is the weaker store decision 0162
//! does not offer.

use crate::secure_store::SecureStoreError;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::Write;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::{Command, Stdio};

/// The rollback counter alone, as a keychain item of its own, for a store
/// whose key is elsewhere (the TPM store).
pub(crate) struct KeychainCounter {
    service: String,
}

const CHIP_COUNTER_ACCOUNT: &str = "tpm-state-rollback-counter.v1";

impl KeychainCounter {
    pub(crate) fn new(service: &str) -> Result<KeychainCounter, SecureStoreError> {
        check_service(service)?;
        Ok(KeychainCounter {
            service: service.to_owned(),
        })
    }
}

impl crate::tpm_store::CounterCell for KeychainCounter {
    fn read(&self) -> Result<Option<u64>, SecureStoreError> {
        read(&self.service, CHIP_COUNTER_ACCOUNT)?
            .map(|text| parse_counter(&text))
            .transpose()
    }
    fn write(&self, value: u64) -> Result<(), SecureStoreError> {
        write(&self.service, CHIP_COUNTER_ACCOUNT, &value.to_string())
    }
}

fn check_service(service: &str) -> Result<(), SecureStoreError> {
    let mut chars = service.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err(SecureStoreError::InvalidArgument(
            "service must be letters, digits, '.' or '-'",
        ));
    }
    Ok(())
}

fn backend(reason: &str) -> SecureStoreError {
    SecureStoreError::Backend(reason.to_owned())
}

fn locked(why: String) -> SecureStoreError {
    SecureStoreError::Unavailable(format!("keyringLocked: {why}"))
}

fn parse_counter(text: &str) -> Result<u64, SecureStoreError> {
    let canonical = text == "0" || (!text.starts_with('0') && text.len() <= 20);
    if !canonical || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(backend("the rollback counter is not a 64-bit count"));
    }
    text.parse()
        .map_err(|_| backend("the rollback counter is not a 64-bit count"))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run(program: &str, args: &[&str], input: &str) -> Result<Ran, SecureStoreError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                SecureStoreError::DeviceNotSecureEnough("addonMissing".into())
            }
            _ => backend(&format!("could not run {program}: {e}")),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| backend(&format!("could not write to {program}: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| backend(&format!("{program} did not finish: {e}")))?;
    Ok(Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    })
}

#[cfg(target_os = "macos")]
fn read(service: &str, account: &str) -> Result<Option<String>, SecureStoreError> {
    security::read("/usr/bin/security", service, account)
}

#[cfg(target_os = "macos")]
fn write(service: &str, account: &str, value: &str) -> Result<(), SecureStoreError> {
    security::write("/usr/bin/security", service, account, value)
}

#[cfg(target_os = "linux")]
fn read(service: &str, account: &str) -> Result<Option<String>, SecureStoreError> {
    require_bus(std::env::var_os("DBUS_SESSION_BUS_ADDRESS"))?;
    secret_tool::read("secret-tool", service, account)
}

#[cfg(target_os = "linux")]
fn write(service: &str, account: &str, value: &str) -> Result<(), SecureStoreError> {
    require_bus(std::env::var_os("DBUS_SESSION_BUS_ADDRESS"))?;
    secret_tool::write("secret-tool", service, account, value)
}

/// macOS's `security`. The tool is a path so that tests, on any Unix, can
/// put a script in its place.
#[cfg(any(target_os = "macos", all(unix, test)))]
mod security {
    use super::{SecureStoreError, backend, locked, run};

    /// The exit code for an item that is not there (errSecItemNotFound,
    /// -25300, cut to a byte). Nothing else counts as absent: "a default
    /// keychain could not be found" does not mean there was no counter.
    const NOT_FOUND: i32 = 44;

    pub(super) fn read(
        tool: &str,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, SecureStoreError> {
        let r = run(
            tool,
            &["find-generic-password", "-s", service, "-a", account, "-w"],
            "",
        )?;
        match r.code {
            Some(0) => Ok(Some(r.stdout.trim_end_matches('\n').to_owned())),
            Some(NOT_FOUND) => Ok(None),
            _ if is_locked(&r.stderr) => {
                Err(locked(format!("the Keychain is locked: {}", r.stderr)))
            }
            _ => Err(backend(&format!(
                "the Keychain refused a read: {}",
                r.stderr
            ))),
        }
    }

    pub(super) fn write(
        tool: &str,
        service: &str,
        account: &str,
        value: &str,
    ) -> Result<(), SecureStoreError> {
        // `security -i` reads its commands from standard input, so the value
        // is never on a command line. -U updates in place. The service is
        // checked by `new`; the value is decimal.
        let r = run(
            tool,
            &["-i"],
            &format!("add-generic-password -U -s {service} -a {account} -w {value}\n"),
        )?;
        // `-i` can exit 0 though a command in it failed, and says so only here.
        let lower = r.stderr.to_ascii_lowercase();
        if r.code == Some(0) && !lower.contains("error") && !lower.contains("fail") {
            return Ok(());
        }
        if is_locked(&r.stderr) {
            return Err(locked(format!("the Keychain is locked: {}", r.stderr)));
        }
        Err(backend(&format!(
            "the Keychain refused a write: {}",
            r.stderr
        )))
    }

    fn is_locked(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("interaction is not allowed") || lower.contains("locked")
    }
}

/// Without a session bus there is no Secret Service, and secret-tool's lookup
/// then exits as it does for an absent item: refuse first, so a counter is
/// never read as zero for want of a keyring.
#[cfg(any(target_os = "linux", all(unix, test)))]
fn require_bus(address: Option<std::ffi::OsString>) -> Result<(), SecureStoreError> {
    match address {
        Some(v) if !v.is_empty() => Ok(()),
        _ => Err(locked(
            "no session bus, so no Secret Service to keep the key and counter".to_owned(),
        )),
    }
}

/// `secret-tool`, for the Secret Service; a path for tests, as `security` is.
#[cfg(any(target_os = "linux", all(unix, test)))]
mod secret_tool {
    use super::{SecureStoreError, locked, run};

    pub(super) fn read(
        tool: &str,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, SecureStoreError> {
        let r = run(
            tool,
            &["lookup", "service", service, "account", account],
            "",
        )?;
        if r.code == Some(0) && !r.stdout.is_empty() {
            return Ok(Some(r.stdout.trim_end_matches('\n').to_owned()));
        }
        // Silence and 1: the item is not there. With a reason, the service is
        // not answering.
        if r.code == Some(1) && r.stderr.is_empty() {
            return Ok(None);
        }
        Err(locked(format!(
            "the Secret Service is not available: {}",
            r.stderr
        )))
    }

    pub(super) fn write(
        tool: &str,
        service: &str,
        account: &str,
        value: &str,
    ) -> Result<(), SecureStoreError> {
        let label = format!("--label=tacenta {service} {account}");
        let r = run(
            tool,
            &["store", &label, "service", service, "account", account],
            value,
        )?;
        if r.code != Some(0) {
            return Err(locked(format!(
                "the Secret Service refused a write: {}",
                r.stderr
            )));
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn read(_service: &str, _account: &str) -> Result<Option<String>, SecureStoreError> {
    Err(backend("no keychain store for this system"))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn write(_service: &str, _account: &str, _value: &str) -> Result<(), SecureStoreError> {
    Err(backend("no keychain store for this system"))
}

// Windows: the user's Credential Manager, a generic credential named
// `tacenta/<service>/<account>`, kept on this machine only (not roamed).
// Only a store's counter lives here.
#[cfg(windows)]
mod credentials {
    use core::ffi::c_void;

    #[repr(C)]
    pub(super) struct Credential {
        pub(super) flags: u32,
        pub(super) kind: u32,
        pub(super) target_name: *mut u16,
        pub(super) comment: *mut u16,
        pub(super) last_written: [u32; 2],
        pub(super) blob_size: u32,
        pub(super) blob: *mut u8,
        pub(super) persist: u32,
        pub(super) attribute_count: u32,
        pub(super) attributes: *mut c_void,
        pub(super) target_alias: *mut u16,
        pub(super) user_name: *mut u16,
    }

    pub(super) const GENERIC: u32 = 1;
    pub(super) const PERSIST_LOCAL_MACHINE: u32 = 2;
    pub(super) const ERROR_NOT_FOUND: i32 = 1168;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub(super) fn CredReadW(
            target: *const u16,
            kind: u32,
            flags: u32,
            credential: *mut *mut Credential,
        ) -> i32;
        pub(super) fn CredWriteW(credential: *const Credential, flags: u32) -> i32;
        pub(super) fn CredFree(buffer: *mut c_void);
        #[cfg(test)]
        pub(super) fn CredDeleteW(target: *const u16, kind: u32, flags: u32) -> i32;
    }

    pub(super) fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    pub(super) fn target(service: &str, account: &str) -> Vec<u16> {
        wide(&format!("tacenta/{service}/{account}"))
    }
}

/// Remove the TPM store's counter item; for tests that make their own.
#[cfg(all(windows, test))]
pub(crate) fn delete_counter_for_tests(service: &str) -> bool {
    let target = credentials::target(service, CHIP_COUNTER_ACCOUNT);
    // SAFETY: `target` is NUL-terminated.
    unsafe { credentials::CredDeleteW(target.as_ptr(), credentials::GENERIC, 0) != 0 }
}

#[cfg(windows)]
fn read(service: &str, account: &str) -> Result<Option<String>, SecureStoreError> {
    use credentials::*;
    let target = target(service, account);
    let mut found: *mut Credential = std::ptr::null_mut();
    // SAFETY: `target` is NUL-terminated; on success `found` points to a
    // credential Windows allocated, freed below with CredFree.
    if unsafe { CredReadW(target.as_ptr(), GENERIC, 0, &mut found) } == 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_NOT_FOUND) {
            return Ok(None);
        }
        return Err(locked(format!("Credential Manager refused a read: {e}")));
    }
    // SAFETY: CredReadW succeeded, so `found` is valid and its blob holds
    // `blob_size` bytes.
    let bytes = unsafe {
        let c = &*found;
        let bytes = if c.blob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(c.blob, c.blob_size as usize).to_vec()
        };
        CredFree(found.cast());
        bytes
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| backend("a Credential Manager item is not text"))
}

#[cfg(windows)]
fn write(service: &str, account: &str, value: &str) -> Result<(), SecureStoreError> {
    use credentials::*;
    let mut target = target(service, account);
    let mut user = wide(account);
    let mut blob = value.as_bytes().to_vec();
    let credential = Credential {
        flags: 0,
        kind: GENERIC,
        target_name: target.as_mut_ptr(),
        comment: std::ptr::null_mut(),
        last_written: [0, 0],
        blob_size: blob.len() as u32,
        blob: blob.as_mut_ptr(),
        persist: PERSIST_LOCAL_MACHINE,
        attribute_count: 0,
        attributes: std::ptr::null_mut(),
        target_alias: std::ptr::null_mut(),
        user_name: user.as_mut_ptr(),
    };
    // SAFETY: every pointer in `credential` is valid for the call.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(locked(format!(
            "Credential Manager refused a write: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a logged-in session: over ssh with a key, Windows gives no
    /// Credential Manager (error 1312). `TACENTA_REAL_KEYCHAIN=1 cargo test
    /// -p tacenta-client credential_manager -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn the_counter_round_trips_through_credential_manager() {
        use crate::tpm_store::CounterCell;
        use rand::RngCore;
        if std::env::var_os("TACENTA_REAL_KEYCHAIN").is_none() {
            return;
        }
        let service = format!("test.counter-{}", rand::rng().next_u64());
        let c = KeychainCounter::new(&service).unwrap();
        assert_eq!(c.read().unwrap(), None);
        c.write(0).unwrap();
        assert_eq!(c.read().unwrap(), Some(0));
        c.write(41).unwrap();
        assert_eq!(c.read().unwrap(), Some(41));
        assert!(delete_counter_for_tests(&service));
        assert_eq!(c.read().unwrap(), None);
    }

    /// The real login keychain of this Mac, under a name of its own, removed
    /// after: `cargo test -p tacenta-client --lib login_keychain -- --ignored`.
    /// It asks for nothing.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the login keychain; the mac-stores CI job runs it"]
    fn the_counter_round_trips_through_the_login_keychain() {
        use crate::tpm_store::CounterCell;
        let service = format!("com.tacenta.test.counter-{:016x}", rand::random::<u64>());
        struct Gone<'a>(&'a str);
        impl Drop for Gone<'_> {
            fn drop(&mut self) {
                let args = ["delete-generic-password", "-s", self.0];
                run("/usr/bin/security", &args, "").ok();
            }
        }
        let gone = Gone(&service);
        let c = KeychainCounter::new(&service).unwrap();
        assert_eq!(c.read().unwrap(), None);
        for n in [0, 41, u64::MAX] {
            c.write(n).unwrap();
            assert_eq!(c.read().unwrap(), Some(n));
        }
        drop(gone);
        assert_eq!(c.read().unwrap(), None);
    }

    /// A script in a tool's place: it notes its arguments and input, then
    /// answers as told.
    #[cfg(unix)]
    struct Tool(std::path::PathBuf);

    #[cfg(unix)]
    impl Tool {
        fn new(code: i32, stdout: &str, stderr: &str) -> Tool {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = std::env::temp_dir().join(format!(
                "tacenta-keychain-tool-{:016x}",
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("out"), stdout).unwrap();
            std::fs::write(dir.join("err"), stderr).unwrap();
            let script = dir.join("tool");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\ncd '{}' || exit 99\nprintf '%s\\n' \"$@\" > args\n\
                     cat > in\ncat out\ncat err >&2\nexit {code}\n",
                    dir.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            // A test forking at this moment may hold the script open for
            // writing, and Linux then refuses to run it: wait that out.
            while let Err(e) = Command::new(&script).stdin(Stdio::null()).output() {
                assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy, "{e}");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Tool(dir)
        }
        fn path(&self) -> String {
            self.0.join("tool").to_str().unwrap().to_owned()
        }
        fn saw(&self, what: &str) -> String {
            std::fs::read_to_string(self.0.join(what)).unwrap()
        }
    }

    #[cfg(unix)]
    impl Drop for Tool {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// What came of a call, for comparing.
    #[cfg(unix)]
    fn kind<T>(r: Result<T, SecureStoreError>) -> Result<T, &'static str> {
        r.map_err(|e| match e {
            SecureStoreError::Unavailable(r) if r.starts_with("keyringLocked: ") => "unavailable",
            SecureStoreError::Unavailable(_) => "unavailable, with no code",
            SecureStoreError::InvalidArgument(_) => "argument",
            SecureStoreError::Backend(_) => "backend",
            SecureStoreError::DeviceNotSecureEnough(_) | SecureStoreError::DeviceLockChanged => {
                "no key"
            }
        })
    }

    /// Only "not there" is read as absent. Were a locked or broken keychain
    /// read so, a first run would write a new zero over the real count.
    #[cfg(unix)]
    #[test]
    fn what_the_macs_security_tool_answers() {
        let locked = "security: SecKeychainItemCopyContent: User interaction is not allowed.";
        let not_there = "security: SecKeychainSearchCopyNext: The specified item could not be \
                         found in the keychain.";
        let no_keychain = "security: SecKeychainSearchCopyNext: A default keychain could not be \
                           found.";
        for (code, out, err, want) in [
            (0, "41\n", "", Ok(Some("41".to_owned()))),
            (44, "", not_there, Ok(None)),
            (36, "", locked, Err("unavailable")),
            (1, "", "the keychain is LOCKED", Err("unavailable")),
            (37, "", no_keychain, Err("backend")),
            (1, "", "", Err("backend")),
        ] {
            let tool = Tool::new(code, out, err);
            assert_eq!(
                kind(security::read(&tool.path(), "svc", "acc")),
                want,
                "{code} {err}"
            );
            assert_eq!(
                tool.saw("args"),
                "find-generic-password\n-s\nsvc\n-a\nacc\n-w\n"
            );
        }
        for (code, err, want) in [
            (0, "", Ok(())),
            (0, "password has been changed.", Ok(())),
            (
                0,
                "add-generic-password: returned Error -25299",
                Err("backend"),
            ),
            (0, "the command failed", Err("backend")),
            (1, "", Err("backend")),
            (36, locked, Err("unavailable")),
            (0, "error: the keychain is locked", Err("unavailable")),
        ] {
            let tool = Tool::new(code, "", err);
            assert_eq!(
                kind(security::write(&tool.path(), "svc", "acc", "42")),
                want,
                "{code} {err}"
            );
            // The value is on standard input, where no other process sees it.
            assert_eq!(tool.saw("args"), "-i\n");
            assert_eq!(
                tool.saw("in"),
                "add-generic-password -U -s svc -a acc -w 42\n"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_linuxs_secret_tool_answers() {
        let down = "secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY";
        for (code, out, err, want) in [
            (0, "41\n", "", Ok(Some("41".to_owned()))),
            (0, "41", "", Ok(Some("41".to_owned()))),
            (1, "", "", Ok(None)),
            (1, "", down, Err("unavailable")),
            (0, "", "", Err("unavailable")),
            (2, "", "", Err("unavailable")),
            (1, "41\n", down, Err("unavailable")),
        ] {
            let tool = Tool::new(code, out, err);
            assert_eq!(
                kind(secret_tool::read(&tool.path(), "svc", "acc")),
                want,
                "{code} {err}"
            );
            assert_eq!(tool.saw("args"), "lookup\nservice\nsvc\naccount\nacc\n");
        }
        for (code, want) in [(0, Ok(())), (1, Err("unavailable"))] {
            let tool = Tool::new(code, "", "");
            assert_eq!(
                kind(secret_tool::write(&tool.path(), "svc", "acc", "42")),
                want
            );
            assert_eq!(
                tool.saw("args"),
                "store\n--label=tacenta svc acc\nservice\nsvc\naccount\nacc\n"
            );
            assert_eq!(tool.saw("in"), "42");
        }
        // No bus: secret-tool would answer as if the item were not there.
        assert_eq!(kind(require_bus(None)), Err("unavailable"));
        assert_eq!(kind(require_bus(Some("".into()))), Err("unavailable"));
        assert_eq!(kind(require_bus(Some("unix:path=/run/bus".into()))), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_is_not_installed_is_named() {
        for err in [
            security::read("/nowhere/security", "svc", "acc").unwrap_err(),
            secret_tool::read("/nowhere/secret-tool", "svc", "acc").unwrap_err(),
        ] {
            assert!(
                matches!(&err, SecureStoreError::DeviceNotSecureEnough(r) if r == "addonMissing"),
                "{err}"
            );
        }
    }

    #[test]
    fn counters_parse_strictly() {
        assert_eq!(parse_counter("0").unwrap(), 0);
        assert_eq!(parse_counter("18446744073709551615").unwrap(), u64::MAX);
        for bad in ["", "01", "-1", "x1", "18446744073709551616", "1 "] {
            assert!(parse_counter(bad).is_err(), "{bad:?} is refused");
        }
    }

    #[test]
    fn a_service_name_cannot_carry_a_command() {
        assert!(check_service("com.example.alice").is_ok());
        for bad in ["", ".x", "a b", "a\nadd", "a;b", "a-w"] {
            let ok = check_service(bad).is_ok();
            assert_eq!(ok, bad == "a-w", "{bad:?}");
            let refused = KeychainCounter::new(bad).err();
            let named = matches!(refused, Some(SecureStoreError::InvalidArgument(_)));
            assert_eq!(named, !ok, "{bad:?}");
        }
    }
}
