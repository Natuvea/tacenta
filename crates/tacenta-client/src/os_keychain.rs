//! A ready-made [`SecureStore`] on the operating system's keychain, through
//! the tools the system ships and no new dependency: `security` on macOS (the
//! login Keychain) and `secret-tool` on Linux (the Secret Service, as GNOME
//! Keyring and KWallet provide it). The same store, item for item, as the
//! TypeScript head's `osKeychainStore`, so either can read what the other
//! wrote. Secrets reach those tools on standard input, never on a command
//! line another process could read.
//!
//! A keychain that is locked or not running is
//! [`SecureStoreError::Unavailable`] (retry later, keep the blob); a missing
//! tool, an unsupported system, or an item of the wrong shape is
//! [`SecureStoreError::Backend`]. Once the key exists, a missing counter is
//! refused rather than read as zero. One process at a time per service;
//! calls within a process are serialised.
//!
//! A headless server usually runs no Secret Service, so there this store
//! reports `Unavailable`: such a machine has no keychain to offer, and the
//! app must decide where its key and counter live.

use crate::secure_store::{SecureStore, SecureStoreError};
use rand::TryRngCore;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::Write;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::{Command, Stdio};
use std::sync::Mutex;

const KEY_ACCOUNT: &str = "state-wrap-key.v1";
const COUNTER_ACCOUNT: &str = "state-rollback-counter.v1";

/// The operating system's keychain as a [`SecureStore`], under one service
/// name (for example `"com.example.bot.alice"`). macOS and Linux only.
pub struct OsKeychainStore {
    service: String,
    lock: Mutex<()>,
}

impl OsKeychainStore {
    /// A store under `service`: letters, digits, `.` and `-`, starting with
    /// a letter or digit.
    pub fn new(service: &str) -> Result<OsKeychainStore, SecureStoreError> {
        let mut chars = service.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
        if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
            return Err(backend("service must be letters, digits, '.' or '-'"));
        }
        Ok(OsKeychainStore {
            service: service.to_owned(),
            lock: Mutex::new(()),
        })
    }

    fn read_counter(&self) -> Result<u64, SecureStoreError> {
        match read(&self.service, COUNTER_ACCOUNT)? {
            Some(text) => parse_counter(&text),
            None if read(&self.service, KEY_ACCOUNT)?.is_some() => {
                Err(backend("the rollback counter is missing"))
            }
            None => Ok(0),
        }
    }
}

impl SecureStore for OsKeychainStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| backend("a keychain call panicked"))?;
        if let Some(stored) = read(&self.service, KEY_ACCOUNT)? {
            return decode_key(&stored);
        }
        if read(&self.service, COUNTER_ACCOUNT)?.is_some() {
            return Err(backend("a rollback counter exists without its key"));
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut key)
            .map_err(|e| backend(&format!("the system random source failed: {e}")))?;
        let hex = hex_encode(&key);
        // The counter first: once the key exists, a missing counter is refused.
        write(&self.service, COUNTER_ACCOUNT, "0")?;
        write(&self.service, KEY_ACCOUNT, &hex)?;
        match read(&self.service, KEY_ACCOUNT)? {
            Some(back) if back == hex => Ok(key),
            _ => Err(backend("the wrapping key could not be read back")),
        }
    }

    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| backend("a keychain call panicked"))?;
        self.read_counter()
    }

    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| backend("a keychain call panicked"))?;
        let next = self
            .read_counter()?
            .checked_add(1)
            .ok_or_else(|| backend("the rollback counter is exhausted"))?;
        write(&self.service, COUNTER_ACCOUNT, &next.to_string())?;
        if self.read_counter()? != next {
            return Err(backend("the rollback counter did not advance"));
        }
        Ok(next)
    }
}

fn backend(reason: &str) -> SecureStoreError {
    SecureStoreError::Backend(reason.to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn unavailable(reason: String) -> SecureStoreError {
    SecureStoreError::Unavailable(reason)
}

fn parse_counter(text: &str) -> Result<u64, SecureStoreError> {
    let canonical = text == "0" || (!text.starts_with('0') && text.len() <= 20);
    if !canonical || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(backend("the rollback counter is not a 64-bit count"));
    }
    text.parse()
        .map_err(|_| backend("the rollback counter is not a 64-bit count"))
}

fn decode_key(text: &str) -> Result<[u8; 32], SecureStoreError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(backend("the wrapping key is not 32 bytes"));
    }
    let mut key = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        let s = std::str::from_utf8(pair).map_err(|_| backend("the wrapping key is not hex"))?;
        key[i] = u8::from_str_radix(s, 16).map_err(|_| backend("the wrapping key is not hex"))?;
    }
    Ok(key)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
                backend(&format!("the keychain tool {program} is not installed"))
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
    let r = run(
        "/usr/bin/security",
        &["find-generic-password", "-s", service, "-a", account, "-w"],
        "",
    )?;
    if r.code == Some(0) {
        return Ok(Some(r.stdout.trim_end_matches('\n').to_owned()));
    }
    // 44: errSecItemNotFound, as the tool reports it.
    if r.code == Some(44) || r.stderr.contains("could not be found") {
        return Ok(None);
    }
    if is_locked(&r.stderr) {
        return Err(unavailable(format!("the Keychain is locked: {}", r.stderr)));
    }
    Err(backend(&format!(
        "the Keychain refused a read: {}",
        r.stderr
    )))
}

#[cfg(target_os = "macos")]
fn write(service: &str, account: &str, value: &str) -> Result<(), SecureStoreError> {
    // `security -i` reads its commands from standard input, so the value is
    // never on a command line. -U updates in place. The service is checked
    // by `new`; the value is hex or decimal.
    let r = run(
        "/usr/bin/security",
        &["-i"],
        &format!("add-generic-password -U -s {service} -a {account} -w {value}\n"),
    )?;
    let lower = r.stderr.to_ascii_lowercase();
    if r.code != Some(0) || lower.contains("error") || lower.contains("fail") {
        if is_locked(&r.stderr) {
            return Err(unavailable(format!("the Keychain is locked: {}", r.stderr)));
        }
        return Err(backend(&format!(
            "the Keychain refused a write: {}",
            r.stderr
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_locked(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("interaction is not allowed") || lower.contains("locked")
}

// Without a session bus there is no Secret Service, and secret-tool's lookup
// then exits as it does for an absent item: refuse first, so a counter is
// never read as zero for want of a keyring.
#[cfg(target_os = "linux")]
fn require_bus() -> Result<(), SecureStoreError> {
    match std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        Some(v) if !v.is_empty() => Ok(()),
        _ => Err(unavailable(
            "no session bus, so no Secret Service to keep the key and counter".to_owned(),
        )),
    }
}

#[cfg(target_os = "linux")]
fn read(service: &str, account: &str) -> Result<Option<String>, SecureStoreError> {
    require_bus()?;
    let r = run(
        "secret-tool",
        &["lookup", "service", service, "account", account],
        "",
    )?;
    if r.code == Some(0) && !r.stdout.is_empty() {
        return Ok(Some(r.stdout.trim_end_matches('\n').to_owned()));
    }
    if r.code == Some(1) && r.stderr.is_empty() {
        return Ok(None);
    }
    Err(unavailable(format!(
        "the Secret Service is not available: {}",
        r.stderr
    )))
}

#[cfg(target_os = "linux")]
fn write(service: &str, account: &str, value: &str) -> Result<(), SecureStoreError> {
    require_bus()?;
    let label = format!("--label=tacenta {service} {account}");
    let r = run(
        "secret-tool",
        &["store", &label, "service", service, "account", account],
        value,
    )?;
    if r.code != Some(0) {
        return Err(unavailable(format!(
            "the Secret Service refused a write: {}",
            r.stderr
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read(_service: &str, _account: &str) -> Result<Option<String>, SecureStoreError> {
    Err(backend("no keychain store for this system"))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn write(_service: &str, _account: &str, _value: &str) -> Result<(), SecureStoreError> {
    Err(backend("no keychain store for this system"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_keys_parse_strictly() {
        assert_eq!(parse_counter("0").unwrap(), 0);
        assert_eq!(parse_counter("18446744073709551615").unwrap(), u64::MAX);
        for bad in ["", "01", "-1", "x1", "18446744073709551616", "1 "] {
            assert!(parse_counter(bad).is_err(), "{bad:?} is refused");
        }
        let key = [0xabu8; 32];
        assert_eq!(decode_key(&hex_encode(&key)).unwrap(), key);
        assert!(
            decode_key(&"AB".repeat(32)).is_err(),
            "upper-case hex is not what this store writes"
        );
        assert!(decode_key(&"ab".repeat(31)).is_err());
    }

    #[test]
    fn a_service_name_cannot_carry_a_command() {
        assert!(OsKeychainStore::new("com.example.alice").is_ok());
        for bad in ["", ".x", "a b", "a\nadd", "a;b", "a-w"] {
            let ok = OsKeychainStore::new(bad).is_ok();
            assert_eq!(ok, bad == "a-w", "{bad:?}");
        }
    }
}
