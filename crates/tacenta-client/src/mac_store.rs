//! A Mac computer's store key in its Secure Enclave, used only after a
//! current fingerprint. See [`TouchIdStore`].

use crate::secure_store::{SecureStore, SecureStoreError};
use crate::tpm_store::{CounterCell, make_dir, read_file, write_file};
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// What the wrapping key is the HMAC of, as in the TPM store.
const LABEL: &[u8] = b"tacenta:state-wrap-key:v1";
/// The Secure Enclave key's blob, its public half, the peer's public key and
/// the fingers it was made under, in one file so they appear whole or not at
/// all: each part with a two-byte big-endian length. The last part is left out
/// if the system did not say.
const KEY_FILE: &str = "se-key.v1";
/// An uncompressed P-256 point.
const POINT_LEN: usize = 65;

/// A key: its blob, its public half, the peer's public key, and the fingers
/// enrolled when it was made, if known.
pub(crate) struct Key {
    pub(crate) blob: Vec<u8>,
    pub(crate) public: Vec<u8>,
    pub(crate) peer: Vec<u8>,
    pub(crate) fingers: Option<Vec<u8>>,
}

/// The fingers this Mac takes now.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum Fingers {
    /// Some, as the system sums them up: other fingers, another value.
    Enrolled(Vec<u8>),
    /// None is enrolled.
    None,
    /// The system does not say now (a lockout, say).
    Unknown,
}

/// The Secure Enclave, as this store uses it. The real one is Security
/// framework; tests use a fake.
pub(crate) trait Enclave: Send + Sync {
    /// Make a key that needs a current finger, and a peer key whose private
    /// half is thrown away: the key's blob, its public half, the peer's public
    /// key. Asks for no finger.
    fn create(&self) -> Result<Key, SecureStoreError>;
    /// The fingers enrolled now. Asks for no finger.
    fn fingers(&self) -> Fingers;
    /// The key from its blob: its public half, then the shared secret with
    /// `peer` (this asks for the finger).
    fn agree(
        &self,
        blob: &[u8],
        expect_public: &[u8],
        peer: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SecureStoreError>;
}

/// A [`SecureStore`] for a Mac whose key is held by its Secure Enclave and
/// used only after a current fingerprint, checked inside the Secure Enclave
/// (a measurement showed that the chip does not limit guesses at an app
/// password).
///
/// **The key.** On first use the Secure Enclave makes a P-256 key that never
/// leaves it, usable only after a match with a finger enrolled when it was
/// made (`biometryCurrentSet`): adding or removing a finger kills it. It is not
/// in the keychain; its blob, useless on any other Mac, sits in the store's
/// folder with its public half and a peer's public key whose private half was
/// thrown away. The wrapping key is the HMAC of a fixed label under their
/// shared secret, so it exists only after a finger, on this Mac. On every open
/// the key's public half must match the one saved, so a blob the system
/// silently replaces with a new key is refused, never used. (The public half
/// travels inside the blob, so a blob damaged elsewhere passes that check and
/// is refused at the key exchange instead.)
///
/// **What is checked.** A key that can't be made (no Secure Enclave, as on an
/// Intel Mac without the T2 chip) is
/// [`SecureStoreError::DeviceNotSecureEnough`] `noSecureEnclave`, and so is no
/// Touch ID or no finger set up, as `noTouchId`. A lockout after failed
/// matches (until the Mac's password is typed) is
/// [`SecureStoreError::Unavailable`] `fingerLocked`; a cancelled prompt
/// is `cancelled`; any other refusal is `touchIdFailed` with the
/// system's domain and code. The system has no code of its own for a key whose
/// fingers changed, so a kept key that is refused, not by a cancel, while the
/// enrolled fingers differ from the ones it was made under, or none is left,
/// is [`SecureStoreError::DeviceLockChanged`]. (Not yet tried by changing a
/// finger on a real Mac.)
///
/// **The counter** is the login keychain item the TPM store uses
/// (`tpm-state-rollback-counter.v1` under `service`).
///
/// **What it does not do.** Someone who knows the Mac's password can unlock
/// the finger check again after a lockout and try more fingers (measured, 21
/// Dec); a finger can be forced. The blob is read back through an attribute
/// Apple's own CryptoKit uses but does not document (`"toid"`); if that
/// changed, the store refuses, and the computer is linked again by starting
/// it afresh. Code running as the user while the store is open can read the
/// state. The shared secret is copied out and wiped, but the system's own
/// copy of it is freed, not wiped.
pub struct TouchIdStore {
    dir: PathBuf,
    enclave: Box<dyn Enclave>,
    counter: Box<dyn CounterCell>,
    key: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl TouchIdStore {
    /// A store whose key files live in `dir` (created owner-only if absent)
    /// and whose counter is the keychain item under `service` (letters,
    /// digits, `.` and `-`). Nothing touches the Secure Enclave until the key
    /// is first asked for. macOS only; elsewhere `deviceNotSecureEnough`
    /// `unsupportedSystem`.
    pub fn new(dir: &Path, service: &str) -> Result<TouchIdStore, SecureStoreError> {
        #[cfg(target_os = "macos")]
        {
            let counter = crate::os_keychain::KeychainCounter::new(service)?;
            Ok(TouchIdStore::with_parts(
                dir,
                Box::new(macos::SecurityFramework { finger: true }),
                Box::new(counter),
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (dir, service);
            Err(SecureStoreError::DeviceNotSecureEnough(
                "unsupportedSystem".into(),
            ))
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn with_parts(
        dir: &Path,
        enclave: Box<dyn Enclave>,
        counter: Box<dyn CounterCell>,
    ) -> TouchIdStore {
        TouchIdStore {
            dir: dir.to_owned(),
            enclave,
            counter,
            key: Mutex::new(None),
        }
    }

    fn kept(&self) -> Result<Option<Key>, SecureStoreError> {
        let Some(bytes) = read_file(&self.dir.join(KEY_FILE))? else {
            return Ok(None);
        };
        let bad = || backend("the Secure Enclave key file is malformed");
        let mut rest = bytes.as_slice();
        let mut parts = Vec::new();
        while !rest.is_empty() {
            let (len, tail) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
            let len = u16::from_be_bytes(*len) as usize;
            if len == 0 || len > tail.len() {
                return Err(bad());
            }
            parts.push(tail[..len].to_vec());
            rest = &tail[len..];
        }
        let fingers = if parts.len() == 4 { parts.pop() } else { None };
        let [blob, public, peer] = <[Vec<u8>; 3]>::try_from(parts).map_err(|_| bad())?;
        if public.len() != POINT_LEN || peer.len() != POINT_LEN {
            return Err(bad());
        }
        Ok(Some(Key {
            blob,
            public,
            peer,
            fingers,
        }))
    }

    fn counter_value(&self) -> Result<u64, SecureStoreError> {
        match self.counter.read()? {
            Some(value) => Ok(value),
            None if self.kept()?.is_some() => Err(backend("the rollback counter is missing")),
            None => Ok(0),
        }
    }
}

impl SecureStore for TouchIdStore {
    fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
        let mut cached = self
            .key
            .lock()
            .map_err(|_| backend("a Secure Enclave call panicked"))?;
        if let Some(key) = cached.as_ref() {
            return Ok(**key);
        }
        let held = match self.kept()? {
            Some(key) => key,
            None => {
                // The counter first, as in the TPM store: once the key
                // exists, a missing counter is refused.
                match self.counter.read()? {
                    None => self.counter.write(0)?,
                    Some(0) => {}
                    Some(_) => {
                        return Err(backend(
                            "a rollback counter exists without the Secure Enclave key",
                        ));
                    }
                }
                let Key {
                    blob,
                    public,
                    peer,
                    fingers,
                } = self.enclave.create()?;
                if public.len() != POINT_LEN || peer.len() != POINT_LEN || blob.is_empty() {
                    return Err(backend("the Secure Enclave gave a key of the wrong shape"));
                }
                let mut file = Vec::new();
                let fingers = fingers.filter(|f| !f.is_empty());
                for part in [&blob, &public, &peer].into_iter().chain(&fingers) {
                    let len = u16::try_from(part.len())
                        .map_err(|_| backend("a Secure Enclave key part is too long"))?;
                    file.extend_from_slice(&len.to_be_bytes());
                    file.extend_from_slice(part);
                }
                // The first finger before the key is kept: a Mac where no
                // finger can be used keeps no key it could never open.
                let shared = self.enclave.agree(&blob, &public, &peer)?;
                make_dir(&self.dir)?;
                write_file(&self.dir, KEY_FILE, &file)?;
                let key = wrap_key_from(&shared)?;
                let out = *key;
                *cached = Some(key);
                return Ok(out);
            }
        };
        let shared = self
            .enclave
            .agree(&held.blob, &held.public, &held.peer)
            .map_err(|e| match e {
                SecureStoreError::Unavailable(r) if r == "cancelled" => {
                    SecureStoreError::Unavailable(r)
                }
                SecureStoreError::Unavailable(_) | SecureStoreError::DeviceNotSecureEnough(_)
                    if changed(held.fingers.as_deref(), &self.enclave.fingers()) =>
                {
                    SecureStoreError::DeviceLockChanged
                }
                e => e,
            })?;
        let key = wrap_key_from(&shared)?;
        let out = *key;
        *cached = Some(key);
        Ok(out)
    }

    fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .key
            .lock()
            .map_err(|_| backend("a Secure Enclave call panicked"))?;
        self.counter_value()
    }

    fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
        let _guard = self
            .key
            .lock()
            .map_err(|_| backend("a Secure Enclave call panicked"))?;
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

fn wrap_key_from(shared: &[u8]) -> Result<Zeroizing<[u8; 32]>, SecureStoreError> {
    let mut mac = <Hmac<Sha256>>::new_from_slice(shared)
        .map_err(|_| backend("the shared secret is empty"))?;
    mac.update(LABEL);
    Ok(Zeroizing::new(<[u8; 32]>::from(
        mac.finalize().into_bytes(),
    )))
}

/// Whether a key made under the fingers `then` can't work under those of
/// `now`. Without a record from then, only having none left says so.
fn changed(then: Option<&[u8]>, now: &Fingers) -> bool {
    match now {
        Fingers::Enrolled(now) => then.is_some_and(|then| then != now),
        Fingers::None => true,
        Fingers::Unknown => false,
    }
}

fn backend(reason: &str) -> SecureStoreError {
    SecureStoreError::Backend(reason.to_owned())
}

/// What a refusal from the Secure Enclave or Touch ID means, from its error
/// domain and code. Only the public `LAError` codes and the system's cancel
/// (`-128`) are named; anything else is reported by domain and code, and
/// refused. A key that cannot be made means this Mac cannot keep one.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn refusal(domain: &str, code: i64, creating: bool) -> SecureStoreError {
    let unavailable = |r: &str| SecureStoreError::Unavailable(r.to_owned());
    let no_key = |r: &str| SecureStoreError::DeviceNotSecureEnough(r.to_owned());
    match (domain, code) {
        _ if creating => no_key(&format!("noSecureEnclave: {domain} {code}")),
        ("com.apple.LocalAuthentication", -8) => unavailable("fingerLocked"),
        ("com.apple.LocalAuthentication", -2 | -4 | -9 | -1004) => unavailable("cancelled"),
        ("com.apple.LocalAuthentication", -7..=-5) => no_key("noTouchId"),
        ("com.apple.LocalAuthentication", -1) => unavailable("fingerNotMatched"),
        (_, -128) => unavailable("cancelled"),
        _ => unavailable(&format!("touchIdFailed: {domain} {code}")),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    //! Security framework, called directly. The Secure Enclave key is made
    //! outside the keychain (`kSecAttrIsPermanent` false), so a plain
    //! command-line program needs no entitlement; its blob comes back from
    //! the key's attributes under `"toid"`, and goes back in the attributes,
    //! with empty data (given as the data, the system makes a new key).

    use super::{Enclave, Fingers, Key, POINT_LEN, backend, refusal};
    use crate::secure_store::SecureStoreError;
    use std::ffi::{CStr, c_char, c_long, c_void};
    use std::ptr::null;
    use zeroize::Zeroizing;

    type CFTypeRef = *const c_void;
    type CFIndex = c_long;

    /// Only ever passed by address.
    #[repr(C)]
    struct CallBacks {
        _opaque: [u8; 0],
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: CallBacks;
        static kCFTypeDictionaryValueCallBacks: CallBacks;
        static kCFBooleanFalse: CFTypeRef;
        fn CFDictionaryCreate(
            a: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            n: CFIndex,
            kc: *const CallBacks,
            vc: *const CallBacks,
        ) -> CFTypeRef;
        fn CFDictionaryGetValue(d: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFDataCreate(a: CFTypeRef, bytes: *const u8, n: CFIndex) -> CFTypeRef;
        fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
        fn CFDataGetLength(d: CFTypeRef) -> CFIndex;
        fn CFNumberCreate(a: CFTypeRef, kind: CFIndex, value: *const c_void) -> CFTypeRef;
        fn CFStringCreateWithCString(a: CFTypeRef, s: *const c_char, enc: u32) -> CFTypeRef;
        fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, n: CFIndex, enc: u32) -> bool;
        fn CFErrorGetDomain(e: CFTypeRef) -> CFTypeRef;
        fn CFErrorGetCode(e: CFTypeRef) -> CFIndex;
        fn CFEqual(a: CFTypeRef, b: CFTypeRef) -> bool;
        fn CFRelease(o: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecAttrKeyType: CFTypeRef;
        static kSecAttrKeyTypeECSECPrimeRandom: CFTypeRef;
        static kSecAttrKeySizeInBits: CFTypeRef;
        static kSecAttrKeyClass: CFTypeRef;
        static kSecAttrKeyClassPublic: CFTypeRef;
        static kSecAttrTokenID: CFTypeRef;
        static kSecAttrTokenIDSecureEnclave: CFTypeRef;
        static kSecAttrIsPermanent: CFTypeRef;
        static kSecAttrAccessControl: CFTypeRef;
        static kSecPrivateKeyAttrs: CFTypeRef;
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFTypeRef;
        static kSecKeyAlgorithmECDHKeyExchangeStandard: CFTypeRef;
        fn SecAccessControlCreateWithFlags(
            a: CFTypeRef,
            protection: CFTypeRef,
            flags: u64,
            err: *mut CFTypeRef,
        ) -> CFTypeRef;
        fn SecKeyCreateRandomKey(params: CFTypeRef, err: *mut CFTypeRef) -> CFTypeRef;
        fn SecKeyCopyAttributes(key: CFTypeRef) -> CFTypeRef;
        fn SecKeyCopyPublicKey(key: CFTypeRef) -> CFTypeRef;
        fn SecKeyCopyExternalRepresentation(key: CFTypeRef, err: *mut CFTypeRef) -> CFTypeRef;
        fn SecKeyCreateWithData(
            data: CFTypeRef,
            attrs: CFTypeRef,
            err: *mut CFTypeRef,
        ) -> CFTypeRef;
        fn SecKeyCopyKeyExchangeResult(
            key: CFTypeRef,
            alg: CFTypeRef,
            public: CFTypeRef,
            params: CFTypeRef,
            err: *mut CFTypeRef,
        ) -> CFTypeRef;
    }

    // Only looked up by name, at run time: nothing here is typed.
    #[link(name = "LocalAuthentication", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *const c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    /// `LAPolicyDeviceOwnerAuthenticationWithBiometrics`.
    const WITH_BIOMETRICS: c_long = 1;
    /// `LAErrorPasscodeNotSet` and `LAErrorBiometryNotEnrolled`.
    const NONE_ENROLLED: [CFIndex; 2] = [-5, -7];

    const PRIVATE_KEY_USAGE: u64 = 1 << 30;
    pub(super) const BIOMETRY_CURRENT_SET: u64 = 1 << 3;
    const UTF8: u32 = 0x0800_0100;
    const NUMBER_INT: CFIndex = 9;

    /// A Core Foundation object this code owns, released when dropped.
    struct Owned(CFTypeRef);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: an object returned by a Create or Copy call, owned
                // by this value and released once.
                unsafe { CFRelease(self.0) }
            }
        }
    }

    fn owned(o: CFTypeRef, what: &str) -> Result<Owned, SecureStoreError> {
        if o.is_null() {
            Err(backend(&format!("{what} failed")))
        } else {
            Ok(Owned(o))
        }
    }

    fn dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Result<Owned, SecureStoreError> {
        let keys: Vec<CFTypeRef> = pairs.iter().map(|p| p.0).collect();
        let values: Vec<CFTypeRef> = pairs.iter().map(|p| p.1).collect();
        // SAFETY: the arrays hold `len` valid objects; the callbacks retain them.
        owned(
            unsafe {
                CFDictionaryCreate(
                    null(),
                    keys.as_ptr(),
                    values.as_ptr(),
                    pairs.len() as CFIndex,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                )
            },
            "a dictionary",
        )
    }

    fn data(bytes: &[u8]) -> Result<Owned, SecureStoreError> {
        // SAFETY: the slice is valid for its length; the data copies it.
        owned(
            unsafe { CFDataCreate(null(), bytes.as_ptr(), bytes.len() as CFIndex) },
            "a data object",
        )
    }

    fn bytes(d: CFTypeRef) -> Vec<u8> {
        // SAFETY: `d` is a live CFData; its pointer is valid for its length.
        unsafe { std::slice::from_raw_parts(CFDataGetBytePtr(d), CFDataGetLength(d) as usize) }
            .to_vec()
    }

    fn string(s: &CStr) -> Result<Owned, SecureStoreError> {
        // SAFETY: a NUL-terminated string.
        owned(
            unsafe { CFStringCreateWithCString(null(), s.as_ptr(), UTF8) },
            "a string",
        )
    }

    fn number(n: i32) -> Result<Owned, SecureStoreError> {
        // SAFETY: points at an i32, the kind named.
        owned(
            unsafe { CFNumberCreate(null(), NUMBER_INT, (&n as *const i32).cast()) },
            "a number",
        )
    }

    /// The refusal an error object stands for, then releases it.
    fn refused(err: CFTypeRef, creating: bool) -> SecureStoreError {
        if err.is_null() {
            return backend("the Secure Enclave refused, with no error");
        }
        let err = Owned(err);
        // SAFETY: `err` is a live CFError; the domain is borrowed from it.
        let (domain, code) = unsafe {
            let mut buf = [0 as c_char; 128];
            let ok = CFStringGetCString(CFErrorGetDomain(err.0), buf.as_mut_ptr(), 128, UTF8);
            let domain = if ok {
                CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
            } else {
                String::new()
            };
            (domain, CFErrorGetCode(err.0) as i64)
        };
        refusal(&domain, code, creating)
    }

    fn public_of(key: CFTypeRef) -> Result<Vec<u8>, SecureStoreError> {
        // SAFETY: `key` is a live SecKey; both results are owned.
        let public = owned(unsafe { SecKeyCopyPublicKey(key) }, "the public half")?;
        let mut err = null();
        let raw = unsafe { SecKeyCopyExternalRepresentation(public.0, &mut err) };
        if raw.is_null() {
            return Err(refused(err, false));
        }
        Ok(bytes(Owned(raw).0))
    }

    fn random_key(attrs: &Owned, creating: bool) -> Result<Owned, SecureStoreError> {
        let mut err = null();
        // SAFETY: a valid attribute dictionary.
        let key = unsafe { SecKeyCreateRandomKey(attrs.0, &mut err) };
        if key.is_null() {
            return Err(refused(err, creating));
        }
        Ok(Owned(key))
    }

    /// The Secure Enclave through Security framework. `finger` is false
    /// only in tests: a key that needs no finger, so the real calls can be
    /// tested with nobody at the Mac.
    pub(super) struct SecurityFramework {
        pub(super) finger: bool,
    }

    impl Enclave for SecurityFramework {
        fn fingers(&self) -> Fingers {
            type Send = unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void;
            type Can =
                unsafe extern "C" fn(*mut c_void, *const c_void, c_long, *mut CFTypeRef) -> bool;
            // SAFETY: `objc_msgSend` is called as the methods are declared:
            // `new`, `evaluatedPolicyDomainState` and `release` take nothing,
            // `canEvaluatePolicy:error:` a policy and where to put an error.
            // What they give is borrowed until the pool ends; an `NSData` is
            // a `CFData`, an `NSError` a `CFError`.
            unsafe {
                let class = objc_getClass(c"LAContext".as_ptr());
                if class.is_null() {
                    return Fingers::Unknown;
                }
                let send: Send = std::mem::transmute(objc_msgSend as *const c_void);
                let can: Can = std::mem::transmute(objc_msgSend as *const c_void);
                let sel = |s: &CStr| sel_registerName(s.as_ptr());
                let pool = objc_autoreleasePoolPush();
                let context = send(class, sel(c"new"));
                let mut err = null();
                let taken = can(
                    context,
                    sel(c"canEvaluatePolicy:error:"),
                    WITH_BIOMETRICS,
                    &mut err,
                );
                let found = if taken {
                    let sum = send(context, sel(c"evaluatedPolicyDomainState"));
                    match sum.is_null() {
                        true => Fingers::Unknown,
                        false => Fingers::Enrolled(bytes(sum)),
                    }
                } else if !err.is_null() && NONE_ENROLLED.contains(&CFErrorGetCode(err)) {
                    Fingers::None
                } else {
                    Fingers::Unknown
                };
                send(context, sel(c"release"));
                objc_autoreleasePoolPop(pool);
                found
            }
        }

        fn create(&self) -> Result<Key, SecureStoreError> {
            // Before the key, so a finger added meanwhile never passes for
            // one the key was made under.
            let fingers = match self.fingers() {
                Fingers::Enrolled(sum) if self.finger => Some(sum),
                _ => None,
            };
            let bits = number(256)?;
            let toid = string(c"toid")?;
            // SAFETY: framework constants, valid for the process's life.
            unsafe {
                let mut err = null();
                let access = SecAccessControlCreateWithFlags(
                    null(),
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    if self.finger {
                        PRIVATE_KEY_USAGE | BIOMETRY_CURRENT_SET
                    } else {
                        PRIVATE_KEY_USAGE
                    },
                    &mut err,
                );
                if access.is_null() {
                    return Err(refused(err, true));
                }
                let access = Owned(access);
                let private = dict(&[
                    (kSecAttrIsPermanent, kCFBooleanFalse),
                    (kSecAttrAccessControl, access.0),
                ])?;
                let key = random_key(
                    &dict(&[
                        (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                        (kSecAttrKeySizeInBits, bits.0),
                        (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
                        (kSecPrivateKeyAttrs, private.0),
                    ])?,
                    true,
                )?;
                let attrs = owned(SecKeyCopyAttributes(key.0), "the key's attributes")?;
                let blob = CFDictionaryGetValue(attrs.0, toid.0);
                if blob.is_null() {
                    return Err(SecureStoreError::DeviceNotSecureEnough(
                        "noSecureEnclave: the key has no blob".into(),
                    ));
                }
                let blob = bytes(blob);
                let public = public_of(key.0)?;
                // The peer: an ordinary key, whose private half goes with it.
                let peer = random_key(
                    &dict(&[
                        (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                        (kSecAttrKeySizeInBits, bits.0),
                    ])?,
                    false,
                )?;
                let peer = public_of(peer.0)?;
                Ok(Key {
                    blob,
                    public,
                    peer,
                    fingers,
                })
            }
        }

        fn agree(
            &self,
            blob: &[u8],
            expect_public: &[u8],
            peer: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
            let bits = number(256)?;
            let toid = string(c"toid")?;
            let blob = data(blob)?;
            let empty = data(&[])?;
            let peer = data(peer)?;
            // SAFETY: framework constants and owned objects, all live here.
            unsafe {
                let mut err = null();
                let key = SecKeyCreateWithData(
                    empty.0,
                    dict(&[
                        (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
                        (toid.0, blob.0),
                    ])?
                    .0,
                    &mut err,
                );
                if key.is_null() {
                    return Err(refused(err, false));
                }
                let key = Owned(key);
                // The same key, or none: given a blob it does not take back,
                // the system can make a new key without saying so.
                let expect = data(expect_public)?;
                let public = owned(SecKeyCopyPublicKey(key.0), "the public half")?;
                let raw = SecKeyCopyExternalRepresentation(public.0, &mut err);
                if raw.is_null() {
                    return Err(refused(err, false));
                }
                let raw = Owned(raw);
                if !CFEqual(raw.0, expect.0) {
                    return Err(backend(
                        "the Secure Enclave did not give back the key this store made",
                    ));
                }
                let peer_key = SecKeyCreateWithData(
                    peer.0,
                    dict(&[
                        (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                        (kSecAttrKeyClass, kSecAttrKeyClassPublic),
                        (kSecAttrKeySizeInBits, bits.0),
                    ])?
                    .0,
                    &mut err,
                );
                if peer_key.is_null() {
                    return Err(refused(err, false));
                }
                let peer_key = Owned(peer_key);
                let params = dict(&[])?;
                let shared = SecKeyCopyKeyExchangeResult(
                    key.0,
                    kSecKeyAlgorithmECDHKeyExchangeStandard,
                    peer_key.0,
                    params.0,
                    &mut err,
                );
                if shared.is_null() {
                    return Err(refused(err, false));
                }
                let shared = Owned(shared);
                let out = Zeroizing::new(bytes(shared.0));
                if out.len() != POINT_LEN / 2 {
                    return Err(backend("the shared secret has the wrong length"));
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed answer the Node store's test checks too, so a key file one
    /// head made gives the other the same wrapping key.
    #[test]
    fn the_wrapping_key_matches_the_node_stores() {
        let shared: Vec<u8> = (0..32u32).map(|i| ((i * 37 + 5) & 0xff) as u8).collect();
        let key = wrap_key_from(&shared).unwrap();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f9b53f5c40c9b1036b4ab40b9e00b56bd7c943a633e8c40423eb3aefcaecbd9c"
        );
    }
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A fake Secure Enclave: the secret is a hash of the blob and the peer,
    /// so the same blob gives the same key; `refuse` makes `agree` fail.
    struct Fake {
        made: Arc<AtomicUsize>,
        uses: Arc<AtomicUsize>,
        refuse: Option<SecureStoreError>,
        public: Vec<u8>,
        /// What the system says of the fingers now.
        fingers: fn() -> Fingers,
    }

    fn one_finger() -> Fingers {
        Fingers::Enrolled(vec![1])
    }

    impl Enclave for Fake {
        fn create(&self) -> Result<Key, SecureStoreError> {
            let n = self.made.fetch_add(1, Ordering::SeqCst) as u8;
            Ok(Key {
                blob: vec![n; 40],
                public: vec![4; POINT_LEN],
                peer: vec![n + 7; POINT_LEN],
                fingers: match (self.fingers)() {
                    Fingers::Enrolled(sum) => Some(sum),
                    _ => None,
                },
            })
        }
        fn fingers(&self) -> Fingers {
            (self.fingers)()
        }
        fn agree(
            &self,
            blob: &[u8],
            expect: &[u8],
            peer: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
            self.uses.fetch_add(1, Ordering::SeqCst);
            if let Some(e) = &self.refuse {
                return Err(match e {
                    SecureStoreError::Unavailable(r) => SecureStoreError::Unavailable(r.clone()),
                    SecureStoreError::DeviceNotSecureEnough(r) => {
                        SecureStoreError::DeviceNotSecureEnough(r.clone())
                    }
                    SecureStoreError::Backend(r) => SecureStoreError::Backend(r.clone()),
                    SecureStoreError::DeviceLockChanged => SecureStoreError::DeviceLockChanged,
                    SecureStoreError::InvalidArgument(why) => {
                        SecureStoreError::InvalidArgument(why)
                    }
                });
            }
            if expect != self.public.as_slice() {
                return Err(backend("not the key this store made"));
            }
            use sha2::Digest as _;
            let mut h = Sha256::new();
            h.update(blob);
            h.update(peer);
            Ok(Zeroizing::new(h.finalize().to_vec()))
        }
    }

    struct Counter(Mutex<Option<u64>>);
    impl CounterCell for Counter {
        fn read(&self) -> Result<Option<u64>, SecureStoreError> {
            Ok(*self.0.lock().unwrap())
        }
        fn write(&self, value: u64) -> Result<(), SecureStoreError> {
            *self.0.lock().unwrap() = Some(value);
            Ok(())
        }
    }

    fn dir() -> PathBuf {
        let mut b = [0u8; 8];
        rand::fill(&mut b);
        std::env::temp_dir().join(format!("tacenta-touchid-{}", hex::encode(b)))
    }

    fn store(
        dir: &Path,
        refuse: Option<SecureStoreError>,
    ) -> (TouchIdStore, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        store_under(dir, refuse, one_finger)
    }

    fn store_under(
        dir: &Path,
        refuse: Option<SecureStoreError>,
        fingers: fn() -> Fingers,
    ) -> (TouchIdStore, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (made, uses) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let fake = Fake {
            made: made.clone(),
            uses: uses.clone(),
            refuse,
            public: vec![4; POINT_LEN],
            fingers,
        };
        let s = TouchIdStore::with_parts(dir, Box::new(fake), Box::new(Counter(Mutex::new(None))));
        (s, made, uses)
    }

    #[test]
    fn the_key_is_made_once_and_the_same_after() {
        let d = dir();
        let (a, made, uses) = store(&d, None);
        let k = a.wrap_key().unwrap();
        assert_eq!(a.wrap_key().unwrap(), k, "cached: one finger per process");
        assert_eq!(
            (made.load(Ordering::SeqCst), uses.load(Ordering::SeqCst)),
            (1, 1)
        );
        let (b, made_b, _) = store(&d, None);
        assert_eq!(
            b.wrap_key().unwrap(),
            k,
            "a later process gets the same key"
        );
        assert_eq!(made_b.load(Ordering::SeqCst), 0, "and makes no new one");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_refusal_changes_nothing_kept() {
        let d = dir();
        let (a, _, _) = store(&d, None);
        let k = a.wrap_key().unwrap();
        let before = std::fs::read(d.join(KEY_FILE)).unwrap();
        let (b, made, _) = store(
            &d,
            Some(SecureStoreError::Unavailable("fingerLocked".into())),
        );
        assert!(
            matches!(b.wrap_key(), Err(SecureStoreError::Unavailable(r)) if r == "fingerLocked")
        );
        assert_eq!(
            made.load(Ordering::SeqCst),
            0,
            "a refusal never makes a new key"
        );
        assert_eq!(std::fs::read(d.join(KEY_FILE)).unwrap(), before);
        let (c, _, _) = store(&d, None);
        assert_eq!(c.wrap_key().unwrap(), k);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A kept key that is refused: the lock changed only if the fingers did,
    /// and a cancel is always a cancel.
    #[test]
    fn a_key_whose_fingers_changed_says_so() {
        type Refuse = fn() -> SecureStoreError;
        let failed: Refuse = || SecureStoreError::Unavailable("touchIdFailed: x -3".into());
        let not_matched: Refuse = || SecureStoreError::Unavailable("fingerNotMatched".into());
        let none: Refuse = || SecureStoreError::DeviceNotSecureEnough("noTouchId".into());
        let cancelled: Refuse = || SecureStoreError::Unavailable("cancelled".into());
        let broken: Refuse = || backend("not the key");
        let other = || Fingers::Enrolled(vec![2]);
        let unknown = || Fingers::Unknown;
        // Whether the file says which fingers, the refusal, the fingers now,
        // and whether that is a changed lock.
        type Case = (bool, Refuse, fn() -> Fingers, bool);
        let cases: [Case; 11] = [
            (true, failed, other, true),
            (true, not_matched, other, true),
            (true, none, || Fingers::None, true),
            (false, none, || Fingers::None, true),
            (true, failed, one_finger, false),
            (true, not_matched, one_finger, false),
            (true, failed, unknown, false),
            (true, none, unknown, false),
            (false, failed, other, false),
            (true, cancelled, other, false),
            (true, broken, other, false),
        ];
        for (n, (known, refuse, now, changed)) in cases.into_iter().enumerate() {
            let d = dir();
            let then: fn() -> Fingers = if known { one_finger } else { unknown };
            store_under(&d, None, then).0.wrap_key().unwrap();
            let before = std::fs::read(d.join(KEY_FILE)).unwrap();
            let refused = store_under(&d, Some(refuse()), now).0.wrap_key();
            let refused = refused.unwrap_err();
            assert_eq!(
                matches!(refused, SecureStoreError::DeviceLockChanged),
                changed,
                "case {n}: {refused}"
            );
            if !changed {
                assert_eq!(refused.to_string(), refuse().to_string(), "case {n}");
            }
            assert_eq!(std::fs::read(d.join(KEY_FILE)).unwrap(), before);
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn a_first_refusal_keeps_no_key() {
        let d = dir();
        let (a, made, _) = store(
            &d,
            Some(SecureStoreError::DeviceNotSecureEnough("noTouchId".into())),
        );
        assert!(matches!(
            a.wrap_key(),
            Err(SecureStoreError::DeviceNotSecureEnough(_))
        ));
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert!(
            !d.join(KEY_FILE).exists(),
            "no key kept that was never opened"
        );
        let (b, _, _) = store(&d, None);
        b.wrap_key().expect("a later try starts again");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_key_file_is_refused() {
        let d = dir();
        let (a, _, _) = store(&d, None);
        a.wrap_key().unwrap();
        let mut bytes = std::fs::read(d.join(KEY_FILE)).unwrap();
        bytes.pop();
        std::fs::write(d.join(KEY_FILE), &bytes).unwrap();
        let (b, made, _) = store(&d, None);
        assert!(matches!(b.wrap_key(), Err(SecureStoreError::Backend(_))));
        assert_eq!(made.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_counter_without_the_key_is_refused() {
        let d = dir();
        let (a, _, _) = store(&d, None);
        a.counter.write(3).unwrap();
        assert!(matches!(a.wrap_key(), Err(SecureStoreError::Backend(_))));
        assert!(!d.join(KEY_FILE).exists());
    }

    #[test]
    fn a_missing_counter_is_refused_once_the_key_exists() {
        let d = dir();
        let (a, _, _) = store(&d, None);
        a.wrap_key().unwrap();
        let (b, _, _) = store(&d, None);
        assert!(matches!(
            b.rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        assert!(matches!(
            b.bump_rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_counter_only_goes_up_and_is_kept() {
        let d = dir();
        let (a, _, _) = store(&d, None);
        a.wrap_key().unwrap();
        assert_eq!(a.rollback_counter().unwrap(), 0);
        assert_eq!(a.bump_rollback_counter().unwrap(), 1);
        assert_eq!(a.bump_rollback_counter().unwrap(), 2);
        assert_eq!(a.counter.read().unwrap(), Some(2), "kept in the cell");
        assert_eq!(a.rollback_counter().unwrap(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A counter that takes writes and keeps none.
    struct Forgets;
    impl CounterCell for Forgets {
        fn read(&self) -> Result<Option<u64>, SecureStoreError> {
            Ok(Some(0))
        }
        fn write(&self, _: u64) -> Result<(), SecureStoreError> {
            Ok(())
        }
    }

    #[test]
    fn a_counter_that_does_not_advance_is_refused() {
        let d = dir();
        let s = TouchIdStore::with_parts(
            &d,
            Box::new(Fake {
                made: Default::default(),
                uses: Default::default(),
                refuse: None,
                public: vec![4; POINT_LEN],
                fingers: one_finger,
            }),
            Box::new(Forgets),
        );
        assert!(matches!(
            s.bump_rollback_counter(),
            Err(SecureStoreError::Backend(r)) if r.contains("did not advance")
        ));
    }

    /// The real Security framework calls, with a key that needs no finger
    /// (tests only), so they run with nobody at the Mac.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_calls_reopen_the_same_key_and_refuse_a_changed_one() {
        let d = dir();
        let open = || {
            TouchIdStore::with_parts(
                &d,
                Box::new(macos::SecurityFramework { finger: false }),
                Box::new(Counter(Mutex::new(None))),
            )
        };
        let key = match open().wrap_key() {
            Ok(key) => key,
            // A Mac with no Secure Enclave (an Intel runner).
            Err(SecureStoreError::DeviceNotSecureEnough(_)) => return,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(open().wrap_key().unwrap(), key, "a new store, the same key");
        let good = std::fs::read(d.join(KEY_FILE)).unwrap();
        let blob_len = u16::from_be_bytes([good[0], good[1]]) as usize;
        // A different public half saved: the real check refuses it.
        let mut other = good.clone();
        other[2 + blob_len + 2 + 10] ^= 1;
        std::fs::write(d.join(KEY_FILE), &other).unwrap();
        assert!(matches!(
            open().wrap_key(),
            Err(SecureStoreError::Backend(r)) if r.contains("did not give back")
        ));
        // A damaged blob, at the start, in the public half it carries, and
        // further in: refused, never a crash or a different key.
        for at in [0, 41, 60, blob_len / 2, blob_len - 1] {
            let mut bad = good.clone();
            bad[2 + at] ^= 1;
            std::fs::write(d.join(KEY_FILE), &bad).unwrap();
            assert!(open().wrap_key().is_err(), "byte {at} of the blob");
        }
        std::fs::write(d.join(KEY_FILE), &good).unwrap();
        assert_eq!(open().wrap_key().unwrap(), key);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The key as the store makes it, used with prompts forbidden: it must
    /// refuse for want of a finger, where a key that needs none agrees. The
    /// flag's value too: a finger enrolled now, not any finger ever (which
    /// would be `1 << 1`).
    #[cfg(target_os = "macos")]
    #[test]
    fn the_key_needs_a_finger() {
        assert_eq!(macos::BIOMETRY_CURRENT_SET, 8);
        let used = |finger| {
            let key = macos::SecurityFramework { finger }.create()?;
            let script = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../sdk/typescript/test-support/touch-no-prompt.js"
            );
            let out = std::process::Command::new("/usr/bin/osascript")
                .args(["-l", "JavaScript", script, &base64(&key.blob)])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            Ok::<_, SecureStoreError>(String::from_utf8(out.stdout).unwrap())
        };
        let plain = match used(false) {
            Err(SecureStoreError::DeviceNotSecureEnough(_)) => return, // no Secure Enclave
            other => other.unwrap(),
        };
        assert_eq!(plain.trim(), "agreed", "the control: needs no finger");
        let finger = match used(true) {
            Err(SecureStoreError::DeviceNotSecureEnough(why)) => {
                eprintln!("skipped: this Mac has no finger set up ({why})");
                return;
            }
            other => other.unwrap(),
        };
        assert!(
            finger.starts_with("agree refused: com.apple.LocalAuthentication "),
            "{finger}"
        );
    }

    #[cfg(target_os = "macos")]
    fn base64(bytes: &[u8]) -> String {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// Asked before the key is made, the counter is zero, as `SecureStore`
    /// says of a store that never committed one.
    #[test]
    fn a_new_store_counts_from_zero() {
        let d = dir();
        let (a, made, _) = store(&d, None);
        assert_eq!(a.rollback_counter().unwrap(), 0);
        assert_eq!(made.load(Ordering::SeqCst), 0);
    }

    /// Every part of the file has its size, whichever one is wrong.
    #[test]
    fn a_key_of_the_wrong_shape_is_refused() {
        let file = |parts: [usize; 3]| -> Vec<u8> {
            parts
                .iter()
                .flat_map(|&n| {
                    let len = u16::try_from(n).unwrap().to_be_bytes();
                    len.into_iter().chain(vec![4; n])
                })
                .collect()
        };
        let d = dir();
        std::fs::create_dir_all(&d).unwrap();
        let open = |bytes: &[u8]| {
            std::fs::write(d.join(KEY_FILE), bytes).unwrap();
            let (s, _, uses) = store(&d, None);
            s.wrap_key().map(|_| uses.load(Ordering::SeqCst))
        };
        assert_eq!(open(&file([40, POINT_LEN, POINT_LEN])).unwrap(), 1);
        for parts in [
            [0, POINT_LEN, POINT_LEN],
            [40, POINT_LEN - 1, POINT_LEN],
            [40, POINT_LEN, POINT_LEN + 1],
        ] {
            assert!(open(&file(parts)).is_err(), "{parts:?}");
        }
        let mut longer = file([40, POINT_LEN, POINT_LEN]);
        longer.push(0);
        assert!(open(&longer).is_err());
        // A fourth part says which fingers; there is no fifth.
        longer.extend([1, 9]);
        assert_eq!(open(&longer).unwrap(), 1);
        longer.extend([0, 1, 9]);
        assert!(open(&longer).is_err());
        std::fs::remove_dir_all(&d).unwrap();

        // The same from the Secure Enclave, before anything is kept.
        struct Odd([usize; 3]);
        impl Enclave for Odd {
            fn create(&self) -> Result<Key, SecureStoreError> {
                let [blob, public, peer] = self.0.map(|n| vec![4; n]);
                Ok(Key {
                    blob,
                    public,
                    peer,
                    fingers: None,
                })
            }
            fn fingers(&self) -> Fingers {
                Fingers::Unknown
            }
            fn agree(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
                Ok(Zeroizing::new(vec![1; 32]))
            }
        }
        for (parts, ok) in [
            ([40, POINT_LEN, POINT_LEN], true),
            ([0, POINT_LEN, POINT_LEN], false),
            ([40, POINT_LEN - 1, POINT_LEN], false),
            ([40, POINT_LEN, POINT_LEN + 1], false),
        ] {
            let d = dir();
            let counter = Box::new(Counter(Mutex::new(None)));
            let s = TouchIdStore::with_parts(&d, Box::new(Odd(parts)), counter);
            assert_eq!(s.wrap_key().is_ok(), ok, "{parts:?}");
            assert_eq!(d.join(KEY_FILE).exists(), ok, "{parts:?}");
            std::fs::remove_dir_all(&d).ok();
        }
    }

    #[test]
    fn refusals_read_as_words() {
        let la = "com.apple.LocalAuthentication";
        let r = |d, c, m| match refusal(d, c, m) {
            SecureStoreError::Unavailable(r) | SecureStoreError::DeviceNotSecureEnough(r) => r,
            SecureStoreError::Backend(r) => r,
            SecureStoreError::DeviceLockChanged => "changed".into(),
            SecureStoreError::InvalidArgument(why) => why.into(),
        };
        assert_eq!(r(la, -8, false), "fingerLocked");
        assert_eq!(r(la, -2, false), "cancelled");
        assert_eq!(r(la, -1, false), "fingerNotMatched");
        assert_eq!(r(la, -7, false), "noTouchId");
        assert_eq!(r("NSOSStatusErrorDomain", -128, false), "cancelled");
        assert!(r("NSOSStatusErrorDomain", -4, true).starts_with("noSecureEnclave"));
        assert_eq!(
            r("CryptoTokenKit", -6, false),
            "touchIdFailed: CryptoTokenKit -6"
        );
        assert!(matches!(
            refusal(la, -7, false),
            SecureStoreError::DeviceNotSecureEnough(_)
        ));
        assert!(matches!(
            refusal(la, -8, false),
            SecureStoreError::Unavailable(_)
        ));
    }

    /// On a real Mac with Touch ID: `TACENTA_REAL_TOUCH_ID=1 cargo test -p
    /// tacenta-client mac_store -- --ignored --nocapture`. Asks for a finger
    /// twice (two stores, as two processes would be).
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn on_a_real_mac() {
        if std::env::var_os("TACENTA_REAL_TOUCH_ID").is_none() {
            return;
        }
        let d = dir();
        let fresh = || {
            TouchIdStore::with_parts(
                &d,
                Box::new(macos::SecurityFramework { finger: true }),
                Box::new(Counter(Mutex::new(Some(0)))),
            )
        };
        let first = fresh().wrap_key().expect("first finger");
        let second = fresh().wrap_key().expect("second finger");
        assert_eq!(first, second, "the same key in a new store");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
