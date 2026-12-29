//! TPM 2.0 commands, built and read byte by byte, for the chip reached
//! through Windows' TPM Base Services (TBS). Only the six commands the store
//! uses, and only the fields it reads. The building and reading are plain
//! code, tested everywhere; only [`Tbs`] is Windows-only.

/// Why a chip call failed, before the store maps it to a reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TpmError {
    /// The chip's response code: `0x98E` a wrong PIN, `0x921` locked out.
    Rc(u32),
    /// A TBS result: no chip, the service stopped, the command blocked.
    Tbs(u32),
    /// The chip's answer did not parse.
    Malformed(&'static str),
}

/// TPM_RC_LOCKOUT: the chip is taking no guesses for now.
pub(crate) const RC_LOCKOUT: u32 = 0x921;

/// Whether `rc` is TPM_RC_AUTH_FAIL: a wrong password on a key whose guesses
/// count. A format-one code, with or without the session it names (the chip
/// on Windows answered `0x8E`, `tpm2-tools` on Linux reports `0x98E`).
pub(crate) fn is_auth_fail(rc: u32) -> bool {
    rc < 0x1000 && rc & 0x80 != 0 && rc & 0x3F == 0x0E && rc & 0x40 == 0
}
pub(crate) const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;
pub(crate) const TBS_E_SERVICE_NOT_RUNNING: u32 = 0x8028_4008;
pub(crate) const TBS_E_ACCESS_DENIED: u32 = 0x8028_4012;

/// The storage key Windows keeps in every chip it sets up (an RSA key with no
/// password), which this store's key is made under.
pub(crate) const SRK: u32 = 0x8100_0001;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const RS_PW: u32 = 0x4000_0009;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_HMAC: u16 = 0x0005;
const ALG_SHA256: u16 = 0x000B;
/// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign; not noDA,
/// so every wrong PIN counts against the chip's limit.
pub(crate) const KEY_ATTRIBUTES: u32 = 0x0004_0072;

const CC_CREATE: u32 = 0x153;
const CC_HMAC: u32 = 0x155;
const CC_LOAD: u32 = 0x157;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_GET_CAPABILITY: u32 = 0x17A;
const CAP_TPM_PROPERTIES: u32 = 6;

pub(crate) const PT_MANUFACTURER: u32 = 0x105;
pub(crate) const PT_PERMANENT: u32 = 0x200;
pub(crate) const PT_MAX_AUTH_FAIL: u32 = 0x20F;
pub(crate) const PT_LOCKOUT_INTERVAL: u32 = 0x210;

fn tpm2b(out: &mut Vec<u8>, bytes: &[u8]) {
    // Every buffer here is far under 64 KiB; the callers bound them.
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// One command: header, handles, an optional password session, parameters.
fn command(code: u32, handles: &[u32], password: Option<&[u8]>, params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if let Some(pw) = password {
        let mut session = Vec::new();
        session.extend_from_slice(&RS_PW.to_be_bytes());
        tpm2b(&mut session, &[]);
        session.push(0x01);
        tpm2b(&mut session, pw);
        body.extend_from_slice(&(session.len() as u32).to_be_bytes());
        body.extend_from_slice(&session);
    }
    body.extend_from_slice(params);
    let tag = if password.is_some() {
        ST_SESSIONS
    } else {
        ST_NO_SESSIONS
    };
    let mut out = Vec::with_capacity(10 + body.len());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TpmError> {
        if self.0.len() < n {
            return Err(TpmError::Malformed("the chip's answer is cut short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, TpmError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, TpmError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, TpmError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// A sized buffer, with its two-byte size kept in front.
    fn tpm2b_whole(&mut self) -> Result<&'a [u8], TpmError> {
        let all = self.0;
        let n = self.u16()? as usize;
        self.take(n)?;
        Ok(&all[..2 + n])
    }
    fn tpm2b(&mut self) -> Result<&'a [u8], TpmError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// The handles and parameters of a successful response.
fn response(bytes: &[u8], handles: usize) -> Result<(Vec<u32>, &[u8]), TpmError> {
    let mut r = Reader(bytes);
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let rc = r.u32()?;
    if size != bytes.len() {
        return Err(TpmError::Malformed("the chip's answer has the wrong size"));
    }
    if rc != 0 {
        return Err(TpmError::Rc(rc));
    }
    let mut out = Vec::with_capacity(handles);
    for _ in 0..handles {
        out.push(r.u32()?);
    }
    let params = match tag {
        ST_SESSIONS => {
            let n = r.u32()? as usize;
            r.take(n)?
        }
        ST_NO_SESSIONS => r.0,
        _ => return Err(TpmError::Malformed("the chip's answer has an unknown tag")),
    };
    Ok((out, params))
}

pub(crate) fn get_capability(first: u32, count: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&CAP_TPM_PROPERTIES.to_be_bytes());
    p.extend_from_slice(&first.to_be_bytes());
    p.extend_from_slice(&count.to_be_bytes());
    command(CC_GET_CAPABILITY, &[], None, &p)
}

/// The (property, value) pairs of a GetCapability answer.
pub(crate) fn parse_properties(bytes: &[u8]) -> Result<Vec<(u32, u32)>, TpmError> {
    let (_, params) = response(bytes, 0)?;
    let mut r = Reader(params);
    let _more = r.u8()?;
    if r.u32()? != CAP_TPM_PROPERTIES {
        return Err(TpmError::Malformed(
            "the chip answered about something else",
        ));
    }
    let n = r.u32()?;
    if n > 256 {
        return Err(TpmError::Malformed("the chip listed too many properties"));
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        out.push((r.u32()?, r.u32()?));
    }
    Ok(out)
}

/// The key this store makes: an HMAC-SHA-256 key bound to this chip, used
/// only with `pin`, its guesses counted.
fn key_template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&KEY_ATTRIBUTES.to_be_bytes());
    tpm2b(&mut t, &[]);
    t.extend_from_slice(&ALG_HMAC.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    tpm2b(&mut t, &[]);
    t
}

pub(crate) fn create(parent: u32, pin: &[u8]) -> Vec<u8> {
    let mut sensitive = Vec::new();
    tpm2b(&mut sensitive, pin);
    tpm2b(&mut sensitive, &[]);
    let mut p = Vec::new();
    tpm2b(&mut p, &sensitive);
    tpm2b(&mut p, &key_template());
    tpm2b(&mut p, &[]);
    p.extend_from_slice(&0u32.to_be_bytes());
    command(CC_CREATE, &[parent], Some(&[]), &p)
}

/// The new key's wrapped private part and its public part, each with its
/// two-byte size in front, as `tpm2-tools` writes them.
pub(crate) fn parse_create(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let (_, params) = response(bytes, 0)?;
    let mut r = Reader(params);
    let private = r.tpm2b_whole()?.to_vec();
    let public = r.tpm2b_whole()?.to_vec();
    Ok((public, private))
}

/// `public` and `private` with their size prefixes, as [`parse_create`] gives.
pub(crate) fn load(parent: u32, public: &[u8], private: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(public.len() + private.len());
    p.extend_from_slice(private);
    p.extend_from_slice(public);
    command(CC_LOAD, &[parent], Some(&[]), &p)
}

pub(crate) fn parse_load(bytes: &[u8]) -> Result<u32, TpmError> {
    let (handles, _) = response(bytes, 1)?;
    Ok(handles[0])
}

/// Whether `bytes` is one size-prefixed buffer, exactly.
pub(crate) fn is_one_tpm2b(bytes: &[u8]) -> bool {
    let mut r = Reader(bytes);
    r.tpm2b().is_ok() && r.0.is_empty() && bytes.len() > 2
}

pub(crate) fn hmac(key: u32, pin: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    tpm2b(&mut p, data);
    p.extend_from_slice(&ALG_SHA256.to_be_bytes());
    command(CC_HMAC, &[key], Some(pin), &p)
}

pub(crate) fn parse_hmac(bytes: &[u8]) -> Result<[u8; 32], TpmError> {
    let (_, params) = response(bytes, 0)?;
    Reader(params)
        .tpm2b()?
        .try_into()
        .map_err(|_| TpmError::Malformed("the chip's HMAC is not 32 bytes"))
}

pub(crate) fn flush(handle: u32) -> Vec<u8> {
    command(CC_FLUSH_CONTEXT, &[], None, &handle.to_be_bytes())
}

/// An open TBS context; closing it flushes whatever it loaded.
#[cfg(windows)]
pub(crate) struct Tbs(*mut core::ffi::c_void);

#[cfg(windows)]
mod ffi {
    #[repr(C)]
    pub(super) struct ContextParams2 {
        pub(super) version: u32,
        pub(super) flags: u32,
    }
    #[link(name = "tbs")]
    unsafe extern "system" {
        pub(super) fn Tbsi_Context_Create(
            params: *const ContextParams2,
            context: *mut *mut core::ffi::c_void,
        ) -> u32;
        pub(super) fn Tbsip_Submit_Command(
            context: *mut core::ffi::c_void,
            locality: u32,
            priority: u32,
            command: *const u8,
            command_len: u32,
            result: *mut u8,
            result_len: *mut u32,
        ) -> u32;
        pub(super) fn Tbsip_Context_Close(context: *mut core::ffi::c_void) -> u32;
    }
}

#[cfg(windows)]
impl Tbs {
    pub(crate) fn open() -> Result<Tbs, TpmError> {
        // TPM_VERSION_20, and includeTpm20 (bit 2).
        let params = ffi::ContextParams2 {
            version: 2,
            flags: 1 << 2,
        };
        let mut context = core::ptr::null_mut();
        // SAFETY: both pointers are valid for the call; TBS fills `context`.
        let r = unsafe { ffi::Tbsi_Context_Create(&params, &mut context) };
        if r != 0 {
            return Err(TpmError::Tbs(r));
        }
        Ok(Tbs(context))
    }

    pub(crate) fn submit(&self, command: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut out = vec![0u8; 4096];
        let mut len = out.len() as u32;
        // SAFETY: the command and result buffers are valid for their lengths;
        // TBS writes at most `len` bytes and sets `len` to what it wrote.
        let r = unsafe {
            ffi::Tbsip_Submit_Command(
                self.0,
                0,
                200,
                command.as_ptr(),
                command.len() as u32,
                out.as_mut_ptr(),
                &mut len,
            )
        };
        if r != 0 {
            return Err(TpmError::Tbs(r));
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

#[cfg(windows)]
impl Drop for Tbs {
    fn drop(&mut self) {
        // SAFETY: the context came from Tbsi_Context_Create and is closed once.
        unsafe {
            ffi::Tbsip_Context_Close(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(tag: u16, rc: u32, body: &[u8]) -> Vec<u8> {
        let mut out = tag.to_be_bytes().to_vec();
        out.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_command_is_laid_out_as_the_specification_says() {
        // TPM2_HMAC with the password "123456" over "ab", byte for byte.
        let c = hmac(0x8000_0001, b"123456", b"ab");
        let want: Vec<u8> = [
            &[0x80, 0x02][..],
            &(c.len() as u32).to_be_bytes(),
            &[0, 0, 0x01, 0x55],
            &[0x80, 0, 0, 0x01],
            &[0, 0, 0, 15],
            &[0x40, 0, 0, 0x09, 0, 0, 0x01, 0, 6],
            b"123456",
            &[0, 2, b'a', b'b', 0, 0x0B],
        ]
        .concat();
        assert_eq!(c, want);
        assert_eq!(c.len(), 10 + 4 + 4 + 15 + 6);
        let g = get_capability(PT_PERMANENT, 18);
        assert_eq!(
            g,
            [
                &[0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A][..],
                &[0, 0, 0, 6, 0, 0, 0x02, 0, 0, 0, 0, 18]
            ]
            .concat()
        );
    }

    #[test]
    fn the_key_template_is_an_hmac_key_whose_guesses_count() {
        let t = key_template();
        assert_eq!(&t[0..4], &[0, 0x08, 0, 0x0B]);
        let attributes = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
        assert_eq!(attributes, KEY_ATTRIBUTES);
        assert_eq!(attributes & (1 << 10), 0, "noDA must be clear");
        for bit in [1, 4, 5, 6, 18] {
            assert_ne!(attributes & (1 << bit), 0, "bit {bit}");
        }
        assert_eq!(&t[8..], &[0, 0, 0, 0x05, 0, 0x0B, 0, 0]);
    }

    #[test]
    fn answers_are_read_strictly() {
        let props = answer(
            0x8001,
            0,
            &[1, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 0x02, 0x0F, 0, 0, 0, 31],
        );
        assert_eq!(parse_properties(&props), Ok(vec![(0x20F, 31)]));
        let mut short = props.clone();
        short.pop();
        assert!(parse_properties(&short).is_err(), "a size that disagrees");
        assert_eq!(
            parse_hmac(&answer(0x8002, 0x98E, &[])),
            Err(TpmError::Rc(0x98E))
        );
        let mut body = 34u32.to_be_bytes().to_vec();
        body.extend_from_slice(&[0, 32]);
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0, 1, 0, 0]);
        assert_eq!(parse_hmac(&answer(0x8002, 0, &body)), Ok([7; 32]));
        let mut body31 = 33u32.to_be_bytes().to_vec();
        body31.extend_from_slice(&[0, 31]);
        body31.extend_from_slice(&[7; 31]);
        assert!(parse_hmac(&answer(0x8002, 0, &body31)).is_err());
        assert!(
            parse_hmac(&answer(0x8003, 0, &body)).is_err(),
            "an unknown tag"
        );
    }

    #[test]
    fn a_wrong_password_is_told_apart_from_other_refusals() {
        for rc in [0x8E, 0x98E, 0xA8E, 0x88E] {
            assert!(is_auth_fail(rc), "{rc:#x}");
        }
        // TPM_RC_BAD_AUTH, a handle error, the same number on a parameter,
        // the lockout warning, format-zero codes and an out-of-range value.
        for rc in [0x9A2, 0x8B, 0x1CE, RC_LOCKOUT, 0x0E, 0x10E, 0x1_098E] {
            assert!(!is_auth_fail(rc), "{rc:#x}");
        }
    }

    #[test]
    fn a_created_key_reads_back_as_its_two_buffers() {
        let mut params = vec![0, 3, 1, 2, 3, 0, 2, 9, 9, 0xEE];
        let mut body = (params.len() as u32).to_be_bytes().to_vec();
        body.append(&mut params);
        let (public, private) = parse_create(&answer(0x8002, 0, &body)).unwrap();
        assert_eq!(private, vec![0, 3, 1, 2, 3]);
        assert_eq!(public, vec![0, 2, 9, 9]);
        assert!(is_one_tpm2b(&public) && is_one_tpm2b(&private));
        assert!(!is_one_tpm2b(&[0, 2, 9]) && !is_one_tpm2b(&[0, 1, 9, 9]));
        assert!(!is_one_tpm2b(&[0, 0]));
        let l = load(SRK, &public, &private);
        assert!(l.ends_with(&[0, 3, 1, 2, 3, 0, 2, 9, 9]));
    }
}
