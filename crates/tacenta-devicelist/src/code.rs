//! The code a phone shows so a friend can check it (decision 0162, path A):
//! `TACENTA-VERIFY:` and the signed device list in base45 (RFC 9285), the
//! QR alphanumeric alphabet, so the code stays small as a QR code.
//!
//! Reading a code checks only what the code itself can show: that it is a
//! check code, that it decodes to exactly one list signed by the account key
//! it names, that the list is for this reader's server, and that it is for
//! the person the user said they are meeting. Whether to hold the list is the contact rules' decision
//! ([`crate::Contact::of_check`]).

use crate::list::SignedList;
use crate::published::{put_list, take_list};

/// What every check code starts with.
pub const VERIFY_PREFIX: &str = "TACENTA-VERIFY:";

/// What a Tacenta code of any kind starts with.
pub(crate) const ANY_PREFIX: &str = "TACENTA-";

const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Why a scanned code was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeError {
    /// A Tacenta code of another kind, such as a code for linking a device.
    WrongCodeType,
    /// Not a Tacenta code, or a check code that does not decode to one list.
    Malformed,
    /// A list whose signature is not by the account key it names.
    BadSignature,
    /// A list for an account on another server.
    OtherServer,
    /// A list for someone else: the user named in it.
    WrongUser(String),
}

impl core::fmt::Display for CodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CodeError::WrongCodeType => f.write_str("this is a different kind of code"),
            CodeError::Malformed => f.write_str("this is not a code this app can read"),
            CodeError::BadSignature => {
                f.write_str("this code has been changed, so it cannot be trusted")
            }
            CodeError::OtherServer => f.write_str("this code is for someone on another server"),
            CodeError::WrongUser(user) => write!(f, "this code is for {user}"),
        }
    }
}

impl std::error::Error for CodeError {}

/// The check code for `list`, or `None` if the list cannot be encoded.
pub fn verify_code(list: &SignedList) -> Option<String> {
    let mut bytes = Vec::new();
    put_list(&mut bytes, list)?;
    Some(format!("{VERIFY_PREFIX}{}", base45_encode(&bytes)))
}

/// The list in a scanned check code, if it is one, for an account on the
/// server `deployment` names ([`crate::deployment_id`]), and for `user`
/// (`tenant/username`). Surrounding whitespace is ignored; nothing else is.
pub fn read_verify_code(
    text: &str,
    deployment: &[u8; crate::DEPLOYMENT_LEN],
    user: &str,
) -> Result<SignedList, CodeError> {
    let text = text.trim();
    let Some(body) = text.strip_prefix(VERIFY_PREFIX) else {
        return Err(if text.starts_with(ANY_PREFIX) {
            CodeError::WrongCodeType
        } else {
            CodeError::Malformed
        });
    };
    let bytes = base45_decode(body).ok_or(CodeError::Malformed)?;
    let mut rest = bytes.as_slice();
    let list = take_list(&mut rest).map_err(|_| CodeError::Malformed)?;
    if !rest.is_empty() {
        return Err(CodeError::Malformed);
    }
    if !list.self_signed() {
        return Err(CodeError::BadSignature);
    }
    if &list.body.deployment != deployment {
        return Err(CodeError::OtherServer);
    }
    if list.body.user != user {
        return Err(CodeError::WrongUser(list.body.user.clone()));
    }
    Ok(list)
}

pub(crate) fn base45_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(2) * 3);
    let mut push = |mut n: usize, digits: usize| {
        for _ in 0..digits {
            out.push(ALPHABET[n % 45] as char);
            n /= 45;
        }
    };
    for pair in bytes.chunks(2) {
        match *pair {
            [a, b] => push(usize::from(a) * 256 + usize::from(b), 3),
            [a] => push(usize::from(a), 2),
            _ => unreachable!("chunks of two"),
        }
    }
    out
}

/// Decode base45, refusing any character outside the alphabet, a trailing
/// single character, and any group whose value does not fit its bytes. So
/// each byte string has exactly one code.
pub(crate) fn base45_decode(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<usize> = text
        .bytes()
        .map(|c| ALPHABET.iter().position(|&a| a == c))
        .collect::<Option<_>>()?;
    let mut out = Vec::with_capacity(digits.len() / 3 * 2 + 1);
    for group in digits.chunks(3) {
        match *group {
            [c, d, e] => {
                let n = c + d * 45 + e * 45 * 45;
                let n = u16::try_from(n).ok()?;
                out.extend_from_slice(&n.to_be_bytes());
            }
            [c, d] => out.push(u8::try_from(c + d * 45).ok()?),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base45_matches_the_rfc_examples() {
        // RFC 9285, section 4.
        assert_eq!(base45_encode(b"AB"), "BB8");
        assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(base45_encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(base45_decode("QED8WEX0").as_deref(), Some(&b"ietf!"[..]));
        assert_eq!(base45_encode(b""), "");
    }

    #[test]
    fn base45_round_trips_and_refuses_what_is_not_canonical() {
        let all: Vec<u8> = (0..=255).chain((0..=255).rev()).collect();
        for n in 0..all.len() {
            let b = &all[..n];
            assert_eq!(base45_decode(&base45_encode(b)).as_deref(), Some(b));
        }
        // ":::" is 44 + 44*45 + 44*2025 = 91124, past two bytes.
        assert_eq!(base45_decode(":::"), None);
        // "::" is 44 + 44*45 = 2024, past one byte.
        assert_eq!(base45_decode("::"), None);
        assert_eq!(base45_decode("A"), None);
        assert_eq!(
            base45_decode("ab"),
            None,
            "lower case is not in the alphabet"
        );
    }

    const D: [u8; crate::DEPLOYMENT_LEN] = [1; crate::DEPLOYMENT_LEN];

    #[test]
    fn other_codes_are_told_apart() {
        assert_eq!(
            read_verify_code("TACENTA-LINK:ABC", &D, "acme/sammy"),
            Err(CodeError::WrongCodeType)
        );
        assert_eq!(
            read_verify_code("https://example.com", &D, "acme/sammy"),
            Err(CodeError::Malformed)
        );
        assert_eq!(
            read_verify_code("TACENTA-VERIFY:A", &D, "acme/sammy"),
            Err(CodeError::Malformed)
        );
    }

    #[cfg(feature = "test-signer")]
    mod signed {
        use super::super::*;
        use super::D;
        use crate::list::{Device, ListBody, Role};
        use crate::sig::{Label, Signer, SoftwareAccountKey};

        fn k(n: u8) -> SoftwareAccountKey {
            SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
        }

        fn list(user: &str, signer: u8) -> SignedList {
            let mut phone = [7u8; 33];
            phone[0] = 0x05;
            let mut computer = [8u8; 33];
            computer[0] = 0x05;
            let body = ListBody {
                deployment: [1; crate::DEPLOYMENT_LEN],
                account: [2; crate::ACCOUNT_LEN],
                user: user.into(),
                version: 3,
                issued: 29_000_000,
                account_key: k(1).public(),
                recovery: k(2).public(),
                devices: vec![
                    Device {
                        ident: phone,
                        role: Role::Phone,
                    },
                    Device {
                        ident: computer,
                        role: Role::Computer,
                    },
                ],
            };
            let sig = k(signer)
                .sign(Label::List, &body.encode().unwrap())
                .unwrap();
            SignedList { body, sig }
        }

        #[test]
        fn a_code_reads_back_as_its_list_for_the_named_user() {
            let l = list("acme/sammy", 1);
            let code = verify_code(&l).expect("code");
            assert!(code.starts_with(VERIFY_PREFIX));
            // A phone and a computer, the largest list path A shows.
            assert!(code.len() < 500, "{} characters", code.len());
            assert_eq!(read_verify_code(&code, &D, "acme/sammy"), Ok(l.clone()));
            assert_eq!(
                read_verify_code(&format!(" {code}\n"), &D, "acme/sammy"),
                Ok(l)
            );
        }

        #[test]
        fn a_code_for_someone_else_names_them() {
            let code = verify_code(&list("acme/sammy", 1)).unwrap();
            assert_eq!(
                read_verify_code(&code, &D, "acme/samuel"),
                Err(CodeError::WrongUser("acme/sammy".into()))
            );
        }

        #[test]
        fn a_code_from_another_server_is_refused() {
            let code = verify_code(&list("acme/sammy", 1)).unwrap();
            assert_eq!(
                read_verify_code(&code, &[9; crate::DEPLOYMENT_LEN], "acme/sammy"),
                Err(CodeError::OtherServer)
            );
        }

        #[test]
        fn a_list_not_signed_by_its_account_key_is_refused() {
            let code = verify_code(&list("acme/sammy", 9)).unwrap();
            assert_eq!(
                read_verify_code(&code, &D, "acme/sammy"),
                Err(CodeError::BadSignature)
            );
        }

        #[test]
        fn trailing_bytes_or_a_changed_character_are_refused() {
            let code = verify_code(&list("acme/sammy", 1)).unwrap();
            assert_eq!(
                read_verify_code(&format!("{code}00"), &D, "acme/sammy"),
                Err(CodeError::Malformed)
            );
            // Change one character in the signature's part of the code.
            let mut bytes = code.into_bytes();
            let at = bytes.len() - 5;
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            let changed = String::from_utf8(bytes).unwrap();
            assert!(matches!(
                read_verify_code(&changed, &D, "acme/sammy"),
                Err(CodeError::BadSignature | CodeError::Malformed)
            ));
        }
    }
}
