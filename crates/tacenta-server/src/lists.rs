//! The server's check of a device list publication (decision 0162).
//!
//! Defence in depth only: contacts check every list themselves, and nothing a
//! contact accepts depends on these checks. They keep the directory from
//! storing a list a contact would refuse, and from storing one that names
//! devices this handle does not have.

use tacenta_devicelist::{Publish, Published, Refusal, Role};

/// Refusal codes, answered in `ListRefused`. 1 to 11 are the contact rules'
/// refusals; 20 and above are the server's own.
pub mod code {
    /// The publication does not decode.
    pub const MALFORMED: u8 = 20;
    /// The list names another user than the handle it is published for.
    pub const OTHER_USER: u8 = 21;
    /// The publisher is not the list's phone.
    pub const NOT_THE_PHONE: u8 = 22;
    /// A listed device is not bound to this handle.
    pub const NOT_BOUND: u8 = 23;
    /// The stored record does not decode (it never should).
    pub const STORED_UNREADABLE: u8 = 24;
    /// An account's first publication must be a plain list.
    pub const FIRST_NOT_A_LIST: u8 = 25;
}

fn refusal_code(r: Refusal) -> u8 {
    match r {
        Refusal::OtherAccount => 1,
        Refusal::BadShape => 2,
        Refusal::StaleVersion => 3,
        Refusal::BadListSignature => 4,
        Refusal::BadRotate => 5,
        Refusal::UnknownKey => 6,
        Refusal::BadRecover => 7,
        Refusal::HandoverUnchecked => 8,
        Refusal::BadHandover => 9,
        Refusal::RecoveryChanged => 10,
        Refusal::Malformed => 11,
    }
}

/// The 33-byte list form of a 32-byte bound identity.
pub(crate) fn listed(identity: &[u8]) -> Option<[u8; 33]> {
    let key: [u8; 32] = identity.try_into().ok()?;
    let mut out = [0u8; 33];
    out[0] = 0x05;
    out[1..].copy_from_slice(&key);
    Some(out)
}

/// Accept `publish` for handle `user`, from the stored `current` record:
/// the new record, or a refusal code.
///
/// Beyond the contact rules: the list names this handle; the publisher is
/// the list's phone (after a handover or recovery, the new phone); and every
/// listed device is bound to this handle.
pub fn accept(
    user: &str,
    current: Option<&[u8]>,
    publish: &[u8],
    publisher: &[u8],
    bound: &[Vec<u8>],
) -> Result<Vec<u8>, u8> {
    let p = Publish::decode(publish).map_err(|_| code::MALFORMED)?;
    let list = p.list();
    if list.body.user != user {
        return Err(code::OTHER_USER);
    }
    let phone = list.body.devices.iter().find(|d| d.role == Role::Phone);
    if listed(publisher).is_none() || phone.map(|d| d.ident) != listed(publisher) {
        return Err(code::NOT_THE_PHONE);
    }
    let bound: Vec<[u8; 33]> = bound.iter().filter_map(|b| listed(b)).collect();
    if !list.body.devices.iter().all(|d| bound.contains(&d.ident)) {
        return Err(code::NOT_BOUND);
    }
    let next = match current {
        None => match p {
            Publish::List(l) => Published::first(l).map_err(refusal_code)?,
            _ => return Err(code::FIRST_NOT_A_LIST),
        },
        Some(stored) => Published::decode(stored)
            .map_err(|_| code::STORED_UNREADABLE)?
            .apply(p)
            .map_err(refusal_code)?,
    };
    next.encode().ok_or(code::MALFORMED)
}

/// Whether the list a stored record holds names the bound `identity` as
/// its phone.
pub fn names_phone(record: &[u8], identity: &[u8]) -> bool {
    let Some(ident) = listed(identity) else {
        return false;
    };
    Published::decode(record).is_ok_and(|p| {
        p.current()
            .body
            .devices
            .iter()
            .any(|d| d.ident == ident && d.role == Role::Phone)
    })
}

/// Whether `sig` is the recovery key's, in the list the stored `record`
/// holds, over [`tacenta_devicelist::provision_message`] for that key,
/// `challenge` and the bound `identity` (increments 12 and 14). `false` with
/// no record, or one that does not read.
pub fn recovery_signed(
    record: Option<&[u8]>,
    challenge: &[u8],
    identity: &[u8],
    sig: &[u8],
) -> bool {
    let (Some(record), Some(ident)) = (record, listed(identity)) else {
        return false;
    };
    let Ok(published) = Published::decode(record) else {
        return false;
    };
    let body = &published.current().body;
    tacenta_devicelist::provision_message(&body.recovery, challenge, &ident).is_some_and(|m| {
        tacenta_devicelist::verify(
            &body.recovery,
            tacenta_devicelist::Label::Provision,
            &m,
            sig,
        )
    })
}

/// Who signs a new password beside the card.
pub enum PasswordBy<'a> {
    /// The account key, under the `password` label.
    AccountKey(&'a [u8]),
    /// The phone's bound `identity`, over a
    /// [`password_statement`](tacenta_core::crypto::password_statement),
    /// with a publication that takes the computer off the list: there the
    /// account key signed the list.
    Phone { identity: &'a [u8], sig: &'a [u8] },
}

/// Whether the list a stored record holds names a computer.
pub fn has_computer(record: &[u8]) -> bool {
    Published::decode(record).is_ok_and(|p| {
        let devices = &p.current().body.devices;
        devices.iter().any(|d| d.role == Role::Computer)
    })
}

/// Whether `publish` is a plain list naming a phone and nothing else, which
/// signs the account's computer out. [`accept`] checks the rest of it.
pub fn only_a_phone(publish: &[u8]) -> bool {
    matches!(
        Publish::decode(publish),
        Ok(Publish::List(l)) if matches!(l.body.devices[..], [ref d] if d.role == Role::Phone)
    )
}

/// Whether the list the stored `record` holds signs `new_password` over
/// `challenge` (increment 15): `by` always, and `card_sig`, when given, by
/// its recovery key under the `password` label, each for
/// [`tacenta_devicelist::password_message`]. `false` for a record that does
/// not read.
pub fn password_signed(
    record: &[u8],
    challenge: &[u8],
    new_password: &str,
    by: &PasswordBy<'_>,
    card_sig: Option<&[u8]>,
) -> bool {
    let Ok(published) = Published::decode(record) else {
        return false;
    };
    let body = &published.current().body;
    let Some(m) = tacenta_devicelist::password_message(
        &body.deployment,
        &body.account,
        &body.user,
        challenge,
        new_password,
    ) else {
        return false;
    };
    let signed = |key: &[u8; tacenta_devicelist::KEY_LEN], sig: &[u8]| {
        tacenta_devicelist::verify(key, tacenta_devicelist::Label::Password, &m, sig)
    };
    let vouched = match by {
        PasswordBy::AccountKey(sig) => signed(&body.account_key, sig),
        PasswordBy::Phone { identity, sig } => tacenta_core::crypto::verify_challenge(
            identity,
            &tacenta_core::crypto::password_statement(&m),
            sig,
        ),
    };
    vouched && card_sig.is_none_or(|sig| signed(&body.recovery, sig))
}

/// Whether the list the stored `record` holds signs, over `challenge`, that
/// its account be deleted (decision 0177): `sig` by its account key, or
/// `by_recovery` by its recovery key, under the `delete` label over
/// [`tacenta_devicelist::delete_message`]. `false` for a record that does not
/// read.
pub fn deletion_signed(record: &[u8], challenge: &[u8], sig: &[u8], by_recovery: bool) -> bool {
    let Ok(published) = Published::decode(record) else {
        return false;
    };
    let body = &published.current().body;
    let key = if by_recovery {
        &body.recovery
    } else {
        &body.account_key
    };
    tacenta_devicelist::delete_message(&body.deployment, &body.account, &body.user, challenge)
        .is_some_and(|m| {
            tacenta_devicelist::verify(key, tacenta_devicelist::Label::Delete, &m, sig)
        })
}

/// Whether the two stored records name the same phone. `false` if either
/// does not read.
pub fn same_phone(a: &[u8], b: &[u8]) -> bool {
    let phone = |record| {
        let published = Published::decode(record).ok()?;
        let devices = &published.current().body.devices;
        Some(devices.iter().find(|d| d.role == Role::Phone)?.ident)
    };
    phone(a).is_some_and(|ident| phone(b) == Some(ident))
}

/// The account id a stored record names.
pub fn account(record: &[u8]) -> Option<Vec<u8>> {
    Published::decode(record)
        .ok()
        .map(|p| p.current().body.account.to_vec())
}

/// The recovery key a stored record's list names.
pub fn recovery(record: &[u8]) -> Option<Vec<u8>> {
    Published::decode(record)
        .ok()
        .map(|p| p.current().body.recovery.to_vec())
}

/// Whether the list a stored record holds now names the bound `identity`.
pub fn names(record: &[u8], identity: &[u8]) -> bool {
    let Some(ident) = listed(identity) else {
        return false;
    };
    Published::decode(record)
        .is_ok_and(|p| p.current().body.devices.iter().any(|d| d.ident == ident))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacenta_devicelist::{
        Device, Handover, HandoverBody, Label, ListBody, SignedList, Signer, SoftwareAccountKey,
    };

    const USER: &str = "acme/sammy";

    fn k(n: u8) -> SoftwareAccountKey {
        SoftwareAccountKey::from_scalar(&[n; 32]).unwrap()
    }

    fn id(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn body(v: u64, acc: u8, phone: u8, computer: Option<u8>) -> ListBody {
        let mut devices = vec![Device {
            ident: listed(&id(phone)).unwrap(),
            role: Role::Phone,
        }];
        if let Some(c) = computer {
            devices.push(Device {
                ident: listed(&id(c)).unwrap(),
                role: Role::Computer,
            });
        }
        ListBody {
            deployment: [1; 32],
            account: [2; 16],
            user: USER.into(),
            version: v,
            issued: 100 + v,
            account_key: k(acc).public(),
            recovery: k(20).public(),
            devices,
        }
    }

    fn own(b: ListBody, acc: u8) -> SignedList {
        let sig = k(acc).sign(Label::List, &b.encode().unwrap()).unwrap();
        SignedList { body: b, sig }
    }

    fn list(v: u64, acc: u8, phone: u8, computer: Option<u8>) -> Vec<u8> {
        Publish::List(own(body(v, acc, phone, computer), acc))
            .encode()
            .unwrap()
    }

    fn bound() -> Vec<Vec<u8>> {
        vec![id(1), id(2), id(3)]
    }

    #[test]
    fn a_first_list_then_a_newer_one_are_stored() {
        let r1 = accept(USER, None, &list(1, 10, 1, None), &id(1), &bound()).unwrap();
        assert_eq!(account(&r1), Some(vec![2; 16]));
        let r2 = accept(USER, Some(&r1), &list(2, 10, 1, Some(2)), &id(1), &bound()).unwrap();
        let p = Published::decode(&r2).unwrap();
        assert_eq!(p.current().body.version, 2);
        // Replayed: refused by the contact rule, stale.
        assert_eq!(
            accept(USER, Some(&r2), &list(2, 10, 1, Some(2)), &id(1), &bound()),
            Err(3)
        );
    }

    #[test]
    fn the_server_s_own_checks() {
        let r1 = accept(USER, None, &list(1, 10, 1, None), &id(1), &bound()).unwrap();
        // Published for another handle.
        assert_eq!(
            accept("acme/other", None, &list(1, 10, 1, None), &id(1), &bound()),
            Err(code::OTHER_USER)
        );
        // Published by the computer, not the phone.
        assert_eq!(
            accept(USER, Some(&r1), &list(2, 10, 1, Some(2)), &id(2), &bound()),
            Err(code::NOT_THE_PHONE)
        );
        // A listed computer that is not bound to this handle.
        assert_eq!(
            accept(USER, Some(&r1), &list(2, 10, 1, Some(9)), &id(1), &bound()),
            Err(code::NOT_BOUND)
        );
        // Junk.
        assert_eq!(
            accept(USER, Some(&r1), b"junk", &id(1), &bound()),
            Err(code::MALFORMED)
        );
        assert_eq!(
            accept(USER, Some(b"junk"), &list(2, 10, 1, None), &id(1), &bound()),
            Err(code::STORED_UNREADABLE)
        );
        // A first publication that is a handover.
        let l = own(body(1, 11, 1, None), 11);
        let hb = HandoverBody {
            deployment: [1; 32],
            account: [2; 16],
            user: USER.into(),
            old_key: k(10).public(),
            new_key: k(11).public(),
            new_list: l.body.digest().unwrap(),
        };
        let enc = hb.encode().unwrap();
        let h = Handover {
            acc_sig: k(10).sign(Label::Handover, &enc).unwrap(),
            rec_sig: k(20).sign(Label::Handover, &enc).unwrap(),
            body: hb,
        };
        let pub_h = Publish::Handover(l, h).encode().unwrap();
        assert_eq!(
            accept(USER, None, &pub_h, &id(1), &bound()),
            Err(code::FIRST_NOT_A_LIST)
        );
        // The same handover over a stored list is accepted, by the new phone.
        assert!(accept(USER, Some(&r1), &pub_h, &id(1), &bound()).is_ok());
    }

    #[test]
    fn a_list_under_another_key_is_refused_by_the_contact_rule() {
        let r1 = accept(USER, None, &list(1, 10, 1, None), &id(1), &bound()).unwrap();
        assert_eq!(
            accept(USER, Some(&r1), &list(2, 12, 1, None), &id(1), &bound()),
            Err(6)
        );
    }

    #[test]
    fn a_record_names_the_devices_its_current_list_names() {
        let r1 = accept(USER, None, &list(1, 10, 1, None), &id(1), &bound()).unwrap();
        assert!(names(&r1, &id(1)));
        assert!(!names(&r1, &id(2)), "bound but not listed");
        let r2 = accept(USER, Some(&r1), &list(2, 10, 1, Some(2)), &id(1), &bound()).unwrap();
        assert!(names(&r2, &id(2)));
        assert!(!names(&r2, &id(3)));
        assert!(!names(b"junk", &id(1)));
        assert!(!names(&r2, b"short"));
    }
}
