//! Devices not yet on their account's list (decision 0162, increment 9).
//!
//! A computer signs in with the account's username and password and is bound
//! to the handle as any device is, but until the phone signs a list that
//! names it, it is *unlisted*. The relay then lets it exchange only link
//! messages (an envelope whose payload starts `LK1`), only with its own
//! account's phone, and only for ten minutes after it was bound. Nobody else
//! may send to it. The same holds for any device of an account with a list
//! that the list does not name, such as a new phone before its handover.
//!
//! Defence in depth: the phone takes a link only through the code it scans
//! and the digits its person types, so a server that lifted these rules would
//! gain nothing from the link itself. What they stop is a device that knows
//! the password, and not the phone, being reachable or sending as the
//! account.
//!
//! A computer counts as listed only for 14 days after the list naming it
//! was dated, by this server's clock (increment 11): a computer its phone
//! neither renews nor removes is then unlisted here too, as it already is
//! at every contact. That is defence in depth: contacts lapse it by their
//! own clocks whatever the server does.
//!
//! An account with no list (every account until the switch-over) is
//! unaffected, as are its devices.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tacenta_devicelist::{LAPSE_MINUTES, Published, Role};
use tacenta_directory::Directory;
use tacenta_relay::DeviceAddr;

/// What every link message's payload starts with.
pub const LINK_PREFIX: &[u8; 3] = b"LK1";

/// How long after it is bound an unlisted device may send or receive link
/// messages.
pub const LINK_WINDOW: Duration = Duration::from_secs(10 * 60);

/// When each device was last bound, in this process's memory. A device
/// bound before a restart has no entry, so its window is closed: the rule
/// fails closed, and the computer signs in again.
#[derive(Default)]
pub struct LinkWindows(Mutex<HashMap<DeviceAddr, Instant>>);

impl LinkWindows {
    /// `device` was bound now.
    pub fn opened(&self, device: &DeviceAddr) {
        self.opened_at(device, Instant::now());
    }

    /// `device` was bound at `at`. Tests use it to move a window into the past.
    pub fn opened_at(&self, device: &DeviceAddr, at: Instant) {
        let mut map = self.0.lock().expect("link windows mutex poisoned");
        // Entries for devices whose window closed are no use to anyone.
        if map.len() >= 4096 {
            let now = Instant::now();
            map.retain(|_, t| now.saturating_duration_since(*t) < LINK_WINDOW);
        }
        map.insert(device.clone(), at);
    }

    /// Close every window of `handle`, a deleted account (decision 0177).
    pub fn remove_user(&self, handle: &str) {
        self.0
            .lock()
            .expect("link windows mutex poisoned")
            .retain(|device, _| device.user != handle);
    }

    pub(crate) fn is_open(&self, device: &DeviceAddr, now: Instant) -> bool {
        self.0
            .lock()
            .expect("link windows mutex poisoned")
            .get(device)
            .is_some_and(|t| now.saturating_duration_since(*t) < LINK_WINDOW)
    }
}

/// An account's list as the relay needs it: the phone and every listed
/// device still signed in, in the list's 33-byte form.
struct Listed {
    phone: [u8; 33],
    all: Vec<[u8; 33]>,
}

/// `None`: the account has no list. `Some(None)`: it has one that does not
/// read, and then nothing of it is treated as listed. A computer is left
/// out from 14 days after the list's date, at `minutes` (since the epoch).
fn listed(directory: &Directory, user: &str, minutes: u64) -> Option<Option<Listed>> {
    let record = directory.list(user)?;
    let Ok(published) = Published::decode(record) else {
        return Some(None);
    };
    let body = &published.current().body;
    let phone = body.devices.iter().find(|d| d.role == Role::Phone)?.ident;
    let signed_in = minutes < body.issued.saturating_add(LAPSE_MINUTES);
    Some(Some(Listed {
        phone,
        all: body
            .devices
            .iter()
            .filter(|d| d.role != Role::Computer || signed_in)
            .map(|d| d.ident)
            .collect(),
    }))
}

fn ident(directory: &Directory, device: &DeviceAddr) -> Option<[u8; 33]> {
    crate::lists::listed(directory.identity(device)?)
}

/// Whether `from` may send an envelope carrying `payload` to `to`. Both are
/// already known to be registered and in one tenant. `now` times the link
/// windows; `minutes` (since the epoch) the computers' 14 days.
pub fn may_send(
    directory: &Directory,
    windows: &LinkWindows,
    from: &DeviceAddr,
    to: &DeviceAddr,
    payload: &[u8],
    now: Instant,
    minutes: u64,
) -> bool {
    let from_list = listed(directory, &from.user, minutes);
    let to_list = listed(directory, &to.user, minutes);
    let unlisted = |list: &Option<Option<Listed>>, device: &DeviceAddr| match list {
        None => false,
        Some(None) => true,
        Some(Some(l)) => ident(directory, device).is_none_or(|i| !l.all.contains(&i)),
    };
    let from_unlisted = unlisted(&from_list, from);
    let to_unlisted = unlisted(&to_list, to);
    if !from_unlisted && !to_unlisted {
        return true;
    }
    // Only a link message, within one account, between the account's phone
    // and a device it does not list, while that device's window is open.
    if !payload.starts_with(LINK_PREFIX) || from.user != to.user {
        return false;
    }
    let Some(Some(list)) = from_list else {
        return false;
    };
    let (phone, other) = if from_unlisted {
        (to, from)
    } else {
        (from, to)
    };
    ident(directory, phone) == Some(list.phone) && windows.is_open(other, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacenta_devicelist::{
        Device, Label, ListBody, Published, SignedList, Signer, SoftwareAccountKey,
    };

    const USER: &str = "acme/sammy";
    const PHONE: u32 = 1;
    const COMPUTER: u32 = 2;
    const OTHER: &str = "acme/tom";

    fn id(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn addr(user: &str, device: u32) -> DeviceAddr {
        DeviceAddr::new(user.to_owned(), device)
    }

    /// A directory with Sammy's phone (identity 1) and a computer
    /// (identity 2), and Tom's phone (identity 3); Sammy's list names only
    /// the phone unless `computer_listed`.
    fn directory(with_list: bool, computer_listed: bool) -> Directory {
        directory_issued(with_list, computer_listed, 0)
    }

    /// As [`directory`], with the list dated `issued`.
    fn directory_issued(with_list: bool, computer_listed: bool, issued: u64) -> Directory {
        let mut d = Directory::new();
        for (a, i) in [
            (addr(USER, PHONE), 1),
            (addr(USER, COMPUTER), 2),
            (addr(OTHER, PHONE), 3),
        ] {
            assert!(matches!(
                d.register(&a, id(i), vec![0; 8]),
                tacenta_directory::Registration::Registered
            ));
        }
        if with_list {
            let key = SoftwareAccountKey::from_scalar(&[9; 32]).unwrap();
            let mut devices = vec![Device {
                ident: crate::lists::listed(&id(1)).unwrap(),
                role: Role::Phone,
            }];
            if computer_listed {
                devices.push(Device {
                    ident: crate::lists::listed(&id(2)).unwrap(),
                    role: Role::Computer,
                });
            }
            let body = ListBody {
                deployment: [1; 32],
                account: [2; 16],
                user: USER.into(),
                version: 1,
                issued,
                account_key: key.public(),
                recovery: SoftwareAccountKey::from_scalar(&[8; 32]).unwrap().public(),
                devices,
            };
            let sig = key.sign(Label::List, &body.encode().unwrap()).unwrap();
            let list = SignedList { body, sig };
            let record = Published::first(list).unwrap().encode().unwrap();
            assert!(d.set_list(USER, record));
        }
        d
    }

    fn open_windows() -> LinkWindows {
        let w = LinkWindows::default();
        w.opened(&addr(USER, COMPUTER));
        w
    }

    /// A full table drops the windows that closed and keeps every open one: a
    /// computer in the middle of its link is not cut off by others signing in.
    #[test]
    fn a_full_table_forgets_only_closed_windows() {
        let windows = LinkWindows::default();
        let Some(closed) = Instant::now().checked_sub(LINK_WINDOW) else {
            return; // a machine up for less than the window
        };
        let open = DeviceAddr::new("acme/open", 1);
        windows.opened(&open);
        for n in 0..4095 {
            windows.opened_at(&DeviceAddr::new(format!("acme/u{n}"), 1), closed);
        }
        assert_eq!(windows.0.lock().unwrap().len(), 4096);
        let new = DeviceAddr::new("acme/new", 1);
        windows.opened(&new);
        assert_eq!(windows.0.lock().unwrap().len(), 2);
        assert!(windows.is_open(&open, Instant::now()));
        assert!(windows.is_open(&new, Instant::now()));
    }

    #[test]
    fn an_unlisted_computer_reaches_only_its_own_phone_with_link_messages() {
        let d = directory(true, false);
        let w = open_windows();
        let now = Instant::now();
        let (phone, computer, tom) = (addr(USER, PHONE), addr(USER, COMPUTER), addr(OTHER, PHONE));
        let may =
            |from: &DeviceAddr, to: &DeviceAddr, p: &[u8]| may_send(&d, &w, from, to, p, now, 0);
        assert!(may(&computer, &phone, b"LK1 hello"), "computer to phone");
        assert!(may(&phone, &computer, b"LK1 hello"), "phone to computer");
        assert!(!may(&computer, &phone, b"MD1 a message"), "anything else");
        assert!(!may(&computer, &phone, b"\x01core"), "a core message");
        assert!(!may(&computer, &tom, b"LK1 hello"), "to another account");
        assert!(!may(&tom, &computer, b"LK1 hello"), "from another account");
        assert!(
            !may(&tom, &computer, b"\x01core"),
            "nobody else sends to it"
        );
        // The phone and Tom are unaffected.
        assert!(may(&phone, &tom, b"\x01core"));
        assert!(may(&tom, &phone, b"\x01core"));
    }

    #[test]
    fn the_window_closes_after_ten_minutes_and_after_a_restart() {
        let d = directory(true, false);
        let (phone, computer) = (addr(USER, PHONE), addr(USER, COMPUTER));
        let w = LinkWindows::default();
        let now = Instant::now();
        assert!(
            !may_send(&d, &w, &computer, &phone, b"LK1", now, 0),
            "never opened"
        );
        let at = now - LINK_WINDOW + Duration::from_secs(1);
        w.opened_at(&computer, at);
        assert!(may_send(&d, &w, &computer, &phone, b"LK1", now, 0));
        let later = now + Duration::from_secs(1);
        assert!(
            !may_send(&d, &w, &computer, &phone, b"LK1", later, 0),
            "computer side"
        );
        assert!(
            !may_send(&d, &w, &phone, &computer, b"LK1", later, 0),
            "phone side"
        );
    }

    #[test]
    fn a_listed_computer_and_an_account_without_a_list_are_unaffected() {
        let now = Instant::now();
        let w = LinkWindows::default();
        let (phone, computer, tom) = (addr(USER, PHONE), addr(USER, COMPUTER), addr(OTHER, PHONE));
        for d in [directory(true, true), directory(false, false)] {
            for (from, to) in [(&computer, &tom), (&tom, &computer), (&computer, &phone)] {
                assert!(may_send(&d, &w, from, to, b"\x01core", now, 0));
            }
        }
    }

    #[test]
    fn another_account_s_device_under_the_phone_s_own_key_is_not_the_phone() {
        // Possession proofs keep this from happening; the rule does not lean
        // on them.
        let mut d = directory(true, false);
        let twin = addr(OTHER, 7);
        assert!(matches!(
            d.register(&twin, id(1), vec![0; 8]),
            tacenta_directory::Registration::Registered
        ));
        let w = open_windows();
        let now = Instant::now();
        let computer = addr(USER, COMPUTER);
        assert!(!may_send(&d, &w, &twin, &computer, b"LK1", now, 0));
        assert!(!may_send(&d, &w, &computer, &twin, b"LK1", now, 0));
    }

    #[test]
    fn an_account_whose_list_does_not_read_sends_nothing() {
        let mut d = directory(false, false);
        assert!(d.set_list(USER, b"not a list".to_vec()));
        let w = open_windows();
        let now = Instant::now();
        let (phone, computer, tom) = (addr(USER, PHONE), addr(USER, COMPUTER), addr(OTHER, PHONE));
        assert!(!may_send(&d, &w, &phone, &tom, b"\x01core", now, 0));
        assert!(!may_send(&d, &w, &tom, &phone, b"\x01core", now, 0));
        assert!(!may_send(&d, &w, &computer, &phone, b"LK1", now, 0));
        assert!(
            may_send(&d, &w, &tom, &tom, b"\x01core", now, 0),
            "others unaffected"
        );
    }

    #[test]
    fn two_unlisted_devices_of_one_account_cannot_link_each_other() {
        let d = directory(true, false);
        let mut d2 = d;
        let third = addr(USER, 3);
        assert!(matches!(
            d2.register(&third, id(4), vec![0; 8]),
            tacenta_directory::Registration::Registered
        ));
        let w = open_windows();
        w.opened(&third);
        let now = Instant::now();
        assert!(!may_send(
            &d2,
            &w,
            &addr(USER, COMPUTER),
            &third,
            b"LK1",
            now,
            0
        ));
        assert!(!may_send(
            &d2,
            &w,
            &third,
            &addr(USER, COMPUTER),
            b"LK1",
            now,
            0
        ));
    }

    /// Increment 11: a listed computer is unlisted here 14 days after its
    /// list's date, as at every contact; the phone never is.
    #[test]
    fn a_computer_is_unlisted_14_days_after_its_list_s_date() {
        const ISSUED: u64 = 30_000_000;
        let d = directory_issued(true, true, ISSUED);
        let w = LinkWindows::default();
        let now = Instant::now();
        let (phone, computer, tom) = (addr(USER, PHONE), addr(USER, COMPUTER), addr(OTHER, PHONE));
        let last = ISSUED + LAPSE_MINUTES - 1;
        for (from, to) in [(&computer, &tom), (&tom, &computer), (&computer, &phone)] {
            assert!(
                may_send(&d, &w, from, to, b"\x01core", now, last),
                "a minute before"
            );
            assert!(
                !may_send(&d, &w, from, to, b"\x01core", now, last + 1),
                "at 14 days"
            );
        }
        assert!(may_send(
            &d,
            &w,
            &phone,
            &tom,
            b"\x01core",
            now,
            last + 1 + 365 * 24 * 60
        ));
        assert!(may_send(&d, &w, &tom, &phone, b"\x01core", now, last + 1));
    }
}
