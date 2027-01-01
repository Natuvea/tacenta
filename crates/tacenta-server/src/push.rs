//! Content-free wake push for phones (decision 0162, increment 16;
//! amends decision 0017).
//!
//! A phone the app has closed holds no connection, so decision 0017's
//! in-band wake cannot reach it. When a message is queued for a phone with
//! a push token and no connection, the server asks Apple's or Google's push
//! service to wake the app, which then connects and polls over our own
//! channel. The push carries nothing: every request is the same bytes apart
//! from the token (and, for Apple, the expiry time and the provider token
//! in the headers). No sender, no count, no content.
//!
//! At most one wake is outstanding per phone: after one, the next waits
//! until the phone connects or 15 minutes pass. One that did not go is tried
//! once more after 30 seconds, and if that fails too the next message tries
//! again. A token is taken only from a device its account's list names as
//! the phone, and dropped when the phone turns push off, when the list no
//! longer names it, when the push service says it is no longer valid, or
//! when it has not been refreshed for 60 days. Computers keep 0017's in-band
//! wake only.
//!
//! Apple or Google learn that the app is on a device tied to a platform
//! account, and when it is woken; matching wakes to sends can suggest who
//! talks to whom. Turning push off stops it. A push service that drops
//! wakes delays delivery and nothing more.

use crate::lists;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tacenta_directory::Directory;
use tacenta_relay::DeviceAddr;
pub use tacenta_relay::{Platform, PushToken};
use tokio::sync::oneshot;

/// How long after a wake the next one may be sent, if the phone has not
/// connected meanwhile.
pub const WAKE_AGAIN_SECS: u64 = 15 * 60;

/// How long after a wake that did not go it is tried once more.
pub const RETRY_SECS: u64 = 30;

/// How long a token lives without being set again.
pub const TOKEN_LIFE_SECS: u64 = 60 * 24 * 60 * 60;

/// How long the push service keeps a wake it could not deliver yet.
pub const EXPIRY_SECS: u64 = 24 * 60 * 60;

/// The collapse id (Apple) and key (Google): one wake replaces another.
pub const COLLAPSE: &str = "tacenta";

/// Apple's body: a background push with nothing else.
pub const APNS_BODY: &[u8] = br#"{"aps":{"content-available":1}}"#;

/// Apple's production and development push services.
pub const APNS_PRODUCTION: &str = "https://api.push.apple.com";
pub const APNS_SANDBOX: &str = "https://api.sandbox.push.apple.com";

/// Google's push service.
pub const FCM: &str = "https://fcm.googleapis.com";

/// What became of one wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// The push service took it.
    Delivered,
    /// The push service says the token is no longer valid: it is dropped.
    Gone,
    /// It did not go (a network or service failure); it is tried once more.
    Failed,
}

/// A push service: sends the wake to one token.
pub trait PushSink: Send + Sync + 'static {
    fn send<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>>;
}

/// One HTTP request to a push service, apart from its authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushRequest {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

/// Whether `token` has the form its platform gives: Apple's is hex, 64 to
/// 200 digits; Google's is up to 4096 letters, digits, `_`, `-` and `:`.
/// Only such a token goes into a URL or a JSON body.
pub fn token_is_valid(push: &PushToken) -> bool {
    let t = push.token.as_bytes();
    match push.platform {
        Platform::Apple => (64..=200).contains(&t.len()) && t.iter().all(u8::is_ascii_hexdigit),
        Platform::Google => {
            (1..=4096).contains(&t.len())
                && t.iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
        }
    }
}

/// Apple's request to wake `token` for the app `topic` (its bundle id), at
/// `now` (seconds). Only the token and the expiry differ between wakes.
pub fn apns_request(base: &str, topic: &str, token: &str, now: u64) -> PushRequest {
    PushRequest {
        url: format!("{base}/3/device/{token}"),
        headers: vec![
            ("apns-push-type", "background".into()),
            ("apns-priority", "5".into()),
            ("apns-collapse-id", COLLAPSE.into()),
            ("apns-topic", topic.into()),
            ("apns-expiration", (now + EXPIRY_SECS).to_string()),
        ],
        body: APNS_BODY.to_vec(),
    }
}

/// Google's request to wake `token` in the Firebase project `project`.
/// Only the token differs between wakes.
pub fn fcm_request(base: &str, project: &str, token: &str) -> PushRequest {
    PushRequest {
        url: format!("{base}/v1/projects/{project}/messages:send"),
        headers: vec![("content-type", "application/json".into())],
        body: format!(
            r#"{{"message":{{"token":"{token}","data":{{"w":"1"}},"android":{{"priority":"HIGH","ttl":"{EXPIRY_SECS}s","collapse_key":"{COLLAPSE}"}}}}}}"#
        )
        .into_bytes(),
    }
}

struct Entry {
    push: PushToken,
    /// When the phone last set it, in seconds.
    refreshed: u64,
    /// When it was last woken, until it connects.
    woken: Option<u64>,
    /// Held while a wake that failed waits to be tried once more. Dropping
    /// it ends the wait: so does the phone connecting, another token or none,
    /// and a later wake that fails, which leaves at most one waiting.
    retry: Option<oneshot::Sender<()>>,
}

/// The server's push tokens and push services: the transport's
/// [`Waker`](tacenta_transport::Waker).
pub struct PushWaker {
    directory: Arc<Mutex<Directory>>,
    tokens: Arc<Mutex<HashMap<DeviceAddr, Entry>>>,
    apple: Mutex<Option<Arc<dyn PushSink>>>,
    google: Mutex<Option<Arc<dyn PushSink>>>,
    clock: Mutex<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

/// The finest time a push snapshot keeps.
const DAY_SECS: u64 = 24 * 60 * 60;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl PushWaker {
    /// No tokens and no push service: every `SetPush` is refused until a
    /// service is set.
    pub fn new(directory: Arc<Mutex<Directory>>) -> PushWaker {
        PushWaker {
            directory,
            tokens: Arc::default(),
            apple: Mutex::default(),
            google: Mutex::default(),
            clock: Mutex::new(Arc::new(now_secs)),
        }
    }

    /// Read the time (seconds) from `clock`, for tests.
    #[doc(hidden)]
    pub fn set_clock(&self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.clock.lock().expect("push mutex poisoned") = clock;
    }

    fn now(&self) -> u64 {
        let clock = self.clock.lock().expect("push mutex poisoned").clone();
        clock()
    }

    /// Use `sink` for `platform`'s tokens, or none.
    pub fn set_sink(&self, platform: Platform, sink: Option<Arc<dyn PushSink>>) {
        *self
            .sink_slot(platform)
            .lock()
            .expect("push mutex poisoned") = sink;
    }

    fn sink_slot(&self, platform: Platform) -> &Mutex<Option<Arc<dyn PushSink>>> {
        match platform {
            Platform::Apple => &self.apple,
            Platform::Google => &self.google,
        }
    }

    fn sink(&self, platform: Platform) -> Option<Arc<dyn PushSink>> {
        self.sink_slot(platform)
            .lock()
            .expect("push mutex poisoned")
            .clone()
    }

    /// Whether `device` is the phone its account's list names.
    fn is_phone(&self, device: &DeviceAddr) -> bool {
        let directory = self.directory.lock().expect("directory mutex poisoned");
        match (directory.identity(device), directory.list(&device.user)) {
            (Some(identity), Some(record)) => lists::names_phone(record, identity),
            _ => false,
        }
    }

    /// Drop every token of `handle`, a deleted account (decision 0177).
    pub fn remove_user(&self, handle: &str) {
        self.tokens
            .lock()
            .expect("push mutex poisoned")
            .retain(|device, _| device.user != handle);
    }

    /// Drop every token not set again for [`TOKEN_LIFE_SECS`], though nobody
    /// writes to its phone.
    pub(crate) fn drop_expired(&self) {
        let now = self.now();
        self.tokens
            .lock()
            .expect("push mutex poisoned")
            .retain(|_, entry| now.saturating_sub(entry.refreshed) <= TOKEN_LIFE_SECS);
    }

    /// Whether `device` holds a token now. For tests.
    #[doc(hidden)]
    pub fn holds(&self, device: &DeviceAddr) -> bool {
        self.tokens
            .lock()
            .expect("push mutex poisoned")
            .contains_key(device)
    }

    /// Every token, for persisting: `[1][u32 n]` then per token the user,
    /// the device number, the platform, the token and the day it was set
    /// (decision 0172: the records keep no time finer than the day, since
    /// a token is given again at each connection). When each was last woken
    /// is not kept.
    pub fn snapshot(&self) -> Vec<u8> {
        let tokens = self.tokens.lock().expect("push mutex poisoned");
        let mut entries: Vec<(&DeviceAddr, &Entry)> = tokens.iter().collect();
        entries.sort_by(|a, b| a.0.user.cmp(&b.0.user).then(a.0.device.cmp(&b.0.device)));
        let mut out = vec![1];
        put_u32(&mut out, u32::try_from(entries.len()).expect("fits"));
        for (device, entry) in entries {
            put_bytes(&mut out, device.user.as_bytes());
            put_u32(&mut out, device.device);
            out.push(match entry.push.platform {
                Platform::Apple => 1,
                Platform::Google => 2,
            });
            put_bytes(&mut out, entry.push.token.as_bytes());
            out.extend_from_slice(&(entry.refreshed / DAY_SECS * DAY_SECS).to_be_bytes());
        }
        out
    }

    /// Take the tokens a [`snapshot`](Self::snapshot) holds. `false`, and
    /// nothing taken, if the bytes do not read.
    pub fn restore(&self, bytes: &[u8]) -> bool {
        let Some(entries) = read_snapshot(bytes) else {
            return false;
        };
        *self.tokens.lock().expect("push mutex poisoned") = entries;
        true
    }
}

/// Drop `device`'s token if it is still `token`.
fn drop_if(tokens: &Mutex<HashMap<DeviceAddr, Entry>>, device: &DeviceAddr, token: &PushToken) {
    let mut tokens = tokens.lock().expect("push mutex poisoned");
    if tokens.get(device).is_some_and(|e| e.push == *token) {
        tokens.remove(device);
    }
}

/// Change `device`'s entry if it still holds `token` and was last woken at
/// `woken`; whether it does.
fn change_if(
    tokens: &Mutex<HashMap<DeviceAddr, Entry>>,
    device: &DeviceAddr,
    token: &PushToken,
    woken: u64,
    change: impl FnOnce(&mut Entry),
) -> bool {
    let mut tokens = tokens.lock().expect("push mutex poisoned");
    let entry = tokens
        .get_mut(device)
        .filter(|e| e.push == *token && e.woken == Some(woken));
    entry.map(change).is_some()
}

fn read_snapshot(bytes: &[u8]) -> Option<HashMap<DeviceAddr, Entry>> {
    let (&1, rest) = bytes.split_first()? else {
        return None;
    };
    let (n, mut rest) = take_u32(rest)?;
    let mut entries = HashMap::new();
    for _ in 0..n {
        let (user, r) = take_bytes(rest)?;
        let (device, r) = take_u32(r)?;
        let (&platform, r) = r.split_first()?;
        let platform = match platform {
            1 => Platform::Apple,
            2 => Platform::Google,
            _ => return None,
        };
        let (token, r) = take_bytes(r)?;
        let (refreshed, r) = r.split_at_checked(8)?;
        rest = r;
        let push = PushToken {
            platform,
            token: String::from_utf8(token.to_vec()).ok()?,
        };
        if !token_is_valid(&push) {
            return None;
        }
        entries.insert(
            DeviceAddr::new(String::from_utf8(user.to_vec()).ok()?, device),
            Entry {
                push,
                refreshed: u64::from_be_bytes(refreshed.try_into().ok()?),
                woken: None,
                retry: None,
            },
        );
    }
    rest.is_empty().then_some(entries)
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, u32::try_from(bytes.len()).expect("fits"));
    out.extend_from_slice(bytes);
}

fn take_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (head, rest) = bytes.split_at_checked(4)?;
    Some((u32::from_be_bytes(head.try_into().ok()?), rest))
}

fn take_bytes(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = take_u32(bytes)?;
    rest.split_at_checked(len as usize)
}

impl tacenta_transport::Waker for PushWaker {
    fn set_push(&self, device: &DeviceAddr, push: Option<PushToken>) -> bool {
        let Some(push) = push else {
            // Off deletes the token, from any device.
            self.tokens
                .lock()
                .expect("push mutex poisoned")
                .remove(device);
            return true;
        };
        if !token_is_valid(&push) || self.sink(push.platform).is_none() || !self.is_phone(device) {
            return false;
        }
        let now = self.now();
        let mut tokens = self.tokens.lock().expect("push mutex poisoned");
        // A token wakes one device: one that had it before (an app installed
        // again under another account) no longer does.
        tokens.retain(|d, e| d == device || e.push != push);
        tokens.insert(
            device.clone(),
            Entry {
                push,
                refreshed: now,
                woken: None,
                retry: None,
            },
        );
        true
    }

    fn connected(&self, device: &DeviceAddr) {
        if let Some(entry) = self
            .tokens
            .lock()
            .expect("push mutex poisoned")
            .get_mut(device)
        {
            entry.woken = None;
            entry.retry = None;
        }
    }

    fn wake(&self, device: &DeviceAddr) {
        let now = self.now();
        let push = {
            let mut tokens = self.tokens.lock().expect("push mutex poisoned");
            let Some(entry) = tokens.get_mut(device) else {
                return;
            };
            if now.saturating_sub(entry.refreshed) > TOKEN_LIFE_SECS {
                tokens.remove(device);
                return;
            }
            if entry
                .woken
                .is_some_and(|at| now.saturating_sub(at) < WAKE_AGAIN_SECS)
            {
                return;
            }
            entry.woken = Some(now);
            entry.push.clone()
        };
        // Checked after the tokens are let go: the directory is never
        // locked inside them.
        if !self.is_phone(device) {
            drop_if(&self.tokens, device, &push);
            return;
        }
        let Some(sink) = self.sink(push.platform) else {
            return;
        };
        let device = device.clone();
        let tokens = self.tokens.clone();
        tokio::spawn(async move {
            let mut sent = sink.send(&push.token).await;
            if sent == Sent::Failed {
                let (retry, ended) = oneshot::channel();
                if !change_if(&tokens, &device, &push, now, |e| e.retry = Some(retry)) {
                    return;
                }
                let wait = Duration::from_secs(RETRY_SECS);
                if tokio::time::timeout(wait, ended).await.is_ok() {
                    return;
                }
                sent = sink.send(&push.token).await;
            }
            match sent {
                Sent::Delivered => {}
                Sent::Gone => drop_if(&tokens, &device, &push),
                Sent::Failed => {
                    change_if(&tokens, &device, &push, now, |e| e.woken = None);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waker() -> PushWaker {
        PushWaker::new(Arc::new(Mutex::new(Directory::new())))
    }

    fn entry(platform: Platform, token: &str, refreshed: u64) -> Entry {
        Entry {
            push: PushToken {
                platform,
                token: token.into(),
            },
            refreshed,
            woken: Some(7),
            retry: None,
        }
    }

    #[test]
    fn a_snapshot_keeps_the_day_a_token_was_given_and_no_finer() {
        let w = waker();
        let alice = DeviceAddr::new("acme/alice", 3);
        let given = 3 * DAY_SECS + 41_234;
        w.tokens.lock().unwrap().insert(
            alice.clone(),
            entry(Platform::Apple, &"ab".repeat(32), given),
        );
        let bytes = w.snapshot();
        assert_eq!(
            bytes[bytes.len() - 8..],
            (3 * DAY_SECS).to_be_bytes(),
            "the day, not the second of the last connection"
        );
        let again = waker();
        assert!(again.restore(&bytes));
        assert_eq!(again.tokens.lock().unwrap()[&alice].refreshed, 3 * DAY_SECS);
    }

    #[test]
    fn a_snapshot_reads_back_and_nothing_else_does() {
        let w = waker();
        let alice = DeviceAddr::new("acme/alice", 3);
        let bob = DeviceAddr::new("acme/bob", 1);
        {
            let mut tokens = w.tokens.lock().unwrap();
            tokens.insert(alice.clone(), entry(Platform::Apple, &"ab".repeat(32), 5));
            tokens.insert(bob.clone(), entry(Platform::Google, "fcm:1", 9));
        }
        let bytes = w.snapshot();
        let again = waker();
        assert!(again.restore(&bytes));
        assert!(again.holds(&alice) && again.holds(&bob));
        assert_eq!(
            again.snapshot(),
            bytes,
            "the same bytes, and when woken is not kept"
        );
        // A byte too many or too few, another version, another platform or
        // a token that is not one: refused, and nothing taken.
        let mut longer = bytes.clone();
        longer.push(0);
        let mut version = bytes.clone();
        version[0] = 2;
        let at = bytes.windows(5).position(|w| w == b"fcm:1").unwrap();
        let mut bad_token = bytes.clone();
        bad_token[at] = b' ';
        let mut platform = bytes.clone();
        platform[at - 5] = 3;
        let empty = waker();
        for bad in [
            &longer,
            &bytes[..bytes.len() - 1].to_vec(),
            &version,
            &bad_token,
            &platform,
        ] {
            assert!(!empty.restore(bad));
            assert!(!empty.holds(&alice));
        }
    }

    #[test]
    fn tokens_have_their_platforms_form() {
        let ok = |platform, token: &str| {
            token_is_valid(&PushToken {
                platform,
                token: token.into(),
            })
        };
        assert!(ok(Platform::Apple, &"aB".repeat(32)));
        assert!(ok(Platform::Apple, &"0".repeat(200)));
        assert!(!ok(Platform::Apple, &"0".repeat(63)));
        assert!(!ok(Platform::Apple, &"0".repeat(201)));
        assert!(!ok(Platform::Apple, &format!("{}g", "0".repeat(63))));
        assert!(ok(Platform::Google, "a-b_c:D9"));
        assert!(ok(Platform::Google, &"x".repeat(4096)));
        assert!(!ok(Platform::Google, ""));
        assert!(!ok(Platform::Google, &"x".repeat(4097)));
        for bad in ["a\"b", "a/b", "a b", "a\\b", "a}b"] {
            assert!(!ok(Platform::Google, bad), "{bad}");
        }
    }
}
