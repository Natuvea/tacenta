//! Changes to the directory, recorded as they are made so a server can make
//! them durable before it replies, and replay them after an unclean stop.
//!
//! Each change is what a mutator did, with the inputs it needs to do it
//! again: replaying the changes in order on the snapshot they follow gives
//! back the same directory. Only changes that took effect are recorded.
//!
//! [`Directory::retire`](crate::Directory::retire) is not recorded: the
//! accounts store names the deleted accounts, and the server retires them
//! again after a replay (decision 0177).

use std::sync::Arc;
use tacenta_relay::DeviceAddr;

/// One change to the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Register {
        device: DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
    },
    Rotate {
        device: DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
    },
    SetRecovery {
        device: DeviceAddr,
        key: Vec<u8>,
    },
    /// The device's witnessed generation is now `generation`.
    Witness {
        device: DeviceAddr,
        generation: u64,
    },
    Deposit {
        device: DeviceAddr,
        identity: Vec<u8>,
        bundles: Vec<Vec<u8>>,
    },
    /// The front one-time bundle of the device's pool was handed out.
    Take {
        device: DeviceAddr,
    },
    /// The device's held generation record is now `record`, for
    /// `generation` (decision 0163). A server older than this decision does
    /// not know the tag and stops on it, so a journal holding one is not
    /// replayed by an older server.
    Record {
        device: DeviceAddr,
        generation: u64,
        record: Vec<u8>,
    },
    /// `user`'s device list record is now `record` (decision 0162). A server
    /// older than that decision stops on the tag, as for `Record`.
    List {
        user: String,
        record: Vec<u8>,
    },
}

/// Where the directory reports its changes. Called with the directory
/// borrowed mutably (in a server, under its lock), so the order recorded is
/// the order applied.
pub trait ChangeSink: Send + Sync {
    fn record(&self, change: Change);
}

#[derive(Clone, Default)]
pub(crate) struct Sink(pub(crate) Option<Arc<dyn ChangeSink>>);

impl Sink {
    pub(crate) fn wants(&self) -> bool {
        self.0.is_some()
    }
    pub(crate) fn record(&self, change: Option<Change>) {
        if let (Some(sink), Some(change)) = (&self.0, change) {
            sink.record(change);
        }
    }
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Sink(recording)"
        } else {
            "Sink(none)"
        })
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_addr(out: &mut Vec<u8>, a: &DeviceAddr) {
    put_bytes(out, a.user.as_bytes());
    out.extend_from_slice(&a.device.to_be_bytes());
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(n)?.to_vec())
    }
    fn addr(&mut self) -> Option<DeviceAddr> {
        let user = String::from_utf8(self.bytes()?).ok()?;
        Some(DeviceAddr::new(user, self.u32()?))
    }
}

impl Change {
    /// The change as bytes for a journal record.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Change::Register {
                device,
                identity,
                bundle,
            } => {
                out.push(1);
                put_addr(&mut out, device);
                put_bytes(&mut out, identity);
                put_bytes(&mut out, bundle);
            }
            Change::Rotate {
                device,
                identity,
                bundle,
            } => {
                out.push(2);
                put_addr(&mut out, device);
                put_bytes(&mut out, identity);
                put_bytes(&mut out, bundle);
            }
            Change::SetRecovery { device, key } => {
                out.push(3);
                put_addr(&mut out, device);
                put_bytes(&mut out, key);
            }
            Change::Witness { device, generation } => {
                out.push(4);
                put_addr(&mut out, device);
                out.extend_from_slice(&generation.to_be_bytes());
            }
            Change::Deposit {
                device,
                identity,
                bundles,
            } => {
                out.push(5);
                put_addr(&mut out, device);
                put_bytes(&mut out, identity);
                out.extend_from_slice(&(bundles.len() as u32).to_be_bytes());
                for b in bundles {
                    put_bytes(&mut out, b);
                }
            }
            Change::Take { device } => {
                out.push(6);
                put_addr(&mut out, device);
            }
            Change::Record {
                device,
                generation,
                record,
            } => {
                out.push(7);
                put_addr(&mut out, device);
                out.extend_from_slice(&generation.to_be_bytes());
                put_bytes(&mut out, record);
            }
            Change::List { user, record } => {
                out.push(8);
                put_bytes(&mut out, user.as_bytes());
                put_bytes(&mut out, record);
            }
        }
        out
    }

    /// A change from its bytes; `None` if they are not one, exactly.
    pub fn decode(bytes: &[u8]) -> Option<Change> {
        let (&kind, rest) = bytes.split_first()?;
        let mut r = Reader(rest);
        let change = match kind {
            1 => Change::Register {
                device: r.addr()?,
                identity: r.bytes()?,
                bundle: r.bytes()?,
            },
            2 => Change::Rotate {
                device: r.addr()?,
                identity: r.bytes()?,
                bundle: r.bytes()?,
            },
            3 => Change::SetRecovery {
                device: r.addr()?,
                key: r.bytes()?,
            },
            4 => Change::Witness {
                device: r.addr()?,
                generation: r.u64()?,
            },
            5 => {
                let device = r.addr()?;
                let identity = r.bytes()?;
                let n = r.u32()? as usize;
                let mut bundles = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    bundles.push(r.bytes()?);
                }
                Change::Deposit {
                    device,
                    identity,
                    bundles,
                }
            }
            6 => Change::Take { device: r.addr()? },
            7 => Change::Record {
                device: r.addr()?,
                generation: r.u64()?,
                record: r.bytes()?,
            },
            8 => Change::List {
                user: String::from_utf8(r.bytes()?).ok()?,
                record: r.bytes()?,
            },
            _ => return None,
        };
        r.0.is_empty().then_some(change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Directory;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Collect(Mutex<Vec<Change>>);
    impl ChangeSink for Collect {
        fn record(&self, change: Change) {
            self.0.lock().unwrap().push(change);
        }
    }

    fn addr(u: &str) -> DeviceAddr {
        DeviceAddr::new(u, 1)
    }

    /// Replaying the recorded changes on an empty directory gives back the
    /// same directory, including which one-time bundles are left.
    #[test]
    fn replaying_the_changes_gives_back_the_same_directory() {
        let sink = Arc::new(Collect::default());
        let mut live = Directory::new();
        live.record_changes(sink.clone());
        live.register(&addr("a"), b"ida".to_vec(), b"ba".to_vec());
        live.register(&addr("a"), b"other".to_vec(), b"x".to_vec()); // rejected
        live.register(&addr("b"), b"idb".to_vec(), b"bb".to_vec());
        live.deposit_prekeys(
            &addr("a"),
            b"ida",
            vec![b"p1".to_vec(), b"p2".to_vec(), b"p3".to_vec()],
        );
        assert_eq!(live.take_bundle(&addr("a")), Some(b"p1".to_vec()));
        live.register(&addr("a"), b"ida".to_vec(), b"ba".to_vec()); // same bundle: pool kept
        live.set_recovery(&addr("b"), b"rec".to_vec());
        live.witness(&addr("a"), 7);
        live.witness(&addr("a"), 3); // rolled back: no change
        live.witness_record(&addr("a"), 9, b"sig-9".to_vec());
        live.witness_record(&addr("a"), 4, b"sig-4".to_vec()); // older: no change
        live.rotate(&addr("b"), b"idb2".to_vec(), b"bb2".to_vec());
        live.take_bundle(&addr("b")); // empty pool: no change
        assert!(live.set_list("a", b"list-1".to_vec()));
        assert!(!live.set_list("nobody", b"list-x".to_vec())); // no device: no change
        assert!(live.set_list("a", b"list-2".to_vec()));

        let changes = sink.0.lock().unwrap().clone();
        assert_eq!(changes.len(), 11, "{changes:?}");
        let mut replayed = Directory::new();
        for c in changes {
            let c = Change::decode(&c.encode()).expect("round trip");
            replayed.apply(c);
        }
        assert_eq!(replayed.snapshot(), live.snapshot());
        assert_eq!(replayed.take_bundle(&addr("a")), Some(b"p2".to_vec()));
        assert_eq!(replayed.list("a"), Some(&b"list-2"[..]));
        assert_eq!(replayed.list("nobody"), None);
    }

    #[test]
    fn junk_is_not_a_change() {
        assert_eq!(Change::decode(&[]), None);
        assert_eq!(Change::decode(&[9]), None);
        let mut ok = Change::Take { device: addr("a") }.encode();
        ok.push(0);
        assert_eq!(Change::decode(&ok), None, "trailing bytes are refused");
    }
}
