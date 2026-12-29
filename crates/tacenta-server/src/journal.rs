//! The server's journal: crash durability for the relay and the directory.
//!
//! Every change is appended here as it is made, and the reply that reports
//! it waits until the record is fsynced (`tacenta_transport::journal`). A
//! snapshot records the sequence number it covers up to; on startup the
//! server loads the snapshot and replays the records after it, in order, so
//! nothing a client was told succeeded is lost to an unclean stop.
//!
//! **Group commit.** Records are buffered under a short lock; one writer
//! thread writes and fsyncs whatever has gathered, then wakes every request
//! waiting on any of it. One fsync covers many requests.
//!
//! **Format.** A segment file `journal-<first seq, 20 digits>.log` of
//! records: `u32 len | u64 seq | u8 kind | payload | u32 crc32`, where `len`
//! counts `seq..payload` and the CRC covers the same bytes. Kind 1 is a relay
//! request (`lp user | u32 device | request frame`); kind 2 is a directory
//! [`Change`]; kind 3 is a sealed item stored for a device with a records
//! key (`lp user | u32 device | item`, the recipient's address; M1).
//!
//! **A bad record.** One that runs past the end of the last segment, or fails
//! its CRC with nothing after it, is a write the crash cut short: its reply
//! was never sent, so it is dropped. A bad record with more data after it is
//! corruption, and startup fails, as it does for a corrupt snapshot.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use tacenta_core::persist::open_append_private;
use tacenta_directory::{Change, ChangeSink};
use tacenta_relay::DeviceAddr;
use tacenta_transport::journal::{Durable, Journal};
use tokio::sync::watch;

const KIND_RELAY: u8 = 1;
const KIND_DIRECTORY: u8 = 2;
/// A sealed item stored for a device with a records key: `lp user |
/// u32 device | item`, where the address is the **recipient's**. The sender
/// is not in it.
const KIND_SEALED: u8 = 3;

/// A replayed record.
pub(crate) enum Record {
    Relay {
        device: DeviceAddr,
        request: Vec<u8>,
    },
    Directory(Change),
    /// A sealed item stored for `to`.
    Sealed {
        to: DeviceAddr,
        item: Vec<u8>,
    },
}

struct Inner {
    next_seq: u64,
    /// Encoded records not yet handed to the writer, and the last seq in it.
    buf: Vec<u8>,
    buf_last: u64,
    file: Arc<File>,
    path: PathBuf,
}

pub(crate) struct FileJournal {
    dir: PathBuf,
    inner: Mutex<Inner>,
    pending: Condvar,
    /// The first seq not known durable: every record below it is. Exclusive,
    /// so that a journal starting at record 0 does not count record 0 as
    /// durable before it is written.
    durable: watch::Sender<u64>,
    /// Set if a write or fsync failed: nothing more can be promised, and
    /// every waiter is refused.
    failed: AtomicBool,
    /// A test's injected write failure.
    #[cfg(test)]
    inject: AtomicBool,
    /// The writer thread holds this while it writes a batch, so a segment
    /// switch waits for the batch in flight.
    writing: Mutex<()>,
}

fn segment_name(first: u64) -> String {
    format!("journal-{first:020}.log")
}

/// The journal segments in `dir`, oldest first, with their first seq.
pub(crate) fn segments(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(first) = name
            .strip_prefix("journal-")
            .and_then(|r| r.strip_suffix(".log"))
            .and_then(|n| n.parse::<u64>().ok())
        {
            found.push((first, path));
        }
    }
    found.sort();
    Ok(found)
}

fn corrupt(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// Read every record with seq at or after `from`, from every segment, in
/// order. Drops a torn record at the end of the last segment (reporting how
/// many bytes); fails on corruption anywhere else.
pub(crate) fn replay(dir: &Path, from: u64) -> std::io::Result<(Vec<(u64, Record)>, u64)> {
    let segs = segments(dir)?;
    let mut out = Vec::new();
    let mut dropped = 0u64;
    let mut last_seq = None;
    for (i, (first, path)) in segs.iter().enumerate() {
        let bytes = std::fs::read(path)?;
        let last_segment = i + 1 == segs.len();
        let mut at = 0usize;
        while at < bytes.len() {
            let rest = &bytes[at..];
            let torn = |what: &str| -> std::io::Result<()> {
                if last_segment {
                    Ok(())
                } else {
                    Err(corrupt(format!(
                        "{} in {} at byte {at}, before the last segment",
                        what,
                        path.display()
                    )))
                }
            };
            if rest.len() < 4 {
                torn("a short record")?;
                dropped += rest.len() as u64;
                break;
            }
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            if len < 9 || rest.len() < 4 + len + 4 {
                torn("a record that runs past the end")?;
                dropped += rest.len() as u64;
                break;
            }
            let body = &rest[4..4 + len];
            let crc = u32::from_be_bytes(rest[4 + len..8 + len].try_into().unwrap());
            if crc32(body) != crc {
                if rest.len() > 8 + len {
                    return Err(corrupt(format!(
                        "a record failing its checksum with more after it in {} at byte {at}",
                        path.display()
                    )));
                }
                torn("a record failing its checksum")?;
                dropped += rest.len() as u64;
                break;
            }
            let seq = u64::from_be_bytes(body[..8].try_into().unwrap());
            if let Some(prev) = last_seq
                && seq != prev + 1
            {
                return Err(corrupt(format!(
                    "journal sequence jumps from {prev} to {seq} in {}",
                    path.display()
                )));
            }
            // A segment is named for its first record: one that is not holds
            // records from somewhere else.
            if at == 0 && seq != *first {
                return Err(corrupt(format!(
                    "{} begins with record {seq}, not {first}",
                    path.display()
                )));
            }
            last_seq = Some(seq);
            let payload = &body[9..];
            let record = match body[8] {
                KIND_RELAY => decode_relay(payload),
                KIND_DIRECTORY => Change::decode(payload).map(Record::Directory),
                KIND_SEALED => decode_relay(payload).map(|r| match r {
                    Record::Relay { device, request } => Record::Sealed {
                        to: device,
                        item: request,
                    },
                    other => other,
                }),
                _ => None,
            }
            .ok_or_else(|| corrupt(format!("an unreadable record {seq} in {}", path.display())))?;
            if seq >= from {
                out.push((seq, record));
            }
            at += 8 + len;
        }
    }
    // What follows the snapshot must begin exactly where it ends. A segment
    // missing there (or a snapshot missing beside its journal) would replay
    // later records onto an earlier state and silently drop those between:
    // acknowledged sends among them.
    if let Some((resumes, _)) = out.first()
        && *resumes != from
    {
        return Err(corrupt(format!(
            "the journal resumes at record {resumes}, but the snapshot ends before record {from}: records between are missing"
        )));
    }
    Ok((out, dropped))
}

fn decode_relay(payload: &[u8]) -> Option<Record> {
    let n = u32::from_be_bytes(payload.get(..4)?.try_into().ok()?) as usize;
    let user = std::str::from_utf8(payload.get(4..4 + n)?).ok()?.to_owned();
    let device = u32::from_be_bytes(payload.get(4 + n..8 + n)?.try_into().ok()?);
    Some(Record::Relay {
        device: DeviceAddr::new(user, device),
        request: payload.get(8 + n..)?.to_vec(),
    })
}

fn encode_record(seq: u64, kind: u8, payload: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&((9 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    let crc = crc32(&out[start + 4..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Open the segment that starts at `first` for appending, creating it if it is
/// not there. The records hold the same requests and changes the snapshots do,
/// so the file is owner-only (`0600` on Unix), and a link at its name is
/// refused rather than followed.
fn open_segment(dir: &Path, first: u64) -> std::io::Result<(Arc<File>, PathBuf)> {
    let path = dir.join(segment_name(first));
    let file = open_append_private(&path)?;
    // The new name must survive a crash too. The shared helper also works on
    // Windows, where opening a directory as a file is refused.
    tacenta_core::persist::fsync_parent_dir(&path)?;
    Ok((Arc::new(file), path))
}

impl FileJournal {
    /// Start a journal in `dir` whose first record will be `next_seq`.
    /// Existing segments must already have been replayed and compacted.
    pub(crate) fn start(dir: &Path, next_seq: u64) -> std::io::Result<Arc<FileJournal>> {
        let (file, path) = open_segment(dir, next_seq)?;
        let journal = Arc::new(FileJournal {
            dir: dir.to_path_buf(),
            inner: Mutex::new(Inner {
                next_seq,
                buf: Vec::new(),
                buf_last: next_seq.saturating_sub(1),
                file,
                path,
            }),
            pending: Condvar::new(),
            durable: watch::channel(next_seq).0,
            failed: AtomicBool::new(false),
            #[cfg(test)]
            inject: AtomicBool::new(false),
            writing: Mutex::new(()),
        });
        let writer = journal.clone();
        std::thread::Builder::new()
            .name("tacenta-journal".into())
            .spawn(move || writer.write_loop())?;
        Ok(journal)
    }

    fn append(&self, kind: u8, payload: &[u8]) -> u64 {
        let mut inner = self.inner.lock().expect("journal mutex poisoned");
        let seq = inner.next_seq;
        inner.next_seq += 1;
        encode_record(seq, kind, payload, &mut inner.buf);
        inner.buf_last = seq;
        drop(inner);
        self.pending.notify_one();
        seq
    }

    fn write_loop(self: Arc<Self>) {
        loop {
            // Wait for work holding only the buffer lock.
            {
                let mut inner = self.inner.lock().expect("journal mutex poisoned");
                while inner.buf.is_empty() {
                    inner = self.pending.wait(inner).expect("journal mutex poisoned");
                }
            }
            // Then the writer lock before the buffer, the order `cut` takes
            // them in. A cut in between may have written the batch already.
            let _writing = self.writing.lock().expect("journal writer poisoned");
            let (batch, last, file) = {
                let mut inner = self.inner.lock().expect("journal mutex poisoned");
                (
                    std::mem::take(&mut inner.buf),
                    inner.buf_last,
                    inner.file.clone(),
                )
            };
            self.write_batch(&file, &batch, last);
        }
    }

    fn write_batch(&self, file: &File, batch: &[u8], last: u64) {
        if batch.is_empty() || self.failed.load(Ordering::SeqCst) {
            return;
        }
        let result = (|| -> std::io::Result<()> {
            #[cfg(test)]
            if self.inject.swap(false, Ordering::SeqCst) {
                return Err(std::io::Error::other("injected: no space left on device"));
            }
            let mut f = file;
            f.write_all(batch)?;
            file.sync_data()
        })();
        match result {
            Ok(()) => {
                self.durable.send_modify(|d| *d = (*d).max(last + 1));
            }
            Err(e) => {
                eprintln!("tacenta-server: journal write failed, refusing further changes: {e}");
                self.failed.store(true, Ordering::SeqCst);
                // Wake every waiter so it sees the failure.
                self.durable.send_modify(|_| {});
            }
        }
    }

    /// Resolve once a write or fsync has failed. The server then stops: its
    /// memory may hold changes the disk does not, and only a restart from
    /// the disk serves exactly what was acknowledged.
    pub(crate) async fn failure(&self) {
        let mut rx = self.durable.subscribe();
        loop {
            if self.failed.load(Ordering::SeqCst) {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Fail the next write, as a full disk or a failed fsync does.
    #[cfg(test)]
    pub(crate) fn fail_next_write(&self) {
        self.inject.store(true, Ordering::SeqCst);
    }

    /// Start a new segment at the next seq, with every record before it
    /// written and fsynced to the old one first. Called with the directory
    /// and relay locked, so nothing is recorded meanwhile; returns the first
    /// seq the new segment will hold (the snapshot covers everything before)
    /// and the segments it replaces.
    pub(crate) fn cut(&self) -> std::io::Result<(u64, Vec<PathBuf>)> {
        let _writing = self.writing.lock().expect("journal writer poisoned");
        let mut inner = self.inner.lock().expect("journal mutex poisoned");
        if !inner.buf.is_empty() {
            let batch = std::mem::take(&mut inner.buf);
            let (last, file) = (inner.buf_last, inner.file.clone());
            self.write_batch(&file, &batch, last);
        }
        if self.failed.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("the journal has failed"));
        }
        let cut = inner.next_seq;
        let mut old: Vec<PathBuf> = segments(&self.dir)?.into_iter().map(|(_, p)| p).collect();
        let (file, path) = open_segment(&self.dir, cut).inspect_err(|_| {
            // The server may go on with the segment it has, and that one must
            // then stay the last: a record cut short is dropped only there.
            let new = self.dir.join(segment_name(cut));
            if new != inner.path {
                let _ = std::fs::remove_file(new);
            }
        })?;
        old.retain(|p| *p != path);
        inner.file = file;
        inner.path = path;
        Ok((cut, old))
    }
}

impl Journal for FileJournal {
    fn record_relay(&self, device: &DeviceAddr, request: &[u8]) -> u64 {
        let mut payload = Vec::with_capacity(8 + device.user.len() + request.len());
        payload.extend_from_slice(&(device.user.len() as u32).to_be_bytes());
        payload.extend_from_slice(device.user.as_bytes());
        payload.extend_from_slice(&device.device.to_be_bytes());
        payload.extend_from_slice(request);
        self.append(KIND_RELAY, &payload)
    }

    fn record_sealed(&self, to: &DeviceAddr, item: &[u8]) -> u64 {
        let mut payload = Vec::with_capacity(8 + to.user.len() + item.len());
        payload.extend_from_slice(&(to.user.len() as u32).to_be_bytes());
        payload.extend_from_slice(to.user.as_bytes());
        payload.extend_from_slice(&to.device.to_be_bytes());
        payload.extend_from_slice(item);
        self.append(KIND_SEALED, &payload)
    }

    fn recorded(&self) -> Option<u64> {
        self.inner
            .lock()
            .expect("journal mutex poisoned")
            .next_seq
            .checked_sub(1)
    }

    fn durable(&self, seq: u64) -> Durable<'_> {
        let mut rx = self.durable.subscribe();
        Box::pin(async move {
            loop {
                if self.failed.load(Ordering::SeqCst) {
                    return Err(std::io::Error::other("the journal has failed"));
                }
                if *rx.borrow_and_update() > seq {
                    return Ok(());
                }
                if rx.changed().await.is_err() {
                    return Err(std::io::Error::other("the journal stopped"));
                }
            }
        })
    }
}

impl ChangeSink for FileJournal {
    fn record(&self, change: Change) {
        let seq = self.append(KIND_DIRECTORY, &change.encode());
        tacenta_transport::journal::note(seq);
    }
}

/// CRC-32 (IEEE), for record integrity.
fn crc32(bytes: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    });
    let mut c = !0u32;
    for &b in bytes {
        c = table[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    fn temp() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("tacenta-journal-test-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_records(dir: &Path, first: u64, n: u64) -> PathBuf {
        let mut bytes = Vec::new();
        for seq in first..first + n {
            encode_record(
                seq,
                KIND_DIRECTORY,
                &Change::Take {
                    device: DeviceAddr::new("u", 1),
                }
                .encode(),
                &mut bytes,
            );
        }
        let path = dir.join(segment_name(first));
        std::fs::write(&path, &bytes).unwrap();
        path
    }

    /// A cut that runs out of files leaves no new segment behind, and the
    /// journal goes on with the one it has. In a process of its own: the
    /// tests beside it need files too.
    #[cfg(unix)]
    #[test]
    fn a_cut_out_of_files_leaves_no_segment() {
        const ALONE: &str = "TACENTA_TEST_CUT_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let ran = std::process::Command::new("sh")
                .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("journal::tests::a_cut_out_of_files_leaves_no_segment")
                .env(ALONE, "1")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&ran.stdout);
            let err = String::from_utf8_lossy(&ran.stderr);
            assert!(ran.status.success(), "{out}{err}");
            assert!(out.contains("1 passed"), "the test ran: {out}");
            return;
        }
        let dir = temp();
        let journal = FileJournal::start(&dir, 1).unwrap();
        let to = DeviceAddr::new("u", 1);
        journal.record_sealed(&to, b"one");
        let mut held = Vec::new();
        let full = loop {
            match File::open("/dev/null") {
                Ok(file) => held.push(file),
                Err(e) => break e,
            }
        };
        assert!(crate::out_of_files(&full), "{full}");
        // Room for the new segment, and none to sync its directory.
        held.pop();
        let refused = journal.cut().unwrap_err();
        assert!(crate::out_of_files(&refused), "{refused}");
        drop(held);
        let left: Vec<u64> = segments(&dir).unwrap().into_iter().map(|s| s.0).collect();
        assert_eq!(left, [1], "no new segment");
        journal.record_sealed(&to, b"two");
        let (cut, old) = journal.cut().unwrap();
        assert_eq!((cut, old.len()), (3, 1));
        let (records, dropped) = replay(&dir, 1).unwrap();
        assert_eq!((records.len(), dropped), (2, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_torn_last_record_is_dropped() {
        let dir = temp();
        let path = write_records(&dir, 1, 3);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 5);
        std::fs::write(&path, &bytes).unwrap();
        let (records, dropped) = replay(&dir, 1).unwrap();
        assert_eq!(records.len(), 2);
        assert!(dropped > 0);
    }

    #[test]
    fn a_bad_record_with_more_after_it_refuses() {
        let dir = temp();
        let path = write_records(&dir, 1, 3);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[14] ^= 0xff; // inside the first record's payload
        std::fs::write(&path, &bytes).unwrap();
        assert!(replay(&dir, 1).is_err());
    }

    #[test]
    fn records_before_from_are_skipped_and_order_is_checked() {
        let dir = temp();
        write_records(&dir, 1, 3);
        write_records(&dir, 4, 2);
        let (records, _) = replay(&dir, 3).unwrap();
        assert_eq!(
            records.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        write_records(&dir, 9, 1);
        assert!(
            replay(&dir, 1).is_err(),
            "a gap in the sequence is corruption"
        );
    }

    /// A fresh journal starts at record 0: that record is not durable until
    /// it is written, and nothing below the start needs waiting for.
    #[tokio::test]
    async fn the_first_record_is_not_durable_before_it_is_written() {
        let dir = temp();
        let journal = FileJournal::start(&dir, 0).unwrap();
        assert_eq!(journal.recorded(), None, "nothing recorded yet");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), journal.durable(0))
                .await
                .is_err(),
            "record 0 counted durable before it was written"
        );
        let seq = journal.record_relay(&DeviceAddr::new("u", 1), b"frame");
        assert_eq!(seq, 0);
        assert_eq!(journal.recorded(), Some(0));
        journal.durable(0).await.unwrap();
        // A journal resuming after a snapshot owes nothing for what it covers.
        let later = FileJournal::start(&temp(), 7).unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(200), later.durable(6))
            .await
            .expect("covered by the snapshot")
            .unwrap();
    }

    #[test]
    fn a_segment_missing_after_the_snapshot_refuses() {
        let dir = temp();
        // The snapshot ends before record 4; the segment holding 4 and 5
        // is gone, and 6 onwards remains.
        write_records(&dir, 6, 2);
        let refused = replay(&dir, 4).err().expect("refused");
        assert!(refused.to_string().contains("missing"), "{refused}");
        // Starting exactly where the snapshot ends is fine.
        assert_eq!(replay(&dir, 6).unwrap().0.len(), 2);
        // So is a journal wholly before it (compaction stopped short).
        assert!(replay(&dir, 8).unwrap().0.is_empty());
    }

    #[test]
    fn a_segment_not_holding_its_named_records_refuses() {
        let dir = temp();
        let path = write_records(&dir, 1, 2);
        std::fs::rename(&path, dir.join(segment_name(5))).unwrap();
        let refused = replay(&dir, 0).err().expect("refused");
        assert!(
            refused.to_string().contains("begins with record"),
            "{refused}"
        );
    }
}
