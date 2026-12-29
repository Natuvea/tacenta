//! Crash durability for the relay and the directory: every change is written
//! to a journal, and the reply that reports it waits until the journal says
//! it is durable. The journal itself (the file, its fsyncs, replay) belongs
//! to the server that owns the data directory; this is the seam.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use tacenta_relay::DeviceAddr;

/// Resolves once a record is durable; an error means it may not be, and the
/// reply must not be sent.
pub type Durable<'a> = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>>;

/// The server's journal, as the relay and directory services see it.
pub trait Journal: Send + Sync {
    /// Record a relay request that changed the relay (a send it accepted, an
    /// acknowledgement it applied), as the request's frame, from `device`.
    /// Called under the relay's lock. Returns the record's sequence number.
    fn record_relay(&self, device: &DeviceAddr, request: &[u8]) -> u64;
    /// Record a sealed item stored for `to` (metadata protection, M1): the
    /// recipient and the item, never the sender. Called under the relay's
    /// lock. Returns the record's sequence number.
    fn record_sealed(&self, to: &DeviceAddr, item: &[u8]) -> u64;
    /// Resolve once every record up to `seq` is durable.
    fn durable(&self, seq: u64) -> Durable<'_>;
    /// The sequence number of the latest record made, of any kind, if any
    /// (one the snapshot covers counts). Called under the relay's lock, it
    /// covers every change the relay holds.
    fn recorded(&self) -> Option<u64>;
}

thread_local! {
    static NOTED: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Note the sequence number of a record made on this thread (the server's
/// directory change sink calls this), for the service handling the request
/// to collect with [`take_noted`] before it replies.
pub fn note(seq: u64) {
    NOTED.with(|n| n.set(Some(n.get().map_or(seq, |prev| prev.max(seq)))));
}

/// The highest sequence noted on this thread since the last call, cleared.
/// The directory's request handling is synchronous, so a record made while
/// handling a request is noted on the thread that handled it.
pub fn take_noted() -> Option<u64> {
    NOTED.with(Cell::take)
}
