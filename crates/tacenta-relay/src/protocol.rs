//! The relay's request/response protocol: what a client can ask the
//! server to do, and how it is framed on the wire.
//!
//! Five requests — `Send`, `Poll`, `Ack`, `Delivered` (the
//! delivered-to-all watermark) and `SetPush` (a phone's push token, which
//! the transport answers and [`Relay::handle`] refuses, so the relay holds
//! no tokens) — and their responses. The
//! byte encoding reuses the *proven* wire codec: an envelope inside a
//! `Send` is `tacenta_wire::encode`, and the list of envelopes inside a
//! `Delivered` response is `tacenta_wire::encode_stream` (the proven
//! stream framing). The small integer/string headers around them are
//! tested here. This makes the relay transport-ready: a socket adapter
//! reads a frame, calls [`Relay::handle_bytes`], and writes the reply —
//! it needs no knowledge of the protocol itself.

use crate::{DeviceAddr, Enqueued, Held, Queue, Relay, SealedItem, StoredMessage};
use tacenta_wire::{Envelope, decode, encode};

/// A client's request to the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Route `envelope` to device `to`.
    Send { to: DeviceAddr, envelope: Envelope },
    /// Ask for the envelopes waiting for `device`.
    Poll { device: DeviceAddr },
    /// Acknowledge receipt for `device` up to `up_to`.
    Ack { device: DeviceAddr, up_to: u64 },
    /// Ask how many messages have been delivered to *all* of `devices` — the
    /// minimum cursor across them. The caller supplies the device list (its
    /// own user's devices); the relay refuses if any device is not the
    /// authenticated user's. This is the `User` machine's `delivered`
    /// (decision record 0026), computed on the live per-device cursors.
    Delivered { devices: Vec<DeviceAddr> },
    /// Wake this device through its platform's push service when mail
    /// waits and it is not connected, or no longer (`None`) (decision 0162,
    /// increment 16). The relay holds no tokens: the transport answers it.
    SetPush { push: Option<PushToken> },
    /// From now on, seal what is stored for this device to `key`, its
    /// records key (metadata protection, M1). The transport checks the key
    /// and seals; the relay keeps it.
    SetRecordsKey { key: [u8; 32] },
}

/// Which push service a token belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Platform {
    /// Apple Push Notification service.
    Apple,
    /// Firebase Cloud Messaging.
    Google,
}

/// A device's push token for its platform, as the platform gave it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PushToken {
    pub platform: Platform,
    pub token: String,
}

/// Shows the platform and the token's length, not the token: it addresses
/// one device and has no place in a log line.
impl std::fmt::Debug for PushToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushToken")
            .field("platform", &self.platform)
            .field("token_len", &self.token.len())
            .finish()
    }
}

/// The relay's response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// A `Send` was accepted.
    Ok,
    /// The pending messages for a polled device — each with its sender —
    /// and the cursor position they begin at. The client acknowledges by
    /// *absolute* position, so it acks `from + messages.len()` — this is
    /// what lets a client drain its queue correctly across repeated polls.
    Delivered {
        from: u64,
        messages: Vec<StoredMessage>,
    },
    /// Whether an `Ack` was accepted (the proven `Session::ack` rule).
    Acked { accepted: bool },
    /// The delivered-to-all count for a `Delivered` request: the minimum
    /// cursor across the queried devices (0 for an empty list).
    DeliveredCount { count: u64 },
    /// The request tried to read or acknowledge a device other than the
    /// authenticated one — or query a `Delivered` watermark across a device
    /// that is not the authenticated user's. The relay enforces this by
    /// address comparison alone; the identity proof happens in the transport
    /// handshake.
    Unauthorized,
    /// A `Send` named a recipient the deployment does not know, so no queue was
    /// created for it.
    ///
    /// **Distinct from `Unauthorized` deliberately.** `Unauthorized` is about
    /// the *sender* touching a queue that is not theirs. This is about the
    /// *recipient* not existing, which is not the sender's fault and needs a
    /// different response from a client.
    ///
    /// The relay itself never returns this and stays blind: it is produced by
    /// the transport, which has the registration view, before the relay sees
    /// the request at all.
    UnknownRecipient,
    /// A `Send` was refused: the recipient already holds `MAX_PENDING`
    /// unacknowledged messages, or as many unacknowledged bytes
    /// (`MAX_QUEUE_BYTES`) — backpressure. Distinct from `Ok` so a
    /// sender can retry later rather than assume delivery, and distinct from
    /// `UnknownRecipient` because the recipient exists and is simply behind.
    QueueFull,
    /// A `Send` was refused because the single message exceeds
    /// `MAX_ENVELOPE_BYTES`. **Permanent**, unlike `QueueFull`: the same
    /// message cannot be made to fit, so a client must surface an error rather
    /// than retry as backpressure.
    TooLarge,
    /// Whether a `SetPush` was taken. `false` for a device that may not be
    /// woken this way (not a phone, or no push service for its platform),
    /// or a token that is not one; nothing was stored then.
    PushSet { accepted: bool },
    /// The pending items for a polled device that has a records key, sealed
    /// to it, and the cursor they begin at (as `Delivered`).
    DeliveredSealed { from: u64, items: Vec<Vec<u8>> },
    /// Whether a `SetRecordsKey` was taken. `false` for a key that is not
    /// one; nothing changed then.
    RecordsKeySet { accepted: bool },
}

impl Relay {
    /// Dispatch a request made by the authenticated device `authorized`.
    ///
    /// `Send` may target any device (the recipient authenticates the
    /// sender cryptographically, via the session — the server does not).
    /// `Poll` and `Ack` may only touch the authenticated device's own
    /// queue; anything else is `Unauthorized`. This check is pure
    /// address comparison — no cryptography — so the relay stays blind.
    pub fn handle(&mut self, authorized: &DeviceAddr, request: Request) -> Response {
        match request {
            Request::Send { to, envelope } => match self.enqueue(&to, authorized, envelope) {
                Enqueued::Ok => Response::Ok,
                Enqueued::QueueFull => Response::QueueFull,
                Enqueued::TooLarge => Response::TooLarge,
            },
            Request::Poll { device } if device == *authorized => {
                let from = self.cursor(&device);
                // A page at a time: the client acknowledges it and polls
                // again for the rest.
                let held = crate::poll_page(self.pending(&device));
                if self.records_key(&device).is_some() {
                    // Only sealed items wait for a device with a key: the
                    // key is taken only with no plain message waiting, and
                    // none is stored after (`set_records_key`, `enqueue`).
                    Response::DeliveredSealed {
                        from,
                        items: held
                            .iter()
                            .filter_map(|h| match h {
                                Held::Sealed(s) => Some(s.item.clone()),
                                Held::Plain(_) => None,
                            })
                            .collect(),
                    }
                } else {
                    Response::Delivered {
                        from,
                        messages: held
                            .iter()
                            .filter_map(|h| match h {
                                Held::Plain(m) => Some(m.clone()),
                                Held::Sealed(_) => None,
                            })
                            .collect(),
                    }
                }
            }
            Request::Ack { device, up_to } if device == *authorized => Response::Acked {
                accepted: self.ack(&device, up_to),
            },
            Request::Delivered { devices } if devices.iter().all(|d| d.user == authorized.user) => {
                Response::DeliveredCount {
                    count: devices.iter().map(|d| self.cursor(d)).min().unwrap_or(0),
                }
            }
            Request::Poll { .. } | Request::Ack { .. } | Request::Delivered { .. } => {
                Response::Unauthorized
            }
            // The relay stays blind: tokens are the transport's.
            Request::SetPush { .. } => Response::PushSet { accepted: false },
            // The transport has checked the key and seals the backlog.
            Request::SetRecordsKey { key } => Response::RecordsKeySet {
                accepted: self.set_records_key(authorized, key),
            },
        }
    }

    /// Byte-level request handler: decode a request from the
    /// authenticated device, dispatch it, encode the response. `None` if
    /// the request bytes are malformed. This is the entry point a
    /// transport calls per frame, once the connection is authenticated.
    pub fn handle_bytes(&mut self, authorized: &DeviceAddr, request: &[u8]) -> Option<Vec<u8>> {
        let request = decode_request(request)?;
        Some(encode_response(&self.handle(authorized, request)))
    }

    /// Serialize the whole relay to bytes a caller can persist so the server
    /// survives a restart. Each queue's resident messages ride the *proven*
    /// stream framing; only the surrounding headers are new. Devices are
    /// emitted in a deterministic order so snapshots are diffable.
    ///
    /// **The format carries a version marker as of the compaction work.** A
    /// queue now has a `base` (messages compacted away) as well as a resident
    /// tail and an inner cursor, and all three must persist or a restored queue
    /// would report the wrong absolute cursor and desync every client ack. The
    /// marker lets [`Relay::restore`] still read a pre-compaction snapshot — the
    /// one already on a running server — rather than treating it as corrupt and
    /// refusing to boot.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut devices: Vec<&DeviceAddr> = self.queues.keys().collect();
        devices.sort_by(|a, b| a.user.cmp(&b.user).then(a.device.cmp(&b.device)));

        let mut out = vec![SNAPSHOT_MARKER, SNAPSHOT_VERSION_3];
        put_u32(
            &mut out,
            u32::try_from(devices.len()).expect("device count fits u32"),
        );
        for device in devices {
            let queue = &self.queues[device];
            put_addr(&mut out, device);
            out.extend_from_slice(&queue.base().to_be_bytes());
            out.extend_from_slice(&(queue.inner_cursor() as u64).to_be_bytes());
            let mut log_bytes = Vec::new();
            put_held(&mut log_bytes, queue.resident());
            put_bytes(&mut out, &log_bytes);
        }
        // Then the records keys, in the same order.
        let mut keyed: Vec<(&DeviceAddr, &[u8; 32])> = self.records_keys.iter().collect();
        keyed.sort_by(|a, b| a.0.user.cmp(&b.0.user).then(a.0.device.cmp(&b.0.device)));
        put_u32(
            &mut out,
            u32::try_from(keyed.len()).expect("device count fits u32"),
        );
        for (device, key) in keyed {
            put_addr(&mut out, device);
            out.extend_from_slice(key);
        }
        out
    }

    /// Reconstruct a relay from a [`Relay::snapshot`]. `None` if the bytes are
    /// malformed. Each queue is rebuilt through the proven `append`/`ack`, so
    /// the reconstructed state satisfies the same invariant nothing bypasses.
    ///
    /// Reads both the current versioned format and the pre-compaction one (no
    /// marker, absolute cursor and the whole log). A legacy snapshot restores
    /// with `base = 0`: faithful, and the delivered prefix is reclaimed on the
    /// first ack after restart rather than at load.
    pub fn restore(bytes: &[u8]) -> Option<Relay> {
        match bytes.split_first() {
            Some((&SNAPSHOT_MARKER, rest)) => {
                let (&version, rest) = rest.split_first()?;
                match version {
                    SNAPSHOT_VERSION_2 => Self::restore_v2(rest, false),
                    SNAPSHOT_VERSION_3 => Self::restore_v2(rest, true),
                    _ => None,
                }
            }
            // No marker: the pre-compaction format, starting with the device
            // count (whose high byte is zero and so never collides with the
            // marker).
            _ => Self::restore_legacy(bytes),
        }
    }

    /// Versioned restore: per queue `[addr][u64 base][u64 inner_cursor][lp
    /// resident]`; version 3 holds sealed items among the resident messages
    /// and is followed by the records keys.
    fn restore_v2(bytes: &[u8], v3: bool) -> Option<Relay> {
        let (count, mut rest) = take_u32(bytes)?;
        let mut relay = Relay::new();
        for _ in 0..count {
            let (device, r) = take_addr(rest)?;
            let (base_bytes, r) = r.split_at_checked(8)?;
            let base = u64::from_be_bytes(base_bytes.try_into().ok()?);
            let (cursor_bytes, r) = r.split_at_checked(8)?;
            let inner_cursor = u64::from_be_bytes(cursor_bytes.try_into().ok()?) as usize;
            let (log_bytes, r) = take_bytes(r)?;
            let (resident, log_rest) = if v3 {
                take_held(log_bytes)?
            } else {
                let (m, rest) = take_messages(log_bytes)?;
                (m.into_iter().map(Held::Plain).collect(), rest)
            };
            if !log_rest.is_empty() {
                return None;
            }
            rest = r;
            relay
                .queues
                .insert(device, Queue::from_parts(base, resident, inner_cursor)?);
        }
        if v3 {
            let (count, mut r) = take_u32(rest)?;
            for _ in 0..count {
                let (device, r2) = take_addr(r)?;
                let (key, r3) = r2.split_first_chunk::<32>()?;
                relay.records_keys.insert(device, *key);
                r = r3;
            }
            rest = r;
        }
        relay.rebuild_user_bytes();
        rest.is_empty().then_some(relay)
    }

    /// Legacy restore: per queue `[addr][u64 absolute_cursor][lp whole_log]`,
    /// `base = 0`. Replays the whole log and acks up to the cursor.
    fn restore_legacy(bytes: &[u8]) -> Option<Relay> {
        let (count, mut rest) = take_u32(bytes)?;
        let mut relay = Relay::new();
        for _ in 0..count {
            let (device, r) = take_addr(rest)?;
            let (cursor_bytes, r) = r.split_at_checked(8)?;
            let cursor = u64::from_be_bytes(cursor_bytes.try_into().ok()?) as usize;
            let (log_bytes, r) = take_bytes(r)?;
            let (log, log_rest) = take_messages(log_bytes)?;
            if !log_rest.is_empty() {
                return None;
            }
            rest = r;
            relay.queues.insert(
                device,
                Queue::from_parts(0, log.into_iter().map(Held::Plain).collect(), cursor)?,
            );
        }
        relay.rebuild_user_bytes();
        rest.is_empty().then_some(relay)
    }
}

/// Snapshot format marker: a byte that a pre-compaction snapshot (which begins
/// with the high byte of a `u32` device count, always zero for real counts)
/// can never start with, so the two formats are distinguishable.
const SNAPSHOT_MARKER: u8 = 0x5a;

/// The snapshot format version that follows [`SNAPSHOT_MARKER`]: per-queue
/// base, inner cursor, and resident tail.
const SNAPSHOT_VERSION_2: u8 = 0x02;

/// Version 3 (metadata protection, M1): resident entries are tagged plain
/// (0) or sealed (1), and the records keys follow the queues. An older
/// server refuses it rather than misreading it.
const SNAPSHOT_VERSION_3: u8 = 0x03;

/// Big-endian u32 length/value prefix helpers, matching the wire style.
fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn take_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (head, rest) = bytes.split_at_checked(4)?;
    Some((u32::from_be_bytes(head.try_into().ok()?), rest))
}

/// Length-prefixed byte block: `[u32 len][bytes]`.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, u32::try_from(bytes.len()).expect("block fits u32"));
    out.extend_from_slice(bytes);
}

fn take_bytes(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = take_u32(bytes)?;
    rest.split_at_checked(len as usize)
}

fn put_addr(out: &mut Vec<u8>, addr: &DeviceAddr) {
    put_bytes(out, addr.user.as_bytes());
    put_u32(out, addr.device);
}

fn take_addr(bytes: &[u8]) -> Option<(DeviceAddr, &[u8])> {
    let (user_bytes, rest) = take_bytes(bytes)?;
    let user = String::from_utf8(user_bytes.to_vec()).ok()?;
    let (device, rest) = take_u32(rest)?;
    Some((DeviceAddr { user, device }, rest))
}

/// Encode a list of attributed messages: `[u32 count]` then, per message,
/// the sender address and the length-prefixed *proven* envelope encoding.
fn put_messages(out: &mut Vec<u8>, messages: &[StoredMessage]) {
    put_u32(
        out,
        u32::try_from(messages.len()).expect("message count fits u32"),
    );
    for m in messages {
        put_addr(out, &m.from);
        put_bytes(out, &encode(&m.envelope).expect("envelope encodes"));
    }
}

/// Encode held entries: `[u32 count]`, then per entry `0 | addr | lp
/// envelope` or `1 | lp item`. A sealed item's tag is never written.
fn put_held(out: &mut Vec<u8>, held: &[Held]) {
    put_u32(
        out,
        u32::try_from(held.len()).expect("message count fits u32"),
    );
    for h in held {
        match h {
            Held::Plain(m) => {
                out.push(0);
                put_addr(out, &m.from);
                put_bytes(out, &encode(&m.envelope).expect("envelope encodes"));
            }
            Held::Sealed(s) => {
                out.push(1);
                put_bytes(out, &s.item);
            }
        }
    }
}

fn take_held(bytes: &[u8]) -> Option<(Vec<Held>, &[u8])> {
    let (count, mut rest) = take_u32(bytes)?;
    let mut held = Vec::new();
    for _ in 0..count {
        let (&kind, r) = rest.split_first()?;
        rest = match kind {
            0 => {
                let (from, r) = take_addr(r)?;
                let (env_bytes, r) = take_bytes(r)?;
                held.push(Held::Plain(StoredMessage {
                    from,
                    envelope: decode(env_bytes)?,
                }));
                r
            }
            1 => {
                let (item, r) = take_bytes(r)?;
                held.push(Held::Sealed(SealedItem {
                    item: item.to_vec(),
                    tag: None,
                }));
                r
            }
            _ => return None,
        };
    }
    Some((held, rest))
}

fn take_messages(bytes: &[u8]) -> Option<(Vec<StoredMessage>, &[u8])> {
    let (count, mut rest) = take_u32(bytes)?;
    // Never sized from the wire: a hostile count would ask for the world.
    let mut messages = Vec::new();
    for _ in 0..count {
        let (from, r) = take_addr(rest)?;
        let (env_bytes, r) = take_bytes(r)?;
        messages.push(StoredMessage {
            from,
            envelope: decode(env_bytes)?,
        });
        rest = r;
    }
    Some((messages, rest))
}

/// Encode a request. Tags: 1 = Send, 2 = Poll, 3 = Ack, 4 = Delivered.
pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    match request {
        Request::Send { to, envelope } => {
            out.push(1);
            put_addr(&mut out, to);
            // Envelope payloads can be large; length-prefix the proven
            // encoding so the frame stays self-delimiting.
            put_bytes(&mut out, &encode(envelope).expect("envelope encodes"));
        }
        Request::Poll { device } => {
            out.push(2);
            put_addr(&mut out, device);
        }
        Request::Ack { device, up_to } => {
            out.push(3);
            put_addr(&mut out, device);
            out.extend_from_slice(&up_to.to_be_bytes());
        }
        Request::Delivered { devices } => {
            out.push(4);
            put_u32(
                &mut out,
                u32::try_from(devices.len()).expect("device count fits u32"),
            );
            for device in devices {
                put_addr(&mut out, device);
            }
        }
        Request::SetPush { push } => {
            out.push(5);
            match push {
                None => out.push(0),
                Some(PushToken { platform, token }) => {
                    out.push(match platform {
                        Platform::Apple => 1,
                        Platform::Google => 2,
                    });
                    put_bytes(&mut out, token.as_bytes());
                }
            }
        }
        Request::SetRecordsKey { key } => {
            out.push(6);
            out.extend_from_slice(key);
        }
    }
    out
}

/// Decode a request; `None` on any malformation.
pub fn decode_request(bytes: &[u8]) -> Option<Request> {
    let (tag, rest) = bytes.split_first()?;
    match tag {
        1 => {
            let (to, rest) = take_addr(rest)?;
            let (env_bytes, rest) = take_bytes(rest)?;
            if !rest.is_empty() {
                return None;
            }
            Some(Request::Send {
                to,
                envelope: decode(env_bytes)?,
            })
        }
        2 => {
            let (device, rest) = take_addr(rest)?;
            rest.is_empty().then_some(Request::Poll { device })
        }
        3 => {
            let (device, rest) = take_addr(rest)?;
            let (head, rest) = rest.split_at_checked(8)?;
            if !rest.is_empty() {
                return None;
            }
            Some(Request::Ack {
                device,
                up_to: u64::from_be_bytes(head.try_into().ok()?),
            })
        }
        4 => {
            let (count, mut rest) = take_u32(rest)?;
            let mut devices = Vec::new();
            for _ in 0..count {
                let (device, r) = take_addr(rest)?;
                devices.push(device);
                rest = r;
            }
            rest.is_empty().then_some(Request::Delivered { devices })
        }
        5 => match rest {
            [0] => Some(Request::SetPush { push: None }),
            [p @ (1 | 2), rest @ ..] => {
                let (token, rest) = take_bytes(rest)?;
                if !rest.is_empty() {
                    return None;
                }
                Some(Request::SetPush {
                    push: Some(PushToken {
                        platform: if *p == 1 {
                            Platform::Apple
                        } else {
                            Platform::Google
                        },
                        token: String::from_utf8(token.to_vec()).ok()?,
                    }),
                })
            }
            _ => None,
        },
        6 => {
            let key: [u8; 32] = rest.try_into().ok()?;
            Some(Request::SetRecordsKey { key })
        }
        _ => None,
    }
}

/// Encode a response. Tags: 1 = Ok, 2 = Delivered, 3 = Acked,
/// 4 = Unauthorized, 5 = DeliveredCount, 6 = UnknownRecipient,
/// 7 = QueueFull, 8 = TooLarge, 9 = PushSet, 10 = DeliveredSealed,
/// 11 = RecordsKeySet.
pub fn encode_response(response: &Response) -> Vec<u8> {
    let mut out = Vec::new();
    match response {
        Response::Ok => out.push(1),
        Response::Delivered { from, messages } => {
            out.push(2);
            out.extend_from_slice(&from.to_be_bytes());
            put_messages(&mut out, messages);
        }
        Response::Acked { accepted } => {
            out.push(3);
            out.push(u8::from(*accepted));
        }
        Response::Unauthorized => out.push(4),
        Response::DeliveredCount { count } => {
            out.push(5);
            out.extend_from_slice(&count.to_be_bytes());
        }
        Response::UnknownRecipient => out.push(6),
        Response::QueueFull => out.push(7),
        Response::TooLarge => out.push(8),
        Response::PushSet { accepted } => {
            out.push(9);
            out.push(u8::from(*accepted));
        }
        Response::DeliveredSealed { from, items } => {
            out.push(10);
            out.extend_from_slice(&from.to_be_bytes());
            put_u32(
                &mut out,
                u32::try_from(items.len()).expect("item count fits u32"),
            );
            for item in items {
                put_bytes(&mut out, item);
            }
        }
        Response::RecordsKeySet { accepted } => {
            out.push(11);
            out.push(u8::from(*accepted));
        }
    }
    out
}

/// Decode a response; `None` on any malformation.
pub fn decode_response(bytes: &[u8]) -> Option<Response> {
    let (tag, rest) = bytes.split_first()?;
    match tag {
        1 => rest.is_empty().then_some(Response::Ok),
        2 => {
            let (from_bytes, rest) = rest.split_at_checked(8)?;
            let (messages, rest) = take_messages(rest)?;
            rest.is_empty().then_some(Response::Delivered {
                from: u64::from_be_bytes(from_bytes.try_into().ok()?),
                messages,
            })
        }
        3 => match rest {
            [0] => Some(Response::Acked { accepted: false }),
            [1] => Some(Response::Acked { accepted: true }),
            _ => None,
        },
        4 => rest.is_empty().then_some(Response::Unauthorized),
        6 => rest.is_empty().then_some(Response::UnknownRecipient),
        7 => rest.is_empty().then_some(Response::QueueFull),
        8 => rest.is_empty().then_some(Response::TooLarge),
        9 => match rest {
            [0] => Some(Response::PushSet { accepted: false }),
            [1] => Some(Response::PushSet { accepted: true }),
            _ => None,
        },
        10 => {
            let (from_bytes, rest) = rest.split_at_checked(8)?;
            let (count, mut rest) = take_u32(rest)?;
            let mut items = Vec::new();
            for _ in 0..count {
                let (item, r) = take_bytes(rest)?;
                items.push(item.to_vec());
                rest = r;
            }
            rest.is_empty().then(|| Response::DeliveredSealed {
                from: u64::from_be_bytes(from_bytes.try_into().unwrap()),
                items,
            })
        }
        11 => match rest {
            [0] => Some(Response::RecordsKeySet { accepted: false }),
            [1] => Some(Response::RecordsKeySet { accepted: true }),
            _ => None,
        },
        5 => {
            let (count_bytes, rest) = rest.split_at_checked(8)?;
            rest.is_empty().then(|| Response::DeliveredCount {
                count: u64::from_be_bytes(count_bytes.try_into().unwrap()),
            })
        }
        _ => None,
    }
}

/// Encode an authentication response: the device claiming identity and
/// its signature over the server's challenge. Sent by the client during
/// the transport handshake; the server hands the parts to its
/// authenticator (which owns the crypto). `[addr][u32 sig len][sig]`.
pub fn encode_auth(device: &DeviceAddr, signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_addr(&mut out, device);
    put_bytes(&mut out, signature);
    out
}

/// Decode an authentication response into `(device, signature)`.
pub fn decode_auth(bytes: &[u8]) -> Option<(DeviceAddr, Vec<u8>)> {
    let (device, rest) = take_addr(bytes)?;
    let (sig, rest) = take_bytes(rest)?;
    rest.is_empty().then(|| (device, sig.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacenta_wire::Kind;

    fn env(byte: u8) -> Envelope {
        Envelope {
            kind: Kind::Dm,
            payload: vec![byte, byte, byte],
        }
    }

    fn addr() -> DeviceAddr {
        DeviceAddr::new("+alice", 7)
    }

    fn msg(from: &DeviceAddr, byte: u8) -> StoredMessage {
        StoredMessage {
            from: from.clone(),
            envelope: env(byte),
        }
    }

    #[test]
    fn requests_round_trip() {
        for r in [
            Request::Send {
                to: addr(),
                envelope: env(0x11),
            },
            Request::Poll { device: addr() },
            Request::Ack {
                device: addr(),
                up_to: 42,
            },
            Request::Delivered {
                devices: vec![DeviceAddr::new("+alice", 1), DeviceAddr::new("+alice", 2)],
            },
            Request::Delivered { devices: vec![] },
            Request::SetPush { push: None },
            Request::SetPush {
                push: Some(PushToken {
                    platform: Platform::Apple,
                    token: "ab01".into(),
                }),
            },
            Request::SetPush {
                push: Some(PushToken {
                    platform: Platform::Google,
                    token: "f:x-1".into(),
                }),
            },
        ] {
            assert_eq!(decode_request(&encode_request(&r)), Some(r));
        }
        // Another platform, a trailing byte, or a token that is not UTF-8.
        for bad in [
            vec![5, 3, 0, 0, 0, 0],
            vec![5, 0, 0],
            vec![5, 1, 0, 0, 0, 1, 0xff],
        ] {
            assert_eq!(decode_request(&bad), None, "{bad:?}");
        }
    }

    /// The relay never stores a token: a `SetPush` that reaches it is refused.
    #[test]
    fn the_relay_takes_no_push_token() {
        let mut relay = Relay::new();
        let push = Some(PushToken {
            platform: Platform::Apple,
            token: "ab01".into(),
        });
        assert_eq!(
            relay.handle(&addr(), Request::SetPush { push }),
            Response::PushSet { accepted: false }
        );
        assert!(
            !format!(
                "{:?}",
                PushToken {
                    platform: Platform::Apple,
                    token: "secret".into()
                }
            )
            .contains("secret")
        );
    }

    #[test]
    fn responses_round_trip() {
        for r in [
            Response::Ok,
            Response::Delivered {
                from: 0,
                messages: vec![msg(&addr(), 1), msg(&addr(), 2)],
            },
            Response::Delivered {
                from: 0,
                messages: vec![],
            },
            Response::Acked { accepted: true },
            Response::Acked { accepted: false },
            Response::DeliveredCount { count: 0 },
            Response::DeliveredCount { count: 7 },
            Response::Unauthorized,
            Response::UnknownRecipient,
            Response::QueueFull,
            Response::TooLarge,
            Response::PushSet { accepted: true },
            Response::PushSet { accepted: false },
        ] {
            assert_eq!(decode_response(&encode_response(&r)), Some(r));
        }
    }

    #[test]
    fn delivered_is_the_minimum_cursor_across_a_users_devices() {
        let mut relay = Relay::new();
        let alice = DeviceAddr::new("+alice", 1);
        let d1 = DeviceAddr::new("+bob", 1);
        let d2 = DeviceAddr::new("+bob", 2);
        // Fan three messages to each device; d1 acks 3, d2 acks 1.
        for d in [&d1, &d2] {
            for b in 0..3u8 {
                relay.enqueue(d, &alice, env(b));
            }
        }
        assert!(relay.ack(&d1, 3));
        assert!(relay.ack(&d2, 1));

        // Delivered to *all* of Bob's devices = min(3, 1) = 1.
        assert_eq!(
            relay.handle(
                &d1,
                Request::Delivered {
                    devices: vec![d1.clone(), d2.clone()],
                }
            ),
            Response::DeliveredCount { count: 1 }
        );
        // A single device's own watermark is just its cursor.
        assert_eq!(
            relay.handle(
                &d1,
                Request::Delivered {
                    devices: vec![d1.clone()]
                }
            ),
            Response::DeliveredCount { count: 3 }
        );
        // Empty list is zero.
        assert_eq!(
            relay.handle(&d1, Request::Delivered { devices: vec![] }),
            Response::DeliveredCount { count: 0 }
        );
        // Querying across another user's device is refused.
        assert_eq!(
            relay.handle(
                &d1,
                Request::Delivered {
                    devices: vec![d1.clone(), DeviceAddr::new("+carol", 1)],
                }
            ),
            Response::Unauthorized
        );
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert_eq!(decode_request(&[]), None);
        assert_eq!(decode_request(&[9]), None); // unknown tag
        assert_eq!(decode_request(&[2, 0, 0, 0, 255]), None); // truncated addr
    }

    #[test]
    fn a_client_drives_the_relay_over_bytes() {
        let mut relay = Relay::new();
        let bob = DeviceAddr::new("+bob", 1);

        // Send two, over the byte protocol.
        for e in [env(0xa1), env(0xa2)] {
            let resp = relay
                .handle_bytes(
                    &bob,
                    &encode_request(&Request::Send {
                        to: bob.clone(),
                        envelope: e,
                    }),
                )
                .unwrap();
            assert_eq!(decode_response(&resp), Some(Response::Ok));
        }

        // Poll returns both.
        let resp = relay
            .handle_bytes(
                &bob,
                &encode_request(&Request::Poll {
                    device: bob.clone(),
                }),
            )
            .unwrap();
        // The poll carries each message stamped with its sender (bob, here
        // sending to himself over the authenticated connection).
        assert_eq!(
            decode_response(&resp),
            Some(Response::Delivered {
                from: 0,
                messages: vec![msg(&bob, 0xa1), msg(&bob, 0xa2)],
            })
        );

        // Ack both; the cursor advances and the queue drains.
        let resp = relay
            .handle_bytes(
                &bob,
                &encode_request(&Request::Ack {
                    device: bob.clone(),
                    up_to: 2,
                }),
            )
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Acked { accepted: true })
        );

        let resp = relay
            .handle_bytes(
                &bob,
                &encode_request(&Request::Poll {
                    device: bob.clone(),
                }),
            )
            .unwrap();
        assert_eq!(
            decode_response(&resp),
            Some(Response::Delivered {
                from: 2,
                messages: vec![]
            })
        );
    }

    #[test]
    fn auth_frame_round_trips() {
        let sig = vec![0xde, 0xad, 0xbe, 0xef];
        assert_eq!(
            decode_auth(&encode_auth(&addr(), &sig)),
            Some((addr(), sig))
        );
        assert_eq!(decode_auth(&[]), None);
    }

    #[test]
    fn responses_include_unauthorized() {
        assert_eq!(
            decode_response(&encode_response(&Response::Unauthorized)),
            Some(Response::Unauthorized)
        );
    }

    #[test]
    fn cannot_read_another_devices_queue() {
        let mut relay = Relay::new();
        let alice = DeviceAddr::new("+alice", 1);
        let bob = DeviceAddr::new("+bob", 1);
        relay.enqueue(&bob, &alice, env(0xff));

        // Authenticated as alice, touching bob's queue is refused.
        assert_eq!(
            relay.handle(
                &alice,
                Request::Poll {
                    device: bob.clone()
                }
            ),
            Response::Unauthorized
        );
        assert_eq!(
            relay.handle(
                &alice,
                Request::Ack {
                    device: bob.clone(),
                    up_to: 1
                }
            ),
            Response::Unauthorized
        );
        assert_eq!(relay.cursor(&bob), 0);
        // But alice may send to bob.
        assert_eq!(
            relay.handle(
                &alice,
                Request::Send {
                    to: bob,
                    envelope: env(0x01)
                }
            ),
            Response::Ok
        );
    }

    #[test]
    fn survives_a_restart() {
        let alice = DeviceAddr::new("+alice", 1);
        let bob = DeviceAddr::new("+bob", 1);

        let mut relay = Relay::new();
        relay.enqueue(&bob, &alice, env(0xb1));
        relay.enqueue(&bob, &alice, env(0xb2));
        relay.enqueue(&bob, &alice, env(0xb3));
        assert!(relay.ack(&bob, 1)); // bob has consumed one
        relay.enqueue(&alice, &bob, env(0xa1));

        // Persist, drop, and reload — as a server restart would.
        let snapshot = relay.snapshot();
        drop(relay);
        let mut relay = Relay::restore(&snapshot).expect("snapshot restores");

        // Cursors, pending, and senders survived exactly.
        assert_eq!(relay.cursor(&bob), 1);
        assert_eq!(relay.pending(&bob), &[msg(&alice, 0xb2), msg(&alice, 0xb3)]);
        assert_eq!(relay.cursor(&alice), 0);
        assert_eq!(relay.pending(&alice), &[msg(&bob, 0xa1)]);

        // The restored relay is live: it keeps operating correctly.
        assert!(relay.ack(&bob, 3));
        assert!(relay.pending(&bob).is_empty());
        relay.enqueue(&bob, &alice, env(0xb4));
        assert_eq!(relay.pending(&bob), &[msg(&alice, 0xb4)]);

        // A snapshot of the empty relay round-trips, and junk is rejected.
        assert_eq!(
            Relay::restore(&Relay::new().snapshot())
                .unwrap()
                .cursor(&bob),
            0
        );
        assert!(Relay::restore(&[0xff]).is_none());
    }

    /// A snapshot written by the pre-compaction server — no marker, absolute
    /// cursor, whole log — still restores. This is the guarantee that deploying
    /// the compaction change does not brick a running server whose
    /// `relay.snapshot` is in the old format: `load` treats a corrupt snapshot
    /// as fatal, so a format break here would stop the server booting.
    #[test]
    fn a_pre_compaction_snapshot_still_restores() {
        let bob = DeviceAddr::new("+bob", 1);
        let alice = DeviceAddr::new("+alice", 1);

        // Hand-build the legacy format: [u32 count], then per queue
        // [addr][u64 absolute_cursor][lp whole_log]. No marker byte.
        let mut legacy = Vec::new();
        put_u32(&mut legacy, 1);
        put_addr(&mut legacy, &bob);
        legacy.extend_from_slice(&1u64.to_be_bytes()); // acked one
        let mut log_bytes = Vec::new();
        put_messages(
            &mut log_bytes,
            &[msg(&alice, 0xb1), msg(&alice, 0xb2), msg(&alice, 0xb3)],
        );
        put_bytes(&mut legacy, &log_bytes);

        // The first byte is the high byte of the device count (0x00), never the
        // marker, so restore routes to the legacy path.
        assert_ne!(legacy[0], SNAPSHOT_MARKER);
        let mut relay = Relay::restore(&legacy).expect("legacy snapshot restores");

        assert_eq!(relay.cursor(&bob), 1, "absolute cursor preserved");
        assert_eq!(
            relay.pending(&bob),
            &[msg(&alice, 0xb2), msg(&alice, 0xb3)],
            "the undelivered tail is intact"
        );
        // And it is live: the next ack compacts, freeing the delivered prefix a
        // legacy snapshot could not have dropped.
        assert!(relay.ack(&bob, 3));
        assert!(relay.pending(&bob).is_empty());
    }

    /// A snapshot written before sealed items (version 2, v1.15.1 and
    /// earlier) still restores, and an unknown version does not.
    #[test]
    fn a_version_2_snapshot_still_restores() {
        let bob = DeviceAddr::new("+bob", 1);
        let alice = DeviceAddr::new("+alice", 1);
        // [marker][2][u32 count], then per queue [addr][u64 base]
        // [u64 cursor past base][lp messages]. No records keys.
        let mut v2 = vec![SNAPSHOT_MARKER, 2];
        put_u32(&mut v2, 1);
        put_addr(&mut v2, &bob);
        v2.extend_from_slice(&5u64.to_be_bytes());
        v2.extend_from_slice(&0u64.to_be_bytes());
        let mut log = Vec::new();
        put_messages(&mut log, &[msg(&alice, 0xb1), msg(&alice, 0xb2)]);
        put_bytes(&mut v2, &log);

        let mut relay = Relay::restore(&v2).expect("a version 2 snapshot restores");
        assert_eq!(relay.cursor(&bob), 5);
        assert_eq!(relay.pending(&bob), &[msg(&alice, 0xb1), msg(&alice, 0xb2)]);
        assert_eq!(relay.records_key(&bob), None);
        assert!(relay.ack(&bob, 7));
        assert!(relay.pending(&bob).is_empty());

        assert!(Relay::restore(&v2[..v2.len() - 1]).is_none());
        for unknown in [0, 1, 4, 0xff] {
            v2[1] = unknown;
            assert!(Relay::restore(&v2).is_none(), "version {unknown}");
        }
    }

    /// Metadata protection, M1: a device with a records key gets sealed
    /// items only; its plain backlog is sealed when it registers; a resend
    /// is recognised by its tag while the server runs and never after; the
    /// snapshot keeps items and keys, never tags.
    #[test]
    fn a_device_with_a_records_key_holds_only_sealed_items() {
        let alice = DeviceAddr::new("acme/alice", 1);
        let bob = DeviceAddr::new("acme/bob", 1);
        let mut relay = Relay::new();
        relay.enqueue(&bob, &alice, env(0x01));
        // Registration: refused while a plain message waits; taken once
        // the backlog is sealed.
        assert_eq!(
            relay.handle(&bob, Request::SetRecordsKey { key: [7; 32] }),
            Response::RecordsKeySet { accepted: false }
        );
        assert_eq!(relay.records_key(&bob), None);
        assert!(relay.reseal(&bob, |m| Some(vec![0xee, m.envelope.payload[0]])));
        assert_eq!(
            relay.handle(&bob, Request::SetRecordsKey { key: [7; 32] }),
            Response::RecordsKeySet { accepted: true }
        );
        assert_eq!(relay.records_key(&bob), Some(&[7; 32]));
        // A plain message for a keyed device is refused, never stored.
        assert_eq!(relay.enqueue(&bob, &alice, env(0x09)), Enqueued::TooLarge);
        assert_eq!(relay.pending(&bob).len(), 1);
        assert!(matches!(&relay.pending(&bob)[0], Held::Sealed(s) if s.item == vec![0xee, 0x01]));
        // New items, and a resend by tag.
        assert_eq!(
            relay.enqueue_sealed(&bob, vec![0xaa], Some([1; 32])),
            Enqueued::Ok
        );
        assert_eq!(
            relay.enqueue_sealed(&bob, vec![0xab], Some([1; 32])),
            Enqueued::Ok
        );
        assert_eq!(relay.pending(&bob).len(), 2, "the resend is not stored");
        assert_eq!(relay.enqueue_sealed(&bob, vec![0xac], None), Enqueued::Ok);
        assert_eq!(relay.enqueue_sealed(&bob, vec![0xac], None), Enqueued::Ok);
        assert_eq!(relay.pending(&bob).len(), 4, "no tag, no resend match");
        // A poll gets the items, sealed.
        let Response::DeliveredSealed { from, items } = relay.handle(
            &bob,
            Request::Poll {
                device: bob.clone(),
            },
        ) else {
            panic!("expected sealed items");
        };
        assert_eq!(from, 0);
        assert_eq!(
            items,
            vec![vec![0xee, 0x01], vec![0xaa], vec![0xac], vec![0xac]]
        );
        // The snapshot keeps items and the key, not tags: after a restore
        // the tagged item no longer matches its resend.
        let bytes = relay.snapshot();
        assert!(
            !bytes.windows(32).any(|w| w == [1u8; 32]),
            "no tag in the snapshot"
        );
        let mut back = Relay::restore(&bytes).unwrap();
        assert_eq!(back.records_key(&bob), Some(&[7; 32]));
        assert_eq!(back.pending(&bob).len(), 4);
        assert_eq!(
            back.enqueue_sealed(&bob, vec![0xab], Some([1; 32])),
            Enqueued::Ok
        );
        assert_eq!(back.pending(&bob).len(), 5);
        // A device without a key is untouched.
        back.enqueue(&alice, &bob, env(0x02));
        assert!(matches!(
            back.handle(&alice, Request::Poll { device: alice.clone() }),
            Response::Delivered { messages, .. } if messages == vec![msg(&bob, 0x02)]
        ));
    }

    #[test]
    fn records_messages_round_trip_and_refuse_malformed_bytes() {
        let set = Request::SetRecordsKey { key: [3; 32] };
        assert_eq!(decode_request(&encode_request(&set)), Some(set));
        let mut short = encode_request(&Request::SetRecordsKey { key: [3; 32] });
        short.pop();
        assert_eq!(decode_request(&short), None);
        for r in [
            Response::DeliveredSealed {
                from: 9,
                items: vec![vec![1, 2], vec![]],
            },
            Response::RecordsKeySet { accepted: true },
            Response::RecordsKeySet { accepted: false },
        ] {
            let bytes = encode_response(&r);
            assert_eq!(decode_response(&bytes), Some(r));
            for n in 0..bytes.len() {
                let _ = decode_response(&bytes[..n]);
            }
        }
    }

    #[test]
    fn a_reseal_that_fails_changes_nothing() {
        let alice = DeviceAddr::new("acme/alice", 1);
        let bob = DeviceAddr::new("acme/bob", 1);
        let mut relay = Relay::new();
        relay.enqueue(&bob, &alice, env(0x01));
        relay.enqueue(&bob, &alice, env(0x02));
        let mut n = 0;
        assert!(!relay.reseal(&bob, |_| {
            n += 1;
            (n == 1).then(|| vec![1])
        }));
        assert_eq!(relay.pending(&bob), &[msg(&alice, 0x01), msg(&alice, 0x02)]);
    }

    /// Code read 1, MA-2: a long queue is handed over in pages that a
    /// client can read (each response well under the 16 MiB frame), plain
    /// or sealed, and acknowledging a page brings the next.
    #[test]
    fn a_long_queue_is_polled_in_pages() {
        let alice = DeviceAddr::new("acme/alice", 1);
        for sealed in [false, true] {
            let bob = DeviceAddr::new("acme/bob", 1);
            let mut relay = Relay::new();
            if sealed {
                assert!(relay.set_records_key(&bob, [7; 32]));
            }
            let count = if sealed { 20_000 } else { 12 };
            for i in 0..count {
                let r = if sealed {
                    relay.enqueue_sealed(&bob, vec![i as u8; 600], None)
                } else {
                    let big = Envelope {
                        kind: Kind::Dm,
                        payload: vec![i as u8; crate::MAX_ENVELOPE_BYTES - 64],
                    };
                    relay.enqueue(&bob, &alice, big)
                };
                assert_eq!(r, Enqueued::Ok);
            }
            let mut taken = 0u64;
            let mut pages = 0;
            while taken < count as u64 {
                let response = relay.handle(
                    &bob,
                    Request::Poll {
                        device: bob.clone(),
                    },
                );
                let size = encode_response(&response).len();
                assert!(size < 12 << 20, "a page of {size} bytes");
                let n = match response {
                    Response::Delivered { from, messages } => {
                        assert_eq!(from, taken);
                        messages.len()
                    }
                    Response::DeliveredSealed { from, items } => {
                        assert_eq!(from, taken);
                        items.len()
                    }
                    other => panic!("{other:?}"),
                };
                assert!(n > 0);
                taken += n as u64;
                pages += 1;
                assert_eq!(
                    relay.handle(
                        &bob,
                        Request::Ack {
                            device: bob.clone(),
                            up_to: taken
                        }
                    ),
                    Response::Acked { accepted: true }
                );
            }
            assert!(pages > 1, "sealed={sealed}: more than one page");
            assert!(relay.pending(&bob).is_empty());
        }
    }

    /// Code read 1, MA-2: a reseal that would pass the node's ceiling is
    /// refused and changes nothing; the key is then not taken.
    #[test]
    fn a_reseal_past_the_node_ceiling_is_refused() {
        let alice = DeviceAddr::new("acme/alice", 1);
        let bob = DeviceAddr::new("acme/bob", 1);
        let mut relay = Relay::new().with_max_total_bytes(crate::MAX_USER_BYTES as u64);
        for i in 0..130u8 {
            relay.enqueue(&bob, &alice, env(i));
        }
        let before: Vec<Held> = relay.pending(&bob).to_vec();
        assert!(!relay.reseal(&bob, |_| Some(vec![0; crate::MAX_SEALED_BYTES])));
        assert_eq!(relay.pending(&bob), &before[..]);
        assert_eq!(
            relay.handle(&bob, Request::SetRecordsKey { key: [7; 32] }),
            Response::RecordsKeySet { accepted: false }
        );
        // Within the ceiling it is taken, even past the device's own budget.
        assert!(relay.reseal(&bob, |_| Some(vec![0; 600_000])));
        assert!(relay.set_records_key(&bob, [7; 32]));
    }
}
