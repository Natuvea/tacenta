# 0171: The server keeps no sender for a waiting message

Status: accepted, 2026-12-17. Built.

## The gap

While a message waits, the relay holds who sent it and to whom. So do the
journal, until the next snapshot covers it, and the encrypted backups, for
14 days. Anyone who gets the server's records (a breach, a copied disk, a
demand on the operator) learns who wrote to whom, for every message that
waited in that time. A first message also carries the sender's identity
key in its envelope, so even an address taken out would not be enough.

The stored records come first, with one claim allowed: **Tacenta's records don't
show who sent a message.** A live server still sees who connects and when,
so the claim is never "the server can't see who you talk to".

## Decision

1. **A records key per device.** Each device makes an X25519 key from its
   identity (HKDF-SHA256, its own label), so nothing new is saved and a
   restore that keeps the identity keeps the key. On each relay
   connection, before its first poll, the client gives the public half
   (`SetRecordsKey`, request 6). The server takes only a point of prime
   order, and journals nothing for the same key again.
2. **The server seals what it stores.** For a device with a key, a message
   is sealed before the relay, the journal or a snapshot holds it: the
   sender's address and the whole envelope, padded (the sender to the
   longest name, the item to a power of two, at least 512 bytes), then
   sealed to the key (an ephemeral X25519 agreement, HKDF-SHA256,
   AES-256-CBC with HMAC-SHA256, the recipient's key as associated data).
   The journal records the recipient and the sealed item (kind 3), never
   the sender. A poll gives the device its sealed items
   (`DeliveredSealed`); the client opens them and reads the messages as
   before.
3. **The backlog is sealed when the key arrives.** Messages already
   waiting for the device are sealed before the key is taken, under the
   relay's lock, all or nothing. The relay itself refuses a key while a
   plain message waits, and refuses, never stores, a plain message for a
   device with a key.
4. **Resends by a tag that is not kept.** A resent message is recognised
   by an HMAC over sender and envelope under a key the server makes at
   start and never stores. The tag lives in memory only; nothing written
   lets anyone test a guessed sender.
5. **Backups hold snapshots only.** The journal holds each request as
   made, so a message sent before its recipient gave a key is there with
   its sender until the next snapshot. Backups no longer copy it (only a
   server that has never written a snapshot has its journal copied).
6. **An older server.** It closes the connection on request 6. A
   connection can end then for other reasons too (a server restarting),
   so the client dials again and asks once more; a second close on a
   fresh connection is taken as an older server, and that connection
   stays plain. A server that refuses the key is answered the same way.
   Sealed items are opened whatever the connection was told, since the
   key is always at hand.
7. **An item that does not open is dropped, with no alert.** It says
   neither who sent it nor what it is. With the key made from the
   identity, a device's own key cannot be lost while its identity stays,
   so such an item is a forgery, or was sealed for an identity this
   device no longer has (whose sessions are reported per sender as
   before). The sender, given no receipt, sends again (decision 0156). An
   alert here would mostly be a false alarm, so none is added, and no
   head's types change.
8. **Polls come in pages.** A sealed item is larger than the message it
   holds, so a long queue could pass the 16 MiB frame a client reads (a
   plain queue of 64 MiB already could). A poll now hands over the longest
   start of the queue that fits in 8 MiB (`POLL_PAGE_BYTES`), at least one
   message; the client acknowledges it and polls again, and pings its own
   mail signal after a batch so an app waiting on it does too.
9. **The node's ceiling holds through a reseal.** A reseal that would pass
   the relay's total memory ceiling is refused, and the key with it; the
   device stays plain until it has drained, and its client asks again on
   its next connection. A reseal past the device's or user's own budget is
   taken: those refuse further sends, as for any full queue, until the
   device drains.
10. **No core change.** The seal is in the product's server and client; the
   relay stays free of cryptography (decision 0012).

## How it looks to a person

Nothing changes on screen. No step, no prompt.

## Threat model

What stays, and is stated in the threat model:

- **A live server sees who connects and when.** It handles the sender's
  connection and the recipient's, so it can link them as they happen.
  This protects the records, not the live service.
- **Before the key.** A message sent to a device that has not polled
  since it got this client is stored with its sender until the device's
  first poll seals it, and is in the journal until the next snapshot
  (five minutes as deployed). Backups taken before this change still hold
  journals with senders until they age out (14 days).
- **Devices without a key.** A device on an older client has no key, and
  messages to it are stored as before. The claim holds for an account only
  when every device of it has a key.
- **A dishonest server.** A server can refuse the key or pretend to be
  older, and so store plainly. That server could already see every sender
  live, so this adds nothing it lacked; the claim is about the records of
  the server as built.
- **Forged items.** Anyone who can write the records can add items sealed
  to a device's public key. The client checks each message by its session
  as before, so a forged item reads as nothing.
- **Files the server deleted.** A journal segment a snapshot replaced, or
  an old snapshot, can stay readable on a copied disk until the space is
  reused. The records the service keeps hold no sender; the disk under
  them is the host's (full-disk encryption is the host's control).
- **Going back.** A server of an earlier release cannot read the new
  snapshot (version 3) or journal kind 3, and refuses to start on them: a
  rollback means restoring a backup from before the upgrade. A client of
  an earlier release, at an address whose device gave a key, cannot read
  its polls (it does not know `DeliveredSealed`); keys are never removed.
- **Paged polls and older clients.** A client of an earlier release does
  not ping itself after a page; an app that waits for mail before polling
  again reads the rest of a long queue at its next poll or push.
- **After a server restart** the resend tags are gone, so a resend of a
  message still waiting is stored twice; the client drops the copy, as it
  drops any copy (decision 0156).
- **Size and timing** are decisions 0170 and 0172.

## Costs

A message to a keyed device is stored as at least 512 bytes plus about
80 bytes of seal (593 bytes for a one-byte message, against 11 plain), so
a device's queue holds fewer messages before it is full; one X25519 agreement per message on the server and one
on the device. A key registration seals the device's backlog under the
relay's lock, once.

## Tests

`crates/tacenta-core/src/records.rs`: a seal opens only under its key; a
wrong version, a dirty pad, a non-contributory key are refused; items pad
to exact buckets; a derived key is stable for one identity and differs for
another. `crates/tacenta-relay`: a keyed device holds only sealed items;
a key is refused while a plain message waits; a plain message for a keyed
device is refused; resends by tag are stored once, untagged ones never
matched; the snapshot keeps items and keys but no tag.
`crates/tacenta-server/tests/records_seal.rs`: after the key, no journal
record and no snapshot holds the sender's name or identity key, and after
an unclean stop the journal replays and the device opens every item; the
control without a key finds both. Four mutants (no sealing, replay
skipping kind 3, replay without the reseal, no resend check) each fail it.
A resend matched by its tag waits for the first copy's record to be
durable before it is answered, as a plain resend does (transport test
`records_resend`; without the wait the sealed case fails). A long queue,
plain or sealed, is polled in pages under the frame limit (relay test;
without paging it fails); a reseal past the node's ceiling is refused and
changes nothing. Replay runs with no ceiling, so what the live server took
is held again whatever ceiling is configured now (by reading: a test
would need more than 4 GiB waiting).
`crates/tacenta-client/tests/records_seal.rs`: through the client, after
the recipient's first poll no record names the sender, the messages read
with their sender, and a reconnect journals nothing for the key; the
message sent before the first poll is the control. Seventeen messages
at the size limit (about 17 MiB sealed) are read in pages; without
paging the device cannot read its poll at all. An app that waits on the
mail signal before each drain is woken for every page (without the
client's own ping it waits forever). The backup drill
checks that a backup holds no journal segment.
