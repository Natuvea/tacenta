# 0170: Messages to a checked contact are padded

Status: accepted, 2026-12-17. Built, with
decision 0162.

## The gap

The relay sees the size of every message. The core's cipher pads only to
its 16-byte block, so the size gives a message's length to within 16
bytes: "y" and a 200-byte reply leave as 202 and 394 bytes (measured on
the in-process server). Over time, lengths say a lot about a
conversation: short answers, long ones, a receipt.

This matters most for people whose adversary may run or compel the server.

## Decision

1. **A padded frame.** Inside the encryption, the frame of decision 0156
   (message, receipt, or a phone's records) goes in a new frame:
   `"\0tacenta-frame\0\x02" | u32 length | frame | zero bytes`. The first
   16 bytes differ from 0156's only in the version byte.
2. **Sizes: powers of two, at least 256 bytes.** The padded frame is the
   next power of two at or above its length, and never below 256 bytes.
   Above 512 KiB every frame pads to one top size, the largest a message
   of `MAX_MESSAGE_BYTES` makes (just under 1 MiB), so the relay's limit
   still holds. Measured: texts of 1, 120 and 178 bytes all leave as
   426 bytes; a 400-byte text as 682.
3. **Only to a checked contact.** A client sends padded frames only with
   checked contacts on (decision 0162). A checked contact runs a client
   that reads them; a released client without them would show the frame
   as text. Every client reads a padded frame whether or not it has
   checked contacts.
4. **One encoding.** A padded frame whose length runs past its end, whose
   padding is not all zeros, or which holds text or another padded frame
   is not handed to the app (it is read as an unknown frame, as 0156
   does for a type it does not know).
5. **No core change.** The frame is the product's plaintext format; the
   core encrypts it as before. Every head gets it from the same Rust.

6. **A message leaves room for its copy** (26 December 2026, decision 0162).
   A copy for the person's other device also carries a number, the run it
   belongs to and the friend's name (17 bytes and the name). An app's
   message is padded as if it carried them too, whether or not a copy is
   made, so the two always have one size and the size does not say which is
   which. A text in the smallest size is now up to 178 bytes for a name like
   `acme/bob`, less with a longer one. A message that only just fits the top
   size still goes, and its copy is not made.

## How it looks to a person

Nothing changes on screen. No step, no prompt.

## Threat model

What the relay can still tell from sizes:

- **Which bucket.** A message up to about 170 bytes, a receipt and a
  phone's records all look alike; past that, the size says which power of
  two the content falls in.
- **Protocol events.** The first messages of a session carry a handshake;
  a message carrying a newer device list (and its handover) is larger;
  link and call-check messages are not encrypted and carry a marker
  (decision 0162). These show that the event happened, not what was said.
- **Timing.** When each message is sent and taken is unchanged
  (decision 0172).

Nothing here rests on the server: the padding is inside the encryption,
and a relay that changes it changes ciphertext that then fails to decrypt.

## Costs

On the wire, a short text grows from about 200 to 426 bytes; a receipt
the same. A frame past 256 bytes grows by less than double (one just over
a power of two nearly doubles). The added data on a phone in daily use is not yet measured.

## Tests

`delivery.rs`: every frame type pads to 256 and reads back; the bucket
edges (256, 512, 512 KiB, the top size) are exact; a dirty pad, a length
past the end, text or a padded frame inside are refused; unpadded frames
read as before. `tests/padding.rs`: between checked contacts, texts of 1,
120 and 180 bytes reach the relay at one size, a 400-byte text at a larger
one, and all arrive whole. Control: with padding turned off at the send,
that test fails with sizes 202, 314 and 394 (measured with 200 bytes, before
point 6). `tests/sent_copies.rs`: a message and its copy change size at the
same lengths.
`tests/lists_travel.rs` sends the largest message with a list attached,
padded to the top size, and it still fits.
