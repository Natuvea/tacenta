# 0159: Message content

Status: accepted, 2026-12-12. Owner's decisions, 12 Dec 2026:
- "The more we can just handle for user the better, only give them what
  they need";
- typed messages, so some are displayed differently or carry structured
  data: inline types now, attachments (image, audio, file) after the P0
  items, with a blob store of their own;
- a payment request is data only: the SDK never moves money and never talks
  to a payment provider.

## What an app sees

`send(to, content)` takes, and `messages()` yields in `Message.content`, one
of:

| Content | Fields | Rules on send |
|---|---|---|
| Text | `text` | the size limit only |
| Location | `latitude`, `longitude` (degrees), `accuracyMeters?`, `label?` | latitude in [-90, 90] and longitude in [-180, 180], both finite; label at most 256 bytes |
| PaymentRequest | `amount` (minor units), `currency`, `memo?`, `reference?` | amount 1 to 2^53 - 1; currency three letters A to Z; memo at most 1024 bytes; reference at most 256 bytes |
| Custom | `name`, `data` (bytes) | name 1 to 64 bytes of a to z, 0 to 9, `.`, `-`, `_` |
| Unsupported | none | never sent |

Content that breaks a rule is refused at `send` with `InvalidArgument`, and
nothing is sent. `Unsupported` is what a receiver gets for content it cannot
read: a kind from a newer client, or a body that breaks the rules. An app
shows it as a message this version cannot display. It is never raw bytes
shown as text.

A location is carried to 1e-7 degree (about 1 cm), so what arrives can
differ from what was sent in the last digits. The amount stops at 2^53 - 1
so that every head, JavaScript included, holds it as an exact integer. The
SDK draws no map and moves no money: the app renders a location and handles
any payment itself.

`Custom` is for an app's own types (a poll, a reaction), so they do not ride
inside `Text`. Its name is the app's: two apps that pick the same name read
each other's data.

## Where it is carried

Inside the encryption, as the body of the message frame (decision 0156), so
the server sees no kind. It does see each ciphertext's length, as it does
today; padding is part of the P1 metadata item.

The body is one kind byte, then the kind's fields. Integers are big-endian.
An optional field is a byte, 0 absent or 1 present, then the field. A
string is its UTF-8 bytes, after a `u16` length where it is not last.

| Kind byte | Content | Fields after the kind byte |
|---|---|---|
| 1 | Text | the UTF-8 text (the rest) |
| 2 | Location | `i32` latitude × 1e7, `i32` longitude × 1e7, optional `u32` accuracy, optional `u16`-length label |
| 3 | PaymentRequest | `u64` amount, 3 bytes currency, optional `u16`-length memo, optional `u16`-length reference |
| 4 | Custom | `u8` name length, name, the data (the rest) |

Degrees become the `i32` by rounding half away from zero. A receiver applies
the same rules as `send`; a body that fails them, has bytes left over, or has
another kind byte is `Unsupported`.

## Rejected

- **Content as JSON.** Readable, but floats and integers differ by language,
  and a parser on untrusted input is more to get wrong than four fixed
  layouts.
- **A kind the server can see.** It would tell the server who sends payment
  requests and locations.
- **Raw bytes beside content.** `Custom` covers an app's own data with a
  name, and keeps one way to send.

## Evidence

- `content` unit tests: every kind round-trips; each rule refuses on send
  and its limit is accepted; malformed bodies (empty, unknown kind, bad
  UTF-8, bytes left over, a bad presence byte, a truncated body, out-of-range
  degrees, an over-long label, a zero amount, a bad name) read as
  `Unsupported`; every prefix and single-byte change of a valid body decodes
  without a panic.
- FFI: every kind crosses the binding as sent, and four bad contents are
  refused as `InvalidArgument`.
- TypeScript: every kind arrives as sent, including the largest amount;
  ten bad contents are refused as `invalidArgument`, among them `NaN`, a
  fractional amount, one above `Number.MAX_SAFE_INTEGER` and an unknown kind.
- The harness: in all 16 pairs of heads, nine bad contents are refused as
  `invalidArgument` by the sender's head, and six contents of every kind
  arrive as sent. Negative control: a receiver that shifts a decoded
  latitude fails the step.
- The conformance conversation in TypeScript, Swift and Kotlin: a location
  out of range is refused, and a location and a payment request arrive as
  sent.

## Not yet

- Attachments: image, audio and file, with an encrypted blob store.
- Padding, so that a length does not hint at a kind.
