# The cross-language delivery harness: driver protocol

Each SDK head has a driver: a long-lived program that reads one JSON command
per line on standard input and writes one JSON reply per line on standard
output, in order. The orchestrator (`harness/run.mjs`) starts a local server,
runs one driver per head, and drives every ordered pair of heads through the
same scenarios, so a message sent by any head must arrive, exactly once and in
order, at every other head.

A driver uses its head's app surface (decision 0157) and nothing else, except
`awaitingReceipt`, which only a harness build of the head has.

Every reply is `{"ok": true, ...}` or `{"ok": false, "kind": "<error kind>",
"message": "..."}`, where the kind is the manifest's TypeScript spelling
(`notFound`, `state`, ...). Addresses are `tenant/user/device` strings.
Diagnostics go to standard error, never standard output.

| op | fields | reply |
| --- | --- | --- |
| `connect` | `apiKey`, `server` (`127.0.0.1:PORT`) | |
| `signUp` | `user`, `password` | |
| `signIn` | `id`, `user`, `password`, optional `keep`: `{path, store}` | `address` |
| `find` | `id`, `user` | `address` or `null` |
| `send` | `id`, `to`, and `text` or `content` | |
| `next` | `id`, `timeoutMs` | `item`: `null` on timeout, `{kind: "message", from, id, content, text}`, `{kind: "unreadable", from}`, or `{kind: "sessionsReset"}` |
| `awaitingReceipt` | `id` | `count`: messages sent and not yet confirmed by the recipient's receipt (decision 0156) |
| `shutdown` | `id` | the client is shut down and forgotten |

`id` names a client inside one driver. With `keep`, the client keeps its
state through the head's own file sink at `path`, sealed under a test store
whose key and counter live in the file `store`. The store is the driver's own
implementation of the head's `SecureStore`, so it survives the driver being
killed, as a keychain survives an app:

- the file holds the 32-byte key followed by the counter, 8 bytes big-endian;
- a missing file is a new store: a random key, counter 0, written at once;
- every counter change is written to a temporary file and renamed over it
  before the call returns.

`content` is what a message carries (decision 0159), one of:

- `{kind: "text", text}`
- `{kind: "location", latitude, longitude, accuracyMeters, label}`
- `{kind: "paymentRequest", amount, currency, memo, reference}`
- `{kind: "custom", name, data}`, with `data` in lowercase hex
- `{kind: "unsupported"}`

An optional field that is absent is `null`, both ways. `text` on `send` is
`{kind: "text", text}`; on `next`, `text` is the text of a text message and
`null` otherwise. A driver passes content on unchecked, so every refusal is
the SDK's own `invalidArgument`. A command the driver cannot read at all is
`badCommand`, which the harness never expects.

A `next` that times out must not lose what it was waiting for: the driver
keeps the call it started and hands its result to the next `next`.
