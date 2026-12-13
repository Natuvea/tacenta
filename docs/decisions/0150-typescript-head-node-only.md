# 0150 — the TypeScript head runs on Node only

## Decision

`@tacenta/sdk` runs on Node (22 or later) and refuses in a browser, a Chrome
extension included: `Tacenta.connect` throws `unsupportedPlatform` there. Sealed
state (`attachSecureStore`, `exportStateSealed`, `signInWithStateSealed`) is on
the head with a store the app supplies; the module checks that the store
keeps each counter value it writes, as the native client checks that the
counter advanced. The protection is as good as that store: a keychain-backed
store gives Node what Rust, Swift and Kotlin have; no store ships in the
package. Owner decision, 12 December 2026.

## Why

Every other head can keep private keys out of reach of other code and can
detect a restore of an older state (decision 0078): the platform's keychain
holds the wrapping key and a counter that only goes up. A browser can do
neither. Every script on the page, and some extensions, can read the
WebAssembly module's memory and whatever the app stores; and no browser
storage resists a rewrite of the site's data, so the counter would roll back
with the state it guards. A browser head would offer the same calls with
weaker guarantees behind them, which is the misunderstanding this product
cannot afford. An extension paired with a native helper that holds the keys
would be secure, but that is a native app, not a browser head.

## Consequences

- The head's own checks run on Node, as they already did; the package was
  never published, so no user loses anything.
- 0090's plan named "Node and browsers"; that half of step 4 is withdrawn.
  The WebSocket carriage stays: Node uses it.
- Web apps cannot be built on Tacenta. Reopen only with a design that gives
  a browser both properties, not by relaxing them.
