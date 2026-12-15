# 0167: The sealed state is encrypted, not only authenticated

Status: accepted, 2026-12-14.

## The gap

A sealed state (decision 0078) was authenticated under the secure store's key
but not encrypted. Since decision 0153 its inbox was encrypted, but the rest
was in the clear: the device's private identity key, its session keys, its
unused one-time keys, and the address it was saved for. The pending identity
a first sign-in saves before the device is bound held the private identity key
in the clear too.

So a copy of the file alone was enough to read those keys. A backup that leaves
the device, a sync service, another program that can read the app's files, or
a disk image could take it. With the identity key and the session keys, the
holder can pose as the device and read what its contacts send next. The
READMEs asked apps to keep the file app-private and out of backups, which
moved the property onto every app getting that right. The 13 Dec product
review listed it as open.

## Decision

1. **A sealed state is encrypted as well as authenticated** (format v9).
   Everything the seal covered except the rollback counter is encrypted:
   the address, the keys, the sessions, the inbox and the handed-over range.
   The seal (`tacenta_core::persist::seal`) is unchanged and is applied over
   the result, so the counter and the generation stay authenticated as
   before. A copy of the file alone holds no key, no contact and no message.
2. **The pending identity is encrypted the same way** (marker `0x41`).
3. **Under the secure store's key, and nothing new to keep.** The keys are
   HKDF-SHA-256 of the store's wrapping key under their own label, so they
   are independent of the authenticator and of the inbox keys the same key
   makes. The construction is the one the inbox already uses (0153):
   AES-256-CBC then HMAC-SHA-256 from open-tacenta's `tacenta_boundary::aead`,
   with a fresh IV at every save. Apps change nothing: the keychain or
   keystore store they already pass is the key.
4. **Older forms are still read, and replaced at the next save.** v5, v6 and
   v8 states and an `0x40` pending identity still open. Reading them weakens
   nothing: an attacker without the store's key cannot make one, because the
   seal refuses it.
5. **Every head.** The Rust client writes the state, so Swift, Kotlin and
   TypeScript (through the wasm module and Node's keychain store) all write
   v9 with no change of their own.

## What it does not do

- **The unsealed path stays unencrypted.** Without a secure store there is no
  key to encrypt under. It is for tests and for apps that keep the bytes in
  storage that is already encrypted (decision 0077), and the README says so.
- **The key is as safe as the store that holds it.** Someone who can use the
  device's keychain or keystore (the unlocked device, or malware running as
  the app) can read the state, as they could read the app's messages. The
  property is that the file alone is not enough.
- **Not yet tested on real devices.** Locking the device, reinstalling,
  restoring a backup and a write cut off part-way are still to be run on iOS
  and Android hardware. They test the stores, not this format, but the
  roadmap item stays open until they are done.
- **An older client cannot read a v9 state.** An app rolled back to a build
  from before this change, after it has saved once, refuses to sign in with
  the saved state ("not a sealed state blob"), as for every earlier format
  change; it does not overwrite it. Going forward again reads it.

## Considered

- **Encrypt inside the core seal.** The core's doc for `seal` states that
  confidentiality is the caller's job and that widening it would be a decision
  of its own. Doing it in the client keeps the core unchanged, and the
  client already holds the key and the inbox construction.
- **Encrypt only the keys.** Contacts and the address are metadata a
  high-risk user would not want in a backup either. Encrypting everything but
  the counter is simpler and leaves nothing to decide per field.
- **AES-GCM.** One construction for the inbox and the state is easier to
  review than two, and this one is already in the product.

## Evidence

- `the_latest_sealed_restore_resumes_as_before` (end to end, with a server):
  no 16-byte piece of the plain export appears in the sealed one, and the
  sealed state restores with its sessions and keys.
- `a_pending_identity_is_encrypted_and_the_older_form_still_opens` and
  `a_v8_state_still_opens` (unit).
- Negative controls, each with the unmutated tests passing: writing v8
  instead, writing the pending identity in the clear, no longer reading an
  `0x40` pending identity, and no longer reading v8 each fail the test meant
  for them.
