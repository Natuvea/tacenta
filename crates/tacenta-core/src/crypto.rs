//! The cryptographic provider seam, and the choice of provider.
//!
//! This module used to be a wrapper over `libsignal-protocol` with the seam
//! bolted alongside. Decision 0075 removed libsignal entirely, so what is left
//! is the seam itself: the `CryptoProvider` trait, the provider the product
//! ships, and the one function a server needs that is not a method on a party.
//!
//! The cryptography is open-tacenta's. What this repository claims about it is
//! in `docs/claims.md`, and what it does not claim is in open-tacenta's
//! `LIMITATIONS.md`; neither is a claim that the primitives are novel.

/// The provider the product ships with.
///
/// **The single place the choice is named**, and on 2026-08-04 it changed.
///
/// One condition was set for the swap: do not make it until
/// open-tacenta ratchets post-quantum, because until then it makes the product
/// weaker. `Session` now drives the Triple Ratchet and the braid through a
/// candidate/commit path, so the condition is met.
///
/// `Party` stays in the tree as the conformance oracle. The suite in
/// `conformance` runs against both, which is what makes "the new provider
/// behaves like the old one" a checked statement rather than a hope, and it is
/// the reason to keep libsignal here rather than delete it the same day.
pub type DefaultProvider = open::OpenParty;

/// Verify a challenge signature against a published identity key.
///
/// The seam's own answer to what the server used to reach into libsignal for.
/// `CryptoProvider::verify_challenge` has always existed and `Party` has
/// always implemented it; the server duplicated the body instead, which is how
/// `IdentityKey` ended up in a crate that has no business naming it. Routed
/// through `DefaultProvider`, so it follows the provider rather than pinning
/// one.
pub fn verify_challenge(identity: &[u8], challenge: &[u8], signature: &[u8]) -> bool {
    <DefaultProvider as CryptoProvider>::verify_challenge(identity, challenge, signature)
}

/// Verify a device's generation record (decision 0163): `record` is
/// `identity`'s signature over [`generation_record`] for `user`/`device` at
/// `generation`. The directory checks this before keeping a record.
pub fn verify_generation_record(
    identity: &[u8],
    user: &str,
    device: u32,
    generation: u64,
    record: &[u8],
) -> bool {
    verify_challenge(
        identity,
        &generation_record(user, device, generation),
        record,
    )
}

/// A durable, crash-atomic wrapper around `OpenParty`. See its own module
/// docs for why this is a concrete type rather than another
/// `CryptoProvider` implementation.
pub mod durable_open;
/// The open-tacenta provider: the one the product ships, and the only one.
pub mod open;
pub mod provider;
pub use provider::{
    Address, CryptoProvider, Failure, GENERATION_RECORD_LABEL, IDENTITY_EC_LEN, IdentityEc,
    PASSWORD_STATEMENT_LABEL, RESERVED_PREFIX, generation_record, password_statement,
};

/// The behavioural bar a provider must clear, generic over the provider.
///
/// Available outside this crate behind the `conformance` feature, off by
/// default, for test tooling that drives a provider through the suite.
#[cfg(any(test, feature = "conformance"))]
pub mod conformance;
