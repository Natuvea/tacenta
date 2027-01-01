//! Signed device lists and the rules a contact applies to them (decision
//! 0162, "the phone is the account").
//!
//! A user's phone holds an account key, a P-256 key in its security chip,
//! and is the only signer of the user's device list: one phone and at most
//! one computer. Contacts check a person's list once, in person or on a
//! video call, and from then on accept only lists that the held account key
//! signs ([`Contact`]). A new account key arrives only with a [`Handover`]
//! (the old phone and the secret words) or a [`Recover`] (the words alone),
//! and a recovery puts the contact on hold until a person checks again. The
//! words themselves, and the recovery key they make, are [`RecoveryWords`].
//!
//! This crate is pure: no I/O, no clocks of its own (every clock is passed
//! in, in minutes) and no randomness. Its transitions follow the Lean model
//! `spec/Tacenta/MultiDevice.lean` step for step, and the tests replay the
//! model's traces (`contracts/vectors/contact-v1.json`).

mod call;
mod code;
mod contact;
mod link;
mod list;
mod published;
mod sig;
mod wordlist;
mod words;

pub use call::{
    CallCheck, CallError, CallMessage, NONCE_LEN, Side, code as call_code, commitment, show_code,
    side,
};
pub use code::{CodeError, VERIFY_PREFIX, read_verify_code, verify_code};
pub use contact::{Contact, LAPSE_MINUTES, Refusal, Status};
pub use link::{
    LINK_CODE_MINUTES, LINK_ID_LEN, LINK_NONCE_LEN, LINK_PREFIX, LINK_WAIT_MINUTES, LinkCode,
    LinkError, LinkKind, LinkMessage, MAX_SEALED, NewDeviceLink, PhoneLink, SEAL_KEY_LEN, Typed,
    link_commitment, read_link_code,
};
pub use list::{
    ACCOUNT_LEN, DEPLOYMENT_LEN, DecodeError, Device, Handover, HandoverBody, IDENT_LEN, KEY_LEN,
    ListBody, MAX_DEVICES, Recover, RecoverBody, Role, SignedList, deployment_id, valid_user,
};
pub use published::{MAX_LOG, Publish, Published, Step};
pub use sig::{
    Label, SIG_LEN, SignError, Signer, delete_message, password_message, provision_message,
    signature_from_der, verify,
};
pub use words::{RecoveryKey, RecoveryWords, SEED_LEN, WORD_COUNT, WordsError};

#[cfg(feature = "test-signer")]
pub use sig::SoftwareAccountKey;
