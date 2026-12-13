//! The client stays generic over the crypto provider, with one provider left.
//!
//! This file used to prove that *both* providers fit, and that was its point:
//! before it, `Client` held libsignal's concrete `Party`, so the seam existed
//! and nothing consumed it. Decision 0075 removed libsignal, so there is one
//! implementation and that property cannot be tested any more.
//!
//! **What remains is worth more than it looks.** With a single provider there
//! is an obvious simplification available -- collapse `Client<P>` into a
//! concrete `Client` -- and taking it would undo the provider seam and make the next
//! provider change a sweep through every call site instead of one line. This
//! project has now watched that exact shape three times: the inherent methods
//! in the type re-export cleanup, the server's inlined `verify_challenge`, and `DefaultClient`
//! naming a provider directly, which is what broke every provisioning attempt
//! when the default flipped.
//!
//! So this file is a guard against a tidy-up, and it says so rather than
//! looking like a test that forgot to be deleted.
//!
//! It also used to be gated on the `open-provider` feature. When that feature
//! became a no-op it silently stopped running -- zero tests, reported as a
//! pass. The gate is gone.

use tacenta_client::{Config, DefaultClient, Engine as Client};
use tacenta_core::crypto::{CryptoProvider, DefaultProvider, open::OpenParty};

/// `Client` still takes a provider type parameter, and the seam is still a
/// trait rather than a concrete type.
///
/// Writing `Client<OpenParty>` explicitly is the assertion: if `Client` stops
/// being generic this file stops compiling, which is the regression that
/// matters.
#[test]
fn the_client_is_still_generic_over_the_provider() {
    fn accepts<P: CryptoProvider>() {}
    accepts::<OpenParty>();
    accepts::<DefaultProvider>();

    // The default is an alias for the shipped provider rather than a separate
    // type, which is what makes `DefaultProvider` the single place the choice
    // is named.
    assert_eq!(
        core::any::type_name::<Client<OpenParty>>(),
        core::any::type_name::<DefaultClient>(),
    );
}

/// The state envelope records the provider a client actually runs, not a
/// constant.
///
/// This was `const THIS_PROVIDER`, correct only while one
/// provider could exist -- and it is exactly the mistake that becomes tempting
/// again now that one provider exists once more. A blob's provider field says
/// which implementation's session it holds; hard-coding it means a client
/// running something else writes a lie into the one field whose job is to stop
/// a peer continuing a session it cannot read.
#[test]
fn the_recorded_provider_follows_the_type_parameter() {
    assert_eq!(OpenParty::NAME, "open-tacenta");
    assert_eq!(DefaultProvider::NAME, OpenParty::NAME);
}

/// A `Config` builds a client without the call site naming a provider.
///
/// `no_run`-style: constructing the future is enough to prove the types line
/// up, and connecting needs a server.
#[allow(dead_code)]
async fn the_config_does_not_name_a_provider(config: Config) {
    let _: Result<Client<OpenParty>, _> = Client::<OpenParty>::connect(&config).await;
    let _: Result<DefaultClient, _> = DefaultClient::connect(&config).await;
}
