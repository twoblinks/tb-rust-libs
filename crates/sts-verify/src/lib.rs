//! What a service that accepts tokens of the twoblinks STS needs: verify
//! the token, read the policy IDs in its `entitlements`, fetch each policy
//! from the STS, check it against its ID, and apply the grants.
//!
//! - [`verify::Verifier`]: signature against the issuer's JWKS, `iss`,
//!   `aud`, `exp` and `nbf`. Works for any OIDC issuer, not only the STS.
//!   It fetches and caches the keys; the checks are [`sts_check::check`].
//! - [`policies::entitlements`]: the policy IDs a verified token names.
//! - [`resolver::PolicyClient`]: fetches a policy by ID with the token as the
//!   bearer, checks the hash, caches it for good.
//! - [`policies::PolicyDoc`]: the grants; [`policies::PolicyDoc::allows`]
//!   answers whether one action is granted.
//! - [`ids`]: the typed identifiers (`tbpr1-` and the others); the only
//!   place that makes or checks them.
//!
//! Tokens are only borrowed and never logged; the one stored secret, the
//! bearer for fetching keys, is a [`secrecy::SecretString`].

pub mod ids;
pub mod policies;
pub mod resolver;
pub mod verify;

/// Claims of a verified token, as the issuer sent them.
pub use sts_check::Claims;
/// The signature algorithms accepted by default, and all a verifier may
/// accept ([`verify::VerifierOptions::algorithms`]).
pub use sts_check::{ALGORITHMS, SUPPORTED};

/// Installs the TLS crypto provider (rustls with aws-lc-rs, for
/// post-quantum key exchange). Safe to call more
/// than once; [`verify::Verifier::new`] and [`resolver::PolicyClient::new`]
/// call it.
///
/// Call it before anything else uses TLS: a library that takes rustls'
/// process-wide provider (kube, async-nats, reqwest) panics when the
/// build has both of rustls' providers (aws-lc-rs and ring) and none is
/// installed, as in tests that link both.
pub fn init_crypto() {
    // `Err` means a provider is installed already, which is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Mozilla's root certificates plus `extra` (PEM bundles), as the only
/// trusted roots: the same on every machine and in the Nix sandbox, where
/// there is no system certificate store.
///
/// # Errors
///
/// An `extra` bundle holds no valid certificate.
pub fn trusted_roots(extra: &[Vec<u8>]) -> reqwest::Result<Vec<reqwest::Certificate>> {
    let mut roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| reqwest::Certificate::from_der(der))
        .collect::<reqwest::Result<Vec<_>>>()?;
    for bundle in extra {
        roots.extend(reqwest::Certificate::from_pem_bundle(bundle)?);
    }
    Ok(roots)
}
