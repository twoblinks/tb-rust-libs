//! Typed identifiers (the conventions rule `identifiers-and-hashes`).
//!
//! An identifier is `<prefix>-<body>`. The prefix names the kind and pins
//! hash, canonical form, encoding and length; the body is Crockford Base32,
//! lowercase and unpadded.

use base32::Alphabet;
use thiserror::Error;

/// The kinds of identifier this service issues or reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `tbpr1-`: a policy, the BLAKE3 hash of its canonical form.
    Policy,
    /// `tbss1-`: a session, kept along a chain of exchanges.
    Session,
    /// `tbjt1-`: a token (`jti`).
    Token,
    /// `tbky1-`: a signing key (`kid`).
    Key,
    /// `tbpv1-`: a version of the STS's published policy document, the
    /// BLAKE3 hash of its bytes.
    PolicyVersion,
    /// `tbca1-`: a key of the cloud session gateway, 256 random bits. The
    /// gateway is a service that gives an agent's cloud session the tokens
    /// of the person it works for; the session presents this key to it.
    CloudAccessKey,
    /// `tbch1-`: the hash of a gateway key, BLAKE3 of its 32 bytes.
    CloudAccessKeyHash,
    /// `tbcs1-`: a value the gateway seals for a session to hand back,
    /// nonce and ciphertext; its length varies.
    CloudAccessSealed,
    /// `tbcd1-`: a package the gateway serves for download (a `.tar.gz`),
    /// the BLAKE3 hash of its bytes.
    CloudAccessDownload,
    /// `tbak1-`: a signing key of the gateway (P-384, `kid` of its session
    /// tokens), as [`Kind::Key`] for another issuer.
    CloudAccessSigningKey,
    /// `tbsk1-`: a session key of the login daemon, the background process
    /// of the twoblinks login CLI (Ed25519, bound logins of the gateway),
    /// named as [`Kind::Key`] names a key.
    SessionKey,
    /// `tbcn1-`: a nonce of the gateway: a time window's number (8 bytes,
    /// big-endian) and a 128-bit keyed BLAKE3 MAC over it.
    CloudAccessNonce,
    /// `tblg1-`: a login of the login daemon, 128 random bits, made once per
    /// login. It names an agent's SSH session on the hosts (the SSH
    /// exchange puts it into a certificate's key ID).
    Login,
}

impl Kind {
    /// The prefix, with the hyphen.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Kind::Policy => "tbpr1-",
            Kind::Session => "tbss1-",
            Kind::Token => "tbjt1-",
            Kind::Key => "tbky1-",
            Kind::PolicyVersion => "tbpv1-",
            Kind::CloudAccessKey => "tbca1-",
            Kind::CloudAccessKeyHash => "tbch1-",
            Kind::CloudAccessSealed => "tbcs1-",
            Kind::CloudAccessDownload => "tbcd1-",
            Kind::CloudAccessSigningKey => "tbak1-",
            Kind::SessionKey => "tbsk1-",
            Kind::CloudAccessNonce => "tbcn1-",
            Kind::Login => "tblg1-",
        }
    }

    /// The length of the body in bytes before encoding, `None` for a kind
    /// whose length varies (`CloudAccessSealed`).
    #[must_use]
    pub fn bytes(self) -> Option<usize> {
        match self {
            Kind::Policy
            | Kind::PolicyVersion
            | Kind::CloudAccessKey
            | Kind::CloudAccessKeyHash
            | Kind::CloudAccessDownload => Some(32),
            Kind::Session
            | Kind::Token
            | Kind::Key
            | Kind::CloudAccessSigningKey
            | Kind::SessionKey
            | Kind::Login => Some(16),
            Kind::CloudAccessNonce => Some(8 + 16),
            Kind::CloudAccessSealed => None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdError {
    #[error("not a {0:?} identifier: wrong prefix")]
    Prefix(Kind),
    #[error("not a {0:?} identifier: the body is not canonical Base32 of the kind's length")]
    Body(Kind),
}

/// Crockford Base32 of `bytes`: lowercase, no padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    base32::encode(Alphabet::Crockford, bytes).to_ascii_lowercase()
}

/// The bytes of a canonical Crockford Base32 body. Either case is accepted;
/// the alias letters (`i`, `l`, `o`, `u`) and non-zero padding bits are not,
/// so each value has one text form.
#[must_use]
pub fn decode(body: &str) -> Option<Vec<u8>> {
    let lower = body.to_ascii_lowercase();
    let bytes = base32::decode(Alphabet::Crockford, &lower)?;
    (encode(&bytes) == lower).then_some(bytes)
}

/// The identifier of `kind` with the body `bytes`.
///
/// # Panics
///
/// When `bytes` does not have the kind's length.
#[must_use]
pub fn typed(kind: Kind, bytes: &[u8]) -> String {
    if let Some(len) = kind.bytes() {
        assert_eq!(bytes.len(), len, "the body of a {kind:?} identifier");
    }
    format!("{}{}", kind.prefix(), encode(bytes))
}

/// A new random identifier of a kind with a random body (`Session`,
/// `Token`, `Login`).
///
/// # Panics
///
/// For a kind whose body is not random (`Policy`, `Key`).
#[must_use]
pub fn random(kind: Kind) -> String {
    // The thread's generator is `ChaCha12`, seeded from the operating system,
    // and marked cryptographic by rand. The `const` below fails to compile
    // should that change. These IDs only have to be unpredictable and unique;
    // they are logged on purpose, as the handle to a token or a session.
    const _: () = {
        const fn cryptographic<R: rand::TryCryptoRng>() {}
        cryptographic::<rand::rngs::ThreadRng>();
    };
    assert!(
        matches!(kind, Kind::Session | Kind::Token | Kind::Login),
        "{kind:?} has no random body"
    );
    typed(kind, &rand::random::<[u8; 16]>())
}

/// The ID of a policy: the BLAKE3 hash of its canonical bytes.
#[must_use]
pub fn policy_id(canonical: &[u8]) -> String {
    typed(Kind::Policy, blake3::hash(canonical).as_bytes())
}

/// The version of the STS's published policy document: the BLAKE3 hash of
/// the document's bytes as published, not of a canonical form (the document
/// is a build output, the same bytes for the same policy).
#[must_use]
pub fn policy_version(document: &[u8]) -> String {
    typed(Kind::PolicyVersion, blake3::hash(document).as_bytes())
}

/// The key ID of a public key: the first 16 bytes of the BLAKE3 hash of
/// its raw bytes, the 32 bytes of an Ed25519 key or the 65-byte
/// uncompressed SEC1 point (`04 || x || y`) of a P-256 key. A `kid` only
/// selects a key in the set; the signature is what protects a token, so the
/// truncation is safe.
#[must_use]
pub fn key_id(public: &[u8]) -> String {
    typed(Kind::Key, &blake3::hash(public).as_bytes()[..16])
}

/// The ID of a signing key of the gateway (`tbak1-`): as [`key_id`], with
/// that kind's prefix, over the 97-byte uncompressed SEC1 point
/// (`04 || x || y`) of its P-384 public key.
#[must_use]
pub fn cloud_access_signing_key_id(public: &[u8]) -> String {
    typed(
        Kind::CloudAccessSigningKey,
        &blake3::hash(public).as_bytes()[..16],
    )
}

/// The ID of a session key of the login daemon (`tbsk1-`): as [`key_id`],
/// with that kind's prefix.
#[must_use]
pub fn session_key_id(public: &[u8]) -> String {
    typed(Kind::SessionKey, &blake3::hash(public).as_bytes()[..16])
}

/// Checks prefix and body of an identifier of `kind`.
///
/// # Errors
///
/// The prefix is another one, or the body is not the canonical Base32 of
/// the kind's byte length.
pub fn check(kind: Kind, id: &str) -> Result<(), IdError> {
    body(kind, id).map(drop)
}

/// The bytes of an identifier of `kind`, after the checks of [`check`]. A
/// kind whose length varies needs a non-empty body; the caller bounds its
/// length before.
///
/// # Errors
///
/// As [`check`].
pub fn body(kind: Kind, id: &str) -> Result<Vec<u8>, IdError> {
    let body = id
        .strip_prefix(kind.prefix())
        .ok_or(IdError::Prefix(kind))?;
    // Only the canonical lowercase form: this is a lookup key and a log token.
    if body.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(IdError::Body(kind));
    }
    match (decode(body), kind.bytes()) {
        (Some(bytes), Some(len)) if bytes.len() == len => Ok(bytes),
        (Some(bytes), None) if !bytes.is_empty() => Ok(bytes),
        _ => Err(IdError::Body(kind)),
    }
}

/// The hash inside a policy ID, if it is one.
#[must_use]
pub fn policy_hash(id: &str) -> Option<[u8; 32]> {
    check(Kind::Policy, id).ok()?;
    decode(id.strip_prefix(Kind::Policy.prefix())?)?
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_vectors() {
        // Crockford's own examples are for integers; these are bytes, with
        // the alphabet checked by hand: 0x00 -> "00", 0xff 0xff -> "zzzg".
        assert_eq!(encode(&[0, 0]), "0000");
        assert_eq!(encode(&[0xff, 0xff]), "zzzg");
        assert_eq!(decode("zzzg"), Some(vec![0xff, 0xff]));
        assert_eq!(decode("ZZZG"), Some(vec![0xff, 0xff]));
    }

    #[test]
    fn decoding_is_canonical() {
        // Non-zero padding bits: "zzzz" would also decode to ff ff.
        assert_eq!(decode("zzzz"), None);
        // Alias letters are refused.
        assert_eq!(decode("0o00"), None);
        assert_eq!(decode("0l00"), None);
        assert_eq!(decode("u000"), None);
        assert_eq!(decode("00-0"), None);
    }

    #[test]
    fn random_ids_have_the_right_shape() {
        for kind in [Kind::Session, Kind::Token, Kind::Login] {
            let id = random(kind);
            assert_eq!(id.len(), 6 + 26, "{id}");
            assert!(check(kind, &id).is_ok(), "{id}");
            assert_ne!(id, random(kind));
        }
    }

    #[test]
    fn check_pins_prefix_and_length() {
        let sid = random(Kind::Session);
        assert_eq!(
            check(Kind::Token, &sid),
            Err(IdError::Prefix(Kind::Token)),
            "a session ID is not a token ID"
        );
        assert!(check(Kind::Session, &sid[..sid.len() - 1]).is_err());
        assert!(check(Kind::Session, &format!("{sid}0")).is_err());
        assert!(check(Kind::Session, &sid.to_ascii_uppercase()).is_err());
        assert!(check(Kind::Session, "tbss1-").is_err());
        assert!(check(Kind::Session, "").is_err());
    }

    #[test]
    fn policy_id_is_52_characters() {
        let id = policy_id(b"{}");
        assert_eq!(id.len(), 6 + 52);
        assert!(check(Kind::Policy, &id).is_ok());
        assert_eq!(
            policy_hash(&id).unwrap(),
            *blake3::hash(b"{}").as_bytes(),
            "the ID carries the hash"
        );
        assert_eq!(policy_hash("tbpr1-0000"), None);
    }

    #[test]
    fn policy_version_is_the_blake3_of_the_bytes() {
        let version = policy_version(b"[[rule]]\n");
        assert_eq!(version.len(), 6 + 52);
        assert!(version.starts_with("tbpv1-"), "{version}");
        assert!(check(Kind::PolicyVersion, &version).is_ok());
        assert_eq!(
            decode(&version[6..]).unwrap(),
            blake3::hash(b"[[rule]]\n").as_bytes()
        );
        assert_ne!(
            version,
            policy_version(b"[[rule]]\n\n"),
            "the bytes, not a canonical form"
        );
        let policy = policy_id(b"[[rule]]\n");
        assert_eq!(version[6..], policy[6..], "the same hash");
        assert_eq!(
            check(Kind::Policy, &version),
            Err(IdError::Prefix(Kind::Policy)),
            "a version is not a policy ID"
        );
        assert!(check(Kind::PolicyVersion, &policy).is_err());
    }

    #[test]
    fn cloud_access_kinds() {
        let key = typed(Kind::CloudAccessKey, &[7u8; 32]);
        assert_eq!(key.len(), 6 + 52);
        assert_eq!(body(Kind::CloudAccessKey, &key), Ok(vec![7u8; 32]));
        assert_eq!(
            check(Kind::CloudAccessKeyHash, &key),
            Err(IdError::Prefix(Kind::CloudAccessKeyHash))
        );
        let sealed = typed(Kind::CloudAccessSealed, &[1, 2, 3]);
        assert_eq!(body(Kind::CloudAccessSealed, &sealed), Ok(vec![1, 2, 3]));
        assert!(check(Kind::CloudAccessSealed, "tbcs1-").is_err());
        assert!(check(Kind::CloudAccessSealed, &sealed.to_ascii_uppercase()).is_err());
    }

    #[test]
    fn key_id_is_a_truncated_blake3() {
        let public = [7u8; 32];
        let kid = key_id(&public);
        assert!(check(Kind::Key, &kid).is_ok(), "{kid}");
        assert_eq!(
            decode(&kid[6..]).unwrap(),
            blake3::hash(&public).as_bytes()[..16]
        );
    }

    #[test]
    fn a_cloud_access_key_id_differs_only_in_its_prefix() {
        // The size of a P-384 point, uncompressed.
        let public = [7u8; 97];
        let kid = cloud_access_signing_key_id(&public);
        assert_eq!(kid.len(), 6 + 26);
        assert!(check(Kind::CloudAccessSigningKey, &kid).is_ok(), "{kid}");
        assert_eq!(kid[6..], key_id(&public)[6..]);
        assert!(kid.starts_with("tbak1-"));
    }

    #[test]
    fn session_keys_and_nonces() {
        let public = [7u8; 32];
        let id = session_key_id(&public);
        assert!(id.starts_with("tbsk1-"), "{id}");
        assert_eq!(id[6..], key_id(&public)[6..]);
        assert!(check(Kind::SessionKey, &id).is_ok());
        assert!(check(Kind::Key, &id).is_err());
        let nonce = typed(Kind::CloudAccessNonce, &[1u8; 24]);
        assert_eq!(nonce.len(), 6 + 39);
        assert_eq!(body(Kind::CloudAccessNonce, &nonce), Ok(vec![1u8; 24]));
        assert!(check(Kind::CloudAccessNonce, &typed(Kind::Key, &[1u8; 16])).is_err());
    }
}
