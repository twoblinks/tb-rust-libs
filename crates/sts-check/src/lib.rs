//! Checks a token against keys at hand: header, key, signature, `iss`,
//! `aud`, `exp` and `nbf`. No I/O and no async: the caller fetches the keys
//! (JWKS) and fetches them again on [`CheckError::UnknownKey`].
//! `sts_verify::verify::Verifier` does that for async services.

use std::time::Duration;

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use thiserror::Error;

/// Claims of a checked token, as the issuer sent them.
pub type Claims = serde_json::Map<String, serde_json::Value>;

/// Clock skew allowed on `exp` and `nbf`.
pub const LEEWAY: Duration = Duration::from_secs(60);

/// Signature algorithms accepted from issuers by default: GitHub signs with
/// RS256, Rauthy and the STS with `EdDSA`, Kubernetes with RS256 or ES256.
pub const ALGORITHMS: [Algorithm; 3] = [Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA];

/// Every signature algorithm a caller may accept: [`ALGORITHMS`] and
/// ES384, for issuers that sign with P-384 and ask for it with
/// [`Expect::with_algorithms`].
pub const SUPPORTED: [Algorithm; 4] = [
    Algorithm::RS256,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// What a token must be: from whom, for whom, signed how.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Expect {
    /// Expected `iss` claim, compared exactly.
    pub issuer: String,
    /// Expected `aud` claim (the token must contain it).
    pub audience: String,
    /// The signature algorithms accepted. Only those also in
    /// [`SUPPORTED`] count: a token signed with any other is refused, also
    /// when it is listed here.
    pub algorithms: Vec<Algorithm>,
}

impl Expect {
    /// Tokens of `issuer` for `audience`, signed with one of [`ALGORITHMS`].
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Expect {
        Expect {
            issuer: issuer.into(),
            audience: audience.into(),
            algorithms: ALGORITHMS.to_vec(),
        }
    }

    /// The same, accepting only `algorithms` (of [`SUPPORTED`]).
    #[must_use]
    pub fn with_algorithms(mut self, algorithms: impl IntoIterator<Item = Algorithm>) -> Expect {
        self.algorithms = algorithms.into_iter().collect();
        self
    }
}

/// Why [`check`] refused a token. Each variant has one of the same name in
/// `sts_verify::verify::VerifyError`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CheckError {
    /// The token is not acceptable. The message is for the log, not the
    /// client; it holds no text that the token's sender chose, at most the
    /// name of a known algorithm.
    #[error("invalid token: {0}")]
    Invalid(String),
    /// The token is acceptable in every other respect, but its `exp` has
    /// passed: the sender's renewal is late. Unlike [`Invalid`], trying
    /// again with a renewed token will work.
    ///
    /// [`Invalid`]: CheckError::Invalid
    #[error("the token has expired")]
    Expired,
    /// The token names a key that is not in the key set. Fetching the keys
    /// again may find it. The message quotes the key id, which the sender
    /// chose.
    #[error("unknown key id {0:?}")]
    UnknownKey(Option<String>),
}

impl From<jsonwebtoken::errors::Error> for CheckError {
    /// Whoever sends a token chooses its text, and the decoders' messages
    /// quote it: of those errors only the kind is kept.
    fn from(e: jsonwebtoken::errors::Error) -> Self {
        CheckError::Invalid(match e.kind() {
            ErrorKind::Base64(_) => "Base64 error".to_owned(),
            ErrorKind::Json(_) => "JSON error".to_owned(),
            ErrorKind::Utf8(_) => "UTF-8 error".to_owned(),
            _ => e.to_string(),
        })
    }
}

/// The key id (`kid`) of a token whose header names an algorithm of
/// `expect` and of [`SUPPORTED`]. Checks the header only, not the signature: for deciding
/// whether the keys must be fetched before [`check`].
///
/// # Errors
///
/// [`CheckError::Invalid`]: no valid header, another algorithm, no key id.
pub fn key_id(token: &str, expect: &Expect) -> Result<String, CheckError> {
    header(token, expect).map(|(_, kid)| kid)
}

/// The algorithm and key id of a token whose header names an algorithm of
/// `expect` and of [`SUPPORTED`].
fn header(token: &str, expect: &Expect) -> Result<(Algorithm, String), CheckError> {
    let header = jsonwebtoken::decode_header(token)?;
    if !(SUPPORTED.contains(&header.alg) && expect.algorithms.contains(&header.alg)) {
        return Err(CheckError::Invalid(format!("algorithm {:?}", header.alg)));
    }
    let kid = header
        .kid
        .ok_or_else(|| CheckError::Invalid("no key id".into()))?;
    Ok((header.alg, kid))
}

/// Checks the header (an algorithm of `expect` and of [`SUPPORTED`], a key
/// id), the signature with the key of `keys` that the token
/// names, `iss`, `aud`, `exp` and `nbf` (with [`LEEWAY`]), and that `exp`,
/// `iss`, `aud` and `sub` are there; returns the claims.
///
/// # Errors
///
/// [`CheckError::Invalid`] when the token is not acceptable;
/// [`CheckError::UnknownKey`] when it names a key not in `keys`;
/// [`CheckError::Expired`] when only its `exp` has passed.
pub fn check(token: &str, keys: &JwkSet, expect: &Expect) -> Result<Claims, CheckError> {
    let (alg, kid) = header(token, expect)?;
    let Some(jwk) = find(Some(keys), &kid) else {
        return Err(CheckError::UnknownKey(Some(kid)));
    };
    if let Some(key_alg) = jwk.common.key_algorithm
        && !same_algorithm(key_alg, alg)
    {
        return Err(CheckError::Invalid(format!(
            "token algorithm {alg:?} does not match the key's {key_alg:?}"
        )));
    }
    // An EC key's curve names its algorithm too: refuse a mismatch before
    // the library sees it.
    if let AlgorithmParameters::EllipticCurve(ec) = &jwk.algorithm {
        let curve_alg = match ec.curve {
            EllipticCurve::P256 => Some(Algorithm::ES256),
            EllipticCurve::P384 => Some(Algorithm::ES384),
            _ => None,
        };
        if curve_alg != Some(alg) {
            return Err(CheckError::Invalid(format!(
                "token algorithm {alg:?} does not match the key's curve {:?}",
                ec.curve
            )));
        }
    }
    let key = DecodingKey::from_jwk(jwk)?;
    let mut validation = Validation::new(alg);
    validation.leeway = LEEWAY.as_secs();
    validation.validate_nbf = true;
    validation.set_issuer(&[&expect.issuer]);
    validation.set_audience(&[&expect.audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
        Ok(data) => Ok(data.claims),
        Err(e) if *e.kind() == ErrorKind::ExpiredSignature => {
            // `exp` is checked before `iss` and `aud`: expired only if
            // the token passes everything else.
            validation.validate_exp = false;
            jsonwebtoken::decode::<Claims>(token, &key, &validation)?;
            Err(CheckError::Expired)
        }
        Err(e) => Err(e.into()),
    }
}

/// The permissions in a token's `scope`, a string of words separated by
/// spaces (the STS puts `<service>:<permission>` there). None if `scope`
/// is missing or not a string.
pub fn scopes(claims: &Claims) -> impl Iterator<Item = &str> {
    claims
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .split_ascii_whitespace()
}

/// The key with id `kid`, if there are keys.
#[must_use]
pub fn find<'a>(keys: Option<&'a JwkSet>, kid: &str) -> Option<&'a Jwk> {
    keys?.find(kid)
}

/// Whether a key published for `key` may verify a token signed with
/// `token`. Knows the algorithms of [`SUPPORTED`].
#[must_use]
pub fn same_algorithm(key: KeyAlgorithm, token: Algorithm) -> bool {
    matches!(
        (key, token),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::{Value, json};

    use super::*;

    /// An Ed25519 key, a test-only key that signs no real token.
    const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJsav7v0kR5mt/MtuvfV/VvprGHhzdKmWrwPXQfhcShb
-----END PRIVATE KEY-----
";
    const PUBLIC_X: &str = "MVTKeHDv-gC-ESu0AJHyXkudBeFF2toR0UT4QScYriQ";
    /// Another Ed25519 key, whose public key is in no key set.
    const OTHER_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIOBnvpD6N7Ii7M3nasfjRvIQaeEBNcIakrBdDr1DAu1w
-----END PRIVATE KEY-----
";
    const ISSUER: &str = "https://sts.test";
    /// A P-256 key for ES256, a test-only key that signs no real token.
    const EC_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqkaUMAyUqMKdFcz8
tSbe1SRyj/HKVzoRR9TN29I1rAahRANCAASvHWOcxm3G/8ffWIZzesV1uiN/IRAD
roiMjlv20c/mPRYZzRS2gldaoo+W/iNYa1ARAvIMPRiS9EI4S9wmpzFW
-----END PRIVATE KEY-----
";
    const EC_X: &str = "rx1jnMZtxv_H31iGc3rFdbojfyEQA66IjI5b9tHP5j0";
    const EC_Y: &str = "FhnNFLaCV1qij5b-I1hrUBEC8gw9GJL0QjhL3CanMVY";
    /// A P-384 key for ES384, a test-only key that signs no real token
    /// (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384`).
    const P384_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDA5dYPoUIr/Cfq5CTdT
9ZM8DMxL8MP6L+yaFEXyKC0yngJ0iibXvTXCNziBu8DaqnqhZANiAASd1Y8rdTyr
hld5UCdrFbZ2A4ca5rwxUZGWiDZKQAYc9rdof2GJ8n90Daw9y6mVTBHD77PfOn8L
0EKRwmgRXypwZFALJoI0YYl8APyO6v1EiUn7eZ8jXjV4eWFgVY7mR6Y=
-----END PRIVATE KEY-----
";
    const P384_X: &str = "ndWPK3U8q4ZXeVAnaxW2dgOHGua8MVGRlog2SkAGHPa3aH9hifJ_dA2sPcuplUwR";
    const P384_Y: &str = "w--z3zp_C9BCkcJoEV8qcGRQCyaCNGGJfAD8jur9RIlJ-3mfI141eHlhYFWO5kem";
    /// An RSA key (2048 bits) for RS256, a test-only key that signs no real
    /// token.
    const RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCWmtqI6+YNvHWV
NrX05SIvSFDOsanP/fUBxkQS3hR/wyqXu408kNIWx2AOLxWGD2RQ2208Q/nkv+h/
wiV4LCKfJxtjHPoquWsnb+/FHgvew6BULktzDoJY8cxptIH/NMkOqzqWERJuf3Ft
sZzB0y71nkggIbV547ly7WUuGFS/AcujKsa/HqoY/F6dHkqhB/JCB/UAcLKi/C7p
K0fAr5q3UujQRaRe9SlcxQPFC6bQjqznofg8roOA4Pbeiswdltyszz7YvGQ+oHKl
ht5WjJ9jBdtrMlX7nhCxrjgSxfVupOlTLNvlKQ4DG8R/fmX/NdD6t8mKxNYtIKDG
j99v5a5BAgMBAAECggEAMRL2gMU1amZtfhicw9biA7wxsJhNuBuNeW2MgwVgcp06
xMR1ajXab1e6IgUPo2ZijsJhXtDbncE21mKB6R2gjnGkx/AKSF+w3eHopDd9MLJY
DPYk2bHxoV/w9sS901X06dW7umiHs//NCyxj4viYhap04Bt70eL1a9CVNqbw/mfs
Pu+go3phGUa5sM4UbIAuOkFFNKvIpkmrbLGX5D08MwZreORS8RLZC815hjD8M+47
E0rOXqcHAuBDf4CYgAV4VzT6RJp6ZBBvEYHXqLc6FSLm6ixlqw6GHKs1QitBgMQ9
tZJehptpjx31Xj8iAUumshK/lD+6bMSToUndX6G7LQKBgQDOVZRK8ndBgOYZHqMr
XLGlWB5Jmw6F0Med9XCz36fayAmfB2Gdz7pQmFAHsYXBl7zO5s81uENa53sUJNKo
b+mlpXijKf/8A6R/hRcinwMZqAgeMtozADB9CF9P2BdOxg4eq3/IvvahephKuvd6
S+FCYmi5d5TGOYKMXx3+clOfHwKBgQC62zOW0Ze7yzF10pccaClWXezK9e7M59n9
WoYyId7zLfaUCJiyNVkBtcQBJq9598fYZgzF4V4PV468VM3+PrrK9lkGI7RHi4th
6CqrXu/ByPssUoWez5kmiKxsz19/1GhYV2F0VbSZBpVU6iabhVM9C4rfzM20xCtv
dAawEwDmnwKBgHpQXQI4zd00zjJh6RRRdLWxkPLNSkSlSVAoKVFX6idVoe5177Yf
aDFSuU52O/ZRPwnf5UHRI4yF4H5GfeJ/xR//AY6n3SnF9wPpH5fUb4AMDhPozVSi
bhwQlH++d8KowcIIpE2adpWvGQxj3UTQKo6xy6b2bmk7uloAIMWvfEa9AoGASS2D
fLNEmzUuf5gjuepJFhvemnXKOdErG/+RwpxlNhNwF/Vt54zg+Lx4sIK4Aio5x9Pf
eLeUIKoHqlYD/mgOu2HS54agGczan1NPMqIRf3D4fRksX0+qCN9Jt6tXGTbUTpSa
A/d0rOFZJlI1IH8MZEHa9167yOlyoUltPROULL0CgYBV3+gGj5IwiHex0YGyc8s5
6e/Y0ELVGhfrJLV9h9pOaIiwGj0ZgRtFyvRtwztoQg786N56LIBDi2Hn+9IpAl17
obke0DPm6LUs7qe1LSOKj/Q0ew2ntM09ubpUdUaXFIvaxGDPuLDoorE2Q5hqKfjG
exlC/XieQqtzkAJk6ru99Q==
-----END PRIVATE KEY-----
";
    const RSA_N: &str = "lpraiOvmDbx1lTa19OUiL0hQzrGpz_31AcZEEt4Uf8Mql7uNPJDSFsdgDi8Vhg9kUNttPEP55L_of8IleCwinycbYxz6KrlrJ2_vxR4L3sOgVC5Lcw6CWPHMabSB_zTJDqs6lhESbn9xbbGcwdMu9Z5IICG1eeO5cu1lLhhUvwHLoyrGvx6qGPxenR5KoQfyQgf1AHCyovwu6StHwK-at1Lo0EWkXvUpXMUDxQum0I6s56H4PK6DgOD23orMHZbcrM8-2LxkPqBypYbeVoyfYwXbazJV-54Qsa44EsX1bqTpUyzb5SkOAxvEf35l_zXQ-rfJisTWLSCgxo_fb-WuQQ";

    fn keys() -> JwkSet {
        serde_json::from_value(json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "a", "x": PUBLIC_X,
        }]}))
        .unwrap()
    }

    fn expect() -> Expect {
        Expect::new(ISSUER, "svc")
    }

    fn now() -> i64 {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    /// Claims of an acceptable token: ours, for `svc`, valid five minutes.
    fn claims() -> Value {
        json!({"iss": ISSUER, "aud": "svc", "sub": "x", "exp": now() + 300})
    }

    /// `claims` signed with `pem` (Ed25519), the key id `a`.
    fn sign_with(pem: &str, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("a".into());
        jsonwebtoken::encode(
            &header,
            claims,
            &EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn sign(claims: &Value) -> String {
        sign_with(PRIVATE_PEM, claims)
    }

    /// `claims` with these fields replaced (`null` removes one).
    fn with(changes: &Value) -> Value {
        let mut claims = claims();
        for (name, value) in changes.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        claims
    }

    /// `token` with its header replaced by `header`; the signature stays.
    fn reheader(token: &str, header: &Value) -> String {
        let (_, rest) = token.split_once('.').unwrap();
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        format!("{header}.{rest}")
    }

    fn invalid<T>(result: &Result<T, CheckError>) -> bool {
        matches!(result, Err(CheckError::Invalid(_)))
    }

    #[test]
    fn accepts_a_valid_token() {
        let claims = check(&sign(&claims()), &keys(), &expect()).unwrap();
        assert_eq!(claims["sub"], "x");
    }

    #[test]
    fn refuses_a_forged_signature() {
        // Signed with another key under the same key id.
        assert!(invalid(&check(
            &sign_with(OTHER_PEM, &claims()),
            &keys(),
            &expect()
        )));
        // Our signature over other claims.
        let token = sign(&claims());
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&with(&json!({"sub": "admin"}))).unwrap());
        parts[1] = &forged;
        assert!(invalid(&check(&parts.join("."), &keys(), &expect())));
    }

    #[test]
    fn refuses_an_algorithm_not_expected() {
        let token = sign(&claims());
        let mut expect = expect();
        expect.algorithms = vec![Algorithm::ES256];
        assert!(invalid(&check(&token, &keys(), &expect)));
        // Not one of the defaults either.
        let hs256 = reheader(&token, &json!({"alg": "HS256", "kid": "a"}));
        assert!(invalid(&check(
            &hs256,
            &keys(),
            &Expect::new(ISSUER, "svc")
        )));
    }

    #[test]
    fn refuses_an_algorithm_other_than_the_keys() {
        let token = reheader(&sign(&claims()), &json!({"alg": "ES256", "kid": "a"}));
        let Err(CheckError::Invalid(message)) = check(&token, &keys(), &expect()) else {
            panic!("accepted ES256 with an EdDSA key");
        };
        assert!(message.contains("does not match"), "{message}");
    }

    #[test]
    fn refuses_another_issuer_or_audience() {
        let other_iss = with(&json!({"iss": "https://other.test"}));
        assert!(invalid(&check(&sign(&other_iss), &keys(), &expect())));
        let other_aud = with(&json!({"aud": "other"}));
        assert!(invalid(&check(&sign(&other_aud), &keys(), &expect())));
        // A list of audiences that contains ours is fine.
        let many = with(&json!({"aud": ["other", "svc"]}));
        check(&sign(&many), &keys(), &expect()).unwrap();
    }

    #[test]
    fn tells_an_expired_token_from_an_invalid_one() {
        let long_ago = now() - i64::try_from(LEEWAY.as_secs()).unwrap() - 60;
        let expired = with(&json!({"exp": long_ago}));
        assert_eq!(
            check(&sign(&expired), &keys(), &expect()),
            Err(CheckError::Expired)
        );
        // Expired and for another audience: invalid, not merely expired.
        let expired_other = with(&json!({"exp": long_ago, "aud": "other"}));
        assert!(invalid(&check(&sign(&expired_other), &keys(), &expect())));
        // Expired and forged: invalid.
        assert!(invalid(&check(
            &sign_with(OTHER_PEM, &expired),
            &keys(),
            &expect()
        )));
        // Within the clock skew allowance: still accepted.
        let just = with(&json!({"exp": now() - 1}));
        check(&sign(&just), &keys(), &expect()).unwrap();
    }

    #[test]
    fn refuses_a_token_not_yet_valid() {
        let later = with(&json!({"nbf": now() + i64::try_from(LEEWAY.as_secs()).unwrap() + 60}));
        assert!(invalid(&check(&sign(&later), &keys(), &expect())));
        // Within the clock skew allowance: accepted.
        let soon = with(&json!({"nbf": now() + 1}));
        check(&sign(&soon), &keys(), &expect()).unwrap();
    }

    #[test]
    fn requires_exp_iss_aud_and_sub() {
        for claim in ["exp", "iss", "aud", "sub"] {
            let missing = with(&json!({claim: null}));
            assert!(
                invalid(&check(&sign(&missing), &keys(), &expect())),
                "accepted without {claim}"
            );
        }
    }

    #[test]
    fn reports_an_unknown_key() {
        let token = reheader(&sign(&claims()), &json!({"alg": "EdDSA", "kid": "b"}));
        assert_eq!(
            check(&token, &keys(), &expect()),
            Err(CheckError::UnknownKey(Some("b".into())))
        );
        // No keys at all: the same.
        assert_eq!(
            check(&sign(&claims()), &JwkSet { keys: Vec::new() }, &expect()),
            Err(CheckError::UnknownKey(Some("a".into())))
        );
        // No key id: invalid, there is nothing to fetch.
        let no_kid = reheader(&sign(&claims()), &json!({"alg": "EdDSA"}));
        assert!(invalid(&check(&no_kid, &keys(), &expect())));
        assert!(invalid(&check("not a token", &keys(), &expect())));
    }

    #[test]
    fn invalid_quotes_no_text_of_the_token() {
        let part = |text: &[u8]| URL_SAFE_NO_PAD.encode(text);
        for (token, why) in [
            (
                format!("{}.a.b", part(br#"{"alg":"hunter2","kid":"a"}"#)),
                "JSON error",
            ),
            (format!("{}.a.b", part(br#""hunter2""#)), "JSON error"),
            ("hunter2!.a.b".to_owned(), "Base64 error"),
            (format!("{}!", sign(&claims())), "Base64 error"),
            ("hunter2".to_owned(), "InvalidToken"),
        ] {
            assert_eq!(
                check(&token, &keys(), &expect()),
                Err(CheckError::Invalid(why.to_owned())),
                "{token}"
            );
        }
    }

    #[test]
    fn reads_scopes() {
        let mut claims = Claims::new();
        assert_eq!(scopes(&claims).count(), 0);
        claims.insert("scope".into(), json!(42));
        assert_eq!(scopes(&claims).count(), 0);
        claims.insert(
            "scope".into(),
            json!(" postgres-a:ledger  sts:policy-read "),
        );
        assert_eq!(
            scopes(&claims).collect::<Vec<_>>(),
            ["postgres-a:ledger", "sts:policy-read"]
        );
    }

    /// A key set of one JWK.
    fn one(jwk: &Value) -> JwkSet {
        serde_json::from_value(json!({ "keys": [jwk] })).unwrap()
    }

    /// The Ed25519 key without `alg`.
    fn okp_without_alg() -> JwkSet {
        one(&json!({"kty": "OKP", "crv": "Ed25519", "kid": "a", "x": PUBLIC_X}))
    }

    #[test]
    fn refuses_a_key_of_another_type_when_the_key_names_no_algorithm() {
        // Without `alg`, the key's type decides; an Ed25519 key verifies no
        // ES256 or RS256 token.
        check(&sign(&claims()), &okp_without_alg(), &expect()).unwrap();
        for alg in ["ES256", "RS256"] {
            let token = reheader(&sign(&claims()), &json!({"alg": alg, "kid": "a"}));
            assert!(
                invalid(&check(&token, &okp_without_alg(), &expect())),
                "accepted {alg}"
            );
        }
    }

    #[test]
    fn refuses_alg_none() {
        let token = sign(&claims());
        let unsigned = reheader(&token, &json!({"alg": "none", "kid": "a"}));
        assert!(invalid(&check(&unsigned, &keys(), &expect())));
        // Without the signature too.
        let (rest, _) = unsigned.rsplit_once('.').unwrap();
        assert!(invalid(&check(&format!("{rest}."), &keys(), &expect())));
        assert!(invalid(&check(rest, &keys(), &expect())));
    }

    #[test]
    fn refuses_an_algorithm_outside_algorithms_even_if_expected() {
        let token = reheader(&sign(&claims()), &json!({"alg": "HS256", "kid": "a"}));
        let hmac = one(&json!({"kty": "oct", "alg": "HS256", "kid": "a", "k": "c2VjcmV0"}));
        let expect = expect().with_algorithms([Algorithm::HS256]);
        assert!(invalid(&key_id(&token, &expect)));
        assert!(invalid(&check(&token, &hmac, &expect)));
    }

    #[test]
    fn key_id_reads_the_header_only() {
        assert_eq!(key_id(&sign(&claims()), &expect()), Ok("a".into()));
        // Expired and for another audience: the header is still fine.
        let other = with(&json!({"aud": "other", "exp": 0}));
        assert_eq!(key_id(&sign(&other), &expect()), Ok("a".into()));
        let es256_only = expect().with_algorithms([Algorithm::ES256]);
        assert!(invalid(&key_id(&sign(&claims()), &es256_only)));
        let no_kid = reheader(&sign(&claims()), &json!({"alg": "EdDSA"}));
        assert!(invalid(&key_id(&no_kid, &expect())));
        assert!(invalid(&key_id("not a token", &expect())));
    }

    /// `claims()` signed with `alg` and `key`, the key id `a`.
    fn sign_alg(alg: Algorithm, key: &EncodingKey) -> String {
        let mut header = Header::new(alg);
        header.kid = Some("a".into());
        jsonwebtoken::encode(&header, &claims(), key).unwrap()
    }

    #[test]
    fn accepts_es256_and_rs256() {
        let ec = one(&json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "a", "x": EC_X, "y": EC_Y,
        }));
        let es256 = sign_alg(
            Algorithm::ES256,
            &EncodingKey::from_ec_pem(EC_PEM.as_bytes()).unwrap(),
        );
        assert_eq!(check(&es256, &ec, &expect()).unwrap()["sub"], "x");

        let rsa = one(&json!({"kty": "RSA", "alg": "RS256", "kid": "a", "n": RSA_N, "e": "AQAB"}));
        let rs256 = sign_alg(
            Algorithm::RS256,
            &EncodingKey::from_rsa_pem(RSA_PEM.as_bytes()).unwrap(),
        );
        assert_eq!(check(&rs256, &rsa, &expect()).unwrap()["sub"], "x");

        // Each with the other's key: the algorithms differ.
        assert!(invalid(&check(&es256, &rsa, &expect())));
        assert!(invalid(&check(&rs256, &ec, &expect())));
        // Not expected by the caller.
        let eddsa_only = expect().with_algorithms([Algorithm::EdDSA]);
        assert!(invalid(&check(&es256, &ec, &eddsa_only)));
    }

    /// The P-384 key, as an issuer that signs with P-384 publishes it.
    fn p384(alg: Option<&str>) -> JwkSet {
        let mut jwk = json!({
            "kty": "EC", "crv": "P-384", "kid": "a", "x": P384_X, "y": P384_Y,
        });
        if let Some(alg) = alg {
            jwk["alg"] = json!(alg);
        }
        one(&jwk)
    }

    fn es384() -> String {
        sign_alg(
            Algorithm::ES384,
            &EncodingKey::from_ec_pem(P384_PEM.as_bytes()).unwrap(),
        )
    }

    #[test]
    fn accepts_es384_only_when_expected() {
        let token = es384();
        // Not by default.
        assert!(invalid(&key_id(&token, &expect())));
        assert!(invalid(&check(&token, &p384(Some("ES384")), &expect())));
        // Asked for: with `alg` and without it (the key's curve decides).
        let expect = expect().with_algorithms([Algorithm::EdDSA, Algorithm::ES384]);
        assert_eq!(key_id(&token, &expect), Ok("a".into()));
        assert_eq!(
            check(&token, &p384(Some("ES384")), &expect).unwrap()["sub"],
            "x"
        );
        assert_eq!(check(&token, &p384(None), &expect).unwrap()["sub"], "x");
        // EdDSA still, with its key.
        assert_eq!(
            check(&sign(&claims()), &keys(), &expect).unwrap()["sub"],
            "x"
        );
    }

    #[test]
    fn refuses_es384_with_another_key() {
        let all = expect().with_algorithms(SUPPORTED);
        // A P-384 key published for ES256 (or a P-256 key) verifies no
        // ES384 token, nor the Ed25519 key.
        let token = es384();
        assert!(invalid(&check(&token, &p384(Some("ES256")), &all)));
        let p256 = one(&json!({
            "kty": "EC", "crv": "P-256", "kid": "a", "x": EC_X, "y": EC_Y,
        }));
        assert!(invalid(&check(&token, &p256, &all)));
        assert!(invalid(&check(&token, &okp_without_alg(), &all)));
        // An EdDSA token claiming ES384 with the P-384 key.
        let claimed = reheader(&sign(&claims()), &json!({"alg": "ES384", "kid": "a"}));
        assert!(invalid(&check(&claimed, &p384(Some("ES384")), &all)));
        // An EdDSA or ES256 token with the P-384 key, labelled or not.
        let eddsa = sign(&claims());
        assert!(invalid(&check(&eddsa, &p384(Some("ES384")), &all)));
        assert!(invalid(&check(&eddsa, &p384(None), &all)));
        let es256 = sign_alg(
            Algorithm::ES256,
            &EncodingKey::from_ec_pem(EC_PEM.as_bytes()).unwrap(),
        );
        assert!(invalid(&check(&es256, &p384(None), &all)));
    }

    #[test]
    fn refuses_a_curve_other_than_the_tokens() {
        let all = expect().with_algorithms(SUPPORTED);
        // A P-256 key labelled ES384, and the ES384 token naming it.
        let p256 = one(&json!({
            "kty": "EC", "crv": "P-256", "alg": "ES384", "kid": "a", "x": EC_X, "y": EC_Y,
        }));
        let Err(CheckError::Invalid(message)) = check(&es384(), &p256, &all) else {
            panic!("accepted ES384 with a P-256 key");
        };
        assert!(message.contains("curve"), "{message}");
    }
}
