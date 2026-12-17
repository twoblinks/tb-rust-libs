//! A person's session from a bearer token of an STS rather than a login:
//! for programs and headless browsers, which send the person's token for
//! the service's audience with each request.
//!
//! The token is checked by sts-verify (the STS's signature, `iss`, `aud`,
//! `exp`, `nbf`), must name a person (`sub` `user:<Rauthy's user ID>`) and
//! must hold the service's scope, which the STS gives people with the
//! Rauthy role of that name. The session is the person's, with the same
//! `sub` as their login's, so a service's logs and limits per person count
//! both together.

use http::HeaderValue;
use sts_verify::Claims;
/// sts-verify's verifier, its options and errors, so that a service
/// names no sts-verify of its own.
pub use sts_verify::verify::{Verifier, VerifierOptions, VerifyError};

use crate::{Session, SessionError};

/// The STS's `sub` of a person: `user:` and Rauthy's user ID.
const PERSON: &str = "user:";

/// Checks the bearer tokens of one STS for one audience and scope.
#[derive(Debug)]
pub struct Bearer {
    verifier: Verifier,
    scope: String,
}

impl Bearer {
    /// Tokens of the STS `issuer` for `audience`, which must hold `scope`;
    /// the STS's keys are found by discovery, with `user_agent`. Fetches
    /// nothing yet.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built.
    ///
    /// # Panics
    ///
    /// `scope` is empty or has white space: no token could hold it.
    pub fn new(
        issuer: &str,
        audience: &str,
        scope: &str,
        user_agent: &str,
    ) -> Result<Bearer, VerifyError> {
        let mut options = VerifierOptions::new(issuer, audience);
        user_agent.clone_into(&mut options.user_agent);
        Ok(Bearer::with_verifier(Verifier::new(&options)?, scope))
    }

    /// With a verifier made elsewhere (other options; tests: keys from a
    /// `KeySource`).
    ///
    /// # Panics
    ///
    /// `scope` is empty or has white space: no token could hold it.
    #[must_use]
    pub fn with_verifier(verifier: Verifier, scope: &str) -> Bearer {
        assert!(
            !scope.is_empty() && !scope.contains(char::is_whitespace),
            "a bearer scope is one non-empty word"
        );
        Bearer {
            verifier,
            scope: scope.to_owned(),
        }
    }

    /// The person of a bearer token, as a session: their `sub` (without
    /// `user:`), the token's `exp`, no name, email or roles.
    ///
    /// # Errors
    ///
    /// [`SessionError::Invalid`] for a token the verifier refuses or one
    /// that names no person; [`SessionError::Forbidden`] without the
    /// scope; [`SessionError::Unavailable`] when the STS's keys cannot be
    /// fetched.
    pub async fn session(&self, token: &str) -> Result<Session, SessionError> {
        let claims = self.verifier.verify(token).await.map_err(|e| match e {
            VerifyError::Unavailable { .. } => SessionError::Unavailable(e.to_string()),
            e => SessionError::Invalid(e.to_string()),
        })?;
        let Some(sub) = text(&claims, "sub")
            .strip_prefix(PERSON)
            .filter(|s| !s.is_empty())
        else {
            return Err(SessionError::Invalid("the token names no person".into()));
        };
        let sub = sub.to_owned();
        if !text(&claims, "scope")
            .split_whitespace()
            .any(|s| s == self.scope)
        {
            return Err(SessionError::Forbidden { sub });
        }
        let expires = claims
            .get("exp")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| SessionError::Invalid("no exp".into()))?;
        Ok(Session {
            sub,
            name: None,
            preferred_username: None,
            email: None,
            expires,
            roles: Vec::new(),
            groups: Vec::new(),
            has_sid: false,
        })
    }
}

fn text<'a>(claims: &'a Claims, claim: &str) -> &'a str {
    claims.get(claim).and_then(|v| v.as_str()).unwrap_or("")
}

/// The bearer token of an `Authorization` header's value: `Some` for
/// `Bearer <token>`, the scheme in any case (RFC 9110, section 11.1),
/// `None` for anything else.
#[must_use]
pub fn token(value: &HeaderValue) -> Option<&str> {
    // Split by hand: `http` has no parser for credentials; the scheme is a
    // token without spaces, then at least one space.
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use sts_verify::verify::{KeySource, KeysFuture};

    use super::*;

    const ISSUER: &str = "https://sts.test";
    const AUDIENCE: &str = "app";
    const SCOPE: &str = "app:use";
    /// A key for tests only, and its public half's `x`.
    const KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHcOf53ZsYEQlV3gojnKPSPoVEa28FXv8j1+EkKUrRZn
-----END PRIVATE KEY-----
";
    const KEY_X: &str = "KJfoZRtsevJgNJeRKK53zbU3UGtICR71GmFbJCYcJQ8";

    #[derive(Debug)]
    struct TestKeys;

    impl KeySource for TestKeys {
        fn keys(&self) -> KeysFuture<'_> {
            Box::pin(async {
                serde_json::from_value::<JwkSet>(serde_json::json!({"keys": [{
                    "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "sts", "x": KEY_X,
                }]}))
                .map_err(|e| e.to_string())
            })
        }
    }

    #[derive(Debug)]
    struct NoKeys;

    impl KeySource for NoKeys {
        fn keys(&self) -> KeysFuture<'_> {
            Box::pin(async { Err("connection refused".to_owned()) })
        }
    }

    fn bearer() -> Bearer {
        Bearer::with_verifier(
            Verifier::with_source(ISSUER, AUDIENCE, Arc::new(TestKeys)),
            SCOPE,
        )
    }

    fn token_with(claims: &serde_json::Value) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut all = serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": "user:u-1", "scope": SCOPE,
            "iat": now, "nbf": now, "exp": now + 300,
        });
        for (k, v) in claims.as_object().unwrap() {
            all[k] = v.clone();
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("sts".into());
        let key = EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, &all, &key).unwrap()
    }

    #[tokio::test]
    async fn the_person() {
        let session = bearer()
            .session(&token_with(
                &serde_json::json!({"scope": "app:use other:x"}),
            ))
            .await
            .unwrap();
        assert_eq!(session.sub, "u-1");
        assert!(session.name.is_none() && session.email.is_none());
        assert!(session.expires > 0);
    }

    #[tokio::test]
    async fn refused() {
        let invalid = |claims: serde_json::Value| async move {
            matches!(
                bearer().session(&token_with(&claims)).await,
                Err(SessionError::Invalid(_))
            )
        };
        for claims in [
            serde_json::json!({"aud": "other"}),
            serde_json::json!({"iss": "https://other.test"}),
            serde_json::json!({"exp": 1000, "nbf": 900, "iat": 900}),
            serde_json::json!({"sub": "k8s:cluster:app:app"}),
            serde_json::json!({"sub": "user:"}),
        ] {
            assert!(invalid(claims.clone()).await, "{claims}");
        }
        let mut forged = token_with(&serde_json::json!({}));
        forged.pop();
        assert!(matches!(
            bearer().session(&forged).await,
            Err(SessionError::Invalid(_))
        ));
        for scope in ["", "other:use", "app:usex", "app:admin"] {
            assert!(
                matches!(
                    bearer()
                        .session(&token_with(&serde_json::json!({"scope": scope})))
                        .await,
                    Err(SessionError::Forbidden { sub }) if sub == "u-1"
                ),
                "{scope:?}"
            );
        }
        let unreachable = Bearer::with_verifier(
            Verifier::with_source(ISSUER, AUDIENCE, Arc::new(NoKeys)),
            SCOPE,
        );
        assert!(matches!(
            unreachable
                .session(&token_with(&serde_json::json!({})))
                .await,
            Err(SessionError::Unavailable(_))
        ));
    }

    #[test]
    #[should_panic(expected = "one non-empty word")]
    fn an_empty_scope() {
        let _ = Bearer::with_verifier(
            Verifier::with_source(ISSUER, AUDIENCE, Arc::new(TestKeys)),
            "",
        );
    }

    #[test]
    fn reads_the_header() {
        assert_eq!(token(&HeaderValue::from_static("Bearer abc")), Some("abc"));
        assert_eq!(token(&HeaderValue::from_static("Basic abc")), None);
        assert_eq!(token(&HeaderValue::from_static("Bearer ")), None);
        assert_eq!(token(&HeaderValue::from_static("Bearer")), None);
        assert_eq!(token(&HeaderValue::from_static("Bearerabc")), None);
        assert_eq!(token(&HeaderValue::from_static("xBearer abc")), None);
        // The scheme in any case (RFC 9110).
        for value in ["bearer abc", "BEARER abc", "bEaReR  abc "] {
            assert_eq!(
                token(&HeaderValue::from_static(value)),
                Some("abc"),
                "{value}"
            );
        }
    }
}
