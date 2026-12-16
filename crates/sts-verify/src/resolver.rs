//! Fetching policies from the STS, for a service that accepts STS tokens.
//!
//! `GET <policies_url><id>` with the token that names the policy as the
//! bearer. The bytes are checked against the ID before anything in them is
//! believed, so the answer needs no trust in the connection beyond that the
//! token is not leaked to a stranger. A policy never changes, so it is
//! cached for good (bounded).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use thiserror::Error;

use crate::ids::{self, Kind};
use crate::policies::{MAX_BYTES, PolicyDoc};
use crate::verify::{BodyError, VerifierOptions, VerifyError, read_limited};

/// The most policies kept in memory.
const CACHED: usize = 1024;

#[derive(Debug, Error)]
pub enum ResolveError {
    /// The STS cannot be reached or answers with an error of its own.
    #[error("policy service unavailable: {0}")]
    Unavailable(String),
    /// The STS refused, or the answer is not the policy of that ID.
    #[error("policy refused: {0}")]
    Rejected(String),
}

#[derive(Default)]
struct Cache {
    by_id: HashMap<String, Arc<PolicyDoc>>,
    /// Oldest first, for eviction.
    order: VecDeque<String>,
}

/// Fetches and caches the policies of one STS.
pub struct PolicyClient {
    base: String,
    http: reqwest::Client,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for PolicyClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl PolicyClient {
    /// For the STS of `options` (its CA file and user agent; the bearer
    /// file is not used): policies from `policies_url`, or
    /// `<issuer>/policies/` when `None`.
    ///
    /// # Errors
    ///
    /// The CA file cannot be read, or the HTTP client cannot be built.
    pub fn new(
        options: &VerifierOptions,
        policies_url: Option<&str>,
    ) -> Result<PolicyClient, VerifyError> {
        let http = options.http_client()?;
        let base = policies_url.map_or_else(
            || format!("{}/policies/", options.issuer.trim_end_matches('/')),
            str::to_string,
        );
        Ok(PolicyClient {
            base: if base.ends_with('/') {
                base
            } else {
                format!("{base}/")
            },
            http,
            cache: Mutex::new(Cache::default()),
        })
    }

    fn cached(&self, id: &str) -> Option<Arc<PolicyDoc>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_id
            .get(id)
            .cloned()
    }

    fn remember(&self, id: &str, doc: &Arc<PolicyDoc>) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache
            .by_id
            .insert(id.to_string(), Arc::clone(doc))
            .is_none()
        {
            cache.order.push_back(id.to_string());
            while cache.order.len() > CACHED {
                if let Some(oldest) = cache.order.pop_front() {
                    cache.by_id.remove(&oldest);
                }
            }
        }
    }

    /// The policy `id`, from the cache or from the STS, where `token` (the
    /// STS token that names it) proves the right to read it.
    ///
    /// # Errors
    ///
    /// [`ResolveError::Unavailable`] when the STS cannot be reached or fails;
    /// [`ResolveError::Rejected`] when it refuses, or the bytes it sends are
    /// not the policy of `id`.
    pub async fn get(&self, id: &str, token: &str) -> Result<Arc<PolicyDoc>, ResolveError> {
        // The ID goes into a URL: only a well-formed one does.
        ids::check(Kind::Policy, id).map_err(|e| ResolveError::Rejected(e.to_string()))?;
        if let Some(doc) = self.cached(id) {
            return Ok(doc);
        }
        let unavailable = |e: &dyn std::fmt::Display| ResolveError::Unavailable(e.to_string());
        let response = self
            .http
            .get(format!("{}{id}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| unavailable(&e))?;
        let status = response.status();
        if status.is_client_error() {
            return Err(ResolveError::Rejected(format!("HTTP {status}")));
        }
        if !status.is_success() {
            return Err(ResolveError::Unavailable(format!("HTTP {status}")));
        }
        let bytes = read_limited(response, MAX_BYTES)
            .await
            .map_err(|e| match e {
                BodyError::TooLarge => ResolveError::Rejected("policy too large".into()),
                BodyError::Read(e) => unavailable(&e),
            })?;
        let doc = Arc::new(
            PolicyDoc::parse_verified(id, &bytes)
                .map_err(|e| ResolveError::Rejected(e.to_string()))?,
        );
        self.remember(id, &doc);
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;

    use super::*;
    use crate::policies::ResourceGrant;

    fn doc(identifier: &str) -> PolicyDoc {
        PolicyDoc::new([ResourceGrant {
            kind: "attic/cache".into(),
            identifier: identifier.into(),
            actions: ["pull".to_string()].into(),
        }])
        .unwrap()
    }

    /// A fake STS answering every policy request with `status` and `body`;
    /// counts requests and records the last `Authorization` header.
    struct Fake {
        url: String,
        requests: Arc<AtomicUsize>,
        bearer: Arc<Mutex<Option<String>>>,
    }

    async fn fake(status: StatusCode, body: Vec<u8>) -> Fake {
        type Shared = (
            StatusCode,
            Vec<u8>,
            Arc<AtomicUsize>,
            Arc<Mutex<Option<String>>>,
        );
        let requests = Arc::new(AtomicUsize::new(0));
        let bearer = Arc::new(Mutex::new(None));
        let state: Arc<Shared> =
            Arc::new((status, body, Arc::clone(&requests), Arc::clone(&bearer)));
        let router = Router::new()
            .route(
                "/policies/{id}",
                get(
                    |State(s): State<Arc<Shared>>, headers: HeaderMap| async move {
                        s.2.fetch_add(1, Ordering::SeqCst);
                        *s.3.lock().unwrap() = headers
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string());
                        (s.0, s.1.clone())
                    },
                ),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, router).into_future());
        Fake {
            url,
            requests,
            bearer,
        }
    }

    fn options() -> VerifierOptions {
        VerifierOptions::new("https://sts.test", "attic")
    }

    fn client(fake: &Fake) -> PolicyClient {
        PolicyClient::new(&options(), Some(&format!("{}/policies", fake.url))).unwrap()
    }

    #[tokio::test]
    async fn fetches_once_with_the_bearer_and_caches() {
        let policy = doc("main");
        let fake = fake(StatusCode::OK, policy.canonical()).await;
        let client = client(&fake);
        let first = client.get(&policy.id(), "the-token").await.unwrap();
        assert_eq!(*first, policy);
        assert_eq!(
            fake.bearer.lock().unwrap().as_deref(),
            Some("Bearer the-token")
        );
        let second = client.get(&policy.id(), "another-token").await.unwrap();
        assert_eq!(*second, policy);
        assert_eq!(fake.requests.load(Ordering::SeqCst), 1, "cached for good");
    }

    #[tokio::test]
    async fn bytes_must_hash_to_the_id() {
        // The service answers with another policy's bytes: refused, and not
        // remembered under the ID that was asked for.
        let asked = doc("main");
        let fake = fake(StatusCode::OK, doc("other").canonical()).await;
        let client = client(&fake);
        for _ in 0..2 {
            assert!(matches!(
                client.get(&asked.id(), "t").await,
                Err(ResolveError::Rejected(_))
            ));
        }
        assert_eq!(fake.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn refusals_and_failures_are_told_apart() {
        let id = doc("main").id();
        for (status, refused) in [
            (StatusCode::UNAUTHORIZED, true),
            (StatusCode::FORBIDDEN, true),
            (StatusCode::NOT_FOUND, true),
            (StatusCode::SERVICE_UNAVAILABLE, false),
            (StatusCode::INTERNAL_SERVER_ERROR, false),
        ] {
            let fake = fake(status, Vec::new()).await;
            let result = client(&fake).get(&id, "t").await;
            assert_eq!(
                matches!(result, Err(ResolveError::Rejected(_))),
                refused,
                "{status}: {result:?}"
            );
            assert!(result.is_err());
        }
        // Nobody home.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/policies", listener.local_addr().unwrap());
        drop(listener);
        let unreachable = PolicyClient::new(&options(), Some(&url)).unwrap();
        assert!(matches!(
            unreachable.get(&id, "t").await,
            Err(ResolveError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn malformed_ids_never_reach_the_network() {
        let fake = fake(StatusCode::OK, Vec::new()).await;
        let client = client(&fake);
        for id in [
            "",
            "nonsense",
            "tbpr1-x",
            "../keys",
            "tbss1-00000000000000000000000000",
        ] {
            assert!(
                matches!(client.get(id, "t").await, Err(ResolveError::Rejected(_))),
                "{id}"
            );
        }
        assert_eq!(fake.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_cache_is_bounded_oldest_first() {
        let fake = fake(StatusCode::OK, Vec::new()).await;
        let client = client(&fake);
        let policy = Arc::new(doc("main"));
        for i in 0..=CACHED {
            client.remember(&format!("id-{i}"), &policy);
        }
        assert!(client.cached("id-0").is_none(), "the oldest is gone");
        assert!(client.cached("id-1").is_some());
        assert!(client.cached(&format!("id-{CACHED}")).is_some());
        // Remembering an ID again does not grow the queue.
        client.remember("id-1", &policy);
        assert_eq!(client.cache.lock().unwrap().order.len(), CACHED);
    }

    #[test]
    fn the_default_url_is_under_the_issuer() {
        let options = VerifierOptions::new("https://sts.example.org", "attic");
        assert_eq!(
            PolicyClient::new(&options, None).unwrap().base,
            "https://sts.example.org/policies/"
        );
    }
}
