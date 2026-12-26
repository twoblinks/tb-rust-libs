//! Verifies tokens of one OIDC issuer against its published keys (JWKS).
//!
//! Keys are fetched on first use, refreshed when older than an hour, and
//! fetched again when a token names an unknown key id, at most every 5 s
//! after a successful fetch.
//!
//! One task fetches at a time. While it refreshes old keys, the other
//! tokens are checked with the cached keys without waiting; a token that
//! needs the result (no keys cached, an unknown key id) waits for that
//! fetch instead of starting another one. After a failed fetch, the next
//! one waits 2 s, doubling with each failure in a row up to 30 s, or up to
//! 10 s while no keys are cached (every token fails then, so recovery
//! matters more than sparing the issuer). Until then, tokens are checked
//! with the cached keys, or fail with [`VerifyError::Unavailable`] when
//! there are none or the token names a key id they lack. When the issuer
//! is unreachable, the cached keys keep working.
//!
//! A fetch whose request is cancelled (the client went away) counts as
//! failed when it ran for 2 s or more: a healthy issuer answers much
//! sooner, so it is slow or hangs. Cancelled earlier, it proves nothing
//! about the issuer: nothing is recorded, and the next task that needs
//! keys fetches.
//!
//! The URLs in the configuration are fetched as they are. A URL that the
//! issuer names, the `jwks_uri` of its discovery document or a redirect,
//! must be https, unless the issuer itself is configured with plain http
//! (a test's). A discovery document or key set larger than 1 MiB is
//! refused.
//!
//! Instead of fetching them by URL, a verifier can take its keys from a
//! [`KeySource`] that its user provides (the STS reads keys that the
//! issuer's hosts published to it). Those are read again every minute.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use sts_check::{CheckError, Expect, find};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::Claims;

/// Keys older than this are fetched again before use.
const KEY_LIFETIME: Duration = Duration::from_secs(3600);
/// The same for keys of a [`KeySource`]: reading them is cheap.
const SOURCE_KEY_LIFETIME: Duration = Duration::from_secs(60);
/// Minimum time between fetches caused by unknown key ids. Short, so a new
/// STS key is accepted soon after it is published (`publish_delay`).
const UNKNOWN_KEY_REFETCH: Duration = Duration::from_secs(5);
/// Wait after a failed fetch; doubled with each failure in a row, up to
/// [`RETRY_MAX`], or [`RETRY_MAX_WITHOUT_KEYS`] while no keys are cached.
const RETRY_FIRST: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
const RETRY_MAX_WITHOUT_KEYS: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The most bytes read of a discovery document or key set, which take a
/// few KiB.
const MAX_BODY: usize = 1 << 20;
/// The most redirects followed for one request.
const MAX_REDIRECTS: usize = 5;
/// A cancelled fetch that ran this long counts as failed. A healthy issuer
/// answers much sooner.
const CANCELLED_AS_FAILED: Duration = Duration::from_secs(2);

/// An OIDC issuer whose tokens are accepted, and how its keys are fetched.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerifierOptions {
    /// Expected `iss` claim, compared exactly.
    pub issuer: String,
    /// Expected `aud` claim (the token must contain it).
    pub audience: String,
    /// Where the keys are published. Default: `jwks_uri` from
    /// `<issuer>/.well-known/openid-configuration`.
    pub jwks_url: Option<String>,
    /// PEM file with extra CA certificates for the issuer, for example the
    /// Kubernetes API server's.
    pub ca_file: Option<PathBuf>,
    /// File with a bearer token to send when fetching discovery and keys,
    /// for example the pod's own service-account token.
    pub bearer_token_file: Option<PathBuf>,
    /// The `User-Agent` of every request. Default: `sts-verify/<version>`.
    pub user_agent: String,
    /// The signature algorithms accepted, of [`sts_check::SUPPORTED`].
    /// Default: [`sts_check::ALGORITHMS`].
    pub algorithms: Vec<Algorithm>,
}

impl VerifierOptions {
    /// Tokens of `issuer` for `audience`, keys found by discovery, the
    /// default trusted roots.
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> VerifierOptions {
        VerifierOptions {
            issuer: issuer.into(),
            audience: audience.into(),
            jwks_url: None,
            ca_file: None,
            bearer_token_file: None,
            user_agent: concat!("sts-verify/", env!("CARGO_PKG_VERSION")).into(),
            algorithms: sts_check::ALGORITHMS.to_vec(),
        }
    }

    /// The OIDC discovery document.
    #[must_use]
    pub fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        )
    }

    /// Whether the issuer is configured with plain http, as a test's is:
    /// then the URLs it names may use plain http too.
    fn plain_http(&self) -> bool {
        reqwest::Url::parse(&self.issuer).is_ok_and(|url| url.scheme() == "http")
    }

    /// The HTTP client for this issuer: its trusted roots, no proxy, a
    /// timeout, and redirects only to https (or plain http, where the
    /// issuer uses it).
    pub(crate) fn http_client(&self) -> Result<reqwest::Client, VerifyError> {
        crate::init_crypto();
        let extra = match &self.ca_file {
            Some(ca_file) => vec![read(ca_file)?],
            None => Vec::new(),
        };
        let plain_http = self.plain_http();
        let redirect = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if allowed(attempt.url(), plain_http) {
                attempt.follow()
            } else {
                attempt.error("a redirect to a URL that is not https")
            }
        });
        Ok(reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .no_proxy()
            .redirect(redirect)
            .user_agent(&self.user_agent)
            .tls_certs_only(crate::trusted_roots(&extra)?)
            .build()?)
    }
}

/// Whether a URL that the issuer named (in its discovery document or a
/// redirect) may be fetched: https, or plain http where the configured
/// issuer uses it. URLs in the configuration are fetched as they are.
fn allowed(url: &reqwest::Url, plain_http: bool) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => plain_http,
        _ => false,
    }
}

/// Why a body was not read.
pub(crate) enum BodyError {
    /// Longer than the limit.
    TooLarge,
    Read(reqwest::Error),
}

/// The body of `response`, at most `limit` bytes.
pub(crate) async fn read_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, BodyError> {
    if response
        .content_length()
        .is_some_and(|n| n > u64::try_from(limit).unwrap_or(u64::MAX))
    {
        return Err(BodyError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BodyError::Read)? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug, Error)]
pub enum VerifyError {
    /// The token is not acceptable. The message is for the log, not the
    /// client; it holds no text that the token's sender chose, at most the
    /// name of a known algorithm.
    #[error("invalid token: {0}")]
    Invalid(String),
    /// The token is ours and acceptable in every other respect, but its
    /// `exp` has passed: the sender's renewal is late. Unlike [`Invalid`],
    /// trying again with a renewed token will work.
    ///
    /// [`Invalid`]: VerifyError::Invalid
    #[error("the token has expired")]
    Expired,
    /// The token names a key the issuer does not publish. The message
    /// quotes the key id, which the sender chose.
    #[error("unknown key id {0:?}")]
    UnknownKey(Option<String>),
    /// The issuer's keys could not be fetched: none are cached, or the
    /// token names a key id they lack.
    #[error("cannot fetch keys of {issuer}: {problem}")]
    Unavailable { issuer: String, problem: String },
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("HTTP client: {0}")]
    Client(#[from] reqwest::Error),
}

impl From<jsonwebtoken::errors::Error> for VerifyError {
    fn from(e: jsonwebtoken::errors::Error) -> Self {
        CheckError::from(e).into()
    }
}

impl From<CheckError> for VerifyError {
    fn from(e: CheckError) -> Self {
        match e {
            CheckError::Invalid(problem) => VerifyError::Invalid(problem),
            CheckError::Expired => VerifyError::Expired,
            CheckError::UnknownKey(kid) => VerifyError::UnknownKey(kid),
        }
    }
}

/// What [`KeySource::keys`] returns.
pub type KeysFuture<'a> = Pin<Box<dyn Future<Output = Result<JwkSet, String>> + Send + 'a>>;

/// Where a verifier gets its keys when they are not fetched by URL.
///
/// [`Verifier::with_source`] asks for the keys on first use, when its copy
/// is older than a minute, and on an unknown key id (at most every 5 s
/// after a successful answer). After an error it waits before asking
/// again, as after a failed fetch (module documentation). An error keeps
/// the cached keys in use; its text goes into [`VerifyError::Unavailable`].
/// The source checks the keys it hands out: the verifier uses them as they
/// are.
pub trait KeySource: Send + Sync + fmt::Debug {
    /// The issuer's current keys.
    fn keys(&self) -> KeysFuture<'_>;
}

/// Verifies tokens of one issuer: [`sts_check::check`] with the issuer's
/// keys, which it fetches and caches.
pub struct Verifier {
    /// The issuer, the audience, the algorithms.
    expect: Expect,
    source: Source,
    /// Keys older than this are fetched again: [`KEY_LIFETIME`] or
    /// [`SOURCE_KEY_LIFETIME`].
    lifetime: Duration,
    /// Never held across an `.await`, so tokens are not held up by a fetch.
    cache: std::sync::Mutex<KeyCache>,
    /// Held while the keys are fetched: one fetch at a time. Holds the
    /// `jwks_uri` that discovery found, when not configured.
    fetching: Mutex<Option<String>>,
    clock: Clock,
}

/// The time, which tests move forward.
#[derive(Default)]
struct Clock {
    #[cfg(test)]
    offset: std::sync::Mutex<Duration>,
}

#[cfg(not(test))]
impl Clock {
    #[expect(clippy::unused_self, reason = "the test build's uses it")]
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
impl Clock {
    fn now(&self) -> Instant {
        Instant::now() + *self.offset.lock().unwrap()
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

/// How a verifier gets its keys.
enum Source {
    /// By HTTP, from `jwks_url` or the discovery document.
    Fetch {
        discovery_url: String,
        jwks_url: Option<String>,
        bearer: Option<SecretString>,
        http: reqwest::Client,
        /// Whether discovery may name a plain http `jwks_uri`.
        plain_http: bool,
    },
    /// From its user.
    External(Arc<dyn KeySource>),
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("issuer", &self.expect.issuer)
            .field("audience", &self.expect.audience)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct KeyCache {
    keys: Option<Arc<JwkSet>>,
    /// The last successful fetch.
    fetched: Option<Instant>,
    /// The failures since then.
    failure: Option<Failure>,
    /// Fetches that ended, successful or not: tells a task that waited for
    /// the fetch lock that another task fetched meanwhile.
    attempts: u64,
    /// Calls of [`Verifier::expire_keys`]: keys of a fetch that started
    /// before one count as old.
    expired: u64,
}

/// Failed fetches in a row.
struct Failure {
    /// The last one.
    at: Instant,
    count: u32,
    problem: String,
}

impl KeyCache {
    /// Whether a fetch may start at `now`: no failure, or its wait is over.
    fn retry_due(&self, now: Instant) -> bool {
        self.failure.as_ref().is_none_or(|f| {
            now.saturating_duration_since(f.at) >= retry_delay(f.count, self.keys.is_some())
        })
    }
}

/// How long to wait after `failures` failed fetches in a row.
fn retry_delay(failures: u32, keys_cached: bool) -> Duration {
    let max = if keys_cached {
        RETRY_MAX
    } else {
        RETRY_MAX_WITHOUT_KEYS
    };
    RETRY_FIRST
        .saturating_mul(2u32.saturating_pow(failures.saturating_sub(1)))
        .min(max)
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

impl Verifier {
    /// Builds the HTTP client; fetches nothing yet.
    ///
    /// # Errors
    ///
    /// The CA or bearer token file cannot be read, or the CA file holds no
    /// valid certificate.
    pub fn new(options: &VerifierOptions) -> Result<Verifier, VerifyError> {
        let http = options.http_client()?;
        let bearer = match &options.bearer_token_file {
            Some(path) => Some(SecretString::from(
                String::from_utf8_lossy(&read(path)?).trim(),
            )),
            None => None,
        };
        Ok(Verifier {
            expect: Expect::new(&options.issuer, &options.audience)
                .with_algorithms(options.algorithms.iter().copied()),
            lifetime: KEY_LIFETIME,
            source: Source::Fetch {
                discovery_url: options.discovery_url(),
                jwks_url: options.jwks_url.clone(),
                bearer,
                http,
                plain_http: options.plain_http(),
            },
            cache: std::sync::Mutex::default(),
            fetching: Mutex::default(),
            clock: Clock::default(),
        })
    }

    /// A verifier of tokens of `issuer` for `audience` whose keys come from
    /// `source` instead of a URL. Fetches nothing yet.
    #[must_use]
    pub fn with_source(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        source: Arc<dyn KeySource>,
    ) -> Verifier {
        Verifier {
            expect: Expect::new(issuer, audience),
            source: Source::External(source),
            lifetime: SOURCE_KEY_LIFETIME,
            cache: std::sync::Mutex::default(),
            fetching: Mutex::default(),
            clock: Clock::default(),
        }
    }

    /// Reads the keys again on the next token, for example because the
    /// source changed, also within the wait after a failure. The keys read
    /// before stay in use if that fails.
    #[expect(clippy::unused_async, reason = "public API; callers await it")]
    pub async fn expire_keys(&self) {
        let mut cache = self.cache();
        cache.fetched = None;
        cache.failure = None;
        cache.expired += 1;
    }

    /// The `iss` this verifier accepts.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.expect.issuer
    }

    /// The `aud` this verifier requires.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.expect.audience
    }

    /// Fetches the keys now, so the first request does not wait. Waits for
    /// a fetch that is under way, then fetches again, also within the wait
    /// after a failure.
    ///
    /// # Errors
    ///
    /// Discovery or the key set cannot be fetched or parsed.
    pub async fn prefetch(&self) -> Result<(), VerifyError> {
        let mut fetching = self.fetching.lock().await;
        self.fetch_keys(&mut fetching, None).await
    }

    /// Makes sure that keys are at hand before a token arrives: fetches
    /// them when none are cached or the cached ones are old, unless a
    /// failed fetch was too recent, as [`Verifier::verify`] does. Cached
    /// keys stay in use if that fails.
    /// For a caller that must not get a token it cannot check.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Unavailable`] when the keys could not be fetched, or
    /// a failed fetch was too recent, and none are cached.
    pub async fn ensure_keys(&self) -> Result<(), VerifyError> {
        self.current().await.map(drop)
    }

    /// Checks signature, `iss`, `aud`, `exp` and `nbf`; returns the claims.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Invalid`] or [`VerifyError::UnknownKey`] when the token
    /// is not acceptable; [`VerifyError::Expired`] when only its `exp` has
    /// passed; [`VerifyError::Unavailable`] when the keys could not be
    /// fetched and none are cached, or the token names a key id they lack
    /// and fetching it failed or waits after a failure.
    pub async fn verify(&self, token: &str) -> Result<Claims, VerifyError> {
        // The header first: a token without an acceptable one fetches nothing.
        let kid = sts_check::key_id(token, &self.expect)?;

        let keys = self.current().await?;
        let jwk = match find(Some(&keys), &kid) {
            Some(jwk) => jwk.clone(),
            None => self.unknown_key(kid).await?,
        };

        Ok(sts_check::check(
            token,
            &JwkSet { keys: vec![jwk] },
            &self.expect,
        )?)
    }

    fn cache(&self) -> MutexGuard<'_, KeyCache> {
        // Nothing panics while holding it; the cache stays consistent.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keys to check a token with. Fetches them when none are cached
    /// or they are old, unless a failed fetch was too recent. With old keys
    /// cached, only one task fetches and the others use the old keys
    /// meanwhile.
    async fn current(&self) -> Result<Arc<JwkSet>, VerifyError> {
        let (keys, due, seen) = {
            let cache = self.cache();
            let now = self.clock.now();
            let old = cache
                .fetched
                .is_none_or(|t| now.saturating_duration_since(t) > self.lifetime);
            (
                cache.keys.clone(),
                old && cache.retry_due(now),
                cache.attempts,
            )
        };
        match (keys, due) {
            (Some(keys), false) => Ok(keys),
            (Some(keys), true) => {
                let Ok(mut fetching) = self.fetching.try_lock() else {
                    // Another task fetches.
                    return Ok(keys);
                };
                // A failure is logged by `fetch_keys`; these keys stay.
                let _ = self.fetch_keys(&mut fetching, Some(seen)).await;
                Ok(self.cache().keys.clone().unwrap_or(keys))
            }
            (None, false) => Err(self.last_failure(&self.cache())),
            (None, true) => {
                let mut fetching = self.fetching.lock().await;
                self.fetch_keys(&mut fetching, Some(seen)).await?;
                let cache = self.cache();
                cache.keys.clone().ok_or_else(|| self.last_failure(&cache))
            }
        }
    }

    /// The key a token names that the cached keys lack: fetched again at
    /// most every [`UNKNOWN_KEY_REFETCH`] after a successful fetch, and not
    /// while a failed one is too recent.
    async fn unknown_key(&self, kid: String) -> Result<Jwk, VerifyError> {
        let seen = {
            let cache = self.cache();
            // Another task may have fetched it since `current`.
            if let Some(jwk) = find(cache.keys.as_deref(), &kid) {
                return Ok(jwk.clone());
            }
            let recently = cache.fetched.is_some_and(|t| {
                self.clock.now().saturating_duration_since(t) < UNKNOWN_KEY_REFETCH
            });
            if recently {
                return Err(VerifyError::UnknownKey(Some(kid)));
            }
            if !cache.retry_due(self.clock.now()) {
                // The issuer may publish it: as when the fetch fails now.
                return Err(self.last_failure(&cache));
            }
            cache.attempts
        };
        // Waits for a fetch under way: it may bring the key.
        let mut fetching = self.fetching.lock().await;
        self.fetch_keys(&mut fetching, Some(seen)).await?;
        find(self.cache().keys.as_deref(), &kid)
            .cloned()
            .ok_or(VerifyError::UnknownKey(Some(kid)))
    }

    /// Fetches the keys and records the outcome. The caller holds the fetch
    /// lock (`discovered` is behind it). With `seen`, the number of fetches
    /// the caller saw before it waited for the lock: if another task
    /// fetched meanwhile, returns that fetch's outcome instead of fetching
    /// again.
    async fn fetch_keys(
        &self,
        discovered: &mut Option<String>,
        seen: Option<u64>,
    ) -> Result<(), VerifyError> {
        let expired = {
            let cache = self.cache();
            if let Some(seen) = seen
                && cache.attempts != seen
            {
                return match cache.failure {
                    None => Ok(()),
                    Some(_) => Err(self.last_failure(&cache)),
                };
            }
            cache.expired
        };

        // A fetch that is dropped (its request was cancelled): see the
        // module documentation.
        let mut cancelled = Cancelled {
            verifier: Some(self),
            started: self.clock.now(),
        };
        // Without the cache lock: tokens are checked meanwhile.
        let result = match &self.source {
            Source::Fetch {
                discovery_url,
                jwks_url,
                bearer,
                http,
                plain_http,
            } => {
                let fetch = Fetch {
                    http,
                    bearer: bearer.as_ref(),
                    plain_http: *plain_http,
                };
                self.fetch(&fetch, discovery_url, jwks_url.as_deref(), discovered)
                    .await
            }
            Source::External(source) => source.keys().await,
        };

        cancelled.verifier = None;
        let mut cache = self.cache();
        cache.attempts += 1;
        match result {
            Ok(keys) => {
                tracing::debug!(
                    issuer = self.expect.issuer,
                    count = keys.keys.len(),
                    "fetched keys"
                );
                cache.keys = Some(Arc::new(keys));
                // Expired meanwhile: these may predate the change, so the
                // next token reads them again.
                cache.fetched = (cache.expired == expired).then(|| self.clock.now());
                cache.failure = None;
                Ok(())
            }
            Err(problem) => {
                self.record_failure(&mut cache, problem);
                Err(self.last_failure(&cache))
            }
        }
    }

    /// Records a failed fetch; the caller counted it in `attempts`.
    fn record_failure(&self, cache: &mut KeyCache, problem: String) {
        let count = cache
            .failure
            .as_ref()
            .map_or(1, |f| f.count.saturating_add(1));
        let retry_in = retry_delay(count, cache.keys.is_some());
        tracing::warn!(
            issuer = self.expect.issuer,
            error = problem,
            failures = count,
            ?retry_in,
            cached_keys = cache.keys.is_some(),
            "cannot fetch keys"
        );
        cache.failure = Some(Failure {
            at: self.clock.now(),
            count,
            problem,
        });
    }

    /// [`VerifyError::Unavailable`] with the problem of the last fetch.
    fn last_failure(&self, cache: &KeyCache) -> VerifyError {
        VerifyError::Unavailable {
            issuer: self.expect.issuer.clone(),
            problem: cache
                .failure
                .as_ref()
                .map_or_else(|| "no keys".to_string(), |f| f.problem.clone()),
        }
    }

    /// The keys by HTTP: from `jwks_url`, or the URL that discovery names
    /// (remembered in `discovered`).
    async fn fetch(
        &self,
        fetch: &Fetch<'_>,
        discovery_url: &str,
        jwks_url: Option<&str>,
        discovered: &mut Option<String>,
    ) -> Result<JwkSet, String> {
        let url = match (jwks_url, &discovered) {
            (Some(url), _) => url.to_string(),
            (None, Some(url)) => url.clone(),
            (None, None) => {
                let discovery: Discovery = fetch.get(discovery_url).await?;
                if discovery.issuer != self.expect.issuer {
                    return Err(format!(
                        "discovery document names issuer {}",
                        discovery.issuer
                    ));
                }
                let parsed = reqwest::Url::parse(&discovery.jwks_uri)
                    .map_err(|e| format!("discovery document names an invalid jwks_uri: {e}"))?;
                if !allowed(&parsed, fetch.plain_http) {
                    return Err(format!(
                        "discovery document names a jwks_uri that is not https: {parsed}"
                    ));
                }
                *discovered = Some(discovery.jwks_uri.clone());
                discovery.jwks_uri
            }
        };
        fetch.get(&url).await
    }
}

/// A fetch under way: dropped while it still holds the verifier, the
/// fetch was cancelled. Recorded as failed after [`CANCELLED_AS_FAILED`];
/// before, nothing is recorded, and a task waiting for the fetch lock
/// fetches itself.
struct Cancelled<'a> {
    verifier: Option<&'a Verifier>,
    started: Instant,
}

impl Drop for Cancelled<'_> {
    fn drop(&mut self) {
        let Some(verifier) = self.verifier else {
            return;
        };
        let ran = verifier.clock.now().saturating_duration_since(self.started);
        if ran < CANCELLED_AS_FAILED {
            tracing::debug!(issuer = verifier.expect.issuer, ?ran, "key fetch cancelled");
            return;
        }
        let mut cache = verifier.cache();
        cache.attempts += 1;
        verifier.record_failure(
            &mut cache,
            format!("cancelled after {ran:?} without an answer"),
        );
    }
}

/// The HTTP client and bearer of a [`Source::Fetch`].
struct Fetch<'a> {
    http: &'a reqwest::Client,
    bearer: Option<&'a SecretString>,
    plain_http: bool,
}

impl Fetch<'_> {
    /// The JSON document at `url`, at most [`MAX_BODY`] bytes.
    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let mut request = self.http.get(url);
        if let Some(token) = self.bearer {
            request = request.bearer_auth(token.expose_secret());
        }
        let response = request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| with_sources(&e))?;
        let body = read_limited(response, MAX_BODY)
            .await
            .map_err(|e| match e {
                BodyError::TooLarge => format!("{url}: answer too large"),
                BodyError::Read(e) => with_sources(&e),
            })?;
        serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
    }
}

/// `error` and its sources: reqwest's own text leaves out why, such as
/// why a redirect was refused.
fn with_sources(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        text.push_str(": ");
        text.push_str(&e.to_string());
        source = e.source();
    }
    text
}

fn read(path: &Path) -> Result<Vec<u8>, VerifyError> {
    std::fs::read(path).map_err(|source| VerifyError::Read {
        path: path.display().to_string(),
        source,
    })
}

/// The `iss` claim of a token, read without verifying anything. Only for
/// choosing the verifier; the verifier checks it again.
#[must_use]
pub fn peek_issuer(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Iss {
        iss: String,
    }
    jsonwebtoken::dangerous::insecure_decode_claims::<Iss>(token)
        .ok()
        .map(|c| c.iss)
}

/// The `aud` claim of a token (a string or a list), read without verifying
/// anything. Only for choosing between verifiers of one issuer; the
/// verifier checks it again. Empty if missing or of another type.
#[must_use]
pub fn peek_audiences(token: &str) -> Vec<String> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Aud {
        One(String),
        Many(Vec<String>),
    }
    #[derive(Deserialize)]
    struct Claims {
        aud: Aud,
    }
    match jsonwebtoken::dangerous::insecure_decode_claims::<Claims>(token).map(|c| c.aud) {
        Ok(Aud::One(aud)) => vec![aud],
        Ok(Aud::Many(aud)) => aud,
        Err(_) => Vec::new(),
    }
}

/// The verifiers of a set must differ in issuer or audience, or a token
/// would match more than one. Several verifiers of one issuer (one per
/// client of an OIDC provider) are chosen between by the token's `aud`.
pub fn distinct_verifiers<'a>(verifiers: impl Iterator<Item = (&'a str, &'a str)>) -> bool {
    let mut seen = HashSet::new();
    verifiers.into_iter().all(|pair| seen.insert(pair))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use axum::Router;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse as _, Response};
    use axum::routing::get;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use sts_check::LEEWAY;

    use super::*;

    /// An Ed25519 key, a test-only key that signs no real token.
    const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJsav7v0kR5mt/MtuvfV/VvprGHhzdKmWrwPXQfhcShb
-----END PRIVATE KEY-----
";
    const PUBLIC_X: &str = "MVTKeHDv-gC-ESu0AJHyXkudBeFF2toR0UT4QScYriQ";

    /// Hands out the keys it holds and counts the calls.
    #[derive(Debug, Default)]
    struct Fixed {
        keys: std::sync::Mutex<Option<JwkSet>>,
        calls: AtomicUsize,
    }

    impl KeySource for Fixed {
        fn keys(&self) -> KeysFuture<'_> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let keys = self.keys.lock().unwrap().clone();
            Box::pin(async move { keys.ok_or_else(|| "unreachable".to_string()) })
        }
    }

    fn jwks(kid: &str) -> JwkSet {
        serde_json::from_value(json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": kid, "x": PUBLIC_X,
        }]}))
        .unwrap()
    }

    fn token(kid: &str) -> String {
        signed(kid, "sts", 300)
    }

    /// A token for `aud` that expires `ttl` seconds from now (negative:
    /// expired).
    fn signed(kid: &str, aud: &str, ttl: i64) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.into());
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        jsonwebtoken::encode(
            &header,
            &json!({"iss": "https://k8s.test", "aud": aud, "sub": "x", "exp": now + ttl}),
            &EncodingKey::from_ed_pem(PRIVATE_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn tells_an_expired_token_from_an_invalid_one() {
        let source = Arc::new(Fixed::default());
        *source.keys.lock().unwrap() = Some(jwks("a"));
        let verifier = Verifier::with_source("https://k8s.test", "sts", source);
        let long_ago = -(i64::try_from(LEEWAY.as_secs()).unwrap() + 60);
        assert!(matches!(
            verifier.verify(&signed("a", "sts", long_ago)).await,
            Err(VerifyError::Expired)
        ));
        // Expired and for another audience: invalid, not merely expired.
        assert!(matches!(
            verifier.verify(&signed("a", "other", long_ago)).await,
            Err(VerifyError::Invalid(_))
        ));
        // Within the clock skew allowance: still accepted.
        verifier.verify(&signed("a", "sts", -1)).await.unwrap();
    }

    #[tokio::test]
    async fn takes_keys_from_a_source() {
        let source = Arc::new(Fixed::default());
        let verifier = Verifier::with_source("https://k8s.test", "sts", source.clone());

        // Nothing to read yet, nothing cached: unavailable.
        assert!(matches!(
            verifier.verify(&token("a")).await,
            Err(VerifyError::Unavailable { .. })
        ));

        // The source has keys now; without `expire_keys`, the verifier
        // would wait after the failure before asking again.
        *source.keys.lock().unwrap() = Some(jwks("a"));
        verifier.expire_keys().await;
        let claims = verifier.verify(&token("a")).await.unwrap();
        assert_eq!(claims["sub"], "x");
        let calls = source.calls.load(Ordering::SeqCst);

        // An unknown kid right after a read is not read again.
        assert!(matches!(
            verifier.verify(&token("b")).await,
            Err(VerifyError::UnknownKey(_))
        ));
        assert_eq!(source.calls.load(Ordering::SeqCst), calls);

        // After `expire_keys`, the source is read again; a failure keeps
        // the cached keys.
        *source.keys.lock().unwrap() = None;
        verifier.expire_keys().await;
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(source.calls.load(Ordering::SeqCst), calls + 1);

        *source.keys.lock().unwrap() = Some(jwks("b"));
        verifier.expire_keys().await;
        verifier.verify(&token("b")).await.unwrap();
        assert!(matches!(
            verifier.verify(&token("a")).await,
            Err(VerifyError::UnknownKey(_))
        ));
    }

    #[tokio::test]
    async fn ensures_keys_without_a_token() {
        let source = Arc::new(Fixed::default());
        let verifier = Verifier::with_source("https://k8s.test", "sts", source.clone());

        // Nothing to read, nothing cached: unavailable.
        assert!(matches!(
            verifier.ensure_keys().await,
            Err(VerifyError::Unavailable { .. })
        ));

        *source.keys.lock().unwrap() = Some(jwks("a"));
        verifier.expire_keys().await;
        verifier.ensure_keys().await.unwrap();
        let calls = source.calls.load(Ordering::SeqCst);
        // Fresh keys are not read again, by either.
        verifier.ensure_keys().await.unwrap();
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(source.calls.load(Ordering::SeqCst), calls);

        // Old keys are read again; a failure keeps the cached ones.
        *source.keys.lock().unwrap() = None;
        verifier.expire_keys().await;
        verifier.ensure_keys().await.unwrap();
        assert_eq!(source.calls.load(Ordering::SeqCst), calls + 1);
        verifier.verify(&token("a")).await.unwrap();
    }

    /// What the fake JWKS endpoint does.
    #[derive(Debug, Clone, Copy)]
    enum Mode {
        /// Answers with the one key of this id.
        Serve(&'static str),
        /// Answers 503.
        Fail,
        /// Never answers.
        Hang,
        /// Answers as `Serve` once `release` is notified.
        Held(&'static str),
    }

    #[derive(Debug)]
    struct Endpoint {
        mode: std::sync::Mutex<Mode>,
        requests: AtomicUsize,
        release: tokio::sync::Notify,
    }

    impl Endpoint {
        fn set(&self, mode: Mode) {
            *self.mode.lock().unwrap() = mode;
        }

        fn requests(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    /// A fake JWKS endpoint and a verifier that fetches from it, its keys
    /// old after 10 s instead of an hour.
    async fn fake_issuer(mode: Mode) -> (Arc<Verifier>, Arc<Endpoint>) {
        let endpoint = Arc::new(Endpoint {
            mode: std::sync::Mutex::new(mode),
            requests: AtomicUsize::new(0),
            release: tokio::sync::Notify::new(),
        });
        let router = Router::new()
            .route(
                "/jwks",
                get(|State(e): State<Arc<Endpoint>>| async move {
                    e.requests.fetch_add(1, Ordering::SeqCst);
                    let mode = *e.mode.lock().unwrap();
                    match mode {
                        Mode::Serve(kid) => axum::Json(jwks(kid)).into_response(),
                        Mode::Fail => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        Mode::Hang => std::future::pending::<Response>().await,
                        Mode::Held(kid) => {
                            e.release.notified().await;
                            axum::Json(jwks(kid)).into_response()
                        }
                    }
                }),
            )
            .with_state(Arc::clone(&endpoint));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, router).into_future());

        let mut options = VerifierOptions::new("https://k8s.test", "sts");
        options.jwks_url = Some(url);
        let mut verifier = Verifier::new(&options).unwrap();
        verifier.lifetime = Duration::from_secs(10);
        (Arc::new(verifier), endpoint)
    }

    /// A P-384 key for ES384 (sts-check's test key).
    const P384_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDA5dYPoUIr/Cfq5CTdT
9ZM8DMxL8MP6L+yaFEXyKC0yngJ0iibXvTXCNziBu8DaqnqhZANiAASd1Y8rdTyr
hld5UCdrFbZ2A4ca5rwxUZGWiDZKQAYc9rdof2GJ8n90Daw9y6mVTBHD77PfOn8L
0EKRwmgRXypwZFALJoI0YYl8APyO6v1EiUn7eZ8jXjV4eWFgVY7mR6Y=
-----END PRIVATE KEY-----
";

    /// A verifier that fetches a JWKS of an Ed25519 key (`a`) and a P-384
    /// key (`p`) by URL, accepting `algorithms`.
    async fn mixed_issuer(algorithms: Option<&[Algorithm]>) -> Verifier {
        let keys = json!({"keys": [
            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "a", "x": PUBLIC_X},
            {
                "kty": "EC", "crv": "P-384", "alg": "ES384", "use": "sig", "kid": "p",
                "x": "ndWPK3U8q4ZXeVAnaxW2dgOHGua8MVGRlog2SkAGHPa3aH9hifJ_dA2sPcuplUwR",
                "y": "w--z3zp_C9BCkcJoEV8qcGRQCyaCNGGJfAD8jur9RIlJ-3mfI141eHlhYFWO5kem",
            },
        ]});
        let router = Router::new().route("/jwks", get(move || async move { axum::Json(keys) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, router).into_future());
        let mut options = VerifierOptions::new("https://k8s.test", "sts");
        options.jwks_url = Some(url);
        if let Some(algorithms) = algorithms {
            options.algorithms = algorithms.to_vec();
        }
        Verifier::new(&options).unwrap()
    }

    /// A token signed with the P-384 key (ES384), the key id `p`.
    fn signed_p384() -> String {
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some("p".into());
        let exp = jsonwebtoken::get_current_timestamp() + 300;
        jsonwebtoken::encode(
            &header,
            &json!({"iss": "https://k8s.test", "aud": "sts", "sub": "x", "exp": exp}),
            &EncodingKey::from_ec_pem(P384_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn accepts_es384_from_a_jwks_only_when_configured() {
        let es384 = signed_p384();
        let with_es384 = mixed_issuer(Some(&[Algorithm::EdDSA, Algorithm::ES384])).await;
        assert_eq!(with_es384.verify(&es384).await.unwrap()["sub"], "x");
        with_es384.verify(&token("a")).await.unwrap();

        // By default: EdDSA still, ES384 refused before any fetch.
        let default = mixed_issuer(None).await;
        assert!(matches!(
            default.verify(&es384).await,
            Err(VerifyError::Invalid(_))
        ));
        default.verify(&token("a")).await.unwrap();

        // Configured for ES384 alone: EdDSA is refused.
        let only = mixed_issuer(Some(&[Algorithm::ES384])).await;
        only.verify(&es384).await.unwrap();
        assert!(matches!(
            only.verify(&token("a")).await,
            Err(VerifyError::Invalid(_))
        ));
    }

    /// Lets `by` pass for the verifier.
    fn advance(verifier: &Verifier, by: Duration) {
        verifier.clock.advance(by);
    }

    /// Polls once: whether `future` completes without waiting.
    fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }

    #[test]
    fn retry_delay_doubles_up_to_the_maximum() {
        assert_eq!(retry_delay(1, true), RETRY_FIRST);
        assert_eq!(retry_delay(2, true), RETRY_FIRST * 2);
        assert_eq!(retry_delay(3, true), RETRY_FIRST * 4);
        assert_eq!(retry_delay(20, true), RETRY_MAX);
        assert_eq!(retry_delay(u32::MAX, true), RETRY_MAX);
        assert_eq!(retry_delay(2, false), RETRY_FIRST * 2);
        assert_eq!(retry_delay(20, false), RETRY_MAX_WITHOUT_KEYS);
    }

    #[tokio::test]
    async fn old_keys_serve_while_a_refresh_hangs() {
        let (verifier, endpoint) = fake_issuer(Mode::Serve("a")).await;
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 1);

        // The keys are old and the issuer hangs: one task fetches.
        advance(&verifier, Duration::from_secs(11));
        endpoint.set(Mode::Hang);
        let refreshing = tokio::spawn({
            let verifier = Arc::clone(&verifier);
            async move { verifier.verify(&token("a")).await }
        });
        while endpoint.requests() < 2 {
            tokio::task::yield_now().await;
        }

        // The others are checked with the old keys without waiting.
        for _ in 0..20 {
            let claims = now_or_never(verifier.verify(&token("a")))
                .expect("waited for the fetch")
                .unwrap();
            assert_eq!(claims["sub"], "x");
        }
        verifier.ensure_keys().await.unwrap();
        // An unknown key id waits for the fetch under way, which may bring
        // it, instead of starting another.
        assert!(now_or_never(verifier.verify(&token("b"))).is_none());
        assert_eq!(endpoint.requests(), 2);

        // The refreshing request is cancelled after 2 s without an answer:
        // a failed fetch (logged at warn), so the next token waits too.
        advance(&verifier, CANCELLED_AS_FAILED);
        refreshing.abort();
        assert!(refreshing.await.unwrap_err().is_cancelled());
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 2);
        assert_eq!(verifier.cache().failure.as_ref().unwrap().count, 1);
    }

    #[tokio::test]
    async fn a_fetch_cancelled_early_does_not_count() {
        let (verifier, endpoint) = fake_issuer(Mode::Held("a")).await;
        let tok = token("a");

        // A token starts the first fetch, a second one waits for it.
        let first = tokio::spawn({
            let verifier = Arc::clone(&verifier);
            let tok = tok.clone();
            async move { verifier.verify(&tok).await }
        });
        while endpoint.requests() < 1 {
            tokio::task::yield_now().await;
        }
        let mut second = std::pin::pin!(verifier.verify(&tok));
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        // The first one's client goes away at once: no failure, and the
        // waiting token fetches itself.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(verifier.cache().failure.is_none());
        endpoint.set(Mode::Serve("a"));
        second.await.unwrap();
        assert_eq!(endpoint.requests(), 2);
    }

    #[tokio::test]
    async fn expire_keys_during_a_fetch_reads_again() {
        let (verifier, endpoint) = fake_issuer(Mode::Serve("a")).await;
        verifier.verify(&token("a")).await.unwrap();

        // A fetch starts, the keys are expired (the issuer published a new
        // one), then the fetch ends with the keys from before.
        advance(&verifier, Duration::from_secs(11));
        endpoint.set(Mode::Held("a"));
        let refreshing = tokio::spawn({
            let verifier = Arc::clone(&verifier);
            async move { verifier.verify(&token("a")).await }
        });
        while endpoint.requests() < 2 {
            tokio::task::yield_now().await;
        }
        verifier.expire_keys().await;
        endpoint.set(Mode::Serve("b"));
        endpoint.release.notify_one();
        refreshing.await.unwrap().unwrap();

        // The next token reads them again.
        verifier.verify(&token("b")).await.unwrap();
        assert_eq!(endpoint.requests(), 3);
    }

    #[tokio::test]
    async fn waits_after_a_failed_refresh_and_recovers() {
        let (verifier, endpoint) = fake_issuer(Mode::Serve("a")).await;
        verifier.verify(&token("a")).await.unwrap();

        // Old keys, the issuer fails: the cached keys keep working, and
        // neither tokens nor unknown key ids fetch again until the wait is
        // over. An unknown key id is unavailable, not unknown: the issuer
        // may publish it.
        advance(&verifier, Duration::from_secs(11));
        endpoint.set(Mode::Fail);
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 2);
        for _ in 0..5 {
            verifier.verify(&token("a")).await.unwrap();
        }
        verifier.ensure_keys().await.unwrap();
        assert!(matches!(
            verifier.verify(&token("b")).await,
            Err(VerifyError::Unavailable { .. })
        ));
        assert_eq!(endpoint.requests(), 2);

        // After the first wait, one more try; the next wait is twice as long.
        advance(&verifier, RETRY_FIRST);
        verifier.verify(&token("a")).await.unwrap();
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 3);
        advance(&verifier, RETRY_FIRST);
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 3);
        advance(&verifier, RETRY_FIRST);
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 4);

        // The issuer is back, with a new key: taken at the next try.
        endpoint.set(Mode::Serve("b"));
        advance(&verifier, retry_delay(3, true));
        verifier.verify(&token("b")).await.unwrap();
        assert_eq!(endpoint.requests(), 5);
        assert!(matches!(
            verifier.verify(&token("a")).await,
            Err(VerifyError::UnknownKey(_))
        ));
        verifier.verify(&token("b")).await.unwrap();
        assert_eq!(endpoint.requests(), 5, "fresh keys, recent fetch");
    }

    #[tokio::test]
    async fn without_keys_fails_fast_until_the_wait_is_over() {
        let (verifier, endpoint) = fake_issuer(Mode::Fail).await;
        for _ in 0..3 {
            assert!(matches!(
                verifier.verify(&token("a")).await,
                Err(VerifyError::Unavailable { .. })
            ));
        }
        assert!(matches!(
            verifier.ensure_keys().await,
            Err(VerifyError::Unavailable { .. })
        ));
        assert_eq!(endpoint.requests(), 1);

        endpoint.set(Mode::Serve("a"));
        advance(&verifier, RETRY_FIRST);
        verifier.verify(&token("a")).await.unwrap();
        assert_eq!(endpoint.requests(), 2);
    }

    #[tokio::test]
    async fn prefetch_does_not_wait() {
        let (verifier, endpoint) = fake_issuer(Mode::Fail).await;
        assert!(verifier.prefetch().await.is_err());
        endpoint.set(Mode::Serve("a"));
        verifier.prefetch().await.unwrap();
        assert_eq!(endpoint.requests(), 2);
        verifier.verify(&token("a")).await.unwrap();
    }

    #[tokio::test]
    async fn unknown_key_fetches_again_after_a_while() {
        let (verifier, endpoint) = fake_issuer(Mode::Serve("a")).await;
        verifier.verify(&token("a")).await.unwrap();
        endpoint.set(Mode::Serve("b"));

        // Right after a fetch: not fetched again.
        assert!(matches!(
            verifier.verify(&token("b")).await,
            Err(VerifyError::UnknownKey(_))
        ));
        assert_eq!(endpoint.requests(), 1);

        advance(&verifier, UNKNOWN_KEY_REFETCH);
        verifier.verify(&token("b")).await.unwrap();
        assert_eq!(endpoint.requests(), 2);

        // A failed fetch for an unknown key id: Unavailable, also during
        // the wait, without fetching.
        endpoint.set(Mode::Fail);
        advance(&verifier, UNKNOWN_KEY_REFETCH);
        for _ in 0..2 {
            assert!(matches!(
                verifier.verify(&token("c")).await,
                Err(VerifyError::Unavailable { .. })
            ));
        }
        assert_eq!(endpoint.requests(), 3);
        verifier.verify(&token("b")).await.unwrap();
    }

    /// Serves on the loopback interface: discovery documents for the
    /// issuers `https://k8s.test` (at `/tls`) and `<base>/plain`, both
    /// naming `<base>/jwks`; the key set `a` at `/jwks`; a redirect to it
    /// at `/moved`; and at `/large` a key set larger than [`MAX_BODY`].
    /// Returns `http://<address>`.
    async fn plain_http_issuer() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let jwks_uri = format!("{base}/jwks");
        let plain = format!("{base}/plain");
        let router =
            Router::new()
                .route(
                    "/tls/.well-known/openid-configuration",
                    get({
                        let jwks_uri = jwks_uri.clone();
                        move || async move {
                            axum::Json(json!({"issuer": "https://k8s.test", "jwks_uri": jwks_uri}))
                        }
                    }),
                )
                .route(
                    "/plain/.well-known/openid-configuration",
                    get(move || async move {
                        axum::Json(json!({"issuer": plain, "jwks_uri": jwks_uri}))
                    }),
                )
                .route("/jwks", get(|| async { axum::Json(jwks("a")) }))
                .route(
                    "/moved",
                    get(|| async { axum::response::Redirect::temporary("/jwks") }),
                )
                .route(
                    "/large",
                    get(|| async {
                        let mut keys = serde_json::to_value(jwks("a")).unwrap();
                        keys["padding"] = "x".repeat(MAX_BODY).into();
                        axum::Json(keys)
                    }),
                );
        tokio::spawn(axum::serve(listener, router).into_future());
        base
    }

    /// A verifier of tokens of `https://k8s.test` that finds its keys by
    /// the discovery document at `discovery_url`.
    fn discovering(discovery_url: String) -> Verifier {
        let mut verifier = Verifier::new(&VerifierOptions::new("https://k8s.test", "sts")).unwrap();
        let Source::Fetch {
            discovery_url: url, ..
        } = &mut verifier.source
        else {
            unreachable!()
        };
        *url = discovery_url;
        verifier
    }

    /// The problem of a fetch that failed.
    async fn fetch_problem(verifier: &Verifier) -> String {
        match verifier.prefetch().await {
            Err(VerifyError::Unavailable { problem, .. }) => problem,
            other => panic!("expected a failed fetch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn refuses_a_discovered_jwks_uri_that_is_not_https() {
        let base = plain_http_issuer().await;
        let verifier = discovering(format!("{base}/tls/.well-known/openid-configuration"));
        let problem = fetch_problem(&verifier).await;
        assert!(problem.contains("not https"), "{problem}");

        // An issuer configured with plain http (a test's) may name one.
        let options = VerifierOptions::new(format!("{base}/plain"), "sts");
        Verifier::new(&options).unwrap().prefetch().await.unwrap();
    }

    #[tokio::test]
    async fn refuses_a_redirect_to_plain_http() {
        let base = plain_http_issuer().await;
        let mut options = VerifierOptions::new("https://k8s.test", "sts");
        options.jwks_url = Some(format!("{base}/moved"));
        let problem = fetch_problem(&Verifier::new(&options).unwrap()).await;
        assert!(problem.contains("not https"), "{problem}");

        // Followed for an issuer configured with plain http.
        let mut options = VerifierOptions::new(format!("{base}/plain"), "sts");
        options.jwks_url = Some(format!("{base}/moved"));
        Verifier::new(&options).unwrap().prefetch().await.unwrap();
    }

    #[tokio::test]
    async fn refuses_a_key_set_too_large() {
        // With its length announced.
        let base = plain_http_issuer().await;
        let mut options = VerifierOptions::new("https://k8s.test", "sts");
        options.jwks_url = Some(format!("{base}/large"));
        let problem = fetch_problem(&Verifier::new(&options).unwrap()).await;
        assert!(problem.contains("too large"), "{problem}");

        // Without: the body ends when the connection closes.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buffer).unwrap();
                assert!(n > 0, "the request ended early");
                request.extend_from_slice(&buffer[..n]);
            }
            let mut keys = serde_json::to_value(jwks("a")).unwrap();
            keys["padding"] = "x".repeat(MAX_BODY).into();
            let head =
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n";
            // The client stops reading once it has too much.
            let _ = stream
                .write_all(head.as_bytes())
                .and_then(|()| stream.write_all(keys.to_string().as_bytes()));
        });
        let mut options = VerifierOptions::new("https://k8s.test", "sts");
        options.jwks_url = Some(format!("http://{address}/jwks"));
        let problem = fetch_problem(&Verifier::new(&options).unwrap()).await;
        assert!(problem.contains("too large"), "{problem}");
    }
}
