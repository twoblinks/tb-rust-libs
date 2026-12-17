//! A user of [Rauthy](https://github.com/sebadob/rauthy)'s admin API by ID,
//! with an API key: `GET <issuer>users/{id}` and
//! `Authorization: API-Key <name>$<secret>`.
//!
//! What goes wrong here would leak a user directory or send a key
//! elsewhere, so the crate does the careful parts once:
//!
//! - An ID is 24 ASCII letters and digits ([`is_user_id`]), checked before
//!   any request, and added to the issuer's URL as one path segment
//!   ([`user_url`]), never formatted into a string.
//! - The `Authorization` header is marked sensitive; [`ApiKey`] and
//!   [`Client`] print no key with `Debug`.
//! - [`Client`] follows no redirects, reads at most [`Config::max_body`]
//!   bytes, sends the caller's `User-Agent` (Cloudflare in front of Rauthy
//!   refuses some script agents, its error 1010) and trusts Mozilla's
//!   roots alone.
//! - Errors never carry the URL (reqwest's through `without_url()`), the
//!   ID, an answer's body, an email or a name: their texts are fixed.
//! - Only Rauthy's own 404, with its JSON error body, means an unknown
//!   user ([`Lookup::NotFound`]); a 404 page of something in front of it
//!   says nothing about the user.
//!
//! A caller that sends requests itself (through its own retries and caps)
//! uses [`user_url`], [`ApiKey::header_value`] and [`parse_user`] without
//! [`Client`].

use std::fmt;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use thiserror::Error;
use url::Url;

/// The length of a Rauthy user ID.
pub const ID_LEN: usize = 24;

/// [`Config::max_body`]'s default: a user's account is a few hundred
/// bytes.
pub const DEFAULT_MAX_BODY: usize = 64 * 1024;

/// [`Config::timeout`]'s default, for the whole request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether `id` has the form of a Rauthy user ID: exactly [`ID_LEN`] ASCII
/// letters and digits (`^[A-Za-z0-9]{24}$`).
#[must_use]
pub fn is_user_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// An ID that is not of a Rauthy user's form ([`is_user_id`]). The text
/// does not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a Rauthy user ID (24 ASCII letters and digits)")]
pub struct InvalidId;

/// An API key, `<name>$<secret>` as Rauthy's admin UI shows it once.
/// `Debug` does not print it.
#[derive(Clone)]
pub struct ApiKey(SecretString);

impl ApiKey {
    /// The key from `<name>$<secret>`; surrounding whitespace (a newline at
    /// the end of a file) is dropped when it is used.
    #[must_use]
    pub fn new(name_and_secret: SecretString) -> ApiKey {
        ApiKey(name_and_secret)
    }

    /// `API-Key <name>$<secret>`, marked sensitive (so that HTTP clients
    /// and their logs do not show it).
    ///
    /// # Errors
    ///
    /// The key holds characters a header value cannot.
    pub fn header_value(&self) -> Result<HeaderValue, InvalidApiKey> {
        let mut value =
            HeaderValue::from_str(&format!("API-Key {}", self.0.expose_secret().trim()))
                .map_err(|_| InvalidApiKey)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl From<SecretString> for ApiKey {
    fn from(name_and_secret: SecretString) -> ApiKey {
        ApiKey::new(name_and_secret)
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

/// An API key that is not a valid header value. The text does not quote
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the Rauthy API key is not a valid header value")]
pub struct InvalidApiKey;

/// `<issuer>users/<id>`: the ID one path segment added to the issuer's
/// path (with or without its trailing `/`), the issuer's query and
/// fragment dropped.
///
/// # Errors
///
/// [`UrlError::InvalidId`] for an ID not of Rauthy's form,
/// [`UrlError::NotABaseUrl`] for an issuer that cannot take path segments
/// (not `http` or `https`).
pub fn user_url(issuer: &Url, id: &str) -> Result<Url, UrlError> {
    if !is_user_id(id) {
        return Err(UrlError::InvalidId(InvalidId));
    }
    if !matches!(issuer.scheme(), "http" | "https") {
        return Err(UrlError::NotABaseUrl);
    }
    let mut url = issuer.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| UrlError::NotABaseUrl)?
        .pop_if_empty()
        .push("users")
        .push(id);
    Ok(url)
}

/// Why [`user_url`] builds no URL. The texts quote neither the ID nor the
/// issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UrlError {
    #[error(transparent)]
    InvalidId(#[from] InvalidId),
    #[error("the Rauthy issuer is not an http(s) base URL")]
    NotABaseUrl,
}

/// A user's account, from `GET /auth/v1/users/{id}` (Rauthy 0.37's
/// `UserResponse`); Rauthy's other fields are ignored. `Debug` shows
/// neither the email nor the names.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct User {
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    /// No default: a missing field is a malformed answer, never "disabled".
    pub enabled: bool,
    /// No default: a missing field is a malformed answer, never "no roles".
    pub roles: Vec<String>,
    /// Unix seconds after which the account is expired. Rauthy disables
    /// expired accounts only on a schedule.
    #[serde(default)]
    pub user_expires: Option<i64>,
}

impl User {
    /// The given and family name joined by a space, without empty parts;
    /// `None` when Rauthy has neither.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        let parts: Vec<&str> = [&self.given_name, &self.family_name]
            .into_iter()
            .flatten()
            .map(|part| part.trim())
            .filter(|part| !part.is_empty())
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hidden = |field: &Option<String>| field.as_ref().map(|_| "<redacted>");
        f.debug_struct("User")
            .field("id", &self.id)
            .field("email", &hidden(&self.email))
            .field("given_name", &hidden(&self.given_name))
            .field("family_name", &hidden(&self.family_name))
            .field("enabled", &self.enabled)
            .field("roles", &self.roles)
            .field("user_expires", &self.user_expires)
            .finish()
    }
}

/// What Rauthy says about a user ID.
#[derive(Debug)]
pub enum Lookup {
    /// `200` with the user's account.
    Found(User),
    /// Rauthy's own `404` (its JSON error body): no such user.
    NotFound,
    /// `401` or `403`: the API key is refused (expired, revoked, without
    /// Users: read), or something in front of Rauthy refuses the request.
    Unauthorized(StatusCode),
    /// Anything else: no answer, a redirect, a 5xx or 429, another 404,
    /// an answer over the cap or one that does not parse.
    Unavailable(Unavailable),
}

/// Why there is no answer about the user. The texts are fixed: status and
/// kind, never the URL, the ID or the body.
#[derive(Debug, Error)]
pub enum Unavailable {
    /// No answer, or the answer broke off; reqwest's error without its
    /// URL.
    #[error("Rauthy did not answer")]
    Request(#[source] reqwest::Error),
    /// An answer of a status that says nothing about the user (a redirect,
    /// a 5xx, a 429).
    #[error("Rauthy answered HTTP {}", .0.as_u16())]
    Status(StatusCode),
    /// A 404 without Rauthy's error body: a page of something in front of
    /// it (Cloudflare's).
    #[error("HTTP 404 without Rauthy's error body")]
    Foreign404,
    /// The answer is larger than the cap.
    #[error("Rauthy's answer is larger than {0} bytes")]
    TooLarge(usize),
    /// A `200` that is not the asked user's account.
    #[error("Rauthy's answer is not the user's account")]
    Malformed,
}

/// Rauthy's error body, `{"error", "message"}`.
#[derive(Deserialize)]
struct ErrorBody {
    #[expect(dead_code, reason = "only its presence tells Rauthy's 404 apart")]
    error: String,
}

/// What Rauthy's answer to `GET users/<id>` means: its status and its body
/// (as much as the caller read; only a `200` and a `404` need one).
#[must_use]
pub fn parse_user(id: &str, status: StatusCode, body: &[u8]) -> Lookup {
    match status {
        StatusCode::OK => match serde_json::from_slice::<User>(body) {
            // The serde error is dropped: it may quote the body.
            Ok(user) if user.id == id => Lookup::Found(user),
            _ => Lookup::Unavailable(Unavailable::Malformed),
        },
        StatusCode::NOT_FOUND => {
            if serde_json::from_slice::<ErrorBody>(body).is_ok() {
                Lookup::NotFound
            } else {
                Lookup::Unavailable(Unavailable::Foreign404)
            }
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Lookup::Unauthorized(status),
        other => Lookup::Unavailable(Unavailable::Status(other)),
    }
}

/// [`Client`]'s settings.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Rauthy's issuer, `https://<host>/auth/v1/`: the API's paths start
    /// there.
    pub issuer: Url,
    pub api_key: ApiKey,
    /// Sent with every request, such as `<program>/<version>`.
    pub user_agent: String,
    /// For the whole request, the body too.
    pub timeout: Duration,
    /// The most bytes of an answer read; more is
    /// [`Unavailable::TooLarge`].
    pub max_body: usize,
}

impl Config {
    /// The settings with [`DEFAULT_TIMEOUT`] and [`DEFAULT_MAX_BODY`].
    #[must_use]
    pub fn new(issuer: Url, api_key: ApiKey, user_agent: impl Into<String>) -> Config {
        Config {
            issuer,
            api_key,
            user_agent: user_agent.into(),
            timeout: DEFAULT_TIMEOUT,
            max_body: DEFAULT_MAX_BODY,
        }
    }

    /// With another timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Config {
        self.timeout = timeout;
        self
    }

    /// With another cap on an answer's size.
    #[must_use]
    pub fn max_body(mut self, max_body: usize) -> Config {
        self.max_body = max_body;
        self
    }
}

/// Why [`Client::new`] builds no client.
#[derive(Debug, Error)]
pub enum BuildError {
    #[error("the Rauthy issuer is not an http(s) base URL")]
    NotABaseUrl,
    #[error(transparent)]
    ApiKey(#[from] InvalidApiKey),
    #[error("cannot build the HTTP client")]
    Http(#[source] reqwest::Error),
}

/// The admin API's client. `Debug` shows the issuer alone.
pub struct Client {
    http: reqwest::Client,
    issuer: Url,
    authorization: HeaderValue,
    max_body: usize,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("issuer", &self.issuer.as_str())
            .field("max_body", &self.max_body)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Builds the HTTP client: Mozilla's roots alone, no proxy, no
    /// redirects, the timeout and `User-Agent` of `config`. Installs
    /// aws-lc-rs as rustls' default provider unless the process has one.
    /// Sends nothing yet.
    ///
    /// # Errors
    ///
    /// The issuer cannot take path segments, the key is not a header
    /// value, or the HTTP client cannot be built.
    pub fn new(config: Config) -> Result<Client, BuildError> {
        if !matches!(config.issuer.scheme(), "http" | "https") || config.issuer.cannot_be_a_base() {
            return Err(BuildError::NotABaseUrl);
        }
        let authorization = config.api_key.header_value()?;
        // `Err` means a provider is installed already, which is fine.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| reqwest::Certificate::from_der(der))
            .collect::<reqwest::Result<Vec<_>>>()
            .map_err(|e| BuildError::Http(e.without_url()))?;
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .no_proxy()
            .user_agent(config.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(roots)
            .build()
            .map_err(|e| BuildError::Http(e.without_url()))?;
        Ok(Client {
            http,
            issuer: config.issuer,
            authorization,
            max_body: config.max_body,
        })
    }

    /// The user `id`: `GET <issuer>users/<id>`.
    ///
    /// # Errors
    ///
    /// The ID is not of Rauthy's form ([`is_user_id`]); then nothing is
    /// sent.
    ///
    /// # Panics
    ///
    /// Never: [`Client::new`] refuses an issuer that [`user_url`] would.
    pub async fn get_user(&self, id: &str) -> Result<Lookup, InvalidId> {
        if !is_user_id(id) {
            return Err(InvalidId);
        }
        let url = user_url(&self.issuer, id)
            .expect("`Client::new` checked the issuer, and the ID its form just now");
        let response = match self
            .http
            .get(url)
            .header(AUTHORIZATION, self.authorization.clone())
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) => return Ok(Lookup::Unavailable(Unavailable::Request(e.without_url()))),
        };
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
            return Ok(parse_user(id, status, &[]));
        }
        Ok(match read_capped(response, self.max_body).await {
            Ok(body) => parse_user(id, status, &body),
            Err(unavailable) => Lookup::Unavailable(unavailable),
        })
    }
}

/// The body, at most `max` bytes of it.
async fn read_capped(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, Unavailable> {
    if response
        .content_length()
        .is_some_and(|length| usize::try_from(length).map_or(true, |length| length > max))
    {
        return Err(Unavailable::TooLarge(max));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| Unavailable::Request(e.without_url()))?
    {
        if chunk.len() > max - body.len() {
            return Err(Unavailable::TooLarge(max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
