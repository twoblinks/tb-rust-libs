//! A user of [Rauthy](https://github.com/sebadob/rauthy)'s admin API by ID
//! or by email address, with an API key: `GET <issuer>users/{id}` or
//! `GET <issuer>users/email/{address}`, and
//! `Authorization: API-Key <name>$<secret>`.
//!
//! What goes wrong here would leak a user directory or send a key
//! elsewhere, so the crate does the careful parts once:
//!
//! - An ID is 24 ASCII letters and digits ([`is_user_id`]), checked before
//!   any request, and added to the issuer's URL as one path segment
//!   ([`user_url`]), never formatted into a string.
//! - An address is checked before any request ([`check_email`]: ASCII,
//!   no `/`, `%` or control character, at most [`MAX_EMAIL_LEN`] bytes),
//!   put in lower case, and added as one path segment in which every byte
//!   but a letter, a digit, `-`, `.`, `_` and `~` is percent-encoded
//!   ([`user_by_email_url`]). Without that, `../<id>` as an address would
//!   ask for another user by ID.
//! - A user found by address is [`Lookup::Found`] only if the address in
//!   the answer is the one asked for, both in lower case; else it is
//!   [`Lookup::NotFound`].
//! - The `Authorization` header is marked sensitive; [`ApiKey`] and
//!   [`Client`] print no key with `Debug`.
//! - The issuer is `https`, or plain `http` on a loopback address alone,
//!   and carries no username or password ([`check_issuer`]).
//! - [`Client`] follows no redirects, reads at most [`Config::max_body`]
//!   bytes, sends the caller's `User-Agent` (a CDN in front of Rauthy may
//!   refuse some script agents, for example Cloudflare, error 1010) and
//!   trusts Mozilla's roots alone.
//! - Errors never carry the URL (reqwest's through `without_url()`), the
//!   ID, the address asked for, an answer's body, an email or a name:
//!   their texts are fixed. Nothing here logs.
//!   `User`'s `Debug` shows neither the ID nor the email and names.
//! - A 404, 401 or 403 means something about the user or the key only
//!   with Rauthy's own JSON error body: an unknown user is a 404 with the
//!   error `NotFound` ([`Lookup::NotFound`]), a refused key a 401 or 403
//!   ([`Lookup::Unauthorized`]). The same status without it (a page of a
//!   CDN, a firewall or an access proxy in front of Rauthy) is
//!   [`Unavailable::Foreign`].
//!
//! A caller that sends requests itself (through its own retries and caps)
//! uses [`user_url`], [`ApiKey::header_value`] and [`parse_user`] without
//! [`Client`]; by address, [`user_by_email_url`] and
//! [`parse_user_by_email`].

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

/// The most bytes of an address that is looked up: the longest address a
/// mail server takes (RFC 5321).
pub const MAX_EMAIL_LEN: usize = 254;

/// Whether `email` is an address that may be looked up: `<local>@<domain>`
/// of 3 to [`MAX_EMAIL_LEN`] ASCII bytes, without `/`, `%` and control
/// characters. The address becomes a part of the request's path, so this
/// is checked before any request. Not a check of the address's syntax:
/// Rauthy knows which addresses it has.
///
/// ASCII only, for now: how Rauthy compares an address with other
/// characters is not verified.
///
/// # Errors
///
/// The rule the address breaks, the first of: its length, a `/`, a `%` or
/// a control character, a character outside ASCII, its form. The texts do
/// not quote it.
pub fn check_email(email: &str) -> Result<(), InvalidEmail> {
    if email.is_empty() || email.len() > MAX_EMAIL_LEN {
        return Err(InvalidEmail::Length);
    }
    if email
        .chars()
        .any(|c| matches!(c, '/' | '%') || c.is_control())
    {
        return Err(InvalidEmail::Character);
    }
    if !email.is_ascii() {
        return Err(InvalidEmail::NotAscii);
    }
    match email.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => Ok(()),
        _ => Err(InvalidEmail::Form),
    }
}

/// An address [`check_email`] refuses. The texts do not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InvalidEmail {
    /// Empty, or longer than [`MAX_EMAIL_LEN`] bytes.
    #[error("the address is empty or longer than 254 bytes")]
    Length,
    /// A `/`, a `%` or a control character: what could make the address
    /// more than one path segment, or another one.
    #[error("the address has a `/`, a `%` or a control character")]
    Character,
    /// A character outside ASCII. Such an address may be a real one: a
    /// caller can answer "no such user" for it.
    #[error("the address has a character outside ASCII")]
    NotAscii,
    /// Not `<local>@<domain>` with both parts.
    #[error("the address is not of the form local@domain")]
    Form,
}

/// The address as it is asked for and compared: in ASCII lower case, as
/// Rauthy stores addresses.
fn normal_email(email: &str) -> String {
    email.to_ascii_lowercase()
}

/// `email` as one path segment: every byte percent-encoded but the
/// unreserved ones of RFC 3986 (ASCII letters and digits, `-`, `.`, `_`,
/// `~`). So no byte of it means anything to a URL parser, here or at the
/// server: no `/`, `?`, `#`, `%`, `\` or `+`.
fn email_segment(email: &str) -> String {
    use fmt::Write as _;

    let mut segment = String::with_capacity(email.len() + 2);
    for byte in email.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            segment.push(char::from(byte));
        } else {
            write!(segment, "%{byte:02X}").expect("writing to a String does not fail");
        }
    }
    segment
}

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

/// Whether `issuer` is one an API key may be sent to: an `http(s)` base
/// URL, `https` unless its host is a loopback address (`127.0.0.0/8`,
/// `::1` or `localhost`, as in tests), and without a username or password.
/// [`user_url`] and [`Client::new`] check it.
///
/// # Errors
///
/// The rule the issuer breaks; the texts do not quote it.
pub fn check_issuer(issuer: &Url) -> Result<(), IssuerError> {
    match issuer.scheme() {
        "https" => {}
        "http" if is_loopback(issuer) => {}
        "http" => return Err(IssuerError::PlainHttp),
        _ => return Err(IssuerError::NotABaseUrl),
    }
    if issuer.cannot_be_a_base() {
        return Err(IssuerError::NotABaseUrl);
    }
    if !issuer.username().is_empty() || issuer.password().is_some() {
        return Err(IssuerError::Userinfo);
    }
    Ok(())
}

/// Whether the URL's host is `127.0.0.0/8`, `::1` or `localhost`.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// An issuer [`check_issuer`] refuses. The texts do not quote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IssuerError {
    /// Not `http` or `https`, or a URL that cannot take path segments.
    #[error("the Rauthy issuer is not an http(s) base URL")]
    NotABaseUrl,
    /// Plain `http` on a host that is not a loopback address.
    #[error("the Rauthy issuer is plain http on a host other than loopback")]
    PlainHttp,
    /// A username or password in the URL.
    #[error("the Rauthy issuer carries a username or password")]
    Userinfo,
}

/// `<issuer>users/<id>`: the ID one path segment added to the issuer's
/// path (with or without its trailing `/`), the issuer's query and
/// fragment dropped.
///
/// # Errors
///
/// [`UrlError::InvalidId`] for an ID not of Rauthy's form,
/// [`UrlError::Issuer`] for an issuer [`check_issuer`] refuses.
pub fn user_url(issuer: &Url, id: &str) -> Result<Url, UrlError> {
    if !is_user_id(id) {
        return Err(UrlError::InvalidId(InvalidId));
    }
    check_issuer(issuer)?;
    let mut url = issuer.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| UrlError::Issuer(IssuerError::NotABaseUrl))?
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
    #[error(transparent)]
    Issuer(#[from] IssuerError),
}

/// `<issuer>users/email/<address>`: the address checked ([`check_email`]),
/// in lower case, and one percent-encoded path segment added to the
/// issuer's path (with or without its trailing `/`), the issuer's query
/// and fragment dropped. Example: `Ada+x@Example.org` gives
/// `users/email/ada%2Bx%40example.org`.
///
/// # Errors
///
/// [`EmailUrlError::InvalidEmail`] for an address [`check_email`] refuses,
/// [`EmailUrlError::Issuer`] for an issuer [`check_issuer`] refuses.
pub fn user_by_email_url(issuer: &Url, email: &str) -> Result<Url, EmailUrlError> {
    check_email(email)?;
    check_issuer(issuer)?;
    let mut url = issuer.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| EmailUrlError::Issuer(IssuerError::NotABaseUrl))?
        .pop_if_empty()
        .push("users")
        .push("email");
    // Not `push`: it would encode the segment's `%` again, and leave `+`
    // and `\` as they are.
    let parent = url.path().to_owned();
    let segment = email_segment(&normal_email(email));
    url.set_path(&format!("{parent}/{segment}"));
    // The URL parser changed nothing: the address is the one segment added.
    // It drops a segment of dots alone, which `check_email` refuses (no
    // `@`).
    let added = url
        .path()
        .strip_prefix(parent.as_str())
        .and_then(|rest| rest.strip_prefix('/'));
    if added != Some(segment.as_str()) {
        return Err(EmailUrlError::InvalidEmail(InvalidEmail::Form));
    }
    Ok(url)
}

/// Why [`user_by_email_url`] builds no URL. The texts quote neither the
/// address nor the issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EmailUrlError {
    #[error(transparent)]
    InvalidEmail(#[from] InvalidEmail),
    #[error(transparent)]
    Issuer(#[from] IssuerError),
}

/// A user's account, from `GET /auth/v1/users/{id}` and
/// `GET /auth/v1/users/email/{address}` (Rauthy 0.38's
/// `UserResponse`); Rauthy's other fields are ignored. `Debug` shows
/// neither the ID nor the email and names, so that a logged [`Lookup`]
/// does not tell whose account it is.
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
    /// Whether the person proved that the address is theirs. No default: a
    /// missing field is a malformed answer, never "not verified".
    pub email_verified: bool,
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
            .field("id", &"<redacted>")
            .field("email", &hidden(&self.email))
            .field("given_name", &hidden(&self.given_name))
            .field("family_name", &hidden(&self.family_name))
            .field("enabled", &self.enabled)
            .field("email_verified", &self.email_verified)
            .field("roles", &self.roles)
            .field("user_expires", &self.user_expires)
            .finish()
    }
}

/// What Rauthy says about a user ID, or about an address.
#[derive(Debug)]
#[non_exhaustive]
pub enum Lookup {
    /// `200` with the user's account.
    Found(User),
    /// Rauthy's own `404`, its JSON error body with the error `NotFound`:
    /// no such user. By address also: Rauthy answered a user with another
    /// address than the one asked for.
    NotFound,
    /// Rauthy's own `401` or `403` (its JSON error body): the API key is
    /// refused (expired, revoked, without Users: read).
    Unauthorized(StatusCode),
    /// Anything else: no answer, a redirect, a 5xx or 429, a 404, 401 or
    /// 403 without Rauthy's error body, an answer over the cap or one that
    /// does not parse.
    Unavailable(Unavailable),
}

/// Why there is no answer about the user. The texts are fixed: status and
/// kind, never the URL, the ID, the address or the body.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Unavailable {
    /// No answer, or the answer broke off; reqwest's error without its
    /// URL.
    #[error("Rauthy did not answer")]
    Request(#[source] reqwest::Error),
    /// An answer of a status that says nothing about the user (a redirect,
    /// a 5xx, a 429).
    #[error("Rauthy answered HTTP {}", .0.as_u16())]
    Status(StatusCode),
    /// A 404, 401 or 403 without Rauthy's error body (for a 404, with
    /// another error than `NotFound`): a page of something in front of it,
    /// such as a CDN (for example Cloudflare, error 1010), a firewall or an
    /// access proxy. It says nothing about the user or the key.
    #[error("HTTP {} without Rauthy's error body", .0.as_u16())]
    Foreign(StatusCode),
    /// The answer is larger than the cap.
    #[error("Rauthy's answer is larger than {0} bytes")]
    TooLarge(usize),
    /// A `200` that is not the asked user's account.
    #[error("Rauthy's answer is not the user's account")]
    Malformed,
    /// The client's issuer is not one to ask ([`check_issuer`]), so
    /// nothing was sent. [`Client::new`] refuses such an issuer, so a
    /// [`Client`] does not answer this.
    #[error("nothing was sent to Rauthy")]
    Issuer(#[source] IssuerError),
}

/// Rauthy's error body (its `ErrorResponse`), `{"error", "message"}`.
/// `error` is a variant of its `ErrorResponseType`: a name such as
/// `"NotFound"`, or an object for one with data (a 401's
/// `{"WWWAuthenticate": ...}`).
#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorType,
    #[expect(dead_code, reason = "required for the shape; never shown")]
    message: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ErrorType {
    Name(String),
    #[expect(dead_code, reason = "only its presence counts")]
    WithData(serde_json::Map<String, serde_json::Value>),
}

/// Rauthy's error body, if `body` is one.
fn rauthy_error(body: &[u8]) -> Option<ErrorType> {
    // The serde error is dropped: it may quote the body.
    serde_json::from_slice::<ErrorBody>(body)
        .ok()
        .map(|body| body.error)
}

/// What Rauthy's answer to `GET users/<id>` means: its status and its body
/// (as much as the caller read; a `200`, `401`, `403` and `404` need
/// one).
#[must_use]
pub fn parse_user(id: &str, status: StatusCode, body: &[u8]) -> Lookup {
    parse(status, body, |user| {
        if user.id == id {
            Lookup::Found(user)
        } else {
            Lookup::Unavailable(Unavailable::Malformed)
        }
    })
}

/// What Rauthy's answer to `GET users/email/<address>` means: its status
/// and its body (as much as the caller read; a `200`, `401`, `403` and
/// `404` need one).
///
/// A user is [`Lookup::Found`] only if the answer's address is `email`,
/// both in ASCII lower case. Another address, or none, is
/// [`Lookup::NotFound`]: the caller asked about `email`, and Rauthy has
/// said nothing about it.
#[must_use]
pub fn parse_user_by_email(email: &str, status: StatusCode, body: &[u8]) -> Lookup {
    let asked = normal_email(email);
    parse(status, body, |user| {
        if user.email.as_deref().map(normal_email) == Some(asked) {
            Lookup::Found(user)
        } else {
            Lookup::NotFound
        }
    })
}

/// [`parse_user`] and [`parse_user_by_email`]: `found` decides about a
/// `200`'s account.
fn parse(status: StatusCode, body: &[u8], found: impl FnOnce(User) -> Lookup) -> Lookup {
    match status {
        StatusCode::OK => match serde_json::from_slice::<User>(body) {
            // The serde error is dropped: it may quote the body.
            Ok(user) => found(user),
            Err(_) => Lookup::Unavailable(Unavailable::Malformed),
        },
        StatusCode::NOT_FOUND => match rauthy_error(body) {
            Some(ErrorType::Name(name)) if name == "NotFound" => Lookup::NotFound,
            _ => Lookup::Unavailable(Unavailable::Foreign(status)),
        },
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => match rauthy_error(body) {
            Some(_) => Lookup::Unauthorized(status),
            None => Lookup::Unavailable(Unavailable::Foreign(status)),
        },
        other => Lookup::Unavailable(Unavailable::Status(other)),
    }
}

/// Whether [`parse_user`] needs the body of an answer of `status`.
fn needs_body(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    )
}

/// [`Client`]'s settings.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Rauthy's issuer, `https://<host>/auth/v1/`: the API's paths start
    /// there. [`Client::new`] refuses one [`check_issuer`] does.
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
    #[error(transparent)]
    Issuer(#[from] IssuerError),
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
    /// [`check_issuer`] refuses the issuer, the key is not a header value,
    /// or the HTTP client cannot be built.
    pub fn new(config: Config) -> Result<Client, BuildError> {
        check_issuer(&config.issuer)?;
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
    /// Never: [`Client::new`] and [`user_url`] check the issuer alike
    /// ([`check_issuer`]).
    pub async fn get_user(&self, id: &str) -> Result<Lookup, InvalidId> {
        if !is_user_id(id) {
            return Err(InvalidId);
        }
        let url = user_url(&self.issuer, id)
            .expect("`Client::new` checked the issuer, and the ID its form just now");
        Ok(match self.get(url).await {
            Ok((status, body)) => parse_user(id, status, &body),
            Err(unavailable) => Lookup::Unavailable(unavailable),
        })
    }

    /// The user with the address `email`:
    /// `GET <issuer>users/email/<address>` ([`user_by_email_url`]).
    /// [`Lookup::Found`] only for a user whose address in Rauthy's answer
    /// is `email`, both in lower case ([`parse_user_by_email`]). Whether
    /// the user is enabled and the address verified is the caller's to
    /// check ([`User::enabled`], [`User::email_verified`],
    /// [`User::user_expires`]).
    ///
    /// # Errors
    ///
    /// [`check_email`] refuses the address; then nothing is sent.
    pub async fn get_user_by_email(&self, email: &str) -> Result<Lookup, InvalidEmail> {
        let url = match user_by_email_url(&self.issuer, email) {
            Ok(url) => url,
            Err(EmailUrlError::InvalidEmail(invalid)) => return Err(invalid),
            // `Client::new` checked the issuer.
            Err(EmailUrlError::Issuer(issuer)) => {
                return Ok(Lookup::Unavailable(Unavailable::Issuer(issuer)));
            }
        };
        Ok(match self.get(url).await {
            Ok((status, body)) => parse_user_by_email(email, status, &body),
            Err(unavailable) => Lookup::Unavailable(unavailable),
        })
    }

    /// The status of `GET url` with the key, and the body if the status
    /// needs one ([`needs_body`]), at most `max_body` bytes of it.
    async fn get(&self, url: Url) -> Result<(StatusCode, Vec<u8>), Unavailable> {
        let response = self
            .http
            .get(url)
            .header(AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|e| Unavailable::Request(e.without_url()))?;
        let status = response.status();
        if !needs_body(status) {
            return Ok((status, Vec::new()));
        }
        Ok((status, read_capped(response, self.max_body).await?))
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
