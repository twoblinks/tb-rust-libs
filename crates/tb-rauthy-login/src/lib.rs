//! A web service's login through Rauthy and the session it gives.
//!
//! The login is an authorization code with PKCE (S256), as one of Rauthy's
//! public clients: no client secret. Its state, nonce and verifier travel
//! in a cookie for its few minutes, unsigned: the cookie's `__Host-` prefix
//! keeps other hosts from setting it, and it is useless without the code
//! Rauthy gives that browser.
//!
//! The session is the ID token itself, in a cookie of its own. Every
//! request checks it as the callback does ([`Rauthy::session`]): Rauthy's
//! signature, issuer, audience, expiry, that it is an ID token. The
//! service keeps no key and no state.
//!
//! - [`Rauthy`]: the discovery document, the keys, starting ([`Options`]),
//!   finishing a login, checking a session, a logout.
//! - [`IdTokens`]: an ID token that a client sends, checked without a
//!   session of the service's own ([`IdProof`]).
//! - [`peek`], [`in_window`]: the login cookie at a callback without a code.
//! - [`Cookies`]: the names and `Set-Cookie` values of the service's
//!   cookies, and reading one from a request ([`cookie_value`]).
//! - [`next_path`]: where a login may end, a path of the service itself.
//! - [`bearer`] (feature `sts`): a person's session from an STS's bearer
//!   token instead of a login.
//!
//! The HTTP routes and pages stay the service's: this crate has no web
//! framework.

#[cfg(feature = "sts")]
pub mod bearer;
mod cookies;

pub use cookies::{Cookies, LOGIN, MAX_SERVICE, SESSION, cookie_value};

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use url::Url;

/// How long a login may take, the login cookie's lifetime.
pub const LOGIN_LIFETIME: u64 = 600;

/// Rauthy's `typ` of an ID token; its access tokens are `Bearer`, its
/// refresh tokens `Refresh`.
const ID_TOKEN_TYP: &str = "Id";
/// Rauthy's `typ` of an access token.
const ACCESS_TOKEN_TYP: &str = "Bearer";

/// The scopes a login asks for unless [`Config::scopes`] says otherwise.
pub const DEFAULT_SCOPES: &str = "openid profile email";

/// How far a token's `nbf` may be ahead of the service's clock: Rauthy
/// sets it to the time it signs, and the two clocks may differ by a little.
const NBF_LEEWAY: u64 = 60;
/// What an expired token is refused with, as jsonwebtoken names it.
const EXPIRED: &str = "ExpiredSignature";

/// The login's settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Rauthy's issuer, compared exactly with the discovery document's and
    /// with `iss` (`https://…/auth/v1/`).
    pub issuer: String,
    /// The service's client in Rauthy: a public client, the ID token's
    /// audience.
    pub client_id: String,
    /// Where Rauthy sends the browser back to, as registered in the client
    /// (`https://<service>/auth/callback`).
    pub redirect_uri: Url,
    /// The `User-Agent` of every request to Rauthy, the service's name and
    /// version (`concat!("example/", env!("CARGO_PKG_VERSION"))`): a proxy
    /// in front of Rauthy may refuse some script user agents, and reqwest
    /// sends none of its own.
    pub user_agent: String,
    /// The role that lets a person in: without it, [`Rauthy::finish`] and
    /// [`Rauthy::session`] fail with `Forbidden`. `None` lets in everyone
    /// Rauthy logs in for this client.
    pub role: Option<String>,
    /// Keep the login's access token ([`Finished::access_token`]), for a
    /// service that exchanges it (RFC 8693 token exchange); `false` leaves
    /// it unread.
    pub keep_access_token: bool,
    /// The authorization request's `scope`, separated by spaces
    /// ([`DEFAULT_SCOPES`]); it must include `openid`. Rauthy puts
    /// `groups` in the ID token only when it is asked for.
    pub scopes: String,
    pub timing: Timing,
}

/// How the service asks Rauthy: [`Timing::default`] when serving, shorter
/// in tests.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// The limit of each request to Rauthy.
    pub timeout: Duration,
    /// The least time between two fetches of Rauthy's keys, whether the
    /// last one worked or not: tokens with unknown `kid`s, or a Rauthy
    /// that is down, do not make the service ask for each request.
    pub keys_floor: Duration,
    /// The same for the discovery document, until one is fetched.
    pub discovery_floor: Duration,
    /// How long fetched keys are used before the next use fetches them
    /// again, so that a key Rauthy removed stops working. When that fetch
    /// fails, the keys are used on.
    pub keys_max_age: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            timeout: Duration::from_secs(10),
            keys_floor: Duration::from_secs(60),
            discovery_floor: Duration::from_secs(10),
            keys_max_age: Duration::from_secs(3600),
        }
    }
}

/// The longest `next` a login carries. With [`MAX_EXTRA`], the login
/// cookie, base64 of its JSON, stays under 3.9 KB, within browsers' 4 KB
/// for a cookie's name and value (the test `login_cookie_size`).
const MAX_NEXT: usize = 2048;

/// The most bytes [`Options::extra`] takes, as compact JSON; a larger one
/// fails [`Rauthy::start_with`] with [`LoginError::Extra`].
pub const MAX_EXTRA: usize = 512;

/// OIDC's `prompt` of a login ([`Options::prompt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    /// `none`: Rauthy shows nothing. Without a Rauthy session it sends the
    /// browser back with `error=login_required` instead of a code
    /// ([`peek`]).
    None,
    /// `login`: Rauthy asks the person to log in even with a session.
    Login,
}

impl Prompt {
    /// The parameter's value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Prompt::None => "none",
            Prompt::Login => "login",
        }
    }
}

/// How a login starts ([`Rauthy::start_with`]). `Options::default()` is a
/// plain login that ends at `/`.
#[derive(Debug, Clone, Default)]
pub struct Options<'a> {
    /// Where the login ends ([`next_path`], else `/`).
    pub next: &'a str,
    /// The login runs in a window of its own ([`Finished::popup`]).
    pub popup: bool,
    /// OIDC's `max_age` (seconds): Rauthy asks the person to log in again
    /// when their session there is older, so the ID token's `auth_time` is
    /// at most that old. For a service that wants a recent login for some
    /// action; without it Rauthy may reuse an old session.
    pub max_age: Option<u64>,
    /// OIDC's `prompt`.
    pub prompt: Option<Prompt>,
    /// The service's own data for the end of the login: carried in the
    /// login cookie and returned as [`Finished::extra`] and
    /// [`Peeked::extra`]. Plain text in the browser's cookie: no secrets.
    /// Unsigned like the rest of the cookie, so the service checks it again
    /// when it comes back. [`Finished`]'s and [`Peeked`]'s `Debug` print
    /// it. At most [`MAX_EXTRA`] bytes as JSON; `null` is none.
    pub extra: Option<serde_json::Value>,
}

/// A login that has started: where to send the browser, and the login
/// cookie's value.
pub struct Started {
    pub url: Url,
    pub cookie_value: String,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Started")
            .field("url", &self.url.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

/// What the login cookie carries.
#[derive(Serialize, Deserialize)]
struct State {
    #[expect(clippy::struct_field_names, reason = "OAuth's name for it")]
    state: String,
    nonce: String,
    verifier: String,
    exp: u64,
    /// Where to go after the login: a path, query and fragment of the
    /// service.
    next: String,
    /// The login runs in a window of its own (a re-login while a page
    /// stays open), whose page the service shows at the end.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    popup: bool,
    /// [`Options::extra`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extra: Option<serde_json::Value>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

impl State {
    fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).expect("serializes"))
    }

    fn decode(cookie: &str, now: u64) -> Result<State, LoginError> {
        let json = URL_SAFE_NO_PAD
            .decode(cookie)
            .map_err(|_| LoginError::Cookie)?;
        let state: State = serde_json::from_slice(&json).map_err(|_| LoginError::Cookie)?;
        if now >= state.exp {
            return Err(LoginError::Cookie);
        }
        Ok(state)
    }
}

/// Whether the login cookie `cookie` is of a login in a window of its own
/// ([`Options::popup`]), so that its failure is told to the page too. For
/// any failed callback, also one without a `state`; [`peek`] needs the
/// state and gives the rest of the cookie.
#[must_use]
pub fn in_window(cookie: &str, now: u64) -> bool {
    State::decode(cookie, now).is_ok_and(|s| s.popup)
}

/// The login cookie of a callback that came back with Rauthy's `error`
/// instead of a code (`login_required` after [`Prompt::None`]): its
/// `next`, `popup` and `extra`, to go on or to show the failure. Asks
/// Rauthy nothing.
///
/// # Errors
///
/// `Cookie` when the cookie is broken or expired; `State` when `state` is
/// not the login's.
pub fn peek(cookie: &str, state: &str, now: u64) -> Result<Peeked, LoginError> {
    let saved = State::decode(cookie, now)?;
    if !constant_time_eq(saved.state.as_bytes(), state.as_bytes()) {
        return Err(LoginError::State);
    }
    Ok(Peeked {
        next: next_path(&saved.next).unwrap_or_else(|| "/".to_owned()),
        popup: saved.popup,
        extra: saved.extra,
    })
}

/// What a login cookie holds for a callback without a code ([`peek`]).
/// Its `Debug` prints `extra`.
#[derive(Debug, Clone, PartialEq)]
pub struct Peeked {
    /// Where the login was to end, checked again ([`next_path`]).
    pub next: String,
    /// [`Options::popup`].
    pub popup: bool,
    /// [`Options::extra`], as the browser sent it back: check it again.
    pub extra: Option<serde_json::Value>,
}

/// Why a login failed. The texts are for the log.
#[derive(Debug, Error)]
pub enum LoginError {
    #[error("the login cookie is missing, expired or broken")]
    Cookie,
    #[error("the state does not match the cookie's")]
    State,
    #[error("Rauthy is unavailable: {0}")]
    Unavailable(String),
    /// Rauthy refuses the code: used already, or the verifier does not
    /// match (a reload of the callback, the back button).
    #[error("Rauthy refuses the code: {0}")]
    Refused(String),
    #[error("unexpected answer from Rauthy: {0}")]
    Protocol(String),
    #[error("the ID token is not valid: {0}")]
    Token(String),
    /// [`Options::extra`] is larger than [`MAX_EXTRA`]: the service's
    /// mistake, before anything is sent.
    #[error("the login's extra data has {0} bytes, more than {MAX_EXTRA}")]
    Extra(usize),
    /// Rauthy logged the person in, but without [`Config::role`]. The
    /// service shows its own page for it; no session cookie is set.
    #[error("{sub} lacks the role")]
    Forbidden {
        /// Rauthy's user ID, for the logs.
        sub: String,
        /// The login ran in a window of its own ([`Options::popup`]).
        popup: bool,
    },
}

/// Why a session cookie is not a session.
#[derive(Debug, Error)]
pub enum SessionError {
    /// Rauthy's keys or discovery document cannot be fetched.
    #[error("Rauthy is unavailable: {0}")]
    Unavailable(String),
    /// Expired, or not Rauthy's token for this client.
    #[error("the ID token is not valid: {0}")]
    Invalid(String),
    /// A valid ID token without [`Config::role`]: from a login made before
    /// the role was taken away, or under a configuration without a role.
    #[error("{sub} lacks the role")]
    Forbidden {
        /// Rauthy's user ID, for the logs.
        sub: String,
    },
}

/// Why an ID token without a session proves nothing
/// ([`IdTokens::verify_at`]).
#[derive(Debug, Error)]
pub enum IdTokenError {
    /// Rauthy's keys or discovery document cannot be fetched.
    #[error("Rauthy is unavailable: {0}")]
    Unavailable(String),
    /// Not Rauthy's ID token for this client.
    #[error("the ID token is not valid: {0}")]
    Invalid(String),
    /// Rauthy's ID token for this client, valid in everything but its
    /// expiry: its signature and every other check held, and its `exp` is
    /// before the caller's time. With what it said, which proves nothing
    /// now: for a service that answers "send a newer one" to it, and
    /// checks first whose it is.
    #[error("the ID token has expired")]
    Expired(Box<IdProof>),
}

impl IdTokenError {
    /// The kind of error, without its text, which may quote a claim of
    /// the token: `unavailable`, `invalid` or `expired`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            IdTokenError::Unavailable(_) => "unavailable",
            IdTokenError::Invalid(_) => "invalid",
            IdTokenError::Expired(_) => "expired",
        }
    }
}

impl From<LoginError> for IdTokenError {
    fn from(e: LoginError) -> Self {
        match SessionError::from(e) {
            SessionError::Unavailable(m) => IdTokenError::Unavailable(m),
            // No role is asked for: never `Forbidden`.
            other => IdTokenError::Invalid(match other {
                SessionError::Invalid(m) => m,
                other => other.to_string(),
            }),
        }
    }
}

impl From<IdTokenError> for SessionError {
    fn from(e: IdTokenError) -> Self {
        match e {
            IdTokenError::Unavailable(m) => SessionError::Unavailable(m),
            IdTokenError::Invalid(m) => SessionError::Invalid(m),
            IdTokenError::Expired(_) => SessionError::Invalid(EXPIRED.into()),
        }
    }
}

impl From<LoginError> for SessionError {
    fn from(e: LoginError) -> Self {
        match e {
            LoginError::Token(m) => SessionError::Invalid(m),
            LoginError::Forbidden { sub, .. } => SessionError::Forbidden { sub },
            other => SessionError::Unavailable(other.to_string()),
        }
    }
}

/// The endpoints, from the discovery document.
#[derive(Debug, Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    /// RP-initiated logout; Rauthy's `/oidc/logout`.
    end_session_endpoint: Option<Url>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: SecretString,
    /// Kept for a service that exchanges it ([`Finished::access_token`]).
    access_token: Option<SecretString>,
}

#[derive(Deserialize)]
struct IdClaims {
    nonce: Option<String>,
    sub: String,
    exp: u64,
    nbf: Option<u64>,
    /// Rauthy's kind of token ([`ID_TOKEN_TYP`]).
    typ: Option<String>,
    /// A string or a list; jsonwebtoken checks it holds the client.
    aud: serde_json::Value,
    azp: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    /// Only with the scope `groups`.
    #[serde(default)]
    groups: Vec<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    preferred_username: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    /// When Rauthy issued the token ([`IdProof::issued`]).
    iat: Option<u64>,
    /// When the person logged in ([`IdProof::logged_in`]).
    #[serde(default, deserialize_with = "whole_seconds")]
    auth_time: Option<u64>,
    /// The Rauthy session the login went through. Its ID is the value of
    /// Rauthy's session cookie, a credential: only its presence is read.
    sid: Option<serde::de::IgnoredAny>,
}

/// A claim that is a time in whole Unix seconds; anything else (a string,
/// a fraction, a negative number) is no time, as if the claim were
/// missing, and does not make the token invalid.
fn whole_seconds<'de, D: serde::Deserializer<'de>>(claim: D) -> Result<Option<u64>, D::Error> {
    Ok(serde_json::Value::deserialize(claim)?.as_u64())
}

/// Who a session is, from its ID token. With [`Config::role`], only a
/// person who holds it gets one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Rauthy's user ID, for the logs.
    pub sub: String,
    /// `name`, else `preferred_username`.
    pub name: Option<String>,
    /// `preferred_username`: Rauthy's user name (its email unless set).
    pub preferred_username: Option<String>,
    pub email: Option<String>,
    /// The token's expiry, Unix seconds.
    pub expires: u64,
    /// Rauthy's roles of the person (`roles`).
    pub roles: Vec<String>,
    /// Rauthy's groups of the person (`groups`), with the scope `groups`
    /// ([`Config::scopes`]); empty without.
    pub groups: Vec<String>,
    /// The token names the Rauthy session it came from (`sid`). Only then
    /// does [`Rauthy::logout`] end just that session.
    pub has_sid: bool,
}

impl Session {
    fn from_claims(claims: IdClaims) -> Session {
        Session {
            roles: claims.roles,
            groups: claims.groups,
            sub: claims.sub,
            name: claims.name.or_else(|| claims.preferred_username.clone()),
            preferred_username: claims.preferred_username,
            email: claims.email,
            expires: claims.exp,
            has_sid: claims.sid.is_some(),
        }
    }
}

/// What an ID token proves about a person, for a service that keeps no
/// session ([`IdTokens::verify`]). Its `Debug` prints `sub`, `issued` and
/// `expires` only: the name and the address are personal data.
#[derive(Clone, PartialEq, Eq)]
pub struct IdProof {
    /// Rauthy's user ID.
    pub sub: String,
    /// When Rauthy issued the token (`iat`), Unix seconds. Not checked
    /// here: how old a proof may be is the service's rule.
    pub issued: u64,
    /// The token's expiry, Unix seconds.
    pub expires: u64,
    /// When the person logged in at Rauthy (`auth_time`), Unix seconds:
    /// the time of the login, also in a token that a refresh of that
    /// login gave. None when the token has no such claim, or one that is
    /// no whole number of seconds. Not checked here.
    pub logged_in: Option<u64>,
    /// `name`, with the scope `profile`. Not `preferred_username`, which
    /// Rauthy sets to the address.
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    /// With the scope `email`.
    pub email: Option<String>,
    /// `email_verified` is `true`; a token without the claim has `false`.
    pub email_verified: bool,
}

impl std::fmt::Debug for IdProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdProof")
            .field("sub", &self.sub)
            .field("issued", &self.issued)
            .field("expires", &self.expires)
            .field("logged_in", &self.logged_in)
            .finish_non_exhaustive()
    }
}

/// The settings of [`IdTokens`].
#[derive(Debug, Clone)]
pub struct IdTokensConfig {
    /// As [`Config::issuer`].
    pub issuer: String,
    /// The Rauthy client whose ID tokens are taken: their only audience.
    pub client_id: String,
    /// As [`Config::user_agent`].
    pub user_agent: String,
    pub timing: Timing,
}

/// Checks ID tokens that a client of Rauthy sends to a service, without a
/// login or a session of the service's own: an app logs in at Rauthy
/// itself and proves with its ID token who uses it.
///
/// An ID token is a credential (its holder can end the person's login at
/// Rauthy): the service neither keeps nor logs it.
#[derive(Debug)]
pub struct IdTokens {
    rauthy: Rauthy,
}

impl IdTokens {
    /// As [`Rauthy::new`]: fetches nothing yet.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built.
    ///
    /// # Panics
    ///
    /// Never: the placeholder is a URL.
    pub fn new(config: IdTokensConfig) -> reqwest::Result<IdTokens> {
        let rauthy = Rauthy::new(Config {
            issuer: config.issuer,
            client_id: config.client_id,
            // Never sent: this type starts no login.
            redirect_uri: Url::parse("http://localhost/").expect("a URL"),
            user_agent: config.user_agent,
            role: None,
            keep_access_token: false,
            scopes: DEFAULT_SCOPES.to_owned(),
            timing: config.timing,
        })?;
        Ok(IdTokens { rauthy })
    }

    /// Rauthy's issuer, as configured.
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.rauthy.issuer()
    }

    /// What `id_token` proves now, by this computer's clock
    /// ([`IdTokens::verify_at`]).
    ///
    /// # Errors
    ///
    /// See [`SessionError`]; never `Forbidden`.
    pub async fn verify(&self, id_token: &str) -> Result<IdProof, SessionError> {
        Ok(self.verify_at(id_token, unix_now()).await?)
    }

    /// What `id_token` proves at `now` (Unix seconds), the caller's time:
    /// a service whose rules for a proof's age go by a clock of its own
    /// passes that clock's. Checked as a session's ID token (Rauthy's
    /// signature by `kid`, `EdDSA`, `iss`, `typ`, `azp`, `exp`, `nbf`), and
    /// beyond that its audience is the client alone and it says when it
    /// was issued (`iat`). No role is asked for, and no nonce: whose token
    /// it is (`sub`), how old it may be and whether the address must be
    /// verified are the service's to check.
    ///
    /// The expiry is checked last: a token is [`IdTokenError::Expired`]
    /// only when everything else held, the signature first.
    ///
    /// # Errors
    ///
    /// See [`IdTokenError`].
    pub async fn verify_at(&self, id_token: &str, now: u64) -> Result<IdProof, IdTokenError> {
        let claims = self
            .rauthy
            .verify_but_expiry(id_token, ID_TOKEN_TYP, now)
            .await?;
        if !only_audience(&claims.aud, &self.rauthy.client_id) {
            return Err(IdTokenError::Invalid("another audience beside ours".into()));
        }
        let Some(issued) = claims.iat else {
            return Err(IdTokenError::Invalid("no iat".into()));
        };
        let expired = expired(&claims, now);
        let proof = IdProof {
            sub: claims.sub,
            issued,
            expires: claims.exp,
            logged_in: claims.auth_time,
            name: claims.name,
            given_name: claims.given_name,
            family_name: claims.family_name,
            email: claims.email,
            email_verified: claims.email_verified == Some(true),
        };
        if expired {
            return Err(IdTokenError::Expired(Box::new(proof)));
        }
        Ok(proof)
    }
}

/// Whether the token's `exp` is before `now`: it is valid in the second
/// of its expiry, as jsonwebtoken has it without a leeway.
fn expired(claims: &IdClaims, now: u64) -> bool {
    claims.exp < now
}

/// Whether `aud` names `client` and nothing else: the string, or a list of
/// it alone.
fn only_audience(aud: &serde_json::Value, client: &str) -> bool {
    match aud {
        serde_json::Value::String(one) => one == client,
        serde_json::Value::Array(all) => {
            !all.is_empty() && all.iter().all(|a| a.as_str() == Some(client))
        }
        _ => false,
    }
}

/// A login that has ended ([`Rauthy::finish`]). Its `Debug` prints
/// `session`, `next`, `popup` and `extra`, not the tokens.
pub struct Finished {
    pub session: Session,
    /// The ID token: the session cookie's value.
    pub id_token: SecretString,
    /// The access token of the same person, checked as [`Rauthy::access`]
    /// does, and its `exp`: for a service that exchanges it (RFC 8693 token
    /// exchange). `None` without [`Config::keep_access_token`],
    /// when Rauthy gave none, or one that is not valid.
    pub access_token: Option<(SecretString, u64)>,
    /// Where to go now, checked again ([`next_path`]).
    pub next: String,
    /// The login ran in a window of its own ([`Options::popup`]).
    pub popup: bool,
    /// [`Options::extra`], as the browser sent it back: check it again.
    pub extra: Option<serde_json::Value>,
}

impl std::fmt::Debug for Finished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Finished")
            .field("session", &self.session)
            .field("next", &self.next)
            .field("popup", &self.popup)
            .field("extra", &self.extra)
            .finish_non_exhaustive()
    }
}

/// Rauthy's keys by `kid`, and when they were fetched.
#[derive(Default)]
struct Keys {
    by_kid: HashMap<String, DecodingKey>,
    /// The last fetch that worked.
    fetched: Option<Instant>,
    /// The last fetch, whether it worked or not.
    attempted: Option<Instant>,
    /// The last fetch failed (or gave no keys).
    failed: bool,
}

/// Rauthy: the login's settings, its endpoints and its keys.
pub struct Rauthy {
    http: reqwest::Client,
    issuer: String,
    client_id: String,
    redirect_uri: Url,
    role: Option<String>,
    keep_access_token: bool,
    scopes: String,
    endpoints: RwLock<Option<Arc<Endpoints>>>,
    /// The last fetch of the discovery document; held while fetching it.
    discovering: Mutex<Option<Instant>>,
    /// Shared with a refresh in the background ([`Rauthy::key`]).
    keys: Arc<RwLock<Keys>>,
    /// Held while the keys are fetched, so that one request fetches them.
    fetching: Arc<Mutex<()>>,
    timing: Timing,
}

impl std::fmt::Debug for Rauthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rauthy")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl Rauthy {
    /// Builds the HTTP client: Mozilla's roots alone (the same on every
    /// machine and in the Nix sandbox), no proxy, the timing's timeout per
    /// request, no redirects. Installs ring as rustls' default provider
    /// unless the process has one. Fetches nothing yet.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be built.
    pub fn new(config: Config) -> reqwest::Result<Rauthy> {
        // `Err` means a provider is installed already, which is fine.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| reqwest::Certificate::from_der(der))
            .collect::<reqwest::Result<Vec<_>>>()?;
        let http = reqwest::Client::builder()
            .timeout(config.timing.timeout)
            .no_proxy()
            .user_agent(config.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(roots)
            .build()?;
        Ok(Rauthy {
            http,
            issuer: config.issuer,
            client_id: config.client_id,
            redirect_uri: config.redirect_uri,
            role: config.role,
            keep_access_token: config.keep_access_token,
            scopes: config.scopes,
            endpoints: RwLock::new(None),
            discovering: Mutex::new(None),
            keys: Arc::new(RwLock::new(Keys::default())),
            fetching: Arc::new(Mutex::new(())),
            timing: config.timing,
        })
    }

    /// Rauthy's issuer, as configured.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The discovery document: fetched once it is needed, and kept. After
    /// a failed fetch, the next one waits for the timing's
    /// `discovery_floor`.
    async fn endpoints(&self) -> Result<Arc<Endpoints>, LoginError> {
        if let Some(endpoints) = self.endpoints.read().await.as_ref() {
            return Ok(endpoints.clone());
        }
        let mut attempted = self.discovering.lock().await;
        if let Some(endpoints) = self.endpoints.read().await.as_ref() {
            return Ok(endpoints.clone());
        }
        if attempted.is_some_and(|at| at.elapsed() < self.timing.discovery_floor) {
            return Err(LoginError::Unavailable(
                "the discovery document could not be fetched a moment ago".into(),
            ));
        }
        *attempted = Some(Instant::now());
        let url = discovery_url(&self.issuer)
            .map_err(|e| LoginError::Protocol(format!("the issuer: {e}")))?;
        let endpoints: Endpoints = get_json(&self.http, url.as_str()).await?;
        if endpoints.issuer != self.issuer {
            return Err(LoginError::Protocol(format!(
                "the discovery document names issuer {}",
                endpoints.issuer
            )));
        }
        let endpoints = Arc::new(endpoints);
        *self.endpoints.write().await = Some(endpoints.clone());
        Ok(endpoints)
    }

    /// Rauthy's end-session endpoint, where the logout sends the browser.
    ///
    /// # Errors
    ///
    /// The discovery document cannot be fetched or names none.
    pub async fn end_session(&self) -> Result<Url, LoginError> {
        self.endpoints()
            .await?
            .end_session_endpoint
            .clone()
            .ok_or_else(|| LoginError::Protocol("no end_session_endpoint".into()))
    }

    /// Logs out the Rauthy session `id_token` names (its `sid`): a
    /// server's RP-initiated logout, a `POST` of `id_token_hint` to the
    /// end-session endpoint. The browser's next login then asks. Rauthy
    /// takes a request without `Sec-Fetch-Site` for a server's and answers
    /// `200`, not a redirect.
    ///
    /// Send it once, and only for a token with a `sid`
    /// ([`Session::has_sid`]): for one without, or whose session is gone,
    /// Rauthy ends all of the person's sessions.
    ///
    /// # Errors
    ///
    /// Rauthy names no end-session endpoint, cannot be reached or does not
    /// answer `200` (`Unavailable`).
    pub async fn logout(&self, id_token: &SecretString) -> Result<(), LoginError> {
        let url = self.end_session().await?;
        let response = self
            .http
            .post(url)
            .form(&[("id_token_hint", id_token.expose_secret())])
            .send()
            .await
            .map_err(|e| LoginError::Unavailable(e.to_string()))?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(LoginError::Unavailable(format!(
                "end-session endpoint: HTTP {status}"
            )));
        }
        Ok(())
    }

    /// Starts a login at `now` as `options` say: `Options { next, popup,
    /// ..Options::default() }` for a plain one.
    ///
    /// # Errors
    ///
    /// `Extra` when [`Options::extra`] is too large; else the discovery
    /// document cannot be fetched.
    pub async fn start_with(&self, now: u64, options: Options<'_>) -> Result<Started, LoginError> {
        let extra = options.extra.filter(|v| !v.is_null());
        if let Some(extra) = &extra {
            // `Display` is compact JSON, as the cookie holds it.
            let size = extra.to_string().len();
            if size > MAX_EXTRA {
                return Err(LoginError::Extra(size));
            }
        }
        let endpoints = self.endpoints().await?;
        let state = State {
            state: random_b64::<16>(),
            nonce: random_b64::<16>(),
            verifier: random_b64::<32>(),
            exp: now + LOGIN_LIFETIME,
            next: next_path(options.next).unwrap_or_else(|| "/".to_owned()),
            popup: options.popup,
            extra,
        };
        let challenge = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(state.verifier.as_bytes()));
        let mut url = endpoints.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", self.redirect_uri.as_str())
            .append_pair("scope", &self.scopes)
            .append_pair("state", &state.state)
            .append_pair("nonce", &state.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(max_age) = options.max_age {
            url.query_pairs_mut()
                .append_pair("max_age", &max_age.to_string());
        }
        if let Some(prompt) = options.prompt {
            url.query_pairs_mut().append_pair("prompt", prompt.as_str());
        }
        Ok(Started {
            url,
            cookie_value: state.encode(),
        })
    }

    /// Ends a login: checks the cookie and the state, redeems the code,
    /// checks the ID token, its nonce and [`Config::role`].
    ///
    /// # Errors
    ///
    /// See [`LoginError`].
    pub async fn finish(
        &self,
        cookie: &str,
        state: &str,
        code: &str,
        now: u64,
    ) -> Result<Finished, LoginError> {
        let saved = State::decode(cookie, now)?;
        if !constant_time_eq(saved.state.as_bytes(), state.as_bytes()) {
            return Err(LoginError::State);
        }
        let endpoints = self.endpoints().await?;
        let response = self
            .http
            .post(endpoints.token_endpoint.clone())
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", &self.client_id),
                ("code_verifier", &saved.verifier),
            ])
            .send()
            .await
            .map_err(|e| LoginError::Unavailable(e.to_string()))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| LoginError::Unavailable(e.to_string()))?;
        // The body may quote the request; only the status is logged.
        if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(LoginError::Refused(format!(
                "token endpoint: HTTP {status}"
            )));
        }
        if !status.is_success() {
            return Err(LoginError::Unavailable(format!(
                "token endpoint: HTTP {status}"
            )));
        }
        let tokens: TokenResponse = serde_json::from_slice(&body)
            .map_err(|_| LoginError::Protocol("the token response does not parse".into()))?;
        let claims = self
            .verify(tokens.id_token.expose_secret(), ID_TOKEN_TYP)
            .await?;
        if claims.nonce.as_deref() != Some(saved.nonce.as_str()) {
            return Err(LoginError::Token("the nonce does not match".into()));
        }
        if !self.has_role(&claims) {
            return Err(LoginError::Forbidden {
                sub: claims.sub,
                popup: saved.popup,
            });
        }
        // Without a valid access token the login still works: only a
        // service that exchanges it needs it.
        let access_token = match tokens.access_token.filter(|_| self.keep_access_token) {
            Some(token) => match self.access(token.expose_secret(), &claims.sub).await {
                Ok(exp) => Some((token, exp)),
                Err(e) => {
                    tracing::info!(sub = claims.sub, error = %e, "the login's access token is not used");
                    None
                }
            },
            None => None,
        };
        Ok(Finished {
            session: Session::from_claims(claims),
            id_token: tokens.id_token,
            access_token,
            next: next_path(&saved.next).unwrap_or_else(|| "/".to_owned()),
            popup: saved.popup,
            extra: saved.extra,
        })
    }

    /// The session a session cookie holds: its ID token checked as at the
    /// callback (without the nonce, which only the login knew), and
    /// [`Config::role`].
    ///
    /// # Errors
    ///
    /// See [`SessionError`]: `Forbidden` without the role.
    pub async fn session(&self, id_token: &str) -> Result<Session, SessionError> {
        let claims = self.verify(id_token, ID_TOKEN_TYP).await?;
        if !self.has_role(&claims) {
            return Err(SessionError::Forbidden { sub: claims.sub });
        }
        Ok(Session::from_claims(claims))
    }

    /// Checks an access token of this client as an ID token is checked,
    /// but with `typ` `Bearer`, and that it is `sub`'s; its `exp`. An
    /// access cookie must belong to the session it comes with. The role is
    /// the session's to check.
    ///
    /// # Errors
    ///
    /// See [`SessionError`]; never `Forbidden`.
    pub async fn access(&self, access_token: &str, sub: &str) -> Result<u64, SessionError> {
        let claims = self.verify(access_token, ACCESS_TOKEN_TYP).await?;
        if claims.sub != sub {
            return Err(SessionError::Invalid(
                "the access token is another person's".into(),
            ));
        }
        Ok(claims.exp)
    }

    /// Whether the claims hold [`Config::role`], or there is none.
    fn has_role(&self, claims: &IdClaims) -> bool {
        self.role
            .as_deref()
            .is_none_or(|role| claims.roles.iter().any(|r| r == role))
    }

    /// The key for `kid` if the keys are younger than the timing's
    /// `keys_max_age`.
    async fn fresh_key(&self, kid: &str) -> Option<DecodingKey> {
        let keys = self.keys.read().await;
        keys.fetched
            .is_some_and(|at| at.elapsed() < self.timing.keys_max_age)
            .then(|| keys.by_kid.get(kid).cloned())
            .flatten()
    }

    /// The key for `kid`: from the kept keys while they are fresh, else
    /// from Rauthy, at most once per the timing's `keys_floor`. A failed
    /// fetch, or one without keys, keeps the keys there were. Kept keys
    /// that are too old but have `kid` answer at once, and are fetched
    /// again in the background: a Rauthy that hangs holds up only the
    /// tokens the service has no key for.
    async fn key(&self, kid: &str) -> Result<DecodingKey, LoginError> {
        if let Some(key) = self.fresh_key(kid).await {
            return Ok(key);
        }
        let (old, recent) = {
            let keys = self.keys.read().await;
            let recent = keys
                .attempted
                .is_some_and(|at| at.elapsed() < self.timing.keys_floor);
            (keys.by_kid.get(kid).cloned(), recent)
        };
        if let Some(key) = old {
            // Unless one was tried within the floor or runs already.
            if !recent
                && let Ok(fetching) = self.fetching.clone().try_lock_owned()
                && let Some(endpoints) = self.endpoints.read().await.clone()
            {
                let (http, keys, floor) =
                    (self.http.clone(), self.keys.clone(), self.timing.keys_floor);
                tokio::spawn(async move {
                    let _fetching = fetching;
                    refresh(&keys, floor, || fetch_keys(&http, &endpoints.jwks_uri)).await;
                });
            }
            return Ok(key);
        }
        let _fetching = self.fetching.lock().await;
        // Another request may have fetched them meanwhile.
        if let Some(key) = self.fresh_key(kid).await {
            return Ok(key);
        }
        refresh(&self.keys, self.timing.keys_floor, || async {
            let endpoints = self.endpoints().await?;
            fetch_keys(&self.http, &endpoints.jwks_uri).await
        })
        .await;
        let keys = self.keys.read().await;
        match keys.by_kid.get(kid) {
            Some(key) => Ok(key.clone()),
            None if keys.failed => Err(LoginError::Unavailable(
                "Rauthy's keys cannot be fetched".into(),
            )),
            None => Err(LoginError::Token("no key for the token's kid".into())),
        }
    }

    /// The claims of `token`, valid now by this computer's clock.
    async fn verify(&self, token: &str, typ: &str) -> Result<IdClaims, LoginError> {
        let now = unix_now();
        let claims = self.verify_but_expiry(token, typ, now).await?;
        // The session ends at `exp`, as the cookie does: no leeway.
        if expired(&claims, now) {
            return Err(LoginError::Token(EXPIRED.into()));
        }
        Ok(claims)
    }

    /// The claims of `token`, checked at `now` in everything but its
    /// expiry (`exp` must be there), which is the caller's to check
    /// ([`expired`]).
    async fn verify_but_expiry(
        &self,
        token: &str,
        typ: &str,
        now: u64,
    ) -> Result<IdClaims, LoginError> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| LoginError::Token(e.to_string()))?;
        if header.alg != Algorithm::EdDSA {
            return Err(LoginError::Token(format!("algorithm {:?}", header.alg)));
        }
        // Rauthy names the key of every token it signs.
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| LoginError::Token("no kid".into()))?;
        let key = self.key(kid).await?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        // `exp` must be there, and the caller checks it against `now`:
        // jsonwebtoken reads this computer's clock. `nbf` is checked
        // below, with a leeway of its own.
        validation.validate_exp = false;
        validation.leeway = 0;
        let claims = jsonwebtoken::decode::<IdClaims>(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(|e| LoginError::Token(e.to_string()))?;
        self.check_claims(&claims, typ, now)?;
        Ok(claims)
    }

    /// What jsonwebtoken does not check: the kind of token (`typ`: an ID
    /// token, not an access or refresh token of the same client, or the
    /// other way round); issued to this client (`azp`, required when `aud`
    /// names more than one); not before `nbf`.
    fn check_claims(&self, claims: &IdClaims, typ: &str, now: u64) -> Result<(), LoginError> {
        if claims.typ.as_deref() != Some(typ) {
            return Err(LoginError::Token(format!("typ {:?}", claims.typ)));
        }
        let audiences = claims.aud.as_array().map_or(1, Vec::len);
        match claims.azp.as_deref() {
            Some(azp) if azp != self.client_id => {
                return Err(LoginError::Token(format!("azp {azp}")));
            }
            None if audiences > 1 => {
                return Err(LoginError::Token("several audiences and no azp".into()));
            }
            _ => {}
        }
        if claims.nbf.is_some_and(|nbf| nbf > now + NBF_LEEWAY) {
            return Err(LoginError::Token("not valid yet (nbf)".into()));
        }
        Ok(())
    }
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
) -> Result<T, LoginError> {
    let response = http
        .get(url)
        .send()
        .await
        .map_err(|e| LoginError::Unavailable(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(LoginError::Unavailable(format!("HTTP {status} from {url}")));
    }
    let body = response
        .bytes()
        .await
        .map_err(|e| LoginError::Unavailable(e.to_string()))?;
    serde_json::from_slice(&body).map_err(|_| LoginError::Protocol(format!("{url} does not parse")))
}

async fn fetch_keys(
    http: &reqwest::Client,
    jwks_uri: &Url,
) -> Result<HashMap<String, DecodingKey>, LoginError> {
    let set: JwkSet = get_json(http, jwks_uri.as_str()).await?;
    Ok(set
        .keys
        .iter()
        .filter_map(|jwk| {
            let kid = jwk.common.key_id.clone()?;
            DecodingKey::from_jwk(jwk).ok().map(|key| (kid, key))
        })
        .collect())
}

/// Fetches the keys with `fetch` into `keys`, unless the last attempt was
/// less than `floor` ago. The attempt counts before it is made; a failed
/// fetch, or one without keys, keeps the keys there were. The caller
/// holds [`Rauthy`]'s `fetching`.
async fn refresh<F, Fut>(keys: &RwLock<Keys>, floor: Duration, fetch: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<HashMap<String, DecodingKey>, LoginError>>,
{
    {
        let mut keys = keys.write().await;
        if keys.attempted.is_some_and(|at| at.elapsed() < floor) {
            return;
        }
        keys.attempted = Some(Instant::now());
    }
    let fetched = fetch().await;
    let mut keys = keys.write().await;
    match fetched {
        Ok(by_kid) if !by_kid.is_empty() => {
            keys.by_kid = by_kid;
            keys.fetched = Some(Instant::now());
            keys.failed = false;
        }
        Ok(_) => {
            tracing::warn!("Rauthy's key set has no usable key; keeping the keys");
            keys.failed = true;
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot fetch Rauthy's keys; keeping the keys");
            keys.failed = true;
        }
    }
}

/// The discovery document's URL: below the issuer's path, which Rauthy's
/// ends with a `/`.
fn discovery_url(issuer: &str) -> Result<Url, url::ParseError> {
    let mut base = Url::parse(issuer)?;
    if !base.path().ends_with('/') {
        let path = format!("{}/", base.path());
        base.set_path(&path);
    }
    base.join(".well-known/openid-configuration")
}

/// `value` as a path, query and fragment of the service itself, where a login
/// may end: starting with one `/` (not `//`, another host), and exactly
/// as a URL serializes it: no dot segments (also not percent-encoded) or
/// backslashes, nothing a browser would resolve differently. The fragment
/// may carry a link's arguments. Longer than
/// 2048 bytes (`MAX_NEXT`), it is the path and query alone, if those fit.
/// `None` for anything else.
///
/// # Panics
///
/// Never: the base URL is fixed.
#[must_use]
pub fn next_path(value: &str) -> Option<String> {
    // Not parsed when far too long: a URL's query is at most a few KB.
    if value.len() > 8 * MAX_NEXT || !value.starts_with('/') || value.contains('\\') {
        return None;
    }
    let base = Url::parse("http://service.invalid/").expect("a valid URL");
    let url = base.join(value).ok()?;
    if url.origin() != base.origin() {
        return None;
    }
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let without_fragment = path.len();
    if let Some(fragment) = url.fragment() {
        path.push('#');
        path.push_str(fragment);
    }
    // The URL's own form, or nothing: what it changed (`.`, `..`, `%2e`)
    // a browser resolves too, so it could change the host (`/.//evil`).
    if path != value || path.starts_with("//") {
        return None;
    }
    if path.len() > MAX_NEXT {
        path.truncate(without_fragment);
    }
    (path.len() <= MAX_NEXT).then_some(path)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_b64<const N: usize>() -> String {
    // rand::random uses ThreadRng, a CryptoRng seeded from the OS.
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; N]>())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "app:read";

    fn config(issuer: &str, timing: Timing) -> Config {
        Config {
            issuer: issuer.to_owned(),
            client_id: "app".to_owned(),
            redirect_uri: Url::parse("https://app.example/auth/callback").unwrap(),
            user_agent: "rauthy-login-test".to_owned(),
            role: Some(ROLE.to_owned()),
            keep_access_token: false,
            scopes: DEFAULT_SCOPES.to_owned(),
            timing,
        }
    }

    fn state(exp: u64) -> State {
        State {
            state: "the-state".into(),
            nonce: "the-nonce".into(),
            verifier: "the-verifier".into(),
            exp,
            next: "/?path=x".into(),
            popup: true,
            extra: Some(serde_json::json!({"section": "forgejo"})),
        }
    }

    /// A login that ends at `next`, at once.
    async fn start(rauthy: &Rauthy, next: &str, popup: bool) -> Result<Started, LoginError> {
        rauthy
            .start_with(
                unix_now(),
                Options {
                    next,
                    popup,
                    ..Options::default()
                },
            )
            .await
    }

    #[test]
    fn next_paths() {
        for (value, expected) in [
            ("/", "/"),
            ("/?path=/nix/store/abc-hello", "/?path=/nix/store/abc-hello"),
            ("/bench/", "/bench/"),
            ("/a/b?x=%2F", "/a/b?x=%2F"),
            ("/#x", "/#x"),
            (
                "/#ref=main&flake=app&attr=ciChecks.x86_64-linux.crate-web",
                "/#ref=main&flake=app&attr=ciChecks.x86_64-linux.crate-web",
            ),
            ("/?a=1#path=/nix/store/abc-x", "/?a=1#path=/nix/store/abc-x"),
        ] {
            assert_eq!(next_path(value).as_deref(), Some(expected), "{value}");
        }
        for bad in [
            "",
            "x",
            "//evil.example/",
            "/\\evil.example/",
            "/.//evil.example/x",
            "/a/..//evil.example/",
            "/%2e//evil.example",
            "/%2E%2E//evil.example",
            "/.\\/evil",
            "/./x",
            "/a/../b",
            "/a/%2e%2e/b",
            "/a b",
            "https://evil.example/",
            "/#a b",
            "/#a\"b",
            "//evil.example/#x",
            &format!("/{}", "x".repeat(MAX_NEXT)),
            &format!("/?a={}#b", "x".repeat(MAX_NEXT)),
        ] {
            assert_eq!(next_path(bad), None, "{bad}");
        }
        // A long fragment fits; a longer one goes, the path and query stay.
        let long = format!("/?a=1#{}", "x".repeat(MAX_NEXT - 6));
        assert_eq!(next_path(&long).as_deref(), Some(long.as_str()));
        let longer = format!("/?a=1#{}", "x".repeat(MAX_NEXT));
        assert_eq!(next_path(&longer).as_deref(), Some("/?a=1"));
    }

    #[test]
    fn login_cookie_size() {
        // The longest `next` and `extra`, with the values `start` makes.
        let extra = serde_json::Value::String("x".repeat(MAX_EXTRA - 2));
        assert_eq!(serde_json::to_vec(&extra).unwrap().len(), MAX_EXTRA);
        let state = State {
            state: random_b64::<16>(),
            nonce: random_b64::<16>(),
            verifier: random_b64::<32>(),
            exp: 4_102_444_800,
            next: format!("/#{}", "x".repeat(MAX_NEXT - 2)),
            popup: true,
            extra: Some(extra),
        };
        // The longest service name.
        let name = format!("__Host-{}_{LOGIN}", "x".repeat(MAX_SERVICE));
        let size = name.len() + state.encode().len();
        assert!(size < 3900, "{size}");
    }

    #[test]
    fn discovery() {
        for issuer in ["https://a.example/auth/v1/", "https://a.example/auth/v1"] {
            assert_eq!(
                discovery_url(issuer).unwrap().as_str(),
                "https://a.example/auth/v1/.well-known/openid-configuration"
            );
        }
    }

    #[test]
    fn cookie_round_trip_and_expiry() {
        let cookie = state(10).encode();
        let back = State::decode(&cookie, 9).unwrap();
        assert_eq!(back.verifier, "the-verifier");
        assert_eq!(back.next, "/?path=x");
        assert!(back.popup);
        assert_eq!(back.extra, Some(serde_json::json!({"section": "forgejo"})));
        // A cookie without `extra` (or `popup`).
        let plain = URL_SAFE_NO_PAD
            .encode(r#"{"state":"s","nonce":"n","verifier":"v","exp":10,"next":"/"}"#);
        let plain = State::decode(&plain, 1).unwrap();
        assert_eq!(plain.extra, None);
        assert!(!plain.popup);
        assert!(matches!(
            State::decode(&cookie, 10),
            Err(LoginError::Cookie)
        ));
        assert!(matches!(State::decode("%%%", 1), Err(LoginError::Cookie)));
        assert!(matches!(
            State::decode(&URL_SAFE_NO_PAD.encode("{}"), 1),
            Err(LoginError::Cookie)
        ));
    }

    #[test]
    fn debug_redacts() {
        let text = format!("{:?}", state(1));
        assert!(!text.contains("the-"), "{text}");
    }

    #[test]
    fn peeks() {
        let cookie = state(10).encode();
        assert_eq!(
            peek(&cookie, "the-state", 9).unwrap(),
            Peeked {
                next: "/?path=x".into(),
                popup: true,
                extra: Some(serde_json::json!({"section": "forgejo"})),
            }
        );
        assert!(matches!(peek(&cookie, "other", 9), Err(LoginError::State)));
        assert!(matches!(
            peek(&cookie, "the-state", 10),
            Err(LoginError::Cookie)
        ));
        assert!(matches!(
            peek("%%%", "the-state", 1),
            Err(LoginError::Cookie)
        ));
        // `next` is checked again: the cookie is the browser's.
        let mut evil = state(10);
        evil.next = "//evil.example/".into();
        assert_eq!(peek(&evil.encode(), "the-state", 1).unwrap().next, "/");
    }

    #[tokio::test]
    async fn state_must_match() {
        let rauthy = Rauthy::new(config("https://auth.example/", Timing::default())).unwrap();
        // Refused before any request to Rauthy.
        assert!(matches!(
            rauthy
                .finish(&state(100).encode(), "wrong", "code", 1)
                .await,
            Err(LoginError::State)
        ));
    }

    #[test]
    fn claims_checked_by_hand() {
        let rauthy = Rauthy::new(config("https://auth.example/", Timing::default())).unwrap();
        let claims = |typ: Option<&str>, aud: serde_json::Value, azp: Option<&str>, nbf| IdClaims {
            nonce: None,
            sub: "s".into(),
            exp: 1,
            nbf,
            auth_time: None,
            typ: typ.map(str::to_owned),
            aud,
            azp: azp.map(str::to_owned),
            roles: Vec::new(),
            groups: Vec::new(),
            name: None,
            given_name: None,
            family_name: None,
            preferred_username: None,
            email: None,
            email_verified: None,
            iat: None,
            sid: None,
        };
        let one = serde_json::json!("app");
        let two = serde_json::json!(["app", "other"]);
        let now = 1000;
        for ok in [
            claims(Some("Id"), one.clone(), None, None),
            claims(Some("Id"), one.clone(), Some("app"), Some(now)),
            claims(Some("Id"), two.clone(), Some("app"), Some(now + NBF_LEEWAY)),
        ] {
            assert!(rauthy.check_claims(&ok, ID_TOKEN_TYP, now).is_ok());
        }
        for bad in [
            claims(Some("Bearer"), one.clone(), None, None),
            claims(Some("Refresh"), one.clone(), None, None),
            claims(None, one.clone(), None, None),
            claims(Some("Id"), one.clone(), Some("another"), None),
            claims(Some("Id"), two.clone(), None, None),
            claims(Some("Id"), one.clone(), None, Some(now + NBF_LEEWAY + 1)),
        ] {
            assert!(rauthy.check_claims(&bad, ID_TOKEN_TYP, now).is_err());
        }
        // An access token: `Bearer`, and nothing else.
        let access = claims(Some("Bearer"), one.clone(), Some("app"), None);
        assert!(rauthy.check_claims(&access, ACCESS_TOKEN_TYP, now).is_ok());
        for bad in [
            claims(Some("Id"), one.clone(), Some("app"), None),
            claims(Some("Refresh"), one.clone(), None, None),
            claims(None, one.clone(), None, None),
            claims(Some("Bearer"), one.clone(), Some("another"), None),
        ] {
            assert!(rauthy.check_claims(&bad, ACCESS_TOKEN_TYP, now).is_err());
        }
    }

    #[tokio::test]
    async fn access_tokens() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let access = |sub: &str, typ: &str| {
            let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
            header.kid = Some("test".into());
            let claims = serde_json::json!({
                "iss": stand_in.issuer.get().unwrap(), "aud": "app", "azp": "app",
                "sub": sub, "typ": typ, "exp": unix_now() + 300,
            });
            let key = jsonwebtoken::EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap();
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        };
        let exp = rauthy
            .access(&access("person-1", "Bearer"), "person-1")
            .await
            .unwrap();
        assert!(exp > unix_now());
        for (token, why) in [
            (access("person-2", "Bearer"), "another person's"),
            (access("person-1", "Id"), "an ID token"),
            (stand_in.token("test"), "the session's ID token"),
        ] {
            assert!(
                matches!(
                    rauthy.access(&token, "person-1").await,
                    Err(SessionError::Invalid(_))
                ),
                "{why}"
            );
        }
    }

    /// A stand-in Rauthy: discovery, keys and the token endpoint. Counts
    /// the fetches of the discovery document and the keys, and answers 500
    /// while `down`.
    #[derive(Clone, Default)]
    struct StandIn {
        issuer: Arc<std::sync::OnceLock<String>>,
        down: Arc<std::sync::atomic::AtomicBool>,
        /// The keys take a minute to answer.
        hang: Arc<std::sync::atomic::AtomicBool>,
        discoveries: Arc<std::sync::atomic::AtomicUsize>,
        fetches: Arc<std::sync::atomic::AtomicUsize>,
        /// The issuer the discovery document names, if not its own.
        names_issuer: Arc<std::sync::Mutex<Option<String>>>,
        /// Codes given out ([`StandIn::authorize`]): the code, the nonce
        /// and the PKCE challenge. The token endpoint redeems each once.
        codes: Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
        /// What the token endpoint found wrong in a request, which it
        /// refused with 400 ([`StandIn::assert_requests_ok`]): a panic in
        /// its task would only drop the connection.
        mismatches: Arc<std::sync::Mutex<Vec<String>>>,
        /// The token endpoint's answer, if not a token.
        token_status: Arc<std::sync::Mutex<Option<u16>>>,
        /// Claims that replace the ID token's; `null` removes one.
        claims: Arc<std::sync::Mutex<serde_json::Map<String, serde_json::Value>>>,
        /// The `id_token_hint`s the end-session endpoint was sent.
        logouts: Arc<std::sync::Mutex<Vec<String>>>,
        /// The end-session endpoint's answer, if not `200`.
        logout_status: Arc<std::sync::Mutex<Option<u16>>>,
    }

    /// A fake signing key of the stand-in, made for this test, and its
    /// public key (the JWK's `x`).
    const KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIEtzqIKERMeSzhNiKFa3FPzDXfHN3urwIJox2B94QZby
-----END PRIVATE KEY-----
";
    const KEY_X: &str = "b7bJwmR0GEP7Mfp1MwQuYfrmAoVCtnRZLJacKmVR07w";

    #[derive(Deserialize)]
    struct LogoutForm {
        id_token_hint: String,
    }

    #[derive(Deserialize)]
    struct TokenForm {
        grant_type: String,
        code: String,
        redirect_uri: String,
        client_id: String,
        code_verifier: String,
    }

    impl StandIn {
        async fn start() -> StandIn {
            use axum::http::StatusCode;
            use axum::response::IntoResponse as _;
            use std::sync::atomic::Ordering::SeqCst;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stand_in = StandIn::default();
            let issuer = format!(
                "http://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            );
            stand_in.issuer.set(issuer).unwrap();
            let (a, b, c) = (stand_in.clone(), stand_in.clone(), stand_in.clone());
            let router = axum::Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    axum::routing::get(move || async move {
                        a.discoveries.fetch_add(1, SeqCst);
                        if a.down.load(SeqCst) {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        let issuer = a.issuer.get().unwrap();
                        let named = a.names_issuer.lock().unwrap().clone();
                        axum::Json(serde_json::json!({
                            "issuer": named.as_deref().unwrap_or(issuer),
                            "authorization_endpoint": format!("{issuer}authorize"),
                            "token_endpoint": format!("{issuer}token"),
                            "jwks_uri": format!("{issuer}jwks"),
                            "end_session_endpoint": format!("{issuer}oidc/logout"),
                        }))
                        .into_response()
                    }),
                )
                .route(
                    "/jwks",
                    axum::routing::get(move || async move {
                        b.fetches.fetch_add(1, SeqCst);
                        if b.hang.load(SeqCst) {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        if b.down.load(SeqCst) {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        axum::Json(serde_json::json!({"keys": [{
                            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "test",
                            "x": KEY_X,
                        }]}))
                        .into_response()
                    }),
                )
                .route(
                    "/token",
                    axum::routing::post(move |axum::Form(f): axum::Form<TokenForm>| async move {
                        if let Some(status) = *c.token_status.lock().unwrap() {
                            return StatusCode::from_u16(status).unwrap().into_response();
                        }
                        for (what, value, expected) in [
                            ("grant_type", &f.grant_type, "authorization_code"),
                            ("client_id", &f.client_id, "app"),
                            (
                                "redirect_uri",
                                &f.redirect_uri,
                                "https://app.example/auth/callback",
                            ),
                        ] {
                            if value != expected {
                                let reason = format!("{what} {value:?}, not {expected:?}");
                                c.mismatches.lock().unwrap().push(reason.clone());
                                return (StatusCode::BAD_REQUEST, reason).into_response();
                            }
                        }
                        // Redeemed once, if the verifier matches.
                        let (nonce, challenge) = {
                            let mut codes = c.codes.lock().unwrap();
                            let Some(i) = codes.iter().position(|(code, _, _)| *code == f.code)
                            else {
                                return StatusCode::BAD_REQUEST.into_response();
                            };
                            let (_, nonce, challenge) = codes.remove(i);
                            (nonce, challenge)
                        };
                        let computed = URL_SAFE_NO_PAD
                            .encode(sha2::Sha256::digest(f.code_verifier.as_bytes()));
                        if computed != challenge {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        axum::Json(serde_json::json!({
                            "access_token": "unused", "token_type": "Bearer",
                            "id_token": c.mint("test", Some(&nonce)),
                        }))
                        .into_response()
                    }),
                )
                .route("/oidc/logout", stand_in.clone().logout_route());
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            stand_in
        }

        /// The end-session endpoint: records the `id_token_hint`, answers
        /// `logout_status`.
        fn logout_route(self) -> axum::routing::MethodRouter {
            axum::routing::post(move |axum::Form(f): axum::Form<LogoutForm>| async move {
                self.logouts.lock().unwrap().push(f.id_token_hint);
                let status = self.logout_status.lock().unwrap().unwrap_or(200);
                http::StatusCode::from_u16(status).unwrap()
            })
        }

        fn rauthy(&self, timing: Timing) -> Rauthy {
            Rauthy::new(self.config(timing)).unwrap()
        }

        fn config(&self, timing: Timing) -> Config {
            config(
                self.issuer.get().unwrap(),
                Timing {
                    timeout: Duration::from_secs(5),
                    ..timing
                },
            )
        }

        /// What Rauthy's login page does: checks the request, gives out a
        /// code for its nonce and challenge. The state and the code.
        fn authorize(&self, started: &Started) -> (String, String) {
            let issuer = self.issuer.get().unwrap();
            assert!(
                started
                    .url
                    .as_str()
                    .starts_with(&format!("{issuer}authorize?"))
            );
            let query: HashMap<String, String> = started.url.query_pairs().into_owned().collect();
            assert_eq!(query["response_type"], "code");
            assert_eq!(query["client_id"], "app");
            assert_eq!(query["redirect_uri"], "https://app.example/auth/callback");
            assert!(
                query["scope"].split(' ').any(|s| s == "openid"),
                "{}",
                query["scope"]
            );
            assert_eq!(query["code_challenge_method"], "S256");
            let code = random_b64::<8>();
            self.codes.lock().unwrap().push((
                code.clone(),
                query["nonce"].clone(),
                query["code_challenge"].clone(),
            ));
            (query["state"].clone(), code)
        }

        /// An ID token as Rauthy's for the client `app`, signed with the
        /// key `kid`, then the stand-in's `claims` over it.
        fn mint(&self, kid: &str, nonce: Option<&str>) -> String {
            let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
            header.kid = Some(kid.into());
            let mut claims = serde_json::json!({
                "iss": self.issuer.get().unwrap(), "aud": "app", "azp": "app",
                "sub": "person-1", "typ": "Id", "nbf": unix_now(), "exp": unix_now() + 300,
                "roles": ["x", ROLE], "preferred_username": "ada", "nonce": nonce,
            });
            for (k, v) in self.claims.lock().unwrap().iter() {
                if v.is_null() {
                    claims.as_object_mut().unwrap().remove(k);
                } else {
                    claims[k] = v.clone();
                }
            }
            let key = jsonwebtoken::EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap();
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        }

        /// The token endpoint found nothing wrong in the requests.
        fn assert_requests_ok(&self) {
            assert_eq!(*self.mismatches.lock().unwrap(), Vec::<String>::new());
        }

        fn token(&self, kid: &str) -> String {
            self.mint(kid, None)
        }

        fn counts(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::SeqCst;
            (self.discoveries.load(SeqCst), self.fetches.load(SeqCst))
        }

        /// Waits until the counts are `expected` (a fetch in the
        /// background), for at most 5 seconds; then checks that they stay
        /// so for a moment.
        async fn wait_for(&self, expected: (usize, usize)) {
            let started = Instant::now();
            while self.counts() != expected && started.elapsed() < Duration::from_secs(5) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(self.counts(), expected);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(self.counts(), expected);
        }
    }

    #[tokio::test]
    async fn unknown_kids_refetch_once_per_floor() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing {
            keys_floor: Duration::from_millis(500),
            ..Timing::default()
        });
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert_eq!(stand_in.counts(), (1, 1));
        // Within the floor: refused without asking.
        for _ in 0..3 {
            assert!(matches!(
                rauthy.session(&stand_in.token("other")).await,
                Err(SessionError::Invalid(_))
            ));
        }
        assert_eq!(stand_in.counts(), (1, 1));
        // After it: asked once, then refused again without asking.
        tokio::time::sleep(Duration::from_millis(600)).await;
        for _ in 0..3 {
            assert!(matches!(
                rauthy.session(&stand_in.token("other")).await,
                Err(SessionError::Invalid(_))
            ));
        }
        assert_eq!(stand_in.counts(), (1, 2));
        // The known key still works.
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert_eq!(stand_in.counts(), (1, 2));
    }

    #[tokio::test]
    async fn rauthy_down() {
        use std::sync::atomic::Ordering::SeqCst;
        let stand_in = StandIn::start().await;
        stand_in.down.store(true, SeqCst);
        let rauthy = stand_in.rauthy(Timing {
            keys_floor: Duration::from_millis(400),
            discovery_floor: Duration::from_millis(400),
            keys_max_age: Duration::from_millis(400),
            ..Timing::default()
        });
        // The discovery document fails: asked once per floor.
        for _ in 0..3 {
            assert!(matches!(
                rauthy.session(&stand_in.token("test")).await,
                Err(SessionError::Unavailable(_))
            ));
        }
        assert_eq!(stand_in.counts(), (1, 0));
        tokio::time::sleep(Duration::from_millis(500)).await;
        stand_in.down.store(false, SeqCst);
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert_eq!(stand_in.counts(), (2, 1));
        // The keys grow old while Rauthy is down: fetched again once, and
        // the kept key is used on.
        stand_in.down.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;
        for _ in 0..3 {
            assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        }
        // The fetch runs in the background.
        stand_in.wait_for((2, 2)).await;
        // An unknown kid then is Rauthy's being unavailable.
        assert!(matches!(
            rauthy.session(&stand_in.token("other")).await,
            Err(SessionError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn keys_have_a_max_age() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing {
            keys_floor: Duration::ZERO,
            keys_max_age: Duration::from_millis(500),
            ..Timing::default()
        });
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert_eq!(stand_in.counts(), (1, 1));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        // Fetched again in the background, then fresh.
        stand_in.wait_for((1, 2)).await;
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        assert_eq!(stand_in.counts(), (1, 2));
    }

    #[tokio::test]
    async fn old_keys_answer_while_rauthy_hangs() {
        use std::sync::atomic::Ordering::SeqCst;
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing {
            keys_floor: Duration::ZERO,
            keys_max_age: Duration::from_millis(100),
            ..Timing::default()
        });
        assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        stand_in.hang.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        // The keys are too old: each request answers at once with the
        // kept key, while one fetch hangs in the background.
        let started = Instant::now();
        for _ in 0..3 {
            assert!(rauthy.session(&stand_in.token("test")).await.is_ok());
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        // One fetch for the three, still hanging.
        stand_in.wait_for((1, 2)).await;
    }

    /// `max_age` reaches Rauthy's authorization request only when asked
    /// for (Rauthy 0.37 then starts a new session when its session is
    /// older: src/api/src/oidc.rs, `force_new_session`).
    #[tokio::test]
    async fn max_age_is_sent_when_asked() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let max_age = |started: &Started| {
            started
                .url
                .query_pairs()
                .find(|(k, _)| k == "max_age")
                .map(|(_, v)| v.into_owned())
        };
        let plain = start(&rauthy, "/", true).await.unwrap();
        assert_eq!(max_age(&plain), None);
        let fresh = rauthy
            .start_with(
                unix_now(),
                Options {
                    max_age: Some(3600),
                    ..Options::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(max_age(&fresh).as_deref(), Some("3600"));
    }

    /// A login from start to finish, then its ID token as a session.
    #[tokio::test]
    async fn a_login() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let started = start(&rauthy, "/a?b=1#c", false).await.unwrap();
        let (state, code) = stand_in.authorize(&started);
        let finished = rauthy
            .finish(&started.cookie_value, &state, &code, unix_now())
            .await;
        // The token endpoint's reason first, if it refused the request.
        stand_in.assert_requests_ok();
        let finished = finished.unwrap();
        assert_eq!(finished.next, "/a?b=1#c");
        assert!(!finished.popup);
        assert!(!in_window(&started.cookie_value, unix_now()));
        assert_eq!(finished.session.sub, "person-1");
        assert_eq!(finished.session.name.as_deref(), Some("ada"));
        assert_eq!(finished.session.preferred_username.as_deref(), Some("ada"));
        assert_eq!(finished.session.roles, ["x", ROLE]);
        assert_eq!(finished.session.groups, Vec::<String>::new());
        assert!(!finished.session.has_sid);
        assert_eq!(finished.extra, None);
        let session = rauthy
            .session(finished.id_token.expose_secret())
            .await
            .unwrap();
        assert_eq!(session, finished.session);
        // A code works once (a reload of the callback).
        assert!(matches!(
            rauthy
                .finish(&started.cookie_value, &state, &code, unix_now())
                .await,
            Err(LoginError::Refused(_))
        ));
        // A `next` of another host ends at `/`; the window is remembered.
        let started = start(&rauthy, "//evil.example/", true).await.unwrap();
        assert!(in_window(&started.cookie_value, unix_now()));
        let (state, code) = stand_in.authorize(&started);
        let finished = rauthy
            .finish(&started.cookie_value, &state, &code, unix_now())
            .await
            .unwrap();
        assert_eq!(finished.next, "/");
        assert!(finished.popup);
        stand_in.assert_requests_ok();
    }

    #[tokio::test]
    async fn the_verifier_must_match() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let started = start(&rauthy, "/", false).await.unwrap();
        let (state, code) = stand_in.authorize(&started);
        let mut saved = State::decode(&started.cookie_value, unix_now()).unwrap();
        saved.verifier = random_b64::<32>();
        assert!(matches!(
            rauthy
                .finish(&saved.encode(), &state, &code, unix_now())
                .await,
            Err(LoginError::Refused(_))
        ));
        stand_in.assert_requests_ok();
    }

    #[tokio::test]
    async fn the_nonce_must_match() {
        let stand_in = StandIn::start().await;
        stand_in
            .claims
            .lock()
            .unwrap()
            .insert("nonce".into(), "another".into());
        let rauthy = stand_in.rauthy(Timing::default());
        let started = start(&rauthy, "/", false).await.unwrap();
        let (state, code) = stand_in.authorize(&started);
        assert!(matches!(
            rauthy
                .finish(&started.cookie_value, &state, &code, unix_now())
                .await,
            Err(LoginError::Token(_))
        ));
        stand_in.assert_requests_ok();
    }

    /// Without the role, neither a login nor a session succeeds; without a
    /// role configured, both do.
    #[tokio::test]
    async fn the_role() {
        let stand_in = StandIn::start().await;
        stand_in.claims.lock().unwrap().insert(
            "roles".into(),
            serde_json::json!(["app:write", "app:read2"]),
        );
        let rauthy = stand_in.rauthy(Timing::default());
        let started = start(&rauthy, "/", true).await.unwrap();
        let (state, code) = stand_in.authorize(&started);
        match rauthy
            .finish(&started.cookie_value, &state, &code, unix_now())
            .await
        {
            Err(LoginError::Forbidden { sub, popup }) => {
                assert_eq!(sub, "person-1");
                assert!(popup);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            rauthy.session(&stand_in.token("test")).await,
            Err(SessionError::Forbidden { sub }) if sub == "person-1"
        ));
        // No roles at all.
        stand_in
            .claims
            .lock()
            .unwrap()
            .insert("roles".into(), serde_json::Value::Null);
        assert!(matches!(
            rauthy.session(&stand_in.token("test")).await,
            Err(SessionError::Forbidden { .. })
        ));

        let anyone = Rauthy::new(Config {
            role: None,
            ..config(stand_in.issuer.get().unwrap(), Timing::default())
        })
        .unwrap();
        let session = anyone.session(&stand_in.token("test")).await.unwrap();
        assert_eq!(session.roles, Vec::<String>::new());
        let started = start(&anyone, "/", false).await.unwrap();
        let (state, code) = stand_in.authorize(&started);
        assert!(
            anyone
                .finish(&started.cookie_value, &state, &code, unix_now())
                .await
                .is_ok()
        );
        stand_in.assert_requests_ok();
    }

    #[tokio::test]
    async fn the_discovery_documents_issuer() {
        let stand_in = StandIn::start().await;
        *stand_in.names_issuer.lock().unwrap() = Some("https://elsewhere.example/".into());
        let rauthy = stand_in.rauthy(Timing::default());
        assert!(matches!(
            start(&rauthy, "/", false).await,
            Err(LoginError::Protocol(_))
        ));
        assert!(matches!(
            rauthy.session(&stand_in.token("test")).await,
            Err(SessionError::Unavailable(_))
        ));
    }

    /// The token endpoint's refusals end the login; its being unavailable,
    /// or too busy, is Rauthy's being unavailable.
    #[tokio::test]
    async fn token_endpoint_answers() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        for (status, refused) in [
            (400, true),
            (401, true),
            (429, false),
            (500, false),
            (503, false),
        ] {
            *stand_in.token_status.lock().unwrap() = Some(status);
            let started = start(&rauthy, "/", false).await.unwrap();
            let (state, code) = stand_in.authorize(&started);
            let result = rauthy
                .finish(&started.cookie_value, &state, &code, unix_now())
                .await;
            if refused {
                assert!(
                    matches!(result, Err(LoginError::Refused(_))),
                    "{status}: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(LoginError::Unavailable(_))),
                    "{status}: {result:?}"
                );
            }
        }
        stand_in.assert_requests_ok();
    }

    fn query_value(started: &Started, key: &str) -> Option<String> {
        started
            .url
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// `start_with`'s options reach Rauthy's authorization request and the
    /// end of the login: `prompt`, `max_age`, and `extra` through the
    /// cookie to `finish` and `peek`.
    #[tokio::test]
    async fn start_with_options() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let plain = rauthy
            .start_with(unix_now(), Options::default())
            .await
            .unwrap();
        assert_eq!(query_value(&plain, "prompt"), None);
        assert_eq!(query_value(&plain, "max_age"), None);
        assert_eq!(
            query_value(&plain, "scope").as_deref(),
            Some(DEFAULT_SCOPES)
        );
        let extra = serde_json::json!({
            "section": "forgejo",
            "switch": {"step": "logout", "service": "meet"},
        });
        let started = rauthy
            .start_with(
                unix_now(),
                Options {
                    next: "/x",
                    popup: true,
                    max_age: Some(60),
                    prompt: Some(Prompt::None),
                    extra: Some(extra.clone()),
                },
            )
            .await
            .unwrap();
        assert_eq!(query_value(&started, "prompt").as_deref(), Some("none"));
        assert_eq!(query_value(&started, "max_age").as_deref(), Some("60"));
        let (state, code) = stand_in.authorize(&started);
        assert_eq!(
            peek(&started.cookie_value, &state, unix_now()).unwrap(),
            Peeked {
                next: "/x".into(),
                popup: true,
                extra: Some(extra.clone()),
            }
        );
        let finished = rauthy
            .finish(&started.cookie_value, &state, &code, unix_now())
            .await
            .unwrap();
        assert_eq!(finished.extra, Some(extra));
        assert_eq!(finished.next, "/x");
        assert!(finished.popup);
        let login = rauthy
            .start_with(
                unix_now(),
                Options {
                    prompt: Some(Prompt::Login),
                    ..Options::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(query_value(&login, "prompt").as_deref(), Some("login"));
        stand_in.assert_requests_ok();
    }

    /// `extra` is at most `MAX_EXTRA` bytes of JSON; `null` is none.
    #[tokio::test]
    async fn extra_has_a_limit() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let start = |extra: serde_json::Value| {
            rauthy.start_with(
                unix_now(),
                Options {
                    extra: Some(extra),
                    ..Options::default()
                },
            )
        };
        // Counted as the cookie holds it: `é` is two bytes, `"` and `\`
        // two with their escapes, `\n` two.
        let unusual = "é\"\\\n";
        assert_eq!(serde_json::to_string(unusual).unwrap().len(), 2 + 8);
        for fill in ["x", "é", "\"", "\n"] {
            let fill_len = serde_json::to_string(fill).unwrap().len() - 2;
            let body = format!("{unusual}{}", fill.repeat((MAX_EXTRA - 2 - 8) / fill_len));
            let pad = MAX_EXTRA - serde_json::to_string(&body).unwrap().len();
            let largest = serde_json::Value::String(format!("{body}{}", "x".repeat(pad)));
            assert_eq!(largest.to_string().len(), MAX_EXTRA, "{fill:?}");
            let started = start(largest.clone()).await.unwrap();
            let (state, _) = stand_in.authorize(&started);
            assert_eq!(
                peek(&started.cookie_value, &state, unix_now())
                    .unwrap()
                    .extra,
                Some(largest.clone())
            );
            let mut larger = largest.as_str().unwrap().to_owned();
            larger.push_str(fill);
            assert!(
                matches!(
                    start(serde_json::Value::String(larger)).await,
                    Err(LoginError::Extra(size)) if size == MAX_EXTRA + fill_len
                ),
                "{fill:?}"
            );
        }
        let larger = serde_json::Value::String("x".repeat(MAX_EXTRA - 1));
        assert!(matches!(
            start(larger).await,
            Err(LoginError::Extra(size)) if size == MAX_EXTRA + 1
        ));
        let started = start(serde_json::Value::Null).await.unwrap();
        let (state, _) = stand_in.authorize(&started);
        assert_eq!(
            peek(&started.cookie_value, &state, unix_now())
                .unwrap()
                .extra,
            None
        );
    }

    /// `Config::scopes` is the request's `scope`; the ID token's `groups`,
    /// `preferred_username` and `sid` reach the session.
    #[tokio::test]
    async fn scopes_and_claims() {
        let stand_in = StandIn::start().await;
        let rauthy = Rauthy::new(Config {
            scopes: "openid profile email groups".into(),
            ..stand_in.config(Timing::default())
        })
        .unwrap();
        stand_in.claims.lock().unwrap().extend([
            ("groups".into(), serde_json::json!(["admin", "access/x"])),
            ("sid".into(), serde_json::json!("rauthy-session")),
            ("name".into(), serde_json::json!("Ada Lovelace")),
        ]);
        let started = start(&rauthy, "/", false).await.unwrap();
        assert_eq!(
            query_value(&started, "scope").as_deref(),
            Some("openid profile email groups")
        );
        let (state, code) = stand_in.authorize(&started);
        let session = rauthy
            .finish(&started.cookie_value, &state, &code, unix_now())
            .await
            .unwrap()
            .session;
        assert_eq!(session.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(session.preferred_username.as_deref(), Some("ada"));
        assert_eq!(session.groups, ["admin", "access/x"]);
        assert!(session.has_sid);
        // `sid` is a credential: kept out of the session.
        assert!(!format!("{session:?}").contains("rauthy-session"));
        // `"sid": null` is no `sid` (the stand-in drops `null` claims, so
        // this token is minted here).
        let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        header.kid = Some("test".into());
        let token = jsonwebtoken::encode(
            &header,
            &serde_json::json!({
                "iss": stand_in.issuer.get().unwrap(), "aud": "app", "sub": "person-1",
                "typ": "Id", "exp": unix_now() + 300, "roles": [ROLE], "sid": null,
            }),
            &jsonwebtoken::EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(!rauthy.session(&token).await.unwrap().has_sid);
        stand_in.assert_requests_ok();
    }

    fn id_tokens(stand_in: &StandIn) -> IdTokens {
        IdTokens::new(IdTokensConfig {
            issuer: stand_in.issuer.get().unwrap().clone(),
            client_id: "app".into(),
            user_agent: "rauthy-login-test".into(),
            timing: Timing {
                timeout: Duration::from_secs(5),
                ..Timing::default()
            },
        })
        .unwrap()
    }

    /// An ID token without a session: what it proves, without the role.
    #[tokio::test]
    async fn an_id_token_without_a_session() {
        let stand_in = StandIn::start().await;
        let tokens = id_tokens(&stand_in);
        let now = unix_now();
        stand_in.claims.lock().unwrap().extend([
            ("iat".into(), serde_json::json!(now)),
            ("name".into(), serde_json::json!("Ada Lovelace")),
            ("given_name".into(), serde_json::json!("Ada")),
            ("family_name".into(), serde_json::json!("Lovelace")),
            ("email".into(), serde_json::json!("ada@example.org")),
            ("email_verified".into(), serde_json::json!(true)),
            // Not the role: the session's rule, not a proof's.
            ("roles".into(), serde_json::json!([])),
        ]);
        let proof = tokens.verify(&stand_in.token("test")).await.unwrap();
        assert_eq!(
            proof,
            IdProof {
                sub: "person-1".into(),
                issued: now,
                expires: proof.expires,
                logged_in: None,
                name: Some("Ada Lovelace".into()),
                given_name: Some("Ada".into()),
                family_name: Some("Lovelace".into()),
                email: Some("ada@example.org".into()),
                email_verified: true,
            }
        );
        // Neither the name nor the address is in its `Debug`.
        let debug = format!("{proof:?}");
        assert!(debug.contains("person-1"), "{debug}");
        assert!(
            !debug.contains("Ada") && !debug.contains("example.org"),
            "{debug}"
        );
        // `email_verified` counts only as `true`.
        for unverified in [serde_json::json!(false), serde_json::Value::Null] {
            stand_in
                .claims
                .lock()
                .unwrap()
                .insert("email_verified".into(), unverified);
            let proof = tokens.verify(&stand_in.token("test")).await.unwrap();
            assert!(!proof.email_verified);
        }
    }

    /// The time of the login is the signed claim `auth_time`, a whole
    /// number of seconds; anything else is no time, and the token is as
    /// valid as without the claim.
    #[tokio::test]
    async fn an_id_token_says_when_the_person_logged_in() {
        let stand_in = StandIn::start().await;
        let tokens = id_tokens(&stand_in);
        let now = unix_now();
        let logged_in = async |auth_time: Option<serde_json::Value>| {
            {
                let mut set = stand_in.claims.lock().unwrap();
                set.insert("iat".into(), serde_json::json!(now));
                match auth_time {
                    Some(value) => set.insert("auth_time".into(), value),
                    None => set.remove("auth_time"),
                };
            }
            let proof = tokens.verify(&stand_in.token("test")).await.unwrap();
            assert!(format!("{proof:?}").contains("logged_in"));
            proof.logged_in
        };
        assert_eq!(
            logged_in(Some(serde_json::json!(now - 90))).await,
            Some(now - 90)
        );
        assert_eq!(logged_in(Some(serde_json::json!(0))).await, Some(0));
        assert_eq!(logged_in(None).await, None);
        for no_time in [
            serde_json::json!(now.to_string()),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(true),
            serde_json::json!([now]),
            serde_json::json!({ "at": now }),
            serde_json::Value::Null,
        ] {
            assert_eq!(logged_in(Some(no_time.clone())).await, None, "{no_time}");
        }
    }

    /// Each reason an ID token without a session is refused.
    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "each refusal, one after the other")]
    async fn an_id_token_without_a_session_is_refused() {
        let stand_in = StandIn::start().await;
        let tokens = id_tokens(&stand_in);
        let now = unix_now();
        let refused = async |claims: &[(&str, serde_json::Value)], why: &str| {
            {
                let mut set = stand_in.claims.lock().unwrap();
                set.clear();
                set.insert("iat".into(), serde_json::json!(now));
                for (claim, value) in claims {
                    set.insert((*claim).to_owned(), value.clone());
                }
            }
            match tokens.verify(&stand_in.token("test")).await {
                Err(SessionError::Invalid(reason)) => {
                    assert!(reason.contains(why), "{claims:?}: {reason}");
                }
                other => panic!("{claims:?}: {other:?}"),
            }
        };
        let null = serde_json::Value::Null;
        refused(&[("iat", null.clone())], "no iat").await;
        refused(&[("aud", serde_json::json!(["app", "other"]))], "audience").await;
        refused(&[("aud", serde_json::json!("other"))], "InvalidAudience").await;
        refused(
            &[("aud", serde_json::json!("other")), ("azp", null.clone())],
            "InvalidAudience",
        )
        .await;
        refused(&[("azp", serde_json::json!("other"))], "azp").await;
        refused(
            &[("iss", serde_json::json!("https://other.example/"))],
            "InvalidIssuer",
        )
        .await;
        refused(&[("exp", serde_json::json!(now - 1))], "ExpiredSignature").await;
        refused(&[("exp", null.clone())], "exp").await;
        refused(&[("nbf", serde_json::json!(now + NBF_LEEWAY + 30))], "nbf").await;
        refused(&[("typ", serde_json::json!("Bearer"))], "typ").await;
        refused(&[("typ", serde_json::json!("Refresh"))], "typ").await;
        refused(&[("typ", null.clone())], "typ").await;
        refused(&[("sub", null.clone())], "sub").await;
        // The list of the client alone is its only audience.
        {
            let mut set = stand_in.claims.lock().unwrap();
            set.clear();
            set.insert("iat".into(), serde_json::json!(now));
            set.insert("aud".into(), serde_json::json!(["app"]));
        }
        tokens.verify(&stand_in.token("test")).await.unwrap();
        // Another key under the known `kid`, another algorithm, no `kid`,
        // a changed payload.
        let good = stand_in.token("test");
        // Made for this test.
        let other_key = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICxpBQJs4Bv84QbczsCAy7Gxj62DmkFeos5sFprm7qK8
-----END PRIVATE KEY-----
";
        let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        header.kid = Some("test".into());
        let claims = serde_json::json!({
            "iss": stand_in.issuer.get().unwrap(), "aud": "app", "azp": "app",
            "sub": "person-1", "typ": "Id", "iat": now, "exp": now + 300,
        });
        let forged = jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_pem(other_key.as_bytes()).unwrap(),
        )
        .unwrap();
        let hs256 = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(KEY_X.as_bytes()).unwrap(),
        )
        .unwrap();
        let no_kid = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::EdDSA),
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        let mut parts: Vec<&str> = good.split('.').collect();
        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "iss": stand_in.issuer.get().unwrap(), "aud": "app", "azp": "app",
                "sub": "person-2", "typ": "Id", "iat": now, "exp": now + 300,
            })
            .to_string(),
        );
        parts[1] = &payload;
        let changed = parts.join(".");
        for (what, token) in [
            ("another key", forged.as_str()),
            ("HS256", &hs256),
            ("no kid", &no_kid),
            ("a changed payload", &changed),
            ("no token", "not a token"),
        ] {
            let answer = tokens.verify(token).await;
            assert!(
                matches!(answer, Err(SessionError::Invalid(_))),
                "{what}: {answer:?}"
            );
        }
        tokens.verify(&good).await.unwrap();
    }

    /// The caller's time decides, not this computer's clock; and a token
    /// is expired only when everything else about it held.
    #[tokio::test]
    async fn an_id_token_is_checked_at_the_callers_time() {
        let stand_in = StandIn::start().await;
        let tokens = id_tokens(&stand_in);
        let now = unix_now();
        // Issued and expired long ago by this computer's clock.
        let then = now - 86_400;
        let set = |claims: &[(&str, serde_json::Value)]| {
            let mut all = stand_in.claims.lock().unwrap();
            all.clear();
            all.insert("iat".into(), serde_json::json!(then));
            all.insert("nbf".into(), serde_json::json!(then));
            all.insert("exp".into(), serde_json::json!(then + 300));
            for (claim, value) in claims {
                all.insert((*claim).to_owned(), value.clone());
            }
        };
        set(&[]);
        let token = stand_in.token("test");
        // Valid at the caller's time, to the second of its expiry.
        for at in [then, then + 1, then + 300] {
            let proof = tokens.verify_at(&token, at).await.unwrap();
            assert_eq!((proof.issued, proof.expires), (then, then + 300), "{at}");
        }
        // Expired after it, with what it said; by this computer's clock
        // too, where the session's error has no more than "not valid".
        for at in [then + 301, now] {
            match tokens.verify_at(&token, at).await {
                Err(IdTokenError::Expired(proof)) => {
                    assert_eq!(
                        (proof.sub.as_str(), proof.expires),
                        ("person-1", then + 300)
                    );
                }
                other => panic!("{at}: {other:?}"),
            }
        }
        match tokens.verify(&token).await {
            Err(SessionError::Invalid(reason)) => assert_eq!(reason, "ExpiredSignature"),
            other => panic!("{other:?}"),
        }
        // Not valid yet at a time before its `nbf`, beyond the leeway.
        let early = tokens.verify_at(&token, then - NBF_LEEWAY - 1).await;
        assert!(matches!(early, Err(IdTokenError::Invalid(_))), "{early:?}");
        tokens.verify_at(&token, then - NBF_LEEWAY).await.unwrap();
        // An expired token that fails another check is not valid, and no
        // more is said: the expiry comes last.
        let null = serde_json::Value::Null;
        for (what, claims) in [
            (
                "another audience",
                vec![("aud", serde_json::json!("other"))],
            ),
            (
                "an audience beside ours",
                vec![("aud", serde_json::json!(["app", "other"]))],
            ),
            (
                "another client's",
                vec![("azp", serde_json::json!("other"))],
            ),
            (
                "another issuer",
                vec![("iss", serde_json::json!("https://other.example/"))],
            ),
            (
                "an access token",
                vec![("typ", serde_json::json!("Bearer"))],
            ),
            ("no iat", vec![("iat", null.clone())]),
            ("no exp", vec![("exp", null.clone())]),
            ("no sub", vec![("sub", null.clone())]),
        ] {
            set(&claims);
            let answer = tokens.verify_at(&stand_in.token("test"), now).await;
            assert!(
                matches!(answer, Err(IdTokenError::Invalid(_))),
                "{what}: {answer:?}"
            );
            assert_eq!(answer.unwrap_err().kind(), "invalid", "{what}");
        }
    }

    /// Expired and signed with another key under the known `kid`, or with
    /// a changed payload: not valid, never "expired".
    #[tokio::test]
    async fn a_token_that_fails_the_signature_is_never_called_expired() {
        let stand_in = StandIn::start().await;
        let tokens = id_tokens(&stand_in);
        let now = unix_now();
        let then = now - 86_400;
        stand_in.claims.lock().unwrap().extend([
            ("iat".into(), serde_json::json!(then)),
            ("nbf".into(), serde_json::json!(then)),
            ("exp".into(), serde_json::json!(then + 300)),
        ]);
        let token = stand_in.token("test");
        let expired = tokens.verify_at(&token, now).await;
        assert!(
            matches!(expired, Err(IdTokenError::Expired(_))),
            "{expired:?}"
        );
        // Made for this test.
        let other_key = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICxpBQJs4Bv84QbczsCAy7Gxj62DmkFeos5sFprm7qK8
-----END PRIVATE KEY-----
";
        let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        header.kid = Some("test".into());
        let claims = serde_json::json!({
            "iss": stand_in.issuer.get().unwrap(), "aud": "app", "azp": "app",
            "sub": "person-1", "typ": "Id", "iat": then, "exp": then + 300,
        });
        let forged = jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_pem(other_key.as_bytes()).unwrap(),
        )
        .unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string().replace("person-1", "person-2"));
        parts[1] = &payload;
        let changed = parts.join(".");
        for (what, token) in [("another key", &forged), ("a changed payload", &changed)] {
            for at in [then, now] {
                let answer = tokens.verify_at(token, at).await;
                assert!(
                    matches!(answer, Err(IdTokenError::Invalid(_))),
                    "{what} at {at}: {answer:?}"
                );
            }
        }
    }

    #[test]
    fn only_the_clients_audience() {
        let only = |aud| only_audience(&aud, "app");
        assert!(only(serde_json::json!("app")));
        assert!(only(serde_json::json!(["app"])));
        assert!(!only(serde_json::json!(["app", "other"])));
        assert!(!only(serde_json::json!("other")));
        assert!(!only(serde_json::json!([])));
        assert!(!only(serde_json::json!(null)));
        assert!(!only(serde_json::json!(["app", 1])));
    }

    /// `logout` posts the ID token to the end-session endpoint, and fails
    /// unless Rauthy answers `200`.
    #[tokio::test]
    async fn logout() {
        let stand_in = StandIn::start().await;
        let rauthy = stand_in.rauthy(Timing::default());
        let token = SecretString::from(stand_in.token("test"));
        rauthy.logout(&token).await.unwrap();
        assert_eq!(
            *stand_in.logouts.lock().unwrap(),
            [token.expose_secret().to_owned()]
        );
        for status in [302, 400, 500] {
            *stand_in.logout_status.lock().unwrap() = Some(status);
            assert!(
                matches!(rauthy.logout(&token).await, Err(LoginError::Unavailable(_))),
                "{status}"
            );
        }
    }
}
