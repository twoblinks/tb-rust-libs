# tb-rauthy-login

A web service's login through Rauthy, as one of its public clients:
authorization code with PKCE (S256), no client secret. The session is the
ID token itself, in a `__Host-` cookie, checked on every request; the
service keeps no key and no state, so a restart logs nobody out and any
replica serves any request. A service without a session of its own (one
that only shows a page at the callback) uses the login alone and keeps
nothing.

The crate has no web framework: the service keeps its routes and pages
and calls it from them.

```rust
let rauthy = Rauthy::new(Config {
    issuer: "https://auth.example.com/auth/v1/".into(),
    client_id: "example".into(),
    redirect_uri: Url::parse("https://example.example.com/auth/callback")?,
    user_agent: concat!("example/", env!("CARGO_PKG_VERSION")).into(),
    role: Some("example:read".into()), // without it: Forbidden; None: everyone Rauthy logs in
    keep_access_token: false,
    scopes: DEFAULT_SCOPES.into(),     // "openid profile email"; add "groups" for `Session::groups`
    timing: Timing::default(),
})?;
let cookies = Cookies::new("example", &public_url); // __Host-example_login, __Host-example_session
```

The service's name in `Cookies::new` is at most 16 ASCII letters, digits,
`-` and `_` (`MAX_SERVICE`), so that the login cookie stays within
browsers' 4 KB; anything else panics.

| Route of the service | Calls |
|---|---|
| `GET /auth/login?next=` | `rauthy.start_with(now, Options { next, popup, ..Options::default() })`: `303` to `started.url`, `cookies.set(LOGIN, &started.cookie_value, LOGIN_LIFETIME)` |
| `GET /auth/callback?code=&state=` | `rauthy.finish(cookies.get(&headers, LOGIN)?, state, code, now)`: `cookies.set(SESSION, id_token, expires - now)`, `303` to `finished.next`; `LoginError::Forbidden` without the role; `cookies.clear(LOGIN)` whatever happened |
| `GET /auth/callback?error=&state=` | `in_window(cookie, now)` to show the failure in the right window (it needs no `state`, so it serves any failed callback); `peek(cookie, state, now)` for the login's `next`, `popup` and `extra`, to go on (a second login after `login_required`); `LoginError::Cookie` or `State` when the cookie is not this login's |
| every request that needs a login | `rauthy.session(cookies.get(&headers, SESSION)?)`; `SessionError::Forbidden` without the role |
| `POST /auth/logout` | `cookies.clear(SESSION)`, `303` to `rauthy.end_session()` |
| a logout by the server | `rauthy.logout(&id_token)`: posts `id_token_hint` to the end-session endpoint; only when `session.has_sid` |

## Login

The login's state, nonce, verifier, `next` and `popup` travel in the login
cookie for `LOGIN_LIFETIME` (10 minutes), unsigned: the `__Host-` prefix
keeps other hosts from setting it, and it is useless without the code
Rauthy gives that browser. A cookie sent twice is none. Two logins at once
in one browser overwrite each other's login cookie: the first to come back
fails.

`next_path` decides where a login may end: a path, query and fragment of
the service exactly as a URL serializes it (no dot segments, also not
percent-encoded, no backslash, not `//`); anything else ends at `/`. It is
at most 2048 bytes, so that the login cookie stays within browsers' 4 KB
(with `extra`, below): a longer one loses its fragment, or ends at `/` when the
path and query are longer.

`popup` marks a login in a window of its own (a re-login while a page
stays open); `in_window(cookie, now)` tells the callback so even when the
login fails.

`Options` of `start_with`: `next`, `popup`, `max_age` (Rauthy asks again
when its session is older), `prompt` (`Prompt::None`: Rauthy shows
nothing, and without a session answers `error=login_required`;
`Prompt::Login`) and `extra`, the service's own JSON for the end of the
login, returned in `Finished::extra` and `Peeked::extra`. `extra` is
plain text in the browser's cookie, so it holds no secrets, and unsigned
like the rest of the cookie: the service checks it again. `Finished`'s
and `Peeked`'s `Debug` print it. It is at most `MAX_EXTRA` (512) bytes
of JSON, else `LoginError::Extra`; with the longest `next` the cookie
stays under 3.9 KB.

## Session

`Rauthy::session` (and `finish`) check the ID token: `EdDSA` with a `kid`,
the signature by Rauthy's keys, `iss`, `aud` (the client), `exp` (no
leeway), `sub`, `nbf` (up to a minute ahead, for the clocks), `typ` `Id`
(Rauthy's access tokens are `Bearer`, its refresh tokens `Refresh`), `azp`
the client when it is there (required when `aud` names several). With
`Config::role`, `roles` must hold it: otherwise `finish` and `session`
fail with `Forbidden` (the person's `sub`, and for a login whether it ran
in a window of its own), so that a missing role never looks like a
session.

`Session` holds `sub`, `name` (`name`, else `preferred_username`),
`preferred_username`, `email`, `expires`, `roles`, `groups` (with the scope
`groups`) and `has_sid`: whether the token names its Rauthy session
(`sid`, whose value, a credential, is not kept).

The errors split what the service answers: `SessionError::Invalid` (log
in again), `SessionError::Forbidden` (`403`) and `SessionError::Unavailable`
(Rauthy cannot be reached: `503`); for a login, `LoginError::Unavailable`
and `LoginError::Forbidden` against the rest, which end the login as
failed. A refused code (`4xx` but `429`) is `Refused`; `429` and `5xx` are
`Unavailable`.

## An ID token without a session

`IdTokens` checks an ID token that a client of Rauthy sends to a service
which has no login of its own: an app logs in at Rauthy itself and proves
with its ID token who uses it.

```rust
let tokens = IdTokens::new(IdTokensConfig {
    issuer: "https://auth.example.com/auth/v1/".into(),
    client_id: "example-app".into(),
    user_agent: concat!("example/", env!("CARGO_PKG_VERSION")).into(),
    timing: Timing::default(),
})?;
let proof = tokens.verify(id_token).await?; // Invalid, Unavailable
```

`verify_at(id_token, now)` checks at the caller's time (Unix seconds)
instead of this computer's clock, for a service whose rules for a proof's
age go by a clock of its own. Its `IdTokenError` tells a token that is
valid in everything but its expiry (`Expired`, with what it said) from
one that is not valid (`Invalid`): the expiry is checked last, so a token
that fails the signature or any other check is never called expired.
`IdTokenError::kind` names the kind of error without its text, which may
quote a claim.

The token is checked as a session's (Rauthy's signature by `kid`, EdDSA,
`iss`, `typ`, `azp`, `exp`, `nbf`); beyond that the client is its only
audience and it carries `iat`. No role and no nonce are asked for. The
`IdProof` has `sub`, `issued` (`iat`), `expires`, `logged_in`
(`auth_time`, the time of the login; none without the claim or when it is
no whole number of seconds), `name`, `given_name`, `family_name`, `email`
and `email_verified` (false without the claim).
Whose token it is, how old it may be and whether the address must be
verified are the service's rules. Its `Debug` leaves out the name and
the address. An ID token is a credential: the service neither keeps nor
logs it.

## Rauthy's keys

`Timing` sets how Rauthy is asked; its defaults are for serving. The keys
are fetched from Rauthy's JWKS when needed and kept for `keys_max_age`
(an hour); an unknown `kid`, or keys older than that, fetch them again,
at most once per `keys_floor` (a minute) whether the fetch worked or not.
Old keys with the token's `kid` answer at once while the fetch runs in the
background, so a Rauthy that hangs holds up only tokens with a `kid` the
service has no key for. A failed fetch, or one without keys, keeps the
keys there were. The discovery document is fetched once it works, at most
once per `discovery_floor` (10 seconds) until then.

The HTTP client trusts Mozilla's roots alone, uses no proxy and follows no
redirects. `Rauthy::new` installs aws-lc-rs as rustls' default provider unless
the process has one; jsonwebtoken comes with its `rust_crypto` backend.

## Bearer tokens of an STS

With the feature `sts` (on by default), `bearer::Bearer` gives a session
for a bearer token instead of a login, for programs and headless browsers
that send a person's STS token with each request. sts-verify checks the
token (signature, `iss`, `aud`, `exp`, `nbf`); it must name a person
(`sub` `user:<Rauthy's user ID>`) and hold the service's scope. The
session has the same `sub` as the person's login, and no name, email or
roles.

```rust
let bearer = Bearer::new(sts_issuer, "example", "example:use", user_agent)?;
if let Some(token) = headers.get(AUTHORIZATION).and_then(bearer::token) {
    let session = bearer.session(token).await?; // Invalid, Forbidden, Unavailable
}
```
