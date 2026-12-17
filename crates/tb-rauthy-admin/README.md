# tb-rauthy-admin

A user of [Rauthy](https://github.com/sebadob/rauthy)'s admin API by ID,
with an API key (`Users: read` is enough): `GET <issuer>users/{id}` with
`Authorization: API-Key <name>$<secret>`.

```rust
let rauthy = Client::new(Config::new(
    Url::parse("https://auth.example.com/auth/v1/")?,
    ApiKey::new(SecretString::from(key)), // "<name>$<secret>"
    concat!("example/", env!("CARGO_PKG_VERSION")),
))?;
match rauthy.get_user(id).await? {           // Err(InvalidId): nothing sent
    Lookup::Found(user) => {}                // user.email, user.name(), user.roles, ...
    Lookup::NotFound => {}                   // Rauthy's own 404
    Lookup::Unauthorized(_status) => {}      // Rauthy's own 401, 403: the key is refused
    Lookup::Unavailable(_why) => {}          // no answer, a redirect, 5xx, a foreign 404/401/403, over the cap
    _ => {}                                  // `Lookup` is `#[non_exhaustive]`
}
```

| What it does | |
|---|---|
| The ID | 24 ASCII letters and digits (`is_user_id`), checked before any request; one path segment added to the issuer's path (`user_url`) |
| The issuer | `https`, or plain `http` only on a loopback host (`127.0.0.0/8`, `::1`, `localhost`); no username or password (`check_issuer`, used by `user_url` and `Client::new`) |
| The key | the header marked sensitive; `ApiKey`, `Config` and `Client` print no key with `Debug` |
| The HTTP client | the caller's `User-Agent` (a CDN in front of Rauthy may refuse some script agents, for example Cloudflare, error 1010), no redirects, no proxy, Mozilla's roots, a timeout (10 s), a body cap (64 KiB) |
| A 404, 401, 403 | meaningful only with Rauthy's JSON error body (`{"error", "message"}`): `NotFound` for a 404 with the error `NotFound`, `Unauthorized` for a 401 or 403; without it (a page of a CDN, a firewall or an access proxy in front of Rauthy) `Unavailable::Foreign(status)` |
| Errors | fixed texts: status and kind, never the URL (reqwest's errors through `without_url()`), the issuer, the ID or the body |
| `User` | `id`, `email`, `given_name`, `family_name`, `enabled`, `roles`, `user_expires`; `Debug` without the ID, email and names |

A service that sends requests itself, with its own retries and caps,
takes the parts: `user_url`, `ApiKey::header_value` and
`parse_user(id, status, body)`.
