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
    Lookup::Unauthorized(_status) => {}      // 401, 403: the key is refused
    Lookup::Unavailable(_why) => {}          // no answer, a redirect, 5xx, another 404, over the cap
}
```

| What it does | |
|---|---|
| The ID | 24 ASCII letters and digits (`is_user_id`), checked before any request; one path segment added to the issuer's path (`user_url`) |
| The key | the header marked sensitive; `ApiKey`, `Config` and `Client` print no key with `Debug` |
| The HTTP client | the caller's `User-Agent` (Cloudflare refuses some script agents, its error 1010), no redirects, no proxy, Mozilla's roots, a timeout (10 s), a body cap (64 KiB) |
| A 404 | `NotFound` only with Rauthy's JSON error body; a page of something in front of it is `Unavailable` |
| Errors | fixed texts: status and kind, never the URL (reqwest's errors through `without_url()`), the ID or the body |
| `User` | `id`, `email`, `given_name`, `family_name`, `enabled`, `roles`, `user_expires`; `Debug` without the email and names |

A service that sends requests itself, with its own retries and caps,
takes the parts: `user_url`, `ApiKey::header_value` and
`parse_user(id, status, body)`.
