# tb-rauthy-admin

A user of [Rauthy](https://github.com/sebadob/rauthy)'s admin API by ID
or by email address, with an API key (`Users: read` is enough):
`GET <issuer>users/{id}` or `GET <issuer>users/email/{address}` with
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
match rauthy.get_user_by_email(address).await? { // Err(InvalidEmail): nothing sent
    Lookup::Found(user) => {}                // user.id, user.enabled, user.email_verified
    Lookup::NotFound => {}                   // Rauthy's own 404, or a user with another address
    _ => {}                                  // as by ID
}
```

| What it does | |
|---|---|
| The ID | 24 ASCII letters and digits (`is_user_id`), checked before any request; one path segment added to the issuer's path (`user_url`) |
| The address | checked before any request (`check_email`): `<local>@<domain>`, ASCII only for now, no `/`, `%` or control character, at most 254 bytes. Sent in lower case as one path segment, every byte percent-encoded but letters, digits, `-`, `.`, `_` and `~` (`user_by_email_url`): `Ada+x@Example.org` is `users/email/ada%2Bx%40example.org`. Without the check, `../<id>` would ask for another user by ID |
| A user by address | `Found` only if the address in Rauthy's answer is the one asked for, both in lower case; else `NotFound`. Whether the user is enabled and the address verified is the caller's to check |
| The issuer | `https`, or plain `http` only on a loopback host (`127.0.0.0/8`, `::1`, `localhost`); no username or password (`check_issuer`, used by `user_url` and `Client::new`) |
| The key | the header marked sensitive; `ApiKey`, `Config` and `Client` print no key with `Debug` |
| The HTTP client | the caller's `User-Agent` (a CDN in front of Rauthy may refuse some script agents, for example Cloudflare, error 1010), no redirects, no proxy, Mozilla's roots, a timeout (10 s), a body cap (64 KiB) |
| A 404, 401, 403 | meaningful only with Rauthy's JSON error body (`{"error", "message"}`): `NotFound` for a 404 with the error `NotFound`, `Unauthorized` for a 401 or 403; without it (a page of a CDN, a firewall or an access proxy in front of Rauthy) `Unavailable::Foreign(status)` |
| Errors | fixed texts: status and kind, never the URL (reqwest's errors through `without_url()`), the issuer, the ID, the address or the body. The crate logs nothing |
| `User` | `id`, `email`, `given_name`, `family_name`, `enabled`, `email_verified`, `roles`, `user_expires`; `Debug` without the ID, email and names. An answer without `enabled`, `email_verified` or `roles` is `Unavailable::Malformed` |

A service that sends requests itself, with its own retries and caps,
takes the parts: `user_url`, `ApiKey::header_value` and
`parse_user(id, status, body)`; by address, `user_by_email_url` and
`parse_user_by_email(address, status, body)`.

Rauthy 0.38.3 writes neither the address nor the path of a call by address
to its log at its default `LOG_LEVEL_ACCESS` (`modifying`), and counts the
call under the route's pattern. At `basic`, `verbose` and `debug` it logs
the path of every `GET`, so the address too.
