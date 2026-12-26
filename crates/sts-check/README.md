# sts-check

The checks of a token, without I/O, async or an HTTP client:
`check(token, &keys, &expect)` decides with the keys (a JWKS) at hand
whether a token is acceptable, and returns its claims.

1. The header: an algorithm of `Expect::algorithms` (default
   `ALGORITHMS`: RS256, ES256, EdDSA; upper bound `SUPPORTED`: those and
   ES384) and a key id. `key_id`
   checks this alone, for deciding whether to fetch the keys first.
2. The key with that id in the key set (`CheckError::UnknownKey` if
   none: the caller may fetch the keys again and retry), and the token's
   algorithm the key's (`same_algorithm`).
3. The signature, `iss`, `aud`, `exp` and `nbf` (60 s leeway, `LEEWAY`),
   and `exp`, `iss`, `aud` and `sub` present. `CheckError::Expired` only
   when everything but `exp` passes; anything else is `Invalid`, whose
   message quotes no text of the token.

`scopes(&claims)` gives the permissions in `scope`.

[sts-verify](../sts-verify/README.md)'s `Verifier` fetches and caches the
keys for async services and calls `check`. Code that cannot run tokio
(a PostgreSQL backend) uses this crate directly.

```rust
use sts_check::{CheckError, Expect, check};

let expect = Expect::new("https://sts.example.org", "postgres-shared");
match check(token, &keys, &expect) {
    Ok(claims) => { /* accepted */ }
    Err(CheckError::UnknownKey(_)) => { /* fetch the keys again, then retry once */ }
    Err(e) => { /* refused */ }
}
```

jsonwebtoken comes without a backend: a program that uses this crate
names jsonwebtoken with exactly one (`rust_crypto` or `aws_lc_rs`) in its
own `[dependencies]`.
