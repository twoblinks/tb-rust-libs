# sts-verify

What a service needs to accept tokens of the twoblinks STS (security
token service: it exchanges tokens for short-lived ones that name
policies):

1. `verify::Verifier`: signature against the issuer's keys (JWKS, found by
   discovery), `iss`, `aud`, `exp`, `nbf`. Works for any OIDC issuer.
   `Verifier::with_source` takes the keys from a `verify::KeySource`
   instead (the STS uses it for keys published to it). The checks
   themselves are [sts-check](../sts-check/README.md)'s, which code
   without async uses directly; `Verifier` fetches and caches the keys.
   While the issuer is unreachable, it keeps checking tokens with the
   cached keys: one task fetches at a time, and after a failed fetch the
   next one waits, longer with each failure in a row (the `verify`
   module's documentation). A `jwks_uri` or redirect that the issuer
   names must be https, unless the issuer itself is configured with plain
   http (a test's); a discovery document or key set over 1 MiB is refused.
2. `policies::entitlements`: the policy IDs (`tbpr1-…`) a verified token
   names.
3. `resolver::PolicyClient`: fetches a policy from `<iss>/policies/<id>`
   with the token as the bearer, checks its BLAKE3 hash against the ID and
   caches it for good.
4. `policies::PolicyDoc::allows`: whether one action on one resource is
   granted.

`ids` is the only place that makes or checks typed IDs (`<prefix>-<body>`,
the body Crockford Base32).

```rust
use sts_verify::{policies, resolver::PolicyClient, verify::{Verifier, VerifierOptions}};

let options = VerifierOptions::new("https://sts.example.org", "reconciler");
let verifier = Verifier::new(&options)?;
let policies_client = PolicyClient::new(&options, None)?;

let claims = verifier.verify(token).await?;
for id in policies::entitlements(&claims)? {
    let doc = policies_client.get(&id, token).await?;
    if doc.allows("reconciler/source", "system/cluster", "reconcile") {
        // granted
    }
}
```

The token's grants are a ceiling: a service applies its own rules on top.
Tokens are only borrowed and never logged.
