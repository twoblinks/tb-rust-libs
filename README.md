# tb-rust-libs

Small Rust libraries for services and desktop programs: logging set up for
a service or a desktop program, durations in configuration files,
retrying, a guest VM's network relays, a choice of iroh relays, a web
service's login through Rauthy, a user from Rauthy's admin API and
checking tokens of the twoblinks STS. Each is a crate in `crates/`:

| Crate | What |
|---|---|
| [sts-check](crates/sts-check/) | The checks of an OIDC token against a key set (JWKS), an issuer and an audience, without I/O or async |
| [sts-verify](crates/sts-verify/) | What a service needs to accept tokens of the twoblinks STS: a verifier that fetches and caches an issuer's keys, the policies a token names, fetched and checked against their IDs, and the typed identifiers |
| [tb-duration](crates/tb-duration/) | Durations in configuration files (`"30s"`, `"5m"`, `"3d"`) with jiff: parsing, serde's `with` modules, display |
| [tb-guest-net](crates/tb-guest-net/) | A guest VM's network relays on a WebSocket: Wisp v1, and QEMU's socket netdev with a network stack (smoltcp); to the hosts a policy allows (the public internet: `PublicPolicy`), within limits per relay, owner and WebSocket |
| [tb-iroh-relays](crates/tb-iroh-relays/) | Which of a program's own [iroh](https://github.com/n0-computer/iroh) relays its endpoint uses: another one while the home relay is gone; also in a browser (WebAssembly) |
| [tb-log-files](crates/tb-log-files/) | A desktop program's log files: a file per day in the platform's place for logs, the newest kept; the tracing layer that writes them and the newest file for a log viewer; its logging set up (window, terminal interface or command; feature `setup`) |
| [tb-logging](crates/tb-logging/) | Tracing for a service's `main`: text on a terminal, the journal under systemd, else JSON lines; each record with its source and the process's commit, repository, crate and executable |
| [tb-rauthy-admin](crates/tb-rauthy-admin/) | A user of [Rauthy](https://github.com/sebadob/rauthy)'s admin API by ID or by email address, with an API key: the ID or the address checked and one path segment, no redirects, a body cap, errors without the URL |
| [tb-rauthy-login](crates/tb-rauthy-login/) | A web service's login through [Rauthy](https://github.com/sebadob/rauthy): authorization code with PKCE, the ID token as the session cookie, checked on every request, with Rauthy's keys cached; with `sts`, a person's session from an STS bearer token checked by sts-verify |
| [tb-retry](crates/tb-retry/) | Retrying with doubling, jittered pauses; until a deadline (fixed, or started at the first failure) for temporary failures only; errors with their sources; reqwest, tokio-postgres and deadpool classifiers (features `http`, `postgres`, `deadpool`) |

## Use

The crates are not on crates.io. Take one by git:

```toml
tb-retry = { git = "https://github.com/twoblinks/tb-rust-libs", default-features = false, features = ["http"] }
```

A crate with features turns them all on by default, so that its own tests
and clippy cover them; a program turns the default off and names the
features it needs.

## Develop

The Rust version is in `rust-toolchain.toml`; with rustup, plain cargo
works:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

With Nix, `nix/` has the dev shell (direnv: `direnv allow`) and the checks
that CI runs: `nix flake check "git+file:$PWD?dir=nix"`. They build each
crate, its tests and clippy from the committed `Cargo.nix`; after changing
`Cargo.lock`, run `crate2nix generate` (a crate2nix newer than 0.15.0) in
the dev shell, or the check `cargo-nix` fails.

## License

[Apache-2.0](LICENSE).
