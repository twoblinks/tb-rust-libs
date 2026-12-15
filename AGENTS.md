# tb-rust-libs

Small Rust libraries for services and desktop programs, each a crate in
`crates/` (README.md lists them).

- A library here is for what several programs need alike. Keep its
  dependencies few: they become every user's.
- A crate with features turns them all on by default, so that its own
  tests and clippy cover them.
- No doc tests run in the Nix checks: write tests as `#[test]`, next to
  the code.
- `tb-logging`: a service sets up tracing with it (`tb_logging::init!()`),
  not with tracing-subscriber's layers of its own; tests keep their own
  subscribers.
- `sts-verify`, `sts-check`: jsonwebtoken without a backend; a program
  that uses them names exactly one in its own `[dependencies]`. Behaviour
  that services rely on (what a token must carry, the identifiers'
  formats, the policies' canonical form) does not change without a
  migration.
- `tb-retry`: failures that are expected for a while (a new pod that
  cannot reach a database yet) are INFO; ERROR only once retries run out
  or have gone on for longer than expected.
- Before committing: `cargo fmt --check`, `cargo clippy --all-targets --
  -D warnings`, `cargo test --workspace` and `cargo deny check` (licences
  in `deny.toml`: permissive and weak copyleft, no GPL).
- After changing `Cargo.lock`: `crate2nix generate` with a crate2nix newer
  than 0.15.0 (the committed `Cargo.nix` takes `featureUnification`).
- Silence a lint with `#[expect(lint, reason = "...")]` on the smallest
  item, not `allow`.

<!-- conventions:begin -->
## Shared conventions

This project follows shared conventions from https://github.com/twoblinks/conventions
(layers: general). Run this at the start of a session and follow its output:

```sh
nix --extra-experimental-features 'nix-command flakes' run 'git+https://github.com/twoblinks/conventions?dir=nix#conventions' -- sync --url https://github.com/twoblinks/conventions general
```

Claude Code runs it automatically (SessionStart hook).
<!-- conventions:end -->
