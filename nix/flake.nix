# tb-rust-libs' dev shell and checks. The conventions flake gives the dev
# shell's features, the Rust checks of the workspace (each crate, its tests
# and clippy from Cargo.nix, the lint) and the pins of nixpkgs. CI runs
# `nix flake check "git+file:$PWD?dir=nix"` (.github/workflows/ci.yml).
{
  description = "tb-rust-libs: dev shell and checks";

  inputs = {
    conventions.url = "git+https://github.com/twoblinks/conventions?dir=nix&shallow=1";
    # The revisions the conventions flake locks, so that all repositories
    # build from the same nixpkgs. Update with `nix flake update conventions`.
    nixpkgs.follows = "conventions/nixpkgs";
    flake-parts.follows = "conventions/flake-parts";
  };

  outputs =
    inputs@{ flake-parts, conventions, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      # Every *.nix in modules/, including gitignored *-local.nix overrides.
      imports = conventions.lib.importModules ./modules { };
    };
}
