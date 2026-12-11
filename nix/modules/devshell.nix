# Features from the conventions flake: nix, rust (with the workspace's
# crate2nix packages and checks), shell, tools, workflows. Each adds to the
# default dev shell and has an enable option; disable one locally in e.g.
# rust-local.nix:
#   { perSystem.conventions.rust.enable = false; }
{ inputs, ... }:
{
  imports = with inputs.conventions.flakeModules; [
    nix
    rust
    shell
    tools
    workflows
  ];
}
