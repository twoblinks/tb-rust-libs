# The workspace's crate2nix builds resolve the features of the dependencies
# for all members together, as `cargo build` at the workspace root does.
# Fails on a Cargo.nix without the argument (the released crate2nix
# 0.15.0's): regenerate it with a newer crate2nix.
{
  perSystem.conventions.rust.workspace.featureUnification = "workspace";
}
