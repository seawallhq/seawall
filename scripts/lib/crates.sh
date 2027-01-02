# shellcheck shell=bash
# The graph of the crates, for three commands of xtask: check-plan of scripts/check.sh, range-plan of
# scripts/check-integration.sh, and the digest in the record of a leg of the range.

# crate_graph prints one line for each crate of the workspace, with a tab between its four fields: the name, the
# folder, the crates of the workspace that it depends on in any way, and those of them that are no dev dependency. It
# needs pipefail to fail when cargo does.
crate_graph() {
  # shellcheck disable=SC2016 # $root is a variable of jq.
  cargo metadata --format-version 1 --locked --no-deps | jq -r '.workspace_root as $root | .packages[]
    | [.dependencies[] | select(.path)] as $all
    | [.name, (.manifest_path | ltrimstr($root + "/") | rtrimstr("/Cargo.toml")),
       ($all | map(.name) | unique | join(" ")),
       ($all | map(select(.kind != "dev") | .name) | unique | join(" "))] | @tsv'
}
