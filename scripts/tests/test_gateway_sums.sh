#!/usr/bin/env bash
# Tests crates/gateway/build.rs with the real cargo in a small temporary workspace: the real build script,
# crates/xtask, crates/helper, crates/protocol and its dev-dependency crates/generated-input, and a stub in
# place of the code of the gateway. A build without helper/SHA256SUMS fails and names the command. Old sums
# fail a release build and give a warning in a debug build. Edited sums still build, because the build script has
# nothing to compare them with: that needs a build of the helper.
#
# cargo check runs build scripts as cargo build does, and is faster. The debug and the release check run at
# the same time, each with a target folder of its own.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
if ! command -v cargo >/dev/null 2>&1; then
  echo "test_gateway_sums: FAIL cargo is not installed"
  exit 1
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/gateway-sums-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR

ws="$work/ws"
mkdir -p "$ws/crates/gateway/src" "$ws/crates/print-inputs/src" "$ws/helper"
cp -R "$root/crates/xtask" "$root/crates/helper" "$root/crates/protocol" "$root/crates/generated-input" \
  "$ws/crates/"
cp "$root/Cargo.lock" "$root/rust-toolchain.toml" "$ws/"
cp "$root/crates/gateway/build.rs" "$ws/crates/gateway/"
sed 's|^members = .*|members = ["crates/print-inputs", "crates/gateway", "crates/generated-input", "crates/helper", "crates/protocol", "crates/xtask"]|' \
  "$root/Cargo.toml" >"$ws/Cargo.toml"
package() { printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition.workspace = true\n\n' "$1"; }
{ package gateway; printf '[build-dependencies]\nxtask = { path = "../xtask" }\n'; } >"$ws/crates/gateway/Cargo.toml"
echo 'pub static SUMS: &str = include_str!("../../../helper/SHA256SUMS");' >"$ws/crates/gateway/src/lib.rs"
# Prints the text of helper/SHA256SUMS.inputs, in place of a helper-build, which takes a minute.
{ package print-inputs; printf '[dependencies]\nxtask = { path = "../xtask" }\n'; } >"$ws/crates/print-inputs/Cargo.toml"
cat >"$ws/crates/print-inputs/src/main.rs" <<'EOS'
fn main() {
    let digest = xtask::inputs::digest(std::path::Path::new(".")).unwrap();
    print!("{}", xtask::inputs::inputs_text(&digest));
}
EOS
host="$(rustc -vV | sed -n 's/^host: //p')"
# A selected run of check.sh can start this test before any build, and the commands below work offline.
if ! (cd "$root" && cargo fetch --locked --target "$host") >"$work/log" 2>&1; then
  echo "test_gateway_sums: FAIL cannot download the crates of Cargo.lock, which this test needs"
  cat "$work/log"
  exit 1
fi
cd "$ws" || exit 1
# Without the other crates, cargo drops their packages from the lock file, which is an input of the digest.
# The filter keeps the call to the crates of this host, because a normal build downloads no others.
if ! cargo metadata --offline --format-version 1 --filter-platform "$host" >/dev/null 2>"$work/log"; then
  echo "test_gateway_sums: FAIL the temporary workspace does not resolve"
  cat "$work/log"
  exit 1
fi

failures=0
# expect <case> <profile> <exit> <want exit> [<text of the output>]
expect() {
  if [ "$3" != "$4" ] || { [ -n "${5:-}" ] && ! grep -qF -- "$5" "$work/$2.log"; }; then
    echo "test_gateway_sums: FAIL $1, $2: exit $3"
    sed 's/^/  /' "$work/$2.log"
    failures=$((failures + 1))
  fi
}
# case_of <name> <want debug exit> <want release exit> [<text of both outputs>]
case_of() {
  local debug=0 release=0 pid
  cargo check --locked --offline -p gateway --target-dir "$work/debug" >"$work/debug.log" 2>&1 &
  pid=$!
  cargo check --locked --offline -p gateway --release --target-dir "$work/release" >"$work/release.log" 2>&1 ||
    release=$?
  wait "$pid" || debug=$?
  expect "$1" debug "$debug" "$2" "${4:-}"
  expect "$1" release "$release" "$3" "${4:-}"
}
command="run cargo run --locked -p xtask -- helper-build"

case_of "no sums" 101 101 "helper/SHA256SUMS is missing: $command"

printf '%064d  seawall-helper-x86_64\n%064d  seawall-helper-aarch64\n' 1 2 >helper/SHA256SUMS
case_of "sums without a digest" 0 101 "helper/SHA256SUMS is stale"

if ! cargo run --locked --offline -q -p print-inputs --target-dir "$work/debug" >helper/SHA256SUMS.inputs 2>"$work/log"; then
  echo "test_gateway_sums: FAIL the digest"
  cat "$work/log"
  exit 1
fi
case_of "fresh sums" 0 0
if grep -q 'SHA256SUMS' "$work/debug.log" "$work/release.log"; then
  echo "test_gateway_sums: FAIL fresh sums give a warning"
  failures=$((failures + 1))
fi

cp crates/helper/src/main.rs "$work/main.rs"
echo '// changed' >>crates/helper/src/main.rs
case_of "a changed helper source" 0 101 "the sources of the helper changed after it: $command"

cp "$work/main.rs" crates/helper/src/main.rs
printf '%064d  seawall-helper-x86_64\n%064d  seawall-helper-aarch64\n' 0 2 >helper/SHA256SUMS
case_of "the source changed back, with edited sums" 0 0

[ "$failures" -eq 0 ] || exit 1
echo "test_gateway_sums: all cases passed"
