#!/usr/bin/env bash
# Tests check_helper of range/up.sh, which refuses a helper binary whose SHA-256 is not the amd64 line of
# helper/SHA256SUMS. It takes the function out of range/up.sh and runs it with sh on files in a temporary
# folder, so it starts no virtual machine. It also checks that up.sh builds both architectures, because
# helper-build with --target does not write helper/SHA256SUMS.
#
# check.sh runs this test when one of these changes: range/up.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-helper-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_helper: FAIL $1"
  failures=$((failures + 1))
}

sed -n '/^check_helper() {$/,/^}$/p' "$root/range/up.sh" >"$work/check_helper.sh"
if [ "$(tail -n 1 "$work/check_helper.sh")" != '}' ]; then
  echo "test_range_helper: FAIL range/up.sh has no function check_helper"
  exit 1
fi
cat >"$work/check.sh" <<'EOS'
set -eu
sums=$1
die() {
  echo "up.sh: $*" >&2
  exit 1
}
. "$(dirname "$0")/check_helper.sh"
check_helper "$2"
echo accepted
EOS
# Only Linux is sure to have sha256sum, and range/up.sh runs on Linux.
mkdir "$work/bin"
if ! command -v sha256sum >/dev/null 2>&1; then
  printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' >"$work/bin/sha256sum"
  chmod +x "$work/bin/sha256sum"
fi
export PATH="$PATH:$work/bin"

echo helper >"$work/helper"
sum="$(sha256sum "$work/helper" | cut -d' ' -f1)"
zeros="$(printf '%064d' 0)"

# case_of <name> <want exit> <want last line> <sums file>
case_of() {
  local out rc=0
  out="$(sh "$work/check.sh" "$4" "$work/helper" 2>&1)" || rc=$?
  if [ "$rc" != "$2" ] || [ "$(printf '%s\n' "$out" | tail -n 1)" != "$3" ]; then
    fail "$1: exit $rc, output: $out"
  fi
}
printf '%s  seawall-helper-x86_64\n%s  seawall-helper-aarch64\n' "$sum" "$zeros" >"$work/right"
case_of "the right binary" 0 accepted "$work/right"
printf '%s  seawall-helper-x86_64\n%s  seawall-helper-aarch64\n' "$zeros" "$sum" >"$work/wrong"
case_of "a wrong binary" 1 \
  "up.sh: the helper $work/helper has SHA-256 $sum, helper/SHA256SUMS says $zeros" "$work/wrong"
printf '%s  seawall-helper-aarch64\n' "$sum" >"$work/no-line"
case_of "a file without the line" 1 "up.sh: $work/no-line has no seawall-helper-x86_64 line" "$work/no-line"
case_of "a missing file" 1 \
  "up.sh: $work/missing is missing: run cargo run --locked -p xtask -- helper-build" "$work/missing"

# The one build call, and the check after it, outside the function.
calls="$(grep -E '^[^#]*cargo run .*helper-build' "$root/range/up.sh" | grep -v ' die ')"
# shellcheck disable=SC2016 # The text of the script, not its value.
want='  (cd "$repo" && cargo run --locked -p xtask -- helper-build) ||'
[ "$calls" = "$want" ] || fail "the build call of range/up.sh is: $calls"
# shellcheck disable=SC2016
[ "$(grep -cxF '[ -n "$prepare$fetch" ] || check_helper "$helper"' "$root/range/up.sh")" = 1 ] || fail "range/up.sh does not check each helper"

[ "$failures" -eq 0 ] || exit 1
echo "test_range_helper: all cases passed"
