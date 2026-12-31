#!/usr/bin/env bash
# Tests the conformance check of the helper calls that scripts/check-integration.sh runs (step label conform).
# The converter's --signed-plans mode converts the helper calls of the case signed-plans in
# crates/record-trace/tests/fixtures/signed-plans.jsonl, and its trace must conform to
# specs/SignedPlans.tla with the bound of the conform step. Four altered copies must not conform
# (exit 20): the replayed plan applied, the cancelled plan applied, the unsigned plan applied, and
# the expired plan applied. A trace that lacks one step must not conform either.
#
# check.sh runs this test when one of these changes: specs/ crates/record-trace/ scripts/check-integration.sh Cargo.toml Cargo.lock rust-toolchain.toml
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
cd "$root" || exit 1
# shellcheck source=scripts/tests/lib/conform.sh
. scripts/tests/lib/conform.sh
conform_start

# The signed-plans trace. signed <name> <line>...: a copy of the fixture with its lines in this
# order, where <n>:applied is line n with exit 0, no standard error and the object changed.
fixture=crates/record-trace/tests/fixtures/signed-plans.jsonl
signed() {
  local name=$1 n
  shift
  mkdir -p "$tmp/$name"
  for n in "$@"; do
    case $n in
      *:applied)
        sed -n "${n%:applied}p" "$fixture" | jq -c '.exit = 0 | .stderr = "" | .changed = true'
        ;;
      *) sed -n "${n}p" "$fixture" ;;
    esac
  done >"$tmp/$name/signed-plans.jsonl"
  cargo run --locked -q -p record-trace -- --signed-plans "$tmp/$name/signed-plans.jsonl" \
    "$tmp/$name-traces" >"$tmp/convert.log" 2>&1 || {
    cat "$tmp/convert.log"
    exit 1
  }
}

signed signed-plans 1 2 3 4 5 6 7 8 9 10
conform SignedPlans "$tmp/signed-plans-traces/signed-plans.signedplans.jsonl" 0
signed replayed-applied 1 2 3 4 5 6 7 8:applied 9 10
conform SignedPlans "$tmp/replayed-applied-traces/signed-plans.signedplans.jsonl" 20
signed unsigned-applied 1:applied 2 3 4 5 6 7 8 9 10
conform SignedPlans "$tmp/unsigned-applied-traces/signed-plans.signedplans.jsonl" 20
signed expired-applied 1 2 3:applied 4 5 6 7 8 9 10
conform SignedPlans "$tmp/expired-applied-traces/signed-plans.signedplans.jsonl" 20
signed cancelled-applied 1 2 3 4 5 6 7 8 9 10:applied
conform SignedPlans "$tmp/cancelled-applied-traces/signed-plans.signedplans.jsonl" 20

# The bound allows no unlogged step. With 1, a trace without the first TakeLock conforms too.
without=$tmp/no-lock-traces/signed-plans.signedplans.jsonl
mkdir -p "$tmp/no-lock-traces"
awk '!gone && /"action":"TakeLock"/ { gone = 1; next } { print }' \
  "$tmp/signed-plans-traces/signed-plans.signedplans.jsonl" >"$without"
if [ "$(wc -l <"$without")" -ne $(($(wc -l <"$tmp/signed-plans-traces/signed-plans.signedplans.jsonl") - 1)) ]; then
  fail "the trace has no TakeLock line to leave out"
fi
conform SignedPlans "$without" 20

conform_end
