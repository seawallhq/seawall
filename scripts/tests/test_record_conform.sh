#!/usr/bin/env bash
# Tests the conformance check of the record that scripts/check-integration.sh runs (step label
# conform) on the real record of docs/runs/fixes/, the record of the fix range test in CI.
# seawall-record-trace (crates/record-trace) converts it, and everystate conform checks each
# plan's traces against specs/Record.tla and specs/FixFlow.tla, with the bounds of unlogged
# steps that scripts/check-integration.sh uses: every plan must conform (exit 0). Then three
# altered copies of one plan must not conform (exit 20): its approval line moved after its apply
# intent (Record.tla), its apply outcome moved before its apply intent (Record.tla), and a
# reverse with no apply before it (both specs). Two records with a refusal of fix_approve must
# conform to both specs: one written between the apply intent and the apply outcome, and one for
# a plan id that the gateway does not hold. The gateway writes such a refusal in any plan state.
# Without everystate, the test skips only when the specs step of scripts/check.sh skipped
# (SEAWALL_SPECS_SKIPPED=1), so that check.sh reports the tool skip; otherwise it fails.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
cd "$root" || exit 1

if ! command -v everystate >/dev/null 2>&1; then
  if [ "${SEAWALL_SPECS_SKIPPED:-}" = 1 ]; then
    echo "test_record_conform.sh: SKIP: everystate is not installed"
    exit 0
  fi
  echo "test_record_conform.sh: everystate is required (docs/dependencies.md)"
  exit 1
fi

# The bounds of the conform step, read from the script so that the two cannot drift apart.
bound() {
  sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p" scripts/check-integration.sh
}
hidden_record="$(bound conform_hidden_record)"
hidden_fixflow="$(bound conform_hidden_fixflow)"
if [ -z "$hidden_record" ] || [ -z "$hidden_fixflow" ]; then
  echo "test_record_conform.sh: no conform bounds in scripts/check-integration.sh"
  exit 1
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/record-conform-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT

failures=0
fail() {
  echo "FAIL: $*"
  failures=$((failures + 1))
}

# convert <record folder> <out folder>
convert() {
  cargo run --locked -q -p record-trace -- "$1" "$2" >"$tmp/convert.log" 2>&1 || {
    cat "$tmp/convert.log"
    return 1
  }
}

# conform <spec> <trace> <want exit>
conform() {
  local spec=$1 trace=$2 want=$3 hidden rc=0 name
  name="$(basename "$(dirname "$trace")")/$(basename "$trace")"
  if [ "$spec" = Record ]; then hidden=$hidden_record; else hidden=$hidden_fixflow; fi
  everystate conform -config "specs/$spec.conform.cfg" -hidden "$hidden" -trace "$trace" \
    "specs/$spec.tla" >"$tmp/conform.log" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then
    fail "$spec $name: exit $rc (want $want)"
    sed 's/^/  /' "$tmp/conform.log" | tail -n 20
    return
  fi
  echo "ok: $spec $name exits $want"
}

convert docs/runs/fixes "$tmp/traces" || exit 1
plans=0
for trace in "$tmp/traces"/*.record.jsonl; do
  [ -f "$trace" ] || continue
  conform Record "$trace" 0
  conform FixFlow "${trace%.record.jsonl}.fixflow.jsonl" 0
  plans=$((plans + 1))
done
[ "$plans" = 12 ] || fail "the record gave $plans plans, not 12"

# altered <name> <seq>...: a record of the lines of docs/runs/fixes with these seq numbers, in
# this order. refusal:<reason> stands for a refusal of fix_approve of the plan with that reason. Lines 17 to 20 are the plan, approval, apply intent and applied outcome of plan
# pce91868a6b071a52, and lines 65 and 66 its reverse intent and outcome.
plan=pce91868a6b071a52
altered() {
  local name=$1 seq
  shift
  mkdir -p "$tmp/$name"
  for seq in "$@"; do
    case $seq in
      refusal:*)
        jq -c --arg r "${seq#refusal:}" \
          'select(.seq == 18) | .kind = "refusal" | .outputs = {reason: $r}' \
          docs/runs/fixes/evidence-000001.jsonl
        ;;
      *)
        jq -c --argjson s "$seq" 'select(.seq == $s)' docs/runs/fixes/evidence-000001.jsonl
        ;;
    esac
  done >"$tmp/$name/evidence-000001.jsonl"
  convert "$tmp/$name" "$tmp/$name-traces" || exit 1
}

altered approval-after-intent 17 19 18 20 65 66
conform Record "$tmp/approval-after-intent-traces/$plan.record.jsonl" 20
altered outcome-before-intent 17 18 20 19 65 66
conform Record "$tmp/outcome-before-intent-traces/$plan.record.jsonl" 20
altered reverse-without-apply 17 65 66
conform Record "$tmp/reverse-without-apply-traces/$plan.record.jsonl" 20
conform FixFlow "$tmp/reverse-without-apply-traces/$plan.fixflow.jsonl" 20
altered refusal-while-applying 17 18 19 refusal:plan_not_pending 20 65 66
conform Record "$tmp/refusal-while-applying-traces/$plan.record.jsonl" 0
conform FixFlow "$tmp/refusal-while-applying-traces/$plan.fixflow.jsonl" 0
altered refusal-of-unknown-plan refusal:unknown_plan
conform Record "$tmp/refusal-of-unknown-plan-traces/$plan.record.jsonl" 0
conform FixFlow "$tmp/refusal-of-unknown-plan-traces/$plan.fixflow.jsonl" 0

if [ "$failures" -ne 0 ]; then
  echo "test_record_conform.sh: $failures case(s) failed"
  exit 1
fi
echo "test_record_conform.sh: all cases passed"
