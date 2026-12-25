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
# A record with two recovery lines after an unknown apply outcome, two restarts of the gateway,
# must conform to both specs. A record with settlements of fix_settle after an unknown apply outcome,
# the last one failed, must conform to both specs, also with more of them than a plan can have
# recovery lines. A second failed one must not conform to Record.tla (exit 20).
# Four records of an apply that the gateway settled itself must conform to
# both specs: the executor refused the apply, or its reply was lost (executor_no_response), each with
# the outcome failed and with unknown.
# Then the converter's --signed-plans mode converts the helper calls of the case signed-plans in
# crates/record-trace/tests/fixtures/signed-plans.jsonl, and its trace must conform to
# specs/SignedPlans.tla with the bound of the conform step. Five altered copies must not conform
# (exit 20): the replayed plan applied, the cancelled plan applied, the unsigned plan applied, the
# expired plan applied, and the unsigned plan applied right before the signed plan, whose block the
# gateway sent already, so that an unlogged step of the signed block could stand in for it.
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
hidden_signedplans="$(bound conform_hidden_signedplans)"
if [ -z "$hidden_record" ] || [ -z "$hidden_fixflow" ] || [ -z "$hidden_signedplans" ]; then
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
  case $spec in
    Record) hidden=$hidden_record ;;
    FixFlow) hidden=$hidden_fixflow ;;
    *) hidden=$hidden_signedplans ;;
  esac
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
# this order. refusal:<reason> stands for a refusal of fix_approve of the plan with that reason.
# unknown:apply stands for its apply outcome with the state unknown, and recover:apply for the
# same line written by the recovery at a start. settle:<state> stands for that line with this state,
# written by a fix_settle. settled:<error>:<state> stands for the apply outcome
# with this state after an apply with this error, with the fields of the settlement.
# Lines 17 to 20 are the plan, approval, apply intent and applied outcome of plan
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
      unknown:apply)
        jq -c 'select(.seq == 20) | .state = "unknown"' docs/runs/fixes/evidence-000001.jsonl
        ;;
      settled:*)
        jq -c --arg s "${seq##*:}" --arg e "$(cut -d : -f 2 <<<"$seq")" '
          select(.seq == 20) | .state = $s | .outputs = {
            plan_id: .corr,
            apply: {ok: false, error: $e, detail: null},
            health: [],
            nonce: (if $s == "failed" then "used" else "unused" end),
            cancel: {ok: ($s == "failed")},
            pending: (if $s == "failed" then [] else null end),
            reason: (if $s == "failed" then null else "block_not_used" end)
          }' docs/runs/fixes/evidence-000001.jsonl
        ;;
      settle:*)
        jq -c --arg s "${seq#settle:}" \
          'select(.seq == 20) | .state = $s | .inputs.request = {op: "fix_settle", target: .target}
            | .outputs = {plan_id: .corr, recovered: true}' \
          docs/runs/fixes/evidence-000001.jsonl
        ;;
      recover:apply)
        jq -c 'select(.seq == 20) | .state = "unknown" | .inputs = {op: "recover"}' \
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
altered two-recoveries 17 18 19 unknown:apply recover:apply recover:apply 65 66
conform Record "$tmp/two-recoveries-traces/$plan.record.jsonl" 0
conform FixFlow "$tmp/two-recoveries-traces/$plan.fixflow.jsonl" 0
altered settlements 17 18 19 unknown:apply settle:unknown settle:unknown settle:failed
conform Record "$tmp/settlements-traces/$plan.record.jsonl" 0
conform FixFlow "$tmp/settlements-traces/$plan.fixflow.jsonl" 0
altered many-settlements 17 18 19 unknown:apply settle:unknown settle:unknown settle:unknown \
  settle:unknown settle:unknown settle:failed
conform Record "$tmp/many-settlements-traces/$plan.record.jsonl" 0
altered settled-twice 17 18 19 unknown:apply settle:unknown settle:failed settle:failed
conform Record "$tmp/settled-twice-traces/$plan.record.jsonl" 20
for error in unreachable executor_no_response; do
  for state in failed unknown; do
    altered "$error-$state" 17 18 19 "settled:$error:$state"
    conform Record "$tmp/$error-$state-traces/$plan.record.jsonl" 0
    conform FixFlow "$tmp/$error-$state-traces/$plan.fixflow.jsonl" 0
  done
done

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
signed unsigned-before-signed 2 3 4 5 1:applied 6 7 8 9 10
conform SignedPlans "$tmp/unsigned-before-signed-traces/signed-plans.signedplans.jsonl" 20
signed cancelled-applied 1 2 3 4 5 6 7 8 9 10:applied
conform SignedPlans "$tmp/cancelled-applied-traces/signed-plans.signedplans.jsonl" 20

if [ "$failures" -ne 0 ]; then
  echo "test_record_conform.sh: $failures case(s) failed"
  exit 1
fi
echo "test_record_conform.sh: all cases passed"
