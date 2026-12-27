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
# A record with a decline and a refused approval after it must conform to both specs. A declined plan that
# is approved and applied must conform to neither (exit 20).
# test_signed_plans_conform.sh does the same for the helper calls of the case signed-plans.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
cd "$root" || exit 1
# shellcheck source=scripts/tests/lib/conform.sh
. scripts/tests/lib/conform.sh
conform_start

# convert <record folder> <out folder>
convert() {
  cargo run --locked -q -p record-trace -- "$1" "$2" >"$tmp/convert.log" 2>&1 || {
    cat "$tmp/convert.log"
    return 1
  }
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
# with this state after an apply with this error, with the fields of the settlement. decline stands for the
# decline line of the plan.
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
      decline)
        jq -c 'select(.seq == 18) | .kind = "decline" | .action = "fix_decline"' \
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
altered declined 17 decline refusal:plan_not_pending
conform Record "$tmp/declined-traces/$plan.record.jsonl" 0
conform FixFlow "$tmp/declined-traces/$plan.fixflow.jsonl" 0
altered declined-and-applied 17 decline 18 19 20
conform Record "$tmp/declined-and-applied-traces/$plan.record.jsonl" 20
conform FixFlow "$tmp/declined-and-applied-traces/$plan.fixflow.jsonl" 20
for error in unreachable executor_no_response; do
  for state in failed unknown; do
    altered "$error-$state" 17 18 19 "settled:$error:$state"
    conform Record "$tmp/$error-$state-traces/$plan.record.jsonl" 0
    conform FixFlow "$tmp/$error-$state-traces/$plan.fixflow.jsonl" 0
  done
done

conform_end
