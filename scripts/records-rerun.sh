#!/usr/bin/env bash
# records-rerun.sh <pr-number>: reruns the newest records run of a pull request head, so that a comment posted
# after the records job ran, such as the owner's "Accepted by: owner <full sha>", changes its result.
# .github/workflows/records-rerun.yml runs it on each new comment (AGENTS.md, "Build and test").
#
# It reads the pull request and the runs of .github/workflows/records.yml through gh, with GH_REPO set, and
# runs no code of the pull request. It takes the newest pull_request run of the head whose conclusion is not
# skipped. A queued or running run may have read the comments before the new one, so it waits for that run to
# end and reads its conclusion again. Any other status, such as waiting for an approval, reruns nothing,
# because the run may never end. After the wait, it reruns nothing when a newer run of the head started: the
# newer run reads the new comment, and the records concurrency group would cancel it for a rerun of the older
# one. It reruns only a run that ended failure, cancelled, timed_out or success.
# Any other conclusion, such as action_required for a fork's run that waits for a maintainer's approval,
# reruns nothing. When the head moved before the rerun, it reruns nothing either: a rerun of the old head
# would join the records concurrency group and could cancel the new head's run.
#
# The last line is "records-rerun: RERUN <run id>", "records-rerun: SKIP <reason>" (both exit 0) or
# "records-rerun: FAIL <reason>" (exit 1).
set -uo pipefail

fail() {
  echo "records-rerun: FAIL $*"
  exit 1
}

skip() {
  echo "records-rerun: SKIP $*"
  exit 0
}

if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: records-rerun.sh <pr-number>" >&2
  fail "usage"
fi
pr="$1"
[ -n "${GH_REPO:-}" ] || fail "GH_REPO is not set"

# read_pr: sets state, draft and head from the pull request.
read_pr() {
  local json
  json="$(gh api "repos/$GH_REPO/pulls/$pr")" || fail "cannot read pull request #$pr"
  state="$(jq -r '.state' <<<"$json")" || fail "cannot parse pull request #$pr"
  draft="$(jq -r '.draft' <<<"$json")" || fail "cannot parse pull request #$pr"
  head="$(jq -r '.head.sha' <<<"$json")" || fail "cannot parse pull request #$pr"
  [[ "$head" =~ ^[0-9a-f]{40}$ ]] || fail "no head sha for pull request #$pr"
}

read_pr
first_head="$head"
[ "$state" = "open" ] || skip "pull request #$pr is $state"
# A draft skips the records job, and the ready_for_review event starts a new run.
[ "$draft" = "false" ] || skip "pull request #$pr is a draft"

# newest_run: sets newest to the newest run of the head that ran the job, "<id> <status> <conclusion>", or to
# nothing.
newest_run() {
  local runs
  runs="$(gh api "repos/$GH_REPO/actions/workflows/records.yml/runs?head_sha=$head&event=pull_request&per_page=100")" ||
    fail "cannot list the records runs of $head"
  newest="$(jq -r --arg head "$head" '
    [.workflow_runs[] | select(.head_sha == $head and .conclusion != "skipped")]
    | sort_by(.created_at, .id) | last
    | if . == null then empty else "\(.id) \(.status) \(.conclusion // "none")" end' <<<"$runs")" ||
    fail "cannot parse the records runs of $head"
}

newest_run
[ -n "$newest" ] || skip "no records run of $head"
read -r id status conclusion <<<"$newest"
[[ "$id" =~ ^[0-9]+$ ]] || fail "bad run id '$id'"

case "$status" in
  completed) ;;
  queued | in_progress)
    echo "records-rerun: waiting for run $id ($status)"
    gh run watch "$id" --interval 10 >/dev/null || fail "cannot watch run $id"
    run="$(gh api "repos/$GH_REPO/actions/runs/$id")" || fail "cannot read run $id"
    status="$(jq -r '.status' <<<"$run")" || fail "cannot parse run $id"
    conclusion="$(jq -r '.conclusion // "none"' <<<"$run")" || fail "cannot parse run $id"
    [ "$status" = "completed" ] || fail "run $id is still $status"
    newest_run
    [ "${newest%% *}" = "$id" ] || skip "a newer records run of $head started"
    ;;
  *) skip "run $id is $status" ;;
esac

case "$conclusion" in
  failure | cancelled | timed_out | success) ;;
  *) skip "$conclusion" ;;
esac

read_pr
[ "$head" = "$first_head" ] || skip "head moved"

if ! out="$(gh run rerun "$id" 2>&1)"; then
  fail "rerun of run $id refused: $(tr '\n' ' ' <<<"$out" | sed 's/ *$//')"
fi
echo "records-rerun: RERUN $id"
