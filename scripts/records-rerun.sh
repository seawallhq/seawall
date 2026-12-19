#!/usr/bin/env bash
# records-rerun.sh <pr-number>: reruns the newest records run of a pull request head, so that a comment posted
# after the records job ran, such as the owner's "Accepted by: owner <full sha>", changes its result.
# .github/workflows/records-rerun.yml runs it on each new comment of the owner, a member or a collaborator
# that is not a bot (AGENTS.md, "Build and test").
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
# GitHub refuses a rerun of a run that is already queued again, for example by the job of an earlier comment
# while this comment waited in the records-rerun concurrency group. After a refusal, it reads the run again.
# A requested, pending or queued run has not started its job, so it reads the new comment when it starts: it
# ends with "SKIP already running". A completed run with a higher run_attempt was rerun by another job. It ends
# with the same SKIP only when that attempt's run_started_at is later than the created_at of the comment, which
# the script reads from the event payload at GITHUB_EVENT_PATH (never the comment body). Otherwise, also when
# either time is missing or not a UTC time, the attempt may have read the comments before the new one, and the
# script reruns it once more. The runs API may show a requested rerun late, so a completed run with the same
# run_attempt is read up to 3 more times, RECORDS_RERUN_PAUSE seconds apart (5 by default). An in_progress
# run may have read the comments before the new one: when it has not waited yet, it waits for that run, applies
# the checks above again and reruns it once more. After an earlier wait, it ends with "SKIP already running",
# because the job's 15-minute timeout bounds one wait only. Any other status, a failed read or a second
# refusal ends with FAIL and GitHub's message. Before each rerun, it reads the pull request again and reruns
# nothing when it is closed or a draft, or when the head moved.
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

# The time of the comment that started this job, from the event payload of the issue_comment event, or nothing.
comment_at=""
if [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "$GITHUB_EVENT_PATH" ]; then
  comment_at="$(jq -r '.comment.created_at // ""' "$GITHUB_EVENT_PATH" 2>/dev/null)" || comment_at=""
fi

# newest_run: sets newest to the newest run of the head that ran the job,
# "<id> <status> <conclusion> <run_attempt>", or to nothing.
newest_run() {
  local runs
  runs="$(gh api "repos/$GH_REPO/actions/workflows/records.yml/runs?head_sha=$head&event=pull_request&per_page=100")" ||
    fail "cannot list the records runs of $head"
  newest="$(jq -r --arg head "$head" '
    [.workflow_runs[] | select(.head_sha == $head and .conclusion != "skipped")]
    | sort_by(.created_at, .id) | last
    | if . == null then empty else "\(.id) \(.status) \(.conclusion // "none") \(.run_attempt // 1)" end' <<<"$runs")" ||
    fail "cannot parse the records runs of $head"
}

newest_run
[ -n "$newest" ] || skip "no records run of $head"
read -r id status conclusion attempt <<<"$newest"
[[ "$id" =~ ^[0-9]+$ ]] || fail "bad run id '$id'"
[[ "$attempt" =~ ^[0-9]+$ ]] || fail "bad run attempt '$attempt' of run $id"

# read_run: sets status, conclusion, attempt and started from run $id. Returns 1 when the read or the parse
# fails.
read_run() {
  local run
  run="$(gh api "repos/$GH_REPO/actions/runs/$id")" || return 1
  status="$(jq -r '.status' <<<"$run")" || return 1
  conclusion="$(jq -r '.conclusion // "none"' <<<"$run")" || return 1
  attempt="$(jq -r '.run_attempt // 1' <<<"$run")" || return 1
  [[ "$attempt" =~ ^[0-9]+$ ]] || return 1
  started="$(jq -r '.run_started_at // ""' <<<"$run")" || return 1
}

# started_after_comment: true when the latest attempt of run $id started after the comment. A missing time, or
# one that is not a UTC time of the API's form, counts as not later.
started_after_comment() {
  local utc='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
  [[ "$started" =~ $utc ]] && [[ "$comment_at" =~ $utc ]] && [[ "$started" > "$comment_at" ]]
}

# wait_for_run: waits for run $id to end and reads it again. It skips when a newer run of the head started.
waited=false
wait_for_run() {
  echo "records-rerun: waiting for run $id ($status)"
  gh run watch "$id" --interval 10 >/dev/null || fail "cannot watch run $id"
  waited=true
  read_run || fail "cannot read run $id"
  [ "$status" = "completed" ] || fail "run $id is still $status"
  check_newest
}

# check_newest: skips when a newer run of the head than run $id started.
check_newest() {
  newest_run
  [ "${newest%% *}" = "$id" ] || skip "a newer records run of $head started"
}

# check_rerun: skips unless the run ended with a conclusion to rerun, the pull request is still open and not a
# draft, and the head did not move.
check_rerun() {
  case "$conclusion" in
    failure | cancelled | timed_out | success) ;;
    *) skip "$conclusion" ;;
  esac
  read_pr
  [ "$state" = "open" ] || skip "pull request #$pr is $state"
  [ "$draft" = "false" ] || skip "pull request #$pr is a draft"
  [ "$head" = "$first_head" ] || skip "head moved"
}

# refused <gh output>: the FAIL line of a refused rerun, with GitHub's message on one line.
refused() {
  fail "rerun of run $id refused: $(tr '\n' ' ' <<<"$1" | sed 's/ *$//')"
}

# after_refusal <gh output>: reads run $id again after GitHub refused its rerun. It skips when the run is
# already queued again, or was rerun by an attempt that started after the comment. It fails when the run stays
# as it was. It returns when the run is in_progress and this job has not waited yet, or when it was rerun by an
# attempt that may have started before the comment.
after_refusal() {
  local before="$attempt" try
  for try in 1 2 3 4; do
    [ "$try" = 1 ] || sleep "${RECORDS_RERUN_PAUSE:-5}"
    read_run || refused "$1"
    case "$status" in
      requested | pending | queued) skip "already running" ;;
      completed)
        if [ "$attempt" -gt "$before" ]; then
          started_after_comment && skip "already running"
          return 0
        fi
        ;;
      in_progress)
        [ "$waited" = false ] || skip "already running"
        return 0
        ;;
      *) refused "$1" ;;
    esac
  done
  refused "$1"
}

case "$status" in
  completed) ;;
  queued | in_progress) wait_for_run ;;
  *) skip "run $id is $status" ;;
esac

check_rerun
if ! out="$(gh run rerun "$id" 2>&1)"; then
  after_refusal "$out"
  # The run is in_progress again, or a completed attempt started before the comment: either may have read the
  # comments before the new one, so it gets one more rerun, after a wait when it still runs.
  if [ "$status" = "completed" ]; then
    check_newest
  else
    wait_for_run
  fi
  check_rerun
  out="$(gh run rerun "$id" 2>&1)" || refused "$out"
fi
echo "records-rerun: RERUN $id"
