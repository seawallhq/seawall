#!/usr/bin/env bash
# Tests scripts/records-rerun.sh, which .github/workflows/records-rerun.yml runs on each new pull request
# comment of the owner, a member or a collaborator that is not a bot, with a stub gh on PATH, and checks the
# workflow file itself: its trigger, its token and that no step checks out pull request code or reads the
# comment into a shell.
set -uo pipefail

while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^GIT_')

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/records-rerun.sh"
workflow="$root/.github/workflows/records-rerun.yml"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/records-rerun-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT

failures=0
problem() {
  echo "FAIL records-rerun ($1): $2"
  failures=$((failures + 1))
}

head_a="$(printf 'a%.0s' {1..40})"
head_b="$(printf 'b%.0s' {1..40})"

# The stub gh answers from the files of the case folder $STUB and logs each call to $STUB/calls.
# pulls: pr.json, or pr2.json from the second read on when it exists; runs list: runs.json, or runs2.json from
# the second list on when it exists; one run: run.json, run2.json from the second read on and run3.json from
# the third read on, each when it exists. A file fail-<api|runs|run|watch|rerun> makes that call fail with its
# content; fail-rerun-once makes only the next rerun fail and is then removed.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$STUB/calls"
answer() {
  if [ -f "$STUB/fail-$1" ]; then
    cat "$STUB/fail-$1" >&2
    exit 1
  fi
}
case "$1 ${2:-}" in
  "api repos/o/r/pulls/7")
    answer api
    n=$(($(cat "$STUB/pr-reads" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$STUB/pr-reads"
    if [ "$n" -gt 1 ] && [ -f "$STUB/pr2.json" ]; then cat "$STUB/pr2.json"; else cat "$STUB/pr.json"; fi
    ;;
  "api repos/o/r/actions/workflows/records.yml/runs?"*)
    answer runs
    n=$(($(cat "$STUB/runs-reads" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$STUB/runs-reads"
    if [ "$n" -gt 1 ] && [ -f "$STUB/runs2.json" ]; then cat "$STUB/runs2.json"; else cat "$STUB/runs.json"; fi
    ;;
  "api repos/o/r/actions/runs/"*)
    answer run
    n=$(($(cat "$STUB/run-reads" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$STUB/run-reads"
    if [ "$n" -gt 2 ] && [ -f "$STUB/run3.json" ]; then
      cat "$STUB/run3.json"
    elif [ "$n" -gt 1 ] && [ -f "$STUB/run2.json" ]; then
      cat "$STUB/run2.json"
    else
      cat "$STUB/run.json"
    fi
    ;;
  "run watch") answer watch ;;
  "run rerun")
    if [ -f "$STUB/fail-rerun-once" ]; then
      cat "$STUB/fail-rerun-once" >&2
      rm -f "$STUB/fail-rerun-once"
      exit 1
    fi
    answer rerun
    ;;
  *)
    echo "stub gh: unexpected call: $*" >&2
    exit 9
    ;;
esac
EOF
chmod +x "$tmp/bin/gh"

# new_case <name>: a fresh case folder with an open pull request at head_a, no runs, and the event payload
# event.json of a comment created at 10:30.
new_case() {
  STUB="$tmp/$1"
  mkdir -p "$STUB"
  pr_json open false "$head_a" >"$STUB/pr.json"
  echo '{"workflow_runs":[]}' >"$STUB/runs.json"
  echo '{"comment":{"created_at":"2026-12-19T10:30:00Z"}}' >"$STUB/event.json"
}

# pr_json <state> <draft> <head sha>
pr_json() {
  printf '{"number":7,"state":"%s","draft":%s,"head":{"sha":"%s"}}\n' "$1" "$2" "$3"
}

# run_json <id> <head sha> <status> <conclusion or null> <created_at> [<run_attempt>, 1 by default]
#   [<run_started_at>, created_at by default]
run_json() {
  local c="$4"
  [ "$c" = null ] || c="\"$c\""
  printf '{"id":%s,"head_sha":"%s","event":"pull_request","status":"%s","conclusion":%s,"created_at":"%s",' \
    "$1" "$2" "$3" "$c" "$5"
  printf '"run_attempt":%s,"run_started_at":"%s"}' "${6:-1}" "${7-$5}"
}

# runs <run json>...: writes runs.json with the given runs.
runs() {
  local IFS=,
  printf '{"workflow_runs":[%s]}\n' "$*" >"$STUB/runs.json"
}

# expect <name> <exit code> <last line>: runs the script in the case folder and compares the result.
expect() {
  local name="$1" want_code="$2" want_line="$3" code
  local event="$STUB/event.json"
  PATH="$tmp/bin:$PATH" GH_REPO=o/r STUB="$STUB" RECORDS_RERUN_PAUSE=0 GITHUB_EVENT_PATH="$event" \
    bash "$script" 7 >"$STUB/out" 2>&1
  code=$?
  last="$(tail -n 1 "$STUB/out")"
  if [ "$code" != "$want_code" ] || [ "$last" != "$want_line" ]; then
    problem "$name" "exit $code, last line '$last', want $want_code '$want_line'"
  fi
}

# called <name> <pattern>: the stub gh had a call matching the extended regular expression.
called() {
  grep -Eq "$2" "$STUB/calls" 2>/dev/null || problem "$1" "no gh call matches '$2'"
}

# not_called <name> <pattern>: no stub gh call matched.
not_called() {
  if grep -Eq "$2" "$STUB/calls" 2>/dev/null; then
    problem "$1" "unexpected gh call matching '$2'"
  fi
}

# A failed run of the head is rerun, and the list asks only for pull_request runs of the head.
new_case failed
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
expect "failed run" 0 "records-rerun: RERUN 11"
called "failed run" "^api repos/o/r/actions/workflows/records.yml/runs\?head_sha=$head_a&event=pull_request"
called "failed run" '^run rerun 11$'

# Skipped runs are ignored, also newer ones, and the newest run that ran the job is taken.
new_case skipped
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)" \
  "$(run_json 12 "$head_a" completed success 2026-12-19T10:05:00Z)" \
  "$(run_json 13 "$head_a" completed skipped 2026-12-19T10:10:00Z)"
expect "skipped runs" 0 "records-rerun: RERUN 12"
called "skipped runs" '^run rerun 12$'

# A run of another sha in the answer is ignored.
new_case other-sha
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)" \
  "$(run_json 12 "$head_b" completed failure 2026-12-19T10:05:00Z)"
expect "run of another sha" 0 "records-rerun: RERUN 11"
not_called "run of another sha" '^run rerun 12$'

new_case no-run
runs "$(run_json 12 "$head_b" completed failure 2026-12-19T10:05:00Z)" \
  "$(run_json 13 "$head_a" completed skipped 2026-12-19T10:10:00Z)"
expect "no run" 0 "records-rerun: SKIP no records run of $head_a"
not_called "no run" '^run rerun'

new_case draft
pr_json open true "$head_a" >"$STUB/pr.json"
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
expect "draft" 0 "records-rerun: SKIP pull request #7 is a draft"
not_called "draft" '^run rerun'

new_case closed
pr_json closed false "$head_a" >"$STUB/pr.json"
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
expect "closed" 0 "records-rerun: SKIP pull request #7 is closed"
not_called "closed" '^run rerun'

# A running run may have read the comments before the new one: it is watched, then rerun.
new_case in-progress
runs "$(run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z >"$STUB/run.json"
expect "in-progress run" 0 "records-rerun: RERUN 11"
called "in-progress run" '^run watch 11( |$)'
called "in-progress run" '^run rerun 11$'

# A newer run of the head started during the wait, from a body edit or ready_for_review, and cancelled the
# watched run: the watched run is not rerun, because its rerun would cancel the newer run.
new_case newer-run
runs "$(run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed cancelled 2026-12-19T10:00:00Z >"$STUB/run.json"
printf '{"workflow_runs":[%s,%s]}\n' "$(run_json 11 "$head_a" completed cancelled 2026-12-19T10:00:00Z)" \
  "$(run_json 12 "$head_a" in_progress null 2026-12-19T10:03:00Z)" >"$STUB/runs2.json"
expect "newer run after the wait" 0 "records-rerun: SKIP a newer records run of $head_a started"
called "newer run after the wait" '^run watch 11( |$)'
not_called "newer run after the wait" '^run rerun'

# A run in any other status, such as waiting for an approval, may never end: it is neither watched nor rerun.
new_case waiting
runs "$(run_json 11 "$head_a" waiting null 2026-12-19T10:00:00Z)"
expect "waiting run" 0 "records-rerun: SKIP run 11 is waiting"
not_called "waiting run" '^run (watch|rerun)'

# A fork's run that waits for approval is never rerun, before or after a wait.
new_case action-required
runs "$(run_json 11 "$head_a" completed action_required 2026-12-19T10:00:00Z)"
expect "action_required run" 0 "records-rerun: SKIP action_required"
not_called "action_required run" '^run rerun'

new_case watched-action-required
runs "$(run_json 11 "$head_a" queued null 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed action_required 2026-12-19T10:00:00Z >"$STUB/run.json"
expect "watched run that ends action_required" 0 "records-rerun: SKIP action_required"
called "watched run that ends action_required" '^run watch 11( |$)'
not_called "watched run that ends action_required" '^run rerun'

new_case startup-failure
runs "$(run_json 11 "$head_a" completed startup_failure 2026-12-19T10:00:00Z)"
expect "startup_failure run" 0 "records-rerun: SKIP startup_failure"
not_called "startup_failure run" '^run rerun'

# GitHub refuses the rerun and the run stays completed with the same run_attempt on each of the 4 reads: its
# message is in the FAIL line.
new_case refused
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z >"$STUB/run.json"
printf 'HTTP 403: This workflow run cannot be re-run more than 50 times.\n' >"$STUB/fail-rerun"
expect "refused rerun" 1 \
  "records-rerun: FAIL rerun of run 11 refused: HTTP 403: This workflow run cannot be re-run more than 50 times."
[ "$(grep -c '^api repos/o/r/actions/runs/11$' "$STUB/calls")" = 4 ] || problem "refused rerun" "not 4 reads of run 11"

# The job of an earlier comment queued the run again while this comment waited: GitHub refuses the rerun, and
# the run read again is requested, pending or queued, so its job reads the new comment when it starts.
refused_msg='HTTP 403: This workflow is already running.'
for queued in queued pending; do
  new_case "refused-$queued"
  runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
  run_json 11 "$head_a" "$queued" null 2026-12-19T10:00:00Z >"$STUB/run.json"
  echo "$refused_msg" >"$STUB/fail-rerun"
  expect "refused rerun of a $queued run" 0 "records-rerun: SKIP already running"
  not_called "refused rerun of a $queued run" '^run watch'
done

# The runs API shows the queued rerun late: the first read is still completed with the same run_attempt.
new_case refused-lag
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z >"$STUB/run.json"
run_json 11 "$head_a" queued null 2026-12-19T10:00:00Z 2 >"$STUB/run2.json"
echo "$refused_msg" >"$STUB/fail-rerun"
expect "refused rerun read late" 0 "records-rerun: SKIP already running"

# The run was rerun and already ended: its run_attempt is higher, and that attempt started after the comment.
new_case refused-rerun-ended
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed success 2026-12-19T10:00:00Z 2 2026-12-19T10:31:00Z >"$STUB/run.json"
echo "$refused_msg" >"$STUB/fail-rerun"
expect "refused rerun of a rerun run" 0 "records-rerun: SKIP already running"
[ "$(grep -c '^run rerun 11$' "$STUB/calls")" = 1 ] || problem "refused rerun of a rerun run" "not one rerun"

# The higher attempt started before the comment, or a time is missing or not a UTC time: the attempt may have
# read the comments before the new one, so the run is rerun once more, with no wait.
for when in before no-event bad-event no-start; do
  new_case "refused-rerun-$when"
  runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
  started=2026-12-19T10:20:00Z
  case "$when" in
    no-event) rm "$STUB/event.json" ;;
    bad-event) echo '{"comment":{"created_at":"yesterday"}}' >"$STUB/event.json" ;;
    no-start) started="" ;;
  esac
  [ "$when" = before ] || [ "$when" = no-start ] || started=2026-12-19T10:31:00Z
  run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z 2 "$started" >"$STUB/run.json"
  echo "$refused_msg" >"$STUB/fail-rerun-once"
  expect "refused rerun, attempt $when" 0 "records-rerun: RERUN 11"
  [ "$(grep -c '^run rerun 11$' "$STUB/calls")" = 2 ] || problem "refused rerun, attempt $when" "not two reruns"
  not_called "refused rerun, attempt $when" '^run watch'
done

# The same rerun is refused again: FAIL with GitHub's message, and no third attempt.
new_case refused-rerun-before-twice
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z 2 2026-12-19T10:20:00Z >"$STUB/run.json"
echo "$refused_msg" >"$STUB/fail-rerun"
expect "refused rerun before the comment, twice" 1 \
  "records-rerun: FAIL rerun of run 11 refused: $refused_msg"
[ "$(grep -c '^run rerun 11$' "$STUB/calls")" = 2 ] || problem "refused rerun before the comment, twice" "not two reruns"

# The run is in_progress again and may have read the comments before the new one: it is watched and rerun once
# more.
new_case refused-in-progress
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z 2 >"$STUB/run.json"
run_json 11 "$head_a" completed success 2026-12-19T10:00:00Z 2 >"$STUB/run2.json"
echo "$refused_msg" >"$STUB/fail-rerun-once"
expect "refused rerun of a running run" 0 "records-rerun: RERUN 11"
[ "$(grep -c '^run watch 11' "$STUB/calls")" = 1 ] || problem "refused rerun of a running run" "not one watch"
[ "$(grep -c '^run rerun 11$' "$STUB/calls")" = 2 ] || problem "refused rerun of a running run" "not two reruns"

# The second rerun is refused too: FAIL with GitHub's message, and no third attempt.
new_case refused-twice
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z 2 >"$STUB/run.json"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z 2 >"$STUB/run2.json"
echo "$refused_msg" >"$STUB/fail-rerun"
expect "rerun refused twice" 1 "records-rerun: FAIL rerun of run 11 refused: $refused_msg"
[ "$(grep -c '^run watch 11' "$STUB/calls")" = 1 ] || problem "rerun refused twice" "not one watch"
[ "$(grep -c '^run rerun 11$' "$STUB/calls")" = 2 ] || problem "rerun refused twice" "not two reruns"

# After an earlier wait, a run in_progress again is left alone: the job's timeout bounds one wait only.
new_case refused-after-wait
runs "$(run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z)"
run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z >"$STUB/run.json"
run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z 2 >"$STUB/run2.json"
echo "$refused_msg" >"$STUB/fail-rerun"
expect "refused rerun after a wait" 0 "records-rerun: SKIP already running"
[ "$(grep -c '^run watch 11' "$STUB/calls")" = 1 ] || problem "refused rerun after a wait" "not one watch"

# The run cannot be read after the refusal: FAIL with GitHub's message.
new_case refused-read-fails
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
echo "$refused_msg" >"$STUB/fail-rerun"
echo 'HTTP 502' >"$STUB/fail-run"
expect "refused rerun, run read fails" 1 "records-rerun: FAIL rerun of run 11 refused: $refused_msg"

# The pull request was closed or turned into a draft during the wait: nothing is rerun.
for change in closed draft; do
  new_case "$change-after-wait"
  runs "$(run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z)"
  run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z >"$STUB/run.json"
  if [ "$change" = closed ]; then
    pr_json closed false "$head_a" >"$STUB/pr2.json"
    want="records-rerun: SKIP pull request #7 is closed"
  else
    pr_json open true "$head_a" >"$STUB/pr2.json"
    want="records-rerun: SKIP pull request #7 is a draft"
  fi
  expect "$change after the wait" 0 "$want"
  called "$change after the wait" '^run watch 11( |$)'
  not_called "$change after the wait" '^run rerun'
done

# The head moved between the first read and the rerun: nothing is rerun.
new_case head-moved
runs "$(run_json 11 "$head_a" completed failure 2026-12-19T10:00:00Z)"
pr_json open false "$head_b" >"$STUB/pr2.json"
expect "head moved" 0 "records-rerun: SKIP head moved"
not_called "head moved" '^run rerun'

new_case gh-fails
echo 'HTTP 502' >"$STUB/fail-runs"
expect "gh failure" 1 "records-rerun: FAIL cannot list the records runs of $head_a"
not_called "gh failure" '^run rerun'

new_case watch-fails
runs "$(run_json 11 "$head_a" in_progress null 2026-12-19T10:00:00Z)"
echo 'HTTP 502' >"$STUB/fail-watch"
expect "watch failure" 1 "records-rerun: FAIL cannot watch run 11"
not_called "watch failure" '^run rerun'

new_case usage
expect_usage() {
  PATH="$tmp/bin:$PATH" GH_REPO=o/r STUB="$STUB" bash "$script" "$@" >"$STUB/out" 2>&1
  local code=$?
  if [ "$code" != 1 ] || [ "$(tail -n 1 "$STUB/out")" != "records-rerun: FAIL usage" ]; then
    problem "usage $*" "exit $code, last line '$(tail -n 1 "$STUB/out")'"
  fi
}
expect_usage
expect_usage 'x; true'
not_called "usage" '.'

# The workflow file. A later edit must not make it run pull request code, read the comment into a shell or
# gain a token beyond actions: write, contents: read and pull-requests: read.
# block <key>: the lines of the top-level block <key>:, without its key line.
block() {
  awk -v key="$1:" '$0 == key { on = 1; next } on && /^[^ ]/ { on = 0 } on && NF' "$workflow"
}
want_on="$(printf '  issue_comment:\n    types: [created]')"
[ "$(block on)" = "$want_on" ] || problem "workflow trigger" "the on: block is not issue_comment types [created]"
want_permissions="$(printf '  actions: write\n  contents: read\n  pull-requests: read')"
[ "$(block permissions)" = "$want_permissions" ] ||
  problem "workflow permissions" "the permissions: block is not actions: write, contents: read and pull-requests: read"
[ "$(grep -c 'permissions:' "$workflow")" = 1 ] || problem "workflow permissions" "a job sets its own permissions"
grep -Fq "github.event.comment.user.type != 'Bot'" "$workflow" ||
  problem "workflow bot filter" "no filter github.event.comment.user.type != 'Bot'"
grep -Fq "contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.comment.author_association)" \
  "$workflow" || problem "workflow author filter" "no filter on author_association OWNER, MEMBER or COLLABORATOR"
if grep -Eq '^[[:space:]]*ref:' "$workflow"; then
  problem "workflow checkout" "a step sets ref:, so it may check out pull request code"
fi
grep -Fq 'uses: actions/checkout@' "$workflow" || problem "workflow checkout" "no checkout of main"
if grep -Fq 'github.event.comment.body' "$workflow"; then
  problem "workflow comment body" "the workflow reads github.event.comment.body"
fi
# Every line of a run: step, inline or as a block, holds no ${{ github.event expression.
in_run="$(awk '
  /^[[:space:]]*(- )?run:/ {
    match($0, /^[[:space:]]*(- )?/); indent = RLENGTH; on = 1; print; next
  }
  on {
    match($0, /^[[:space:]]*/)
    if (NF && RLENGTH <= indent) on = 0; else print
  }' "$workflow")"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
if grep -Fq '${{ github.event' <<<"$in_run"; then
  problem "workflow run blocks" "a run: block holds a \${{ github.event expression"
fi
grep -Fq 'scripts/records-rerun.sh' <<<"$in_run" || problem "workflow run blocks" "no run: step runs records-rerun.sh"

if [ "$failures" -ne 0 ]; then
  echo "test_records_rerun: $failures failure(s)"
  exit 1
fi
echo "test_records_rerun: PASS"
