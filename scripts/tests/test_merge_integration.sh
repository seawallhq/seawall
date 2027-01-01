#!/usr/bin/env bash
# Tests how scripts/merge.sh reads the integration check, with a stand-in gh and a fixture repository
# whose origin is a local bare repository, so it needs neither GitHub nor the network. The fixture's main
# has this tree's scripts/merge.sh and an integration workflow, so merge.sh runs its own copy and applies
# the integration rule. Every case runs with --dry-run, and every other merge rule holds, so the integration check
# alone decides the result.
# check.sh runs this test when one of these changes: scripts/merge.sh
set -uo pipefail

root="$(git rev-parse --show-toplevel)"
# A pre-push hook sets GIT_DIR and other variables that point at this repository. Clear them all, so the
# git commands below act on the fixture.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-integration-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh" GH_RECORDS="$tmp/records"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

bare_origin "$tmp/origin.git" || exit 1
work="$tmp/work"
git init -q -b main "$work" || exit 1
mkdir -p "$work/scripts" "$work/.github/workflows"
cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
echo "name: integration" >"$work/.github/workflows/integration.yml"
git -C "$work" add -A && git -C "$work" commit -qm "main" || exit 1
git -C "$work" remote add origin "$tmp/origin.git"
git -C "$work" push -q origin main || exit 1

git -C "$work" checkout -q -b task/t-1
echo "change" >"$work/change.txt"
git -C "$work" add -A && git -C "$work" commit -qm "change" || exit 1
head="$(git -C "$work" rev-parse HEAD)"
git -C "$work" push -q origin task/t-1 || exit 1
records_pass "$head"

bin="$tmp/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", baseRefName: "main",
      headRefName: "task/t-1", headRefOid: $head, body: $body, url: "https://github.com/\(env.PR_REPO)/pull/1"}'
    ;;
  "pr checks")
    # merge.sh must name the pull request's repository, which can differ from gh's default repository.
    if [ "$3 $4 $5" != "1 -R github.com/$PR_REPO" ]; then
      echo "stand-in gh: pr checks without -R github.com/$PR_REPO: $*" >&2
      exit 1
    fi
    case "$CHECKS" in
      none)
        echo "no checks reported on the 'task/t-1' branch" >&2
        exit 1
        ;;
      empty) exit 0 ;;
      old-gh)
        echo 'Unknown JSON field: "link"' >&2
        printf 'hint: a hint block that gh prints\n  with an indented line\n\n' >&2
        exit 1
        ;;
    esac
    printf '%s\n' "$CHECKS"
    ;;
  "api repos/$PR_REPO/actions/workflows/integration.yml/runs?head_sha=$HEAD_SHA&per_page=100")
    # RUNS: one line "<id> <event> <status> <conclusion> <started>" for each run on the head, or ERROR.
    if [ "$RUNS" = ERROR ]; then
      echo "HTTP 500: Server Error" >&2
      exit 1
    fi
    jq -nR --arg sha "$HEAD_SHA" '[inputs | select(. != "") | split(" ")
      | {id: (.[0] | tonumber), path: ".github/workflows/integration.yml", head_sha: $sha, event: .[1],
         status: .[2], conclusion: (if .[3] == "null" then null else .[3] end), run_started_at: .[4]}]
      | {total_count: length, workflow_runs: .}' <<<"$RUNS"
    ;;
  "api repos/$PR_REPO/actions/runs/"*"/jobs?filter=latest&per_page=100")
    # JOBS: one line "<run id> <status> <conclusion> <job name>" for each job, or ERROR, or SHORT for a list
    # that lacks a job. WHOLE is the name of one more job of each run, which passed, or empty for none.
    if [ "$JOBS" = ERROR ]; then
      echo "HTTP 502: Bad Gateway" >&2
      exit 1
    fi
    id="${2%/jobs*}"
    jq -nR --arg id "${id##*/}" --arg jobs "$JOBS" --arg whole "$WHOLE" '[inputs | select(. != "" and . != "SHORT") | split(" ") | select(.[0] == $id)
      | {status: .[1], conclusion: (if .[2] == "null" then null else .[2] end), name: (.[3:] | join(" "))}]
      | . + if $whole == "" then [] else [{status: "completed", conclusion: "success", name: $whole}] end
      | {total_count: (length + if $jobs == "SHORT" then 1 else 0 end), jobs: .}' <<<"$JOBS"
    ;;
  "api repos/$PR_REPO/actions/runs/"*)
    # Run ids 1 to 99 are runs of the integration workflow on the head commit, with the conclusion of
    # RUNS or else success, 800 runs it on another commit, 900 is a run of another workflow file, and 700 fails. Only the pull request's repository
    # answers, so a call to gh's default repository fails like a 404.
    echo "api $2" >>"$GH_LOG"
    if [ "$3 $4" != "--hostname github.com" ]; then
      echo "stand-in gh: api without --hostname github.com: $*" >&2
      exit 1
    fi
    id="${2##*/}"
    case "$id" in
      [1-9] | [1-9][0-9])
        conclusion="$(awk -v id="$id" '$1 == id { print ($4 == "null" ? "none" : $4) }' <<<"$RUNS")"
        echo ".github/workflows/integration.yml $HEAD_SHA ${conclusion:-success}"
        ;;
      800) echo ".github/workflows/integration.yml 0000000000000000000000000000000000000000 success" ;;
      900) echo ".github/workflows/other.yml $HEAD_SHA success" ;;
      *)
        echo "HTTP 404: Not Found" >&2
        exit 1
        ;;
    esac
    ;;
  "api graphql")
    # main has no merge queue (scripts/tests/test_merge_queue.sh covers the queue).
    echo '{"data":{"repository":{"mergeQueue":null}}}'
    ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$bin/gh"

# entry <state> <startedAt> [event] [run id] [link]: one integration entry as gh pr checks --json prints it.
# An empty event stays empty, as for a commit status. The link is the job page of the run, unless the fifth
# argument gives another one, which can be empty.
entry() {
  local link="${5-https://github.com/o/real/actions/runs/${4:-1}/job/5}" bucket
  case "$1" in
    SUCCESS) bucket=pass ;;
    FAILURE) bucket=fail ;;
    *) bucket=pending ;;
  esac
  printf '{"name":"integration","state":"%s","bucket":"%s","startedAt":"%s","workflow":"integration","event":"%s","link":"%s"}' \
    "$1" "$bucket" "$2" "${3-pull_request}" "$link"
}
early="2026-12-01T09:00:00Z"
late="2026-12-01T10:00:00Z"
not_started="0001-01-01T00:00:00Z"

failures=0
# The runs on the head and their jobs, as the stand-in gh reads them.
runs=""
jobs=""
# The job that says which cases the run had (merge.sh, whole_run).
every="every case passed on aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
whole="$every"
# The pull request's repository. One case sets another one, as in a clone whose default repository differs.
pr_repo=o/real
# expect <name> <checks> <want>: want is PASS, or the state that the refusal must name.
expect() {
  local name="$1" checks="$2" want="$3" output status
  : >"$tmp/gh.log"
  output="$(cd "$work" && PATH="$bin:$PATH" HEAD_SHA="$head" CHECKS="$checks" GH_LOG="$tmp/gh.log" PR_REPO="$pr_repo" \
    RUNS="$runs" JOBS="$jobs" WHOLE="$whole" \
    bash scripts/merge.sh --dry-run 1 2>&1)"
  status=$?
  if [ "$want" = PASS ]; then
    if [ "$status" -ne 0 ] || ! grep -q "dry run, all checks passed" <<<"$output"; then
      echo "FAIL merge integration ($name): exit $status, want a pass: $output"
      failures=$((failures + 1))
    fi
  elif [ "$status" -ne 1 ] || ! grep -qxF "REFUSE: the integration check is $want, not SUCCESS" <<<"$output"; then
    echo "FAIL merge integration ($name): exit $status, want the refusal 'the integration check is $want': $output"
    failures=$((failures + 1))
  elif [ "$(grep -c '^REFUSE: ' <<<"$output")" -ne 1 ]; then
    echo "FAIL merge integration ($name): a refusal other than the integration check: $output"
    failures=$((failures + 1))
  fi
}

runs="1 pull_request completed success $late"
expect "one success" "[$(entry SUCCESS "$late")]" PASS
expect "success, then a newer failure" "[$(entry SUCCESS "$early"),$(entry FAILURE "$late")]" FAILURE
expect "failure, then a newer success" "[$(entry FAILURE "$early"),$(entry SUCCESS "$late")]" PASS
expect "newer failure listed first" "[$(entry FAILURE "$late"),$(entry SUCCESS "$early")]" FAILURE
expect "no checks at all" none MISSING
expect "no integration entry" '[{"name":"build","state":"SUCCESS","startedAt":"2026-12-01T10:00:00Z","workflow":"build","event":"pull_request"}]' MISSING
expect "a newer run that has not started" "[$(entry SUCCESS "$late"),$(entry QUEUED "$not_started")]" QUEUED
expect "a tie on the start time" "[$(entry SUCCESS "$late"),$(entry FAILURE "$late")]" FAILURE
expect "another event fails" "[$(entry SUCCESS "$late"),$(entry FAILURE "$early" push)]" FAILURE
expect "unreadable output" "not json" unreadable
expect "gh prints nothing" empty "unreadable (gh pr checks printed nothing)"
expect "another gh failure" old-gh 'unreadable (gh pr checks: Unknown JSON field: "link")'
expect "a newer success of another workflow" "[$(entry FAILURE "$early"),$(entry SUCCESS "$late" pull_request 900)]" FAILURE
expect "only another workflow" "[$(entry SUCCESS "$late" pull_request 900)]" MISSING
expect "only a run of another commit" "[$(entry SUCCESS "$late" pull_request 800)]" MISSING
expect "only a commit status" "[$(entry SUCCESS "$late" "" 1 https://ci.example.com/status/1)]" MISSING
if [ -s "$tmp/gh.log" ]; then
  echo "FAIL merge integration (only a commit status): gh api was called: $(cat "$tmp/gh.log")"
  failures=$((failures + 1))
fi
expect "a queued entry with no link and an older success" \
  "[$(entry SUCCESS "$early"),$(entry QUEUED "$not_started" pull_request 1 "")]" "QUEUED (no run link)"
expect "a pending commit status that has started" \
  "[$(entry SUCCESS "$early"),$(entry PENDING "$late" "" 1 https://ci.example.com/status/1)]" "PENDING (no run link)"
expect "a failed commit status" \
  "[$(entry SUCCESS "$early"),$(entry FAILURE "$late" "" 1 https://ci.example.com/status/1)]" PASS
pr_repo=o/patch
expect "the pull request's repository is not gh's default" \
  "[$(entry SUCCESS "$late" pull_request 1 https://github.com/o/patch/actions/runs/1/job/5)]" PASS
pr_repo=o/real
expect "gh api fails" "[$(entry SUCCESS "$late" pull_request 700)]" "unreadable (gh api: HTTP 404: Not Found)"
expect "a newer failure with a fraction of a second" \
  "[$(entry FAILURE "2026-12-01T10:00:00.5Z"),$(entry SUCCESS "2026-12-01T10:00:00Z" pull_request 2)]" FAILURE
expect "a newer success with a fraction of a second" \
  "[$(entry SUCCESS "2026-12-01T10:00:00.5Z"),$(entry FAILURE "2026-12-01T10:00:00Z" pull_request 2)]" PASS
expect "a start time that is not a time" "[$(entry SUCCESS "yesterday")]" unreadable
expect "a run id that is not digits" "[$(entry SUCCESS "$late" pull_request 1 https://github.com/o/r/actions/runs/abc/job/5)]" MISSING
if [ -s "$tmp/gh.log" ]; then
  echo "FAIL merge integration (a run id that is not digits): gh api was called: $(cat "$tmp/gh.log")"
  failures=$((failures + 1))
fi

# The legs. A run has the jobs range (newest) and range (older), and integration follows them.
legs() {
  printf '%s %s range (newest)\n%s %s range (older)\n' "$1" "$2" "$1" "$3"
  [ -z "${4:-}" ] || printf '%s %s integration\n' "$1" "$4"
}
ok="completed success"
bad="completed failure"
gone="completed cancelled"
busy="in_progress null"
run_1="1 pull_request completed success $early"
success="[$(entry SUCCESS "$early")]"
failure="[$(entry FAILURE "$early")]"

runs="$run_1"
jobs="$(legs 1 "$ok" "$ok" "$ok")"
expect "both legs passed" "$success" PASS
runs="1 pull_request completed failure $early"
jobs="$(legs 1 "$gone" "$bad" "$bad")"
expect "a failed leg" "$failure" FAILURE
runs="1 pull_request completed cancelled $early"
expect "a cancelled run with a failed leg" "$failure" FAILURE
jobs="$(legs 1 "$gone" "completed timed_out" "$bad")"
expect "a cancelled run with a leg that timed out" "$failure" FAILURE
jobs="$(legs 1 "$ok" "$gone" "$bad")"
expect "a cancelled run with no failed leg" "$failure" CANCELLED
jobs="$(legs 1 "$ok" "$gone")"
expect "a failed check of an older attempt of a cancelled run" "$failure" FAILURE
runs="1 pull_request completed failure $early"
jobs="$(legs 1 "$ok" "$gone" "$bad")"
expect "a cancelled leg in a run that was not cancelled" "$failure" FAILURE
runs="1 pull_request completed cancelled $early"
jobs="1 $bad integration"
expect "a failed check of a cancelled run with no range job" "$failure" FAILURE
jobs=ERROR
expect "the jobs of a cancelled run cannot be read" "$failure" "unreadable (gh api: HTTP 502: Bad Gateway)"
jobs=SHORT
expect "a list that lacks a job" "$failure" unreadable

# A newer run on the head has no check integration until its legs have ended.
runs="$run_1
2 pull_request in_progress null $late"
jobs="$(legs 2 "$bad" "$busy")"
expect "a success, then a run with a failed leg" "$success" "SUCCESS, but a range job of the newest run failed"
jobs="$(legs 2 "$ok" "$busy")"
expect "a success, then a run whose legs run" "$success" UNFINISHED
jobs="2 $busy plan"
expect "a success, then a run with only its job plan" "$success" UNFINISHED
jobs=ERROR
expect "the jobs of a newer run cannot be read" "$success" "unreadable (gh api: HTTP 502: Bad Gateway)"
jobs="2 $busy integration"
expect "a newer run from before the split" "$success" PASS
runs="1 pull_request in_progress null $early"
jobs="$(legs 1 "$bad" "$busy")"
expect "a rerun of the same run with a failed leg" "$success" "SUCCESS, but a range job of the newest run failed"
runs="$run_1
2 push in_progress null $early"
jobs="$(legs 2 "$bad" "$busy")"
expect "a run of another event with a failed leg" "$success" "SUCCESS, but a range job of the newest run failed"
runs="$run_1
2 pull_request in_progress null 2026-12-01T08:00:00Z"
expect "an older run with a failed leg" "$success" PASS
runs=ERROR
expect "the runs on the head cannot be read" "$success" "unreadable (gh api: HTTP 500: Server Error)"

# Without a merge queue, a run that left out range cases does not count, because nothing runs them later.
# refuses_selected <name>: merge.sh refuses the passing run, and says how to get a run of every case.
refuses_selected() {
  local output status
  output="$(cd "$work" && PATH="$bin:$PATH" HEAD_SHA="$head" CHECKS="$success" GH_LOG="$tmp/gh.log" PR_REPO="$pr_repo" \
    RUNS="$runs" JOBS="$jobs" WHOLE="$whole" bash scripts/merge.sh --dry-run 1 2>&1)"
  status=$?
  if [ "$status" -ne 1 ] || ! grep -q "main has no merge queue, and the integration run .* does not count: .*gh run rerun" <<<"$output"; then
    echo "FAIL merge integration ($1): exit $status, want the refusal of a selected run: $output"
    failures=$((failures + 1))
  fi
}
runs="$run_1"
jobs="$(legs 1 "$ok" "$ok" "$ok")"
whole="no range: light"
expect "no queue, a light change" "$success" PASS
for whole in "" "passed" "every case passed on main" "x $every" "$every x" "no range: carried"; do
  refuses_selected "no queue, the job '$whole'"
done
whole="$every"
jobs=ERROR
refuses_selected "no queue, the jobs cannot be read"
jobs=SHORT
refuses_selected "no queue, a list that lacks a job"
whole=""
jobs="1 completed failure $every"
refuses_selected "no queue, the job did not pass"
jobs="1 completed success $every"
runs="$run_1
2 push completed success $early"
refuses_selected "no queue, only one of two events had every case"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_integration: ok"
