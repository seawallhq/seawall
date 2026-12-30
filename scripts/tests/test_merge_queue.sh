#!/usr/bin/env bash
# Tests the paths of scripts/merge.sh around GitHub's merge queue: the direct merge without a queue, the queue
# path with its wait and its merged-tree check, --check-only and --dry-run. It uses a stand-in gh and a fixture
# repository whose origin is a local bare repository, so it needs neither GitHub nor the network. The fixture's
# main has this tree's scripts/merge.sh and an integration workflow, so merge.sh runs its own copy and the
# integration rule applies, with a passing run on every head.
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

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-queue-test.XXXXXX")" || exit 1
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
echo "other" >"$work/other.txt"
git -C "$work" add -A && git -C "$work" commit -qm "main" || exit 1
git -C "$work" remote add origin "$tmp/origin.git"
git -C "$work" push -q origin main || exit 1

# The stand-in gh. GH_STATE holds the state of the current case:
#   head          the pull request head
#   queue         yes, no or fail: the answer to the merge queue query
#   auto_merge    true (also when the file is missing), false, or missing: the autoMergeAllowed field of that
#                 answer, where missing leaves the field out
#   polls         one poll answer a line: auto (open, auto-merge on), queued (open, in the queue), out (open,
#                 neither), merged, closed, or fail. Each poll takes the first line, and the last line stays.
#   merge_commit  the merge commit that a merged pull request reports
#   check_runs    the check runs of the merge commit, a line each: <name> <app> <conclusion> <run id>
#   run-<id>      a workflow run: <event> <path> <head sha>
#   queue_runs    the merge_group run of integration.yml on the merge commit, one answer a line: success,
#                 failure, cancelled, busy (not finished), none or fail. Each read takes the first line, and the
#                 last line stays. Without the file, the run passed.
#   head_run      failure or cancelled: how the run of integration.yml on the head ends after gh pr merge
#   selected      with this file, the run on the head left out range cases
#   disable_auto  fail: gh pr merge --disable-auto fails
# Every call goes to GH_STATE/log.
bin="$tmp/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$GH_STATE/log"
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
head="$(cat "$GH_STATE/head")"
jq_filter=""
query=""
prev=""
for arg in "$@"; do
  [ "$prev" = "--jq" ] && jq_filter="$arg"
  case "$arg" in query=*) query="${arg#query=}" ;; esac
  prev="$arg"
done
# out <json>: prints the JSON, through the --jq filter when the call has one, as gh does.
out() {
  if [ -n "$jq_filter" ]; then jq -r "$jq_filter" <<<"$1"; else printf '%s\n' "$1"; fi
}
case "$1 $2" in
  "pr view")
    if [ "$5" = "state,mergeCommit" ]; then
      out "$(jq -n --arg mc "$(cat "$GH_STATE/merge_commit")" '{state: "MERGED", mergeCommit: {oid: $mc}}')"
    else
      jq -n --arg head "$head" --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", baseRefName: "main",
        headRefName: "task/t-1", headRefOid: $head, body: $body, url: "https://github.com/o/real/pull/1"}'
    fi
    ;;
  "pr checks")
    jq -n '[{name: "integration", state: "SUCCESS", bucket: "pass", startedAt: "2026-12-01T10:00:00Z",
      workflow: "integration", event: "pull_request", link: "https://github.com/o/real/actions/runs/1/job/5"}]'
    ;;
  "pr merge")
    if [[ " $* " == *" --disable-auto "* ]] && [ -f "$GH_STATE/disable_auto" ]; then
      echo "HTTP 502: Bad Gateway" >&2
      exit 1
    fi
    ;;
  "api graphql")
    case "$query" in
      *"mergeQueue(branch"*)
        auto=true
        [ -f "$GH_STATE/auto_merge" ] && auto="$(cat "$GH_STATE/auto_merge")"
        field="\"autoMergeAllowed\":$auto,"
        [ "$auto" = missing ] && field=""
        case "$(cat "$GH_STATE/queue")" in
          yes) echo "{\"data\":{\"repository\":{$field\"mergeQueue\":{\"url\":\"https://github.com/o/real/queue/main\"}}}}" ;;
          no) echo "{\"data\":{\"repository\":{$field\"mergeQueue\":null}}}" ;;
          *)
            echo "HTTP 502: Bad Gateway" >&2
            exit 1
            ;;
        esac
        ;;
      *isInMergeQueue*)
        answer="$(head -n 1 "$GH_STATE/polls")"
        if [ "$(wc -l <"$GH_STATE/polls")" -gt 1 ]; then
          tail -n +2 "$GH_STATE/polls" >"$GH_STATE/polls.next" && mv "$GH_STATE/polls.next" "$GH_STATE/polls"
        fi
        mc="$(cat "$GH_STATE/merge_commit" 2>/dev/null)"
        case "$answer" in
          auto) s=OPEN q=false a='{"enabledAt":"2026-12-17T10:00:00Z"}' m=null ;;
          queued) s=OPEN q=true a=null m=null ;;
          out) s=OPEN q=false a=null m=null ;;
          merged) s=MERGED q=false a=null m="{\"oid\":\"$mc\"}" ;;
          closed) s=CLOSED q=false a=null m=null ;;
          *)
            echo "HTTP 502: Bad Gateway" >&2
            exit 1
            ;;
        esac
        echo "{\"data\":{\"repository\":{\"pullRequest\":{\"state\":\"$s\",\"isInMergeQueue\":$q,\"autoMergeRequest\":$a,\"mergeCommit\":$m}}}}"
        ;;
      *)
        echo "stand-in gh: unexpected query: $query" >&2
        exit 1
        ;;
    esac
    ;;
  "api repos/o/real/commits/"*)
    sha="${2#repos/o/real/commits/}"
    sha="${sha%%/*}"
    out "$({ [ -f "$GH_STATE/check_runs" ] && cat "$GH_STATE/check_runs"; } | jq -R --arg sha "$sha" 'split(" ")
      | {name: .[0], app: {slug: .[1]}, status: "completed", conclusion: .[2], head_sha: $sha,
         details_url: ("https://github.com/o/real/actions/runs/" + .[3] + "/job/9")}' |
      jq -s '{total_count: length, check_runs: .}')"
    ;;
  "api repos/o/real/actions/workflows/integration.yml/runs?"*)
    sha="${2#*head_sha=}"
    sha="${sha%%&*}"
    event=pull_request
    run=success
    if [ "$sha" != "$head" ]; then
      event=merge_group
      if [ -f "$GH_STATE/queue_runs" ]; then
        run="$(head -n 1 "$GH_STATE/queue_runs")"
        if [ "$(wc -l <"$GH_STATE/queue_runs")" -gt 1 ]; then
          tail -n +2 "$GH_STATE/queue_runs" >"$GH_STATE/next" && mv "$GH_STATE/next" "$GH_STATE/queue_runs"
        fi
      fi
    elif [ -f "$GH_STATE/head_run" ] && grep -q '^pr merge' "$GH_STATE/log"; then
      run="$(cat "$GH_STATE/head_run")"
    fi
    if [ "$run" = fail ]; then
      echo "HTTP 502: Bad Gateway" >&2
      exit 1
    fi
    # A run of another event on the same commit never stands for the one of the merge queue.
    out "$(jq -n --arg sha "$sha" --arg event "$event" --arg run "$run" '
      def row($id; $event; $status; $conclusion): {id: $id, event: $event, path: ".github/workflows/integration.yml",
        head_sha: $sha, status: $status, conclusion: $conclusion, run_started_at: "2026-12-01T10:00:00Z"};
      [if $event == "merge_group" then row(2; "push"; "completed"; "success") else empty end,
       if $run == "none" then empty
       elif $run == "busy" then row(3; $event; "in_progress"; null)
       else row(1; $event; "completed"; $run) end]
      | {total_count: length, workflow_runs: .}')"
    ;;
  # The jobs of a cancelled run: its job integration fails, and no leg does.
  "api repos/o/real/actions/runs/1/jobs?"*)
    whole="every case passed on aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    [ ! -f "$GH_STATE/selected" ] || whole=passed
    echo '{"total_count":3,"jobs":[{"name":"range (newest)","status":"completed","conclusion":"cancelled"},
      {"name":"integration","status":"completed","conclusion":"failure"},
      {"name":"'"$whole"'","status":"completed","conclusion":"success"}]}'
    ;;
  "api repos/o/real/actions/runs/3/jobs?"*)
    echo '{"total_count":1,"jobs":[{"name":"integration","status":"in_progress","conclusion":null}]}'
    ;;
  "api repos/o/real/actions/runs/"*)
    id="${2##*/}"
    if [ "$id" = 1 ]; then
      run="pull_request .github/workflows/integration.yml $head"
    elif [ -f "$GH_STATE/run-$id" ]; then
      run="$(cat "$GH_STATE/run-$id")"
    else
      echo "HTTP 404: Not Found" >&2
      exit 1
    fi
    out "$(jq -R 'split(" ") | {event: .[0], path: .[1], head_sha: .[2], conclusion: "success"}' <<<"$run")"
    ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$bin/gh"

failures=0
case_no=0
state="$tmp/state"
head=""
merge_commit=""

# start_case [no-code-review]: makes task/t-1 afresh from main with a reviewed change, pushes it, writes its
# records (with no code review comment for no-code-review), and clears the stand-in state.
start_case() {
  case_no=$((case_no + 1))
  git -C "$work" checkout -q -B task/t-1 main || exit 1
  echo "change $case_no" >"$work/other.txt"
  git -C "$work" add -A && git -C "$work" commit -qm "change" || exit 1
  head="$(git -C "$work" rev-parse HEAD)"
  git -C "$work" push -q -f origin task/t-1 || exit 1
  records_pass "$head"
  if [ "${1:-}" = no-code-review ]; then
    echo '[]' >"$GH_RECORDS/comments.json"
    records_comment dev "$(diff_round 1 "$head")"
  fi
  rm -rf "$state"
  mkdir -p "$state"
  echo "$head" >"$state/head"
  : >"$state/log"
  merge_commit=""
}

# merged_as <same|differ>: makes the merge commit on top of main, with the head's tree or with another tree,
# and gives it to the stand-in.
merged_as() {
  local tree="$head^{tree}"
  if [ "$1" = differ ]; then
    git -C "$work" checkout -q --detach "$head" || exit 1
    echo "from main" >"$work/main-only.txt"
    git -C "$work" add -A && git -C "$work" commit -qm "main moved" || exit 1
    tree="$(git -C "$work" rev-parse "HEAD^{tree}")"
  fi
  merge_commit="$(git -C "$work" commit-tree "$tree" -p main -m "squash")" || exit 1
  git -C "$work" checkout -q task/t-1 || exit 1
  echo "$merge_commit" >"$state/merge_commit"
}

# run <want status> <name> [arg]...: runs merge.sh with the args in the fixture and keeps its output.
output=""
run() {
  local want="$1" name="$2" status
  shift 2
  output="$(cd "$work" && PATH="$bin:$PATH" GH_STATE="$state" MERGE_SH_QUEUE_POLL=0 bash scripts/merge.sh "$@" 2>&1)"
  status=$?
  if [ "$status" -ne "$want" ]; then
    echo "FAIL merge queue ($name): exit $status, want $want: $output"
    failures=$((failures + 1))
  fi
}

# has <name> <text>...: the output holds each text.
has() {
  local name="$1" part
  shift
  for part in "$@"; do
    grep -qF -- "$part" <<<"$output" || {
      echo "FAIL merge queue ($name): the output does not hold '$part': $output"
      failures=$((failures + 1))
    }
  done
}

# logged <name> <yes|no> <pattern>: whether a gh call that matches the pattern was made.
logged() {
  local name="$1" want="$2" pattern="$3" got=no
  grep -qE -- "$pattern" "$state/log" && got=yes
  if [ "$got" != "$want" ]; then
    echo "FAIL merge queue ($name): gh call '$pattern' made: $got, want $want. Calls: $(paste -sd ';' "$state/log")"
    failures=$((failures + 1))
  fi
}

start_case
echo no >"$state/queue"
merged_as same
run 0 "no queue" 1
[ "$(tail -n 1 <<<"$output")" = "merge.sh: merged PR #1 as $merge_commit" ] || {
  echo "FAIL merge queue (no queue): the output does not end with the merged line: $output"
  failures=$((failures + 1))
}
logged "no queue" yes "^pr merge 1 --squash --match-head-commit $head --delete-branch=false$"
logged "no queue" no "isInMergeQueue"

# A run that left out range cases counts only with a queue, which runs every case itself.
for args in 1 "--dry-run 1"; do
  start_case
  echo no >"$state/queue"
  : >"$state/selected"
  # shellcheck disable=SC2086 # two arguments
  run 1 "no queue, a selected run, $args" $args
  has "no queue, a selected run, $args" "main has no merge queue, and the integration run 1 on $head does not count"
  logged "no queue, a selected run, $args" no "^pr merge"
done
start_case
echo yes >"$state/queue"
: >"$state/selected"
printf 'merged\n' >"$state/polls"
merged_as same
run 0 "queue, a selected run" 1

start_case
echo yes >"$state/queue"
printf 'auto\nmerged\n' >"$state/polls"
merged_as same
run 0 "queue, merged after two polls" 1
has "queue, merged after two polls" "merge.sh: PR #1 added to the merge queue" "merge.sh: merged PR #1 as $merge_commit"
logged "queue, merged after two polls" yes "^pr merge 1 --match-head-commit $head --delete-branch=false$"
logged "queue, merged after two polls" no "^pr merge .*--squash"
[ "$(grep -c isInMergeQueue "$state/log")" = 2 ] || {
  echo "FAIL merge queue (queue, merged after two polls): want 2 polls: $(paste -sd ';' "$state/log")"
  failures=$((failures + 1))
}

# The run of integration.yml that the merge queue made on the merge commit. Each variant is
# "<answers, one for each read>|<the state in the ERROR line, or nothing when the merge ends well>|<reads>", and
# "|<wait limit>" when the case needs the end of the wait.
for variant in "failure|failure|1" "cancelled|cancelled|1" "none|missing|5" "busy|unfinished|1|0" \
  "fail|unreadable (gh api: HTTP 502: Bad Gateway)|5" "busy busy busy busy busy busy success||7" \
  "fail fail fail fail busy fail success||7"; do
  name="queue, the queue's integration run: $variant"
  IFS='|' read -r answers want reads limit <<<"$variant"
  export MERGE_SH_QUEUE_WAIT="${limit:-60}"
  start_case
  echo yes >"$state/queue"
  echo merged >"$state/polls"
  tr ' ' '\n' <<<"$answers" >"$state/queue_runs"
  merged_as same
  if [ -z "$want" ]; then
    run 0 "$name" 1
    has "$name" "integration: SUCCESS in the merge queue on $merge_commit" "merge.sh: merged PR #1 as $merge_commit"
  else
    run 1 "$name" 1
    has "$name" "ERROR: PR #1 is merged, but the integration run of the merge queue on $merge_commit is $want"
  fi
  got="$(grep -c "integration.yml/runs?head_sha=$merge_commit" "$state/log")"
  [ "$got" = "$reads" ] || {
    echo "FAIL merge queue ($name): $got reads of the run, want $reads"
    failures=$((failures + 1))
  }
done
unset MERGE_SH_QUEUE_WAIT

# The head's own range fails, or is cancelled, while auto-merge waits for it. A wait that goes on ends as merged here.
for variant in "failure failed off" "failure failed on" "cancelled was_cancelled off"; do
  read -r run ended disable <<<"$variant"
  name="queue, the head's range ended as $run, auto-merge is $disable"
  [ "$disable" = off ] || name="$name because it cannot be turned off"
  start_case
  echo yes >"$state/queue"
  printf 'auto\nmerged\n' >"$state/polls"
  echo "$run" >"$state/head_run"
  [ "$disable" = off ] || echo fail >"$state/disable_auto"
  merged_as same
  end="auto-merge is off"
  [ "$disable" = off ] || end="auto-merge is still on"
  run 1 "$name" 1
  has "$name" "ERROR: the integration run of PR #1 ${ended/_/ } on $head before the merge queue took it, $end"
  logged "$name" yes "^pr merge 1 .*--disable-auto"
done

start_case
echo yes >"$state/queue"
printf 'fail\nmerged\n' >"$state/polls"
merged_as same
run 0 "queue, one failed poll" 1
has "queue, one failed poll" "merge.sh: merged PR #1 as $merge_commit"

start_case
echo yes >"$state/queue"
printf 'fail\nfail\nfail\nmerged\n' >"$state/polls"
merged_as same
run 1 "queue, three failed polls" 1
has "queue, three failed polls" "ERROR: merge not confirmed"

start_case
echo yes >"$state/queue"
printf 'queued\nout\nmerged\n' >"$state/polls"
merged_as same
run 0 "queue, one poll looks like a drop" 1
has "queue, one poll looks like a drop" "merge.sh: merged PR #1 as $merge_commit"

start_case
echo yes >"$state/queue"
printf 'queued\nout\nout\n' >"$state/polls"
run 1 "queue, dropped" 1
has "queue, dropped" "ERROR: PR #1 left the merge queue without a merge"

start_case
echo yes >"$state/queue"
printf 'queued\nclosed\n' >"$state/polls"
run 1 "queue, closed" 1
has "queue, closed" "ERROR: PR #1 left the merge queue without a merge"

# The wait ends at its limit. Auto-merge goes off, unless the pull request is in the queue.
for poll in queued auto; do
  name="queue, wait limit, $poll"
  start_case
  echo yes >"$state/queue"
  echo "$poll" >"$state/polls"
  MERGE_SH_QUEUE_WAIT=0 run 1 "$name" 1
  if [ "$poll" = auto ]; then
    has "$name" "ERROR: merge queue wait timed out for PR #1 after 0 seconds, auto-merge is off"
    logged "$name" yes "^pr merge 1 .*--disable-auto"
  else
    has "$name" "ERROR: merge queue wait timed out for PR #1"
    logged "$name" no "--disable-auto"
  fi
done

# The trees differ because main moved while the pull request waited in the queue. Each variant is
# "<check run>|<workflow run 77>|<accept or refuse>", where MC stands for the merge commit and HEAD for the
# pull request head.
for variant in "check github-actions success 77|merge_group .github/workflows/ci.yml MC|accept" \
  "||refuse" \
  "check github-actions failure 77|merge_group .github/workflows/ci.yml MC|refuse" \
  "check github-actions success 77|pull_request .github/workflows/ci.yml MC|refuse" \
  "check github-actions success 77|push .github/workflows/ci.yml MC|refuse" \
  "check github-actions success 77|merge_group .github/workflows/other.yml MC|refuse" \
  "check other-app success 77|merge_group .github/workflows/ci.yml MC|refuse" \
  "other github-actions success 77|merge_group .github/workflows/ci.yml MC|refuse" \
  "check github-actions success 77|merge_group .github/workflows/ci.yml HEAD|refuse"; do
  name="queue, trees differ, $variant"
  start_case
  echo yes >"$state/queue"
  printf 'merged\n' >"$state/polls"
  merged_as differ
  check_run="${variant%%|*}"
  rest="${variant#*|}"
  wf_run="${rest%%|*}"
  verdict="${rest#*|}"
  wf_run="${wf_run/MC/$merge_commit}"
  wf_run="${wf_run/HEAD/$head}"
  [ -z "$check_run" ] || echo "$check_run" >"$state/check_runs"
  [ -z "$wf_run" ] || echo "$wf_run" >"$state/run-77"
  if [ "$verdict" = accept ]; then
    run 0 "$name" 1
    has "$name" "merge.sh: merged tree checked by the merge queue (run 77)" "merge.sh: merged PR #1 as $merge_commit"
  else
    run 1 "$name" 1
    has "$name" "ERROR: PR #1 is merged, but the merged tree differs from the checked tree"
  fi
done

start_case
echo no >"$state/queue"
merged_as differ
echo "check github-actions success 77" >"$state/check_runs"
echo "merge_group .github/workflows/ci.yml $merge_commit" >"$state/run-77"
run 1 "no queue, trees differ" 1
has "no queue, trees differ" "ERROR: PR #1 is merged, but the merged tree differs from the checked tree"

start_case
echo fail >"$state/queue"
run 1 "queue detection fails" 1
has "queue detection fails" "REFUSE: cannot tell whether main has a merge queue: HTTP 502: Bad Gateway"
logged "queue detection fails" no "^pr merge"

start_case
echo yes >"$state/queue"
run 0 "check-only, records hold" --check-only 1
has "check-only, records hold" "merge.sh: records hold for PR #1"
logged "check-only, records hold" no "^pr merge"
logged "check-only, records hold" no "^pr checks"
logged "check-only, records hold" no "^api graphql"

start_case no-code-review
echo yes >"$state/queue"
run 1 "check-only, no code review" --check-only 1
has "check-only, no code review" "REFUSE: the PR has no '## Code review' comment"
logged "check-only, no code review" no "^pr merge"

start_case
echo no >"$state/queue"
run 0 "dry run, no queue" --dry-run 1
has "dry run, no queue" "Merge command: gh pr merge 1 --squash --match-head-commit $head --delete-branch=false (no merge queue)"
logged "dry run, no queue" no "^pr merge"

start_case
echo yes >"$state/queue"
run 0 "dry run, queue" --dry-run 1
has "dry run, queue" "Merge command: gh pr merge 1 --match-head-commit $head --delete-branch=false (merge queue)"
logged "dry run, queue" no "^pr merge"
logged "dry run, queue" no "isInMergeQueue"

start_case
echo yes >"$state/queue"
echo false >"$state/auto_merge"
run 1 "queue, auto-merge off" 1
has "queue, auto-merge off" "REFUSE: auto-merge is off for o/real" "merge.sh: refusing to merge PR #1"
logged "queue, auto-merge off" no "^pr merge"

start_case
echo yes >"$state/queue"
echo false >"$state/auto_merge"
run 1 "dry run, queue, auto-merge off" --dry-run 1
has "dry run, queue, auto-merge off" "REFUSE: auto-merge is off for o/real" "merge.sh: refusing to merge PR #1"
logged "dry run, queue, auto-merge off" no "^pr merge"

start_case
echo yes >"$state/queue"
echo missing >"$state/auto_merge"
run 1 "queue, no auto-merge field" 1
has "queue, no auto-merge field" "REFUSE: cannot tell whether auto-merge is allowed" "merge.sh: refusing to merge PR #1"
logged "queue, no auto-merge field" no "^pr merge"

start_case
echo no >"$state/queue"
echo false >"$state/auto_merge"
merged_as same
run 0 "no queue, auto-merge off" 1
[ "$(tail -n 1 <<<"$output")" = "merge.sh: merged PR #1 as $merge_commit" ] || {
  echo "FAIL merge queue (no queue, auto-merge off): the output does not end with the merged line: $output"
  failures=$((failures + 1))
}
logged "no queue, auto-merge off" yes "^pr merge 1 --squash --match-head-commit $head --delete-branch=false$"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_queue: ok ($case_no cases)"
