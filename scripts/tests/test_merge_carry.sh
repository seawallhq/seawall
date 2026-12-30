#!/usr/bin/env bash
# Tests the carry of scripts/merge.sh (AGENTS.md rule 8): a passing integration run on an old head counts for a
# head that scripts/rebase-clean.sh made from it by a clean rebase. The fixture repositories have a local bare
# origin, a stub scripts/check.sh and scripts/check-comment.sh and a stand-in gh (scripts/tests/lib/pr_records.sh
# answers the comments), so the test needs neither GitHub nor the network. Each rebase is a real run of this
# tree's scripts/rebase-clean.sh, so the round comments are the script's own output. Every
# case runs merge.sh with --dry-run, and every other merge rule holds unless the case says otherwise.
#
# check.sh runs this test when one of these changes: scripts/merge.sh scripts/rebase-clean.sh scripts/check-integration.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# A pre-push hook sets GIT_DIR and other variables that point at this repository. Clear them all, so the
# git commands below act on the fixtures.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
unset TASK_ROUND_DIR
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-carry-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home" TMPDIR="$tmp/t"
mkdir -p "$HOME" "$TMPDIR" "$tmp/bin" "$tmp/script"
cp "$root/scripts/rebase-clean.sh" "$tmp/script/rebase-clean.sh"
rebase_script="$tmp/script/rebase-clean.sh"
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

# The stand-in gh, for both scripts. GH_STATE holds the pull request head ("head"), the integration entries of gh pr checks ("checks", none when empty) and the runs of the integration workflow
# on each commit ("runs/<sha>": one line "<event> <status> <conclusion> <started> [<leg> <leg> <integration>]"
# for each run, or the word ERROR for a failing gh api call). The last three words are the conclusions of the jobs
# range (newest), range (older) and integration, with null for a job that runs and - for one that does not exist. A
# run without them has no range job.
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
repo=o/real
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
# run_id <sha> <line>: the id of the run on a line of runs/<sha>.
run_id() {
  echo "$(($(cksum <<<"$1" | cut -d ' ' -f 1) % 1000000 * 100 + $2))"
}
case "$1 $2" in
  "pr view")
    case "$5" in
      body) cat "$GH_RECORDS/body" ;;
      *)
        jq -n --arg head "$(cat "$GH_STATE/head")" --arg body "$(cat "$GH_RECORDS/body")" '{number: 1,
          state: "OPEN", baseRefName: "main", headRefName: "task/t-1", headRefOid: $head, body: $body,
          url: "https://github.com/o/real/pull/1"}'
        ;;
    esac
    ;;
  "pr checks")
    if [ ! -s "$GH_STATE/checks" ]; then
      echo "no checks reported on the 'task/t-1' branch" >&2
      exit 1
    fi
    cat "$GH_STATE/checks"
    ;;
  "api repos/$repo/actions/runs/"*"/jobs?filter=latest&per_page=100")
    id="${2%/jobs*}"
    id="${id##*/}"
    if [ -f "$GH_STATE/jobs_fail" ]; then
      echo "HTTP 502: Bad Gateway" >&2
      exit 1
    fi
    for file in "$GH_STATE/runs/"*; do
      n=0
      while read -r _ _ _ _ newest older last; do
        n=$((n + 1))
        [ "$(run_id "${file##*/}" "$n")" = "$id" ] || continue
        whole="$(cat "$GH_STATE/whole-${file##*/}" 2>/dev/null || echo "every case passed on aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")"
        jq -n --arg newest "$newest" --arg older "$older" --arg last "$last" --arg whole "$whole" '
          [["range (newest)", $newest], ["range (older)", $older], ["integration", $last]]
          | map(select(.[1] != "" and .[1] != "-") | {name: .[0],
              status: (if .[1] == "null" then "in_progress" else "completed" end),
              conclusion: (if .[1] == "null" then null else .[1] end)})
          | . + [{name: $whole, status: "completed", conclusion: "success"}]
          | {total_count: length, jobs: .}'
        exit 0
      done <"$file"
    done
    echo "HTTP 404: Not Found" >&2
    exit 1
    ;;
  "api repos/$repo/actions/runs/"*)
    # Every run id is a run of the integration workflow on the pull request head. No case has an entry of a
    # cancelled run: scripts/tests/test_merge_integration.sh covers them.
    echo ".github/workflows/integration.yml $(cat "$GH_STATE/head") none"
    ;;
  "api repos/$repo/actions/workflows/integration.yml/runs?head_sha="*)
    if [ "$3 $4" != "--hostname github.com" ]; then
      echo "stand-in gh: api without --hostname github.com: $*" >&2
      exit 1
    fi
    sha="${2#*head_sha=}"
    sha="${sha%%&*}"
    file="$GH_STATE/runs/$sha"
    if [ "$(cat "$file" 2>/dev/null)" = ERROR ]; then
      echo "HTTP 500: Server Error" >&2
      exit 1
    fi
    { [ -f "$file" ] && cat "$file"; } | jq -R --arg sha "$sha" --argjson first "$(run_id "$sha" 1)" 'split(" ")
      | {id: ($first + input_line_number - 1), path: ".github/workflows/integration.yml", head_sha: $sha, event: .[0], status: .[1],
         conclusion: (if .[2] == "null" then null else .[2] end), run_started_at: .[3]}' |
      jq -s '{total_count: length, workflow_runs: .}'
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
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"

failures=0
case_no=0
name=""
fail() {
  echo "FAIL fixture $case_no ($name): $1" >&2
  failures=$((failures + 1))
}

edit_file() {
  awk "$2" "$1" >"$1.new" && mv "$1.new" "$1"
}

task_commit() {
  edit_file "$work/a.txt" "$2"
  git -C "$work" commit -qam "$1"
}

head_sha() {
  git -C "$work" rev-parse HEAD
}

# push_head: pushes HEAD to task/t-1, with --force, and makes it the pull request head.
push_head() {
  git -C "$work" push -q -f origin HEAD:task/t-1
  head_sha >"$GH_STATE/head"
}

# records: the push, then the records that pass, with round 1 of the diff review on the head.
records() {
  push_head
  records_pass "$(head_sha)"
}

# last_round_id: the comment id of the last diff round comment.
last_round_id() {
  jq -r '[.[] | select(.body | startswith("## Diff review round "))] | last | .id' "$GH_RECORDS/comments.json"
}

# edit_round <awk program>: rewrites the body of the last diff round comment, starting from the comments that
# the last rebase left.
edit_round() {
  local id body
  cp "$GH_STATE/comments.base" "$GH_RECORDS/comments.json"
  id="$(last_round_id)"
  body="$(jq -r --argjson id "$id" '.[] | select(.id == $id) | .body' "$GH_RECORDS/comments.json" | awk "$1")"
  jq --argjson id "$id" --arg body "$body" 'map(if .id == $id then .body = $body else . end)' \
    "$GH_RECORDS/comments.json" >"$GH_RECORDS/comments.new" && mv "$GH_RECORDS/comments.new" "$GH_RECORDS/comments.json"
}

# snapshot <i> and restore <i>: the comments and the body after the i-th rebase.
snapshot() {
  cp "$GH_RECORDS/comments.json" "$GH_STATE/comments.$1"
  cp "$GH_RECORDS/body" "$GH_STATE/body.$1"
  cp "$GH_RECORDS/comments.json" "$GH_STATE/comments.base"
}
restore() {
  cp "$GH_STATE/comments.$1" "$GH_RECORDS/comments.json"
  cp "$GH_STATE/body.$1" "$GH_RECORDS/body"
}

# main_commit <subject> <command>...: a commit on main, made and pushed in a second clone.
main_commit() {
  local subject="$1" other="$dir/main-clone"
  shift
  [ -d "$other" ] || git clone -q "$origin" "$other"
  git -C "$other" pull -q origin main
  (cd "$other" && "$@")
  git -C "$other" add -A && git -C "$other" commit -qm "$subject"
  git -C "$other" push -q origin HEAD:main
}

set_run() {
  if [ -z "$2" ]; then
    rm -f "$GH_STATE/runs/$1"
  else
    printf '%s\n' "$2" >"$GH_STATE/runs/$1"
  fi
}

# new_fixture [onto]: a fresh bare origin and a clone whose main has two commits: a.txt (the lines 1 to 12),
# the stub scripts/check.sh, this tree's scripts/merge.sh and an integration workflow, then b.txt. Then the
# branch task/t-1 with one code commit (with "onto", first the commit of another task) and its records,
# pushed. heads[0] is that head, O0, and it has a passing run.
new_fixture() {
  case_no=$((case_no + 1))
  dir="$tmp/c$case_no"
  origin="$dir/origin.git"
  work="$dir/work"
  export GH_STATE="$dir/gh" GH_RECORDS="$dir/records"
  mkdir -p "$GH_STATE/runs"
  bare_origin "$origin"
  git -C "$origin" config uploadpack.allowAnySHA1InWant true
  git init -q -b main "$work"
  seq 1 12 >"$work/a.txt"
  mkdir -p "$work/scripts" "$work/.github/workflows"
  cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
  echo "name: integration" >"$work/.github/workflows/integration.yml"
  # shellcheck disable=SC2016 # the stub expands it when it runs
  printf '#!/usr/bin/env bash\necho "check.sh: PASS $(git rev-parse HEAD)"\n' >"$work/scripts/check.sh"
  chmod +x "$work/scripts/check.sh"
  printf '#!/usr/bin/env bash\necho "check-comment: OK"\n' >"$work/scripts/check-comment.sh"
  git -C "$work" add -A && git -C "$work" commit -qm "main"
  echo b >"$work/b.txt"
  git -C "$work" add -A && git -C "$work" commit -qm "main 2"
  git -C "$work" remote add origin "$origin"
  git -C "$work" push -q origin main
  git -C "$work" fetch -q origin
  git -C "$work" checkout -q --no-track -b task/t-1 main
  [ -z "${1:-}" ] || task_commit "feat: other task" '{ print } NR == 2 { print "A" }'
  task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
  records
  heads=("$(head_sha)")
  set_run "${heads[0]}" "pull_request completed success 2026-12-01T10:00:00Z"
  : >"$GH_STATE/checks"
}

# rebase: main moves, then a scripted clean rebase of the branch. Its pushed head goes on heads.
rebase() {
  local out
  main_commit "feat: main $case_no ${#heads[@]}" sh -c "echo ${#heads[@]} >>main.txt"
  out="$(cd "$work" && bash "$rebase_script" t-1 2>&1)"
  [ "$(tail -n 1 <<<"$out")" = "rebase-clean: PASS $(head_sha)" ] || fail "rebase-clean did not pass: $out"
  head_sha >"$GH_STATE/head"
  heads+=("$(head_sha)")
  snapshot "$((${#heads[@]} - 1))"
}

# rebased <i>: the rebased head of the i-th rebase, the "New head:" of its round comment.
rebased() {
  jq -r '[.[] | select(.body | startswith("## Diff review round ")) | select(.body | test("\\(rebase\\)"))]
    | .['"$(($1 - 1))"'].body' "$GH_RECORDS/comments.json" | sed -n 's/^\*   New head: //p'
}

# entry <state> <startedAt> [event]: one integration entry of gh pr checks, with a run link.
entry() {
  printf '{"name":"integration","state":"%s","bucket":"pending","startedAt":"%s","workflow":"integration","event":"%s","link":"https://github.com/o/real/actions/runs/1/job/5"}' \
    "$1" "$2" "${3-pull_request}"
}
set_checks() {
  printf '%s' "$1" >"$GH_STATE/checks"
}

# run_merge [dir]: merge.sh --dry-run 1 in the fixture's clone, or in another one.
run_merge() {
  out="$(cd "${1:-$work}" && bash scripts/merge.sh --dry-run 1 2>&1)"
  code=$?
}
expect_pass() {
  if [ "$code" -ne 0 ] || ! grep -q "dry run, all checks passed" <<<"$out"; then
    fail "exit $code, want a pass: $out"
  fi
}
# expect_refuse <state> <reason>: refused for the integration check with this state, with the line
# "integration: no carry: <reason>" and no carried line. Another refusal is allowed only with ALLOW_OTHER=1.
expect_refuse() {
  if [ "$code" -ne 1 ] || ! grep -qxF "REFUSE: the integration check is $1, not SUCCESS" <<<"$out"; then
    fail "exit $code, want the refusal 'the integration check is $1': $out"
  elif [ "${ALLOW_OTHER:-0}" != 1 ] && [ "$(grep -c '^REFUSE: ' <<<"$out")" -ne 1 ]; then
    fail "a refusal other than the integration check: $out"
  fi
  grep -qxF "integration: no carry: $2" <<<"$out" || fail "no line 'integration: no carry: $2': $out"
  if grep -q 'carried across' <<<"$out"; then
    fail "a carried line in a refusal: $out"
  fi
}
expect_line() {
  grep -qxF "$1" <<<"$out" || fail "no line '$1': $out"
}
not_started="0001-01-01T00:00:00Z"
late="2026-12-02T10:00:00Z"

# One clean rebase: heads[0] is O0 with a passing run, heads[1] the head after the rebase.
new_fixture
rebase
name="the head's own run passed"
set_checks "[$(entry SUCCESS "$late")]"
set_run "${heads[1]}" "pull_request completed success $late"
run_merge
rm "$GH_STATE/runs/${heads[1]}"
expect_pass
expect_line "integration: SUCCESS on ${heads[1]}"
grep -q 'carried across' <<<"$out" && fail "a carried line for a head with its own run"

name="clean rebase, no run on the head"
set_checks ""
run_merge
expect_pass
carried_one="integration: SUCCESS on ${heads[0]}, carried across clean rebase ${heads[0]}..$(rebased 1)"
expect_line "$carried_one"

name="clean rebase, the head's run queued"
set_checks "[$(entry QUEUED "$not_started")]"
run_merge
expect_pass
expect_line "$carried_one"

name="the head's run failed"
set_checks "[$(entry FAILURE "$late")]"
run_merge
expect_refuse FAILURE "the integration check on the head is FAILURE"

name="FAILURE and IN_PROGRESS on the head"
set_checks "[$(entry FAILURE "$late"),$(entry IN_PROGRESS "$late" push)]"
run_merge
expect_refuse "FAILURE and IN_PROGRESS" "the integration check on the head is FAILURE and IN_PROGRESS"

name="CANCELLED and IN_PROGRESS on the head"
set_checks "[$(entry CANCELLED "$late"),$(entry IN_PROGRESS "$late" push)]"
run_merge
expect_pass
expect_line "$carried_one"

name="a newer cancelled run hides a failed run on the head"
set_checks "[$(entry CANCELLED "$late")]"
set_run "${heads[1]}" "pull_request completed failure 2026-12-02T09:00:00Z
pull_request completed cancelled 2026-12-02T10:00:00Z"
run_merge
expect_refuse CANCELLED "the integration run on the head ${heads[1]} failed"

name="a cancelled run on the head, with no failed run"
set_run "${heads[1]}" "pull_request completed cancelled 2026-12-02T10:00:00Z"
run_merge
expect_pass
expect_line "$carried_one"
name="a failed run on the head hidden behind a pending entry with no run link"
set_checks '[{"name":"integration","state":"PENDING","bucket":"pending","startedAt":"0001-01-01T00:00:00Z","workflow":"integration","event":"pull_request","link":""}]'
set_run "${heads[1]}" "pull_request completed failure 2026-12-02T09:00:00Z"
run_merge
expect_refuse "PENDING (no run link)" "the integration run on the head ${heads[1]} failed"

name="the head's runs are unreadable"
set_checks "[$(entry CANCELLED "$late")]"
set_run "${heads[1]}" ERROR
run_merge
expect_refuse CANCELLED "the integration runs on the head ${heads[1]} are unreadable (gh api: HTTP 500: Server Error)"
set_run "${heads[1]}" ""

name="a failed leg of a run on the head that has not finished"
set_checks ""
for legs in "failure null -" "null failure -" "cancelled timed_out null" "success failure -"; do
  set_run "${heads[1]}" "pull_request in_progress null 2026-12-02T10:00:00Z $legs"
  run_merge
  expect_refuse MISSING "the integration run on the head ${heads[1]} failed"
done

name="a failed leg of a cancelled run on the head, with a newer run"
set_run "${heads[1]}" "pull_request completed cancelled 2026-12-02T09:00:00Z cancelled failure failure
pull_request in_progress null 2026-12-02T10:00:00Z null null -"
run_merge
expect_refuse MISSING "the integration run on the head ${heads[1]} failed"

name="the legs on the head run, or were cancelled with their run"
for run in "in_progress null 2026-12-02T10:00:00Z success null -" \
  "completed cancelled 2026-12-02T10:00:00Z success cancelled failure"; do
  set_run "${heads[1]}" "pull_request $run"
  run_merge
  expect_pass
  expect_line "$carried_one"
done

name="the jobs of the run on the head are unreadable"
: >"$GH_STATE/jobs_fail"
run_merge
expect_refuse MISSING "the integration runs on the head ${heads[1]} are unreadable (gh api: HTTP 502: Bad Gateway)"
rm -f "$GH_STATE/jobs_fail"
set_run "${heads[1]}" ""

set_checks ""
name="the old head's run failed"
set_run "${heads[0]}" "pull_request completed failure 2026-12-01T10:00:00Z"
run_merge
expect_refuse MISSING "the integration run on the old head ${heads[0]} failed"

name="a failed run of another event on the old head"
set_run "${heads[0]}" "pull_request completed success 2026-12-01T10:00:00Z
push completed timed_out 2026-12-01T09:00:00Z"
run_merge
expect_refuse MISSING "the integration run on the old head ${heads[0]} failed"

name="no run on the old head, which has no rebase round"
set_run "${heads[0]}" ""
run_merge
expect_refuse MISSING "no (rebase) round comment names ${heads[0]} as its new head"

name="gh api fails for the old head"
set_run "${heads[0]}" ERROR
run_merge
expect_refuse MISSING "the integration runs on the old head ${heads[0]} are unreadable (gh api: HTTP 500: Server Error)"

name="a fresh clone fetches the old head from origin"
set_run "${heads[0]}" "pull_request completed success 2026-12-01T10:00:00Z"
git clone -q --no-local "$origin" "$dir/fresh"
git -C "$dir/fresh" cat-file -e "${heads[0]}^{commit}" 2>/dev/null && fail "the fresh clone already has the old head"
run_merge "$dir/fresh"
expect_pass
expect_line "$carried_one"

name="the old base edited to an older commit of main"
edit_round "/^\\*   Old base: / { print \"*   Old base: $(git -C "$work" rev-parse "${heads[0]}~2")\"; next } { print }"
run_merge
expect_refuse MISSING "range-diff"

name="the old head edited to its parent, which drops a commit"
edit_round "/^\\*   Old head: / { print \"*   Old head: $(git -C "$work" rev-parse "${heads[0]}^")\"; next } { print }"
run_merge
expect_refuse MISSING "range-diff"

name="the old head edited to a commit with a different added line"
git -C "$work" checkout -q -b alt "${heads[0]}~1"
edit_file "$work/a.txt" '{ print } NR == 9 { print "X" }'
git -C "$work" commit -qam "feat: task change"
alt="$(head_sha)"
git -C "$work" checkout -q task/t-1
set_run "$alt" "pull_request completed success 2026-12-01T10:00:00Z"
edit_round "/^\\*   Old head: / { print \"*   Old head: $alt\"; next } { print }"
run_merge
expect_refuse MISSING "range-diff"

name="an old head that neither the clone nor origin has"
edit_round '/^\*   Old head: / { print "*   Old head: 0123456789abcdef0123456789abcdef01234567"; next } { print }'
run_merge
expect_refuse MISSING "old head 0123456789abcdef0123456789abcdef01234567 not available"

name="a round without the lines of scripts/rebase-clean.sh"
edit_round '!/^scripts\/rebase-clean.sh checked the clean claim/'
run_merge
expect_refuse MISSING "the (rebase) round comment $(last_round_id) is not a round of scripts/rebase-clean.sh"

name="a code commit after the round"
cp "$GH_STATE/comments.base" "$GH_RECORDS/comments.json"
task_commit "feat: more" '{ print } NR == 11 { print "C" }'
push_head
run_merge
ALLOW_OTHER=1 expect_refuse MISSING "the (rebase) round comment $(last_round_id) names the new head ${heads[1]}, not $(head_sha)"
expect_line "REFUSE: the last reviewed head ${heads[1]} of the PR body is not the PR head $(head_sha) (AGENTS.md rule 5)"

# A gate file that main changed between the old head and the head.
new_fixture
name="main changed a gate file"
main_commit "test: gate file" sh -c 'mkdir -p scripts/lib && echo "# changed" >>scripts/lib/git-env.sh'
rebase
run_merge
expect_refuse MISSING "gate files"

# Chains of two clean rebases, with the run on the first old head only.
new_fixture
rebase
rebase
name="a chain of two clean rebases"
run_merge
expect_pass
first_line="integration: SUCCESS on ${heads[0]}, carried across clean rebase ${heads[1]}..$(rebased 2)"
expect_line "$first_line"
expect_line "integration: SUCCESS on ${heads[0]}, carried across clean rebase ${heads[0]}..$(rebased 1)"
[ "$(grep -c 'carried across' <<<"$out")" = 2 ] || fail "not two carried lines: $out"
[ "$(grep 'carried across' <<<"$out" | head -n 1)" = "$first_line" ] ||
  fail "the carried lines are not in order from the head back: $out"

name="the intermediate head's run was cancelled"
set_run "${heads[1]}" "pull_request completed cancelled 2026-12-01T11:00:00Z"
run_merge
expect_pass

name="the intermediate head's run is in progress"
set_run "${heads[1]}" "pull_request in_progress null 2026-12-01T11:00:00Z"
run_merge
expect_pass

name="a leg of the intermediate head's run failed"
set_run "${heads[1]}" "pull_request in_progress null 2026-12-01T11:00:00Z cancelled failure -"
run_merge
expect_refuse MISSING "the integration run on the old head ${heads[1]} failed"

name="the intermediate head's run was cancelled with its legs"
set_run "${heads[1]}" "pull_request completed cancelled 2026-12-01T11:00:00Z cancelled success failure"
run_merge
expect_pass

name="the intermediate head's run failed"
set_run "${heads[1]}" "pull_request completed failure 2026-12-01T11:00:00Z"
run_merge
expect_refuse MISSING "the integration run on the old head ${heads[1]} failed"

# A round of scripts/rebase-clean.sh --onto, whose old base is another task's commit.
new_fixture onto
name="a round of rebase-clean.sh --onto"
main_commit "feat: other task (#1)" edit_file a.txt '{ print } NR == 2 { print "A" }'
out="$(cd "$work" && bash "$rebase_script" t-1 --onto "$(git -C "$work" rev-parse HEAD~1)" 2>&1)"
[ "$(tail -n 1 <<<"$out")" = "rebase-clean: PASS $(head_sha)" ] || fail "rebase-clean --onto did not pass: $out"
head_sha >"$GH_STATE/head"
run_merge
expect_refuse MISSING "old base not on main"

# A hand-edited round whose old base is off main and whose old head is that base plus the task's patches.
new_fixture
rebase
name="an old base off main, with a passing run on the old head"
git -C "$work" checkout -q -b side "${heads[0]}~1"
echo "side" >"$work/side.txt"
git -C "$work" add side.txt && git -C "$work" commit -qm "test: off main"
side_base="$(head_sha)"
git -C "$work" cherry-pick "${heads[0]}~1..${heads[0]}" >/dev/null 2>&1 || fail "cherry-pick"
side_head="$(head_sha)"
git -C "$work" checkout -q task/t-1
set_run "$side_head" "pull_request completed success 2026-12-01T10:00:00Z"
edit_round "/^\\*   Old base: / { print \"*   Old base: $side_base\"; next } /^\\*   Old head: / { print \"*   Old head: $side_head\"; next } { print }"
run_merge
expect_refuse MISSING "old base not on main"

# Both heads get a merge commit that adds a file of its own. git range-diff leaves merge commits out.
name="a changed merge commit"
# with_merge <head> <base>: a merge commit of both on top of the head, with one more file.
with_merge() {
  git -C "$work" checkout -q --detach "$1"
  echo "$1" >"$work/merge.txt"
  git -C "$work" add merge.txt
  git -C "$work" commit-tree "$(git -C "$work" write-tree)" -p "$1" -p "$2" -m "merge"
  git -C "$work" reset -q --hard
}
old_merge="$(with_merge "${heads[0]}" "${heads[0]}~1")"
new_merge="$(with_merge "${heads[1]}" "${heads[1]}~1")"
git -C "$work" checkout -q -B task/t-1 "$new_merge"
push_head
set_run "$old_merge" "pull_request completed success 2026-12-01T10:00:00Z"
edit_round "/^\\*   Old head: / { print \"*   Old head: $old_merge\"; next } /^\\*   New head: / { print \"*   New head: $new_merge\"; next } /^Reviewed head: / { print \"Reviewed head: $new_merge\"; next } { print }"
run_merge
ALLOW_OTHER=1 expect_refuse MISSING "merge commit"

# A chain of 11 clean rebases, built once, with the run on the first old head only.
new_fixture
for _ in 1 2 3 4 5 6 7 8 9 10 11; do
  rebase
done
name="a chain of 10 clean rebases"
git -C "$work" push -q -f origin "${heads[10]}:refs/heads/task/t-1"
echo "${heads[10]}" >"$GH_STATE/head"
restore 10
run_merge
expect_pass
[ "$(grep -c 'carried across' <<<"$out")" = 10 ] || fail "not ten carried lines: $out"
expect_line "integration: SUCCESS on ${heads[0]}, carried across clean rebase ${heads[0]}..$(rebased 1)"
# Without a merge queue, the run that the carry ends at counts only with every range case (merge.sh, whole_run).
name="a carried run that left out cases"
echo passed >"$GH_STATE/whole-${heads[0]}"
run_merge
if [ "$code" -ne 1 ] || ! grep -q "main has no merge queue, and the integration run [0-9]* on ${heads[0]} does not count" <<<"$out"; then
  fail "exit $code, want the refusal of a selected run: $out"
fi
rm "$GH_STATE/whole-${heads[0]}"
name="a chain of 11 clean rebases"
git -C "$work" push -q -f origin "${heads[11]}:refs/heads/task/t-1"
echo "${heads[11]}" >"$GH_STATE/head"
restore 11
run_merge
expect_refuse MISSING "more than 10 clean rebases"

# The patterns of the clean claim are the same text in the three scripts.
name="the same range-diff patterns"
for pattern in PAIR_RE CHANGED_RE; do
  line="$(grep "^$pattern=" "$root/scripts/rebase-clean.sh")"
  for copy in merge.sh check-integration.sh; do
    { [ -n "$line" ] && grep -qxF "$line" "$root/scripts/$copy"; } || fail "$pattern differs between rebase-clean.sh and $copy"
  done
done

if [ "$failures" -gt 0 ]; then
  echo "test_merge_carry: $failures failure(s)" >&2
  exit 1
fi
echo "test_merge_carry: PASS ($case_no fixtures)"