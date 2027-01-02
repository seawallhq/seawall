#!/usr/bin/env bash
# Tests the records of the range legs. First scripts/range-record.sh, in a temporary repository with a stand-in cargo and
# dpkg-query: the record of each result, what goes into the digest, and that a record that cannot be made is a warning
# and no failure. The rules for the files have their tests in crates/xtask/src/range_digest.rs. Then
# scripts/range_records.py with a stand-in gh: what is a proof and what is none, and that each failed leg shows. Last,
# that nothing leaves out a leg because of a record: the steps of integration.yml come after the cases and change no
# result, no script of the range and no action of the legs names a record, and a plan has every leg although GitHub
# offers a proof for each.
# shellcheck disable=SC2016 # The variables in single quotes are those of jq, of a workflow and of the stand-ins.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# shellcheck source=/dev/null
. "$root/scripts/lib/git-env.sh"
# A pre-push hook sets GIT_DIR and other variables that point at this repository.
clear_git_repo_env || exit 1
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/range-record-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
failures=0
fail() {
  echo "FAIL range record: $1"
  failures=$((failures + 1))
}
# same <name> <got> <want>
same() {
  [ "$2" = "$3" ] || fail "$1: got
$2
want
$3"
}

# --- The record of a leg ---------------------------------------------------------------------------------------------

repo="$tmp/repo"
git init -q -b main "$repo" || exit 1
mkdir -p "$repo/scripts/lib" "$repo/range/domain/images/builder" "$repo/crates/fetch/src" "$repo/docs" "$repo/specs" "$repo/target/helper" "$repo/helper" "$tmp/bin"
cp "$root/scripts/range-record.sh" "$root/scripts/check-integration.sh" "$repo/scripts/"
cp "$root/scripts/lib/crates.sh" "$repo/scripts/lib/"
context=range/domain/images/builder/Dockerfile.dockerignore
cp "$root/$context" "$repo/$context"
for file in new-file scripts/new.sh scripts/new.md range/up.sh range/domain/up.sh docs/install.md docs/other.md specs/Record.tla \
  crates/fetch/Cargo.toml crates/fetch/src/main.rs; do
  echo x >"$repo/$file"
done
printf '/target\n/helper/SHA256SUMS\n' >"$repo/.gitignore"
git -C "$repo" add -A && git -C "$repo" commit -qm base || exit 1
# The digest of the stand-in is that of all that the program gets. STUB is what it does: fails, empty or cut.
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ -z "${GH_TOKEN:-}" ] || : >"$SEEN/token"
if [ "$1" = metadata ]; then
  [ "${STUB:-}" != metadata ] || exit 1
  echo '{"workspace_root":"/r","packages":[]}'
  exit 0
fi
echo "$*" >>"$SEEN/calls"
case "$*" in
  *"-- helper-build") mkdir -p target/helper && : >target/helper/seawall-helper-aarch64 && : >helper/SHA256SUMS ;;
  "run --locked -q -p xtask -- range-digest "*)
    case "${STUB:-}" in fails) exit 1 ;; empty) exit 0 ;; cut) echo "digest 12"; exit 0 ;; esac
    shift 7
    cp "$4" "$SEEN/tree" || exit 1
    text="part $1; cases $2; $(cat "$3" "$4" "$5")"
    printf 'part %s\ndigest %s\n' "$1" "$(sha256sum <<<"$text" | cut -d ' ' -f 1)"
    ;;
  *) exit 1 ;;
esac
EOF
cat >"$tmp/bin/dpkg-query" <<'EOF'
#!/usr/bin/env bash
[ "${STUB:-}" != packages ] || exit 1
printf 'qemu-system-x86\t%s\n' "${QEMU:-1}"
EOF
chmod +x "$tmp/bin/cargo" "$tmp/bin/dpkg-query"

# record [<variable>=<value>...]: runs the script for a leg that passed. A failure of the script itself is a failure here.
record() {
  rm -rf "$tmp/out" "$tmp/seen" "$tmp/output" "$tmp/summary" && mkdir "$tmp/seen" || exit 1
  : >"$tmp/output"
  (cd "$tmp" && env PATH="$tmp/bin:$PATH" SEEN="$tmp/seen" GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary" \
    GITHUB_RUN_ID=7 GITHUB_RUN_ATTEMPT=2 GITHUB_EVENT_NAME=pull_request ImageOS=ubuntu26 ImageVersion=1 LEG=newest-reload \
    PART=machines DISTRIBUTIONS=debian-13,ubuntu-24.04 CASES=firewall-reads FULL=false RAN=success RESULT=success GH_TOKEN=x "$@" \
    bash "$repo/scripts/range-record.sh" "$tmp/out") >"$tmp/log" 2>&1 || fail "the script failed: $* $(cat "$tmp/log")"
}
digest_of() { jq -r .digest "$tmp/out/record.json" 2>&1; }

: >"$repo/helper/SHA256SUMS" && : >"$repo/target/helper/seawall-helper-aarch64"
record
first="$(digest_of)"
[[ $first =~ ^[0-9a-f]{64}$ ]] || fail "no digest: $first $(cat "$tmp/log")"
same "the record" "$(jq -c 'del(.cpu, .inputs)' "$tmp/out/record.json")" "$(jq -nc --arg digest "$first" \
  --arg commit "$(git -C "$repo" rev-parse HEAD)" --arg tree "$(git -C "$repo" rev-parse 'HEAD^{tree}')" \
  '{form: 1, leg: "newest-reload", part: "machines", cases: "firewall-reads", digest: $digest, result: "success",
    event: "pull_request", commit: $commit, tree: $tree, run: "7", attempt: "2"}')"
same "the name of the artifact" "$(cat "$tmp/output")" "name=range-record-newest-reload-2-$first"
same "the lines of the summary" "$(grep -c "newest-reload.*success.*$first" "$tmp/summary")" 1
same "the calls" "$(cut -d ' ' -f 1-6 "$tmp/seen/calls")" "run --locked -q -p xtask --"
record
same "the digest of the same leg" "$(digest_of)" "$first"
record RESULT=failure
same "the result of a leg that failed" "$(jq -r .result "$tmp/out/record.json") $(digest_of)" "failure $first"
# Each fact is a part of the digest.
for change in ImageOS=ubuntu28 ImageVersion=2 QEMU=2 DISTRIBUTIONS=debian-12,ubuntu-22.04 FULL=true \
  CASES=firewall-reload-busy PART=aarch64; do
  record "$change"
  other="$(digest_of)"
  [[ $other =~ ^[0-9a-f]{64}$ && $other != "$first" ]] || fail "$change leaves the digest: $other"
done
# A leg with machines that failed before its build has no helper.
rm "$repo/helper/SHA256SUMS"
record RESULT=failure
same "the digest of a leg that failed early" "$(digest_of)" "$first"
grep -q -- '-- helper-build$' "$tmp/seen/calls" || fail "the helper is not built"
# The files of each part. The leg domain leaves out what the rule of check-integration.sh spares, but no new
# script, no manifest and no file that the build of its containers takes in.
files() { cut -f 2 "$tmp/seen/tree" | tr '\n' ' '; }
same "the files of a leg with machines" "$(files)" "$(git -C "$repo" ls-tree -r --name-only HEAD | tr '\n' ' ')"
record PART=domain CASES="" DISTRIBUTIONS=""
same "the files of the leg domain" "$(files)" \
  ".gitignore crates/fetch/Cargo.toml docs/install.md new-file $context range/domain/up.sh scripts/check-integration.sh scripts/lib/crates.sh scripts/new.sh scripts/range-record.sh "

# What cannot be recorded is a warning. The script ends well and names no artifact.
for change in RAN=skipped RESULT= RESULT=skipped RESULT=cancelled LEG= "LEG=a b" ImageOS= ImageVersion= GITHUB_RUN_ID= GITHUB_RUN_ATTEMPT=x STUB=fails \
  STUB=empty STUB=cut STUB=packages STUB=metadata; do
  record "$change"
  grep -q '^::warning::no record of the leg ' "$tmp/log" || fail "$change gives no warning: $(cat "$tmp/log")"
  same "the output with $change" "$(cat "$tmp/output")" ""
done
sed 's/^spares_domain() {$/spares() {/' "$root/scripts/check-integration.sh" >"$repo/scripts/check-integration.sh"
record PART=domain
grep -q '^::warning::.*the rule of the domain range is not found' "$tmp/log" || fail "a lost rule of domain gives no warning"
git -C "$repo" checkout -q -- . && rm "$repo/$context" || exit 1
record PART=domain
grep -q '^::warning::.*the build context of the domain range is not found' "$tmp/log" || fail "a lost build context gives no warning"
[ ! -e "$tmp/seen/token" ] || fail "xtask of the commit gets a token"

# --- The report ------------------------------------------------------------------------------------------------------

# The repository of the report, whose main has one commit. An entry of the queue that never merged has another one.
git -C "$repo" checkout -q -- . && git -C "$repo" update-ref refs/remotes/origin/main HEAD || exit 1
on_main="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q --detach && git -C "$repo" commit -q --allow-empty -m dropped || exit 1
dropped="$(git -C "$repo" rev-parse HEAD)"
queue=gh-readonly-queue/main/pr-1-$on_main
# RUNS has a line for each run: the number, the event, the branch, the commit, the repository of the head and the status.
# JOBS has a line for each job: the run, the attempt, the name, the result, the hour of its start and its minutes, and
# RECORDS one for each record: the run, the leg, the attempt and the digit that the digest is made of.
mkdir "$tmp/gh-bin" || exit 1
cat >"$tmp/gh-bin/gh" <<'EOF'
#!/usr/bin/env bash
[ "$1 $2 $3" = "api --paginate --slurp" ] || { echo "stand-in gh: unexpected call: $*" >&2; exit 1; }
path=${4#repos/\{owner\}/\{repo\}/actions/}
[ "${BROKEN:-}" != "${path%%/*}" ] || { echo "HTTP 500" >&2; exit 1; }
more=0
[ "${SHORT:-}" != "${path%%/*}" ] || more=1
id=${path#runs/}
id=${id%%/*}
case "$path" in
  "workflows/integration.yml/runs?created=$TODAY..$TODAY&per_page=100")
    jq -nR --argjson more "$more" '[inputs | select(. != "") | split(" ") | {id: (.[0] | tonumber), event: .[1], head_branch: .[2], head_sha: .[3],
        head_repository: {full_name: .[4]}, status: .[5], path: ".github/workflows/integration.yml",
        repository: {full_name: "o/real"}}]
      | [{total_count: (length + $more), workflow_runs: .}]' <<<"$RUNS"
    ;;
  workflows/*) echo '[{"total_count":0,"workflow_runs":[]}]' ;;
  runs/*/jobs*)
    jq -nR --arg run "$id" --argjson more "$more" 'def time($m): 1798700000 + ($m * 60 | floor) | todate;
      [inputs | select(. != "") | split("|") | select(.[0] == $run) | (.[4] | tonumber * 60) as $start
        | {run_attempt: (.[1] | tonumber), name: .[2], conclusion: .[3], created_at: time($start - 1),
           started_at: time($start), completed_at: time($start + (.[5] | tonumber))}]
      | [{total_count: (length + $more), jobs: .}]' <<<"$JOBS"
    ;;
  runs/*/artifacts*)
    jq -nR --arg run "$id" --argjson more "$more" '[inputs | select(. != "") | split(" ") | select(.[0] == $run)
        | {name: "range-record-\(.[1])-\(.[2])-\(.[3] * 64)"}] + [{name: "fixes-record"}]
      | [{total_count: (length + $more), artifacts: .}]' <<<"$RECORDS"
    ;;
  *) echo "stand-in gh: unexpected call: $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/gh-bin/gh"
# ask: runs the report on RUNS, JOBS and RECORDS. The day can change between the two clocks, so both days count.
ask() {
  (cd "$repo" && env PATH="$tmp/gh-bin:$PATH" TODAY="$(date -u +%Y-%m-%d)" RUNS="$RUNS" JOBS="$JOBS" RECORDS="$RECORDS" "$@" \
    python3 "$root/scripts/range_records.py" --days 1) >"$tmp/report" 2>&1
}
section() { sed -n "/^$1/,/^[^ ]/p" "$tmp/report" | sed '1!{/^[^ ]/d;}'; }

# Run 1 is the proof for the digest of a. Run 2 has a real failure and a flaky one, and its rerun passes.
proof_run="1 merge_group $queue $on_main o/real completed"
proof_job='1|1|range (a)|success|1|10'
RUNS="$proof_run
2 pull_request task $dropped o/real completed
3 pull_request task $dropped o/real in_progress"
JOBS="$proof_job
1|1|integration|success|2|1
2|1|range (a)|failure|3|20
2|1|range (b)|success|3|30
2|2|range (a)|success|4|10
2|2|range (b)|success|3|30
2|2|range (c)|failure|4|5"
RECORDS="1 a 1 a
2 a 1 a
2 a 2 a
2 b 1 b"
ask || fail "the report failed: $(cat "$tmp/report")"
same "the failed leg with a proof" "$(section "WOULD HAVE BEEN SKIPPED, BUT FAILED" | sed -n '1p;3,5p' | sed 's/, [0-9.]* hours older//')" \
  "WOULD HAVE BEEN SKIPPED, BUT FAILED: 1
    proof: merge_group run 1 on $on_main
    the same digest on main: 1 passed, 0 failed
    record: gh run download 2 -n range-record-a-1-$(printf 'a%.0s' {1..64}) -D \"\$(mktemp -d)\""
grep -q ' pull_request run 2 attempt 1 a: failure after 20 min, unverified$' <<<"$(section "WOULD HAVE BEEN SKIPPED, BUT FAILED")" ||
  fail "the failed leg is not named: $(cat "$tmp/report")"
grep -q ' run 2 attempt 2 c: failure after 5 min, unverified, no record$' <<<"$(section "FAILED, AND NOT JUDGED")" ||
  fail "a failed leg without a record is not named: $(cat "$tmp/report")"
# The leg b runs until minute 30 in the first attempt, so nobody waits less there. In the second one, c ends at minute 5.
same "the savings" "$(sed -n 's/^  pull_request: //p' "$tmp/report")" \
  "2 of 4 legs, 30 of 65 runner minutes, 5 minutes of wall time in 2 runs, no leg at all in 0"
grep -q '^  runs, not ended yet: 1$' "$tmp/report" || fail "a run that has not ended is not counted: $(cat "$tmp/report")"
same "the proof itself" "$(sed -n 's/^  merge_group: //p' "$tmp/report")" \
  "0 of 1 legs, 0 of 10 runner minutes, 0 minutes of wall time in 1 runs, no leg at all in 0"

# judged <name> <want> [<proof run> [<proof job> [<records>]]]: whether run 2 has a proof for its failed leg a.
judged() {
  RUNS="${3:-$proof_run}
2 pull_request task $dropped o/real completed"
  JOBS="${4:-$proof_job}
2|1|range (a)|${end:-failure}|3|${long:-20}"
  RECORDS="${5:-1 a 1 a
2 a 1 a}"
  ask || fail "$1: $(cat "$tmp/report")"
  same "$1" "$(sed -n 's/^WOULD HAVE BEEN SKIPPED, BUT FAILED: //p; s/^FAILED, AND NOT JUDGED: //p' "$tmp/report" | tr '\n' ' ')" "$2 "
}
judged "a proof of the merge queue" "1 0"
judged "a proof of a daily run" "1 0" "1 schedule main $on_main o/real completed" '1|1|integration / range (a)|success|1|10'
judged "a pull request is no proof" "0 0" "1 pull_request task $on_main o/real completed"
judged "a branch with the name main is no proof on a pull request" "0 0" "1 pull_request main $on_main o/real completed"
judged "a fork is no proof" "0 0" "1 push main $on_main o/fork completed"
judged "another branch is no proof" "0 0" "1 workflow_dispatch task $on_main o/real completed"
judged "a branch that only looks like the queue is no proof" "0 0" "1 merge_group x/$queue $on_main o/real completed"
judged "a commit that is not on main is no proof" "0 0" "1 merge_group $queue $dropped o/real completed"
judged "a commit that the clone does not have" "0 0" "1 merge_group $queue ${on_main//?/0} o/real completed"
grep -q '^  runs, their legs are no proof: the commit is not in this clone: 1$' "$tmp/report" ||
  fail "the reason of a commit that the clone does not have: $(cat "$tmp/report")"
judged "a leg that failed on main is no proof" "0 0" "" '1|1|range (a)|cancelled|1|10'
judged "a pass that came later is no proof" "0 0" "" '1|1|range (a)|success|2.9|10'
judged "another digest" "0 0" "" "" "1 a 1 b
2 a 1 a"
grep -q '^Failed legs with a digest that had not passed on main before, in the days that were read: 1$' "$tmp/report" ||
  fail "a failed leg with a digest and no proof is not counted: $(cat "$tmp/report")"
judged "two digests of one leg" "0 1" "" "" "1 a 1 a
2 a 1 a
2 a 1 b"
judged "two digests of the proof" "0 0" "" "" "1 a 1 a
1 a 1 b
2 a 1 a"
end=timed_out judged "a leg that timed out" "1 0"
end=cancelled long=64 judged "a leg that was cancelled at its time limit" "0 1" "" "" "1 a 1 a"
end=cancelled judged "a leg that was cancelled early" "0 0" "" "" "1 a 1 a"
grep -q '^Legs that GitHub cancelled, which leave no record: 1$' "$tmp/report" || fail "a cancelled leg is not counted"
# An answer that is missing or cut is no report. Without origin/main, git cannot say what is a proof.
git -C "$repo" update-ref -d refs/remotes/origin/main || exit 1
if ask; then fail "a report without origin/main: $(cat "$tmp/report")"; fi
git -C "$repo" update-ref refs/remotes/origin/main "$on_main" || exit 1
for broken in BROKEN=workflows BROKEN=runs SHORT=workflows SHORT=runs; do
  if ask "$broken"; then fail "a report without an answer of GitHub, $broken: $(cat "$tmp/report")"; fi
done

# --- No leg is left out ----------------------------------------------------------------------------------------------

workflow="$(grep -vE '^ *#' "$root/.github/workflows/integration.yml")"
range="$(awk '$0 == "  range:" { on = 1; next } on && /^  [^ ]/ { exit } on' <<<"$workflow")"
same "the last steps of a leg" "$(grep -oE '^      - (name|uses): .*' <<<"$range" | tail -n 6)" \
  "      - name: Run scripts/check-integration.sh
      - name: End the download of the programs
      - name: Upload the fix range test record
      - name: Upload the signed-plans case record
      - name: Record what the leg used
      - name: Upload the record of the leg"
same "the condition of the legs" "$(grep -E '^    if:' <<<"$range")" "    if: needs.plan.outputs.run == 'yes'"
cases="$(awk '/^      - / { on = 0 } /^      - name: Run scripts\/check-integration.sh$/ { on = 1 } on' <<<"$range")"
[ -n "$cases" ] || fail "no step runs the cases"
! grep -qE '^        (if|continue-on-error):' <<<"$cases" || fail "the step of the cases has a condition"
steps="$(sed -n '/^      - name: Record what the leg used$/,$p' <<<"$range")"
# The record knows whether the cases started.
same "how the step of the cases ended" "$(grep -E '^        id:' <<<"$cases"; grep -E '^          RAN:' <<<"$steps")" \
  '        id: cases
          RAN: ${{ steps.cases.outcome }}'
same "the steps that cannot fail a leg" "$(grep -c '^        continue-on-error: true$' <<<"$steps")" 2
# A leg that failed leaves a record, and a cancelled one does not.
same "when the two steps run" "$(sed -n 's/^        if: //p' <<<"$steps")" "success() || failure()
(success() || failure()) && steps.record.outputs.name != ''"
# The two steps end inside the minutes that each leg has more than its cases need.
limits="$(sed -n 's/^        timeout-minutes: //p' <<<"$steps" | paste -sd+ -)"
[[ $limits =~ ^[0-9]+\+[0-9]+$ ]] || fail "a step of the record has no limit: $limits"
record_minutes=$((${limits:-0}))
same "the limit of a leg" "$(grep -E '^    timeout-minutes:' <<<"$range")" '    timeout-minutes: ${{ matrix.minutes }}'
same "the rights of a leg" "$(grep -E '^    permissions:' <<<"$range")" ""
same "the rights of the workflow" "$(sed -n '/^permissions:/,/^[^ ]*$/p' <<<"$workflow")" "permissions:
  contents: read"
! grep -qE 'token|secrets' <<<"$steps" || fail "the record gets a token"
# Nothing but the two steps names a record, and no job of the workflow reads an artifact.
same "the lines of the workflow with a record" "$(grep -cE 'range-record|range_records|steps\.record' <<<"$workflow")" \
  "$(grep -cE 'range-record|range_records|steps\.record' <<<"$steps")"
! grep -q 'download-artifact' <<<"$workflow" || fail "the workflow integration reads an artifact"
readers="$(grep -rlE 'range-record|range_records|range-digest' "$root/.github/workflows" "$root/.github/actions" "$root/range" "$root/crates/range-test" \
  "$root"/scripts/*.sh "$root/scripts/lib" "$root/scripts/verify_chain.py" | sed "s|^$root/||" | sort | tr '\n' ' ')"
same "the files that name a record" "$readers" ".github/workflows/integration.yml scripts/range-record.sh "

# The plan with a proof for every leg on offer. The digest is that of any commit, because the plan asks for none.
planned="$tmp/planned"
git clone -q "$repo" "$planned" 2>/dev/null && mkdir -p "$planned/scripts/lib" "$tmp/plan-bin" || exit 1
cp "$root/scripts/check-integration.sh" "$planned/scripts/" && cp "$root/scripts/lib/git-env.sh" "$planned/scripts/lib/" || exit 1
base="$(git -C "$planned" rev-parse HEAD)"
git -C "$planned" add -A && git -C "$planned" commit -qm change || exit 1
legs="$(sed -n "/^range_legs='/,/'$/p" "$root/scripts/check-integration.sh" | sed "s/^range_legs='//" | cut -d ' ' -f 1)"
every="$(for pair in newest older; do for leg in $legs; do echo "$pair-$leg"; done; done)
aarch64
domain"
cat >"$tmp/plan-bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$GH_LOG"
case "$2" in
  */rules/branches/main*) echo '[{"type":"merge_queue"}]' ;;
  */artifacts*)
    jq -n --arg legs "$LEGS" '[$legs | split("\n")[] | {id: 1, expired: false, workflow_run: {id: 1, head_branch: "main"},
      name: "range-record-\(.)-1-\("a" * 64)"}] | {total_count: length, artifacts: .}'
    ;;
  */jobs*)
    jq -n --arg legs "$LEGS" '[$legs | split("\n")[] | {name: "range (\(.))", status: "completed", conclusion: "success"}]
      | {total_count: length, jobs: .}'
    ;;
  */runs*) echo '{"total_count":1,"workflow_runs":[{"id":1,"event":"merge_group","head_branch":"main","status":"completed","conclusion":"success"}]}' ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/plan-bin/gh"
for event in pull_request merge_group schedule; do
  : >"$tmp/gh.log"
  out="$(cd "$planned" && env PATH="$tmp/plan-bin:$PATH" GH_LOG="$tmp/gh.log" LEGS="$every" GH_REPO=o/real GH_TOKEN=x \
    EVENT_NAME="$event" BASE_REF=main BASE_SHA="$base" HEAD_SHA="$(git -C "$planned" rev-parse HEAD)" BEFORE_SHA="" \
    QUEUE_REF="refs/heads/$queue" bash scripts/check-integration.sh --plan 2>"$tmp/plan.err")" || fail "the plan of $event: $(cat "$tmp/plan.err")"
  want="$every"
  [ "$event" != schedule ] || want=$'newest\nolder\naarch64\ndomain'
  same "whether a leg runs on $event" "$(sed -n 's/^run=//p' <<<"$out")" yes
  same "the legs of $event" "$(sed -n 's/^legs=//p' <<<"$out" | jq -r '.[].leg' | sort)" "$(sort <<<"$want")"
  same "the legs of $event with too few minutes" "$(sed -n 's/^legs=//p' <<<"$out" | jq -r --argjson record "$record_minutes" \
    '.[] | select(.minutes - $record < (if .leg | IN("newest", "older") then 90 else 60 end)) | .leg')" ""
  ! grep -q artifacts "$tmp/gh.log" || fail "the plan of $event asks for records"
done

[ "$failures" -eq 0 ] || exit 1
echo "test_range_record: ok"
