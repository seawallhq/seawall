#!/usr/bin/env bash
# Tests the records mode private of scripts/merge.sh (AGENTS.md rules 3 and 8), TASK_RECORDS=private: the records
# are files of the record store of the round folder. The task skill, whose records.mjs checks the store, is not
# part of this repository. So a stand-in node answers for it, and scripts/tests/lib/pr_records.sh makes the store.
# A stand-in gh answers for the pull request, and the fixture repositories have a local bare origin, so the test
# needs neither GitHub nor the network. A case that must pass runs with --dry-run. A case that must refuse runs
# without it, and gh pr merge must not be called.
# check.sh runs this test when one of these changes: scripts/merge.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# A pre-push hook sets GIT_DIR and other variables that point at this repository. Clear them all, so the
# git commands below act on the fixtures.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-private-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh" GH_RECORDS="$tmp/gh" RECORDS_RD="$tmp/round"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"
skill="$tmp/skill"
mkdir -p "$GH_RECORDS" "$RECORDS_RD" "$skill/scripts" "$tmp/bin"

cat >"$tmp/bin/node" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_node "$@"
EOF
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# The pull request is open and ready, on task/t-1. main has no merge queue. The head has no integration run, and
# the commit OLD_SHA has a passing one.
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
echo "$*" >>"$GH_RECORDS/gh_calls"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", isDraft: false,
      baseRefName: "main", headRefName: "task/t-1", headRefOid: $head, body: $body,
      url: "https://github.com/o/real/pull/1"}'
    ;;
  "pr checks")
    echo "no checks reported on the 'task/t-1' branch" >&2
    exit 1
    ;;
  "api repos/o/real/actions/workflows/integration.yml/runs?head_sha="*)
    sha="${2#*head_sha=}"
    sha="${sha%%&*}"
    jq -n --arg sha "$sha" --arg old "${OLD_SHA:-}" '(if $sha == $old then [{id: 1, event: "pull_request",
      path: ".github/workflows/integration.yml", head_sha: $sha, status: "completed", conclusion: "success",
      run_started_at: "2026-12-01T10:00:00Z"}] else [] end) | {total_count: length, workflow_runs: .}'
    ;;
  "api repos/o/real/actions/runs/1/jobs?"*)
    echo '{"total_count":1,"jobs":[{"name":"every case passed on aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"completed","conclusion":"success"}]}'
    ;;
  "api graphql") echo '{"data":{"repository":{"mergeQueue":null}}}' ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$tmp/bin/node" "$tmp/bin/gh"

# new_repo <name>: a bare origin and a clone in $work whose main has this tree's scripts/merge.sh.
new_repo() {
  local origin="$tmp/$1.git"
  work="$tmp/$1"
  bare_origin "$origin" && git init -q -b main "$work" || exit 1
  mkdir -p "$work/scripts/lib" "$work/.github/workflows"
  cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
  echo "clear_git_repo_env() { :; }" >"$work/scripts/lib/git-env.sh"
  seq 1 12 >"$work/a.txt"
  git -C "$work" remote add origin "$origin"
}
# commit <subject>: commits the whole tree and prints the new head.
commit() {
  git -C "$work" add -A && git -C "$work" commit -qm "$1" && git -C "$work" rev-parse HEAD
}

name=""
failures=0
fail() {
  echo "FAIL merge private ($name): $1" >&2
  failures=$((failures + 1))
}

# run_merge [merge.sh arguments]: runs merge.sh on pull request 1 with the variables of a private task. MODE,
# ROUND_DIR and SKILL_DIR replace TASK_RECORDS, TASK_ROUND_DIR and TASK_SKILL_DIR, and USE_PATH the PATH.
run_merge() {
  : >"$GH_RECORDS/gh_calls"
  out="$(cd "$work" && PATH="${USE_PATH:-$tmp/bin:$PATH}" HEAD_SHA="$head" OLD_SHA="${old:-}" \
    TASK_RECORDS="${MODE-private}" TASK_ROUND_DIR="${ROUND_DIR-$RECORDS_RD}" TASK_SKILL_DIR="${SKILL_DIR-$skill}" \
    "$BASH" scripts/merge.sh "$@" 1 2>&1)"
  code=$?
}
# passes <name>: merge.sh --dry-run accepts the pull request.
passes() {
  name="$1"
  run_merge --dry-run
  if [ "$code" -ne 0 ] || ! grep -q "dry run, all checks passed" <<<"$out"; then
    fail "exit $code, want a pass: $out"
  fi
}
# refuses <name> <text>...: merge.sh refuses, a refusal holds each text, and nothing is merged.
refuses() {
  local part refused
  name="$1"
  shift
  run_merge
  [ "$code" -eq 1 ] || fail "exit $code, want 1: $out"
  refused="$(grep '^REFUSE: ' <<<"$out")"
  for part in "$@"; do
    grep -qF -- "$part" <<<"$refused" || fail "no refusal holds '$part': $out"
  done
  if grep -q '^pr merge' "$GH_RECORDS/gh_calls"; then fail "gh pr merge was called"; fi
}
# answer <command> <exit status> [output]: the answer of the stand-in node to a subcommand.
answer() {
  printf '%s\n' "$2" "${@:3}" >"$GH_RECORDS/node_$1"
}

new_repo work
commit "main" >/dev/null || exit 1
git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q -b task/t-1
echo first >"$work/b.txt"
parent="$(commit "first change")"
echo second >"$work/b.txt"
head="$(commit "second change")"
git -C "$work" push -q origin task/t-1 || exit 1
store="$RECORDS_RD/records"
lgtm="Final verdict: LGTM"
risks="Final verdict: known risks"

# Whole records pass.
store_pass "$head"
passes "whole records"
[ "$(cat "$GH_RECORDS/node_calls")" = "check $RECORDS_RD --head $head --check-name check.sh" ] ||
  fail "the call of records.mjs: $(cat "$GH_RECORDS/node_calls")"
store_block "$head" required "$lgtm"
store_add spec-round-1.comment.md "$(spec_round 1)"
passes "a required spec review that passed"
store_pass "$head"
store_block "$head" required "$risks"
store_add spec-round-1.comment.md "$(spec_round 1 "[P1] A finding." "$risks" "$(printf '\n### Known risks\n\n*   [P1] A finding.\n')")"
passes "a spec review with known risks"

# The script of the task skill does not answer OK for the head.
store_pass "$head"
missing="check-records: REFUSE the record 001-d1.md is missing"
cut="check-records: REFUSE the record 001-d1.md is cut off: its sha256 is not the one of the index"
other="check-records: REFUSE the last reviewed head $parent is not the head $head: a commit after the last diff round needs a new round (process rule 4)"
none="check-records: REFUSE no records: $store does not exist"
for line in "$missing" "$cut" "$other" "$none"; do
  answer check 1 "$line"
  refuses "records.mjs refuses" "the private records do not hold: $line"
done
answer check 2 "check-records: ERROR something broke"
refuses "records.mjs has an error" "the private records do not hold: check-records: ERROR something broke"
answer check 0
refuses "records.mjs prints nothing" "the private records do not hold: records.mjs printed nothing"
answer check 1 "check-records: OK $head"
refuses "an OK line with exit 1" "the private records do not hold: check-records: OK $head (exit 1)"
answer check 0 "check-records: OK $parent"
refuses "an OK line for another head" "the private records do not hold: check-records: OK $parent"

# The store changed after the check, so the stand-in still says OK.
record="$store/001-diff-round-1.comment.md"
store_pass "$head"
rm "$record"
refuses "a missing record" "the private record 001-diff-round-1.comment.md is missing or unreadable"
store_pass "$head"
head -c 60 "$record" >"$record.new" && mv "$record.new" "$record"
refuses "a cut-off record" "the private record 001-diff-round-1.comment.md does not have the sha256 of the index"
store_pass "$head"
sed 's/^None\.$/Nine./' "$record" >"$record.new" && mv "$record.new" "$record"
refuses "a changed record of the same length" "the private record 001-diff-round-1.comment.md does not have the sha256"

# The stand-in says OK, and the text of the records does not hold.
store_pass "$head"
store_add diff-round-2.comment.md "$(diff_round 2 "$parent")"
refuses "the last diff round names another head" \
  "the last diff round record reviewed $parent, but the private block says 'Last reviewed head: $head'"
store_pass "$head"
store_block "$head" "not required" none "$lgtm" "$parent"
refuses "the block names another head" "the last reviewed head $parent of the private block is not the PR head $head"
store_pass "$parent"
refuses "the round and the block name another head" "the private block has no line 'check.sh: PASS $head'" \
  "the last reviewed head $parent of the private block is not the PR head $head"
store_pass "$head"
store_block "$head" required "$lgtm"
store_add spec-round-1.comment.md "$(spec_round 1 "[P1] A finding." "Final verdict: findings P1=1")"
refuses "another spec verdict" \
  "the private block says 'Spec verdict: $lgtm', but the last spec round record ends with 'Final verdict: findings P1=1'"

# The index and the block.
store_pass "$head"
rm "$store/index.jsonl"
refuses "no index" "the index of the private records is missing or unreadable"
store_pass "$head"
printf '{"seq":3' >>"$store/index.jsonl"
refuses "a cut-off index line" "the index of the private records is missing or unreadable"
store_pass "$head"
jq -c 'del(.sha256)' "$store/index.jsonl" >"$store/index.new" && mv "$store/index.new" "$store/index.jsonl"
refuses "an index without the sha256" "the index of the private records is missing or unreadable"
store_pass "$head"
rm "$store/block.md"
refuses "no block" "the private block, block.md, is missing or unreadable"

# What records.mjs accepts and merge.sh does not.
store_pass "$head"
store_block "$head" "not required" none "$lgtm" "$head" none "foo@$parent"
refuses "an unknown source of the task process" "its source is neither real, the repository of the pull request, nor skills"
store_pass "$head"
store_add diff-round-2.comment.md "$(diff_round two "$head")"
refuses "a malformed round heading" "the private record 003-diff-round-2.comment.md has the heading '## Diff review round two'"
store_pass "$head"
rm -r "$store"
store_block "$head"
store_add diff-round-1.comment.md "$(diff_round 1 "$head")"
store_add code-review-2.comment.md "$(printf '## Code review (continued)\n\nBlocking issues: none\n')"
refuses "only a continued code review" "the task has no '## Code review' record"

# The variables and node.
store_pass "$head"
need="records mode private needs TASK_ROUND_DIR and TASK_SKILL_DIR"
ROUND_DIR="" refuses "no round folder" "$need"
SKILL_DIR="" refuses "no skill folder" "$need"
ROUND_DIR="../round" refuses "a relative round folder" "$need"
SKILL_DIR="$tmp/nothing" refuses "a skill folder that does not exist" "$need"
MODE="secret" refuses "an unknown mode" "TASK_RECORDS is 'secret', not private or pull-request"
# A PATH with the tools that the script needs up to the check of the records, but no node, and one that also has
# node and cp, but neither sha256sum nor shasum.
mkdir "$tmp/no-node" "$tmp/no-sha256"
for tool in bash git jq sed awk grep tr head tail mktemp rm cat cmp dirname basename; do
  ln -s "$(command -v "$tool")" "$tmp/no-node/$tool"
  ln -s "$(command -v "$tool")" "$tmp/no-sha256/$tool"
done
ln -s "$tmp/bin/gh" "$tmp/no-node/gh"
USE_PATH="$tmp/no-node" refuses "no node" "the private records do not hold: node is not installed"
ln -s "$tmp/bin/gh" "$tmp/bin/node" "$(command -v cp)" "$tmp/no-sha256/"
USE_PATH="$tmp/no-sha256" refuses "no sha256 tool" \
  "the private record 001-diff-round-1.comment.md does not have the sha256 of the index"

# Comments on the pull request are no records.
store_pass "$head"
records_comment dev "$(diff_round 2 "$parent" "[P1] A finding." "Final verdict: findings P1=1")"
records_comment dev "$(code_review "P1 1")"
passes "record comments that say something else"

# A records line in the body: the heading of the block or of a record, or a line of the block.
for line in "## Records" "## Spec review round 1" "## Diff review round 2 (fix-diff)" \
  "## Code review" "## Code review (continued)" "## Follow-ups" "## Coordinator decisions" \
  "Spec review: required" "Spec verdict: none" "Diff verdict: $lgtm" "Last reviewed head: $head" \
  "Reviewed head: $head" "$lgtm" "Blocking issues: none" "Task process: skills@$parent" "check.sh: PASS $head"; do
  store_pass "$head"
  printf '\n%s\n' "$line" >>"$GH_RECORDS/body"
  refuses "the body line '$line'" "the PR body has the records line '$line'"
done
# Headings of a plain description that only look like those of a record.
store_pass "$head"
printf '\n%s\n' "## Follow-up" "## Follow-ups for the range" "## Records of the range" "## Code review notes" \
  "## Spec review" "## Diff review rounds" "## Coordinator" "### Follow-ups" "See ## Code review." >>"$GH_RECORDS/body"
passes "headings that are not those of a record"

# The mode of the task, and main's copy of the script.
store_pass "$head"
MODE="" refuses "a private task without TASK_RECORDS" "the PR body needs exactly one 'Spec review:' line, found 0"
echo "# a local change" >>"$work/scripts/merge.sh"
passes "main's copy gets the mode"
grep -q "running the copy of merge.sh on main" <<<"$out" || fail "main's copy did not run: $out"
git -C "$work" checkout -q scripts/merge.sh

# A gate file needs the owner's comment, also with private records.
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
head="$(commit "a gate change")"
git -C "$work" push -q origin task/t-1 || exit 1
gate_case() {
  store_pass "$head"
  printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n' >>"$GH_RECORDS/body"
}
no_accept="no comment 'Accepted by: owner <full sha>' accepts them"
gate_case
refuses "a gate change without the owner's comment" "$no_accept"
gate_case
store_add decisions.comment.md "$(printf '## Coordinator decisions\n\nAccepted by: owner %s\n' "$head")"
store_add accept.md "Accepted by: owner $head"
refuses "an acceptance in a record" "$no_accept"
gate_case
records_comment owner "Accepted by: owner $head"
passes "a gate change that the owner accepted"

# The carry reads the (rebase) round of the store.
new_repo carry
echo "name: integration" >"$work/.github/workflows/integration.yml"
old_base="$(commit "main")"
git -C "$work" checkout -q -b task/t-1
echo task >"$work/b.txt"
old="$(commit "task change")"
git -C "$work" checkout -q main
echo more >"$work/c.txt"
new_base="$(commit "main moves")"
git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q task/t-1
git -C "$work" rebase -q main >/dev/null 2>&1 || exit 1
head="$(git -C "$work" rev-parse HEAD)"
git -C "$work" push -q origin task/t-1 || exit 1
# rebase_round <new head>: the round that scripts/rebase-clean.sh writes, with this "New head:".
rebase_round() {
  store_pass "$head"
  store_add rebase-clean-t-1-round-2.md "$(diff_round 2 "$head" "$LGTM_LINE

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6.

*   Old base: $old_base
*   Old head: $old
*   New base: $new_base
*   New head: $1" "$lgtm" rebase)"
}
rebase_round "$head"
passes "a run carries across a rebase record"
grep -qxF "integration: SUCCESS on $old, carried across clean rebase $old..$head" <<<"$out" || fail "no carried line: $out"
rebase_round "$old"
refuses "a rebase record with another new head" "the integration check is MISSING, not SUCCESS"
grep -qF "the (rebase) round record 003-rebase-clean-t-1-round-2.md is not a round of scripts/rebase-clean.sh" <<<"$out" ||
  fail "no reason of the carry: $out"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_private: ok"
