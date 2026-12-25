#!/usr/bin/env bash
# Tests scripts/rebase-clean.sh, the clean-rebase fast path of AGENTS.md rule 6, in temporary repositories
# whose origin is a local bare repository, with a stub scripts/check.sh in the fixture's tree and a stand-in
# gh on PATH (scripts/tests/lib/pr_records.sh answers the comments, gh pr comment and gh pr edit). It needs
# neither GitHub nor the network, and it runs the script from a copy outside the fixture's worktree, as the
# runner does. The cases of the records mode private use the stand-in record store and node of pr_records.sh.
#
# check.sh runs this test when one of these changes: scripts/rebase-clean.sh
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

tmp="$(mktemp -d "${TMPDIR:-/tmp}/rebase-clean-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home" TMPDIR="$tmp/t"
mkdir -p "$HOME" "$TMPDIR" "$tmp/bin" "$tmp/script"
cp "$root/scripts/rebase-clean.sh" "$tmp/script/rebase-clean.sh"
script="$tmp/script/rebase-clean.sh"
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

# The stand-in gh serves the pull request head from GH_STATE and its body and comments from GH_RECORDS.
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
echo "$*" >>"$GH_STATE/calls"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2 $4 $5" in
  "pr view --json number,url,headRefOid,body")
    jq -n --arg head "$(cat "$GH_STATE/head")" --arg body "$(cat "$GH_RECORDS/body")" \
      '{number: 1, url: "https://github.com/o/real/pull/1", headRefOid: $head, body: $body}'
    ;;
  "pr view --json body") cat "$GH_RECORDS/body" ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 1
    ;;
esac
EOF
cat >"$tmp/bin/node" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_node "$@"
EOF
chmod +x "$tmp/bin/gh" "$tmp/bin/node"
mkdir -p "$tmp/skill/scripts"
export PATH="$tmp/bin:$PATH"

failures=0
case_no=0
fail() {
  echo "FAIL case $case_no ($name): $1" >&2
  failures=$((failures + 1))
}
# expect_true <what> <command>...: the command must succeed.
expect_true() {
  local what="$1"
  shift
  "$@" || fail "$what"
}

# edit_file <file> <awk program>: rewrites the file through awk.
edit_file() {
  awk "$2" "$1" >"$1.new" && mv "$1.new" "$1"
}

# new_case <name> [no-process]: a fresh bare origin and a clone whose main holds a.txt (the lines 1 to 12),
# the stub scripts/check.sh and, unless no-process, .claude/skills/task/SKILL.md, then the branch task/t-1.
# process_commit is the main commit that holds the skill file, or nothing.
new_case() {
  name="$1"
  case_no=$((case_no + 1))
  dir="$tmp/c$case_no"
  origin="$dir/origin.git"
  work="$dir/work"
  export GH_STATE="$dir/gh" GH_RECORDS="$dir/records" TASK_ROUND_DIR="$dir/round"
  mkdir -p "$GH_STATE" "$TASK_ROUND_DIR"
  printf '# Checklist\n\nSpec review: not required\n\n## Handoff\n\n*   Step done: old.\n*   Next: old.\n\n## Problem\n\nKeep me.\n' \
    >"$TASK_ROUND_DIR/checklist.md"
  bare_origin "$origin"
  git init -q -b main "$work"
  seq 1 12 >"$work/a.txt"
  mkdir -p "$work/scripts"
  cat >"$work/scripts/check.sh" <<'EOF'
#!/usr/bin/env bash
# The stub check: CHECK_MODE pass, dirty, other or fail.
head="$(git rev-parse HEAD)"
echo "some output"
case "${CHECK_MODE:-pass}" in
  pass) echo "check.sh: PASS $head" ;;
  dirty) echo "check.sh: PASS $head-dirty" ;;
  other) echo "check.sh: PASS 0000000000000000000000000000000000000000" ;;
  fail)
    echo "check.sh: FAIL ruff"
    exit 1
    ;;
esac
EOF
  chmod +x "$work/scripts/check.sh"
  cat >"$work/scripts/check-comment.sh" <<'EOF'
#!/usr/bin/env bash
# The stub comment check: COMMENT_MODE ok or refuse.
if [ "${COMMENT_MODE:-ok}" = refuse ]; then
  echo "check-comment: REFUSED secret"
  exit 1
fi
echo "check-comment: OK"
EOF
  if [ "${2:-}" != no-process ]; then
    mkdir -p "$work/.claude/skills/task"
    echo "# The task skill" >"$work/.claude/skills/task/SKILL.md"
  fi
  git -C "$work" add -A && git -C "$work" commit -qm "main"
  process_commit=""
  [ "${2:-}" = no-process ] || process_commit="$(git -C "$work" rev-parse HEAD)"
  git -C "$work" remote add origin "$origin"
  git -C "$work" push -q origin main
  git -C "$work" fetch -q origin
  git -C "$work" checkout -q --no-track -b task/t-1 main
}

# task_commit <subject> <awk program>: a task commit that rewrites a.txt.
task_commit() {
  edit_file "$work/a.txt" "$2"
  git -C "$work" commit -qam "$1"
}

# records: the push and the pull request: its head, the records of diff round 1 on that head and a body with
# the block between other lines. Its "Task process:" line names the repository o/real and an old sha.
OLD_PROCESS="real@0000000000000000000000000000000000000000"
records() {
  local head
  git -C "$work" push -q origin task/t-1
  head="$(git -C "$work" rev-parse HEAD)"
  echo "$head" >"$GH_STATE/head"
  records_pass "$head"
  set_process "Task process: $OLD_PROCESS"
}

# set_process [line]: replaces the "Task process:" line of the body with the line, or removes it when there is
# none, and keeps the body as the start body.
set_process() {
  records_block "$(cat "$GH_STATE/head")" >"$GH_RECORDS/body"
  awk -v line="${1:-}" '/^Task process: / { if (line != "") print line; next } { print }' "$GH_RECORDS/body" \
    >"$GH_RECORDS/body.new" && mv "$GH_RECORDS/body.new" "$GH_RECORDS/body"
  printf '\nMore text.\n' >>"$GH_RECORDS/body"
  cp "$GH_RECORDS/body" "$GH_STATE/body.start"
}

# main_commit <subject> <command>...: a commit on main, pushed to origin, made in a second clone so the
# task worktree does not move. The command runs in that clone.
main_commit() {
  local subject="$1" other="$dir/main-clone"
  shift
  [ -d "$other" ] || git clone -q "$origin" "$other"
  git -C "$other" pull -q origin main
  (cd "$other" && "$@")
  git -C "$other" add -A && git -C "$other" commit -qm "$subject"
  git -C "$other" push -q origin HEAD:main
}

# run_script <args>...: runs the copy in the worktree, keeps the output in $out and the exit code in $code.
run_script() {
  out="$(cd "$work" && bash "$script" "$@" 2>&1)"
  code=$?
}
last_line() {
  tail -n 1 <<<"$out"
}
expect_result() {
  [ "$code" = "$1" ] || fail "exit $code, want $1: $out"
  [ "$(last_line)" = "$2" ] || fail "last line '$(last_line)', want '$2'"
}
# expect_unchanged: HEAD is the old head, the tree is clean, no rebase is in progress, and origin's branch
# and the pull request body did not change.
expect_unchanged() {
  [ "$(git -C "$work" rev-parse HEAD)" = "$old_head" ] || fail "HEAD moved"
  [ -z "$(git -C "$work" status --porcelain)" ] || fail "the tree is dirty"
  [ ! -d "$work/.git/rebase-merge" ] && [ ! -d "$work/.git/rebase-apply" ] || fail "a rebase is in progress"
  [ "$(git -C "$origin" rev-parse task/t-1)" = "$old_head" ] || fail "origin's branch moved"
  cmp -s "$GH_RECORDS/body" "$GH_STATE/body.start" || fail "the pull request body was edited"
  [ ! -d "$GH_RECORDS/posted" ] || fail "a comment was posted"
}
save_old() {
  old_head="$(git -C "$work" rev-parse HEAD)"
}
add_b() {
  edit_file a.txt '{ print } NR == 9 { print "B" }'
}
seven() {
  edit_file a.txt 'NR == 7 { print "seven"; next } { print }'
}

# Case: a clean rebase passes, pushes, posts the round comment, updates the block and the Handoff, and makes
# no commit of its own.
new_case "clean rebase"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1 --round 2
new_head="$(git -C "$work" rev-parse HEAD)"
expect_result 0 "rebase-clean: PASS $new_head"
posted="$GH_RECORDS/posted/1"
[ -f "$posted" ] && [ ! -e "$GH_RECORDS/posted/2" ] || fail "not one comment posted"
[ "$(head -n 1 "$posted")" = '## Diff review round 2 (rebase)' ] || fail "the round heading"
expect_true "the reviewed head is the new head" grep -qx "Reviewed head: $new_head" "$posted"
[ "$(sed -n 5p "$posted")" = '[✅ LGTM]' ] || fail "the first line of the round output is not [✅ LGTM]"
[ "$(tail -n 1 "$posted")" = "Final verdict: LGTM" ] || fail "the round does not end with the LGTM verdict"
expect_true "the triage" grep -qx 'None: a scripted clean rebase.' "$posted"
expect_true "the commit pairs" grep -q '1:  [0-9a-f]* = 1:  [0-9a-f]* feat: task change' "$posted"
expect_true "the old head" grep -qx "\*   Old head: $old_head" "$posted"
expect_true "the new head" grep -qx "\*   New head: $new_head" "$posted"
expect_true "the checked line" grep -q '^scripts/rebase-clean.sh checked the clean claim' "$posted"
grep -qF "$tmp" "$posted" && fail "the comment holds a local path"
[ "$(git -C "$work" rev-list --count origin/main..HEAD)" = 1 ] || fail "the branch holds more than the task commit"
[ "$(git -C "$work" log -1 --format=%s)" = "feat: task change" ] || fail "the head is not the rebased task commit"
[ "$(git -C "$origin" rev-parse task/t-1)" = "$new_head" ] || fail "the branch was not pushed"
expect_true "the new PASS line" grep -qx "check.sh: PASS $new_head" "$GH_RECORDS/body"
expect_true "the new last reviewed head" grep -qx "Last reviewed head: $new_head" "$GH_RECORDS/body"
expect_true "the diff verdict" grep -qx "Diff verdict: Final verdict: LGTM" "$GH_RECORDS/body"
grep -q "$old_head" "$GH_RECORDS/body" && fail "the body still names the old head"
[ "$(grep -c '^Last reviewed head: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Last reviewed head:' line"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line"
expect_true "the task process is the skill commit of main" grep -qx "Task process: real@$process_commit" "$GH_RECORDS/body"
expect_true "the body keeps its other lines" grep -qx 'More text.' "$GH_RECORDS/body"
expect_true "the body keeps its summary" grep -qx 'Summary' "$GH_RECORDS/body"
expect_true "the Handoff" grep -q '^\*   Step done: clean rebase onto' "$TASK_ROUND_DIR/checklist.md"
expect_true "the rest of the checklist" grep -qx 'Keep me.' "$TASK_ROUND_DIR/checklist.md"
grep -q 'Step done: old' "$TASK_ROUND_DIR/checklist.md" && fail "the old Handoff is still there"
[ -z "$(git -C "$work" status --porcelain)" ] || fail "the tree is dirty"
ls "$TASK_ROUND_DIR"/rebase-clean-t-1-round-2.range-diff >/dev/null 2>&1 || fail "no range-diff file in the round folder"

# Case: main changes the task skill, so the "Task process:" line moves to that commit.
new_case "a skill change on main"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
main_commit "feat: new task skill" sh -c 'echo "# The new task skill" >.claude/skills/task/SKILL.md'
skill_commit="$(git -C "$origin" rev-parse main)"
main_commit "feat: another file" sh -c 'echo c >c.txt'
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line"
expect_true "the task process is the new skill commit" grep -qx "Task process: real@$skill_commit" "$GH_RECORDS/body"

# Case: a "Task process:" line of the global skills repository stays as it is.
new_case "a skills task process"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
set_process "Task process: skills@$(printf 'c%.0s' {1..40})"
main_commit "feat: other file" sh -c 'echo b >b.txt'
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line"
expect_true "the skills line is kept" grep -qx "Task process: skills@$(printf 'c%.0s' {1..40})" "$GH_RECORDS/body"

# Case: a body with no "Task process:" line gets one, before its "check.sh: PASS" line.
new_case "no task process line"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
set_process
main_commit "feat: other file" sh -c 'echo b >b.txt'
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line"
[ "$(grep -A 1 '^Task process: ' "$GH_RECORDS/body")" = "Task process: real@$process_commit
check.sh: PASS $(git -C "$work" rev-parse HEAD)" ] || fail "the task process line is not right before the check.sh line"

# Case: a "Task process:" line of another source after the "check.sh: PASS" line stays the only one.
new_case "a skills task process after the check.sh line"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
set_process
printf 'Task process: skills@%s\n' "$(printf 'c%.0s' {1..40})" >>"$GH_RECORDS/body"
cp "$GH_RECORDS/body" "$GH_STATE/body.start"
main_commit "feat: other file" sh -c 'echo b >b.txt'
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line after a late skills line"
expect_true "the late skills line is kept" grep -qx "Task process: skills@$(printf 'c%.0s' {1..40})" "$GH_RECORDS/body"

# Case: main has no commit that changed the task skill or the runner, so there is no task process.
new_case "no task process commit" no-process
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1
expect_result 1 "rebase-clean: ERROR task-process"
expect_unchanged

# Case: a body with a skills@ line skips the task process lookup, so main needs no commit of the former
# repository copy of the task skill, and the skills line stays the only one, byte for byte.
new_case "a skills task process without a skill commit" no-process
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
skills_line="Task process: skills@$(printf 'd%.0s' {1..40})"
set_process "$skills_line"
main_commit "feat: other file" sh -c 'echo b >b.txt'
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(grep -c '^Task process: ' "$GH_RECORDS/body")" = 1 ] || fail "not one 'Task process:' line"
[ "$(grep '^Task process: ' "$GH_RECORDS/body")" = "$skills_line" ] || fail "the skills line was not kept byte for byte"

# Case: the round number comes from the comments when --round is not given, and no round folder means no
# Handoff.
new_case "round from the comments, no round folder"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
records_comment dev "$(diff_round 2 "$(cat "$GH_STATE/head")")"
records_comment dev "Not a round."
records_comment ci "$(diff_round 3 "$(cat "$GH_STATE/head")")" Bot
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
rm -rf "$TASK_ROUND_DIR"
unset TASK_ROUND_DIR
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
[ "$(head -n 1 "$GH_RECORDS/posted/1")" = '## Diff review round 3 (rebase)' ] || fail "the round number is not 3"
ls "$TMPDIR"/rebase-clean-t-1-round-3.range-diff >/dev/null 2>&1 || fail "no range-diff file in TMPDIR"

# Case: the comment check refuses the round, so nothing is pushed or posted.
new_case "comment refused"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
COMMENT_MODE=refuse run_script t-1
expect_result 1 "rebase-clean: ERROR records"
expect_unchanged

# Case: gh pr comment fails after the push.
new_case "comment fails"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
touch "$GH_RECORDS/comment_fail"
run_script t-1
expect_result 1 "rebase-clean: ERROR records"
[ "$(git -C "$origin" rev-parse task/t-1)" = "$(git -C "$work" rev-parse HEAD)" ] || fail "the new head was not pushed"
cmp -s "$GH_RECORDS/body" "$GH_STATE/body.start" || fail "the body was edited without a round comment"

# Case: gh pr edit fails after the comment.
new_case "body edit fails"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
touch "$GH_RECORDS/edit_fail"
run_script t-1
expect_result 1 "rebase-clean: ERROR pr-body"
[ -f "$GH_RECORDS/posted/1" ] || fail "the round comment was not posted before the body edit"

# Case: a conflict.
new_case "conflict"
task_commit "feat: task change" 'NR == 3 { print "three-task"; next } { print }'
records
main_commit "feat: main change" edit_file a.txt 'NR == 3 { print "three-main"; next } { print }'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN conflict"
expect_unchanged

# Case: main renames the file that the task commit edits, so the rebased commit has a changed file header.
new_case "renamed file"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "refactor: rename" git mv a.txt c.txt
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN range-diff"
expect_unchanged

# Case: main holds one of the two hunks of a task commit, so the rebased commit loses it (a changed added line).
new_case "lost hunk"
task_commit "feat: task change" '{ print } NR == 2 { print "A" } NR == 9 { print "B" }'
records
main_commit "feat: main adds A" edit_file a.txt '{ print } NR == 2 { print "A" }'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN range-diff"
expect_true "the range-diff shows the changed added line" grep -q '^    -+A$' "$TASK_ROUND_DIR/rebase-clean-t-1-round-2.range-diff"
expect_unchanged

# Case: main changes a context line of a task hunk only. That is clean.
new_case "context change"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: seven" seven
save_old
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
expect_true "the range-diff shows the changed context line" grep -q '^    + seven$' "$TASK_ROUND_DIR/rebase-clean-t-1-round-2.range-diff"

# Case: main holds the exact patch of the task commit, so the rebase drops it and it is unpaired.
new_case "dropped commit"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: the same change" add_b
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN range-diff"
expect_unchanged

# Case: the branch has a merge commit with a file of its own, and git keeps merges in a rebase. The rebase makes the
# merge again without the file, and git range-diff leaves merge commits out.
new_case "merge commit"
git -C "$work" config rebase.rebaseMerges true
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
git -C "$work" checkout -q -b side
echo side >"$work/side.txt"
git -C "$work" add side.txt && git -C "$work" commit -qm "feat: side"
git -C "$work" checkout -q task/t-1
git -C "$work" merge -q --no-ff --no-commit side >/dev/null 2>&1
echo merge >"$work/merge.txt"
git -C "$work" add merge.txt && git -C "$work" commit -qm "merge side"
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN range-diff"
expect_unchanged

# Cases: a check PASS line with -dirty, one for another sha, and a FAIL.
for mode in dirty other fail; do
  new_case "check $mode"
  task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
  records
  main_commit "feat: other file" sh -c 'echo b >b.txt'
  save_old
  CHECK_MODE="$mode" run_script t-1
  if [ "$mode" = fail ]; then
    expect_result 3 "rebase-clean: CHECK-FAIL ruff"
  else
    expect_result 3 "rebase-clean: CHECK-FAIL result"
  fi
  expect_unchanged
done

# Case: --round that is not the next round.
new_case "wrong round"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1 --round 5
expect_result 1 "rebase-clean: ERROR round: --round 5, but the next diff review round of the pull request is 2"
expect_unchanged

# Case: a code commit after the last reviewed head of the body.
new_case "unreviewed code"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
task_commit "feat: more" '{ print } NR == 11 { print "C" }'
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN unreviewed"
[ "$(git -C "$work" rev-parse HEAD)" = "$old_head" ] || fail "HEAD moved"

# Case: unreviewed code and an origin that cannot be fetched. The reviewed-code check runs before the fetch.
new_case "unreviewed before the fetch"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
task_commit "feat: more" '{ print } NR == 11 { print "C" }'
save_old
git -C "$work" remote set-url origin "$dir/missing.git"
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN unreviewed"
[ "$(git -C "$work" rev-parse HEAD)" = "$old_head" ] || fail "HEAD moved"

# Case: no "Last reviewed head:" line in the body.
new_case "no reviewed head"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
grep -v '^Last reviewed head: ' "$GH_RECORDS/body" >"$GH_RECORDS/body.new" && mv "$GH_RECORDS/body.new" "$GH_RECORDS/body"
cp "$GH_RECORDS/body" "$GH_STATE/body.start"
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN unreviewed"
expect_unchanged

# Case: origin refuses the push.
new_case "push refused"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
printf '#!/bin/sh\necho refused >&2\nexit 1\n' >"$origin/hooks/pre-receive"
chmod +x "$origin/hooks/pre-receive"
save_old
run_script t-1
expect_result 1 "rebase-clean: ERROR push"
expect_unchanged

# Case: --onto, for a branch that carries the commit of another task that main squash-merged.
new_case "onto"
task_commit "feat: other task" '{ print } NR == 2 { print "A" }'
other_commit="$(git -C "$work" rev-parse HEAD)"
task_commit "feat: task change" '{ print } NR == 10 { print "B" }'
records
main_commit "feat: other task (#1)" edit_file a.txt '{ print } NR == 2 { print "A" }'
save_old
run_script t-1 --onto "$other_commit"
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
git -C "$work" merge-base --is-ancestor "$other_commit" HEAD && fail "the other task's commit is still on the branch"
[ "$(git -C "$work" rev-list --count origin/main..HEAD)" = 1 ] || fail "the branch does not hold the one task commit"
expect_true "the old base is the --onto commit" grep -qx "\*   Old base: $other_commit" "$GH_RECORDS/posted/1"
expect_true "the round lists the dropped commit" grep -q "^    $(git -C "$work" rev-parse --short "$other_commit") feat: other task$" \
  "$GH_RECORDS/posted/1"

# Case: main did not move.
new_case "up to date"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
save_old
run_script t-1
expect_result 0 "rebase-clean: UP-TO-DATE $old_head"
expect_unchanged
[ ! -d "$GH_RECORDS/posted" ] || fail "a round was posted"

# Case: a dirty tree.
new_case "dirty tree"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
echo dirty >>"$work/a.txt"
run_script t-1
expect_result 1 "rebase-clean: ERROR dirty tree"

# The records mode private: TASK_RECORDS=private, with the records in the store of the round folder.

# private_case <name>: a task with one commit and private records that pass for it, and a main that moved. main has
# no commit of the former repository copy of the task skill, so a lookup of the task process fails.
private_case() {
  new_case "$1" no-process
  task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
  git -C "$work" push -q origin task/t-1
  save_old
  echo "$old_head" >"$GH_STATE/head"
  export RECORDS_RD="$TASK_ROUND_DIR"
  store="$RECORDS_RD/records"
  store_pass "$old_head"
  cp "$GH_RECORDS/body" "$GH_STATE/body.start"
  cp -R "$store" "$GH_STATE/store.start"
  main_commit "feat: other file" sh -c 'echo b >b.txt'
}
run_private() {
  TASK_RECORDS="${MODE-private}" TASK_SKILL_DIR="${SKILL_DIR-$tmp/skill}" run_script "$@"
}
# expect_no_github: the pull request body did not change, and no call read or wrote a comment.
expect_no_github() {
  cmp -s "$GH_RECORDS/body" "$GH_STATE/body.start" || fail "the pull request body was edited"
  if grep -qE '^(pr comment|pr edit|api )' "$GH_STATE/calls" 2>/dev/null; then
    fail "a call for comments or an edit: $(cat "$GH_STATE/calls")"
  fi
}
expect_store_unchanged() {
  diff -r "$GH_STATE/store.start" "$store" >/dev/null || fail "the record store changed"
}
# expect_pushed: the rebased head is the head of the worktree and of origin's branch.
expect_pushed() {
  new_head="$(git -C "$work" rev-parse HEAD)"
  [ "$new_head" != "$old_head" ] || fail "HEAD is the old head"
  [ "$(git -C "$origin" rev-parse task/t-1)" = "$new_head" ] || fail "the new head was not pushed"
}

# Case: a clean rebase posts one record and sets three lines of the block, and nothing on the pull request.
private_case "private: clean rebase"
run_private t-1 --round 2
expect_pushed
expect_result 0 "rebase-clean: PASS $new_head"
expect_no_github
record="$store/003-rebase-clean-t-1-round-2.md"
[ "$(wc -l <"$store/index.jsonl" | tr -d ' ')" = 3 ] || fail "not one new record"
[ "$(head -n 1 "$record")" = '## Diff review round 2 (rebase)' ] || fail "the round heading"
expect_true "the reviewed head is the new head" grep -qx "Reviewed head: $new_head" "$record"
expect_true "the checked line" grep -q '^scripts/rebase-clean.sh checked the clean claim.*the last reviewed head of the private block' "$record"
[ "$(cat "$store/block.md")" = "$(sed "s/$old_head/$new_head/" "$GH_STATE/store.start/block.md")" ] ||
  fail "the block changed beyond the head: $(cat "$store/block.md")"
expect_true "the block keeps the skills line" grep -qx "Task process: skills@$(printf 'a%.0s' {1..40})" "$store/block.md"
expect_true "the Handoff" grep -q '^\*   Step done: .* as the private record "## Diff review round 2 (rebase)"' "$TASK_ROUND_DIR/checklist.md"
expect_true "the rest of the checklist" grep -qx 'Keep me.' "$TASK_ROUND_DIR/checklist.md"

# Case: --round that is not the next round of the index.
private_case "private: wrong round"
run_private t-1 --round 5
expect_result 1 "rebase-clean: ERROR round: --round 5, but the next diff review round of the record store is 2"
expect_unchanged
expect_store_unchanged

# Case: the block names another reviewed head. The body names the old head, which does not count.
private_case "private: unreviewed code"
store_block "$(git -C "$work" rev-parse main)"
rm -r "$GH_STATE/store.start" && cp -R "$store" "$GH_STATE/store.start"
printf 'Last reviewed head: %s\n' "$old_head" >>"$GH_RECORDS/body" && cp "$GH_RECORDS/body" "$GH_STATE/body.start"
run_private t-1
expect_result 2 "rebase-clean: NOT-CLEAN unreviewed"
expect_unchanged
expect_store_unchanged

# Cases: a store that cannot be read stops the run before the fetch.
private_case "private: damaged store"
printf '%s\n' 2 "records: ERROR the record 001-d1.md is missing" >"$GH_RECORDS/node_show"
fetched="$(git -C "$work" rev-parse origin/main)"
run_private t-1
expect_result 1 "rebase-clean: ERROR store: records: ERROR the record 001-d1.md is missing"
[ "$(git -C "$work" rev-parse origin/main)" = "$fetched" ] || fail "main was fetched"
expect_unchanged
expect_store_unchanged
private_case "private: no block"
rm "$store/block.md"
run_private t-1
expect_result 1 "rebase-clean: ERROR store: no block.md"
expect_unchanged

# Cases: the post fails after the push, or answers for another file.
for answer in "2 records: ERROR busy: another post holds the lock" "0 records: POSTED 3 other.md"; do
  private_case "private: the post fails (${answer:0:1})"
  printf '%s\n' "${answer%% *}" "${answer#* }" >"$GH_RECORDS/node_post"
  run_private t-1
  expect_result 1 "rebase-clean: ERROR records"
  expect_pushed
  expect_store_unchanged
  expect_no_github
done

# Case: the block cannot be set after the post.
private_case "private: the block fails"
printf '%s\n' 2 "records: ERROR block.md cannot be written" >"$GH_RECORDS/node_block"
run_private t-1
expect_result 1 "rebase-clean: ERROR pr-body"
expect_pushed
[ -f "$store/003-rebase-clean-t-1-round-2.md" ] || fail "the round was not posted before the block"
cmp -s "$store/block.md" "$GH_STATE/store.start/block.md" || fail "the block changed"

# Case: the store already holds the round file.
private_case "private: posted already"
printf '%s\n' 0 "records: ALREADY 3 rebase-clean-t-1-round-2.md" >"$GH_RECORDS/node_post"
run_private t-1
expect_pushed
expect_result 0 "rebase-clean: PASS $new_head"
expect_true "the block names the new head" grep -qx "Last reviewed head: $new_head" "$store/block.md"

# Case: the comment check refuses the round.
private_case "private: round refused"
COMMENT_MODE=refuse run_private t-1
expect_result 1 "rebase-clean: ERROR records"
expect_unchanged
expect_store_unchanged

# Cases: an unknown mode, a missing variable and no node, on a PATH with the tools that the script needs up to there.
private_case "private: the variables"
MODE=secret run_private t-1
expect_result 1 "rebase-clean: ERROR mode: TASK_RECORDS is 'secret', not private or pull-request"
SKILL_DIR="" run_private t-1
expect_result 1 "rebase-clean: ERROR mode: records mode private needs TASK_ROUND_DIR and TASK_SKILL_DIR"
TASK_ROUND_DIR="" run_private t-1
expect_result 1 "rebase-clean: ERROR mode: records mode private needs TASK_ROUND_DIR and TASK_SKILL_DIR"
mkdir "$tmp/no-node"
for tool in bash env git; do
  ln -s "$(command -v "$tool")" "$tmp/no-node/$tool"
done
PATH="$tmp/no-node" run_private t-1
expect_result 1 "rebase-clean: ERROR mode: records mode private needs node"
expect_unchanged
expect_store_unchanged

if [ "$failures" -gt 0 ]; then
  echo "test_rebase_clean: $failures failure(s)" >&2
  exit 1
fi
echo "test_rebase_clean: PASS ($case_no cases)"