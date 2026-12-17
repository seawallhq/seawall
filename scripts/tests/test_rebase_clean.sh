#!/usr/bin/env bash
# Tests scripts/rebase-clean.sh, the clean-rebase fast path of AGENTS.md rule 6, in temporary repositories
# whose origin is a local bare repository, with a stub scripts/check.sh in the fixture's tree and a stand-in
# gh on PATH. It needs neither GitHub nor the network, and it runs the script from a copy outside the
# fixture's worktree, as the runner does.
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

# The stand-in gh serves the pull request head and body from GH_STATE and records the edited body.
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
case "$1 $2 $4 $5" in
  "pr view --json headRefOid") cat "$GH_STATE/head" ;;
  "pr view --json body") cat "$GH_STATE/body" ;;
  "pr edit --body-file "*)
    cp "$5" "$GH_STATE/body"
    touch "$GH_STATE/edited"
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

# new_case <name>: a fresh bare origin and a clone whose main holds a.txt (the lines 1 to 12) and the stub
# scripts/check.sh, then the branch task/t-1.
new_case() {
  name="$1"
  case_no=$((case_no + 1))
  dir="$tmp/c$case_no"
  origin="$dir/origin.git"
  work="$dir/work"
  export GH_STATE="$dir/gh"
  mkdir -p "$GH_STATE"
  git init -q --bare -b main "$origin"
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
  git -C "$work" add -A && git -C "$work" commit -qm "main"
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

# records: the records commit, with the current head as the reviewed head of round 1, then the push and the
# pull request (its head and a body with the PASS line between other lines).
records() {
  local rec="$work/docs/tasks/t-1" reviewed
  reviewed="$(git -C "$work" rev-parse HEAD)"
  mkdir -p "$rec"
  printf '# Diff review: T-1\n\n## Round 1\n\nReviewed head: %s\n\n[✅ LGTM]\n\n### Triage\n\nNone.\n\nFinal verdict: LGTM\n' \
    "$reviewed" >"$rec/diff-review.md"
  printf '# Checklist\n\nSpec review: not required\n\n## Handoff\n\n*   Step done: old.\n*   Next: old.\n\n## Problem\n\nKeep me.\n' \
    >"$rec/egm_lite_checklist.md"
  git -C "$work" add -A && git -C "$work" commit -qm "docs: records"
  git -C "$work" push -q origin task/t-1
  git -C "$work" rev-parse HEAD >"$GH_STATE/head"
  printf 'Summary\n\ncheck.sh: PASS %s\n\nMore text.\n' "$(git -C "$work" rev-parse HEAD)" >"$GH_STATE/body"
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
  [ ! -e "$GH_STATE/edited" ] || fail "the pull request body was edited"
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

# Case: a clean rebase passes, writes the round and the Handoff, pushes and replaces the PASS line.
new_case "clean rebase"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1 --round 2
new_head="$(git -C "$work" rev-parse HEAD)"
expect_result 0 "rebase-clean: PASS $new_head"
rec="$work/docs/tasks/t-1"
rebased="$(git -C "$work" rev-parse HEAD^)"
expect_true "the round heading" grep -qx '## Round 2 (rebase)' "$rec/diff-review.md"
expect_true "the reviewed head is the rebased head" grep -qx "Reviewed head: $rebased" "$rec/diff-review.md"
[ "$(sed -n '/^## Round 2 (rebase)$/,$p' "$rec/diff-review.md" | sed -n 5p)" = '[✅ LGTM]' ] ||
  fail "the first line of the round output is not [✅ LGTM]"
[ "$(tail -n 1 "$rec/diff-review.md")" = "Final verdict: LGTM" ] || fail "the round does not end with the LGTM verdict"
expect_true "the triage" grep -qx 'None: a scripted clean rebase.' "$rec/diff-review.md"
expect_true "the commit pairs" grep -q '1:  [0-9a-f]* = 1:  [0-9a-f]* feat: task change' "$rec/diff-review.md"
expect_true "the old head" grep -qx "\*   Old head: $old_head" "$rec/diff-review.md"
expect_true "the Handoff" grep -q '^\*   Step done: clean rebase onto' "$rec/egm_lite_checklist.md"
expect_true "the rest of the checklist" grep -qx 'Keep me.' "$rec/egm_lite_checklist.md"
grep -q 'Step done: old' "$rec/egm_lite_checklist.md" && fail "the old Handoff is still there"
grep -qF "$tmp" "$rec/diff-review.md" "$rec/egm_lite_checklist.md" && fail "a record holds a local path"
grep -qF "$TMPDIR" "$rec/diff-review.md" "$rec/egm_lite_checklist.md" && fail "a record holds a TMPDIR path"
[ "$(git -C "$work" log -1 --format=%s)" = "docs: clean rebase of T-1 onto $(git -C "$work" rev-parse --short origin/main)" ] ||
  fail "the records commit subject"
[ "$(git -C "$work" diff --name-only HEAD^ HEAD | tr '\n' ' ')" = "docs/tasks/t-1/diff-review.md docs/tasks/t-1/egm_lite_checklist.md " ] ||
  fail "the records commit changes other files"
[ "$(git -C "$origin" rev-parse task/t-1)" = "$new_head" ] || fail "the branch was not pushed"
expect_true "the new PASS line" grep -qx "check.sh: PASS $new_head" "$GH_STATE/body"
grep -q "check.sh: PASS $old_head" "$GH_STATE/body" && fail "the old PASS line is still there"
expect_true "the body keeps its other lines" grep -qx 'More text.' "$GH_STATE/body"
expect_true "the body keeps its summary" grep -qx 'Summary' "$GH_STATE/body"
[ -z "$(git -C "$work" status --porcelain)" ] || fail "the tree is dirty"
ls "$TMPDIR"/rebase-clean-t-1-round-2.range-diff >/dev/null 2>&1 || fail "no range-diff file in TMPDIR"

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
expect_true "the range-diff shows the changed added line" grep -q '^    -+A$' "$TMPDIR/rebase-clean-t-1-round-2.range-diff"
expect_unchanged

# Case: main changes a context line of a task hunk only. That is clean.
new_case "context change"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: seven" seven
save_old
run_script t-1
expect_result 0 "rebase-clean: PASS $(git -C "$work" rev-parse HEAD)"
expect_true "the range-diff shows the changed context line" grep -q '^    + seven$' "$TMPDIR/rebase-clean-t-1-round-2.range-diff"

# Case: main holds the exact patch of the task commit, so the rebase drops it and it is unpaired.
new_case "dropped commit"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: the same change" add_b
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
expect_result 1 "rebase-clean: ERROR round: --round 5, but the next round of docs/tasks/t-1/diff-review.md is 2"
expect_unchanged

# Case: a code commit after the last reviewed head.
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

# Case: after the last reviewed head, a commit moves a code file into the records folder.
new_case "rename into the records"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
git -C "$work" mv a.txt docs/tasks/t-1/a.txt
git -C "$work" commit -qm "docs: move a.txt"
git -C "$work" push -q origin task/t-1
git -C "$work" rev-parse HEAD >"$GH_STATE/head"
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1
expect_result 2 "rebase-clean: NOT-CLEAN unreviewed"
expect_unchanged

# Case: no Reviewed head: line.
new_case "no reviewed head"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
edit_file "$work/docs/tasks/t-1/diff-review.md" '!/^Reviewed head: /'
git -C "$work" commit -qam "docs: drop the head"
git -C "$work" push -q origin task/t-1
git -C "$work" rev-parse HEAD >"$GH_STATE/head"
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
[ "$(git -C "$work" rev-list --count origin/main..HEAD)" = 3 ] || fail "the branch does not hold the two task commits and the records commit"
expect_true "the old base is the --onto commit" grep -qx "\*   Old base: $other_commit" "$work/docs/tasks/t-1/diff-review.md"
expect_true "the round lists the dropped commit" grep -q "^    $(git -C "$work" rev-parse --short "$other_commit") feat: other task$" \
  "$work/docs/tasks/t-1/diff-review.md"

# Case: an --onto commit after a task commit that changes the records, so the rebase would drop it.
new_case "onto drops a task commit"
mkdir -p "$work/docs/tasks/t-1"
echo "notes" >"$work/docs/tasks/t-1/notes.md"
git -C "$work" add -A && git -C "$work" commit -qm "docs: checklist"
task_commit "feat: task change" '{ print } NR == 10 { print "B" }'
wrong_onto="$(git -C "$work" rev-parse HEAD)"
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
save_old
run_script t-1 --onto "$wrong_onto"
expect_result 1 "rebase-clean: ERROR --onto $wrong_onto drops commits that change docs/tasks/t-1"
expect_unchanged

# Case: main did not move.
new_case "up to date"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
save_old
run_script t-1
expect_result 0 "rebase-clean: UP-TO-DATE $old_head"
expect_unchanged
grep -q '(rebase)' "$work/docs/tasks/t-1/diff-review.md" && fail "a round was written"

# Case: a dirty tree.
new_case "dirty tree"
task_commit "feat: task change" '{ print } NR == 9 { print "B" }'
records
main_commit "feat: other file" sh -c 'echo b >b.txt'
echo dirty >>"$work/a.txt"
run_script t-1
expect_result 1 "rebase-clean: ERROR dirty tree"

if [ "$failures" -gt 0 ]; then
  echo "test_rebase_clean: $failures failure(s)" >&2
  exit 1
fi
echo "test_rebase_clean: PASS ($case_no cases)"
