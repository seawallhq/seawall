#!/usr/bin/env bash
# rebase-clean.sh <task-id> [--onto <commit>] [--round <n>]
#
# The clean-rebase fast path of AGENTS.md rule 6. Run from the root of the task worktree, as the copy on
# origin/main: git fetch origin main, then git show origin/main:scripts/rebase-clean.sh to a temporary file
# outside the worktree, then bash <file> <task-id> ... from the worktree root. The script reads no file of
# its own folder.
#
# It rebases task/<task-id> on origin/main, checks that the rebase is clean as rule 6 defines it, writes the
# "## Round N (rebase)" round to diff-review.md and the "## Handoff" section of the checklist, commits them,
# runs scripts/check.sh, pushes with --force-with-lease and replaces the "check.sh: PASS" line of the pull
# request body. --onto <commit> rebases with git rebase --onto origin/main <commit>, for a branch that carries
# squash-merged commits of another task, and the commit is then the old base of the range-diff. --round <n>
# refuses unless n is the next round number of diff-review.md.
#
# The range-diff file and the check log go to TASK_ROUND_DIR when it is set, otherwise to TMPDIR.
#
# The last line is the result, with its exit code:
#   rebase-clean: PASS <pushed head>     0
#   rebase-clean: UP-TO-DATE <head>      0  origin/main is an ancestor of HEAD: no round, no push
#   rebase-clean: NOT-CLEAN <reason>     2  unreviewed, conflict or range-diff: HEAD is the old head
#   rebase-clean: CHECK-FAIL <step>      3  HEAD is the old head, nothing pushed
#   rebase-clean: ERROR <what>           1  usage, a refused start, the push or the body update
set -uo pipefail

LGTM='[✅ LGTM]'
# The greps of the runner's rebase step (.claude/workflows/task-runner.js, PAIR_LINE and CHANGED_LINE).
PAIR_RE='^ *([0-9]+|-): +[0-9a-f-]+ [<>] '
CHANGED_RE='^ {4}[-+]([-+]| ## )'
PAIR_ANY_RE='^ *([0-9]+|-): +[0-9a-f-]+ [=!<>] '

result() {
  echo "rebase-clean: $2"
  exit "$1"
}
usage() {
  echo "usage: rebase-clean.sh <task-id> [--onto <commit>] [--round <n>]" >&2
  echo "$1" >&2
  result 1 "ERROR usage"
}

# The variables that locate a git repository, as scripts/lib/git-env.sh clears them. This copy runs from a
# temporary file, so it cannot source that file.
names="$(env -i PATH="$PATH" git rev-parse --local-env-vars)" || result 1 "ERROR git"
for name in $names; do
  case "$name" in
    GIT_CONFIG | GIT_CONFIG_PARAMETERS | GIT_CONFIG_COUNT) ;;
    *) unset "$name" ;;
  esac
done

task_id=""
onto=""
round=""
while [ $# -gt 0 ]; do
  case "$1" in
    --onto)
      [ $# -ge 2 ] || usage "--onto needs a commit"
      onto="$2"
      shift 2
      ;;
    --round)
      [ $# -ge 2 ] || usage "--round needs a number"
      round="$2"
      shift 2
      ;;
    -*) usage "unknown option $1" ;;
    *)
      [ -z "$task_id" ] || usage "more than one task id"
      task_id="$1"
      shift
      ;;
  esac
done
[ -n "$task_id" ] || usage "no task id"
if [ "${#task_id}" -gt 40 ] || ! [[ "$task_id" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
  usage "the task id is not lower-case kebab-case of at most 40 characters"
fi
if [ -n "$round" ] && ! [[ "$round" =~ ^[1-9][0-9]*$ ]]; then
  usage "--round is not a positive integer"
fi

top="$(git rev-parse --show-toplevel 2>/dev/null)" || result 1 "ERROR not in a git worktree"
cd "$top" || result 1 "ERROR worktree"

branch="task/$task_id"
records="docs/tasks/$task_id"
diff_review="$records/diff-review.md"
checklist="$records/egm_lite_checklist.md"
task_upper="$(tr '[:lower:]' '[:upper:]' <<<"$task_id")"
out_dir="${TASK_ROUND_DIR:-${TMPDIR:-/tmp}}"
out_dir="${out_dir%/}"

# 1. The start: a clean tree on the task branch, its records, the round number and the pull request head.
[ -z "$(git status --porcelain)" ] || result 1 "ERROR dirty tree"
[ "$(git symbolic-ref -q --short HEAD)" = "$branch" ] || result 1 "ERROR not on $branch"
[ -f "$diff_review" ] || result 1 "ERROR no $diff_review"
[ -f "$checklist" ] || result 1 "ERROR no $checklist"
next_round=$(($(grep -c '^## Round' "$diff_review") + 1))
if [ -n "$round" ] && [ "$round" != "$next_round" ]; then
  result 1 "ERROR round: --round $round, but the next round of $diff_review is $next_round"
fi
mkdir -p "$out_dir" || result 1 "ERROR no folder $out_dir"

pr_head="$(gh pr view "$branch" --json headRefOid --jq .headRefOid)" || result 1 "ERROR pr-head: gh pr view failed"
[[ "$pr_head" =~ ^[0-9a-f]{40}$ ]] || result 1 "ERROR pr-head: no head commit for $branch"
git merge-base --is-ancestor "$pr_head" HEAD 2>/dev/null ||
  result 1 "ERROR pr-head: the pull request head $pr_head is not an ancestor of HEAD"

# The old head and the old base, saved before the fetch.
old_head="$(git rev-parse HEAD)" || result 1 "ERROR git"
if [ -n "$onto" ]; then
  old_base="$(git rev-parse --verify -q "$onto^{commit}")" || result 1 "ERROR --onto $onto is not a commit"
  git merge-base --is-ancestor "$old_base" "$old_head" || result 1 "ERROR --onto $onto is not an ancestor of HEAD"
  # The rebase drops the commits between the fork from main and the --onto commit. Another task's commits
  # never change this task's records, so a dropped commit that does is a task commit, and --onto is wrong.
  fork="$(git merge-base HEAD origin/main)" || result 1 "ERROR no merge base with origin/main"
  if [ -n "$(git log --format=%H "$fork..$old_base" -- "$records")" ]; then
    result 1 "ERROR --onto $onto drops commits that change $records"
  fi
  dropped="$(git log --format='%h %s' "$fork..$old_base" | sed 's/^/    /')"
else
  old_base="$(git merge-base HEAD origin/main)" || result 1 "ERROR no merge base with origin/main"
fi

# 2. Reviewed code: the last "Reviewed head:" (the pattern of scripts/merge.sh) is an ancestor of the old
# head, and only the records changed after it.
reviewed="$(grep -E '^Reviewed head: [0-9a-f]{40}$' "$diff_review" | tail -n 1 | awk '{print $3}')"
if [ -z "$reviewed" ] || ! git cat-file -e "$reviewed^{commit}" 2>/dev/null ||
  ! git merge-base --is-ancestor "$reviewed" "$old_head"; then
  result 2 "NOT-CLEAN unreviewed"
fi
# The pathspec form of scripts/merge.sh, so a file renamed into the records folder still counts outside it.
outside="$(git diff --name-only "$reviewed" "$old_head" -- . ":(exclude)$records")" || result 1 "ERROR git diff"
if [ -n "$outside" ]; then
  result 2 "NOT-CLEAN unreviewed"
fi

# The fetch comes after the reviewed-code check, so a branch with unreviewed code is refused before it (rule 6).
git fetch -q origin main || result 1 "ERROR fetch"
new_base="$(git rev-parse origin/main)" || result 1 "ERROR git"

# 3. Nothing to rebase.
if [ -z "$onto" ] && git merge-base --is-ancestor "$new_base" "$old_head"; then
  result 0 "UP-TO-DATE $old_head"
fi

restore() {
  git rebase --abort >/dev/null 2>&1
  git reset -q --hard "$old_head"
}

# 4. The rebase. Any stop counts as a conflict.
if [ -n "$onto" ]; then
  rebase_args=(--onto "$new_base" "$old_base")
else
  rebase_args=("$new_base")
fi
if ! git -c rebase.autoSquash=false -c rebase.updateRefs=false -c rebase.autoStash=false -c core.editor=true \
  rebase -q "${rebase_args[@]}" >/dev/null 2>&1; then
  restore
  result 2 "NOT-CLEAN conflict"
fi
new_head="$(git rev-parse HEAD)"

# 5. The range-diff: every task commit paired, the same number of commits on both sides, and no changed
# added or removed line and no changed file header line.
range_diff="$out_dir/rebase-clean-$task_id-round-$next_round.range-diff"
if ! git range-diff --no-color --creation-factor=100 "$old_base..$old_head" "$new_base..$new_head" >"$range_diff"; then
  restore
  result 1 "ERROR range-diff"
fi
old_count="$(git rev-list --count "$old_base..$old_head")"
new_count="$(git rev-list --count "$new_base..$new_head")"
echo "range-diff: $range_diff"
if grep -qE "$PAIR_RE" "$range_diff" || grep -qE "$CHANGED_RE" "$range_diff" || [ "$old_count" != "$new_count" ]; then
  grep -E "$PAIR_RE|$CHANGED_RE" "$range_diff" | head -n 20
  restore
  result 2 "NOT-CLEAN range-diff"
fi

# 6. The round and the Handoff, in one records commit. No local path goes into either file: the round names
# the range-diff file by its base name only.
short_base="$(git rev-parse --short "$new_base")"
fence="$(printf '\140\140\140')"
pairs="$(grep -E "$PAIR_ANY_RE" "$range_diff" | sed 's/^/    /')"
{
  printf '\n## Round %s (rebase)\n\n' "$next_round"
  printf 'Reviewed head: %s\n\n' "$new_head"
  printf '%s\n\n' "$LGTM"
  printf 'scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all %s task commits with no changed added or removed line and no changed file header line.\n\n' "$old_count"
  printf '*   Old base: %s\n' "$old_base"
  printf '*   Old head: %s\n' "$old_head"
  printf '*   New base: %s\n' "$new_base"
  printf '*   New head: %s\n' "$new_head"
  printf '*   Last reviewed head: %s\n' "$reviewed"
  printf '*   Range-diff file: %s (git range-diff --creation-factor=100 old base..old head new base..new head)\n' "$(basename "$range_diff")"
  printf '*   Commit pairs:\n\n    %stext\n%s\n    %s\n\n' "$fence" "$pairs" "$fence"
  if [ -n "$onto" ]; then
    printf '*   Commits dropped by --onto, none of which changes the records folder:\n\n    %stext\n%s\n    %s\n\n' \
      "$fence" "${dropped:-    (none)}" "$fence"
  fi
  printf '### Triage\n\nNone: a scripted clean rebase.\n\nFinal verdict: LGTM\n'
} >>"$diff_review" || {
  restore
  result 1 "ERROR records"
}

# Replace the body of "## Handoff" up to the next "## " heading, or add the section under the
# "Spec review:" line when the checklist has none.
handoff="$(mktemp "${TMPDIR:-/tmp}/rebase-clean-handoff.XXXXXX")" || {
  restore
  result 1 "ERROR records"
}
cat >"$handoff" <<EOF
*   Step done: clean rebase onto $short_base, checked and recorded by scripts/rebase-clean.sh as round $next_round (rebase) of diff-review.md, committed.
*   Head: the commit "docs: clean rebase of $task_upper onto $short_base" on $branch, after the reviewed head $new_head.
*   Next: merge with scripts/merge.sh.
*   Read: diff-review.md round $next_round (rebase).
EOF
has_handoff="$(grep -c '^## Handoff[[:space:]]*$' "$checklist")"
tmp_checklist="$checklist.rebase-clean.tmp"
awk -v hf="$handoff" -v has="$has_handoff" '
  function emit(  line) {
    print ""
    while ((getline line < hf) > 0) print line
    close(hf)
    print ""
    done = 1
  }
  /^## Handoff[[:space:]]*$/ && !done { print; emit(); skip = 1; next }
  skip && /^## / { skip = 0 }
  skip { next }
  { print }
  /^Spec review: / && has == 0 && !done { print ""; print "## Handoff"; emit() }
' "$checklist" >"$tmp_checklist" && mv "$tmp_checklist" "$checklist"
status=$?
rm -f "$handoff" "$tmp_checklist"
if [ "$status" -ne 0 ]; then
  restore
  result 1 "ERROR records"
fi
if ! git add -- "$diff_review" "$checklist" || ! git commit -q -m "docs: clean rebase of $task_upper onto $short_base"; then
  restore
  result 1 "ERROR records"
fi
head="$(git rev-parse HEAD)"

# 7. scripts/check.sh on the records commit: only a clean PASS for this head counts.
log="$out_dir/rebase-clean-$task_id-check-$(git rev-parse --short HEAD).log"
echo "check log: $log"
scripts/check.sh >"$log" 2>&1
last="$(tail -n 1 "$log")"
if [ "$last" != "check.sh: PASS $head" ]; then
  if [[ "$last" == "check.sh: FAIL "* ]]; then
    step="${last#check.sh: FAIL }"
  else
    step="result"
  fi
  restore
  result 3 "CHECK-FAIL $step"
fi

# 8. The push replaces only the head that the pull request had at the start, then the PASS line of the body.
if ! git push -q --force-with-lease="$branch:$pr_head" origin "HEAD:$branch"; then
  restore
  result 1 "ERROR push"
fi
body="$(mktemp "${TMPDIR:-/tmp}/rebase-clean-body.XXXXXX")" || result 1 "ERROR pr-body"
if ! gh pr view "$branch" --json body --jq .body >"$body.old"; then
  rm -f "$body" "$body.old"
  result 1 "ERROR pr-body"
fi
awk -v line="check.sh: PASS $head" '
  /^check\.sh: PASS / && !done { print line; done = 1; next }
  { print }
  END { if (!done) { print ""; print line } }
' "$body.old" >"$body"
if ! gh pr edit "$branch" --body-file "$body" >/dev/null; then
  rm -f "$body" "$body.old"
  result 1 "ERROR pr-body"
fi
rm -f "$body" "$body.old"
result 0 "PASS $head"
