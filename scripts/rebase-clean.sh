#!/usr/bin/env bash
# rebase-clean.sh <task-id> [--onto <commit>] [--round <n>]
#
# The clean-rebase fast path of AGENTS.md rule 6. Run from the root of the task worktree, as the copy on
# origin/main: git fetch origin main, then git show origin/main:scripts/rebase-clean.sh to a temporary file
# outside the worktree, then bash <file> <task-id> ... from the worktree root. The script reads no file of
# its own folder.
#
# It rebases task/<task-id> on origin/main, checks that the rebase is clean as rule 6 defines it, runs
# scripts/check.sh on the rebased head, checks the round comment with scripts/check-comment.sh, pushes with
# --force-with-lease, posts the "## Diff review round N (rebase)" comment on the pull request and updates the
# "## Records" block of the pull request body: "Diff verdict: Final verdict: LGTM", "Last reviewed head:" and
# "check.sh: PASS" name the rebased head. When the start body holds a "Task process: skills@<40 hex>" line,
# the global task skill built the task (AGENTS.md rule 3): the script skips the task-process lookup and writes
# no "Task process:" line, so every such line of the body stays as it is. Otherwise, for a task built by the
# former repository copy of the skill, "Task process: <repository>@<sha>" names the last commit of the new
# base that changed .claude/skills/task or .claude/workflows/task-runner.js. A "Task process:" line of
# another source stays as it is, wherever it is in the body, and only a body with no such line anywhere gets
# the repository form before its "check.sh: PASS" line. The push
# comes before the comment, so the round never names a head that is not on GitHub. It makes no commit of its own. --onto <commit> rebases with
# git rebase --onto origin/main <commit>, for a branch that carries squash-merged commits of another task, and
# the commit is then the old base of the range-diff. --round <n> refuses unless n is the number of "## Diff review round "
# comments of a user account plus one.
#
# That is the records mode pull-request, for a task that began before this repository had private records. With
# TASK_RECORDS=private, the records are files of the record store in TASK_ROUND_DIR (AGENTS.md rule 3), and the
# script of the task skill, TASK_SKILL_DIR/scripts/records.mjs, reads and writes them. Both variables are then
# absolute paths. The round number comes from the index of the store and "Last reviewed head:" from its block.md.
# After the push, "records.mjs post" adds the round and "records.mjs block" sets the three lines of the block.
# Nothing is posted on the pull request and its body is not changed. The "Task process:" line stays as it is.
# After ERROR records with a pushed head, and after a run that was stopped between the push and the post, two
# commands repair the store by hand:
#   node <skill folder>/scripts/records.mjs post <round folder> <round file>
#   node <skill folder>/scripts/records.mjs block <round folder> --set "Diff verdict: Final verdict: LGTM" \
#     --set "Last reviewed head: <new head>" --set "check.sh: PASS <new head>"
# After ERROR pr-body only the second one is missing.
#
# The range-diff file, the round comment file and the check log go to TASK_ROUND_DIR when it is set, otherwise
# to TMPDIR. When TASK_ROUND_DIR holds checklist.md, the script also replaces its "## Handoff" section.
#
# The last line is the result, with its exit code:
#   rebase-clean: PASS <pushed head>     0
#   rebase-clean: UP-TO-DATE <head>      0  origin/main is an ancestor of HEAD: no round, no push
#   rebase-clean: NOT-CLEAN <reason>     2  unreviewed, conflict or range-diff: HEAD is the old head
#   rebase-clean: CHECK-FAIL <step>      3  HEAD is the old head, nothing pushed
#   rebase-clean: ERROR <what>           1  usage, a refused start, an unknown records mode or a missing variable
#                                           (mode), a record store that cannot be read (store), no task process commit on the new base
#                                           without a skills@ line (task-process, HEAD is the old head,
#                                           nothing pushed), the push, the
#                                           round (records) or the update of the block (pr-body). After the
#                                           push, HEAD stays the new head.
set -uo pipefail

LGTM='[✅ LGTM]'
# The greps of the rebase step of the global task skill's runner (PAIR_LINE and CHANGED_LINE).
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

# The records mode of the task: the word after "records-mode: " in the line that "records.mjs mode <round folder>" of
# the task skill prints.
private=0
case "${TASK_RECORDS:-pull-request}" in
  pull-request) ;;
  private)
    private=1
    for dir in "${TASK_ROUND_DIR:-}" "${TASK_SKILL_DIR:-}"; do
      [[ "$dir" == /* ]] && [ -d "$dir" ] ||
        result 1 "ERROR mode: records mode private needs TASK_ROUND_DIR and TASK_SKILL_DIR"
    done
    command -v node >/dev/null || result 1 "ERROR mode: records mode private needs node"
    ;;
  *) result 1 "ERROR mode: TASK_RECORDS is '$TASK_RECORDS', not private or pull-request" ;;
esac

# records_script <subcommand> [argument]...: runs records.mjs of the task skill on the record store. It sets
# records_last to the last line of its output, the result line. Its error output goes to the output of this script.
records_last=""
records_script() {
  local command="$1" out status
  shift
  out="$(node "$TASK_SKILL_DIR/scripts/records.mjs" "$command" "$TASK_ROUND_DIR" "$@" </dev/null)"
  status=$?
  records_last="$(tail -n 1 <<<"$out")"
  [ -n "$records_last" ] || records_last="records.mjs $command printed nothing (exit $status)"
  return "$status"
}

top="$(git rev-parse --show-toplevel 2>/dev/null)" || result 1 "ERROR not in a git worktree"
cd "$top" || result 1 "ERROR worktree"

branch="task/$task_id"
out_dir="${TASK_ROUND_DIR:-${TMPDIR:-/tmp}}"
out_dir="${out_dir%/}"

# 1. The start: a clean tree on the task branch, the pull request (its head, its body and its URL), the block
# and the round number from the records.
[ -z "$(git status --porcelain)" ] || result 1 "ERROR dirty tree"
[ "$(git symbolic-ref -q --short HEAD)" = "$branch" ] || result 1 "ERROR not on $branch"
mkdir -p "$out_dir" || result 1 "ERROR no folder $out_dir"

pr_json="$(gh pr view "$branch" --json number,url,headRefOid,body)" || result 1 "ERROR pr-head: gh pr view failed"
pr_head="$(jq -r '.headRefOid // ""' <<<"$pr_json" 2>/dev/null)"
[[ "$pr_head" =~ ^[0-9a-f]{40}$ ]] || result 1 "ERROR pr-head: no head commit for $branch"
git merge-base --is-ancestor "$pr_head" HEAD 2>/dev/null ||
  result 1 "ERROR pr-head: the pull request head $pr_head is not an ancestor of HEAD"
pr_number="$(jq -r '.number // ""' <<<"$pr_json")"
pr_url="$(jq -r '.url // ""' <<<"$pr_json")"
pr_host="$(sed -n 's#^https://\([^/]*\)/[^/]*/[^/]*/pull/[0-9]*$#\1#p' <<<"$pr_url")"
pr_repo="$(sed -n 's#^https://[^/]*/\([^/]*/[^/]*\)/pull/[0-9]*$#\1#p' <<<"$pr_url")"
[ -n "$pr_number" ] && [ -n "$pr_host" ] && [ -n "$pr_repo" ] || result 1 "ERROR pr-head: no pull request URL for $branch"
body_old="$(jq -r '.body // ""' <<<"$pr_json" | tr -d '\r')"
# A task built by the global task skill names skills@<sha> (AGENTS.md rule 3). The start body decides it, so a
# body that loses the line before the re-read never gets the repository form.
# A private task is always built by that skill.
skills_process="$private"
if grep -qE '^Task process: skills@[0-9a-f]{40}$' <<<"$body_old"; then
  skills_process=1
fi

# The round number: the "## Diff review round " comments of a user account (user.type "User") plus one, so a
# bot's comment does not move it. A foreign round comment of a user still does, and --round then refuses.
# --paginate prints one JSON array a page. In private mode it is the diff rounds of the index plus one, and
# "records.mjs show" reads every record first, so a damaged store stops the run before anything changes.
if [ "$private" = 1 ]; then
  if ! records_script show || ! [[ "$records_last" =~ ^records:\ SHOWN\ [0-9]+$ ]]; then
    result 1 "ERROR store: $records_last"
  fi
  block_old="$(tr -d '\r' 2>/dev/null <"$TASK_ROUND_DIR/records/block.md")" || result 1 "ERROR store: no block.md"
  done_rounds="$(jq -rs 'map(select(.heading | startswith("## Diff review round "))) | length' \
    "$TASK_ROUND_DIR/records/index.jsonl" 2>/dev/null)" || result 1 "ERROR store: unreadable index"
  rounds_of="the record store"
  block_of="the private block"
else
  block_old="$body_old"
  comments="$(gh api "repos/$pr_repo/issues/$pr_number/comments?per_page=100" --hostname "$pr_host" --paginate)" ||
    result 1 "ERROR comments: gh api failed"
  done_rounds="$(jq -s '[.[][] | select(.user.type == "User" and ((.body // "") | startswith("## Diff review round ")))] | length' \
    <<<"$comments" 2>/dev/null)" || result 1 "ERROR comments: unreadable"
  rounds_of="the pull request"
  block_of="the pull request body"
fi
next_round=$((done_rounds + 1))
if [ -n "$round" ] && [ "$round" != "$next_round" ]; then
  result 1 "ERROR round: --round $round, but the next diff review round of $rounds_of is $next_round"
fi

# The old head and the old base, saved before the fetch.
old_head="$(git rev-parse HEAD)" || result 1 "ERROR git"
if [ -n "$onto" ]; then
  old_base="$(git rev-parse --verify -q "$onto^{commit}")" || result 1 "ERROR --onto $onto is not a commit"
  git merge-base --is-ancestor "$old_base" "$old_head" || result 1 "ERROR --onto $onto is not an ancestor of HEAD"
  # The rebase drops the commits between the fork from main and the --onto commit. The round lists them.
  fork="$(git merge-base HEAD origin/main)" || result 1 "ERROR no merge base with origin/main"
  dropped="$(git log --format='%h %s' "$fork..$old_base" | sed 's/^/    /')"
else
  old_base="$(git merge-base HEAD origin/main)" || result 1 "ERROR no merge base with origin/main"
fi

# 2. Reviewed code: the one "Last reviewed head:" line of the block names the old head. Records
# commits no longer exist, so any commit after the reviewed head is unreviewed code (rule 5).
reviewed="$(grep -E '^Last reviewed head: ' <<<"$block_old")"
if ! [[ "$reviewed" =~ ^Last\ reviewed\ head:\ ([0-9a-f]{40})$ ]] || [ "${BASH_REMATCH[1]}" != "$old_head" ]; then
  result 2 "NOT-CLEAN unreviewed"
fi
reviewed="$old_head"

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

# The task process of the new base, for the "Task process:" line of the repository form (AGENTS.md rule 3):
# after the rebase, also with --onto, the new base is the merge base of the new head and origin/main. A task
# with a skills@ line or with private records skips the lookup, which reads the paths of the deleted repository copy.
process_source="${pr_repo#*/}"
process_sha=""
if [ "$skills_process" = 0 ]; then
  process_sha="$(git log -1 --format=%H "$new_base" -- .claude/skills/task .claude/workflows/task-runner.js)"
  if ! [[ "$process_sha" =~ ^[0-9a-f]{40}$ ]]; then
    restore
    result 1 "ERROR task-process"
  fi
fi

# 5. The range-diff: every task commit paired, the same number of commits on both sides, and no changed
# added or removed line and no changed file header line. git range-diff leaves merge commits out, so a range with one
# is not clean.
range_diff="$out_dir/rebase-clean-$task_id-round-$next_round.range-diff"
old_count="$(git rev-list --count "$old_base..$old_head")"
new_count="$(git rev-list --count "$new_base..$new_head")"
# A rebase that drops every task commit leaves no range to compare: that is not clean.
if [ "$new_count" = 0 ]; then
  restore
  result 2 "NOT-CLEAN range-diff"
fi
if [ "$(git rev-list --merges --count "$old_base..$old_head")" != 0 ] ||
  [ "$(git rev-list --merges --count "$new_base..$new_head")" != 0 ]; then
  echo "a merge commit is in the range of the old or of the new head"
  restore
  result 2 "NOT-CLEAN range-diff"
fi
if ! git range-diff --no-color --creation-factor=100 "$old_base..$old_head" "$new_base..$new_head" >"$range_diff"; then
  restore
  result 1 "ERROR range-diff"
fi
echo "range-diff: $range_diff"
if grep -qE "$PAIR_RE" "$range_diff" || grep -qE "$CHANGED_RE" "$range_diff" || [ "$old_count" != "$new_count" ]; then
  grep -E "$PAIR_RE|$CHANGED_RE" "$range_diff" | head -n 20
  restore
  result 2 "NOT-CLEAN range-diff"
fi

# 6. scripts/check.sh on the rebased head: only a clean PASS for this head counts.
log="$out_dir/rebase-clean-$task_id-check-$(git rev-parse --short "$new_head").log"
echo "check log: $log"
scripts/check.sh >"$log" 2>&1
last="$(tail -n 1 "$log")"
if [ "$last" != "check.sh: PASS $new_head" ]; then
  if [[ "$last" == "check.sh: FAIL "* ]]; then
    step="${last#check.sh: FAIL }"
  else
    step="result"
  fi
  restore
  result 3 "CHECK-FAIL $step"
fi

# 7. The round, written to a file and checked before anything is pushed. No local path goes into it:
# the round names the range-diff file by its base name only.
short_base="$(git rev-parse --short "$new_base")"
fence="$(printf '\140\140\140')"
pairs="$(grep -E "$PAIR_ANY_RE" "$range_diff" | sed 's/^/    /')"
round_file="$out_dir/rebase-clean-$task_id-round-$next_round.md"
{
  printf '## Diff review round %s (rebase)\n\n' "$next_round"
  printf 'Reviewed head: %s\n\n' "$new_head"
  printf '%s\n\n' "$LGTM"
  printf 'scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head of %s is the old head, and the range-diff pairs all %s task commits with no changed added or removed line and no changed file header line.\n\n' "$block_of" "$old_count"
  printf '*   Old base: %s\n' "$old_base"
  printf '*   Old head: %s\n' "$old_head"
  printf '*   New base: %s\n' "$new_base"
  printf '*   New head: %s\n' "$new_head"
  printf '*   Last reviewed head: %s\n' "$reviewed"
  printf '*   Range-diff file: %s (git range-diff --creation-factor=100 old base..old head new base..new head)\n' "$(basename "$range_diff")"
  printf '*   Commit pairs:\n\n    %stext\n%s\n    %s\n\n' "$fence" "$pairs" "$fence"
  if [ -n "$onto" ]; then
    printf '*   Commits dropped by --onto:\n\n    %stext\n%s\n    %s\n\n' "$fence" "${dropped:-    (none)}" "$fence"
  fi
  printf '### Triage\n\nNone: a scripted clean rebase.\n\nFinal verdict: LGTM\n'
} >"$round_file" || {
  restore
  result 1 "ERROR records"
}
if [ ! -f scripts/check-comment.sh ] || ! bash scripts/check-comment.sh "$round_file"; then
  restore
  result 1 "ERROR records"
fi

# 8. The push replaces only the head that the pull request had at the start.
if ! git push -q --force-with-lease="$branch:$pr_head" origin "HEAD:$branch"; then
  restore
  result 1 "ERROR push"
fi

# 9. The round, then the block. The head is pushed, so a failure here leaves HEAD at the new head, and the
# coordinator posts the round and sets the block by hand.
if [ "$private" = 1 ]; then
  round_name="$(basename "$round_file")"
  if ! records_script post "$round_file" ||
    ! [[ "$records_last" =~ ^records:\ (POSTED|ALREADY)\ [0-9]+\ (.*)$ ]] || [ "${BASH_REMATCH[2]}" != "$round_name" ]; then
    echo "$records_last"
    result 1 "ERROR records"
  fi
  if ! records_script block --set "Diff verdict: Final verdict: LGTM" --set "Last reviewed head: $new_head" \
    --set "check.sh: PASS $new_head" || [ "$records_last" != "records: BLOCK" ]; then
    echo "$records_last"
    result 1 "ERROR pr-body"
  fi
else
  gh pr comment "$branch" --body-file "$round_file" >/dev/null || result 1 "ERROR records"
  body="$(mktemp "${TMPDIR:-/tmp}/rebase-clean-body.XXXXXX")" || result 1 "ERROR pr-body"
  if ! gh pr view "$branch" --json body --jq .body >"$body.old"; then
    rm -f "$body" "$body.old"
    result 1 "ERROR pr-body"
  fi
  # A "Task process:" line anywhere in the body, also after its "check.sh: PASS" line, means that none is added.
  # A skills@ task never gets one: the awk keeps every line as it is and adds none.
  has_process=0
  if [ "$skills_process" = 1 ] || tr -d '\r' <"$body.old" | grep '^Task process: ' >/dev/null; then
    has_process=1
  fi
  tr -d '\r' <"$body.old" | awk -v head="$new_head" -v process="$process_source@$process_sha" -v source="$process_source" \
    -v has_process="$has_process" -v has_process_skills="$skills_process" '
    function put(label, value) {
      if (!(label in seen)) { print label ": " value; seen[label] = 1 }
    }
    /^Diff verdict: / { put("Diff verdict", "Final verdict: LGTM"); next }
    /^Last reviewed head: / { put("Last reviewed head", head); next }
    /^Task process: / {
      if (!has_process_skills && index($0, "Task process: " source "@") == 1) put("Task process", process)
      else { print; seen["Task process"] = 1 }
      next
    }
    /^check\.sh: PASS / {
      if (!has_process) put("Task process", process)
      put("check.sh", "PASS " head)
      next
    }
    { print }
    END {
      if (!("Diff verdict" in seen)) print "Diff verdict: Final verdict: LGTM"
      if (!("Last reviewed head" in seen)) print "Last reviewed head: " head
      if (!has_process && !("Task process" in seen)) print "Task process: " process
      if (!("check.sh" in seen)) print "check.sh: PASS " head
    }
  ' >"$body"
  if ! gh pr edit "$branch" --body-file "$body" >/dev/null; then
    rm -f "$body" "$body.old"
    result 1 "ERROR pr-body"
  fi
  rm -f "$body" "$body.old"
fi

# 10. The "## Handoff" section of the checklist in the round folder, when there is one: its body up to the
# next "## " heading is replaced, or the section is added under the "Spec review:" line.
checklist="${TASK_ROUND_DIR:-}/checklist.md"
if [ -n "${TASK_ROUND_DIR:-}" ] && [ -f "$checklist" ]; then
  handoff="$(mktemp "${TMPDIR:-/tmp}/rebase-clean-handoff.XXXXXX")" || result 1 "ERROR records"
  if [ "$private" = 1 ]; then
    posted="as the private record \"## Diff review round $next_round (rebase)\", with the private block updated"
    to_read="the private record $(basename "$round_file")"
  else
    posted="as the pull request comment \"## Diff review round $next_round (rebase)\", with the body block updated"
    to_read="the comment \"## Diff review round $next_round (rebase)\""
  fi
  cat >"$handoff" <<EOF
*   Step done: clean rebase onto $short_base, checked by scripts/rebase-clean.sh and posted $posted.
*   Head: $new_head on $branch, pushed.
*   Next: merge with scripts/merge.sh.
*   Read: $to_read.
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
  [ "$status" -eq 0 ] || result 1 "ERROR records"
fi
result 0 "PASS $new_head"
