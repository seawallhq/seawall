#!/usr/bin/env bash
# Merges a pull request only when its records and check results are in order.
# Usage: scripts/merge.sh [--dry-run | --check-only] <pr-number>
# This is the only allowed way to merge (AGENTS.md rule 8). Every refusal prints its reason.
# In every mode it refuses a draft pull request: the task flow marks it ready after the code review is recorded.
# With no option, it runs every check and then merges. When main has GitHub's merge queue, it adds the pull
# request to the queue, waits until the queue merges or drops it, and only then checks the merged tree.
# Without the queue, it merges directly with a squash.
# --dry-run runs every check, finds out whether main has GitHub's merge queue and, with the queue, whether the
# repository allows auto-merge, and prints the merge command instead of running it.
# --check-only runs the record checks only: every rule but the integration rule, which GitHub's merge queue
# requires by name. It prints "merge.sh: records hold for PR #<n>" and exits 0, or prints its refusals and
# exits 1. It never merges. The records workflow (.github/workflows/records.yml) runs this mode.
set -uo pipefail

orig_args=("$@")
tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
self="$(cd "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"

mode=merge
case "${1:-}" in
  --dry-run)
    mode=dry-run
    shift
    ;;
  --check-only)
    mode=check-only
    shift
    ;;
esac
if [ $# -ne 1 ] || ! [[ "$1" =~ ^[0-9]+$ ]]; then
  echo "usage: scripts/merge.sh [--dry-run | --check-only] <pr-number>" >&2
  exit 2
fi
pr="$1"

refusals=()
refuse_later() {
  refusals+=("$1")
}
refuse_now() {
  echo "REFUSE: $1"
  echo "merge.sh: refusing to merge PR #$pr"
  exit 1
}

root="$(git rev-parse --show-toplevel)" || refuse_now "run merge.sh inside the repository"
cd "$root" || refuse_now "cd $root failed"

git fetch --quiet origin refs/heads/main || refuse_now "git fetch origin main failed"
main_sha="$(git rev-parse FETCH_HEAD)" || refuse_now "git rev-parse FETCH_HEAD failed"

# Run main's copy of this script, so a pull request cannot change the gate that judges it.
if git cat-file -e "$main_sha:scripts/merge.sh" 2>/dev/null; then
  if [ "${MERGE_SH_FROM_MAIN:-}" != "$main_sha" ]; then
    main_copy="$(mktemp "$tmp_base/merge-sh.XXXXXX")" || refuse_now "mktemp failed"
    git show "$main_sha:scripts/merge.sh" >"$main_copy" || refuse_now "git show of scripts/merge.sh on main failed"
    if ! cmp -s "$main_copy" "$self"; then
      echo "merge.sh: running the copy of merge.sh on main ($main_sha)"
      MERGE_SH_FROM_MAIN="$main_sha" bash "$main_copy" "${orig_args[@]}"
      status=$?
      rm -f "$main_copy"
      exit "$status"
    fi
    rm -f "$main_copy"
  fi
else
  echo "merge.sh: main has no scripts/merge.sh yet, so the local copy runs"
fi

info="$(gh pr view "$pr" --json state,isDraft,baseRefName,headRefName,headRefOid,body,url)" || refuse_now "gh pr view $pr failed"
state="$(jq -r .state <<<"$info")"
is_draft="$(jq -r .isDraft <<<"$info")"
base="$(jq -r .baseRefName <<<"$info")"
branch="$(jq -r .headRefName <<<"$info")"
head="$(jq -r .headRefOid <<<"$info")"
body="$(jq -r .body <<<"$info")"
# The pull request's repository, from its URL https://<host>/<owner>/<repo>/pull/<n>. The integration rule
# names it in each gh call, so gh pr checks and gh api ask the same repository as gh pr view.
pr_host="$(jq -r .url <<<"$info" | sed -n 's#^https://\([^/]*\)/[^/]*/[^/]*/pull/[0-9]*$#\1#p')"
pr_repo="$(jq -r .url <<<"$info" | sed -n 's#^https://[^/]*/\([^/]*/[^/]*\)/pull/[0-9]*$#\1#p')"

[ "$state" = "OPEN" ] || refuse_now "PR #$pr is $state, not OPEN"
# A missing field (null) is not a draft.
[ "$is_draft" != "true" ] || refuse_now "PR #$pr is a draft: mark it ready with gh pr ready $pr after the code review is recorded"
[ "$base" = "main" ] || refuse_later "the PR base is $base, not main"
[[ "$branch" =~ ^task/[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$ ]] || refuse_later "the branch $branch is not task/<task-id> (AGENTS.md rule 2)"
task_id="${branch#task/}"
records="docs/tasks/$task_id"

git fetch --quiet origin "refs/heads/$branch" || refuse_now "git fetch of $branch failed"
fetched="$(git rev-parse FETCH_HEAD)"
[ "$fetched" = "$head" ] || refuse_now "the fetched branch head $fetched differs from the PR head $head"

# Rule 7: the PR body has the exact PASS line for the head commit.
if ! grep -qx "check.sh: PASS $head" <<<"$body"; then
  refuse_later "the PR body has no line 'check.sh: PASS $head' (AGENTS.md rule 7)"
fi

# show <path>: prints a file at the PR head, or nothing.
show() {
  git show "$head:$1" 2>/dev/null
}

# Rule 3: records.
checklist="$(show "$records/egm_lite_checklist.md")"
if [ -z "$checklist" ]; then
  refuse_later "$records/egm_lite_checklist.md is missing (AGENTS.md rule 3)"
else
  spec_lines="$(grep -cE '^Spec review: (required|not required)$' <<<"$checklist")"
  [ "$spec_lines" = "1" ] || refuse_later "the checklist needs exactly one 'Spec review:' line, found $spec_lines"
  if grep -qx 'Spec review: required' <<<"$checklist"; then
    spec="$(show "$records/spec-review.md")"
    if [ -z "$spec" ]; then
      refuse_later "$records/spec-review.md is missing, and the checklist says the spec review is required"
    else
      verdict="$(grep -E '^Final verdict: ' <<<"$spec" | tail -n 1)"
      case "$verdict" in
        "Final verdict: LGTM") ;;
        "Final verdict: known risks")
          grep -q '^## Known risks' <<<"$checklist" || refuse_later "spec-review.md ends with known risks, but the checklist has no '## Known risks' section (AGENTS.md rule 14)"
          ;;
        *) refuse_later "the last spec-review verdict is '$verdict', not LGTM or known risks" ;;
      esac
    fi
  fi
fi

diff_review="$(show "$records/diff-review.md")"
if [ -z "$diff_review" ]; then
  refuse_later "$records/diff-review.md is missing (AGENTS.md rule 3)"
else
  verdict="$(grep -E '^Final verdict: ' <<<"$diff_review" | tail -n 1)"
  [ "$verdict" = "Final verdict: LGTM" ] || refuse_later "the last diff-review verdict is '$verdict', not 'Final verdict: LGTM'"
  reviewed="$(grep -E '^Reviewed head: [0-9a-f]{40}$' <<<"$diff_review" | tail -n 1 | awk '{print $3}')"
  if [ -z "$reviewed" ]; then
    refuse_later "diff-review.md has no 'Reviewed head: <full sha>' line (AGENTS.md rule 4)"
  elif ! git merge-base --is-ancestor "$reviewed" "$head" 2>/dev/null; then
    refuse_later "the last reviewed head $reviewed is not an ancestor of the PR head"
  else
    # Rule 5: nothing outside the records folder changed after the last diff review.
    changed="$(git diff --name-only "$reviewed" "$head" -- . ":(exclude)$records")"
    [ -z "$changed" ] || refuse_later "files changed after the last diff review (AGENTS.md rule 5): $(tr '\n' ' ' <<<"$changed")"
  fi
fi

code_review="$(show "$records/code-review.md")"
if [ -z "$code_review" ]; then
  refuse_later "$records/code-review.md is missing (AGENTS.md rule 3)"
else
  blocking="$(grep -E '^Blocking issues: ' <<<"$code_review" | tail -n 1)"
  [ "$blocking" = "Blocking issues: none" ] || refuse_later "the last 'Blocking issues:' line in code-review.md is '$blocking', not 'Blocking issues: none'"
fi

# The gate files: the integration check on a pull request runs the pull request's own copy of the workflow and
# its scripts, so a pull request that changes them can
# weaken the check that judges it. A change to any of them, compared with main, needs one "## Gate changes"
# section in the checklist that names each changed file in backticks and has the line "Accepted by: owner".
# Only the owner writes that line (AGENTS.md rule 8). The code under test, such as the test files and the Cargo
# manifests, is not a gate file: the diff and code reviews cover it.
gate_files=(.github/workflows/integration.yml scripts/check-integration.sh scripts/lib/git-env.sh)
if ! gate_changed="$(git diff --name-only --no-renames "$main_sha" "$head" -- "${gate_files[@]}")"; then
  refuse_later "git diff of the gate files between main and the PR head failed"
elif [ -n "$gate_changed" ]; then
  gate_list="$(paste -sd ' ' - <<<"$gate_changed")"
  # The diff compares the head with main, not with the merge base, so a branch that is behind a gate change on
  # main differs from main too. The refusal names both causes.
  gate_why="the gate files $gate_list differ between main and the PR head (the PR changed them, or main changed them after the branch started, which a rebase fixes, AGENTS.md rule 6)"
  # Reads the checklist line by line, as CommonMark does:
  # - A fence is a run of at least three backticks or tildes, indented by at most three spaces. A run of
  #   backticks whose line has another backtick after it is not a fence. Only a run of the same character, at
  #   least as long and with nothing after it but spaces, closes the fenced code block.
  # - A heading, outside a fenced code block, is one to six "#" indented by at most three spaces, followed by
  #   a space, a tab or the end of the line. "## Gate changes" starts the section, with the same leniency and
  #   an optional closing run of "#". The next heading of level 1 or 2 ends it.
  # Each line of the section comes out as "T <line>", or "F <line>" when it is part of a fenced code block.
  # "S" marks the start of a section, and "OPEN" at the end means that a fenced code block was never closed.
  gate_read="$(awk '
    {
      s = $0
      sub(/^ ? ? ?/, "", s)
      c = substr(s, 1, 1)
      n = 0
      if (c == "`" || c == "~") while (substr(s, n + 1, 1) == c) n++
      if (fence == "") {
        if (n >= 3 && !(c == "`" && index(substr(s, n + 1), "`") > 0)) {
          fence = c; fence_len = n; mark = "F"
        } else mark = "T"
      } else {
        mark = "F"
        if (c == fence && n >= fence_len && substr(s, n + 1) ~ /^[ \t]*$/) fence = ""
      }
      level = 0
      if (mark == "T") {
        while (substr(s, level + 1, 1) == "#") level++
        if (level > 6 || (level < length(s) && substr(s, level + 1, 1) !~ /[ \t]/)) level = 0
      }
      if (level == 2) {
        title = substr(s, 3)
        sub(/^[ \t]+/, "", title)
        sub(/[ \t]+#+[ \t]*$/, "", title)
        sub(/[ \t]+$/, "", title)
        if (title == "Gate changes") { in_section = 1; print "S"; next }
      }
      if (level == 1 || level == 2) in_section = 0
      if (in_section) print mark " " $0
    }
    END { if (fence != "") print "OPEN" }' <<<"$checklist")"
  # Only lines outside fenced code blocks count, for the file names and for the "Accepted by:" lines.
  gate_text="$(sed -n 's/^T //p' <<<"$gate_read")"
  gate_sections="$(grep -cx S <<<"$gate_read")"
  if grep -qx OPEN <<<"$gate_read"; then
    refuse_later "$gate_why, and the checklist ends inside a fenced code block, so its '## Gate changes' section cannot be read (AGENTS.md rule 8)"
  elif [ "$gate_sections" -eq 0 ]; then
    refuse_later "$gate_why, and the checklist has no '## Gate changes' section with 'Accepted by: owner' (AGENTS.md rule 8)"
  elif [ "$gate_sections" -gt 1 ]; then
    refuse_later "$gate_why, and the checklist has $gate_sections '## Gate changes' sections, not one (AGENTS.md rule 8)"
  else
    unnamed=()
    while IFS= read -r file; do
      grep -qF "\`$file\`" <<<"$gate_text" || unnamed+=("$file")
    done <<<"$gate_changed"
    [ "${#unnamed[@]}" -eq 0 ] || refuse_later "the '## Gate changes' section of the checklist does not name the changed gate files ${unnamed[*]} (AGENTS.md rule 8)"
    # The section must have the line "Accepted by: owner", and no "Accepted by:" line with another value.
    accepted="$(grep -E '^Accepted by:' <<<"$gate_text" | sort -u)"
    if [ "$accepted" != "Accepted by: owner" ]; then
      refuse_later "the '## Gate changes' section of the checklist needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files $gate_list (AGENTS.md rule 8)"
    fi
  fi
fi

# gh_error <file>: gh's error lines from a stderr file, joined with spaces. It leaves out gh's "hint:" blocks,
# their indented lines and empty lines.
gh_error() {
  grep -v -e '^hint:' -e '^[[:space:]]' -e '^$' "$1" | paste -sd ' ' -
}

# integration_state: prints the state of the integration workflow on the head commit: SUCCESS, MISSING,
# "unreadable" with the reason, the states of pending entries with no run link, or the states that are not
# SUCCESS joined with " and ".
# GitHub and gh already keep only the newest run of a check for each workflow and event. Only entries of
# runs of .github/workflows/integration.yml on the head commit count: each entry's run id comes from its
# link, and gh api gives that run's workflow file and head commit. So another workflow with the display name
# "integration", a commit status of that name, or a link to a run of another commit does not count. When
# more than one entry is left, take the newest entry of each event, by start time parsed as a time, and
# require each of them to be SUCCESS. A run that has not started yet has no start time (gh prints
# 0001-01-01T00:00:00Z) and counts as the newest. Entries that tie on the newest start time cannot be told
# apart, so all of them must be SUCCESS. A pending or unstarted entry named "integration" with no run link
# could be a run of the workflow whose link GitHub has not filled in yet, so it refuses the merge, with its
# state and "(no run link)". A finished entry with no run link, such as a commit status, does not count.
integration_state() {
  local err checks ids id run msg
  local runs=" "
  if [ -z "$pr_host" ] || [ -z "$pr_repo" ]; then
    echo "unreadable (no repository in the pull request URL)"
    return
  fi
  err="$(mktemp "$tmp_base/merge-sh-gh.XXXXXX")" || { echo "unreadable (mktemp failed)"; return; }
  if checks="$(gh pr checks "$pr" -R "$pr_host/$pr_repo" --json name,state,bucket,startedAt,workflow,event,link 2>"$err")"; then
    if [ -z "$(tr -d '[:space:]' <<<"$checks")" ]; then
      rm -f "$err"
      echo "unreadable (gh pr checks printed nothing)"
      return
    fi
  elif grep -q '^no checks reported' "$err"; then
    checks="[]"
  else
    msg="$(gh_error "$err")"
    rm -f "$err"
    echo "unreadable (gh pr checks: $msg)"
    return
  fi
  if ! ids="$(jq -r '.[] | select(.name == "integration") | (.link // "")
      | capture("/actions/runs/(?<id>[0-9]+)(/|$)").id' <<<"$checks" 2>/dev/null)"; then
    rm -f "$err"
    echo "unreadable"
    return
  fi
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if ! run="$(gh api "repos/$pr_repo/actions/runs/$id" --hostname "$pr_host" --jq '.path + " " + .head_sha' 2>"$err" </dev/null)"; then
      msg="$(gh_error "$err")"
      rm -f "$err"
      echo "unreadable (gh api: $msg)"
      return
    fi
    [ "$run" = ".github/workflows/integration.yml $head" ] && runs+="$id "
  done < <(sort -u <<<"$ids")
  rm -f "$err"
  jq -r --arg runs "$runs" '
    def run_id: (.link // "") | capture("/actions/runs/(?<id>[0-9]+)(/|$)").id;
    def not_started: (.startedAt // "") == "" or (.startedAt | startswith("0001-"));
    def started:
      if not_started then infinite
      else .startedAt
        | (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
          + (if test("\\.[0-9]+Z$") then ("0" + capture("(?<f>\\.[0-9]+)Z$").f | tonumber) else 0 end)
      end;
    [.[] | select(.name == "integration") | select([run_id] == [])
      | select(.bucket == "pending" or not_started) | .state] as $unlinked
    | [.[] | select(.name == "integration") | run_id as $id | select($runs | contains(" " + $id + " "))
      | .started = started]
    | if ($unlinked | length) > 0 then $unlinked | unique | map(. + " (no run link)") | join(" and ")
      elif length == 0 then "MISSING"
      else group_by(.event // "")
        | map((map(.started) | max) as $newest | map(select(.started == $newest) | .state))
        | add
        | if all(. == "SUCCESS") then "SUCCESS" else map(select(. != "SUCCESS")) | unique | join(" and ") end
      end' <<<"$checks" 2>/dev/null || echo "unreadable"
}

# The carry of AGENTS.md rule 8: a passing integration run on an old head counts for a head that
# scripts/rebase-clean.sh made from it by a clean rebase. The text of the "## Round N (rebase)" round only names
# the commits: the script recomputes the clean claim, the rule 5 check after the round, the gate files and the
# old run. The reviewed code of the old head stays a check of the review rounds (rule 6).
# The patterns of scripts/rebase-clean.sh, copied because the copy on main runs from a temporary file and cannot
# source another file. scripts/tests/test_merge_carry.sh checks that the two copies are the same.
PAIR_RE='^ *([0-9]+|-): +[0-9a-f-]+ [<>] '
CHANGED_RE='^ {4}[-+]([-+]| ## )'
carry_max=10

# carry_eligible <state>: true when every part of an integration state joined with " and " is no evidence
# against the head: no run, or a run that has not finished or was cancelled.
carry_eligible() {
  local rest="$1" part
  while :; do
    part="${rest%% and *}"
    part="${part% (no run link)}"
    case "$part" in
      MISSING | PENDING | QUEUED | IN_PROGRESS | WAITING | REQUESTED | EXPECTED | CANCELLED) ;;
      *) return 1 ;;
    esac
    [ "$rest" != "${rest#* and }" ] || return 0
    rest="${rest#* and }"
  done
}

# old_run_state <sha>: the newest runs of .github/workflows/integration.yml on a commit, one for each event:
# success when each of them succeeded, failure when one of them completed with another conclusion than success
# or cancelled, none when the commit has no run, unfinished otherwise (queued, running or cancelled), or
# "unreadable" with the reason. Runs that tie on the newest start time all count, and a run with no start time
# counts as the newest. With "finished" as the second argument, only the finished runs count: runs that have not
# finished or were cancelled are left out, so a newer cancelled run does not hide an older failed one.
old_run_state() {
  local sha="$1" finished="${2:-}" err out msg
  err="$(mktemp "$tmp_base/merge-sh-gh.XXXXXX")" || {
    echo "unreadable (mktemp failed)"
    return
  }
  if ! out="$(gh api "repos/$pr_repo/actions/workflows/integration.yml/runs?head_sha=$sha&per_page=100" \
    --hostname "$pr_host" 2>"$err" </dev/null)"; then
    msg="$(gh_error "$err")"
    rm -f "$err"
    echo "unreadable (gh api: $msg)"
    return
  fi
  rm -f "$err"
  jq -r --arg sha "$sha" --arg finished "$finished" '
    def started:
      if (.run_started_at // "") == "" then infinite
      else .run_started_at | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601 end;
    def verdict:
      if .status != "completed" then "unfinished"
      elif .conclusion == "success" then "success"
      elif .conclusion == "cancelled" then "unfinished"
      else "failure" end;
    [.workflow_runs[] | select(.path == ".github/workflows/integration.yml" and .head_sha == $sha)
      | .started = started | .verdict = verdict
      | select($finished != "finished" or .verdict != "unfinished")]
    | if length == 0 then "none"
      else group_by(.event // "")
        | map((map(.started) | max) as $newest | map(select(.started == $newest) | .verdict))
        | add
        | if any(. == "failure") then "failure" elif all(. == "success") then "success" else "unfinished" end
      end' <<<"$out" 2>/dev/null || echo "unreadable"
}

# round_sha <section> <label>: the sha of the one line "*   <label>: <sha>" of a round, or nothing.
round_sha() {
  local found re="^\\*   $2: ([0-9a-f]{40})$"
  found="$(grep -E "^\\*   $2:" <<<"$1")"
  [ "$(grep -c . <<<"$found")" = 1 ] && [[ "$found" =~ $re ]] && echo "${BASH_REMATCH[1]}"
}

# have_commit <sha>: true when the commit is in the clone, after one git fetch of it from origin if needed.
have_commit() {
  git cat-file -e "$1^{commit}" 2>/dev/null && return 0
  git fetch --quiet origin "$1" >/dev/null 2>&1
  git cat-file -e "$1^{commit}" 2>/dev/null
}

# carry: follows the chain of clean rebases back from the head, at most carry_max hops, to an old head whose
# newest integration runs passed. On success it fills carry_lines with one line for each hop, from the head
# back. Otherwise it sets carry_reason and fails.
carry_lines=()
carry_reason=""
carry() {
  local h="$head" hop dr heading ln section rv_lines first ob oh nb nh nbase rd old_count new_count state
  local hops=()
  # 0. Every finished run on the head counts: gh pr checks keeps only the newest entry of each event, and an
  # entry with no run link can hide the real run, so a failed run on the head ends the carry, also when a newer
  # run on the head is cancelled or has not finished.
  state="$(old_run_state "$head" finished)"
  case "$state" in
    failure)
      carry_reason="the integration run on the head $head failed"
      return 1
      ;;
    unreadable*)
      carry_reason="the integration runs on the head $head are $state"
      return 1
      ;;
  esac
  for ((hop = 1; hop <= carry_max; hop++)); do
    # 1. The last round of diff-review.md at h is a round that scripts/rebase-clean.sh wrote.
    dr="$(git show "$h:$records/diff-review.md" 2>/dev/null)"
    heading="$(grep -n '^## Round' <<<"$dr" | tail -n 1)"
    ln="${heading%%:*}"
    heading="${heading#*:}"
    if ! [[ "$heading" =~ ^##\ Round\ [0-9]+\ \(rebase\)$ ]]; then
      carry_reason="the last round of diff-review.md at $h is not a (rebase) round"
      return 1
    fi
    section="$(tail -n "+$ln" <<<"$dr")"
    rv_lines="$(grep -E '^Reviewed head: ' <<<"$section")"
    first="$(awk '/^Reviewed head: / { found = 1; next } found && NF { print; exit }' <<<"$section")"
    ob="$(round_sha "$section" "Old base")"
    oh="$(round_sha "$section" "Old head")"
    nb="$(round_sha "$section" "New base")"
    nh="$(round_sha "$section" "New head")"
    if ! [[ "$rv_lines" =~ ^Reviewed\ head:\ [0-9a-f]{40}$ ]] || [ "$first" != "[✅ LGTM]" ] ||
      ! grep -q '^scripts/rebase-clean.sh checked the clean claim' <<<"$section" ||
      [ -z "$ob" ] || [ -z "$oh" ] || [ -z "$nb" ] || [ -z "$nh" ] || [ "$nh" != "${rv_lines#Reviewed head: }" ]; then
      carry_reason="the (rebase) round of diff-review.md at $h is not a round of scripts/rebase-clean.sh"
      return 1
    fi
    # 2. The rebased head is an ancestor of h, and only the records folder changed after it (rule 5).
    if ! git merge-base --is-ancestor "$nh" "$h" 2>/dev/null ||
      ! git diff --quiet "$nh" "$h" -- . ":(exclude)$records" 2>/dev/null; then
      carry_reason="files changed after the (rebase) round at $h"
      return 1
    fi
    # 3. The old head and the old base are in the clone.
    if ! have_commit "$oh"; then
      carry_reason="old head $oh not available"
      return 1
    fi
    if ! have_commit "$ob"; then
      carry_reason="old base $ob not available"
      return 1
    fi
    # 4. The old base is on main and under the old head, and the new base is where the rebased head left main.
    if ! git merge-base --is-ancestor "$ob" "$oh" 2>/dev/null; then
      carry_reason="old base not under the old head"
      return 1
    fi
    if ! git merge-base --is-ancestor "$ob" "$main_sha" 2>/dev/null; then
      carry_reason="old base not on main"
      return 1
    fi
    nbase="$(git merge-base "$nh" "$main_sha" 2>/dev/null)"
    if [ "$nb" != "$nbase" ]; then
      carry_reason="new base $nb is not the merge base of $nh and main"
      return 1
    fi
    # 5. The clean claim of rule 6, as scripts/rebase-clean.sh checks it.
    rd="$(mktemp "$tmp_base/merge-sh-range-diff.XXXXXX")" || {
      carry_reason="mktemp failed"
      return 1
    }
    old_count="$(git rev-list --count "$ob..$oh")"
    new_count="$(git rev-list --count "$nb..$nh")"
    if ! git range-diff --no-color --creation-factor=100 "$ob..$oh" "$nb..$nh" >"$rd" 2>/dev/null ||
      grep -qE "$PAIR_RE" "$rd" || grep -qE "$CHANGED_RE" "$rd" ||
      [ "$old_count" != "$new_count" ] || [ "${old_count:-0}" -eq 0 ]; then
      rm -f "$rd"
      carry_reason="range-diff"
      return 1
    fi
    rm -f "$rd"
    # 6. The gate files are the same at the old head and the head.
    if ! git diff --quiet --no-renames "$oh" "$head" -- "${gate_files[@]}" 2>/dev/null; then
      carry_reason="gate files"
      return 1
    fi
    # 7. The old head's own runs. A run that has not finished or was cancelled is no evidence against it, so
    # the chain goes on from the old head.
    hops+=("$oh..$nh")
    state="$(old_run_state "$oh")"
    case "$state" in
      success)
        carry_lines=()
        for state in "${hops[@]}"; do
          carry_lines+=("integration: SUCCESS on $oh, carried across clean rebase $state")
        done
        return 0
        ;;
      none | unfinished) h="$oh" ;;
      failure)
        carry_reason="the integration run on the old head $oh failed"
        return 1
        ;;
      *)
        carry_reason="the integration runs on the old head $oh are $state"
        return 1
        ;;
    esac
  done
  carry_reason="more than $carry_max clean rebases"
  return 1
}

# From M3, the integration workflow must pass on the head commit, or on the old head of a chain of clean
# rebases that ends at the head (the carry above). --check-only skips this rule: GitHub's merge queue requires
# the integration check by name.
if [ "$mode" != "check-only" ] && git cat-file -e "$main_sha:.github/workflows/integration.yml" 2>/dev/null; then
  integration="$(integration_state)"
  [ -n "$integration" ] || integration="unreadable"
  if [ "$integration" = "SUCCESS" ]; then
    echo "integration: SUCCESS on $head"
  elif ! carry_eligible "$integration"; then
    echo "integration: no carry: the integration check on the head is $integration"
    refuse_later "the integration check is $integration, not SUCCESS"
  elif carry; then
    printf '%s\n' "${carry_lines[@]}"
  else
    echo "integration: no carry: $carry_reason"
    refuse_later "the integration check is $integration, not SUCCESS"
  fi
fi

if [ "${#refusals[@]}" -gt 0 ]; then
  for reason in "${refusals[@]}"; do
    echo "REFUSE: $reason"
  done
  echo "merge.sh: refusing to merge PR #$pr"
  exit 1
fi

if [ "$mode" = "check-only" ]; then
  echo "merge.sh: records hold for PR #$pr"
  exit 0
fi

# GitHub's merge queue: Repository.mergeQueue(branch:) is null when main has no merge queue. A failed query
# refuses, so merge.sh never guesses the path. The same query reads Repository.autoMergeAllowed, the
# repository's "Allow auto-merge" setting: with a queue, gh pr merge joins the queue through auto-merge, and
# GitHub refuses it when the repository does not allow auto-merge.
[ -n "$pr_host" ] && [ -n "$pr_repo" ] ||
  refuse_now "cannot tell whether main has a merge queue: no repository in the pull request URL"
gh_err="$(mktemp "$tmp_base/merge-sh-gh.XXXXXX")" || refuse_now "mktemp failed"
# shellcheck disable=SC2016 # GraphQL variables, not shell variables.
queue_query='query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { autoMergeAllowed mergeQueue(branch: "main") { url } } }'
if ! queue_json="$(gh api graphql --hostname "$pr_host" -f owner="${pr_repo%%/*}" -f name="${pr_repo#*/}" \
  -f query="$queue_query" 2>"$gh_err" </dev/null)"; then
  msg="$(gh_error "$gh_err")"
  rm -f "$gh_err"
  refuse_now "cannot tell whether main has a merge queue: $msg"
fi
rm -f "$gh_err"
if ! queue="$(jq -er '.data.repository | if has("mergeQueue") then (if .mergeQueue == null then "none" else "queue" end) else error("no mergeQueue field") end' <<<"$queue_json" 2>/dev/null)"; then
  refuse_now "cannot tell whether main has a merge queue: unexpected answer $(tr '\n' ' ' <<<"$queue_json")"
fi
# Without a queue, the direct squash merge needs no auto-merge, so the setting is read only on the queue path.
if [ "$queue" = "queue" ]; then
  auto_merge="$(jq -r '.data.repository.autoMergeAllowed | if type == "boolean" then tostring else "unknown" end' \
    <<<"$queue_json" 2>/dev/null)"
  case "$auto_merge" in
    true) ;;
    false)
      refuse_now "auto-merge is off for $pr_repo, and GitHub's merge queue needs it: turn on 'Allow auto-merge' in the repository settings"
      ;;
    *)
      refuse_now "cannot tell whether auto-merge is allowed: unexpected answer $(tr '\n' ' ' <<<"$queue_json")"
      ;;
  esac
fi

if [ "$queue" = "queue" ]; then
  # With a queue, gh pr merge takes no merge method (the queue sets it, and gh warns about a method flag). It
  # adds the pull request to the queue, or turns on auto-merge when required checks are still pending. gh
  # refuses --delete-branch with a queue, and --delete-branch=false keeps the branch.
  merge_cmd=(gh pr merge "$pr" --match-head-commit "$head" --delete-branch=false)
  path_note="(merge queue)"
else
  merge_cmd=(gh pr merge "$pr" --squash --match-head-commit "$head" --delete-branch=false)
  path_note="(no merge queue)"
fi
if [ "$mode" = "dry-run" ]; then
  echo "merge.sh: dry run, all checks passed. Merge command: ${merge_cmd[*]} $path_note"
  exit 0
fi

poll="${MERGE_SH_QUEUE_POLL:-30}"
wait_limit="${MERGE_SH_QUEUE_WAIT:-3600}"
if [ "$queue" = "queue" ] && ! { [[ "$poll" =~ ^[0-9]+$ ]] && [[ "$wait_limit" =~ ^[0-9]+$ ]]; }; then
  refuse_now "MERGE_SH_QUEUE_POLL and MERGE_SH_QUEUE_WAIT must be whole numbers of seconds"
fi

"${merge_cmd[@]}" || { echo "ERROR: gh pr merge failed"; exit 1; }

if [ "$queue" = "queue" ]; then
  echo "merge.sh: PR #$pr added to the merge queue, waiting for the queue to merge it"
  # shellcheck disable=SC2016 # GraphQL variables, not shell variables.
  pr_query='query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $number) { state isInMergeQueue autoMergeRequest { enabledAt } mergeCommit { oid } } } }'
  start=$SECONDS
  failed_polls=0
  out_polls=0
  merge_commit=""
  while :; do
    # One line: the state, whether it is in the queue (true or false), auto-merge (auto or none), and the
    # merge commit or "-".
    if poll_line="$(gh api graphql --hostname "$pr_host" -f owner="${pr_repo%%/*}" -f name="${pr_repo#*/}" \
      -F number="$pr" -f query="$pr_query" 2>/dev/null </dev/null |
      jq -er '.data.repository.pullRequest
        | "\(.state) \(.isInMergeQueue) \(if .autoMergeRequest then "auto" else "none" end) \(.mergeCommit.oid // "-")"' \
        2>/dev/null)"; then
      failed_polls=0
      read -r p_state p_queued p_auto p_commit <<<"$poll_line"
      case "$p_state" in
        MERGED)
          if [ "$p_commit" != "-" ]; then
            merge_commit="$p_commit"
            break
          fi
          ;;
        CLOSED)
          echo "ERROR: PR #$pr left the merge queue without a merge (state CLOSED)"
          exit 1
          ;;
        OPEN)
          # GitHub can clear the auto-merge request before isInMergeQueue turns true, so one poll alone is
          # never a drop.
          if [ "$p_queued" = "false" ] && [ "$p_auto" = "none" ]; then
            out_polls=$((out_polls + 1))
            if [ "$out_polls" -ge 2 ]; then
              echo "ERROR: PR #$pr left the merge queue without a merge"
              exit 1
            fi
          else
            out_polls=0
          fi
          ;;
      esac
    else
      failed_polls=$((failed_polls + 1))
      if [ "$failed_polls" -ge 3 ]; then
        echo "ERROR: merge not confirmed (three failed polls of PR #$pr in a row)"
        exit 1
      fi
    fi
    if [ $((SECONDS - start)) -ge "$wait_limit" ]; then
      echo "ERROR: merge queue wait timed out for PR #$pr after $wait_limit seconds"
      exit 1
    fi
    sleep "$poll"
  done
else
  merged="$(gh pr view "$pr" --json state,mergeCommit --jq '.state + " " + (.mergeCommit.oid // "")')" || { echo "ERROR: merge not confirmed"; exit 1; }
  merged_state="${merged%% *}"
  merge_commit="${merged#* }"
  if [ "$merged_state" != "MERGED" ] || [ -z "$merge_commit" ]; then
    echo "ERROR: merge not confirmed (state $merged_state)"
    exit 1
  fi
fi

# queue_check_run <merge commit>: prints the id of a workflow run that checked the merge commit itself: a
# successful check run named "check" of the GitHub Actions app on that commit, whose workflow run is a
# merge_group run of .github/workflows/ci.yml on the same commit. GitHub's merge queue moves main to the merge
# group commit that its required checks ran on, so that run is scripts/check.sh on the merged tree.
queue_check_run() {
  local mc="$1" urls id run
  urls="$(gh api "repos/$pr_repo/commits/$mc/check-runs?check_name=check&per_page=100" --hostname "$pr_host" \
    --jq '.check_runs[] | select(.name == "check" and .app.slug == "github-actions" and .status == "completed"
      and .conclusion == "success" and .head_sha == "'"$mc"'") | .details_url // ""' 2>/dev/null </dev/null)" || return 1
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    run="$(gh api "repos/$pr_repo/actions/runs/$id" --hostname "$pr_host" \
      --jq '.event + " " + .path + " " + .head_sha' 2>/dev/null </dev/null)" || continue
    if [ "$run" = "merge_group .github/workflows/ci.yml $mc" ]; then
      echo "$id"
      return 0
    fi
  done < <(sed -n 's#.*/actions/runs/\([0-9][0-9]*\)\(/.*\)\{0,1\}$#\1#p' <<<"$urls" | sort -u)
  return 1
}

git fetch --quiet origin refs/heads/main
if [ "$(git rev-parse --verify --quiet "$merge_commit^{tree}")" != "$(git rev-parse "$head^{tree}")" ]; then
  if [ "$queue" = "queue" ] && run_id="$(queue_check_run "$merge_commit")"; then
    echo "merge.sh: merged tree checked by the merge queue (run $run_id)"
  else
    echo "ERROR: PR #$pr is merged, but the merged tree differs from the checked tree. Run scripts/check.sh on the new main and tell the owner."
    exit 1
  fi
fi
echo "merge.sh: merged PR #$pr as $merge_commit"
