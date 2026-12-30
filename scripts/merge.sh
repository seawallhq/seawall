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
# exits 1. It never merges. A rerun of a records run from before this repository had private records uses it.
#
# TASK_RECORDS names the records mode of the task. It is the word after "records-mode: " in the line that
# "records.mjs mode <round folder>" of the task skill prints (AGENTS.md rule 3):
#   private        The records are the files of the record store in TASK_ROUND_DIR. The script of the task skill,
#                  TASK_SKILL_DIR/scripts/records.mjs, checks them, and then the checks below run on them too.
#                  Both variables are absolute paths. The pull request holds only the "## Gate changes" section
#                  and the owner's acceptance comment.
#   pull-request   The records are comments and a block in the body of the pull request. This is also the mode
#                  when TASK_RECORDS is not set, for the tasks that began before the private mode.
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

# The records mode, before anything is fetched. The variables also reach main's copy of this script below.
records_mode="${TASK_RECORDS:-pull-request}"
case "$records_mode" in
  pull-request)
    # The words of the refusals: where the block is, what a record is and who has it.
    block_name="the PR body"
    block_scope=", in its '## Records' block or anywhere else in the body"
    rec_word=comment
    rec_name="record comment"
    rec_owner="the PR"
    ;;
  private)
    for dir in "${TASK_ROUND_DIR:-}" "${TASK_SKILL_DIR:-}"; do
      [[ "$dir" == /* ]] && [ -d "$dir" ] || refuse_now "records mode private needs TASK_ROUND_DIR and TASK_SKILL_DIR"
    done
    block_name="the private block"
    block_scope=""
    rec_word=record
    rec_name="private record"
    rec_owner="the task"
    ;;
  *) refuse_now "TASK_RECORDS is '$records_mode', not private or pull-request" ;;
esac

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
git fetch --quiet origin "refs/heads/$branch" || refuse_now "git fetch of $branch failed"
fetched="$(git rev-parse FETCH_HEAD)"
[ "$fetched" = "$head" ] || refuse_now "the fetched branch head $fetched differs from the PR head $head"

# The body without carriage returns, as GitHub can store a body edited in the browser with CRLF line ends.
body="$(tr -d '\r' <<<"$body")"

# gh_error <file>: gh's error lines from a stderr file, joined with spaces. It leaves out gh's "hint:" blocks,
# their indented lines and empty lines.
gh_error() {
  grep -v -e '^hint:' -e '^[[:space:]]' -e '^$' "$1" | paste -sd ' ' -
}

# have_commit <sha>: true when the commit is in the clone, after one git fetch of it from origin if needed.
have_commit() {
  git cat-file -e "$1^{commit}" 2>/dev/null && return 0
  git fetch --quiet origin "$1" >/dev/null 2>&1
  git cat-file -e "$1^{commit}" 2>/dev/null
}

# The records of AGENTS.md rule 3. In the mode private they are the files of the record store, loaded below, and
# the only comment that counts is the owner's acceptance of a gate change. In the mode pull-request they are the
# "## Records" block of the pull request body and the record comments of the pull request. A record comment is
# one whose first line is a "## Spec review round ", "## Diff review round ", "## Code review", "## Code review (continued)" or "## Coordinator decisions" heading, or whose whole
# body is "Accepted by: owner <full sha>". Every other comment is ignored. A record comment counts only when
# its author is a user, not a bot, with the write, maintain or admin permission on the repository, so a
# passer-by or a bot can neither post a round nor block a merge. A 404 of the permission lookup means "not a
# collaborator", which does not count. Any other failed or unreadable gh answer refuses.
rec_tmp="$(mktemp -d "$tmp_base/merge-sh-records.XXXXXX")" || refuse_now "mktemp failed"
trap 'rm -rf "$rec_tmp"' EXIT
[ -n "$pr_host" ] && [ -n "$pr_repo" ] ||
  refuse_now "cannot read the comments of PR #$pr: no repository in the pull request URL"
if ! raw_comments="$(gh api "repos/$pr_repo/issues/$pr/comments?per_page=100" --hostname "$pr_host" --paginate \
  2>"$rec_tmp/err" </dev/null)"; then
  refuse_now "cannot read the comments of PR #$pr: $(gh_error "$rec_tmp/err")"
fi
# --paginate prints one JSON array for each page.
if ! comments="$(jq -cs '
    [.[] | if type == "array" then .[] else error("not a list") end]
    | map(if (.id | type) == "number" and (.user.login | type) == "string" and (.created_at | type) == "string"
            and (.updated_at | type) == "string" and ((.body // "") | type) == "string"
          then {id, type: (.user.type // ""), login: .user.login, created: .created_at, updated: .updated_at,
            body: ((.body // "") | gsub("\r"; "") | sub("\n$"; ""))}
          else error("a comment without its fields") end)
    | sort_by(.created, .id)' <<<"$raw_comments" 2>/dev/null)"; then
  refuse_now "the comments of PR #$pr are unreadable"
fi
comment_count="$(jq length <<<"$comments")"

# record_kind <body>: spec, diff, code, decisions or accept for a record comment, nothing for any other comment.
record_kind() {
  local first="${1%%$'\n'*}"
  case "$first" in
    "## Spec review round "*) echo spec ;;
    "## Diff review round "*) echo diff ;;
    "## Code review" | "## Code review (continued)") echo code ;;
    "## Coordinator decisions") echo decisions ;;
    *) if [[ "$1" =~ ^Accepted\ by:\ owner\ [0-9a-f]{40}$ ]]; then echo accept; fi ;;
  esac
}

# permission_of <login>: sets perm to the author's permission, with one lookup for each login, or refuses when
# gh fails. The answers are kept as "<login> <permission>" lines.
permissions=""
permission_of() {
  local login="$1"
  perm="$(awk -v l="$login" '$1 == l { print $2; exit }' <<<"$permissions")"
  [ -z "$perm" ] || return 0
  if perm="$(gh api "repos/$pr_repo/collaborators/$login/permission" --hostname "$pr_host" --jq .permission \
    2>"$rec_tmp/err" </dev/null)"; then
    case "$perm" in
      admin | maintain | write | triage | read | none) ;;
      *) refuse_now "the permission of the comment author $login is unreadable: '$perm'" ;;
    esac
  elif grep -q 'HTTP 404' "$rec_tmp/err"; then
    perm=none
  else
    refuse_now "cannot read the permission of the comment author $login: $(gh_error "$rec_tmp/err")"
  fi
  permissions+="$login $perm"$'\n'
}

# The records that count, in posting order: $rec_tmp/<n> holds the text, and the arrays hold the kind, the
# comment id or the file name in the record store, the author's permission and whether the comment was edited
# after it was posted. The last two are only read for the owner's acceptance, which is always a comment.
rec_kind=()
rec_id=()
rec_perm=()
rec_edited=()

# file_sha256 <file>: the sha256 of a file, or nothing when it cannot be read or no tool is installed.
file_sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum <"$1"
  else
    shasum -a 256 <"$1"
  fi 2>/dev/null | awk '{ print $1 }'
}

# load_store: sets block to the private block and adds each record of the record store to the arrays, after the
# script of the task skill accepted the store for the head. A record can change between that check and this
# read, so each one is copied first and the copy is compared with the sha256 of the index.
load_store() {
  local store="$TASK_ROUND_DIR/records" out status last entries want name file text kind n seq=0
  command -v node >/dev/null || refuse_now "the private records do not hold: node is not installed"
  out="$(node "$TASK_SKILL_DIR/scripts/records.mjs" check "$TASK_ROUND_DIR" --head "$head" --check-name check.sh \
    2>"$rec_tmp/err" </dev/null)"
  status=$?
  last="$(tail -n 1 <<<"$out")"
  if [ "$status" -ne 0 ] || [ "$last" != "check-records: OK $head" ]; then
    [ -n "$last" ] || last="$(grep -m 1 . "$rec_tmp/err")"
    refuse_now "the private records do not hold: ${last:-records.mjs printed nothing} (exit $status)"
  fi
  # One line "<sha256> <name>" for each record. The number of a record is its place in the index.
  if ! entries="$(jq -rs 'to_entries[] | .key as $i | .value
      | if type == "object" and .seq == $i + 1 and (.sha256 | type) == "string" and (.name | type) == "string"
          and (.sha256 | test("^[0-9a-f]{64}$")) and (.name | test("^[^/\n]+$"))
        then .sha256 + " " + .name else error("not a record entry") end' "$store/index.jsonl" 2>/dev/null)"; then
    refuse_now "the index of the private records is missing or unreadable"
  fi
  while read -r want name; do
    [ -n "$want" ] || continue
    seq=$((seq + 1))
    file="$(printf '%03d-%s' "$seq" "$name")"
    cp "$store/$file" "$rec_tmp/copy" 2>/dev/null || refuse_now "the private record $file is missing or unreadable"
    [ "$(file_sha256 "$rec_tmp/copy")" = "$want" ] ||
      refuse_now "the private record $file does not have the sha256 of the index: it is cut off or changed"
    text="$(tr -d '\r' <"$rec_tmp/copy")"
    kind="$(record_kind "$text")"
    # The owner's acceptance is a comment on the pull request, never a file.
    [ -n "$kind" ] && [ "$kind" != accept ] || continue
    n="${#rec_kind[@]}"
    printf '%s\n' "$text" >"$rec_tmp/$n"
    rec_kind+=("$kind")
    rec_id+=("$file")
    rec_perm+=(none)
    rec_edited+=(no)
  done <<<"$entries"
  block="$(tr -d '\r' 2>/dev/null <"$store/block.md")" || refuse_now "the private block, block.md, is missing or unreadable"
}

if [ "$records_mode" = private ]; then
  load_store
else
  block="$body"
fi

for ((i = 0; i < comment_count; i++)); do
  c_body="$(jq -r --argjson i "$i" '.[$i].body' <<<"$comments")"
  kind="$(record_kind "$c_body")"
  [ -n "$kind" ] || continue
  [ "$records_mode" != private ] || [ "$kind" = accept ] || continue
  [ "$(jq -r --argjson i "$i" '.[$i].type' <<<"$comments")" = "User" ] || continue
  login="$(jq -r --argjson i "$i" '.[$i].login' <<<"$comments")"
  permission_of "$login"
  case "$perm" in
    admin | maintain | write) ;;
    *) continue ;;
  esac
  n="${#rec_kind[@]}"
  printf '%s\n' "$c_body" >"$rec_tmp/$n"
  rec_kind+=("$kind")
  rec_id+=("$(jq -r --argjson i "$i" '.[$i].id' <<<"$comments")")
  rec_perm+=("$perm")
  rec_edited+=("$(jq -r --argjson i "$i" '.[$i] | if .updated == .created then "no" else "yes" end' <<<"$comments")")
done

# In the mode private, the pull request body is a plain description (AGENTS.md rule 7): no line of the block and no
# heading of a record. The pattern has the exact headings of AGENTS.md rule 3, because a plain heading such as
# "## Follow-ups for the range" must pass. The record script also accepts a longer heading of that kind.
if [ "$records_mode" = private ]; then
  record_headings='## ((Spec|Diff) review round .*|(Records|Follow-ups|Code review|Code review \(continued\)|Coordinator decisions)[[:space:]]*$)'
  body_line="$(grep -m 1 -E "^($record_headings|(Spec review|Spec verdict|Diff verdict|Last reviewed head|Reviewed head|Final verdict|Blocking issues|Task process|check\.sh):)" <<<"$body")"
  [ -z "$body_line" ] ||
    refuse_later "the PR body has the records line '$body_line', but the records of this task are private (AGENTS.md rule 7)"
fi

# Rule 7: the block has the exact PASS line for the head commit.
if ! grep -qx "check.sh: PASS $head" <<<"$block"; then
  refuse_later "$block_name has no line 'check.sh: PASS $head' (AGENTS.md rule 7)"
fi

# rounds_of <kind>: the indexes of the records of one kind, in posting order.
rounds_of() {
  local n
  for n in "${!rec_kind[@]}"; do
    if [ "${rec_kind[$n]}" = "$1" ]; then echo "$n"; fi
  done
}

# last_verdict <n>: the last "Final verdict:" line of a record.
last_verdict() {
  grep -E '^Final verdict: ' "$rec_tmp/$1" | tail -n 1
}

# reviewed_head <n>: the sha of the one "Reviewed head: <full sha>" line of a record, or nothing.
reviewed_head() {
  local found
  found="$(grep -E '^Reviewed head: ' "$rec_tmp/$1")"
  if [[ "$found" =~ ^Reviewed\ head:\ ([0-9a-f]{40})$ ]]; then echo "${BASH_REMATCH[1]}"; fi
}

# block_value <label>: sets bv to the value of the one "<label>: " line of the whole block, or refuses. In
# the mode pull-request, the block is the whole body.
block_value() {
  local found count
  bv=""
  found="$(grep -E "^$1: " <<<"$block")"
  count="$(grep -c . <<<"$found")"
  if [ "$count" != 1 ]; then
    refuse_later "$block_name needs exactly one '$1:' line, found $count$block_scope (AGENTS.md rule 3)"
    return 1
  fi
  bv="${found#"$1: "}"
}

# Rule 4, the verdict rule, on every spec and diff round that counts: the reviewer's answer starts at
# the first non-blank line after the heading and its "Round date:" or "Reviewed head:" line. When that line is
# [✅ LGTM], the last "Final verdict:" line is "Final verdict: LGTM", otherwise it is not.
LGTM_LINE='[✅ LGTM]'
for n in $(rounds_of spec) $(rounds_of diff); do
  heading="$(head -n 1 "$rec_tmp/$n")"
  if ! [[ "$heading" =~ ^##\ Spec\ review\ round\ [1-9][0-9]*$ ||
    "$heading" =~ ^##\ Diff\ review\ round\ [1-9][0-9]*(\ \((decision|fix-diff|rebase)\))?$ ]]; then
    refuse_later "the $rec_name ${rec_id[$n]} has the heading '$heading', not a round heading of AGENTS.md rule 4"
    continue
  fi
  first="$(awk 'NR == 1 { next } /^(Round date|Reviewed head): / || !NF { next } { print; exit }' "$rec_tmp/$n")"
  verdict="$(last_verdict "$n")"
  if [ -z "$verdict" ]; then
    refuse_later "the round $rec_word '$heading' (${rec_id[$n]}) has no 'Final verdict:' line (AGENTS.md rule 4)"
  elif [ "$first" = "$LGTM_LINE" ] && [ "$verdict" != "Final verdict: LGTM" ]; then
    refuse_later "the round $rec_word '$heading' (${rec_id[$n]}) opens with $LGTM_LINE but ends with '$verdict' (AGENTS.md rule 4)"
  elif [ "$first" != "$LGTM_LINE" ] && [ "$verdict" = "Final verdict: LGTM" ]; then
    refuse_later "the round $rec_word '$heading' (${rec_id[$n]}) does not open with $LGTM_LINE but ends with 'Final verdict: LGTM' (AGENTS.md rule 4)"
  fi
done

# Rule 3: the spec review.
spec_lines="$(grep -cE '^Spec review: (required|not required)$' <<<"$block")"
[ "$spec_lines" = "1" ] ||
  refuse_later "$block_name needs exactly one 'Spec review:' line, found $spec_lines$block_scope (AGENTS.md rule 3)"
if block_value "Spec verdict"; then
  if grep -qx 'Spec review: required' <<<"$block"; then
    last_spec="$(rounds_of spec | tail -n 1)"
    case "$bv" in
      "Final verdict: LGTM" | "Final verdict: known risks")
        if [ -z "$last_spec" ]; then
          refuse_later "$rec_owner has no '## Spec review round' $rec_word, and $block_name says the spec review is required (AGENTS.md rule 3)"
        elif [ "$(last_verdict "$last_spec")" != "$bv" ]; then
          refuse_later "$block_name says 'Spec verdict: $bv', but the last spec round $rec_word ends with '$(last_verdict "$last_spec")'"
        elif [ "$bv" = "Final verdict: known risks" ] && ! grep -q '^### Known risks' "$rec_tmp/$last_spec"; then
          refuse_later "the last spec round ends with known risks, but its $rec_word has no '### Known risks' section (AGENTS.md rule 14)"
        fi
        ;;
      *) refuse_later "the spec verdict of $block_name is '$bv', not 'Final verdict: LGTM' or 'Final verdict: known risks'" ;;
    esac
  elif [ "$bv" != none ]; then
    refuse_later "the spec review is not required, so $block_name says 'Spec verdict: none', not 'Spec verdict: $bv'"
  fi
fi

# Rule 3 and 5: the diff review. Records commits no longer exist, so the last reviewed head is the PR head.
last_diff="$(rounds_of diff | tail -n 1)"
last_reviewed=""
if block_value "Last reviewed head"; then
  last_reviewed="$bv"
  [ "$last_reviewed" = "$head" ] ||
    refuse_later "the last reviewed head $last_reviewed of $block_name is not the PR head $head (AGENTS.md rule 5)"
fi
if block_value "Diff verdict"; then
  if [ "$bv" != "Final verdict: LGTM" ]; then
    refuse_later "the diff verdict of $block_name is '$bv', not 'Final verdict: LGTM'"
  elif [ -z "$last_diff" ]; then
    refuse_later "$rec_owner has no '## Diff review round' $rec_word (AGENTS.md rule 3)"
  elif [ "$(last_verdict "$last_diff")" != "$bv" ]; then
    refuse_later "$block_name says 'Diff verdict: $bv', but the last diff round $rec_word ends with '$(last_verdict "$last_diff")'"
  fi
fi
if [ -n "$last_diff" ]; then
  reviewed="$(reviewed_head "$last_diff")"
  if [ -z "$reviewed" ]; then
    refuse_later "the last diff round $rec_word has no one 'Reviewed head: <full sha>' line (AGENTS.md rule 4)"
  elif [ -n "$last_reviewed" ] && [ "$reviewed" != "$last_reviewed" ]; then
    refuse_later "the last diff round $rec_word reviewed $reviewed, but $block_name says 'Last reviewed head: $last_reviewed'"
  fi
fi

# Rule 3: the task process. One "Task process: <source>@<full sha>" line names the version of the task process
# that built the pull request. <source> is the name of this repository, from the pull request URL, or skills,
# the global skills repository; any other source refuses. For the name of this repository, the sha is a commit
# on main: any other answer of git merge-base --is-ancestor, also for a sha that is no commit, refuses.
if block_value "Task process"; then
  if ! [[ "$bv" =~ ^([a-z0-9._-]+)@([0-9a-f]{40})$ ]]; then
    refuse_later "$block_name says 'Task process: $bv', not '<source>@<full sha>' (AGENTS.md rule 3)"
  elif [ "${BASH_REMATCH[1]}" = "${pr_repo#*/}" ]; then
    process_sha="${BASH_REMATCH[2]}"
    git merge-base --is-ancestor "$process_sha" "$main_sha" 2>/dev/null ||
      refuse_later "$block_name says 'Task process: $bv', but $process_sha is not a commit on main of $pr_repo (AGENTS.md rule 3)"
  elif [ "${BASH_REMATCH[1]}" != skills ]; then
    refuse_later "$block_name says 'Task process: $bv', but its source is neither ${pr_repo#*/}, the repository of the pull request, nor skills (AGENTS.md rule 3)"
  fi
fi

# Rule 3: the code review. The last "Blocking issues:" line of the code review records counts.
code_rounds="$(rounds_of code)"
first_code="$(head -n 1 <<<"$code_rounds")"
if [ -z "$code_rounds" ] || [ "$(head -n 1 "$rec_tmp/$first_code")" != "## Code review" ]; then
  refuse_later "$rec_owner has no '## Code review' $rec_word (AGENTS.md rule 3)"
else
  blocking=""
  for n in $code_rounds; do
    line="$(grep -E '^Blocking issues: ' "$rec_tmp/$n" | tail -n 1)"
    [ -z "$line" ] || blocking="$line"
  done
  [ "$blocking" = "Blocking issues: none" ] ||
    refuse_later "the last 'Blocking issues:' line of the code review ${rec_word}s is '$blocking', not 'Blocking issues: none'"
fi
if block_value "Blocking issues"; then
  [ "$bv" = none ] || refuse_later "$block_name says 'Blocking issues: $bv', not 'Blocking issues: none'"
fi

# The gate files: the integration check on a pull request runs the pull request's own copy of the workflow and
# its scripts, so a pull request that changes them can weaken the check that judges it. A change to any of
# them, compared with main, needs one "## Gate changes" section in the PR body that names each changed file in
# backticks, and the owner's acceptance (AGENTS.md rule 8): a comment whose whole body is "Accepted by: owner
# <full sha>", posted by an author with the admin permission and never edited, where the gate files' diff from
# the merge base to <sha> is the same patch as their diff from the merge base to the head. So a clean rebase
# keeps the acceptance, and any change to a gate file needs a new one. The code under test, such as the test
# files and the Cargo manifests, is not a gate file: the diff and code reviews cover it.
gate_files=(.github/workflows/integration.yml scripts/check-integration.sh scripts/lib/git-env.sh)
head_patch=""

# gate_patch <sha>: the patch id of the gate files' diff from the merge base of main and <sha> to <sha>, with
# whitespace kept (--verbatim), or nothing for an empty diff.
gate_patch() {
  local mb
  mb="$(git merge-base "$main_sha" "$1" 2>/dev/null)" || return 1
  git diff --no-renames "$mb" "$1" -- "${gate_files[@]}" | git patch-id --verbatim | awk '{ print $1 }'
}

if ! gate_changed="$(git diff --name-only --no-renames "$main_sha" "$head" -- "${gate_files[@]}")"; then
  refuse_later "git diff of the gate files between main and the PR head failed"
elif [ -n "$gate_changed" ]; then
  gate_list="$(paste -sd ' ' - <<<"$gate_changed")"
  # The diff compares the head with main, not with the merge base, so a branch that is behind a gate change on
  # main differs from main too. The refusal names both causes.
  gate_why="the gate files $gate_list differ between main and the PR head (the PR changed them, or main changed them after the branch started, which a rebase fixes, AGENTS.md rule 6)"
  # An empty gate diff from the merge base to the head means that only main changed the gate files.
  head_patch="$(gate_patch "$head")"
fi
if [ -n "$gate_changed" ] && [ -z "$head_patch" ]; then
  refuse_later "$gate_why, and the PR itself does not change them, so no acceptance can match: rebase the branch on main (AGENTS.md rule 6)"
elif [ -n "$gate_changed" ]; then
  # Reads the PR body line by line, as CommonMark does:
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
    END { if (fence != "") print "OPEN" }' <<<"$body")"
  # Only lines outside fenced code blocks name a file.
  gate_text="$(sed -n 's/^T //p' <<<"$gate_read")"
  gate_sections="$(grep -cx S <<<"$gate_read")"
  if grep -qx OPEN <<<"$gate_read"; then
    refuse_later "$gate_why, and the PR body ends inside a fenced code block, so its '## Gate changes' section cannot be read (AGENTS.md rule 8)"
  elif [ "$gate_sections" -eq 0 ]; then
    refuse_later "$gate_why, and the PR body has no '## Gate changes' section (AGENTS.md rule 8)"
  elif [ "$gate_sections" -gt 1 ]; then
    refuse_later "$gate_why, and the PR body has $gate_sections '## Gate changes' sections, not one (AGENTS.md rule 8)"
  else
    unnamed=()
    while IFS= read -r file; do
      grep -qF "\`$file\`" <<<"$gate_text" || unnamed+=("$file")
    done <<<"$gate_changed"
    [ "${#unnamed[@]}" -eq 0 ] || refuse_later "the '## Gate changes' section of the PR body does not name the changed gate files ${unnamed[*]} (AGENTS.md rule 8)"
  fi
  # The owner's acceptance.
  accepted=""
  why=()
  for n in $(rounds_of accept); do
    sha="$(sed 's/^Accepted by: owner //' "$rec_tmp/$n")"
    if [ "${rec_perm[$n]}" != admin ]; then
      why+=("comment ${rec_id[$n]}: the author has the ${rec_perm[$n]} permission, not admin")
    elif [ "${rec_edited[$n]}" != no ]; then
      why+=("comment ${rec_id[$n]}: edited after it was posted")
    elif ! have_commit "$sha"; then
      why+=("comment ${rec_id[$n]}: the commit $sha is not available")
    elif [ "$(gate_patch "$sha")" != "$head_patch" ]; then
      why+=("comment ${rec_id[$n]}: the gate files changed after $sha")
    else
      accepted="$sha"
      break
    fi
  done
  if [ -z "$accepted" ]; then
    if [ "${#why[@]}" -eq 0 ]; then
      refuse_later "$gate_why, and no comment 'Accepted by: owner <full sha>' accepts them (AGENTS.md rule 8)"
    else
      refuse_later "$gate_why, and no comment 'Accepted by: owner <full sha>' accepts the head's gate diff: $(printf '%s; ' "${why[@]}" | sed 's/; $//') (AGENTS.md rule 8)"
    fi
  fi
fi

# range_jobs <run id>: what the range jobs of an integration run say. The run has one job "range (<leg>)" for
# each leg, and the job integration follows them. A failed leg cancels the others, so for minutes a failed run
# can be unfinished with no job integration. Prints one word:
#   failed  a range job ended with another conclusion than success, cancelled or skipped
#   open    no range job failed, and the job integration has not ended, also when only the job plan is there
#   closed  no range job failed, and the job integration has ended
#   none    the run has no range job and no job plan, as a run from before the split into legs, or one with no
#           job yet
# or "unreadable" with the reason. Only the jobs of the newest attempt of the run count.
range_jobs() {
  local err out msg
  err="$(mktemp "$tmp_base/merge-sh-gh.XXXXXX")" || {
    echo "unreadable (mktemp failed)"
    return
  }
  if ! out="$(gh api "repos/$pr_repo/actions/runs/$1/jobs?filter=latest&per_page=100" --hostname "$pr_host" \
    2>"$err" </dev/null)"; then
    msg="$(gh_error "$err")"
    rm -f "$err"
    echo "unreadable (gh api: $msg)"
    return
  fi
  rm -f "$err"
  jq -er '
    if (.jobs | type) != "array" or .total_count != (.jobs | length) then error("not every job") else .jobs end
    | map(if (.name | type) == "string" and (.status | type) == "string" then . else error("a job without its fields") end)
    | (map(select(.name | test("^range( \\(|$)")))) as $range
    | if ($range | length) == 0 and all(.[]; .name != "plan") then "none"
      elif any($range[]; .status == "completed" and
        (.conclusion | . != "success" and . != "cancelled" and . != "skipped")) then "failed"
      elif any(.[]; .name == "integration" and .status == "completed") then "closed"
      else "open" end' <<<"$out" 2>/dev/null || echo "unreadable"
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
# The job integration runs also after its run was cancelled, and then fails because a leg was cancelled. GitHub
# gives such a run the conclusion cancelled. So a FAILURE of a run with that conclusion reads as CANCELLED when
# none of its range jobs failed.
integration_state() {
  local err checks ids id run msg legs
  local runs=" " cancelled=" "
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
    if ! run="$(gh api "repos/$pr_repo/actions/runs/$id" --hostname "$pr_host" \
      --jq '.path + " " + .head_sha + " " + (.conclusion // "none")' 2>"$err" </dev/null)"; then
      msg="$(gh_error "$err")"
      rm -f "$err"
      echo "unreadable (gh api: $msg)"
      return
    fi
    [ "${run% *}" = ".github/workflows/integration.yml $head" ] || continue
    runs+="$id "
    [ "${run##* }" = cancelled ] || continue
    legs="$(range_jobs "$id")"
    case "$legs" in
      closed) cancelled+="$id " ;;
      unreadable*)
        rm -f "$err"
        echo "$legs"
        return
        ;;
    esac
  done < <(sort -u <<<"$ids")
  rm -f "$err"
  jq -r --arg runs "$runs" --arg cancelled "$cancelled" '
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
      | .started = started
      | if .state == "FAILURE" and ($cancelled | contains(" " + $id + " ")) then .state = "CANCELLED" else . end]
    | if ($unlinked | length) > 0 then $unlinked | unique | map(. + " (no run link)") | join(" and ")
      elif length == 0 then "MISSING"
      else group_by(.event // "")
        | map((map(.started) | max) as $newest | map(select(.started == $newest) | .state))
        | add
        | if all(. == "SUCCESS") then "SUCCESS" else map(select(. != "SUCCESS")) | unique | join(" and ") end
      end' <<<"$checks" 2>/dev/null || echo "unreadable"
}

# The carry of AGENTS.md rule 8: a passing integration run on an old head counts for a head that
# scripts/rebase-clean.sh made from it by a clean rebase. The text of its "## Diff review round N (rebase)"
# record only names the commits: the script recomputes the clean claim, the gate files and the old run. The
# reviewed code of the old head stays a check of the review rounds (rule 6).
# The patterns of scripts/rebase-clean.sh, copied because the copy on main runs from a temporary file and cannot
# source another file. scripts/tests/test_merge_carry.sh checks that the two copies are the same.
PAIR_RE='^ *([0-9]+|-): +[0-9a-f-]+ [<>] '
CHANGED_RE='^ {4}[-+]([-+]| ## )'
carry_max=10

# carry_eligible <state>: true when every part of an integration state joined with " and " is no evidence
# against the head: no run, or a run that has not finished or was cancelled. UNFINISHED is the state of
# newer_run.
carry_eligible() {
  local rest="$1" part
  while :; do
    part="${rest%% and *}"
    part="${part% (no run link)}"
    case "$part" in
      MISSING | PENDING | QUEUED | IN_PROGRESS | WAITING | REQUESTED | EXPECTED | CANCELLED | UNFINISHED) ;;
      *) return 1 ;;
    esac
    [ "$rest" != "${rest#* and }" ] || return 0
    rest="${rest#* and }"
  done
}

# integration_runs <sha>: the runs of .github/workflows/integration.yml on a commit, as a JSON list of the
# event, the start time (.started), the verdict, whether it was cancelled and has ended (.cancelled) and the
# range_jobs word (.legs) of each run, or "unreadable" with
# the reason. The verdict is success, failure or unfinished (queued, running or cancelled). A run that is
# unfinished with a failed range job has the verdict failure. The jobs are read for unfinished runs only: the
# conclusion of the others covers every job, and their word is closed.
integration_runs() {
  local sha="$1" err out msg list id legs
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
  if ! list="$(jq -ce --arg sha "$sha" '
    def started:
      if (.run_started_at // "") == "" then infinite
      else .run_started_at | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601 end;
    def verdict:
      if .status != "completed" then "unfinished"
      elif .conclusion == "success" then "success"
      elif .conclusion == "cancelled" then "unfinished"
      else "failure" end;
    [.workflow_runs[] | select(.path == ".github/workflows/integration.yml" and .head_sha == $sha)
      | {id: (.id | tostring), event: (.event // ""), started: started, verdict: verdict,
          cancelled: (.status == "completed" and .conclusion == "cancelled"), legs: "closed"}]' \
    <<<"$out" 2>/dev/null)"; then
    echo "unreadable"
    return
  fi
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    legs="$(range_jobs "$id")"
    case "$legs" in
      unreadable*)
        echo "$legs"
        return
        ;;
    esac
    list="$(jq -c --arg id "$id" --arg legs "$legs" 'map(if .id == $id then .legs = $legs
      | if $legs == "failed" then .verdict = "failure" else . end else . end)' <<<"$list")"
  done < <(jq -r '.[] | select(.verdict == "unfinished") | .id' <<<"$list")
  printf '%s\n' "$list"
}

# newer_run: a run on the head that the check integration does not show, because its job integration does not
# exist until its legs have ended: the check then still has the result of an older run. Of the newest run of each
# event, prints failed when a range job failed, open when the job integration has not ended, nothing otherwise,
# or "unreadable" with the reason.
newer_run() {
  local list
  list="$(integration_runs "$head")"
  case "$list" in
    unreadable*)
      echo "$list"
      return
      ;;
  esac
  jq -r 'group_by(.event) | map((map(.started) | max) as $newest | map(select(.started == $newest) | .legs)) | add // []
    | if any(. == "failed") then "failed" elif any(. == "open") then "open" else "" end' <<<"$list" 2>/dev/null ||
    echo "unreadable"
}

# run_word, for jq: one word for a list of runs that integration_runs printed. failure when one of them failed,
# success when each of them succeeded, cancelled when one of them was cancelled and has ended, unfinished otherwise.
run_word='def run_word:
  if any(.[]; .verdict == "failure") then "failure" elif all(.[]; .verdict == "success") then "success"
  elif any(.[]; .cancelled) then "cancelled" else "unfinished" end;'

# old_run_state <sha>: the newest runs of .github/workflows/integration.yml on a commit, one for each event:
# success when each of them succeeded, failure when one of them completed with another conclusion than success
# or cancelled or has a failed range job, none when the commit has no run, cancelled when one of them was cancelled
# and has ended, unfinished otherwise (queued or running), or "unreadable" with the reason. Runs that tie on the newest start time all count, and a run with no start time
# counts as the newest. With "finished" as the second argument, only the finished runs count: runs that have not
# finished or were cancelled are left out, so a newer cancelled run does not hide an older failed one.
old_run_state() {
  local list
  list="$(integration_runs "$1")"
  case "$list" in
    unreadable*)
      echo "$list"
      return
      ;;
  esac
  jq -r --arg finished "${2:-}" "$run_word"'
    map(select($finished != "finished" or .verdict != "unfinished"))
    | if length == 0 then "none"
      else group_by(.event)
        | map((map(.started) | max) as $newest | map(select(.started == $newest)))
        | add | run_word
      end' <<<"$list" 2>/dev/null || echo "unreadable"
}

# round_sha <section> <label>: the sha of the one line "*   <label>: <sha>" of a round, or nothing.
round_sha() {
  local found re="^\\*   $2: ([0-9a-f]{40})$"
  found="$(grep -E "^\\*   $2:" <<<"$1")"
  [ "$(grep -c . <<<"$found")" = 1 ] && [[ "$found" =~ $re ]] && echo "${BASH_REMATCH[1]}"
}

# carry: follows the chain of clean rebases back from the head, at most carry_max hops, to an old head whose
# newest integration runs passed. On success it fills carry_lines with one line for each hop, from the head
# back. Otherwise it sets carry_reason and fails.
carry_lines=()
carry_reason=""
# The commit whose integration run counts: the head, or the old head that the carry ends at.
counted="$head"
carry() {
  local h="$head" hop rn n section rv_lines first ob oh nb nh nbase rd old_count new_count state
  local hops=()
  # 0. Every finished run on the head counts: gh pr checks keeps only the newest entry of each event, and an
  # entry with no run link can hide the real run, so a failed run on the head ends the carry, also when a newer
  # run on the head is cancelled or has not finished. A run with a failed range job counts as failed before it
  # has finished.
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
    # 1. The round of h, a (rebase) round that scripts/rebase-clean.sh posted: on the first hop the last diff
    # round, on a later hop the newest (rebase) round whose "New head:" is h.
    rn=""
    if [ "$hop" -eq 1 ]; then
      if [ -n "$last_diff" ] && [[ "$(head -n 1 "$rec_tmp/$last_diff")" =~ ^##\ Diff\ review\ round\ [0-9]+\ \(rebase\)$ ]]; then
        rn="$last_diff"
      else
        carry_reason="the last diff round $rec_word is not a (rebase) round"
        return 1
      fi
    else
      for n in $(rounds_of diff); do
        if [[ "$(head -n 1 "$rec_tmp/$n")" =~ ^##\ Diff\ review\ round\ [0-9]+\ \(rebase\)$ ]] &&
          [ "$(round_sha "$(cat "$rec_tmp/$n")" "New head")" = "$h" ]; then
          rn="$n"
        fi
      done
      if [ -z "$rn" ]; then
        carry_reason="no (rebase) round $rec_word names $h as its new head"
        return 1
      fi
    fi
    section="$(cat "$rec_tmp/$rn")"
    rv_lines="$(grep -E '^Reviewed head: ' <<<"$section")"
    first="$(awk '/^Reviewed head: / { found = 1; next } found && NF { print; exit }' <<<"$section")"
    ob="$(round_sha "$section" "Old base")"
    oh="$(round_sha "$section" "Old head")"
    nb="$(round_sha "$section" "New base")"
    nh="$(round_sha "$section" "New head")"
    if ! [[ "$rv_lines" =~ ^Reviewed\ head:\ [0-9a-f]{40}$ ]] || [ "$first" != "[✅ LGTM]" ] ||
      ! grep -q '^scripts/rebase-clean.sh checked the clean claim' <<<"$section" ||
      [ -z "$ob" ] || [ -z "$oh" ] || [ -z "$nb" ] || [ -z "$nh" ] || [ "$nh" != "${rv_lines#Reviewed head: }" ]; then
      carry_reason="the (rebase) round $rec_word ${rec_id[$rn]} is not a round of scripts/rebase-clean.sh"
      return 1
    fi
    # 2. The round's new head is h: records commits no longer exist, so nothing changed after the round (rule 5).
    if [ "$nh" != "$h" ]; then
      carry_reason="the (rebase) round $rec_word ${rec_id[$rn]} names the new head $nh, not $h"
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
    # 5. The clean claim of rule 6, as scripts/rebase-clean.sh checks it. git range-diff leaves merge commits out,
    # so a merge commit in either range ends the carry.
    if [ "$(git rev-list --merges --count "$ob..$oh")" != 0 ] || [ "$(git rev-list --merges --count "$nb..$nh")" != 0 ]; then
      carry_reason="merge commit"
      return 1
    fi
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
        counted="$oh"
        return 0
        ;;
      none | unfinished | cancelled) h="$oh" ;;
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

# whole_run <sha>: whether the newest integration runs on a commit, one for each event, had every range case, or were
# for a light change. The job passed of the workflow says so in its name. Prints nothing when each did, or
# "<run id> <reason>" for one that did not, with "-" for an id that is not known.
whole_run() {
  local list ids id out
  list="$(integration_runs "$1")"
  if ! ids="$(jq -er 'group_by(.event) | map((map(.started) | max) as $newest | map(select(.started == $newest) | .id))
    | add // [] | if length == 0 then error("no run") else .[] end' <<<"$list" 2>/dev/null)"; then
    echo "- the integration runs on $1 cannot be read"
    return
  fi
  while IFS= read -r id; do
    if ! out="$(gh api "repos/$pr_repo/actions/runs/$id/jobs?filter=latest&per_page=100" --hostname "$pr_host" \
      2>/dev/null </dev/null)"; then
      echo "$id its jobs cannot be read"
      return
    fi
    if ! jq -e '.total_count == (.jobs | length) and any(.jobs[]; .conclusion == "success"
      and (.name | test("^(every case passed on [0-9a-f]{40}|no range: light)$")))' <<<"$out" >/dev/null 2>&1; then
      echo "$id it does not say that every range case passed"
      return
    fi
  done <<<"$ids"
}

# Once main has .github/workflows/integration.yml, the integration workflow must pass on the head commit, or on the old head of a chain of clean
# rebases that ends at the head (the carry above). --check-only skips this rule: GitHub's merge queue requires
# the integration check by name.
if [ "$mode" != "check-only" ] && git cat-file -e "$main_sha:.github/workflows/integration.yml" 2>/dev/null; then
  integration="$(integration_state)"
  [ -n "$integration" ] || integration="unreadable"
  # The success can be that of an older run on the head, or of an older attempt of the same run.
  if [ "$integration" = "SUCCESS" ]; then
    newer="$(newer_run)"
    case "$newer" in
      "") ;;
      failed) integration="SUCCESS, but a range job of the newest run failed" ;;
      open) integration="UNFINISHED" ;;
      *) integration="$newer" ;;
    esac
  fi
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
# On a pull request, the workflow integration can leave out the range cases that the change cannot affect, because the
# merge queue runs all of them. Without a queue, nothing does, so the run that counts must have had them all. The
# workflow asks for the queue too, so a new start of the run then runs everything.
if [ "$queue" = "none" ] && git cat-file -e "$main_sha:.github/workflows/integration.yml" 2>/dev/null; then
  not_whole="$(whole_run "$counted")"
  if [ -n "$not_whole" ]; then
    refuse_now "main has no merge queue, and the integration run ${not_whole%% *} on $counted does not count: ${not_whole#* }. Start it again with gh run rerun: without a queue, it runs every case"
  fi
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
# Two hours: the pull request can wait for its own range, then for the queue, then for a second build there after
# the queue dropped one ahead of it.
wait_limit="${MERGE_SH_QUEUE_WAIT:-7200}"
if [ "$queue" = "queue" ] && ! { [[ "$poll" =~ ^[0-9]+$ ]] && [[ "$wait_limit" =~ ^[0-9]+$ ]]; }; then
  refuse_now "MERGE_SH_QUEUE_POLL and MERGE_SH_QUEUE_WAIT must be whole numbers of seconds"
fi

"${merge_cmd[@]}" || { echo "ERROR: gh pr merge failed"; exit 1; }

# auto_merge_off: turns auto-merge off for the pull request, and sets auto_note to the end of the ERROR line. With
# auto-merge on, GitHub could merge a later push whose records nobody checked.
auto_merge_off() {
  auto_note="auto-merge is off"
  gh pr merge "$pr" --disable-auto </dev/null || auto_note="auto-merge is still on"
}

if [ "$queue" = "queue" ]; then
  echo "merge.sh: PR #$pr added to the merge queue, waiting for the queue to merge it"
  # shellcheck disable=SC2016 # GraphQL variables, not shell variables.
  pr_query='query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $number) { state isInMergeQueue autoMergeRequest { enabledAt } mergeCommit { oid } } } }'
  start=$SECONDS
  failed_polls=0
  out_polls=0
  merge_commit=""
  p_queued=""
  p_auto=""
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
          # Auto-merge waits for the required checks of the head. They never pass when the head's own range failed
          # or was cancelled, unless somebody starts it again.
          if [ "$p_queued" = "false" ] && [ "$p_auto" = "auto" ]; then
            ended=""
            case "$(old_run_state "$head")" in
              failure) ended="failed" ;;
              cancelled) ended="was cancelled" ;;
            esac
            if [ -n "$ended" ]; then
              auto_merge_off
              echo "ERROR: the integration run of PR #$pr $ended on $head before the merge queue took it, $auto_note"
              exit 1
            fi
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
      auto_note=""
      if [ "$p_queued" = "false" ] && [ "$p_auto" = "auto" ]; then
        auto_merge_off
      fi
      echo "ERROR: merge queue wait timed out for PR #$pr after $wait_limit seconds${auto_note:+, $auto_note}"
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

# queue_integration_run <merge commit>: the state of the newest merge_group run of
# .github/workflows/integration.yml on the merge commit: success, failure, cancelled, unfinished,
# missing, or "unreadable" with the reason. While main does not require the check integration, GitHub merges before
# the run has ended. So an unfinished run is read again, for up to MERGE_SH_QUEUE_WAIT seconds. A missing or
# unreadable one is read up to 5 times in a row.
queue_integration_run() {
  local list run_state start=$SECONDS bad=0
  while :; do
    list="$(integration_runs "$1")"
    case "$list" in
      unreadable*) run_state="$list" ;;
      *)
        run_state="$(jq -r "$run_word"'map(select(.event == "merge_group"))
          | if length == 0 then "missing"
            else (map(.started) | max) as $newest | map(select(.started == $newest)) | run_word
            end' <<<"$list" 2>/dev/null)" || run_state="unreadable"
        ;;
    esac
    case "$run_state" in
      success | failure | cancelled) break ;;
      unfinished) bad=0 ;;
      *) bad=$((bad + 1)) ;;
    esac
    [ "$bad" -lt 5 ] && [ $((SECONDS - start)) -lt "$wait_limit" ] || break
    sleep "$poll"
  done
  echo "$run_state"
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
# The integration workflow has no run on main, so the run of the merge queue on the merge commit is the proof that
# the range passed on what is now on main. It also shows when integration is no required check of main any more.
if [ "$queue" = "queue" ] && git cat-file -e "$main_sha:.github/workflows/integration.yml" 2>/dev/null; then
  echo "merge.sh: PR #$pr is merged as $merge_commit, reading its integration run in the merge queue"
  queue_state="$(queue_integration_run "$merge_commit")"
  if [ "$queue_state" != "success" ]; then
    echo "ERROR: PR #$pr is merged, but the integration run of the merge queue on $merge_commit is $queue_state"
    exit 1
  fi
  echo "integration: SUCCESS in the merge queue on $merge_commit"
fi
echo "merge.sh: merged PR #$pr as $merge_commit"
