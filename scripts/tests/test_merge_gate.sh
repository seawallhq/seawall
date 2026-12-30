#!/usr/bin/env bash
# Tests the gate-file rule of scripts/merge.sh: a pull request that changes .github/workflows/integration.yml,
# scripts/check-integration.sh, or scripts/lib/git-env.sh needs a "## Gate changes" section in its body that
# names each changed file, and a comment "Accepted by: owner <full sha>" of an admin, never edited, whose sha has
# the same gate diff from its merge base as the head. It uses a stand-in gh (scripts/tests/lib/pr_records.sh
# answers the comments and the permissions) and a fixture repository whose origin is a local bare repository,
# so it needs neither GitHub nor the network. The fixture's main has this tree's scripts/merge.sh and the gate
# files, so merge.sh runs its own copy. Every case runs with --dry-run, and every other merge rule holds, so the
# gate-file rule alone decides the result. One case also tests the draft refusal: the stand-in gh reports the
# pull request as a draft when IS_DRAFT is true.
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

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-gate-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh" GH_RECORDS="$tmp/records"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

bare_origin "$tmp/origin.git" || exit 1
work="$tmp/work"
git init -q -b main "$work" || exit 1
mkdir -p "$work/scripts/lib" "$work/.github/workflows"
cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
echo "name: integration" >"$work/.github/workflows/integration.yml"
echo "echo integration" >"$work/scripts/check-integration.sh"
echo "clear_git_repo_env() { :; }" >"$work/scripts/lib/git-env.sh"
echo "other" >"$work/other.txt"
git -C "$work" add -A && git -C "$work" commit -qm "main" || exit 1
git -C "$work" remote add origin "$tmp/origin.git"
git -C "$work" push -q origin main || exit 1

bin="$tmp/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
# Every pull request is open, not a draft unless IS_DRAFT is true, on the branch of the current case, with a
# passing integration run, run 1.
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg branch "$BRANCH" --argjson draft "${IS_DRAFT:-false}" \
      --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", isDraft: $draft, baseRefName: "main",
      headRefName: $branch, headRefOid: $head, body: $body, url: "https://github.com/o/real/pull/1"}'
    ;;
  "pr checks")
    echo '[{"name":"integration","state":"SUCCESS","bucket":"pass","startedAt":"2026-12-01T10:00:00Z","workflow":"integration","event":"pull_request","link":"https://github.com/o/real/actions/runs/1/job/5"}]'
    ;;
  "api repos/o/real/actions/runs/1/jobs?"*)
    echo '{"total_count":1,"jobs":[{"name":"every case passed on aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"completed","conclusion":"success"}]}'
    ;;
  "api repos/o/real/actions/runs/1") echo ".github/workflows/integration.yml $HEAD_SHA success" ;;
  "api repos/o/real/actions/workflows/integration.yml/runs?"*)
    jq -n --arg head "$HEAD_SHA" '{total_count: 1, workflow_runs: [{id: 1, event: "pull_request",
      path: ".github/workflows/integration.yml", head_sha: $head, status: "completed", conclusion: "success",
      run_started_at: "2026-12-01T10:00:00Z"}]}'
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
chmod +x "$bin/gh"

failures=0
case_no=0

# start_case: makes the branch task/t-<n> from main for the next case. The case then changes the work tree.
start_case() {
  case_no=$((case_no + 1))
  git -C "$work" checkout -q -B "task/t-$case_no" main || exit 1
}

# commit_change: commits the work tree change and prints the new head.
commit_change() {
  git -C "$work" add -A && git -C "$work" commit -qm "change" >/dev/null || exit 1
  git -C "$work" rev-parse HEAD
}

# expect <name> <body extra> <accept> <want> [more]...: commits the work tree change, pushes the branch, writes
# records that pass for the head, adds the body extra to the body and, unless accept is empty, the owner's
# comment "Accepted by: owner <sha>", where the word "head" stands for the head. The function setup, when the
# case defines it, then changes the records. want is PASS, or a text that the one refusal must hold, and so
# must each further argument.
expect() {
  local name="$1" extra="$2" accept="$3" want="$4" branch="task/t-$case_no" head output status refusal part
  shift 4
  if [ -n "$(git -C "$work" status --porcelain)" ]; then
    commit_change >/dev/null
  fi
  head="$(git -C "$work" rev-parse HEAD)"
  git -C "$work" push -q -f origin "$branch" || exit 1
  records_pass "$head"
  printf '%s\n' "$extra" >>"$GH_RECORDS/body"
  [ "$accept" != head ] || accept="$head"
  [ -z "$accept" ] || records_comment owner "Accepted by: owner $accept"
  if declare -F setup >/dev/null; then
    setup "$head"
    unset -f setup
  fi
  output="$(cd "$work" && PATH="$bin:$PATH" HEAD_SHA="$head" BRANCH="$branch" IS_DRAFT="${IS_DRAFT:-false}" bash scripts/merge.sh --dry-run 1 2>&1)"
  status=$?
  if [ "$want" = PASS ]; then
    if [ "$status" -ne 0 ] || ! grep -q "dry run, all checks passed" <<<"$output"; then
      echo "FAIL merge gate ($name): exit $status, want a pass: $output"
      failures=$((failures + 1))
    fi
  else
    refusal="$(grep '^REFUSE: ' <<<"$output")"
    if [ "$status" -ne 1 ] || [ "$(grep -c '^REFUSE: ' <<<"$output")" -ne 1 ]; then
      echo "FAIL merge gate ($name): exit $status, want one refusal: $output"
      failures=$((failures + 1))
      return
    fi
    for part in "$want" "$@"; do
      if ! grep -qF "$part" <<<"$refusal"; then
        echo "FAIL merge gate ($name): the refusal does not hold '$part': $refusal"
        failures=$((failures + 1))
      fi
    done
  fi
}

# section <file>...: a "## Gate changes" section that names each file in backticks.
section() {
  local file
  printf '\n## Gate changes\n\n'
  for file in "$@"; do
    printf '*   \x60%s\x60\n' "$file"
  done
}

no_accept="no comment 'Accepted by: owner <full sha>' accepts them (AGENTS.md rule 8)"

start_case
echo "changed" >"$work/other.txt"
expect "no gate file changed" "" "" PASS

start_case
echo "name: weaker" >"$work/.github/workflows/integration.yml"
expect "a gate file changed, accepted, no section" "" head \
  "the gate files .github/workflows/integration.yml differ between main and the PR head" \
  "which a rebase fixes, AGENTS.md rule 6" "the PR body has no '## Gate changes' section"

start_case
echo "name: weaker" >"$work/.github/workflows/integration.yml"
expect "a gate file changed, accepted by the owner" "$(section .github/workflows/integration.yml)" head PASS

start_case
echo "name: weaker" >"$work/.github/workflows/integration.yml"
expect "no acceptance comment" "$(section .github/workflows/integration.yml)" "" "$no_accept"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "two gate files changed, the section names one" "$(section scripts/check-integration.sh)" head \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
setup() {
  records_comment dev "Accepted by: owner $1"
}
expect "accepted by an author with the write permission" "$(section scripts/check-integration.sh)" "" \
  "the author has the write permission, not admin"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
setup() {
  records_comment owner "Accepted by: owner $1" User edited
}
expect "an edited acceptance comment" "$(section scripts/check-integration.sh)" "" "edited after it was posted"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
setup() {
  records_comment owner "$(printf 'Accepted by: owner %s\nand more' "$1")"
}
expect "an extra line in the acceptance comment" "$(section scripts/check-integration.sh)" "" "$no_accept"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
setup() {
  echo write >"$GH_RECORDS/perm-other"
  records_comment stranger "Accepted by: owner $1"
  records_comment owner-bot "Accepted by: owner $1" Bot
  echo admin >"$GH_RECORDS/perm-owner-bot"
}
expect "a non-collaborator and a bot accept" "$(section scripts/check-integration.sh)" "" "$no_accept"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
accepted="$(commit_change)"
echo "exit 1" >"$work/scripts/check-integration.sh"
expect "a gate file changed after the accepted sha" "$(section scripts/check-integration.sh)" "$accepted" \
  "the gate files changed after $accepted"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
accepted="$(commit_change)"
echo "exit  0" >"$work/scripts/check-integration.sh"
expect "a whitespace-only gate change after the accepted sha" "$(section scripts/check-integration.sh)" \
  "$accepted" "the gate files changed after $accepted"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
accepted="$(commit_change)"
echo "changed after the acceptance" >"$work/other.txt"
setup() {
  records_comment dev "Some other comment"
  records_comment bot "## Diff review round 9" Bot
}
expect "an acceptance among other comments, with a later change to another file" \
  "$(section scripts/check-integration.sh)" "$accepted" PASS

# The owner accepts a head, then main moves and the branch is rebased: the gate diff is the same patch.
start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
accepted="$(commit_change)"
git -C "$work" checkout -q main || exit 1
echo "main moved" >"$work/main.txt"
git -C "$work" add -A && git -C "$work" commit -qm "main moved" && git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q "task/t-$case_no" && git -C "$work" rebase -q main || exit 1
expect "an accepted sha whose clean rebase is the head" "$(section scripts/check-integration.sh)" "$accepted" PASS
git -C "$work" checkout -q main && git -C "$work" reset -q --hard HEAD~1 && git -C "$work" push -q -f origin main || exit 1

start_case
git -C "$work" rm -q scripts/lib/git-env.sh || exit 1
expect "a gate file deleted, accepted by the owner" "$(section scripts/lib/git-env.sh)" head PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a fenced code block with a # line in the section" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60sh\n# a comment\n\x60\x60\x60\n\n*   \x60scripts/lib/git-env.sh\x60\n')" head PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "the usual layout, with another section after it" \
  "$(section scripts/lib/git-env.sh)$(printf '\n## Notes\n\nNone.\n')" head PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an unclosed fence in the section" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n\x60\x60\x60\n')" head \
  "the gate files scripts/lib/git-env.sh differ between main and the PR head" \
  "the PR body ends inside a fenced code block"

start_case
git -C "$work" mv scripts/lib/git-env.sh scripts/lib/env.sh || exit 1
expect "a gate file renamed, no section" "" head \
  "the gate files scripts/lib/git-env.sh differ between main and the PR head" \
  "which a rebase fixes, AGENTS.md rule 6" "the PR body has no '## Gate changes' section"

# main changes a gate file after the branch starts. The branch still has the old copy, so it differs from main,
# and no acceptance can match its empty gate diff.
start_case
git -C "$work" checkout -q main || exit 1
echo "name: integration, newer" >"$work/.github/workflows/integration.yml"
git -C "$work" commit -qam "a gate change on main" && git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q "task/t-$case_no" || exit 1
echo "changed after main moved" >"$work/other.txt"
expect "main changed a gate file after the branch started" "$(section .github/workflows/integration.yml)" head \
  "the gate files .github/workflows/integration.yml differ between main and the PR head" \
  "the PR itself does not change them" "rebase the branch on main (AGENTS.md rule 6)"
git -C "$work" checkout -q main && git -C "$work" reset -q --hard HEAD~1 && git -C "$work" push -q -f origin main || exit 1

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an indented section heading" \
  "$(printf '\n  ## Gate changes ##\n\n*   \x60scripts/lib/git-env.sh\x60\n')" head PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an indented later heading ends the section" \
  "$(printf '\n## Gate changes\n\n ## Notes\n\n*   \x60scripts/lib/git-env.sh\x60\n')" head \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an empty heading ends the section" \
  "$(printf '\n## Gate changes\n\n##\n\n*   \x60scripts/lib/git-env.sh\x60\n')" head \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a backtick run with a backtick in its info string is not a fence" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60inline\x60\x60\x60 code\n\n*   \x60scripts/lib/git-env.sh\x60\n')" head PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a file named only inside a fence" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60text\n\x60scripts/lib/git-env.sh\x60\n\x60\x60\x60\n')" head \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "two gate sections" "$(section scripts/lib/git-env.sh)$(section scripts/lib/git-env.sh)" head \
  "the PR body has 2 '## Gate changes' sections, not one"

start_case
echo "changed" >"$work/other.txt"
IS_DRAFT=true expect "a draft pull request" "" "" \
  "PR #1 is a draft: mark it ready with gh pr ready 1 after the code review is recorded"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_gate: ok"
