#!/usr/bin/env bash
# Tests the gate-file rule of scripts/merge.sh: a pull request that changes .github/workflows/integration.yml,
# scripts/check-integration.sh, or scripts/lib/git-env.sh needs a "## Gate changes" section in its checklist
# that names each changed file and has "Accepted by: owner". It uses a stand-in gh and a fixture repository
# whose origin is a local bare repository, so it needs neither GitHub nor the network. The fixture's main has
# this tree's scripts/merge.sh and the gate files, so merge.sh runs its own copy. Every case runs with
# --dry-run, and every other merge rule holds, so the gate-file rule alone decides the result. One case also
# tests the draft refusal: the stand-in gh reports the pull request as a draft when IS_DRAFT is true.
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

git init -q --bare -b main "$tmp/origin.git" || exit 1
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
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg branch "$BRANCH" --argjson draft "${IS_DRAFT:-false}" '{state: "OPEN",
      isDraft: $draft, baseRefName: "main",
      headRefName: $branch, headRefOid: $head, body: ("Summary\n\ncheck.sh: PASS " + $head),
      url: "https://github.com/o/real/pull/1"}'
    ;;
  "pr checks")
    echo '[{"name":"integration","state":"SUCCESS","bucket":"pass","startedAt":"2026-12-01T10:00:00Z","workflow":"integration","event":"pull_request","link":"https://github.com/o/real/actions/runs/1/job/5"}]'
    ;;
  "api repos/o/real/actions/runs/1") echo ".github/workflows/integration.yml $HEAD_SHA" ;;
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

# expect <name> <checklist body> <want> [more]...: commits the work tree change, then the records, with the
# change commit as the reviewed head, pushes the branch and runs merge.sh. want is PASS, or a text that the one
# refusal must hold, and so must each further argument.
expect() {
  local name="$1" body="$2" want="$3" branch="task/t-$case_no" reviewed head records output status refusal part
  shift 3
  git -C "$work" add -A && git -C "$work" commit -qm "change" || exit 1
  reviewed="$(git -C "$work" rev-parse HEAD)"
  records="$work/docs/tasks/t-$case_no"
  mkdir -p "$records"
  printf 'Spec review: not required\n%s\n' "$body" >"$records/egm_lite_checklist.md"
  printf 'Reviewed head: %s\n\nFinal verdict: LGTM\n' "$reviewed" >"$records/diff-review.md"
  printf 'Blocking issues: none\n' >"$records/code-review.md"
  git -C "$work" add -A && git -C "$work" commit -qm "records" || exit 1
  head="$(git -C "$work" rev-parse HEAD)"
  git -C "$work" push -q origin "$branch" || exit 1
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

# section <accepted by> <file>...: a "## Gate changes" section that names each file in backticks.
section() {
  local accepted="$1" file
  shift
  printf '\n## Gate changes\n\n'
  for file in "$@"; do
    printf '*   \x60%s\x60\n' "$file"
  done
  printf '\nAccepted by: %s\n' "$accepted"
}

start_case
echo "changed" >"$work/other.txt"
expect "no gate file changed" "" PASS

start_case
echo "name: weaker" >"$work/.github/workflows/integration.yml"
expect "a gate file changed, no section" "" \
  "the gate files .github/workflows/integration.yml differ between main and the PR head" \
  "which a rebase fixes, AGENTS.md rule 6" "the checklist has no '## Gate changes' section"

start_case
echo "name: weaker" >"$work/.github/workflows/integration.yml"
expect "a gate file changed, approved by the owner" "$(section owner .github/workflows/integration.yml)" PASS

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "two gate files changed, the section names one" "$(section owner scripts/check-integration.sh)" \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "exit 0" >"$work/scripts/check-integration.sh"
expect "accepted by the coordinator" \
  "$(section coordinator scripts/check-integration.sh)" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/check-integration.sh"

start_case
git -C "$work" rm -q scripts/lib/git-env.sh || exit 1
expect "a gate file deleted, approved by the owner" "$(section owner scripts/lib/git-env.sh)" PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "the owner line in another section" \
  "$(printf '\n## Gate changes\n\n\x60scripts/lib/git-env.sh\x60\n\n## Coordinator decisions\n\nAccepted by: owner\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "the owner and the coordinator" \
  "$(section owner scripts/lib/git-env.sh)$(printf '\nAccepted by: coordinator\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a fenced code block with a # line in the section" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60sh\n# a comment\n\x60\x60\x60\n\n*   \x60scripts/lib/git-env.sh\x60\n\nAccepted by: owner\n')" PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "the usual layout, with coordinator decisions after the section" \
  "$(section owner scripts/lib/git-env.sh)$(printf '\n## Coordinator decisions\n\nAccepted by: coordinator\n')" PASS

# A fence that is never closed must not pull the owner line of a later section into the gate section.
start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an unclosed fence in the section" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n\x60\x60\x60\n\n## Coordinator decisions\n\nAccepted by: owner\n')" \
  "the gate files scripts/lib/git-env.sh differ between main and the PR head" \
  "the checklist ends inside a fenced code block"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a fenced owner line" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n\x60\x60\x60text\nAccepted by: owner\n\x60\x60\x60\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

# A ~~~ line does not close a block that three backticks opened, so the owner line in it does not count.
start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a tilde line inside a backtick fence" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n\x60\x60\x60\n~~~\nAccepted by: owner\n\x60\x60\x60\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

start_case
git -C "$work" mv scripts/lib/git-env.sh scripts/lib/env.sh || exit 1
expect "a gate file renamed, no section" "" \
  "the gate files scripts/lib/git-env.sh differ between main and the PR head" \
  "which a rebase fixes, AGENTS.md rule 6" "the checklist has no '## Gate changes' section"

# main changes a gate file after the branch starts. The branch still has the old copy, so it differs from main.
start_case
git -C "$work" checkout -q main || exit 1
echo "name: integration, newer" >"$work/.github/workflows/integration.yml"
git -C "$work" commit -qam "a gate change on main" && git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q "task/t-$case_no" || exit 1
echo "changed after main moved" >"$work/other.txt"
expect "main changed a gate file after the branch started" "" \
  "the gate files .github/workflows/integration.yml differ between main and the PR head" \
  "which a rebase fixes, AGENTS.md rule 6" "the checklist has no '## Gate changes' section"

# More cases.
start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an indented section heading" \
  "$(printf '\n  ## Gate changes ##\n\n*   \x60scripts/lib/git-env.sh\x60\n\nAccepted by: owner\n')" PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an indented later heading ends the section" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n ## Coordinator decisions\n\nAccepted by: owner\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "an empty heading ends the section" \
  "$(printf '\n## Gate changes\n\n*   \x60scripts/lib/git-env.sh\x60\n\n##\n\nAccepted by: owner\n')" \
  "needs 'Accepted by: owner' and no other 'Accepted by:' line, for the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a backtick run with a backtick in its info string is not a fence" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60inline\x60\x60\x60 code\n\n*   \x60scripts/lib/git-env.sh\x60\n\nAccepted by: owner\n')" PASS

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "a file named only inside a fence" \
  "$(printf '\n## Gate changes\n\n\x60\x60\x60text\n\x60scripts/lib/git-env.sh\x60\n\x60\x60\x60\n\nAccepted by: owner\n')" \
  "does not name the changed gate files scripts/lib/git-env.sh"

start_case
echo "clear_git_repo_env() { return 0; }" >"$work/scripts/lib/git-env.sh"
expect "two gate sections" "$(section owner scripts/lib/git-env.sh)$(section owner scripts/lib/git-env.sh)" \
  "the checklist has 2 '## Gate changes' sections, not one"

start_case
echo "changed" >"$work/other.txt"
IS_DRAFT=true expect "a draft pull request" "" \
  "PR #1 is a draft: mark it ready with gh pr ready 1 after the code review is recorded"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_gate: ok"
