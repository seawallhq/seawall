#!/usr/bin/env bash
# Tests the record checks of scripts/merge.sh (AGENTS.md rules 3, 4 and 5): the "## Records" block of the pull
# request body and the record comments. It uses a stand-in gh (scripts/tests/lib/pr_records.sh answers the
# comments and the permissions) and a fixture repository whose origin is a local bare repository, so it needs
# neither GitHub nor the network. Every case runs with --dry-run on records that pass, changed by the case.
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

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-records-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh" GH_RECORDS="$tmp/records"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

bare_origin "$tmp/origin.git" || exit 1
work="$tmp/work"
git init -q -b main "$work" || exit 1
mkdir -p "$work/scripts"
cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
echo "other" >"$work/other.txt"
git -C "$work" add -A && git -C "$work" commit -qm "main" || exit 1
main_head="$(git -C "$work" rev-parse HEAD)"
git -C "$work" remote add origin "$tmp/origin.git"
git -C "$work" push -q origin main || exit 1
git -C "$work" checkout -q -b task/t-1 || exit 1
echo "first" >"$work/other.txt"
git -C "$work" commit -qam "first change" || exit 1
parent="$(git -C "$work" rev-parse HEAD)"
echo "second" >"$work/other.txt"
git -C "$work" commit -qam "second change" || exit 1
head="$(git -C "$work" rev-parse HEAD)"
git -C "$work" push -q origin task/t-1 || exit 1

bin="$tmp/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
# The pull request is open and ready, on task/t-1. main has no integration workflow and no merge queue.
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", isDraft: false,
      baseRefName: "main", headRefName: "task/t-1", headRefOid: $head, body: $body,
      url: "https://github.com/o/real/pull/1"}'
    ;;
  "api graphql") echo '{"data":{"repository":{"mergeQueue":null}}}' ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$bin/gh"

failures=0

# expect <name> <want> [more]...: runs merge.sh --dry-run on the records of the case. want is PASS, or a text
# that a refusal must hold, and so must each further argument. With ANY_COUNT=1 more refusals may come. With
# MODE=--check-only it runs merge.sh --check-only instead.
expect() {
  local name="$1" want="$2" mode="${MODE:---dry-run}" passed="dry run, all checks passed" output status part
  shift 2
  [ "$mode" = --dry-run ] || passed="records hold for PR #1"
  output="$(cd "$work" && PATH="$bin:$PATH" HEAD_SHA="$head" bash scripts/merge.sh "$mode" 1 2>&1)"
  status=$?
  if [ "$want" = PASS ]; then
    if [ "$status" -ne 0 ] || ! grep -q "$passed" <<<"$output"; then
      echo "FAIL merge records ($name): exit $status, want a pass: $output"
      failures=$((failures + 1))
    fi
    return
  fi
  if [ "$status" -ne 1 ]; then
    echo "FAIL merge records ($name): exit $status, want 1: $output"
    failures=$((failures + 1))
    return
  fi
  if [ "${ANY_COUNT:-0}" != 1 ] && [ "$(grep -c '^REFUSE: ' <<<"$output")" -ne 1 ]; then
    echo "FAIL merge records ($name): want one refusal: $output"
    failures=$((failures + 1))
  fi
  for part in "$want" "$@"; do
    if ! grep -qF -- "$part" < <(grep '^REFUSE: ' <<<"$output"); then
      echo "FAIL merge records ($name): no refusal holds '$part': $output"
      failures=$((failures + 1))
    fi
  done
}

# body <args of records_block>: replaces the body.
body() {
  records_block "$@" >"$GH_RECORDS/body"
}

records_pass "$head"
expect "records that pass" PASS

records_pass "$head"
tr -d '\r' <"$GH_RECORDS/body" | sed 's/$/\r/' >"$GH_RECORDS/body.crlf" && mv "$GH_RECORDS/body.crlf" "$GH_RECORDS/body"
expect "a body with CRLF line ends" PASS

records_pass "$head"
printf 'Summary\n\ncheck.sh: PASS %s\n' "$head" >"$GH_RECORDS/body"
ANY_COUNT=1 expect "no block in the body" "needs exactly one 'Spec review:' line, found 0" \
  "needs exactly one 'Spec verdict:' line, found 0" "needs exactly one 'Diff verdict:' line, found 0" \
  "needs exactly one 'Last reviewed head:' line, found 0" "needs exactly one 'Blocking issues:' line, found 0" \
  "needs exactly one 'Task process:' line, found 0"

# The "Task process:" line (AGENTS.md rule 3). The fixture's pull request URL names the repository o/real.
# Cases with no line, two lines and a malformed line also run with --check-only, the mode of the records
# workflow.
no_process() {
  records_pass "$head"
  grep -v '^Task process: ' "$GH_RECORDS/body" >"$GH_RECORDS/body.new" && mv "$GH_RECORDS/body.new" "$GH_RECORDS/body"
}
two_processes() {
  records_pass "$head"
  printf 'Task process: skills@%s\n' "$main_head" >>"$GH_RECORDS/body"
}
for mode in --dry-run --check-only; do
  no_process
  MODE="$mode" expect "no 'Task process:' line ($mode)" "needs exactly one 'Task process:' line, found 0"
  two_processes
  MODE="$mode" expect "two 'Task process:' lines ($mode)" "needs exactly one 'Task process:' line, found 2"
  records_pass "$head"
  body "$head" "not required" none "Final verdict: LGTM" "$head" none "real@${main_head:0:12}"
  MODE="$mode" expect "a short sha in the 'Task process:' line ($mode)" \
    "the PR body says 'Task process: real@${main_head:0:12}', not '<source>@<full sha>'"
done

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "Real@$main_head"
expect "an upper-case source in the 'Task process:' line" "the PR body says 'Task process: Real@$main_head', not"

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "real@$main_head "
expect "a trailing space in the 'Task process:' line" "the PR body says 'Task process: real@$main_head ', not"

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "real@$main_head"
expect "a 'Task process:' line that names a commit on main" PASS
MODE=--check-only expect "a 'Task process:' line that names a commit on main (--check-only)" PASS

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "real@$head"
expect "a 'Task process:' line that names a commit of the task branch" \
  "but $head is not a commit on main of o/real"

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "real@0123456789abcdef0123456789abcdef01234567"
expect "a 'Task process:' line that names no commit" \
  "but 0123456789abcdef0123456789abcdef01234567 is not a commit on main of o/real"

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "skills@$head"
expect "the skills form needs no commit on main" PASS

# Only the name of the repository of the pull request and skills are sources: a typo or another name refuses,
# also when its sha is a commit on main.
for source in rea foo cyber; do
  records_pass "$head"
  body "$head" "not required" none "Final verdict: LGTM" "$head" none "$source@$main_head"
  expect "an unknown source '$source' in the 'Task process:' line" \
    "the PR body says 'Task process: $source@$main_head', but its source is neither real, the repository of the pull request, nor skills"
done
records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" none "foo@$main_head"
MODE=--check-only expect "an unknown source in the 'Task process:' line (--check-only)" \
  "the PR body says 'Task process: foo@$main_head', but its source is neither real"

records_pass "$head"
printf 'Spec review: required\n' >>"$GH_RECORDS/body"
ANY_COUNT=1 expect "two 'Spec review:' lines" "needs exactly one 'Spec review:' line, found 2"

records_pass "$head"
body "$head" "not required" "Final verdict: LGTM"
expect "a spec verdict when the spec review is not required" "so the PR body says 'Spec verdict: none'"

records_pass "$head"
body "$head" required "Final verdict: LGTM"
expect "a required spec review without a spec round comment" "the PR has no '## Spec review round' comment"

records_pass "$head"
body "$head" required "Final verdict: LGTM"
records_comment dev "$(spec_round 1)"
expect "a required spec review that passed" PASS

records_pass "$head"
body "$head" required "Final verdict: LGTM"
records_comment dev "$(spec_round 1)"
records_comment dev "$(spec_round 2 "[P1] A finding." "Final verdict: findings P0=0 P1=1 P2=0 P3=0")"
expect "a spec verdict that differs from the last spec round" \
  "the PR body says 'Spec verdict: Final verdict: LGTM', but the last spec round comment ends with 'Final verdict: findings P0=0 P1=1 P2=0 P3=0'"

records_pass "$head"
body "$head" required "Final verdict: known risks"
records_comment dev "$(spec_round 1 "[P1] A finding." "Final verdict: known risks")"
expect "known risks without a '### Known risks' section" "its comment has no '### Known risks' section"

records_pass "$head"
body "$head" required "Final verdict: known risks"
records_comment dev "$(spec_round 1 "[P1] A finding." "Final verdict: known risks" "$(printf '\n### Known risks\n\n*   [P1] A finding.\n')")"
expect "known risks with a '### Known risks' section" PASS

records_pass "$head"
records_comment dev "$(diff_round 2 "$head" "[P1] A finding." "Final verdict: findings P0=0 P1=1 P2=0 P3=0")"
expect "a diff verdict that differs from the last diff round" \
  "the PR body says 'Diff verdict: Final verdict: LGTM', but the last diff round comment ends with 'Final verdict: findings P0=0 P1=1 P2=0 P3=0'"

records_pass "$head"
records_comment dev "$(diff_round 2 "$parent")"
expect "a reviewed head that differs from the body" \
  "the last diff round comment reviewed $parent, but the PR body says 'Last reviewed head: $head'"

records_pass "$parent"
printf 'check.sh: PASS %s\n' "$head" >>"$GH_RECORDS/body"
expect "a last reviewed head that is not the PR head" \
  "the last reviewed head $parent of the PR body is not the PR head $head (AGENTS.md rule 5)"

records_pass "$head"
echo '[]' >"$GH_RECORDS/comments.json"
records_comment dev "$(diff_round 1 "$head")"
expect "no code review comment" "the PR has no '## Code review' comment"

records_pass "$head"
records_comment dev "$(printf '## Code review (continued)\n\n[P1] Found late.\n\nBlocking issues: P1 1\n')"
expect "a blocking line in a continued code review comment" \
  "the last 'Blocking issues:' line of the code review comments is 'Blocking issues: P1 1'"

records_pass "$head"
body "$head" "not required" none "Final verdict: LGTM" "$head" pending
expect "a pending 'Blocking issues:' line in the body" "the PR body says 'Blocking issues: pending'"

records_pass "$head"
echo '[]' >"$GH_RECORDS/comments.json"
echo read >"$GH_RECORDS/perm-reader"
records_comment dev "$(diff_round 1 "$head")"
records_comment reader "$(code_review)"
expect "a code review by an author with the read permission does not count" \
  "the PR has no '## Code review' comment"

records_pass "$head"
records_comment ci-bot "$(diff_round 2 "$parent" "[P0] Bot." "Final verdict: findings P0=1 P1=0 P2=0 P3=0")" Bot
echo write >"$GH_RECORDS/perm-ci-bot"
records_comment stranger "$(code_review "P1 1")"
records_comment stranger "Nice work!"
expect "a bot comment and a non-collaborator comment among the records" PASS

records_pass "$head"
echo ERROR >"$GH_RECORDS/comments.json"
expect "an unreadable comments answer" "cannot read the comments of PR #1: HTTP 502: Bad Gateway"

records_pass "$head"
echo '{"message": "odd"}' >"$GH_RECORDS/comments.json"
expect "a comments answer that is not a list" "the comments of PR #1 are unreadable"

records_pass "$head"
echo ERROR >"$GH_RECORDS/perm-dev"
expect "a failed permission lookup" "cannot read the permission of the comment author dev: HTTP 500: Server Error"

records_pass "$head"
echo '[]' >"$GH_RECORDS/comments.json"
records_comment dev "$(diff_round 1 "$head" "$LGTM_LINE" "Final verdict: findings P0=0 P1=0 P2=1 P3=0")"
records_comment dev "$(diff_round 2 "$head")"
records_comment dev "$(code_review)"
expect "the verdict rule on an earlier round" \
  "the round comment '## Diff review round 1' (1000) opens with $LGTM_LINE but ends with 'Final verdict: findings P0=0 P1=0 P2=1 P3=0'"

records_pass "$head"
records_comment dev "$(diff_round 2 "$head" "$LGTM_LINE" "Final verdict: findings P0=0 P1=1 P2=0 P3=0")"
ANY_COUNT=1 expect "a last round that opens with LGTM and ends with findings" \
  "the round comment '## Diff review round 2' (1002) opens with $LGTM_LINE but ends with 'Final verdict: findings P0=0 P1=1 P2=0 P3=0'"

records_pass "$head"
records_comment dev "$(diff_round 2 "$head" "[P1] A finding.")"
expect "a last round that does not open with LGTM and ends with LGTM" \
  "the round comment '## Diff review round 2' (1002) does not open with $LGTM_LINE but ends with 'Final verdict: LGTM'"

records_pass "$head"
records_comment dev "$(printf '## Diff review round two\n\nReviewed head: %s\n\n%s\n\nFinal verdict: LGTM\n' "$head" "$LGTM_LINE")"
expect "a malformed round heading" "the record comment 1002 has the heading '## Diff review round two'"

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_records: ok"
