#!/usr/bin/env bash
# Tests how scripts/merge.sh reads the integration check, with a stand-in gh and a fixture repository
# whose origin is a local bare repository, so it needs neither GitHub nor the network. The fixture's main
# has this tree's scripts/merge.sh and an integration workflow, so merge.sh runs its own copy and applies
# the integration rule. Every case runs with --dry-run, and every other merge rule holds, so the integration check
# alone decides the result.
set -uo pipefail

root="$(git rev-parse --show-toplevel)"
# A pre-push hook sets GIT_DIR and other variables that point at this repository. Clear them all, so the
# git commands below act on the fixture.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/merge-integration-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
export RECORDS_LIB="$root/scripts/tests/lib/pr_records.sh" GH_RECORDS="$tmp/records"
# shellcheck disable=SC1090,SC1091 # the stand-in records, read at run time
. "$RECORDS_LIB"

git init -q --bare -b main "$tmp/origin.git" || exit 1
work="$tmp/work"
git init -q -b main "$work" || exit 1
mkdir -p "$work/scripts" "$work/.github/workflows"
cp "$root/scripts/merge.sh" "$work/scripts/merge.sh"
echo "name: integration" >"$work/.github/workflows/integration.yml"
git -C "$work" add -A && git -C "$work" commit -qm "main" || exit 1
git -C "$work" remote add origin "$tmp/origin.git"
git -C "$work" push -q origin main || exit 1

git -C "$work" checkout -q -b task/t-1
echo "change" >"$work/change.txt"
git -C "$work" add -A && git -C "$work" commit -qm "change" || exit 1
head="$(git -C "$work" rev-parse HEAD)"
git -C "$work" push -q origin task/t-1 || exit 1
records_pass "$head"

bin="$tmp/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091
. "$RECORDS_LIB"
records_gh "$@"
status=$?
[ "$status" = 10 ] || exit "$status"
case "$1 $2" in
  "pr view")
    jq -n --arg head "$HEAD_SHA" --arg body "$(cat "$GH_RECORDS/body")" '{state: "OPEN", baseRefName: "main",
      headRefName: "task/t-1", headRefOid: $head, body: $body, url: "https://github.com/\(env.PR_REPO)/pull/1"}'
    ;;
  "pr checks")
    # merge.sh must name the pull request's repository, which can differ from gh's default repository.
    if [ "$3 $4 $5" != "1 -R github.com/$PR_REPO" ]; then
      echo "stand-in gh: pr checks without -R github.com/$PR_REPO: $*" >&2
      exit 1
    fi
    case "$CHECKS" in
      none)
        echo "no checks reported on the 'task/t-1' branch" >&2
        exit 1
        ;;
      empty) exit 0 ;;
      old-gh)
        echo 'Unknown JSON field: "link"' >&2
        printf 'hint: a hint block that gh prints\n  with an indented line\n\n' >&2
        exit 1
        ;;
    esac
    printf '%s\n' "$CHECKS"
    ;;
  "api repos/$PR_REPO/actions/runs/"*)
    # Run ids 1 to 99 are runs of the integration workflow on the head commit, 800 runs it on another
    # commit, 900 is a run of another workflow file, and 700 fails. Only the pull request's repository
    # answers, so a call to gh's default repository fails like a 404.
    echo "api $2" >>"$GH_LOG"
    if [ "$3 $4" != "--hostname github.com" ]; then
      echo "stand-in gh: api without --hostname github.com: $*" >&2
      exit 1
    fi
    id="${2##*/}"
    case "$id" in
      [1-9] | [1-9][0-9]) echo ".github/workflows/integration.yml $HEAD_SHA" ;;
      800) echo ".github/workflows/integration.yml 0000000000000000000000000000000000000000" ;;
      900) echo ".github/workflows/other.yml $HEAD_SHA" ;;
      *)
        echo "HTTP 404: Not Found" >&2
        exit 1
        ;;
    esac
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

# entry <state> <startedAt> [event] [run id] [link]: one integration entry as gh pr checks --json prints it.
# An empty event stays empty, as for a commit status. The link is the job page of the run, unless the fifth
# argument gives another one, which can be empty.
entry() {
  local link="${5-https://github.com/o/real/actions/runs/${4:-1}/job/5}" bucket
  case "$1" in
    SUCCESS) bucket=pass ;;
    FAILURE) bucket=fail ;;
    *) bucket=pending ;;
  esac
  printf '{"name":"integration","state":"%s","bucket":"%s","startedAt":"%s","workflow":"integration","event":"%s","link":"%s"}' \
    "$1" "$bucket" "$2" "${3-pull_request}" "$link"
}
early="2026-12-01T09:00:00Z"
late="2026-12-01T10:00:00Z"
not_started="0001-01-01T00:00:00Z"

failures=0
# The pull request's repository. One case sets another one, as in a clone whose default repository differs.
pr_repo=o/real
# expect <name> <checks> <want>: want is PASS, or the state that the refusal must name.
expect() {
  local name="$1" checks="$2" want="$3" output status
  : >"$tmp/gh.log"
  output="$(cd "$work" && PATH="$bin:$PATH" HEAD_SHA="$head" CHECKS="$checks" GH_LOG="$tmp/gh.log" PR_REPO="$pr_repo" \
    bash scripts/merge.sh --dry-run 1 2>&1)"
  status=$?
  if [ "$want" = PASS ]; then
    if [ "$status" -ne 0 ] || ! grep -q "dry run, all checks passed" <<<"$output"; then
      echo "FAIL merge integration ($name): exit $status, want a pass: $output"
      failures=$((failures + 1))
    fi
  elif [ "$status" -ne 1 ] || ! grep -qxF "REFUSE: the integration check is $want, not SUCCESS" <<<"$output"; then
    echo "FAIL merge integration ($name): exit $status, want the refusal 'the integration check is $want': $output"
    failures=$((failures + 1))
  elif [ "$(grep -c '^REFUSE: ' <<<"$output")" -ne 1 ]; then
    echo "FAIL merge integration ($name): a refusal other than the integration check: $output"
    failures=$((failures + 1))
  fi
}

expect "one success" "[$(entry SUCCESS "$late")]" PASS
expect "success, then a newer failure" "[$(entry SUCCESS "$early"),$(entry FAILURE "$late")]" FAILURE
expect "failure, then a newer success" "[$(entry FAILURE "$early"),$(entry SUCCESS "$late")]" PASS
expect "newer failure listed first" "[$(entry FAILURE "$late"),$(entry SUCCESS "$early")]" FAILURE
expect "no checks at all" none MISSING
expect "no integration entry" '[{"name":"build","state":"SUCCESS","startedAt":"2026-12-01T10:00:00Z","workflow":"build","event":"pull_request"}]' MISSING
expect "a newer run that has not started" "[$(entry SUCCESS "$late"),$(entry QUEUED "$not_started")]" QUEUED
expect "a tie on the start time" "[$(entry SUCCESS "$late"),$(entry FAILURE "$late")]" FAILURE
expect "another event fails" "[$(entry SUCCESS "$late"),$(entry FAILURE "$early" push)]" FAILURE
expect "unreadable output" "not json" unreadable
expect "gh prints nothing" empty "unreadable (gh pr checks printed nothing)"
expect "another gh failure" old-gh 'unreadable (gh pr checks: Unknown JSON field: "link")'
expect "a newer success of another workflow" "[$(entry FAILURE "$early"),$(entry SUCCESS "$late" pull_request 900)]" FAILURE
expect "only another workflow" "[$(entry SUCCESS "$late" pull_request 900)]" MISSING
expect "only a run of another commit" "[$(entry SUCCESS "$late" pull_request 800)]" MISSING
expect "only a commit status" "[$(entry SUCCESS "$late" "" 1 https://ci.example.com/status/1)]" MISSING
if [ -s "$tmp/gh.log" ]; then
  echo "FAIL merge integration (only a commit status): gh api was called: $(cat "$tmp/gh.log")"
  failures=$((failures + 1))
fi
expect "a queued entry with no link and an older success" \
  "[$(entry SUCCESS "$early"),$(entry QUEUED "$not_started" pull_request 1 "")]" "QUEUED (no run link)"
expect "a pending commit status that has started" \
  "[$(entry SUCCESS "$early"),$(entry PENDING "$late" "" 1 https://ci.example.com/status/1)]" "PENDING (no run link)"
expect "a failed commit status" \
  "[$(entry SUCCESS "$early"),$(entry FAILURE "$late" "" 1 https://ci.example.com/status/1)]" PASS
pr_repo=o/patch
expect "the pull request's repository is not gh's default" \
  "[$(entry SUCCESS "$late" pull_request 1 https://github.com/o/patch/actions/runs/1/job/5)]" PASS
pr_repo=o/real
expect "gh api fails" "[$(entry SUCCESS "$late" pull_request 700)]" "unreadable (gh api: HTTP 404: Not Found)"
expect "a newer failure with a fraction of a second" \
  "[$(entry FAILURE "2026-12-01T10:00:00.5Z"),$(entry SUCCESS "2026-12-01T10:00:00Z" pull_request 2)]" FAILURE
expect "a newer success with a fraction of a second" \
  "[$(entry SUCCESS "2026-12-01T10:00:00.5Z"),$(entry FAILURE "2026-12-01T10:00:00Z" pull_request 2)]" PASS
expect "a start time that is not a time" "[$(entry SUCCESS "yesterday")]" unreadable
expect "a run id that is not digits" "[$(entry SUCCESS "$late" pull_request 1 https://github.com/o/r/actions/runs/abc/job/5)]" MISSING
if [ -s "$tmp/gh.log" ]; then
  echo "FAIL merge integration (a run id that is not digits): gh api was called: $(cat "$tmp/gh.log")"
  failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || exit 1
echo "test_merge_integration: ok"
