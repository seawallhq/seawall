#!/usr/bin/env bash
# Tests scripts/advisory-feeds.sh, which .github/workflows/advisory-feeds.yml runs once a week, with a stub
# seawall-fetch and a stub gh on PATH, and checks the workflow file itself: its triggers, its token, its pins and
# its time limits. Uses no network.
set -uo pipefail

while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep -E '^(GIT_|GITHUB_|GH_)')

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/advisory-feeds.sh"
workflow="$root/.github/workflows/advisory-feeds.yml"
integration="$root/.github/workflows/integration.yml"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/advisory-feeds-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT

failures=0
problem() {
  echo "FAIL advisory-feeds ($1): $2"
  failures=$((failures + 1))
}

mkdir -p "$tmp/bin"

# The stub seawall-fetch logs its call, copies the folder $STUB/generation, when the case has one, to a
# generation of the feed_dir of its configuration, prints $STUB/stderr and ends with the code of $STUB/exit.
cat >"$tmp/bin/seawall-fetch" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$STUB/program-calls"
[ "$1" = --config ] || exit 64
feed="$(sed -n 's/^feed_dir = "\(.*\)"$/\1/p' "$2")"
if [ -d "$STUB/generation" ]; then
  mkdir "$feed/generations" || exit 9
  cp -R "$STUB/generation" "$feed/generations/one" || exit 9
  ln -s generations/one "$feed/current" || exit 9
fi
cat "$STUB/stderr" >&2
exit "$(cat "$STUB/exit")"
EOF

# The stub gh keeps the open issues in $STUB/issues.json, so an issue that one call opens is in the list of the
# next. It logs each call to $STUB/calls and the body of each POST to $STUB/body-<n>. A file
# fail-<list|open|comment> makes that call fail.
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$STUB/calls"
refuse() {
  if [ -f "$STUB/fail-$1" ]; then
    echo 'gh: Server Error (HTTP 502)' >&2
    exit 1
  fi
}
post_body() {
  posts=$(($(cat "$STUB/posts" 2>/dev/null || echo 0) + 1))
  echo "$posts" >"$STUB/posts"
  cp "${1#body=@}" "$STUB/body-$posts" || exit 9
}
case "$#:$1 $2" in
  "2:api repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100")
    refuse list
    cat "$STUB/issues.json"
    ;;
  "6:api repos/o/r/issues")
    [ "$3 $5" = "-f -F" ] || exit 9
    refuse open
    post_body "$6"
    jq --arg title "${4#title=}" '. + [{number: 41, title: $title, user: {login: "github-actions[bot]"}}]' \
      "$STUB/issues.json" >"$STUB/issues.new" && mv "$STUB/issues.new" "$STUB/issues.json"
    echo '{"number":41}'
    ;;
  "4:api repos/o/r/issues/"*"/comments")
    [ "$3" = -F ] || exit 9
    refuse comment
    post_body "$4"
    echo '{"id":900}'
    ;;
  *)
    echo "stub gh: unexpected call: $*" >&2
    exit 9
    ;;
esac
EOF
chmod +x "$tmp/bin/seawall-fetch" "$tmp/bin/gh"

# new_case <name>: a fresh case folder, with a program that ends with exit 0 and no error, and no open issue.
new_case() {
  STUB="$tmp/$1"
  mkdir -p "$STUB/run"
  : >"$STUB/stderr"
  echo 0 >"$STUB/exit"
  echo '[]' >"$STUB/issues.json"
  : >"$STUB/calls"
}

# generation <release>=<entries>=<bytes>...: the generation that the stub program writes.
generation() {
  local spec id entries bytes rows=""
  mkdir "$STUB/generation"
  for spec in "$@"; do
    IFS='=' read -r id entries bytes <<<"$spec"
    head -c "$bytes" /dev/zero | tr '\0' x >"$STUB/generation/$id.json"
    rows="$rows${rows:+,}\"$id\":{\"entries\":$entries}"
  done
  printf '{"releases":{%s}}\n' "$rows" >"$STUB/generation/meta.json"
}

# expect <name> <exit code> <last line> <argument>...: runs the script with the arguments and compares the result.
expect() {
  local name="$1" want_code="$2" want_line="$3" code last
  shift 3
  PATH="$tmp/bin:$PATH" STUB="$STUB" GITHUB_REPOSITORY="${repository-o/r}" \
    GITHUB_SERVER_URL="${server-https://github.com}" GITHUB_RUN_ID="${run_id-77}" \
    TMPDIR="${case_tmpdir-$tmp}" bash "$script" "$@" >"$STUB/out" 2>&1
  code=$?
  last="$(tail -n 1 "$STUB/out")"
  if [ "$code" != "$want_code" ] || [ "$last" != "$want_line" ]; then
    problem "$name" "exit $code, last line '$last', want $want_code '$want_line'"
  fi
}

expect_fetch() {
  expect "$1" "$2" "$3" fetch seawall-fetch "$STUB/run/feeds"
}

# expect_issue <name> <exit code> <last line> [<errors text>]: runs the issue mode on a folder with that errors
# file, or with none.
expect_issue() {
  mkdir -p "$STUB/run/feeds"
  rm -f "$STUB/run/feeds/errors"
  [ "$#" -lt 4 ] || printf '%s' "$4" >"$STUB/run/feeds/errors"
  expect "$1" "$2" "$3" issue "$STUB/run/feeds"
}

printed() {
  grep -Fxq -- "$2" "$STUB/out" || problem "$1" "the output lacks the line '$2'"
}

# posts <name> <issues> <comments>: how many POSTs of each kind the stub gh had.
posts() {
  local issues comments
  issues="$(grep -c '^api repos/o/r/issues -f' "$STUB/calls")"
  comments="$(grep -c '^api repos/o/r/issues/[0-9]*/comments ' "$STUB/calls")"
  [ "$issues $comments" = "$2 $3" ] ||
    problem "$1" "$issues new issue(s) and $comments comment(s), want $2 and $3"
}

# same_body <name> <n> <text>: the body of POST <n> is the text and a line end, byte for byte.
same_body() {
  printf '%s\n' "$3" | cmp -s - "$STUB/body-$2" || problem "$1" "the body of POST $2 differs: $(cat "$STUB/body-$2" 2>&1)"
}

fence='```'
link="Run: https://github.com/o/r/actions/runs/77"
error_12="seawall-fetch: debian-12: the Debian feed: key must be a string at line 1 column 2"

# Every release converts: one line for each, with its entries and the size of its file.
new_case converted
generation debian-13=7=720 ubuntu-24.04=12=1503
expect_fetch "all releases" 0 "advisory-feeds: PASS"
printed "all releases" "debian-13: 7 entries, 720 bytes"
printed "all releases" "ubuntu-24.04: 12 entries, 1503 bytes"
printf '[advisories]\nfeed_dir = "%s"\n' "$STUB/run/feeds/feed" | cmp -s - "$STUB/run/feeds/config.toml" ||
  problem "all releases" "the configuration is not [advisories] with feed_dir only"

# One release fails and the other converts: the run fails, and the log has both.
new_case one-failed
generation debian-13=7=720
echo "$error_12" >"$STUB/stderr"
echo 1 >"$STUB/exit"
expect_fetch "one failed release" 1 "advisory-feeds: FAIL seawall-fetch ended with exit 1"
printed "one failed release" "debian-13: 7 entries, 720 bytes"
printed "one failed release" "$error_12"
echo "$error_12" | cmp -s - "$STUB/run/feeds/errors" || problem "one failed release" "the errors file differs"

new_case no-generation
echo "$error_12" >"$STUB/stderr"
echo 1 >"$STUB/exit"
expect_fetch "no generation" 1 "advisory-feeds: FAIL seawall-fetch ended with exit 1"
if grep -q ' entries, ' "$STUB/out"; then
  problem "no generation" "a release is printed"
fi

# The program says success and its data is not there.
new_case no-meta
expect_fetch "no meta.json" 1 "advisory-feeds: FAIL no meta.json"

# In the last two, one release has its number of entries and the other has none, or has a string.
for broken in '{"releases":' '[]' '{"releases":{"debian-13":7}}' \
  '{"releases":{"debian-13":{"entries":7},"ubuntu-24.04":{}}}' \
  '{"releases":{"debian-13":{"entries":7},"ubuntu-24.04":{"entries":"12"}}}'; do
  new_case "broken-meta-$((i = ${i:-0} + 1))"
  generation debian-13=7=720
  echo "$broken" >"$STUB/generation/meta.json"
  expect_fetch "broken meta.json $broken" 1 "advisory-feeds: FAIL cannot read meta.json"
done

for empty in '' '{"releases":{}}'; do
  new_case "empty-meta-$((i = i + 1))"
  generation debian-13=7=720
  printf '%s' "$empty" >"$STUB/generation/meta.json"
  expect_fetch "empty meta.json '$empty'" 1 "advisory-feeds: FAIL no release in meta.json"
done

new_case no-release-file
generation debian-12=3=30 debian-13=7=720
rm "$STUB/generation/debian-12.json"
expect_fetch "no release file" 1 "advisory-feeds: FAIL no file for debian-12"
printed "no release file" "debian-13: 7 entries, 720 bytes"

# A folder of an earlier run: the program does not run, so old data never counts.
new_case folder-exists
generation debian-13=7=720
mkdir "$STUB/run/feeds"
expect_fetch "existing folder" 1 "advisory-feeds: FAIL cannot make $STUB/run/feeds"
[ ! -e "$STUB/program-calls" ] || problem "existing folder" "the program ran"

# The first failure opens the issue. The second one updates it with a comment and opens no new issue.
new_case first-and-second
expect_issue "first failure" 0 "advisory-feeds: OPENED #41" "$error_12"$'\n'
posts "first failure" 1 0
grep -Eq '^api repos/o/r/issues -f title=Advisory feed changed -F body=@' "$STUB/calls" ||
  problem "first failure" "the title is not 'Advisory feed changed'"
same_body "first failure" 1 "${fence}text
$error_12
$fence

$link"
expect_issue "second failure" 0 "advisory-feeds: UPDATED #41" "seawall-fetch: another error"$'\n'
posts "second failure" 1 1
grep -q '^api repos/o/r/issues/41/comments ' "$STUB/calls" || problem "second failure" "the comment is not on issue 41"
same_body "second failure" 2 "${fence}text
seawall-fetch: another error
$fence

$link"
left="$(find "$tmp" -maxdepth 1 -name 'advisory-feeds.*')"
[ -z "$left" ] || problem "second failure" "a temporary file is left: $left"

# A pull request with the title, an issue of a stranger with the title and an issue with another title do not
# count.
new_case others
cat >"$STUB/issues.json" <<'EOF'
[{"number":3,"title":"Advisory feed changed","user":{"login":"github-actions[bot]"},"pull_request":{"url":"x"}},
 {"number":4,"title":"Advisory feed changed","user":{"login":"stranger"}},
 {"number":5,"title":"Advisory feed changed again","user":{"login":"github-actions[bot]"}}]
EOF
expect_issue "other issues" 0 "advisory-feeds: OPENED #41" "$error_12"
posts "other issues" 1 0

new_case two-open
cat >"$STUB/issues.json" <<'EOF'
[{"number":19,"title":"Advisory feed changed","user":{"login":"github-actions[bot]"}},
 {"number":8,"title":"Advisory feed changed","user":{"login":"github-actions[bot]"}}]
EOF
expect_issue "two open issues" 0 "advisory-feeds: UPDATED #8" "$error_12"
posts "two open issues" 0 1
grep -q '^api repos/o/r/issues/8/comments ' "$STUB/calls" || problem "two open issues" "the comment is not on issue 8"

# Only the lines of the program are in the text, inside the code block.
new_case foreign-lines
marks='seawall-fetch: ubuntu-24.04: @name and ``` marks'
expect_issue "foreign lines" 0 "advisory-feeds: OPENED #41" "thread 'main' panicked at src/main.rs
$marks
 seawall-fetch: indented
"
same_body "foreign lines" 1 "${fence}text
$marks
$fence

$link"

new_case only-foreign
expect_issue "no line of the program" 0 "advisory-feeds: OPENED #41" "thread 'main' panicked"$'\n'
same_body "no line of the program" 1 "$link"

new_case empty-errors
expect_issue "empty errors file" 0 "advisory-feeds: OPENED #41" ""
same_body "empty errors file" 1 "$link"

# A step before the feeds failed, so the folder is not there.
new_case no-errors
expect "no folder" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "no folder" 1 "$link"

# A list that cannot be read could hide the open issue, so nothing is written.
new_case list-fails
: >"$STUB/fail-list"
expect_issue "failed list" 1 "advisory-feeds: FAIL cannot list the open issues" "$error_12"
posts "failed list" 0 0

for answer in '<html>' '{}' '{"message":"x"}' '["x"]'; do
  new_case "bad-list-$((i = i + 1))"
  echo "$answer" >"$STUB/issues.json"
  expect_issue "list $answer" 1 "advisory-feeds: FAIL cannot parse the open issues" "$error_12"
  posts "list $answer" 0 0
done

new_case empty-list
: >"$STUB/issues.json"
expect_issue "empty answer" 1 "advisory-feeds: FAIL no number for the open issue" "$error_12"
posts "empty answer" 0 0

new_case open-fails
: >"$STUB/fail-open"
expect_issue "refused issue" 1 "advisory-feeds: FAIL cannot open an issue" "$error_12"
posts "refused issue" 1 0

new_case comment-fails
echo '[{"number":8,"title":"Advisory feed changed","user":{"login":"github-actions[bot]"}}]' >"$STUB/issues.json"
: >"$STUB/fail-comment"
expect_issue "refused comment" 1 "advisory-feeds: FAIL cannot comment on issue #8" "$error_12"
posts "refused comment" 0 1

new_case no-tmpdir
case_tmpdir="$tmp/missing" expect_issue "missing TMPDIR" 1 "advisory-feeds: FAIL cannot make a temporary file" "$error_12"
posts "missing TMPDIR" 0 0

new_case usage
usage_line="advisory-feeds: FAIL usage"
expect "no arguments" 1 "$usage_line"
expect "unknown mode" 1 "$usage_line" close "$STUB/run"
expect "fetch without a folder" 1 "$usage_line" fetch seawall-fetch
expect "issue with two folders" 1 "$usage_line" issue "$STUB/run" "$STUB/run"
repository="" expect_issue "no repository" 1 "advisory-feeds: FAIL GITHUB_REPOSITORY is not set"
server="" expect_issue "no server" 1 "advisory-feeds: FAIL GITHUB_SERVER_URL is not set"
run_id="" expect_issue "no run id" 1 "advisory-feeds: FAIL GITHUB_RUN_ID is not set"
[ ! -s "$STUB/calls" ] || problem "usage" "gh was called"

# The workflow file. A later edit must not make it a gate, widen its token or hide a failure.
# block <key>: the lines of the top-level block <key>:, without its key line and comments.
block() {
  awk -v key="$1:" '$0 == key { on = 1; next } on && /^[^ ]/ { on = 0 } on && NF && !/^ *#/' "$workflow"
}
want_on='  schedule:
    - cron: "23 5 * * 1"
  workflow_dispatch:'
[ "$(block on)" = "$want_on" ] || problem "workflow triggers" "the on: block is not one weekly cron and workflow_dispatch"
want_permissions='  contents: read
  issues: write'
[ "$(block permissions)" = "$want_permissions" ] ||
  problem "workflow permissions" "the permissions: block is not contents: read and issues: write"
[ "$(grep -c '^ *permissions:' "$workflow")" = 1 ] || problem "workflow permissions" "a job sets its own permissions"
want_concurrency='  group: advisory-feeds
  cancel-in-progress: false'
[ "$(block concurrency)" = "$want_concurrency" ] || problem "workflow concurrency" "two runs can overlap"
[ "$(grep -E '^ *runs-on:' "$workflow")" = "    runs-on: ubuntu-26.04" ] ||
  problem "workflow runner" "not one job on ubuntu-26.04"
grep -q '^ *- uses: actions/checkout@' "$workflow" || problem "workflow checkout" "no checkout"
if grep -Evq '@[0-9a-f]{40}( |$)' <<<"$(grep -E '^ *(- )?uses:' "$workflow")"; then
  problem "workflow pins" "an action is not pinned by commit"
fi
grep -q '^          persist-credentials: false$' "$workflow" || problem "workflow checkout" "the checkout keeps the token"
if grep -q 'continue-on-error' "$workflow"; then
  problem "workflow failure" "continue-on-error hides a failure"
fi

# The issue step is the last one, and the only one with the token.
issue_step="$(sed -n '/^      - name: Open or update the issue$/,$p' "$workflow")"
grep -Fxq "        if: failure() && github.ref == 'refs/heads/main'" <<<"$issue_step" ||
  problem "workflow issue step" "the condition is not a failure on main"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
grep -Fxq '          GH_TOKEN: ${{ github.token }}' <<<"$issue_step" || problem "workflow issue step" "no GH_TOKEN"
[ "$(grep -Ec 'GH_TOKEN|github\.token|secrets\.' "$workflow")" = 1 ] ||
  problem "workflow token" "another step gets the token or a secret"

# A step at its time limit fails and the issue step runs. A job at its limit is cancelled and it does not.
job_limit="$(sed -n 's/^    timeout-minutes: \([0-9]*\)$/\1/p' "$workflow")"
steps="$(grep -c '^      - ' "$workflow")"
limits="$(sed -n 's/^        timeout-minutes: \([0-9]*\)$/\1/p' "$workflow")"
[ "$(grep -c . <<<"$limits")" = "$steps" ] || problem "workflow time limits" "not one limit for each of the $steps steps"
sum=0
for limit in $limits; do sum=$((sum + limit)); done
[ "$sum" -lt "${job_limit:-0}" ] || problem "workflow time limits" "the steps take $sum minutes, the job ${job_limit:-none}"

for pin in RUSTUP_VERSION RUSTUP_SHA256; do
  value="$(sed -n "s/^      $pin: //p" "$workflow")"
  [ -n "$value" ] && [ "$value" = "$(sed -n "s/^      $pin: //p" "$integration")" ] ||
    problem "workflow rustup" "$pin differs from integration.yml"
done

if [ "$failures" -ne 0 ]; then
  echo "test_advisory_feeds: $failures failure(s)"
  exit 1
fi
echo "test_advisory_feeds: PASS"
