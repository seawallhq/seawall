#!/usr/bin/env bash
# Tests scripts/advisory-feeds.sh, which .github/workflows/advisory-feeds.yml runs once a week, with a stub
# seawall-fetch and a stub gh on PATH, and checks the workflow file itself: its triggers, its tokens, its pins
# and its time limits. It also checks the time limits of copies.yml, which has no test of its own. Uses no network.
#
# check.sh runs this test when one of these changes: scripts/advisory-feeds.sh
set -uo pipefail

while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep -E '^(GIT_|GITHUB_|GH_)')

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/advisory-feeds.sh"
workflow="$root/.github/workflows/advisory-feeds.yml"
integration="$root/.github/workflows/integration.yml"
release="$root/.github/workflows/release.yml"
copies="$root/.github/workflows/copies.yml"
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
early="The run failed before the conversion, or its error lines were lost. The log of the run says which step failed.

$link"
silent="The conversion started and gave no error line. The log of the run says more.

$link"
irregular="The file with the error lines is not a regular file, so its text is left out.

$link"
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

# A feed that no longer gives any fix for a release: the program says success, and the errors file says why the run
# failed.
new_case no-entry
generation debian-12=0=30 debian-13=7=720
expect_fetch "no entry" 1 "advisory-feeds: FAIL no entry for debian-12"
printed "no entry" "debian-12: 0 entries, 30 bytes"
printed "no entry" "debian-13: 7 entries, 720 bytes"
echo "advisory-feeds: no entry for debian-12" | cmp -s - "$STUB/run/feeds/errors" ||
  problem "no entry" "the errors file differs"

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
same_body "no line of the program" 1 "$silent"

new_case empty-errors
expect_issue "empty errors file" 0 "advisory-feeds: OPENED #41" ""
same_body "empty errors file" 1 "$silent"

# A step before the feeds failed, so the folder is not there.
new_case no-errors
expect "no folder" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "no folder" 1 "$early"

# The errors file comes from a job that runs foreign code, so it can hold anything. In Markdown a carriage return
# ends a line, so the first line would close the code block.
new_case control-characters
{
  printf 'seawall-fetch: one\r```\r@name\n'
  printf 'seawall-fetch: two\r\n'
  printf 'seawall-fetch: \033[31mred\033[0m \000nul \t\v\f\177 \302\205 \342\200\250 end\n'
  printf 'advisory-feeds: no entry for debian-12\n'
} >"$STUB/control"
mkdir -p "$STUB/run/feeds"
cp "$STUB/control" "$STUB/run/feeds/errors"
expect "control characters" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "control characters" 1 "${fence}text
seawall-fetch: one\`\`\`@name
seawall-fetch: two
seawall-fetch: [31mred[0m nul    end
advisory-feeds: no entry for debian-12
$fence

$link"

# 50 lines of 500 characters are the most that the text takes.
new_case many-lines
long="$(printf '%600s' '' | tr ' ' x)"
mkdir -p "$STUB/run/feeds"
for n in $(seq 60); do echo "seawall-fetch: $n $long"; done >"$STUB/run/feeds/errors"
expect "many long lines" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
[ "$(grep -c '^seawall-fetch: ' "$STUB/body-1")" = 50 ] || problem "many long lines" "not 50 lines"
[ "$(awk '{ if (length($0) > n) n = length($0) } END { print n }' "$STUB/body-1")" = 500 ] ||
  problem "many long lines" "the longest line has not 500 characters"
[ "$(tail -n 1 "$STUB/body-1")" = "$link" ] || problem "many long lines" "the link is not the last line"

# One line without an end, larger than the part that is read.
new_case huge-line
mkdir -p "$STUB/run/feeds"
{
  printf 'seawall-fetch: '
  head -c 3000000 /dev/zero | tr '\0' x
} >"$STUB/run/feeds/errors"
expect "huge line" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
[ "$(wc -c <"$STUB/body-1")" -lt 1000 ] || problem "huge line" "the text is too long"

# A link could name any file of the machine.
new_case link
mkdir -p "$STUB/run/feeds"
echo "seawall-fetch: secret" >"$STUB/target"
ln -s "$STUB/target" "$STUB/run/feeds/errors"
expect "link" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "link" 1 "$irregular"

new_case dangling-link
mkdir -p "$STUB/run/feeds"
ln -s "$STUB/missing" "$STUB/run/feeds/errors"
expect "dangling link" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "dangling link" 1 "$irregular"

new_case errors-folder
mkdir -p "$STUB/run/feeds/errors"
expect "folder named errors" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "folder named errors" 1 "$irregular"

# Nothing writes to the pipe, so a read of it would wait for ever.
new_case errors-pipe
mkdir -p "$STUB/run/feeds"
mkfifo "$STUB/run/feeds/errors"
expect "pipe named errors" 0 "advisory-feeds: OPENED #41" issue "$STUB/run/feeds"
same_body "pipe named errors" 1 "$irregular"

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
# job <name>: the lines of that job, without its key line and comments.
job() {
  block jobs | awk -v key="  $1:" '$0 == key { on = 1; next } on && /^  [^ ]/ { on = 0 } on'
}
# rights <name>: the permissions of that job.
rights() {
  job "$1" | awk '$0 == "    permissions:" { on = 1; next } on && !/^      / { on = 0 } on'
}
feeds_job="$(job feeds)"
issue_job="$(job issue)"
[ "$(block jobs | grep -E '^  [^ ]')" = "  feeds:
  issue:" ] || problem "workflow jobs" "the jobs are not feeds and issue"
grep -Fxq 'permissions: {}' "$workflow" || problem "workflow permissions" "the workflow itself grants a right"
[ "$(rights feeds)" = "      contents: read" ] ||
  problem "workflow permissions" "the rights of the job feeds are not contents: read"
[ "$(rights issue)" = "      contents: read
      issues: write" ] || problem "workflow permissions" "the rights of the job issue are not contents: read and issues: write"
[ "$(grep -c '^ *permissions:' "$workflow")" = 3 ] || problem "workflow permissions" "not one block for the workflow and each job"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
want_concurrency='  group: advisory-feeds-${{ github.ref }}
  cancel-in-progress: false'
[ "$(block concurrency)" = "$want_concurrency" ] || problem "workflow concurrency" "two runs on main can overlap"
[ "$(grep -E '^ *runs-on:' "$workflow" | sort | uniq -c | tr -s ' ')" = " 2 runs-on: ubuntu-26.04" ] ||
  problem "workflow runner" "not two jobs on ubuntu-26.04"
if grep -Evq '@[0-9a-f]{40}( |$)' <<<"$(grep -E '^ *(- )?uses:' "$workflow")"; then
  problem "workflow pins" "an action is not pinned by commit"
fi
for name in feeds issue; do
  [ "$(job "$name" | sed -n '/^    steps:$/{n;p;}' | grep -c 'uses: actions/checkout@')" = 1 ] ||
    problem "workflow checkout" "the first step of the job $name is not the checkout"
  [ "$(job "$name" | grep -c '^          persist-credentials: false$')" = 1 ] ||
    problem "workflow checkout" "the checkout of the job $name keeps the token"
done
if grep -q 'continue-on-error' "$workflow"; then
  problem "workflow failure" "continue-on-error hides a failure"
fi

# The errors file is all that goes from the first job to the second, which runs only the script of its own checkout.
upload="$(sed -n '/^      - name: Upload the error lines$/,$p' <<<"$feeds_job")"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
for line in '        if: failure()' '          name: feed-errors' '          path: ${{ runner.temp }}/advisory-feeds/errors'; do
  grep -Fxq -- "$line" <<<"$upload" || problem "workflow artifact" "the upload lacks the line '$line'"
done
grep -Fxq '          name: feed-errors' <<<"$issue_job" || problem "workflow artifact" "the job issue downloads another artifact"
# shellcheck disable=SC2016 # the variable is one of the workflow's shell
want_runs='        run: bash scripts/advisory-feeds.sh issue "$RUNNER_TEMP/feed-errors"'
[ "$(grep -E '^ *(- )?run:' <<<"$issue_job")" = "$want_runs" ] ||
  problem "workflow issue job" "the job issue runs another command than the script"
grep -Fxq '    needs: feeds' <<<"$issue_job" || problem "workflow issue job" "it does not wait for the job feeds"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
want_if='    if: ${{ !cancelled() && needs.feeds.result != '"'success' && github.ref == 'refs/heads/main' }}"
grep -Fxq -- "$want_if" <<<"$issue_job" || problem "workflow issue job" "the condition is not a run on main without success"

# The issue step is the last one, and the only one that names the token. It runs also without the artifact.
issue_step="$(sed -n '/^      - name: Open or update the issue$/,$p' <<<"$issue_job")"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
grep -Fxq '        if: ${{ !cancelled() }}' <<<"$issue_step" || problem "workflow issue step" "a missing artifact stops it"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
grep -Fxq '          GH_TOKEN: ${{ github.token }}' <<<"$issue_step" || problem "workflow issue step" "no GH_TOKEN"
[ "$(grep -c '^      - ' <<<"$issue_step")" = 1 ] || problem "workflow issue step" "it is not the last step"
[ "$(grep -v '^ *#' "$workflow" | grep -Ec 'GH_TOKEN|github\.token|secrets\.')" = 1 ] ||
  problem "workflow token" "another step names the token or a secret"

# A step at its time limit fails, and the error lines are still uploaded. A job at its limit is cancelled.
for name in feeds issue; do
  job_limit="$(job "$name" | sed -n 's/^    timeout-minutes: \([0-9]*\)$/\1/p')"
  steps="$(job "$name" | grep -c '^      - ')"
  limits="$(job "$name" | sed -n 's/^        timeout-minutes: \([0-9]*\)$/\1/p')"
  [ "$(grep -c . <<<"$limits")" = "$steps" ] ||
    problem "workflow time limits" "not one limit for each of the $steps steps of the job $name"
  sum=0
  for limit in $limits; do sum=$((sum + limit)); done
  [ "$sum" -lt "${job_limit:-0}" ] ||
    problem "workflow time limits" "the steps of the job $name take $sum minutes, the job ${job_limit:-none}"
done

# The same for copies.yml. Its job copies runs once for each entry of the matrix, and one step and the job take their
# limits from there. The entries of the job shelf have the same limits.
# copies_job <name>: the lines of that job of copies.yml.
copies_job() {
  awk -v key="  $1:" '$0 == "jobs:" { jobs = 1; next } jobs && $0 == key { on = 1; next }
    on && /^  [^ #]/ { on = 0 } on' "$copies"
}
[ "$(awk '$0 == "jobs:" { on = 1; next } on && /^  [^ #]/' "$copies")" = "  copies:
  shelf:" ] || problem "copies jobs" "the jobs are not copies and shelf"
# shellcheck disable=SC2016 # the literal text of a GitHub expression
{
  suite_limit='${{ matrix.suite-minutes }}'
  job_limit='    timeout-minutes: ${{ matrix.job-minutes }}'
}
grep -Fxq -- "$job_limit" <<<"$(copies_job copies)" ||
  problem "copies time limits" "the job copies does not take its limit from the matrix"
for name in copies shelf; do
  steps="$(copies_job "$name" | grep -c '^      - ')"
  limits="$(copies_job "$name" | sed -n 's/^        timeout-minutes: //p')"
  [ "$(grep -c . <<<"$limits")" = "$steps" ] ||
    problem "copies time limits" "not one limit for each of the $steps steps of the job $name"
  sum="$(awk '/^[0-9]+$/ { sum += $1 } END { print sum + 0 }' <<<"$limits")"
  if [ "$name" = shelf ]; then
    [ "$(grep -Exc '[0-9]+' <<<"$limits")" = "$steps" ] ||
      problem "copies time limits" "a limit of the job shelf is no number"
    job_minutes="$(copies_job shelf | sed -n 's/^    timeout-minutes: \([0-9]*\)$/\1/p')"
    [ "$sum" -lt "${job_minutes:-0}" ] ||
      problem "copies time limits" "the steps of the job shelf take $sum minutes, the job ${job_minutes:-none}"
    continue
  fi
  [ "$(grep -Fxc -- "$suite_limit" <<<"$limits")" = 1 ] ||
    problem "copies time limits" "not one step takes its limit from the matrix"
  legs=0
  while read -r leg suite_minutes job_minutes; do
    legs=$((legs + 1))
    [ "$((sum + suite_minutes))" -lt "$job_minutes" ] ||
      problem "copies time limits" "the steps of $leg take $((sum + suite_minutes)) minutes, the job $job_minutes"
  done < <(copies_job copies | awk '$1 == "-" && $2 == "leg:" { leg = $3 }
    $1 == "suite-minutes:" { suite = $2 }
    $1 == "job-minutes:" { print leg, suite, $2 }')
  [ "$legs" = 2 ] || problem "copies time limits" "$legs entries of the matrix have limits, not 2"
done

for pin in RUSTUP_VERSION RUSTUP_SHA256; do
  value="$(sed -n "s/^      $pin: //p" "$workflow")"
  for other in "$integration" "$release"; do
    # In integration.yml, the pin is that of the whole workflow.
    [ -n "$value" ] && [ "$value" = "$(sed -nE "s/^(  |      )$pin: //p" "$other")" ] ||
      problem "workflow rustup" "$pin differs from ${other##*/}"
  done
  for name in copies shelf; do
    [ "$value" = "$(copies_job "$name" | sed -n "s/^      $pin: //p")" ] ||
      problem "workflow rustup" "$pin differs from the job $name of copies.yml"
  done
done
[ "$(grep -c '^ *curl ' "$workflow")" = "$(grep -c '^ *curl .*--retry [1-9]' "$workflow")" ] ||
  problem "workflow downloads" "a download of curl has no retry"

if [ "$failures" -ne 0 ]; then
  echo "test_advisory_feeds: $failures failure(s)"
  exit 1
fi
echo "test_advisory_feeds: PASS"
