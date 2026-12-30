#!/usr/bin/env bash
# Tests scripts/helper-sums.sh in its two modes: "linux", which the job helper-sums of .github/workflows/ci.yml
# runs on the checksums of the Linux build, and "compare", which the job helper-compare runs on those of Linux
# and macOS. It also reads ci.yml and release.yml: when the jobs run, what each one waits for, which checksums
# it uploads and downloads, their rights, and that a release compares both builds with
# helper/SHA256SUMS.release. It reads daily.yml too: a release needs that full run, which waits for no macOS
# machine and holds no write token, and ci.yml and integration.yml leave nothing out there. It also calls
# copies.yml, which may only read. Last, it reads when the job integration of integration.yml runs.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
script="$root/scripts/helper-sums.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/helper-sums-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_helper_sums: FAIL $1"
  [ ! -s "$work/out" ] || sed 's/^/  /' "$work/out"
  failures=$((failures + 1))
}

base_sha="$(printf 'b%.0s' {1..40})"
head_sha="$(printf 'c%.0s' {1..40})"
# sums <digit> <digit>: a file with these hashes on standard output.
sums() {
  local x86 arm
  x86="$(printf "$1%.0s" {1..64})"
  arm="$(printf "$2%.0s" {1..64})"
  printf '%s  seawall-helper-x86_64\n%s  seawall-helper-aarch64\n' "$x86" "$arm"
}
sums 1 2 >"$work/one"
sums 1 2 >"$work/same"
sums 1 3 >"$work/other"
: >"$work/empty"
head -n 1 "$work/one" >"$work/short"
{ tail -n 1 "$work/one"; head -n 1 "$work/one"; } >"$work/swapped"
{ cat "$work/one"; echo more; } >"$work/long"
tr 1 A <"$work/one" >"$work/upper"
# The same length as a good file, with text that Markdown would show.
sed '1s/^1\{17\}/[evil](https:\/\/x)/' "$work/one" >"$work/markdown"
[ "$(wc -c <"$work/markdown")" -eq "$(wc -c <"$work/one")" ] || fail "the Markdown file has another length"
{ printf '\0'; tail -c +2 "$work/one"; } >"$work/zero-byte"
ln -s one "$work/link"

# run <want exit> <name> <argument>...
run() {
  local want=$1 rc=0
  name=$2
  shift 2
  "$script" "$@" >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" = "$want" ] || fail "$name: exit $rc, not $want"
  [ ! -s "$work/err" ] || fail "$name: an error line: $(cat "$work/err")"
}
# linux <want exit> <name> <Linux result> <Linux sums> <base sums>
linux() { run "$1" "linux, $2" linux "$3" "$work/$4" "$work/$5" "$base_sha" "$head_sha"; }
# compare <want exit> <name> <Linux result> <macOS result> <Linux sums> <macOS sums>
compare() { run "$1" "compare, $2" compare "$3" "$4" "$work/$5" "$work/$6" "$head_sha"; }
says() { grep -qF -- "$1" "$work/out" || fail "$name: no '$1'"; }
silent() { ! grep -qF -- "$1" "$work/out" || fail "$name: it prints '$1'"; }

linux 0 "the helper of the base" success one same
says "The helper is the same as on the base."
says "Base \`$base_sha\`:"
says "Head \`$head_sha\`:"
says "PASS: "
[ "$(grep -cxF "$(head -n 1 "$work/one")" "$work/out")" = 2 ] || fail "$name: not both x86_64 lines"
linux 0 "a changed helper" success one other
says "The helper changed."
says "$(tail -n 1 "$work/other")"
says "$(tail -n 1 "$work/one")"
linux 0 "a base that did not build" success one empty
says "The helper of the base \`$base_sha\` did not build"
silent "The helper changed."

compare 0 "equal builds" success success one same
says "Head \`$head_sha\`:"
says "$(tail -n 1 "$work/one")"
says "PASS: "
silent "NOT COMPARED"
compare 1 "two different builds" success success one other
says "FAIL: the Linux and the macOS build gave different helpers"
says "$(tail -n 1 "$work/one")"
says "$(tail -n 1 "$work/other")"
# GitHub gives "abandoned" when no machine took the job, although the job itself is shown as cancelled.
for result in failure cancelled skipped abandoned; do
  linux 1 "the result $result" "$result" one same
  says "FAIL: the Linux build did not pass, its result is $result."
  # The macOS file is one of an earlier attempt, which must not be read.
  compare 0 "the macOS result $result" success "$result" one other
  says "NOT COMPARED: "
  says "its result is $result."
  silent "PASS"
  silent "FAIL"
done
linux 1 "another result" "[evil]" one same
silent evil
compare 1 "another macOS result" success "[evil]" one same
silent evil
compare 1 "no Linux and no macOS build" failure cancelled one same
says "FAIL: the Linux build did not pass, its result is failure."
for bad in missing empty short swapped long upper markdown zero-byte link; do
  linux 1 "a $bad file of Linux" success "$bad" same
  says "FAIL: the checksums of the Linux build are missing or malformed."
  silent evil
  compare 1 "a $bad file of macOS" success success one "$bad"
  says "FAIL: the checksums of the macOS build are missing or malformed."
  silent evil
  # The same bad file twice is not a pass either.
  compare 1 "a $bad file of both" success success "$bad" "$bad"
  says "FAIL: the checksums of the Linux build are missing or malformed."
  silent evil
  [ "$bad" != empty ] || continue
  linux 1 "a $bad file of the base" success one "$bad"
  says "FAIL: the checksums of the base are missing or malformed."
  silent evil
done
: >"$work/out"
for args in "linux success a b $base_sha" "linux success a b $base_sha main" "compare success success a b main" \
  "linus success a b $base_sha $head_sha"; do
  rc=0
  # shellcheck disable=SC2086 # The words are the arguments.
  "$script" $args >/dev/null 2>&1 || rc=$?
  [ "$rc" = 2 ] || fail "wrong arguments '$args': exit $rc"
done

# The workflows, without their comments.
ci="$(grep -vE '^ *#' "$root/.github/workflows/ci.yml")"
release="$(grep -vE '^ *#' "$root/.github/workflows/release.yml")"
daily="$(grep -vE '^ *#' "$root/.github/workflows/daily.yml")"
# job <workflow text> <name>: the lines of one job.
job() { printf '%s\n' "$1" | awk -v start="  $2:" '$0 == start { on = 1; next } /^  [a-z]/ { on = 0 } on'; }
# has <what> <text> <whole line>
has() { grep -qxF -- "$3" <<<"$2" || fail "$1 has no line '$3'"; }

on="$(printf '%s\n' "$ci" | sed -n '/^on:$/,/^permissions:$/p')"
has "ci.yml, on" "$on" "  pull_request:"
has "ci.yml, on" "$on" "  merge_group:"
[ "$(printf '%s\n' "$ci" | grep -A1 'permissions:')" = "$(printf 'permissions:\n  contents: read')" ] ||
  fail "ci.yml has other permissions than contents: read"
build="$(job "$ci" helper-build)"
has "helper-build" "$build" "    runs-on: ubuntu-26.04"
has "helper-build" "$build" "          overwrite: true"
[ "$(printf '%s\n' "$build" | grep -c 'continue-on-error')" = 1 ] || fail "not only the base step may fail"
build_macos="$(job "$ci" helper-build-macos)"
has "helper-build-macos" "$build_macos" "    runs-on: macos-26"
has "helper-build-macos" "$build_macos" "          overwrite: true"
has "helper-build-macos" "$build_macos" "          name: helper-sums-macos"
! grep -q 'continue-on-error' <<<"$build_macos" || fail "helper-build-macos hides a failed build"
! grep -qE '^    if:' <<<"$build" || fail "helper-build does not always run"
[ "$(grep -E '^    if:' <<<"$build_macos")" = "    if: \${{ !inputs.without-macos }}" ] ||
  fail "helper-build-macos has another condition than the input without-macos"
# A push to main cancels the run of its group, and the daily run is on main too.
has "ci.yml" "$ci" "  group: ci-\${{ github.event_name }}-\${{ github.event.pull_request.number || github.ref }}"

# after <job text> <step name>: the line after the name of the step.
after() { printf '%s\n' "$1" | grep -A1 -- "- name: $2" | tail -n 1; }
sums="$(job "$ci" helper-sums)"
has "helper-sums" "$sums" "    needs: helper-build"
! grep -qi 'macos' <<<"$sums" || fail "helper-sums needs macOS"
has "helper-sums" "$sums" "          LINUX_RESULT: \${{ needs.helper-build.result }}"
[ "$(after "$sums" "Check the checksums")" = "        if: always()" ] || fail "the check step does not always run"
grep -qE '^          scripts/helper-sums\.sh linux ' <<<"$sums" || fail "helper-sums does not run the script"
compare="$(job "$ci" helper-compare)"
has "helper-compare" "$compare" "    needs: [helper-build, helper-build-macos]"
has "helper-compare" "$compare" "          LINUX_RESULT: \${{ needs.helper-build.result }}"
has "helper-compare" "$compare" "          MACOS_RESULT: \${{ needs.helper-build-macos.result }}"
[ "$(after "$compare" "Download the checksums of macOS")" = \
  "        if: \${{ always() && needs.helper-build-macos.result == 'success' }}" ] ||
  fail "helper-compare downloads a macOS file that can be missing"
[ "$(after "$compare" "Compare the checksums")" = "        if: always()" ] ||
  fail "the compare step does not always run"
grep -qE '^          scripts/helper-sums\.sh compare ' <<<"$compare" || fail "helper-compare does not run the script"
# Each system's own file, so that no build is compared with itself.
has "helper-compare" "$compare" "          name: helper-sums-linux"
has "helper-compare" "$compare" "          name: helper-sums-macos"
has "helper-compare" "$compare" "            \"\${RUNNER_TEMP}/linux/SHA256SUMS\" \"\${RUNNER_TEMP}/macos/SHA256SUMS\" \\"
has "helper-sums" "$sums" "    if: always()"
has "helper-compare" "$compare" "    if: \${{ always() && !inputs.without-macos }}"
for text in "$sums" "$compare"; do
  ! grep -q 'continue-on-error' <<<"$text" || fail "helper-sums or helper-compare may fail without an effect"
done

# permissions <workflow text>: each block with all its lines, on one line for each block.
permissions() {
  printf '%s\n' "$1" | awk '
    { indent = match($0, /[^ ]/) - 1; text = substr($0, indent + 1) }
    on && indent > at { block = block " " text; next }
    on { print block; on = 0 }
    text ~ /^permissions:/ { on = 1; at = indent; block = text }
    END { if (on) print block }'
}
want="$(printf 'permissions: %s\n' "{}" "contents: read" "contents: read" "contents: read actions: read" "contents: write")"
[ "$(permissions "$release")" = "$want" ] || fail "release.yml has other permissions: $(permissions "$release")"
want="$(printf 'permissions: %s\n' "contents: read" "contents: read actions: read")"
[ "$(permissions "$daily")" = "$want" ] || fail "daily.yml has other permissions: $(permissions "$daily")"
has "daily.yml, ci" "$(job "$daily" ci)" "      without-macos: true"
has "daily.yml, copies" "$(job "$daily" copies)" "    uses: ./.github/workflows/copies.yml"
copies="$(grep -vE '^ *#' "$root/.github/workflows/copies.yml")"
[ "$(permissions "$copies")" = "permissions: contents: read" ] ||
  fail "copies.yml has other permissions: $(permissions "$copies")"
# The full run, of the daily run and of a release. Without it, both would leave out what a pull request does.
has "ci.yml, check" "$(job "$ci" check)" "          SEAWALL_CHECK_ALL: \${{ github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/') }}"
# Only a pull request asks for the size, so only a pull request selects, and the merge queue runs everything. A tag is a
# push too, so the run that only compiles names the branch.
has "ci.yml, check" "$(job "$ci" check)" "          SEAWALL_CHECK_SELECT: \${{ steps.size.outputs.select == 'true' }}"
has "ci.yml, check" "$(job "$ci" check)" "          SEAWALL_CHECK_COMPILE_ONLY: \${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}"
integration="$(grep -vE '^ *#' "$root/.github/workflows/integration.yml")"
has "integration.yml, range" "$(job "$integration" range)" "          SEAWALL_CHECK_ALL: \${{ github.event_name != 'pull_request' && github.event_name != 'merge_group' }}"
[ "$(grep -c 'uses: actions/upload-artifact@' <<<"$integration")" = "$(grep -cx '          overwrite: true' <<<"$integration")" ] ||
  fail "integration.yml has an upload that a rerun of a failed leg cannot repeat"
# The required check. GitHub takes a skipped one as passed, so it runs also after a failed leg.
# A run of a pull request or of an entry of the merge queue ends the older one, which tests a commit that nobody
# waits for. A daily run and a release are never ended.
has "integration.yml" "$integration" \
  "  cancel-in-progress: \${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"
judge="$(job "$integration" integration)"
has "integration.yml, integration" "$judge" "    if: always()"
has "integration.yml, integration" "$judge" "    needs: [plan, range, passed]"
# The name of the job passed is what the merge queue and scripts/merge.sh take for a pass, so it needs the legs.
passed="$(job "$integration" passed)"
has "integration.yml, passed" "$passed" "    needs: [plan, range]"
[ "$(sed -n '/^    if: >-$/,/^    needs:/p' <<<"$passed" | sed '1d;$d' | tr -s ' ' | tr -d '\n')" = \
  " always() && needs.plan.result == 'success' && (needs.range.result == 'success' || needs.range.result == 'skipped' && needs.plan.outputs.run == 'no')" ] ||
  fail "integration.yml, passed: it can run without the legs"
want="$(printf 'permissions: %s\n' "contents: read" "contents: read actions: read")"
[ "$(permissions "$integration")" = "$want" ] || fail "integration.yml has other permissions: $(permissions "$integration")"
# Only the merge queue takes a pass, and only a whole run of a pull request offers one.
has "integration.yml, plan" "$(job "$integration" plan)" "          QUEUE_REF: \${{ github.event_name == 'merge_group' && github.ref || '' }}"
check="$(job "$ci" check)"
[ "$(after "$check" "Look for the pass of the pull request" | tr -d ' ')" = "id:pass" ] ||
  fail "ci.yml, check has no step pass"
[ "$(grep -A2 -- "- name: Look for the pass of the pull request" <<<"$check" | tail -n 1)" = \
  "        if: github.event_name == 'merge_group'" ] || fail "ci.yml looks for a pass outside the merge queue"
# step_of <job text> <step name>: the lines of one step.
step_of() { printf '%s\n' "$1" | awk -v name="      - name: $2" '/^      - / { on = ($0 == name) } on'; }
# variables <step text>: its variables, without those of sccache, which change no result.
variables() {
  sed -n '/^        env:$/,/^        run:/p' <<<"$1" | grep '^          ' |
    grep -vE '^ *(SCCACHE_GHA_ENABLED|RUSTC_WRAPPER|CARGO_INCREMENTAL|SCCACHE_IGNORE_SERVER_IO_ERROR):'
}
# The size comes from the plan of the workflow integration, so both must ask with the same variables. A step that
# fails must not fail the job, which then runs everything.
size="$(step_of "$check" "Choose the size of the check")"
has "ci.yml, the size of the check" "$size" "        id: size"
has "ci.yml, the size of the check" "$size" "        if: github.event_name == 'pull_request'"
has "ci.yml, the size of the check" "$size" "        continue-on-error: true"
want="$(variables "$(step_of "$(job "$integration" plan)" "Choose the legs")" | grep -v '^ *QUEUE_REF:')"
[ -n "$want" ] && [ "$(variables "$size")" = "$want" ] ||
  fail "ci.yml asks for the size of the check with other variables than integration.yml: $(variables "$size")"
# Without a pass, no step is left out. Every step has the condition but these four: the checkout, the search for the
# pass, and the two that run on a pull request only, which are the size and the last one.
steps="$(grep -cE '^      - ' <<<"$check")"
[ "$(grep -cxF "        if: steps.pass.outputs.run == ''" <<<"$check")" = "$((steps - 4))" ] ||
  fail "ci.yml, check has a step with another condition than the pass"
whole="$(job "$ci" whole)"
has "ci.yml, whole" "$whole" "    needs: check"
has "ci.yml, whole" "$whole" "    if: github.event_name == 'pull_request' && needs.check.outputs.every == 'yes'"
has "release.yml, daily" "$(job "$release" daily)" "    uses: ./.github/workflows/daily.yml"
for name in build build-macos; do
  text="$(job "$release" "$name")"
  has "release.yml, $name" "$text" "          cargo run --locked -p xtask -- helper-build --check-release"
  has "release.yml, $name" "$text" "          overwrite: true"
done
has "release.yml, build-macos" "$text" "    runs-on: macos-26"
has "release.yml, build-macos" "$text" "          name: macos-sums"
has "release.yml, build-macos" "$text" "          path: helper/SHA256SUMS"
unpublished="$(job "$release" not-published)"
has "not-published" "$unpublished" "    needs: [build, build-macos, daily]"
has "not-published" "$unpublished" \
  "    if: always() && (needs.build-macos.result != 'success' || needs.daily.result != 'success')"
# unpublished_says <macOS result> <daily result>: runs the step, which must fail, and keeps its lines in $work/out.
unpublished_step="$(sed -n '/run: |/,$p' <<<"$unpublished" | sed 1d)"
unpublished_says() {
  name="not-published, build-macos $1, daily $2"
  ! MACOS_RESULT=$1 DAILY_RESULT=$2 GITHUB_REF_NAME=v1.2.3 GITHUB_RUN_ID=7 GITHUB_STEP_SUMMARY="$work/summary" \
    bash -eo pipefail -c "$unpublished_step" >"$work/out" 2>&1 || fail "$name: exit 0"
}
unpublished_says success failure
says "The result of daily is failure."
silent "build-macos"
unpublished_says abandoned success
says "No macOS machine took the job."
silent "daily"
publish="$(job "$release" publish)"
has "publish" "$publish" "    needs: [build, build-macos, daily]"
has "publish" "$publish" "          name: macos-sums"
has "publish" "$publish" "          path: target/macos"
# The step itself, in a folder like the workspace of the job.
step="$(printf '%s\n' "$publish" | awk '/name: Check the helpers/ { on = 1 } /name: Publish/ { on = 0 } on' | sed -n '/run: |/,$p' | sed 1d)"
[ -n "$step" ] || fail "publish has no step that checks the helpers"
command -v sha256sum >/dev/null 2>&1 || sha256sum() {
  [ "$1" = --strict ] && shift
  shasum -a 256 "$@"
}
publish_check() (
  export GITHUB_WORKSPACE="$work/ws"
  cd "$GITHUB_WORKSPACE/target/helper" || exit 9
  set -eo pipefail
  eval "$step"
)
rm -rf "$work/ws"
mkdir -p "$work/ws/helper" "$work/ws/target/helper" "$work/ws/target/macos"
echo x86 >"$work/ws/target/helper/seawall-helper-x86_64"
echo arm >"$work/ws/target/helper/seawall-helper-aarch64"
good="$(cd "$work/ws/target/helper" && sha256sum seawall-helper-x86_64 seawall-helper-aarch64)"
# published <want: yes or no> <name> <text of SHA256SUMS.release> [<text of the macOS file, or "missing">]
# Without the last argument, the macOS build gave the right sums.
published() {
  local got=no rc macos=${4-$good$'\n'}
  rm -f "$work/ws/helper/SHA256SUMS"
  printf '%s' "$3" >"$work/ws/helper/SHA256SUMS.release"
  printf '%s' "$macos" >"$work/ws/target/macos/SHA256SUMS"
  [ "$macos" != missing ] || rm "$work/ws/target/macos/SHA256SUMS"
  # Not in a condition: that would turn errexit off in the step.
  publish_check >"$work/out" 2>&1
  rc=$?
  [ "$rc" -ne 0 ] || got=yes
  [ "$got" = "$1" ] || fail "publish with $2: passes: $got"
  if [ "$1" = yes ]; then
    cmp -s "$work/ws/helper/SHA256SUMS" "$work/ws/helper/SHA256SUMS.release" || fail "the asset SHA256SUMS is no copy"
  fi
}
published yes "the right sums" "$good"$'\n'
published no "an empty file" ""
published no "one line" "$(printf '%s\n' "$good" | head -n 1)"$'\n'
first="${good:0:1}"
changed="$(printf '%s' "$first" | tr '0-9a-f' '1-9a-f0')${good:1}"$'\n'
published no "one changed digit" "$changed"
published no "another build on macOS" "$good"$'\n' "$changed"
published no "no file of macOS" "$good"$'\n' missing
published no "one line of macOS" "$good"$'\n' "$(printf '%s\n' "$good" | head -n 1)"$'\n'

[ "$failures" -eq 0 ] || exit 1
echo "test_helper_sums: all cases passed"
