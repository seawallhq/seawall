#!/usr/bin/env bash
# Tests scripts/helper-sums.sh, which the job helper-sums of .github/workflows/ci.yml runs on the checksums of
# the Linux and the macOS build, and reads ci.yml and release.yml: when the jobs run, their rights, and that
# both jobs of the release compare with helper/SHA256SUMS.release.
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

# run <want exit> <name> <result> <linux> <macos> <base>
run() {
  local want=$1 rc=0
  name=$2
  "$script" "$3" "$work/$4" "$work/$5" "$work/$6" "$base_sha" "$head_sha" >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" = "$want" ] || fail "$name: exit $rc, not $want"
  [ ! -s "$work/err" ] || fail "$name: an error line: $(cat "$work/err")"
}
says() { grep -qF -- "$1" "$work/out" || fail "$name: no '$1'"; }
silent() { ! grep -qF -- "$1" "$work/out" || fail "$name: it prints '$1'"; }

run 0 "equal builds, the helper of the base" success one same same
says "The helper is the same as on the base."
says "Base \`$base_sha\`:"
says "Head \`$head_sha\`:"
says "PASS: "
[ "$(grep -cxF "$(head -n 1 "$work/one")" "$work/out")" = 2 ] || fail "$name: not both x86_64 lines"
run 0 "equal builds, a changed helper" success one same other
says "The helper changed."
says "$(tail -n 1 "$work/other")"
says "$(tail -n 1 "$work/one")"
run 0 "a base that did not build" success one same empty
says "The helper of the base \`$base_sha\` did not build"
silent "The helper changed."

run 1 "two different builds" success one other one
says "FAIL: the Linux and the macOS build gave different helpers"
says "$(tail -n 1 "$work/one")"
says "$(tail -n 1 "$work/other")"
for result in failure cancelled skipped; do
  run 1 "the result $result" "$result" one same same
  says "FAIL: a helper build did not pass, its result is $result."
done
run 1 "another result" "[evil]" one same same
silent evil
for bad in missing empty short swapped long upper markdown zero-byte link; do
  run 1 "a $bad file of Linux" success "$bad" same same
  says "FAIL: the checksums of the Linux build are missing or malformed."
  silent evil
  run 1 "a $bad file of macOS" success one "$bad" same
  says "FAIL: the checksums of the macOS build are missing or malformed."
  silent evil
  # The same bad file twice is not a pass either.
  run 1 "a $bad file of both" success "$bad" "$bad" same
  [ "$bad" != empty ] || continue
  run 1 "a $bad file of the base" success one same "$bad"
  says "FAIL: the checksums of the base are missing or malformed."
  silent evil
done
: >"$work/out"
for args in "success a b c $base_sha" "success a b c $base_sha main"; do
  rc=0
  # shellcheck disable=SC2086 # The words are the arguments.
  "$script" $args >/dev/null 2>&1 || rc=$?
  [ "$rc" = 2 ] || fail "wrong arguments '$args': exit $rc"
done

# The workflows, without their comments.
ci="$(grep -vE '^ *#' "$root/.github/workflows/ci.yml")"
release="$(grep -vE '^ *#' "$root/.github/workflows/release.yml")"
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
has "helper-build" "$build" "          - system: linux"
has "helper-build" "$build" "            runner: ubuntu-26.04"
has "helper-build" "$build" "          - system: macos"
has "helper-build" "$build" "            runner: macos-26"
has "helper-build" "$build" "      fail-fast: false"
has "helper-build" "$build" "          overwrite: true"
[ "$(printf '%s\n' "$build" | grep -c 'continue-on-error')" = 1 ] || fail "not only the base step may fail"
[ "$(printf '%s\n' "$build" | grep -cE '^    if:')" = 0 ] || fail "helper-build does not always run"
compare="$(job "$ci" helper-sums)"
has "helper-sums" "$compare" "    needs: helper-build"
has "helper-sums" "$compare" "    if: always()"
has "helper-sums" "$compare" "          BUILD_RESULT: \${{ needs.helper-build.result }}"
[ "$(printf '%s\n' "$compare" | grep -A1 'name: Compare' | tail -n 1)" = "        if: always()" ] ||
  fail "the compare step does not always run"
grep -qE '^          scripts/helper-sums\.sh ' <<<"$compare" || fail "helper-sums does not run the script"
! grep -q 'continue-on-error' <<<"$compare" || fail "helper-sums may fail without an effect"

permissions="$(printf '%s\n' "$release" | grep -A1 'permissions:' | tr -s ' \n' ' ')"
[ "$permissions" = "permissions: {} -- permissions: contents: read -- permissions: contents: write " ] ||
  fail "release.yml has other permissions: $permissions"
has "release.yml, build" "$(job "$release" build)" "          cargo run --locked -p xtask -- helper-build --check-release"
publish="$(job "$release" publish)"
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
mkdir -p "$work/ws/helper" "$work/ws/target/helper"
echo x86 >"$work/ws/target/helper/seawall-helper-x86_64"
echo arm >"$work/ws/target/helper/seawall-helper-aarch64"
good="$(cd "$work/ws/target/helper" && sha256sum seawall-helper-x86_64 seawall-helper-aarch64)"
# published <want: yes or no> <name> <text of SHA256SUMS.release>
published() {
  local got=no rc
  rm -f "$work/ws/helper/SHA256SUMS"
  printf '%s' "$3" >"$work/ws/helper/SHA256SUMS.release"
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
published no "one changed digit" "$(printf '%s' "$first" | tr '0-9a-f' '1-9a-f0')${good:1}"$'\n'

[ "$failures" -eq 0 ] || exit 1
echo "test_helper_sums: all cases passed"
