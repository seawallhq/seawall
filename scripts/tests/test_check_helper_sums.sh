#!/usr/bin/env bash
# Tests the step helper-sums-untracked of scripts/check.sh in temporary repositories: it fails when Git tracks
# helper/SHA256SUMS or helper/SHA256SUMS.inputs, and passes when the files are only there and ignored. The
# temporary repositories have no Cargo.toml, specs/suite.json or scripts/tests/*.sh, and stand-ins return at
# once for the tools of the other steps.
set -uo pipefail

# The temporary repository has no shell tests, so the inner check.sh never runs this test again. This guard
# is a safety net.
if [ -n "${CHECK_HELPER_SUMS_TEST:-}" ]; then
  exit 0
fi
export CHECK_HELPER_SUMS_TEST=1

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

work="$(mktemp -d "${TMPDIR:-/tmp}/check-helper-sums.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
for cmd in shellcheck gitleaks; do
  printf '#!/bin/sh\nexit 0\n' >"$work/bin/$cmd"
  chmod +x "$work/bin/$cmd"
done

failures=0
# case_of <name> <want exit> <want last line> [<tracked file>]
case_of() {
  local repo="$work/$1" status=0 output last
  mkdir -p "$repo/scripts" "$repo/helper"
  cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
  cp "$root/.gitignore" "$repo/.gitignore"
  printf 'raise SystemExit(0)\n' >"$repo/scripts/check_docs.py"
  for f in SHA256SUMS SHA256SUMS.inputs SHA256SUMS.new SHA256SUMS.inputs.new; do
    echo generated >"$repo/helper/$f"
  done
  : >"$repo/helper/SHA256SUMS.release"
  git -C "$repo" init -q -b main
  git -C "$repo" config --local user.email "test@example.com"
  git -C "$repo" config --local user.name "check-helper-sums test"
  git -C "$repo" config --local commit.gpgsign false
  git -C "$repo" add -A
  [ -z "${4:-}" ] || git -C "$repo" add -f "$4"
  git -C "$repo" commit -q -m "chore: stand-ins"
  output="$(cd "$repo" && PATH="$work/bin:$PATH" bash scripts/check.sh 2>&1)" || status=$?
  last="$(printf '%s\n' "$output" | tail -n 1)"
  # A PASS names the head. No tree is dirty, because every generated file is ignored.
  if [ "$status" != "$2" ] || [ "$last" != "${3/SHA/$(git -C "$repo" rev-parse HEAD)}" ] ||
    { [ -n "${4:-}" ] && ! grep -qxF "$4" <<<"$output"; }; then
    echo "test_check_helper_sums: FAIL $1: exit $status, last line '$last'"
    printf '%s\n' "$output" | sed 's/^/  /'
    failures=$((failures + 1))
  fi
}
case_of ignored 0 "check.sh: PASS SHA"
case_of tracked-sums 1 "check.sh: FAIL helper-sums-untracked" helper/SHA256SUMS
case_of tracked-inputs 1 "check.sh: FAIL helper-sums-untracked" helper/SHA256SUMS.inputs

[ "$failures" -eq 0 ] || exit 1
echo "test_check_helper_sums: all cases passed"
