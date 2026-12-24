#!/usr/bin/env bash
# Compares the helper checksums of the Linux and the macOS build, for the job helper-sums of
# .github/workflows/ci.yml, and prints the job summary in Markdown on standard output.
#
# Usage: helper-sums.sh <build result> <Linux sums> <macOS sums> <base sums> <base sha> <head sha>
#
# <build result> is needs.helper-build.result of the workflow. The sums files have the form of
# helper/SHA256SUMS. <base sums> is empty when the base did not build, which fails nothing.
#
# The files come from jobs that ran code of the pull request, so they can hold any text. The script prints
# lines only from a file that has exactly the two lines of the form, and only their two hashes vary.
#
# Exit 0 when the build passed and both systems gave the same lines. Exit 1 when the result is not success, a
# file is missing or malformed, or the two differ. Exit 2 on wrong arguments.
set -uo pipefail
export LC_ALL=C

if [ "$#" -ne 6 ] || ! [[ "$5 $6" =~ ^[0-9a-f]{40}\ [0-9a-f]{40}$ ]]; then
  echo "usage: helper-sums.sh <build result> <Linux sums> <macOS sums> <base sums> <base sha> <head sha>" >&2
  exit 2
fi
result=$1 linux=$2 macos=$3 base=$4 base_sha=$5 head_sha=$6

# The length of the two lines: two hashes of 64 digits, two blanks and a newline each, and the names.
form_length=177

# valid <file>: whether the file is exactly the two lines, x86_64 first.
valid() {
  local x86 arm
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(wc -c <"$1")" -eq "$form_length" ] || return 1
  { IFS= read -r x86 && IFS= read -r arm; } 2>/dev/null <"$1" || return 1
  [[ "$x86" =~ ^[0-9a-f]{64}\ \ seawall-helper-x86_64$ ]] &&
    [[ "$arm" =~ ^[0-9a-f]{64}\ \ seawall-helper-aarch64$ ]] || return 1
  # read drops a zero byte, so the file is compared with what was read.
  printf '%s\n%s\n' "$x86" "$arm" | cmp -s - "$1"
}

# lines <title> <valid file>
lines() {
  printf '\n%s:\n\n```text\n' "$1"
  cat "$2"
  printf '```\n'
}

fail() {
  printf '\nFAIL: %s\n' "$1"
  exit 1
}

printf '### Helper checksums\n'
case "$result" in
  success) ;;
  failure | cancelled | skipped) fail "a helper build did not pass, its result is $result." ;;
  *) fail "the result of the helper builds is not known." ;;
esac
valid "$linux" || fail "the checksums of the Linux build are missing or malformed."
valid "$macos" || fail "the checksums of the macOS build are missing or malformed."
if ! cmp -s "$linux" "$macos"; then
  lines "Linux, head \`$head_sha\`" "$linux"
  lines "macOS, head \`$head_sha\`" "$macos"
  fail "the Linux and the macOS build gave different helpers, so the build is not reproducible."
fi

if [ -f "$base" ] && [ ! -L "$base" ] && [ ! -s "$base" ]; then
  printf '\n%s\n' "The helper of the base \`$base_sha\` did not build, so there is nothing to compare the head with."
elif valid "$base"; then
  if cmp -s "$base" "$linux"; then
    printf '\nThe helper is the same as on the base.\n'
  else
    printf '\nThe helper changed.\n'
  fi
  lines "Base \`$base_sha\`" "$base"
else
  fail "the checksums of the base are missing or malformed."
fi
lines "Head \`$head_sha\`" "$linux"
printf '\nPASS: the Linux and the macOS build gave the same helpers.\n'
