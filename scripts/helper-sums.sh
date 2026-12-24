#!/usr/bin/env bash
# Checks the helper checksums of the builds of .github/workflows/ci.yml, and prints the job summary in Markdown
# on standard output.
#
# Usage:
#   helper-sums.sh linux <Linux result> <Linux sums> <base sums> <base sha> <head sha>
#   helper-sums.sh compare <Linux result> <macOS result> <Linux sums> <macOS sums> <head sha>
#
# "linux" is for the job helper-sums, which does not wait for macOS. It shows the lines of the base and of the
# head. "compare" is for the job helper-compare. When the macOS build has no result to compare, because no
# machine took the job or the build failed, it says NOT COMPARED and fails nothing.
#
# A result is needs.<job>.result of the workflow. When no machine took the job, it is "abandoned", which the
# GitHub documentation does not name, and the job itself is shown as cancelled. The sums files have the form of
# helper/SHA256SUMS.
# <base sums> is empty when the base did not build, which fails nothing.
#
# The files come from jobs that ran code of the pull request, so they can hold any text. The script prints
# lines only from a file that has exactly the two lines of the form, and only their two hashes vary.
#
# Exit 0 on PASS and on NOT COMPARED. Exit 1 when the Linux build did not pass, a file that must be there is
# missing or malformed, the two systems differ, or a result is not a known word. Exit 2 on wrong arguments.
set -uo pipefail
export LC_ALL=C

usage() {
  echo "usage: helper-sums.sh linux <Linux result> <Linux sums> <base sums> <base sha> <head sha>" >&2
  echo "       helper-sums.sh compare <Linux result> <macOS result> <Linux sums> <macOS sums> <head sha>" >&2
  exit 2
}
sha='^[0-9a-f]{40}$'
[ "$#" -eq 6 ] && [[ "$6" =~ $sha ]] || usage
mode=$1 linux_result=$2 head_sha=$6
case "$mode" in
  linux)
    [[ "$5" =~ $sha ]] || usage
    linux=$3 base=$4 base_sha=$5
    ;;
  compare) macos_result=$3 linux=$4 macos=$5 ;;
  *) usage ;;
esac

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
case "$linux_result" in
  success) ;;
  failure | cancelled | skipped | abandoned) fail "the Linux build did not pass, its result is $linux_result." ;;
  *) fail "the result of the Linux build is not known." ;;
esac
valid "$linux" || fail "the checksums of the Linux build are missing or malformed."

if [ "$mode" = compare ]; then
  case "$macos_result" in
    success) ;;
    failure | cancelled | skipped | abandoned)
      # The file of an earlier attempt can still be there, so it is not read.
      printf '\nNOT COMPARED: the macOS build did not pass, its result is %s.\n' "$macos_result"
      exit 0
      ;;
    *) fail "the result of the macOS build is not known." ;;
  esac
  valid "$macos" || fail "the checksums of the macOS build are missing or malformed."
  if ! cmp -s "$linux" "$macos"; then
    lines "Linux, head \`$head_sha\`" "$linux"
    lines "macOS, head \`$head_sha\`" "$macos"
    fail "the Linux and the macOS build gave different helpers, so the build is not reproducible."
  fi
  lines "Head \`$head_sha\`" "$linux"
  printf '\nPASS: the Linux and the macOS build gave the same helpers.\n'
  exit 0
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
printf '\nPASS: the Linux build gave a valid helper. The job helper-compare compares it with macOS.\n'
