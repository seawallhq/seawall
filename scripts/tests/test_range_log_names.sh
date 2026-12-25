#!/usr/bin/env bash
# Tests log_stem of range/up.sh, which names the console and QEMU logs of each start of a range
# machine. It takes the function out of the script and runs it with sh on a temporary run folder, so
# it starts no virtual machine. A repeated start gets a name of its own, also when only the QEMU log
# of the earlier one exists, and range/down.sh copies every name.
#
# check.sh runs this test when one of these changes: range/up.sh range/down.sh
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-log-names.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_log_names: FAIL $1"
  failures=$((failures + 1))
}

sed -n '/^log_stem() {$/,/^}$/p' "$root/range/up.sh" >"$work/log_stem.sh"
if [ "$(tail -n 1 "$work/log_stem.sh")" != '}' ]; then
  echo "test_range_log_names: FAIL range/up.sh has no function log_stem"
  exit 1
fi
run="$work/run"
mkdir "$run"

# start <suffix> <want>: the name of one more start of debian-planted, whose two logs it creates.
start() {
  local got
  # shellcheck disable=SC2016
  got="$(run="$run" sh -euc '. "$1"; log_stem debian-planted "$2"' sh "$work/log_stem.sh" "$1")" ||
    fail "log_stem failed for the suffix '$1'"
  [ "$got" = "$2" ] || fail "the suffix '$1' gave $got, not $2"
  : >"$run/$got.console"
  : >"$run/$got.qemu.log"
}

start '' debian-planted
start .dpkg-unreadable debian-planted.dpkg-unreadable
start .base debian-planted.base
start .dpkg-unreadable debian-planted.dpkg-unreadable.2
start .base debian-planted.base.2
start .base debian-planted.base.3
# Only the QEMU log of an earlier start.
rm "$run/debian-planted.base.3.console"
start .base debian-planted.base.4
: >"$run/debian-planted.base.3.console"

# The names that the loop of range/down.sh over the logs takes in.
# shellcheck disable=SC2016
grep -qF 'for f in "$run"/*.console "$run"/*.qemu.log; do' "$root/range/down.sh" ||
  fail "range/down.sh does not copy *.console and *.qemu.log"
consoles=("$run"/*.console)
qemu_logs=("$run"/*.qemu.log)
[ "${#consoles[@]}" -eq 7 ] || fail "${#consoles[@]} console logs, not 7"
[ "${#qemu_logs[@]}" -eq 7 ] || fail "${#qemu_logs[@]} QEMU logs, not 7"

[ "$failures" -eq 0 ] || exit 1
echo "test_range_log_names: PASS"
