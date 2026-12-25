#!/usr/bin/env bash
# Tests claim_run of range/up.sh, which makes <dir>/run/ under the lock <dir>/run.lock and removes the
# lock at once. It takes the function out of range/up.sh and runs it with sh in temporary folders, so it
# starts no virtual machine. A stub mkdir stands in for one that lies about who made run/, one that fails, a
# signal and a KILL at that moment. A stub rm stands in for a signal while the lock is removed.
#
# check.sh runs this test when one of these changes: range/up.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-claim-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

sed -n '/^claim_run() {$/,/^}$/p' "$root/range/up.sh" >"$work/claim_run.sh"
if [ "$(tail -n 1 "$work/claim_run.sh")" != '}' ]; then
  echo "test_range_claim: FAIL range/up.sh has no function claim_run"
  exit 1
fi
# As range/up.sh around claim_run. The last line shows whether on_exit of up.sh runs range/down.sh.
cat >"$work/claim.sh" <<'EOF'
set -eu
run=$1
armed=0
die() {
  echo "up.sh: $*" >&2
  exit 1
}
. "$(dirname "$0")/claim_run.sh"
trap 'echo "armed=$armed"' EXIT
trap 'exit 1' HUP INT TERM
umask 077
claim_run
EOF
# STUB_MKDIR=lies makes run/ when it can and exits 0 also when it exists, as the mkdir of uutils coreutils
# 0.10.0 can for two calls at the same time. fail makes nothing. term makes run/, then sends TERM to the
# script and to itself, as a signal to the process group. kill sends KILL to the script first. rm does the
# same as term when STUB_MKDIR=rm, before the first removal, and removes nothing when STUB_MKDIR=stuck.
mkdir "$work/bin"
cat >"$work/bin/mkdir" <<'EOF'
#!/bin/sh
case "${STUB_MKDIR:-}" in
  lies) /bin/mkdir "$@" 2>/dev/null; exit 0 ;;
  fail) exit 1 ;;
  term) /bin/mkdir "$@"; kill -TERM "$PPID" "$$"; exit 0 ;;
  kill) kill -KILL "$PPID"; exit 1 ;;
esac
exec /bin/mkdir "$@"
EOF
cat >"$work/bin/rm" <<'EOF'
#!/bin/sh
case "${STUB_MKDIR:-}" in
  rm) [ -e "$0.sent" ] || { : >"$0.sent"; kill -TERM "$PPID" "$$"; } ;;
  stuck) exit 1 ;;
esac
exec /bin/rm "$@"
EOF
chmod +x "$work/bin/mkdir" "$work/bin/rm"

failures=0
fail() {
  echo "test_range_claim: FAIL $1"
  sed 's/^/  /' "$work/out"
  failures=$((failures + 1))
}
cases=0
new_folder() {
  dir="$work/range $((++cases))"
  /bin/mkdir "$dir"
}
# claim <mkdir> <want exit> <want armed> <name>: runs claim_run and checks how it ends.
claim() {
  local rc=0
  PATH="$work/bin:$PATH" STUB_MKDIR=$1 SEAWALL_RANGE_OWNER=token sh "$work/claim.sh" "$dir/run" >"$work/out" 2>&1 || rc=$?
  [ "$rc" = "$2" ] || fail "$4: exit $rc, not $2"
  grep -qxF "armed=$3" "$work/out" || fail "$4: not armed=$3"
}
# says <name> <line>: the output has the line.
says() {
  grep -qxF "up.sh: $2" "$work/out" || fail "$1: no line: $2"
}
no_lock() { [ ! -e "$dir/run.lock" ] || fail "$1: run.lock is left"; }
run_refused="exists or cannot be made: another range may run there, run range/down.sh first"
lock_refused="exists or cannot be made: another start may hold it, remove it only when no other start is running"

new_folder
claim lies 0 1 "the first start"
[ "$(cat "$dir/run/owner")" = token ] || fail "the first start: no owner"
no_lock "the first start"
echo first >"$dir/run/owner"
claim lies 1 0 "the second start"
says "the second start" "$dir/run $run_refused"
[ "$(cat "$dir/run/owner")" = first ] || fail "the second start: run/ was changed"
no_lock "the second start"

new_folder
claim fail 1 0 "a mkdir that fails"
[ -z "$(ls -A "$dir")" ] || fail "a mkdir that fails: something is left"

# up.sh is armed, so its on_exit runs down.sh, which removes run/.
for how in term rm; do
  new_folder
  claim "$how" 1 1 "TERM, $how"
  [ -d "$dir/run" ] || fail "TERM, $how: no run/"
  no_lock "TERM, $how"
done
[ -e "$work/bin/rm.sent" ] || fail "TERM, rm: no signal was sent"

new_folder
claim stuck 1 1 "a run.lock that cannot be removed"
says "a run.lock that cannot be removed" "$dir/run.lock cannot be removed: remove it before the next start"

# A start that gets KILL while it holds the lock leaves it. The next start refuses and changes nothing.
new_folder
{ PATH="$work/bin:$PATH" STUB_MKDIR="kill" sh "$work/claim.sh" "$dir/run" >"$work/out" 2>&1; } 2>/dev/null
[ "$(ls -A "$dir")" = run.lock ] || fail "a killed start: not run.lock alone"
claim real 1 0 "a start after a killed one"
says "a start after a killed one" "$dir/run.lock $lock_refused"
[ "$(ls -A "$dir")" = run.lock ] || fail "a start after a killed one: something changed"
rm "$dir/run.lock"
claim real 0 1 "a start after run.lock was removed"
no_lock "a start after run.lock was removed"

if [ "$failures" -ne 0 ]; then
  exit 1
fi
echo "test_range_claim: PASS"
