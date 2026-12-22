#!/usr/bin/env bash
# Tests claim_run of range/up.sh, which takes the lock <dir>/run.lock and makes <dir>/run/. It takes the
# function out of range/up.sh and runs it with sh in temporary folders, so it starts no virtual machine. A
# stub mkdir stands in for one that lies about who made run/, one that fails and a signal at that moment.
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
# script and to itself, as a signal to the process group.
mkdir "$work/bin"
cat >"$work/bin/mkdir" <<'EOF'
#!/bin/sh
case "${STUB_MKDIR:-}" in
  lies) /bin/mkdir "$@" 2>/dev/null; exit 0 ;;
  fail) exit 1 ;;
  term) /bin/mkdir "$@"; kill -TERM "$PPID" "$$"; exit 0 ;;
esac
exec /bin/mkdir "$@"
EOF
chmod +x "$work/bin/mkdir"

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
refused() {
  grep -qxF "up.sh: $1 exists or cannot be made: another range may run there, run range/down.sh first" "$work/out" ||
    fail "$2: the refusal does not name $1"
}

new_folder
claim lies 0 1 "the first start"
[ "$(cat "$dir/run/owner")" = token ] || fail "the first start: no owner"
[ -f "$dir/run.lock" ] || fail "the first start: no run.lock"
echo first >"$dir/run/owner"
claim lies 1 0 "the second start"
refused "$dir/run.lock" "the second start"
[ "$(cat "$dir/run/owner")" = first ] || fail "the second start: run/ was changed"
[ -f "$dir/run.lock" ] || fail "the second start: run.lock is gone"

for how in real lies; do
  new_folder
  /bin/mkdir "$dir/run"
  claim "$how" 1 0 "a run/ without run.lock, mkdir $how"
  refused "$dir/run" "a run/ without run.lock, mkdir $how"
  [ -z "$(ls -A "$dir/run")" ] || fail "a run/ without run.lock, mkdir $how: run/ was changed"
  [ ! -e "$dir/run.lock" ] || fail "a run/ without run.lock, mkdir $how: run.lock is left"
done

new_folder
claim fail 1 0 "a mkdir that fails"
[ -z "$(ls -A "$dir")" ] || fail "a mkdir that fails: something is left"

# up.sh is armed, so its on_exit runs down.sh, which removes both.
new_folder
claim term 1 1 "TERM while run/ is made"
[ -d "$dir/run" ] || fail "TERM while run/ is made: no run/"
[ -f "$dir/run.lock" ] || fail "TERM while run/ is made: no run.lock"

if [ "$failures" -ne 0 ]; then
  exit 1
fi
echo "test_range_claim: PASS"
