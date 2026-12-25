#!/usr/bin/env bash
# Tests how range/down.sh removes <dir>/run/, on temporary folders with no pid file, so it needs no virtual
# machine. The file owner must go last: scripts/check-integration.sh stops only a range whose owner file
# holds its token, so a removal that is cut short must leave that file for the next try.
#
# check.sh runs this test when one of these changes: range/down.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-down-test.XXXXXX")" || exit 1
trap '/bin/rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_down: FAIL $1"
  failures=$((failures + 1))
}

# An rm that notes what is in run/ when run/ itself goes. With STUB_FAIL=1, a removal of anything in run/
# leaves the file stays and fails, as a removal that is cut short.
mkdir "$work/bin"
cat >"$work/bin/rm" <<'EOF'
#!/bin/sh
run=$SEAWALL_RANGE_DIR/run
for arg in "$@"; do
  [ "$arg" != "$run" ] || ls -A "$run" >"$STUB_NOTE"
done
if [ "${STUB_FAIL:-0}" = 1 ]; then
  case "$*" in
    *"$run"*)
      for f in "$run"/* "$run"/.[!.]*; do
        case " $* " in
          *" $f "* | *" $run "*) [ "${f##*/}" = stays ] || /bin/rm -rf "$f" ;;
        esac
      done
      exit 1
      ;;
  esac
fi
exec /bin/rm "$@"
EOF
chmod +x "$work/bin/rm"
export PATH="$work/bin:$PATH" STUB_NOTE="$work/note" SEAWALL_RANGE_DIR="$work/range"
run=$SEAWALL_RANGE_DIR/run

# fill: a run/ of a range whose machines are gone.
fill() {
  /bin/rm -rf "$SEAWALL_RANGE_DIR" "$STUB_NOTE"
  mkdir -p "$run/folder"
  echo token >"$run/owner"
  echo log >"$run/debian-planted.console"
  : >"$run/.hidden"
  : >"$run/folder/file"
  : >"$run/stays"
}
down() { "$root/range/down.sh" >"$work/out" 2>&1; }

fill
down || fail "a removal: exit $?"
[ "$(cat "$STUB_NOTE" 2>/dev/null)" = owner ] ||
  fail "a removal: run/ went with $(tr '\n' ' ' <"$STUB_NOTE") in it, not with owner alone"
[ ! -e "$run" ] || fail "a removal: run/ is left"
[ "$(cat "$SEAWALL_RANGE_DIR/logs/debian-planted.console")" = log ] || fail "a removal: no log"

fill
if STUB_FAIL=1 down; then fail "a removal that is cut short: exit 0"; fi
[ "$(cat "$run/owner" 2>/dev/null)" = token ] || fail "a removal that is cut short: owner is gone"
[ -e "$run/stays" ] || fail "a removal that is cut short: the stub removed everything"
down || fail "the second try: exit $?"
[ ! -e "$run" ] || fail "the second try: run/ is left"

fill
/bin/rm "$run/owner"
down || fail "a run/ without owner: exit $?"
[ ! -e "$run" ] || fail "a run/ without owner: run/ is left"

if [ "$failures" -ne 0 ]; then
  sed 's/^/  /' "$work/out"
  exit 1
fi
echo "test_range_down: PASS"
