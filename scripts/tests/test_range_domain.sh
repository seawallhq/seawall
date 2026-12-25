#!/usr/bin/env bash
# Tests range/domain/up.sh and range/domain/down.sh with a stub docker and a stub cargo first on PATH, so no
# container starts and no helper is built, and with the real openssl. It checks the files of <run folder>/run/ with their modes, the lock
# <run folder>/run.lock (two starts at once, a mkdir that lies about who made run/, a killed start, and that
# no start, refusal or signal leaves the lock), each failing step, signals, the time limits of up.sh and
# down.sh, and that a failed cleanup keeps run/ for a second try.
#
# check.sh runs this test when one of these changes: range/domain/
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd -P)" || exit 1
up=$root/range/domain/up.sh
down=$root/range/domain/down.sh
if ! command -v openssl >/dev/null 2>&1; then
  echo "test_range_domain.sh: openssl is not installed, and range/domain/up.sh needs it" >&2
  exit 1
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/range-domain-test.XXXXXX")" || exit 1
tmp="$(cd "$tmp" && pwd -P)" || exit 1
trap 'rm -rf "$tmp"' EXIT

# The stub docker. It writes each call to $STUB_CALLS, with the profiles of its environment.
# STUB_FAIL=<word> fails the compose call with that word. STUB_HANG=<word> makes it ignore TERM and wait,
# with its process id in $STUB_CALLS.hanging. A call of docker run empties the folder as the real one does.
# The arguments of a curl call in tool go to $STUB_CALLS.curl, one on each line, and those of one in
# web-planted to $STUB_CALLS.web.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
word=other
case "$*" in
  "compose version") word=version ;;
  *" build") word=build ;;
  *" up -d "*) word=start ;;
  *" exec "*) word=exec ;;
  *" --status exited "*) word=exited ;;
  *" ps "*) word=ps ;;
  *" logs "*) word=logs ;;
  *" down "*) word=down ;;
  run\ *) word=run ;;
esac
echo "$word ${COMPOSE_PROFILES:-}" >>"$STUB_CALLS"
case "$*" in
  *" tool curl "*) printf '%s\n' "$@" >"$STUB_CALLS.curl" ;;
  *" web-planted curl "*) printf '%s\n' "$@" >"$STUB_CALLS.web" ;;
esac
if [ "${STUB_HANG:-}" = "$word" ]; then
  trap '' TERM
  echo "$$" >"$STUB_CALLS.hanging"
  sleep 60
fi
[ "${STUB_FAIL:-}" != "$word" ] || exit 1
case "$word" in
  start) printf '%024d' 0 >"$STUB_RUN/capture/tool.pcap" ;;
  exited) [ -z "${STUB_EXITED:-}" ] || echo "$STUB_EXITED" ;;
  ps) printf 'tool\nsink\n' ;;
  logs) echo "log of ${*: -1}" ;;
  run) chmod -R u+rwx "$STUB_RUN"; find "$STUB_RUN" -mindepth 1 ! -name compose.env -delete ;;
esac
exit 0
EOF
# The stub cargo of the helper build. It writes "helper" to $STUB_CALLS, and its folder, umask and arguments
# to $STUB_CALLS.helper. STUB_FAIL and STUB_HANG work as in the stub docker, with the word helper.
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "helper " >>"$STUB_CALLS"
printf '%s\n' "$(pwd -P)" "$(umask)" "$*" >"$STUB_CALLS.helper"
if [ "${STUB_HANG:-}" = helper ]; then
  trap '' TERM
  echo "$$" >"$STUB_CALLS.hanging"
  sleep 60
fi
[ "${STUB_FAIL:-}" != helper ] || { echo "xtask: cargo build failed" >&2; exit 1; }
EOF
chmod +x "$tmp/bin/docker" "$tmp/bin/cargo"
export PATH="$tmp/bin:$PATH" STUB_CALLS="$tmp/calls"
unset SEAWALL_DOMAIN_OWNER SEAWALL_DOWN_LIMIT SEAWALL_WAIT_LIMIT

# A sleep that notes its process id, to see whether a watcher outlives its call.
mkdir -p "$tmp/noted-sleep"
cat >"$tmp/noted-sleep/sleep" <<'EOF'
#!/bin/sh
echo "$$" >>"$STUB_CALLS.sleeps"
exec /bin/sleep "$@"
EOF
chmod +x "$tmp/noted-sleep/sleep"

# A sleep for the limits of 900 to 1000 seconds of down.sh. It ends once a docker call hangs and
# $STUB_CALLS.held is gone, so the limit comes neither before the call hangs nor to another call. The
# process id of that call is then in $STUB_CALLS.hung. $STUB_CALLS.limiting says that the watcher of that
# call runs. A sleep that outlives the watcher of an earlier call does nothing. It gives up after about a
# minute.
mkdir -p "$tmp/held-sleep"
cat >"$tmp/held-sleep/sleep" <<'EOF'
#!/usr/bin/env bash
case "$*" in 9[0-9][0-9] | 1000) ;; *) exec /bin/sleep "$@" ;; esac
for _ in {1..600}; do
  if [ -s "$STUB_CALLS.hanging" ]; then
    kill -0 "$PPID" 2>/dev/null || exit
    : >"$STUB_CALLS.limiting"
    [ -e "$STUB_CALLS.held" ] || exec mv "$STUB_CALLS.hanging" "$STUB_CALLS.hung"
  fi
  /bin/sleep 0.1
done
EOF
chmod +x "$tmp/held-sleep/sleep"

failures=0
name=""
# case_of <name>: starts a case with a new run folder.
case_of() {
  name=$1
  dir="$tmp/range $((++cases))"
  export STUB_RUN="$dir/run"
  : >"$tmp/calls"
  rm -f "$tmp/calls.web" "$tmp/calls.hanging" "$tmp/calls.sleeps" "$tmp/calls.term" "$tmp/calls.held" "$tmp/calls.hung" \
    "$tmp/calls.limiting" "$tmp/calls.helper"
}
cases=0
# check <what> <command>...: fails the case when the command fails.
check() {
  local what=$1
  shift
  if "$@"; then
    echo "ok: $name: $what"
  else
    echo "FAIL: $name: $what"
    sed 's/^/  /' "$tmp/out"
    failures=$((failures + 1))
  fi
}
not() { ! "$@"; }
# ends <want exit> <want last line> <command>...: runs the command and checks how it ends.
ends() {
  local want_rc=$1 want_last=$2 rc=0
  shift 2
  "$@" >"$tmp/out" 2>&1 || rc=$?
  check "exit $want_rc, was $rc" [ "$rc" = "$want_rc" ]
  check "last line '$want_last'" [ "$(tail -n 1 "$tmp/out")" = "$want_last" ]
}
gone() { [ ! -e "$dir/run" ] && [ ! -e "$dir/run.lock" ]; }
lock_alone() { [ -f "$dir/run.lock" ] && [ ! -e "$dir/run" ]; }
range_alone() { [ -f "$dir/run/compose.env" ] && [ ! -e "$dir/run.lock" ]; }
# helper_built <umask>: whether up.sh built the helper once, for both architectures, from the root of the
# repository, with this umask, and before the images.
helper_built() {
  [ "$(grep -c '^helper ' "$tmp/calls")" = 1 ] &&
    [ "$(cut -d ' ' -f 1 "$tmp/calls" | grep -xE 'helper|build' | tr '\n' ' ')" = "helper build " ] &&
    [ "$(cat "$tmp/calls.helper")" = "$(printf '%s\n' "$root" "0$1" "run --locked -p xtask -- helper-build")" ]
}
calls_are() { [ "$(cut -d ' ' -f 1 "$tmp/calls" | tr '\n' ' ')" = "$1 " ]; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
# wait_for <command>...: waits at most 10 seconds until the command passes.
wait_for() {
  local i
  for ((i = 0; i < 100; i++)); do
    ! "$@" 2>/dev/null || return 0
    sleep 0.1
  done
  return 1
}
hanging_gone() { ! kill -0 "$(cat "$tmp/calls.hanging")" 2>/dev/null; }
hung_gone() { ! kill -0 "$(cat "$tmp/calls.hung")" 2>/dev/null; }
# sleeps_gone: whether no noted sleep is left. A watcher can end before it starts its sleep.
sleeps_gone() {
  local pid
  [ -e "$tmp/calls.sleeps" ] || return 0
  while IFS= read -r pid; do
    ! kill -0 "$pid" 2>/dev/null || return 1
  done <"$tmp/calls.sleeps"
}
# in_time <seconds> <start>: whether at most the seconds have passed.
in_time() { [ $((SECONDS - $2)) -le "$1" ]; }

up_line() { echo "up.sh: the domain range is up, its run folder is $dir"; }
down_line() { echo "down.sh: the domain range is stopped, its logs are in $dir/logs/"; }

# The files, for two values of the caller's umask.
modes_hold() {
  local f want
  while IFS= read -r f; do
    case "$f" in
      */capture/tool.pcap) continue ;;
      */tls/stub-ct.key) want=600 ;;
      *) if [ -d "$f" ]; then want=755; else want=644; fi ;;
    esac
    [ "$(mode "$f")" = "$want" ] || { echo "$f has the mode $(mode "$f"), not $want" >>"$tmp/out"; return 1; }
  done < <(find "$dir/run/zones" "$dir/run/config" "$dir/run/fixtures" "$dir/run/tls" "$dir/run/capture" "$dir/run/switch")
  [ "$(mode "$dir/run")" = 700 ] && [ "$(mode "$dir/run/keys")" = 700 ] || return 1
  while IFS= read -r f; do
    [ "$(mode "$f")" = 600 ] || return 1
  done < <(find "$dir/run/keys" -type f)
}
with_umask() {
  (umask "$1" && shift && "$@")
}
for mask in 077 002; do
  case_of "a start with the umask $mask"
  mkdir -p "$dir/logs" "$dir/export"
  echo old >"$dir/logs/old.log"
  echo kept >"$dir/export/record"
  ends 0 "$(up_line)" with_umask "$mask" env SEAWALL_DOMAIN_OWNER=token-1 COMPOSE_PROJECT_NAME=wrong "$up" "$dir" lookup
  check "the modes" modes_hold
  check "the helper build" helper_built "$mask"
  check "no run.lock is left" [ ! -e "$dir/run.lock" ]
  check "no old log" [ ! -e "$dir/logs/old.log" ]
  check "the owner" grep -qxF "SEAWALL_DOMAIN_OWNER=token-1" "$dir/run/compose.env"
  check "the user" grep -qxF "SEAWALL_DOMAIN_UID=$(id -u)" "$dir/run/compose.env"
  check "the group" grep -qxF "SEAWALL_DOMAIN_GID=$(id -g)" "$dir/run/compose.env"
  check "the project" grep -qE '^COMPOSE_PROJECT_NAME=seawall-domain-[0-9]+$' "$dir/run/compose.env"
  check "no marker is left in a zone" not grep -rqE '@[A-Z_]+@' "$dir/run/zones"
  check "the certificate is for the stub" openssl verify -CAfile "$dir/run/config/ca.crt" "$dir/run/tls/stub-ct.crt"
  check "the profiles" grep -qxF "COMPOSE_PROFILES=lookup" "$dir/run/compose.env"
  ends 0 "$(down_line)" env COMPOSE_PROFILES=wrong "$down" "$dir"
  check "down reads the profiles from compose.env only" grep -qxF "down " "$tmp/calls"
  check "run/ and run.lock are gone" gone
  check "a log for each container" grep -qxF "log of sink" "$dir/logs/sink.log"
  check "export/ stays" [ "$(cat "$dir/export/record")" = kept ]
  ends 0 "down.sh: nothing to stop, $dir/run does not exist" "$down" "$dir"
done

# STUB_MKDIR is what mkdir does with run/: lies makes it when it can and exits 0 also when it exists, as the
# mkdir of uutils coreutils 0.10.0 can for two calls at the same time. term makes it, then sends TERM to
# up.sh and to itself, as a signal to the process group. fail makes nothing. kill sends KILL to up.sh first,
# and late makes run/ and then sends KILL. STUB_RM is what rm does with run.lock: term sends TERM in the same
# way before the first removal, and fail removes nothing.
mkdir -p "$tmp/mkdir"
cat >"$tmp/mkdir/mkdir" <<'EOF'
#!/bin/sh
case "${STUB_MKDIR:-}:$*" in
  lies:*/run) /bin/mkdir "$@" 2>/dev/null; exit 0 ;;
  term:*/run) /bin/mkdir "$@"; kill -TERM "$PPID" "$$"; exit 0 ;;
  fail:*/run) exit 1 ;;
  kill:*/run) kill -KILL "$PPID"; exit 1 ;;
  late:*/run) /bin/mkdir "$@"; kill -KILL "$PPID"; exit 0 ;;
esac
exec /bin/mkdir "$@"
EOF
cat >"$tmp/mkdir/rm" <<'EOF'
#!/bin/sh
case "${STUB_RM:-}:$*" in
  term:*/run.lock) [ -e "$STUB_CALLS.term" ] || { : >"$STUB_CALLS.term"; kill -TERM "$PPID" "$$"; } ;;
  fail:*/run.lock) exit 1 ;;
esac
exec /bin/rm "$@"
EOF
chmod +x "$tmp/mkdir/mkdir" "$tmp/mkdir/rm"
export PATH="$tmp/mkdir:$PATH"
refusal="exists or cannot be made: another range may run there, run $down"
lock_refusal="exists or cannot be made: another start may hold it, remove it only when no other start is running"

for how in real lies; do
  case_of "an existing run/ without run.lock, mkdir $how"
  mkdir -p "$dir/run" "$dir/logs" && echo other >"$dir/run/compose.env" && echo other >"$dir/logs/tool.log"
  ends 1 "up.sh: FAIL setup" env STUB_MKDIR="$how" "$up" "$dir" lookup
  check "the reason" grep -qxF "up.sh: $dir/run $refusal $dir first" "$tmp/out"
  check "it is unchanged" [ "$(cat "$dir/run/compose.env" "$dir/logs/tool.log" | tr '\n' ' ')" = "other other " ]
  check "no container call" calls_are "version"
  check "no run.lock is left" [ ! -e "$dir/run.lock" ]
done

# With a mkdir that lies, a start that trusts its exit code never refuses, so it fails here whatever the
# timing is.
for how in real lies; do
  case_of "two starts at once, mkdir $how"
  STUB_MKDIR=$how "$up" "$dir" lookup >"$tmp/first" 2>&1 &
  first=$!
  STUB_MKDIR=$how "$up" "$dir" lookup >"$tmp/second" 2>&1 &
  second=$!
  codes=0
  wait "$first" || codes=$((codes + 1))
  wait "$second" || codes=$((codes + 1))
  cat "$tmp/first" "$tmp/second" >"$tmp/out"
  check "one winner" [ "$codes" = 1 ]
  check "one FAIL setup" [ "$(grep -cxF "up.sh: FAIL setup" "$tmp/out")" = 1 ]
  check "one refusal" [ "$(grep -cF "exists or cannot be made: another" "$tmp/out")" = 1 ]
  check "the range of the winner stays, with no run.lock" range_alone
done

for owner in "a b" "a/b" "$(printf 'a%.0s' {1..65})"; do
  case_of "the owner '$owner'"
  ends 1 "up.sh: FAIL setup" env SEAWALL_DOMAIN_OWNER="$owner" "$up" "$dir" lookup
  check "nothing is made" [ ! -e "$dir" ]
done
case_of "wrong arguments"
ends 1 "up.sh: FAIL setup" "$up" "$dir"
ends 1 "up.sh: FAIL setup" "$up" "$dir" proof
ends 1 "up.sh: FAIL setup" "$up" "$dir" discovery proof
check "nothing is made" [ ! -e "$dir" ]
case_of "a repository path with a colon"
mkdir -p "$tmp/a:b" && cp -R "$root/range/domain" "$tmp/a:b/domain"
ends 1 "up.sh: FAIL setup" "$tmp/a:b/domain/up.sh" "$dir" lookup
check "the reason" grep -q "the path of the repository has a colon" "$tmp/out"
check "no run/ is made" [ ! -e "$dir/run" ]
case_of "a run folder with a colon"
dir="$dir:x"
export STUB_RUN="$dir/run"
ends 0 "$(up_line)" "$up" "$dir" lookup
case_of "no Compose"
ends 1 "up.sh: FAIL setup" env STUB_FAIL=version "$up" "$dir" lookup
check "nothing is made" [ ! -e "$dir" ]

# A PATH with every program that up.sh can need before the check, but no cargo.
mkdir "$tmp/no-cargo"
for tool in bash dirname cat openssl docker; do
  ln -s "$(command -v "$tool")" "$tmp/no-cargo/$tool"
done
case_of "no cargo"
ends 1 "up.sh: FAIL setup" env PATH="$tmp/no-cargo" "$up" "$dir" lookup
check "it is named" grep -qxF "up.sh: cargo is not installed" "$tmp/out"
check "nothing is made" [ ! -e "$dir" ]

case_of "TERM while run/ is made"
ends 1 "up.sh: FAIL interrupted" env STUB_MKDIR=term "$up" "$dir" lookup
check "run/ and run.lock are gone" gone
case_of "TERM while run.lock is removed"
ends 1 "up.sh: FAIL interrupted" env STUB_RM=term "$up" "$dir" lookup
check "the signal was sent" [ -e "$tmp/calls.term" ]
check "run/ and run.lock are gone" gone
case_of "a mkdir that fails"
ends 1 "up.sh: FAIL setup" env STUB_MKDIR=fail "$up" "$dir" lookup
check "run/ and run.lock are gone" gone
check "no container call" calls_are "version"
case_of "a run.lock that cannot be removed"
ends 1 "up.sh: FAIL setup" env STUB_RM=fail "$up" "$dir" lookup
check "it is named" grep -qxF "up.sh: $dir/run.lock cannot be removed: remove it before the next start" "$tmp/out"
check "run/ is gone" lock_alone

for how in kill late; do
  case_of "a run.lock that a killed start left, mkdir $how"
  { STUB_MKDIR=$how "$up" "$dir" lookup >"$tmp/out" 2>&1; } 2>/dev/null
  # With late, run/ is there too, and down.sh removes it but not the lock.
  "$down" "$dir" >"$tmp/out" 2>&1
  check "run.lock is there without run/" lock_alone
  ends 1 "up.sh: FAIL setup" "$up" "$dir" lookup
  check "it names run.lock and what to do" grep -qxF "up.sh: $dir/run.lock $lock_refusal" "$tmp/out"
  check "it changes nothing" lock_alone
  rm "$dir/run.lock"
  ends 0 "$(up_line)" "$up" "$dir" lookup
  check "no run.lock is left" range_alone
done

# A failing openssl for the step keys.
mkdir -p "$tmp/no-keys"
printf '#!/bin/sh\nexit 1\n' >"$tmp/no-keys/openssl"
chmod +x "$tmp/no-keys/openssl"
case_of "a failing openssl"
ends 1 "up.sh: FAIL keys" env PATH="$tmp/no-keys:$PATH" "$up" "$dir" lookup
check "run/ and run.lock are gone" gone

for step in build start; do
  case_of "a failing $step"
  ends 1 "up.sh: FAIL $step" env STUB_FAIL="$step" "$up" "$dir" lookup
  check "run/ and run.lock are gone" gone
  check "down.sh ran" grep -q '^down ' "$tmp/calls"
  ends 0 "$(up_line)" "$up" "$dir" lookup
done
case_of "a failing helper build"
ends 1 "up.sh: FAIL build" env STUB_FAIL=helper "$up" "$dir" lookup
check "its reason stays" grep -qxF "xtask: cargo build failed" "$tmp/out"
check "no image is built and nothing starts" not grep -qE '^(build|start) ' "$tmp/calls"
check "run/ and run.lock are gone" gone
ends 0 "$(up_line)" "$up" "$dir" lookup
case_of "a container that ended"
ends 1 "up.sh: FAIL wait" env STUB_FAIL=exec STUB_EXITED=tool "$up" "$dir" lookup
check "it is named" grep -q "ended by itself: tool" "$tmp/out"
check "run/ and run.lock are gone" gone

# A docker call of the wait that hangs gets KILL at the deadline.
for step in exec exited; do
  case_of "a wait whose $step call hangs"
  start=$SECONDS
  # The call for the containers that ended comes only after an answer that failed.
  fail=
  [ "$step" = exec ] || fail="exec"
  ends 1 "up.sh: FAIL wait" env PATH="$tmp/noted-sleep:$PATH" STUB_HANG="$step" STUB_FAIL="$fail" \
    SEAWALL_WAIT_LIMIT=3 "$up" "$dir" lookup
  check "the service is named" grep -q "^up.sh: root does not answer" "$tmp/out"
  check "in time" in_time 20 "$start"
  check "the call hung" test -s "$tmp/calls.hanging"
  check "a watcher ran" grep -q . "$tmp/calls.sleeps"
  check "the call is gone" wait_for hanging_gone
  check "no watcher is left" wait_for sleeps_gone
  check "run/ and run.lock are gone" gone
done
case_of "the watchers of a start"
ends 0 "$(up_line)" env PATH="$tmp/noted-sleep:$PATH" "$up" "$dir" lookup
check "none is left" wait_for sleeps_gone

# asks_stub <first URL> <second URL> <third URL>: the curl call of up.sh for stub-ct, with these URLs.
asks_stub() {
  local arg args=() seen=0
  while IFS= read -r arg; do
    case "$arg" in
      curl) seen=1; continue ;;
      https://*:8441/*) arg=$1 ;;
      https://*:8442/*) arg=$2 ;;
      https://*:8443/*) arg=$3 ;;
    esac
    [ "$seen" = 0 ] || args+=("$arg")
  done <"$tmp/calls.curl"
  curl "${args[@]}" >>"$tmp/out" 2>&1
}
case_of "the check of stub-ct"
ends 0 "$(up_line)" "$up" "$dir" lookup
echo answer >"$tmp/answer"
good=file://$tmp/answer
broken=file://$tmp/missing
check "three services that answer pass" asks_stub "$good" "$good" "$good"
check "a broken first service fails" not asks_stub "$broken" "$good" "$good"
check "a broken second service fails" not asks_stub "$good" "$broken" "$good"
check "a broken third service fails" not asks_stub "$good" "$good" "$broken"

# The stage lookup never asks web-planted, and discovery starts and asks it, with lookup or without.
case_of "the stage lookup"
ends 0 "$(up_line)" "$up" "$dir" lookup
check "web-planted is not asked" [ ! -e "$tmp/calls.web" ]
for stages in "discovery" "lookup discovery" "discovery lookup"; do
  case_of "the stages $stages"
  read -ra words <<<"$stages"
  ends 0 "$(up_line)" "$up" "$dir" "${words[@]}"
  check "the profiles" grep -qxF "COMPOSE_PROFILES=lookup,discovery" "$dir/run/compose.env"
  check "web-planted is asked over IPv4" grep -qxF "http://10.89.0.20/" "$tmp/calls.web"
  check "web-planted is asked over IPv6" grep -qxF "http://[2001:db8:89::20]/" "$tmp/calls.web"
  check "tool does not ask it" not grep -qF "10.89.0.20" "$tmp/calls.curl"
  check "the switch folder is empty" [ -z "$(ls -A "$dir/run/switch")" ]
  ends 0 "$(down_line)" "$down" "$dir"
  check "run/ and run.lock are gone" gone
done
for limit in 0 2m -1; do
  case_of "the wait limit '$limit'"
  ends 1 "up.sh: FAIL setup" env SEAWALL_WAIT_LIMIT="$limit" "$up" "$dir" lookup
  check "nothing is made" [ ! -e "$dir" ]
done

# TERM while the helper build or a docker call hangs: the trap runs at once.
for step in helper build start exec; do
  case_of "TERM during $step"
  start=$SECONDS
  PATH="$tmp/noted-sleep:$PATH" STUB_HANG=$step "$up" "$dir" lookup >"$tmp/out" 2>&1 &
  pid=$!
  check "the call hangs" wait_for test -s "$tmp/calls.hanging"
  kill -TERM "$pid"
  rc=0
  wait "$pid" || rc=$?
  check "exit 1, was $rc" [ "$rc" = 1 ]
  check "last line" [ "$(tail -n 1 "$tmp/out")" = "up.sh: FAIL interrupted" ]
  check "in time" in_time 20 "$start"
  check "the call is gone" wait_for hanging_gone
  check "no watcher is left" wait_for sleeps_gone
  check "run/ and run.lock are gone" gone
done

# started: a range that the stub keeps up.
started() {
  case_of "$1"
  "$up" "$dir" lookup >"$tmp/out" 2>&1 || { echo "FAIL: $name: the start"; failures=$((failures + 1)); }
  : >"$tmp/calls"
}
stays="down.sh: docker compose down failed or ran too long, "
started "a failing docker compose down"
ends 1 "$stays$dir/run stays: run $down $dir again" env STUB_FAIL=down "$down" "$dir"
check "run/ stays, with no run.lock" range_alone
ends 0 "$(down_line)" "$down" "$dir"
check "run/ and run.lock are gone" gone

started "a down that hangs"
start=$SECONDS
ends 1 "$stays$dir/run stays: run $down $dir again" env PATH="$tmp/held-sleep:$PATH" STUB_HANG=down \
  SEAWALL_DOWN_LIMIT=1000 "$down" "$dir"
check "in time" in_time 15 "$start"
check "the limit came to the call" test -s "$tmp/calls.hung"
check "the call is gone" wait_for hung_gone
check "run/ stays, with no run.lock" range_alone

for step in ps logs; do
  started "a $step call that hangs"
  start=$SECONDS
  ends 0 "$(down_line)" env PATH="$tmp/held-sleep:$PATH" STUB_HANG=$step SEAWALL_DOWN_LIMIT=1000 "$down" "$dir"
  check "a warning" grep -q "down.sh: warning" "$tmp/out"
  check "in time" in_time 15 "$start"
  check "the limit came to the call" test -s "$tmp/calls.hung"
  check "the call is gone" wait_for hung_gone
  check "run/ and run.lock are gone" gone
done

started "KILL to the group of a down.sh whose docker hangs"
: >"$tmp/calls.held"
set -m
PATH="$tmp/held-sleep:$PATH" STUB_HANG=down SEAWALL_DOWN_LIMIT=1000 "$down" "$dir" >"$tmp/out" 2>&1 &
pid=$!
set +m
check "the call hangs" wait_for test -s "$tmp/calls.hanging"
check "its watcher runs" wait_for test -e "$tmp/calls.limiting"
kill -KILL -- "-$pid"
wait "$pid" 2>/dev/null
check "the call outlives down.sh" not hanging_gone
rm "$tmp/calls.held"
check "the limit comes to the call" wait_for test -s "$tmp/calls.hung"
check "the watcher ends it" wait_for hung_gone
check "run/ stays, with no run.lock" range_alone

# An rm that fails, as for the files of another user on Linux. The container then empties run/.
mkdir -p "$tmp/no-rm"
cat >"$tmp/no-rm/rm" <<'EOF'
#!/bin/sh
case "$*" in *run/capture*) exit 1 ;; esac
exec /bin/rm "$@"
EOF
chmod +x "$tmp/no-rm/rm"
started "files of a container user"
ends 0 "$(down_line)" env PATH="$tmp/no-rm:$PATH" "$down" "$dir"
check "the container emptied it" grep -q '^run ' "$tmp/calls"
check "run/ and run.lock are gone" gone
started "files that stay"
ends 1 "down.sh: $dir/run cannot be emptied, $dir/run stays: run $down $dir again" \
  env PATH="$tmp/no-rm:$PATH" STUB_FAIL=run "$down" "$dir"
check "compose.env stays for the next try" range_alone
ends 0 "$(down_line)" "$down" "$dir"
check "run/ and run.lock are gone" gone

case_of "a run/ without compose.env"
mkdir -p "$dir/run/keys"
ends 0 "$(down_line)" "$down" "$dir"
check "no container call" [ ! -s "$tmp/calls" ]
check "run/ and run.lock are gone" gone
ends 1 "down.sh: SEAWALL_DOWN_LIMIT is not a number of seconds: 2m" env SEAWALL_DOWN_LIMIT=2m "$down" "$dir"

if [ "$failures" -ne 0 ]; then
  echo "test_range_domain.sh: $failures check(s) failed"
  exit 1
fi
echo "test_range_domain.sh: all cases passed"
