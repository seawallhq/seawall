#!/usr/bin/env bash
# Tests where the apt calls of range/provision.sh read from. It takes the functions out of the script and runs
# them with sh and a stub apt-get, so it installs nothing. The cases are the settings and the source lists of
# each role and phase, the one fallback to the snapshot archive, the second boot of a machine with a kernel of its
# own, and the packages read from the plant scripts. It also tests the check of the system log, with a stub logger
# and journalctl, and the wait for the clock, with a stub timedatectl.
#
# check.sh runs this test when one of these changes: range/provision.sh crates/library-tool/tests/expected/
# shellcheck disable=SC2016
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-apt.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_apt: FAIL $1"
  failures=$((failures + 1))
}

echo 'set -eu' >"$work/functions.sh"
# take <function>...: the functions of range/provision.sh, in functions.sh.
take() {
  local name
  for name in "$@"; do
    sed -n "/^$name() {\$/,/^}\$/p" "$root/range/provision.sh" >"$work/one.sh"
    if [ "$(tail -n 1 "$work/one.sh")" != '}' ]; then
      echo "test_range_apt: FAIL range/provision.sh has no function $name"
      exit 1
    fi
    cat "$work/one.sh" >>"$work/functions.sh"
  done
}
take write_apt_conf source_lines write_sources apt_get use_snapshot fetch_or_snapshot prefetch plant_packages check_log wait_clock

# The stub logs its arguments, and the URI scheme of the source list that it reads. It fails the calls whose
# numbers are in STUB_FAIL. The stub sleep logs its time. The stub timeout logs its arguments up to the command,
# runs it, and gives the exit code of a time limit when STUB_LATE is set.
mkdir "$work/bin"
cat >"$work/bin/apt-get" <<'EOF'
#!/bin/sh
printf '%s | %s\n' "$*" "$(sed -n 's/^deb \([a-z+]*\):.*/\1/p' "$STAGE/apt/sources.list" | head -n 1)" >>"$STAGE/calls"
n=$(wc -l <"$STAGE/calls" | tr -d ' ')
case " ${STUB_FAIL:-} " in *" $n "*) exit 100 ;; esac
EOF
printf '#!/bin/sh\necho "$*" >>"$STAGE/sleeps"\n' >"$work/bin/sleep"
cat >"$work/bin/timeout" <<'EOF'
#!/bin/sh
printf '%s %s %s\n' "$1" "$2" "$3" >>"$STAGE/limits"
shift 3
"$@" || exit
[ -z "${STUB_LATE:-}" ] || exit 124
EOF
chmod +x "$work/bin/apt-get" "$work/bin/sleep" "$work/bin/timeout"

# machine <id> <codename> <role>: a new machine for run.
machine() {
  id=$1 codename=$2 role=$3
  export STAGE="$work/$id-$role"
  rm -rf "$STAGE"
  mkdir "$STAGE"
}
# run <shell text>: runs it with the functions as provision.sh does. The output is in out, the exit code in rc.
run() {
  rc=0
  PATH="$work/bin:$PATH" ID="$id" VERSION_CODENAME="$codename" SEAWALL_ROLE="$role" \
    SEAWALL_APT_SNAPSHOT="${snapshot-20260102T030405Z}" stage="$STAGE" seed="$STAGE/seed" \
    sh -c '. "$1"; eval "$2"' sh "$work/functions.sh" "$1" >"$work/out" 2>&1 || rc=$?
}
# has <name> <file> <line>, and lacks <name> <file> <text>
has() { grep -qxF -- "$3" "$2" || fail "$1: no line '$3' in ${2##*/}"; }
lacks() { ! grep -qF -- "$3" "$2" || fail "$1: '$3' is in ${2##*/}"; }
# same <name> <got> <want>
same() { [ "$2" = "$3" ] || fail "$1: got '$2', not '$3'"; }

tab=$'\t'
for case in "debian trixie default" "debian trixie clean" "debian trixie planted" "debian bookworm planted" \
  "ubuntu jammy default" "ubuntu jammy planted" "ubuntu noble default" "ubuntu noble clean" "ubuntu noble planted"; do
  read -r c_id c_codename c_role <<<"$case"
  machine "$c_id" "$c_codename" "$c_role"
  apt="$STAGE/apt"

  run 'write_apt_conf'
  same "$case: write_apt_conf" "$rc" 0
  has "$case" "$apt/apt.conf" "Dir::Etc::SourceList \"$apt/sources.list\";"
  has "$case" "$apt/apt.conf" 'Dir::Etc::SourceParts "/nonexistent";'
  has "$case" "$apt/apt.conf" 'Acquire::Retries "8";'
  if [ "$role" = default ]; then
    has "$case" "$apt/apt.conf" "Dir::State::Lists \"$apt/lists\";"
    has "$case" "$apt/apt.conf" "Dir::Cache \"$apt/cache\";"
    [ -d "$apt/lists/partial" ] && [ -d "$apt/cache/archives/partial" ] || fail "$case: no folders of its own"
  else
    lacks "$case" "$apt/apt.conf" Dir::State
    lacks "$case" "$apt/apt.conf" Dir::Cache
  fi

  if [ "$id" = debian ]; then
    dated="http://snapshot.debian.org/archive/debian/20260102T030405Z/"
    dated_security="http://snapshot.debian.org/archive/debian-security/20260102T030405Z/"
    live="http://deb.debian.org/debian/" live_security="http://security.debian.org/debian-security/"
    seed_security=security components=main
  else
    dated="http://snapshot.ubuntu.com/ubuntu/20260102T030405Z/" dated_security=$dated
    live="http://archive.ubuntu.com/ubuntu/" live_security=$live
    seed_security=main components="main universe"
  fi

  run 'write_sources seed'
  same "$case: write_sources seed" "$rc" 0
  same "$case, seed: main" "$(cat "$apt/main.mirrors")" \
    "file:$STAGE/seed/lists/main/${tab}priority:1"$'\n'"$dated${tab}priority:2"
  # Ubuntu has one mirror list for all its suites, because apt 2.4 mixes up downloads with two.
  if [ "$id" = debian ]; then
    security_mirrors="$apt/security.mirrors"
    same "$case, seed: security" "$(cat "$security_mirrors")" \
      "file:$STAGE/seed/lists/$seed_security/${tab}priority:1"$'\n'"$dated_security${tab}priority:2"
  else
    security_mirrors="$apt/main.mirrors"
    [ ! -e "$apt/security.mirrors" ] || fail "$case, seed: a second mirror list"
    same "$case, seed: the mirror lists" "$(grep -o 'mirror+file:[^ ]*' "$apt/sources.list" | sort -u)" \
      "mirror+file:$apt/main.mirrors"
  fi
  cp "$apt/sources.list" "$work/seed.list"
  has "$case" "$apt/sources.list" "deb mirror+file:$apt/main.mirrors $codename $components"
  has "$case" "$apt/sources.list" "deb mirror+file:$security_mirrors $codename-security $components"

  run 'write_sources live'
  same "$case: write_sources live" "$rc" 0
  same "$case, live: main" "$(cat "$apt/main.mirrors")" \
    "$live${tab}priority:1"$'\n'"$dated${tab}priority:2"
  same "$case, live: security" "$(cat "$security_mirrors")" \
    "$live_security${tab}priority:1"$'\n'"$dated_security${tab}priority:2"
  # apt names a list after its source, so another source list would lose the lists of the update.
  cmp -s "$apt/sources.list" "$work/seed.list" || fail "$case: live changes the source list of seed"

  run 'write_sources snapshot'
  same "$case: write_sources snapshot" "$rc" 0
  has "$case" "$apt/sources.list" "deb $dated $codename $components"
  has "$case" "$apt/sources.list" "deb $dated_security $codename-security $components"
  lacks "$case" "$apt/sources.list" mirror+file
  suites=2
  [ "$id:$role" = ubuntu:default ] || [ "$id" = debian ] || suites=3
  same "$case: the suites" "$(wc -l <"$apt/sources.list" | tr -d ' ')" "$suites"
  if [ "$suites" = 3 ]; then
    has "$case" "$apt/sources.list" "deb $dated $codename-updates $components"
  fi
done

# Without a snapshot, as on a machine of up.sh --drift, each of the three words gives the normal archives alone. An
# update that fails once runs again on them.
snapshot=""
for case in \
  "debian trixie http://deb.debian.org/debian/ http://security.debian.org/debian-security/ main" \
  "ubuntu noble http://archive.ubuntu.com/ubuntu/ http://archive.ubuntu.com/ubuntu/ main universe"; do
  read -r c_id c_codename live live_security components <<<"$case"
  for word in seed live snapshot; do
    machine "$c_id" "$c_codename" default
    run "write_apt_conf; write_sources $word; echo \"\$sources\""
    same "no snapshot, $id, $word" "$rc $(cat "$work/out")" "0 snapshot"
    same "no snapshot, $id, $word: the sources" "$(cat "$STAGE/apt/sources.list")" \
      "deb $live $codename $components"$'\n'"deb $live_security $codename-security $components"
  done
  machine "$c_id" "$c_codename" default
  STUB_FAIL=1 run 'write_apt_conf; write_sources seed; fetch_or_snapshot update'
  same "no snapshot, $id, an update that fails once" "$rc $(sed 's/.* | //' "$STAGE/calls" | tr '\n' ' ')" "0 http http "
  lacks "no snapshot, $id, an update that fails once" "$work/out" "snapshot archive"
done
unset snapshot

machine fedora x clean
run 'write_apt_conf; write_sources seed'
same "an unknown distribution" "$rc" 1

# The calls. every_update: each update has the options, and no update reads a normal archive.
common='-y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false'
update="$common -o APT::Update::Error-Mode=any -o Acquire::Languages=none -o Acquire::IndexTargets::deb::CNF::DefaultEnabled=false -o Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false update"
# calls <name> <exit code> <STUB_FAIL> <shell text> <want calls>
calls() {
  machine ubuntu noble planted
  export STUB_FAIL=$3
  run "write_apt_conf; write_sources seed; $4"
  same "$1: exit code" "$rc" "$2"
  same "$1: calls" "$(cat "$STAGE/calls")" "$5"
}
calls "an update that passes" 0 "" 'fetch_or_snapshot update; echo "$sources"' "$update | mirror+file"
same "an update that passes: sources" "$(tail -n 1 "$work/out")" seed
calls "an update that fails once" 0 "1" 'fetch_or_snapshot update; echo "$sources"' \
  "$update | mirror+file"$'\n'"$update | http"
same "an update that fails once: sources" "$(tail -n 1 "$work/out")" snapshot
[ ! -e "$STAGE/sleeps" ] || fail "an update that fails once: it waits"
again="$update | http"
calls "an update that fails three times" 0 "1 2 3" 'fetch_or_snapshot update; echo "$sources"' \
  "$update | mirror+file"$'\n'"$again"$'\n'"$again"$'\n'"$again"
same "an update that fails three times: sources" "$(tail -n 1 "$work/out")" snapshot
same "an update that fails three times: waits" "$(cat "$STAGE/sleeps")" $'10\n10'
calls "an update that always fails" 1 "1 2 3 4" 'fetch_or_snapshot update; echo unreached' \
  "$update | mirror+file"$'\n'"$again"$'\n'"$again"$'\n'"$again"
lacks "an update that always fails" "$work/out" unreached
calls "an install that passes" 0 "" 'write_sources live; fetch_or_snapshot install a b' \
  "$common install a b | mirror+file"
calls "an install that fails once" 0 "1" 'write_sources live; fetch_or_snapshot install a b' \
  "$common install a b | mirror+file"$'\n'"$update | http"$'\n'"$common install a b | http"
calls "an install that fails twice" 100 "1 3" 'write_sources live; fetch_or_snapshot install a b; echo unreached' \
  "$common install a b | mirror+file"$'\n'"$update | http"$'\n'"$common install a b | http"
lacks "an install that fails twice" "$work/out" unreached
calls "a fallback whose update fails" 1 "1 2 3 4" 'write_sources live; fetch_or_snapshot install a b; echo unreached' \
  "$common install a b | mirror+file"$'\n'"$again"$'\n'"$again"$'\n'"$again"
lacks "a fallback whose update fails" "$work/out" unreached

# The one download of the plant packages never ends the script.
download="$common --no-install-recommends --download-only install a b"
calls "a prefetch that passes" 0 "" 'write_sources live; prefetch a b; echo "$sources"' "$download | mirror+file"
same "a prefetch that passes: sources" "$(tail -n 1 "$work/out")" live
same "a prefetch that passes: its time limit" "$(cat "$STAGE/limits")" "-k 10 300"
export STUB_LATE=1
calls "a prefetch that lasts too long" 0 "" 'write_sources live; prefetch a b; echo "$sources"' \
  "$download | mirror+file"$'\n'"$again"
unset STUB_LATE
same "a prefetch that lasts too long: sources" "$(tail -n 1 "$work/out")" snapshot
has "a prefetch that lasts too long" "$work/out" "provision.sh: the download of the plant packages failed (exit 124)"
same "a prefetch that lasts too long: only the download has a limit" "$(cat "$STAGE/limits")" "-k 10 300"
calls "a prefetch that fails" 0 "1" 'write_sources live; prefetch a b; echo "$sources"' \
  "$download | mirror+file"$'\n'"$again"
same "a prefetch that fails: sources" "$(tail -n 1 "$work/out")" snapshot
calls "a prefetch whose update fails" 0 "1 2" 'write_sources live; prefetch a b; echo "$sources"' \
  "$download | mirror+file"$'\n'"$again"
same "a prefetch whose update fails: sources" "$(tail -n 1 "$work/out")" live
has "a prefetch whose update fails" "$STAGE/apt/main.mirrors" "http://archive.ubuntu.com/ubuntu/${tab}priority:1"
has "a prefetch whose update fails" "$STAGE/apt/sources.list" \
  "deb mirror+file:$STAGE/apt/main.mirrors noble main universe"
calls "a prefetch from the snapshot alone that fails" 0 "1" 'write_sources snapshot; prefetch a b; echo "$sources"' \
  "$download | http"
same "a prefetch from the snapshot alone that fails: sources" "$(tail -n 1 "$work/out")" snapshot

# The second boot, after the reboot into SEAWALL_BOOT_KERNEL: the script starts again in a new shell, and only the
# files of the first boot tell it the sources. The branch comes out of the script, up to its else.
{
  printf 'uname() { echo 6.1-test; }\nsystemctl() { :; }\nmount_seed() { :; }\n'
  sed -n '/^if \[ -e "\$stage\/rebooting" \]; then$/,/^else$/p' "$root/range/provision.sh" | sed 's/^else$/fi/'
} >"$work/second-boot.sh"
[ "$(grep -c '^fi$' "$work/second-boot.sh")" = 1 ] || fail "range/provision.sh has no branch of the second boot"
export SECOND_BOOT="$work/second-boot.sh" SEAWALL_BOOT_KERNEL=6.1-test
# second_boot <name> <live|snapshot> <want calls>: a plant download that fails on the second boot.
second_boot() {
  machine ubuntu noble planted
  export STUB_FAIL=1
  run "write_apt_conf; write_sources $2"
  touch "$STAGE/rebooting"
  run '. "$SECOND_BOOT"; prefetch a b; echo "$sources"'
  same "$1: exit code" "$rc" 0
  same "$1: calls" "$(cat "$STAGE/calls")" "$3"
  same "$1: sources" "$(tail -n 1 "$work/out")" snapshot
  [ ! -e "$STAGE/rebooting" ] || fail "$1: the marker file stays"
}
second_boot "a second boot with both archives" live "$download | mirror+file"$'\n'"$again"
second_boot "a second boot with the snapshot alone" snapshot "$download | http"

# Every apt call of the script goes through these functions, and live comes only after the update.
same "the calls of apt-get" "$(grep -cE '^[^#]*apt-get -y ' "$root/range/provision.sh")" 1
same "the calls of prefetch" "$(grep -cE '^ *prefetch \$packages$' "$root/range/provision.sh")" 1
same "the updates" "$(grep -nE '^ *(fetch_or_snapshot|until apt_get) update(; do)?$|^ *\[ "\$sources" = snapshot \] \|\| write_sources live$|^ *write_sources (seed|live)$' \
  "$root/range/provision.sh" | sed 's/^[0-9]*: *//' | tr '\n' ';')" \
  'until apt_get update; do;write_sources live;write_sources seed;fetch_or_snapshot update;[ "$sources" = snapshot ] || write_sources live;'

# The settings hold for the apt calls of the plant scripts too: the script exports them, and no plant script
# replaces them.
has "the settings of the plant scripts" "$root/range/provision.sh" 'export APT_CONFIG="$stage/apt/apt.conf"'

# The packages of each plant script that seawall-library writes.
machine debian trixie planted
scripts=0
for script in "$root"/crates/library-tool/tests/expected/*.sh; do
  scripts=$((scripts + 1))
  export SCRIPT=$script
  run 'plant_packages "$SCRIPT"'
  same "${script##*/}: exit code" "$rc" 0
  same "${script##*/}: packages" "$(sort "$work/out")" \
    "$(grep 'apt-get .* install ' "$script" | grep -oE "'[^' ]+=[^' ]+'" | tr -d "'" | sort)"
  # One call for all packages, and one for each of the three in OWN_CALL of crates/library-tool/src/script.rs.
  [ "$(grep -c 'apt-get .* install ' "$script")" -le 4 ] || fail "${script##*/}: a call for each package"
  ! grep -Eq 'APT_CONFIG|Acquire::Retries' "$script" || fail "${script##*/}: apt settings of its own"
  ! grep -Eqv "^[a-z0-9][a-z0-9.+-]*=[A-Za-z0-9.+:~-]+$" "$work/out" || fail "${script##*/}: not <name>=<version>"
  case "$script" in
    *-default.sh) [ ! -s "$work/out" ] || fail "${script##*/}: a default machine installs a plant" ;;
    *-planted*.sh) [ -s "$work/out" ] || fail "${script##*/}: no package" ;;
  esac
done
[ "$scripts" -ge 12 ] || fail "$scripts plant scripts, not 12 or more"

# The check of the system log. The stub logger keeps its line, and the stub journalctl prints that line, or the
# text of STUB_JOURNAL. A machine where the check passes needs no row, because each machine of the range is one.
printf '#!/bin/sh\nfor line in "$@"; do :; done\nprintf "%%s\\n" "$line" >"$STAGE/logged"\n' >"$work/bin/logger"
cat >"$work/bin/journalctl" <<'EOF'
#!/bin/sh
[ "$1" != --sync ] || exit 0
if [ -n "${STUB_JOURNAL:-}" ]; then echo "$STUB_JOURNAL"; else cat "$STAGE/logged"; fi
EOF
chmod +x "$work/bin/logger" "$work/bin/journalctl"
machine debian bookworm planted
run 'check_log "$STAGE/log"; echo unreached'
same "no socket: exit code" "$rc" 1
has "no socket" "$work/out" "provision.sh: the system log has no socket $STAGE/log"
machine debian bookworm planted
# A short relative name, because macOS limits the length of a socket path.
(cd "$STAGE" && python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("log")') || fail "no test socket"
export STUB_JOURNAL="another line"
run 'check_log "$STAGE/log"; echo unreached'
unset STUB_JOURNAL
same "a line that does not arrive: exit code" "$rc" 1
has "a line that does not arrive" "$work/out" "provision.sh: a line written to $STAGE/log is not in the journal"
same "a line that does not arrive: waits" "$(grep -c '^1$' "$STAGE/sleeps")" 9

# The wait for the clock. A machine whose clock is set needs no row, for the same reason.
printf '#!/bin/sh\necho no\n' >"$work/bin/timedatectl"
chmod +x "$work/bin/timedatectl"
machine debian bookworm clean
run 'wait_clock 3; echo unreached'
same "a clock that no server sets: exit code" "$rc" 1
has "a clock that no server sets" "$work/out" "provision.sh: no time server set the clock in 3 seconds. Does the network let UDP port 123 out?"
lacks "a clock that no server sets: the script stops" "$work/out" "unreached"
same "a clock that no server sets: waits" "$(grep -c '^1$' "$STAGE/sleeps")" 3

[ "$failures" -eq 0 ] || exit 1
echo "test_range_apt: PASS"
