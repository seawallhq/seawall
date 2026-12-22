#!/bin/sh
# range/down.sh: stops the range machines that range/up.sh started and deletes the run's
# files. The images and the logs of the last run stay. range/README.md describes the range.
#
# <dir>/run/ holds two pid files for each machine: <name>.pid, which qemu-kvm writes, and
# <name>.launcher.pid, which up.sh writes for the timeout(1) process that runs qemu-kvm. For
# each pid file, it stops the process when it is this user's process of that machine: a
# qemu-kvm (or qemu-system-x86_64), or for a launcher a timeout or setsid, whose command line
# has the argument seawall-range-<name>. It sends TERM, then KILL after 20 seconds. A pid
# file whose process is gone, or is another process, is left alone. Then <dir>/logs/ gets the
# console and QEMU logs of the run, and <dir>/run/ is deleted with the pid files. Last goes <dir>/run.lock,
# the lock of up.sh. A run.lock without run/ is left by a start that was cut short, and down.sh removes it.
# It cannot tell such a lock from a start that is about to make run/, so run it on a lock alone only when no
# start is running.
#
# With --machine <name>, it stops only that machine's two processes, with the same checks, removes
# its two pid files and keeps <dir>/run.lock, <dir>/run/ and every log in it. up.sh uses it to restart a machine
# with a variant (range/README.md). Any other argument prints the usage and exits 2.
#
# SEAWALL_RANGE_DIR is the folder of up.sh, from the environment, or else from its line in
# range/local.env, an untracked file that .gitignore lists. No tracked file names it.
# Exit 0 when nothing of the range (or of the named machine) runs any more, also when there was
# nothing to stop. Exit 1 when a machine still runs after KILL; <dir>/run/ then stays with its pid
# files, so that a second down.sh can try again. Exit 1 also when <dir>/run.lock cannot be removed, with a
# message that names it.
set -eu

usage() {
  echo "usage: down.sh [--machine <name>]" >&2
  exit 2
}
only=""
case "$#:${1:-}" in
  0:) ;;
  2:--machine)
    only=$2
    printf '%s\n' "$only" | grep -Eqx '[a-z][a-z0-9-]{0,30}' || usage
    ;;
  *) usage ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
dir=${SEAWALL_RANGE_DIR:-}
if [ -z "$dir" ] && [ -r "$here/local.env" ]; then
  dir=$(sed -n 's/^SEAWALL_RANGE_DIR=//p' "$here/local.env" | tail -n 1)
fi
case "$dir" in
  '') echo "down.sh: SEAWALL_RANGE_DIR is not set: set it in the environment or in range/local.env" >&2; exit 1 ;;
  /?*) ;;
  *) echo "down.sh: SEAWALL_RANGE_DIR must be an absolute path: $dir" >&2; exit 1 ;;
esac
run=$dir/run
logs=$dir/logs

unlock() {
  rm -f "$run.lock" || {
    echo "down.sh: $run.lock cannot be removed: run range/down.sh again" >&2
    exit 1
  }
}

if [ ! -d "$run" ]; then
  if [ -z "$only" ] && [ -e "$run.lock" ]; then
    unlock
    echo "down.sh: nothing to stop, $run.lock of a start that was cut short is removed"
    exit 0
  fi
  echo "down.sh: nothing to stop, $run does not exist"
  exit 0
fi

me=$(id -u)

# is_range_process <pid> <name> <kind>: true when the process runs as this user, its program
# fits <kind> (qemu: qemu-kvm or qemu-system-x86_64, launcher: timeout or setsid), and its
# command line has the argument seawall-range-<name>, the -name of the machine. A reused pid
# of another process fails the test.
is_range_process() {
  [ -r "/proc/$1/cmdline" ] || return 1
  [ "$(stat -c %u "/proc/$1")" = "$me" ] || return 1
  args=$(tr '\0' '\n' <"/proc/$1/cmdline") || return 1
  prog=$(printf '%s\n' "$args" | head -n 1)
  case "$3:${prog##*/}" in
    qemu:qemu-kvm | qemu:qemu-system-x86_64 | launcher:timeout | launcher:setsid) ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$args" | grep -qxF "seawall-range-$2"
}

# stop_pidfile <pid file>: send TERM to its process when it is this machine's range process.
stop_pidfile() {
  [ -f "$1" ] || return 0
  base=${1##*/}
  base=${base%.pid}
  case "$base" in
    *.launcher) name=${base%.launcher}; kind=launcher ;;
    *) name=$base; kind=qemu ;;
  esac
  pid=$(cat "$1" 2>/dev/null || true)
  case "$pid" in
    '' | *[!0-9]*) ;;
    *)
      if is_range_process "$pid" "$name" "$kind"; then
        kill -TERM "$pid" 2>/dev/null || true
        stopping="$stopping $pid"
      fi
      ;;
  esac
}

stopping=""
if [ -n "$only" ]; then
  stop_pidfile "$run/$only.pid"
  stop_pidfile "$run/$only.launcher.pid"
else
  for pidfile in "$run"/*.pid; do
    stop_pidfile "$pidfile"
  done
fi

# wait_gone <seconds>: wait until every pid of $stopping is gone, at most <seconds>.
wait_gone() {
  i=0
  while :; do
    left=""
    for pid in $stopping; do
      if kill -0 "$pid" 2>/dev/null; then
        left="$left $pid"
      fi
    done
    stopping=$left
    [ -n "$stopping" ] || return 0
    [ "$i" -lt "$1" ] || return 1
    i=$((i + 1))
    sleep 1
  done
}

if ! wait_gone 20; then
  for pid in $stopping; do
    echo "down.sh: process $pid did not stop after TERM, sending KILL"
    kill -KILL "$pid" 2>/dev/null || true
  done
  if ! wait_gone 5; then
    echo "down.sh: still running after KILL:$stopping" >&2
    exit 1
  fi
fi

if [ -n "$only" ]; then
  rm -f "$run/$only.pid" "$run/$only.launcher.pid"
  echo "down.sh: $only is stopped"
  exit 0
fi

# Keep the logs of this run for reading, then delete the run.
rm -rf "$logs"
mkdir -p "$logs"
for f in "$run"/*.console "$run"/*.qemu.log; do
  if [ -f "$f" ]; then
    cp "$f" "$logs/"
  fi
done
# owner goes last. scripts/check-integration.sh stops only a range whose owner file holds its token, so a
# removal that is cut short must leave that file for the next try.
find "$run" -mindepth 1 -maxdepth 1 ! -name owner -exec rm -rf {} +
rm -rf "$run"
# After run/, so that no start works in a run/ that is being removed.
unlock
echo "down.sh: the range is stopped, its logs are in $logs/"
