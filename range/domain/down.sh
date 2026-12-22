#!/usr/bin/env bash
# range/domain/down.sh: stops the domain range that up.sh started and removes what it made. README.md
# describes the range.
#
# Usage: down.sh <run folder>
#
# It writes logs/<container>.log, removes the containers, the network and the images of the range, and then
# removes run/ and last run.lock, the lock of up.sh. export/ stays. Exit 0 also when there is nothing to stop.
# A run.lock without run/ is left by a start that was cut short, and down.sh removes it. It cannot tell such a
# lock from a start that is about to make run/, so run it on a lock alone only when no start is running.
#
# Each docker call has a time limit, so down.sh ends within 270 seconds, also when Docker hangs: 60 seconds
# for all log calls together, 180 for docker compose down and 30 for the container that empties run/.
# SEAWALL_DOWN_LIMIT, in seconds, replaces the three. When docker compose down fails or reaches its limit,
# or run/ cannot be emptied, down.sh exits 1 and run/ stays with its compose.env and run.lock, so that a second
# down.sh can try again. When only run.lock cannot be removed, it exits 1 and only run.lock stays. The message
# names what stays. A log that cannot be written gives a warning only.
#
# Bash, for the process groups of set -m.
set -uo pipefail
# A reader that goes away, such as the pipe of a log, must not end the cleanup.
trap '' PIPE

if [ "$#" -ne 1 ]; then
  echo "usage: down.sh <run folder>" >&2
  exit 1
fi
limit=${SEAWALL_DOWN_LIMIT:-}
case "$limit" in
  *[!0-9]*)
    echo "down.sh: SEAWALL_DOWN_LIMIT is not a number of seconds: $limit" >&2
    exit 1
    ;;
esac
if ! dir=$(cd "$1" 2>/dev/null && pwd -P) || { [ ! -d "$dir/run" ] && [ ! -e "$dir/run.lock" ]; }; then
  echo "down.sh: nothing to stop, $1/run does not exist"
  exit 0
fi
run=$dir/run
lock=$dir/run.lock
env_file=$run/compose.env

unlock() {
  rm -f "$lock" || {
    echo "down.sh: $lock cannot be removed: run $0 $dir again" >&2
    exit 1
  }
}
if [ ! -d "$run" ]; then
  unlock
  echo "down.sh: nothing to stop, $lock of a start that was cut short is removed"
  exit 0
fi

# limited <seconds> <command>...: runs the command, and sends it KILL when it runs longer. macOS has no
# timeout(1). The command and its watcher each get a process group of their own, so the watcher still
# ends the command when the group of this script gets KILL.
limited() {
  local seconds=$1 command watcher rc=0
  shift
  set -m
  "$@" </dev/null &
  command=$!
  (
    sleep "$seconds"
    kill -KILL -- "-$command"
  ) </dev/null >/dev/null 2>&1 &
  watcher=$!
  set +m
  wait "$command" 2>/dev/null || rc=$?
  # The watcher ends with the command, so no late KILL can reach another process.
  kill -KILL -- "-$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  return "$rc"
}

failed() {
  echo "down.sh: $*, $run stays: run $0 $dir again" >&2
  exit 1
}

# empty_run: removes everything of run/ but compose.env.
empty_run() {
  find "$run" -mindepth 1 -maxdepth 1 ! -name compose.env -exec rm -rf {} + 2>/dev/null
  [ -z "$(find "$run" -mindepth 1 ! -name compose.env 2>&1)" ]
}

if [ -f "$env_file" ]; then
  image=$(sed -n 's/^DEBIAN_IMAGE=//p' "$env_file")
  # The environment wins over the file for docker compose, so no name of the file may be in it.
  while IFS='=' read -r name _; do
    unset "$name"
  done <"$env_file"
  unset COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR

  mkdir -p "$dir/logs"
  end=$((SECONDS + ${limit:-60}))
  if limited "${limit:-60}" docker compose --env-file "$env_file" ps -a --services >"$dir/logs/.services" 2>/dev/null; then
    while IFS= read -r service; do
      left=$((end - SECONDS))
      if [ "$left" -le 0 ] ||
        ! limited "$left" docker compose --env-file "$env_file" logs --no-color "$service" >"$dir/logs/$service.log" 2>&1; then
        echo "down.sh: warning: the log of $service is not whole" >&2
      fi
    done <"$dir/logs/.services"
  else
    echo "down.sh: warning: no log is written, docker compose ps failed" >&2
  fi
  rm -f "$dir/logs/.services"

  limited "${limit:-180}" docker compose --env-file "$env_file" down --volumes --remove-orphans --rmi local ||
    failed "docker compose down failed or ran too long"
  if ! empty_run; then
    # A container wrote files as a user of its own.
    limited "${limit:-30}" docker run --rm --network none --mount "type=bind,source=$run,target=/run-folder" \
      "$image" find /run-folder -mindepth 1 ! -name compose.env -delete
    empty_run || failed "$run cannot be emptied"
  fi
  # Last, so that every earlier failure leaves it for the next try.
  rm -f "$env_file"
else
  # up.sh writes compose.env before its first call that starts something, so nothing runs.
  empty_run
fi
rmdir "$run" || failed "$run cannot be removed"
# After run/, so that no start works in a run/ that is being removed.
unlock
echo "down.sh: the domain range is stopped, its logs are in $dir/logs/"
