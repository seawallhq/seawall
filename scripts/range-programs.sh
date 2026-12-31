#!/usr/bin/env bash
# scripts/range-programs.sh: says when the programs of a leg have come. .github/actions/range-programs calls it between
# its downloads, next to scripts/check-integration.sh, which starts the machines and then waits for them. The jobs that
# build the programs start with the legs, so the first downloads find nothing.
#
# Usage: scripts/range-programs.sh look <folder> <sets>
#        scripts/range-programs.sh end <folder> <sets>
#
# <folder> is where the downloads go, and <sets> the comma-separated list of the sets. look prints one line for
# GITHUB_OUTPUT: "pattern=<pattern>" of the artifacts that are missing, or "pattern=" when no download is needed any
# more: every set is there, or the leg has ended and wrote <folder>/stop. Each call after the first one waits
# SEAWALL_PROGRAMS_PAUSE seconds first, 20 without it.
#
# The files in <folder> tell the leg the result: arrived when the list of every set is there, and ended after the last
# download. This script checks no program. "xtask range-programs take" does that in the leg.
set -euo pipefail

usage() {
  echo "usage: scripts/range-programs.sh look|end <folder> <sets>" >&2
  exit 2
}
[ "$#" = 3 ] || usage
folder=$2
[[ $3 =~ ^[a-z]+(,[a-z]+)*$ ]] || usage

# missing: the sets without a list, with | between them. The list is the last file that counts: a download that
# was cut off ends the action before the next call of this script.
missing() {
  local set out=""
  for set in ${1//,/ }; do
    [ -e "$folder/$set.list" ] || out+="|$set"
  done
  printf '%s' "${out#|}"
}

mkdir -p "$folder"
case "$1" in
  look)
    left=$(missing "$3")
    if [ -n "$left" ] && [ -e "$folder/looked" ]; then
      pause=${SEAWALL_PROGRAMS_PAUSE:-20}
      while [ "$pause" -gt 0 ] && [ ! -e "$folder/stop" ]; do
        sleep 1
        pause=$((pause - 1))
      done
    fi
    : >"$folder/looked"
    if [ -z "$left" ]; then
      : >"$folder/arrived"
      echo "pattern="
    elif [ -e "$folder/stop" ]; then
      echo "pattern="
    else
      echo "pattern=range-programs-@($left)"
    fi
    ;;
  end)
    left=$(missing "$3")
    [ -n "$left" ] || : >"$folder/arrived"
    : >"$folder/ended"
    [ -z "$left" ] || echo "range-programs.sh: these sets did not come: $left" >&2
    ;;
  *) usage ;;
esac
