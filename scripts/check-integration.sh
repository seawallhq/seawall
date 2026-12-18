#!/usr/bin/env bash
# scripts/check-integration.sh: the integration check. The workflow integration
# (.github/workflows/integration.yml) runs it on a GitHub-hosted Linux runner, and AGENTS.md,
# "The integration check", describes it. It is a gate file (AGENTS.md rule 8): a change to it
# needs the owner's approval.
#
# Usage: scripts/check-integration.sh <base sha>
#
# Step 1 lists the files that changed from the merge base of <base sha> and HEAD to HEAD. When
# every one is on a light path (any *.md file, docs/ and .claude/), the change cannot touch the
# range, so the script prints "check-integration.sh: PASS light" and exits 0. A missing base, an
# all-zero base (the push of a new branch) or a failed git command counts as heavy.
#
# Step 2 runs the range: range/up.sh, range/test-m1.sh <dir>/run, and range/down.sh from a trap
# on every exit. SEAWALL_RANGE_DIR comes from the environment. On a failure it prints the last
# 50 lines of each console log of the run: from <dir>/logs/ after down.sh, which empties that
# folder and copies in the logs of this run, or from <dir>/run/ when down.sh failed.
#
# The last line is "check-integration.sh: PASS light", "check-integration.sh: PASS range" or
# "check-integration.sh: FAIL <step>" (exit 1).
set -uo pipefail

root=$(cd "$(dirname "$0")/.." && pwd) || exit 1
# shellcheck source=/dev/null
. "$root/scripts/lib/git-env.sh"
# Inside a git hook, GIT_DIR and the like point at another repository.
clear_git_repo_env || { echo "check-integration.sh: FAIL git-env"; exit 1; }
cd "$root" || exit 1

base=${1:-}

# ---------------------------------------------------------------------------------------
# Step 1: light or heavy.

# changed_files: the files that changed from the merge base of $base and HEAD to HEAD. It fails
# for a missing or all-zero base, and when git fails.
changed_files() {
  local merge_base
  [ -n "$base" ] || return 1
  [[ $base =~ ^0+$ ]] && return 1
  merge_base=$(git merge-base "$base" HEAD 2>/dev/null) || return 1
  git diff --name-only "$merge_base" HEAD
}

light=0
if files=$(changed_files); then
  light=1
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$f" in
      *.md | docs/* | .claude/*) ;;
      *)
        echo "check-integration.sh: heavy: $f"
        light=0
        break
        ;;
    esac
  done <<<"$files"
else
  echo "check-integration.sh: heavy: no changed files from base '$base'"
fi
if [ "$light" = 1 ]; then
  echo "check-integration.sh: PASS light"
  exit 0
fi

# ---------------------------------------------------------------------------------------
# Step 2: the range.

dir=${SEAWALL_RANGE_DIR:-}
if [ -z "$dir" ]; then
  echo "check-integration.sh: SEAWALL_RANGE_DIR is not set" >&2
  echo "check-integration.sh: FAIL setup"
  exit 1
fi
export SEAWALL_RANGE_DIR=$dir

failed=""

# shellcheck disable=SC2329 # the EXIT trap calls it
finish() {
  local down_ok=1 f logs
  trap - EXIT HUP INT TERM
  "$root/range/down.sh" || { down_ok=0; failed=${failed:-down}; }
  if [ -n "$failed" ]; then
    if [ "$down_ok" = 1 ]; then
      logs=$dir/logs
    else
      logs=$dir/run
    fi
    for f in "$logs"/*.console; do
      [ -f "$f" ] || continue
      echo "==> the last 50 lines of $f"
      tail -n 50 "$f"
    done
    echo "check-integration.sh: FAIL $failed"
    exit 1
  fi
  echo "check-integration.sh: PASS range"
  exit 0
}
trap finish EXIT
trap 'failed=${failed:-interrupted}; exit 1' HUP INT TERM

# The logs of an earlier run would pass for the logs of this one when up.sh fails before it
# starts a machine.
rm -rf "$dir/logs"
"$root/range/up.sh" || { failed=up; exit 1; }
"$root/range/test-m1.sh" "$dir/run" || { failed=test-m1; exit 1; }
exit 0
