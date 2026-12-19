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
# range, so the script prints "check-integration.sh: PASS light" and exits 0. A renamed file
# counts as the deletion of its old path and the addition of its new path. A missing base, an
# all-zero base (the push of a new branch) or a failed git command counts as heavy.
#
# Step 2 first runs the tests of the helper for aarch64-unknown-linux-musl under qemu-aarch64:
# cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl, from the
# repository root, after the setup checks below and before anything touches <dir>. A failure
# prints "FAIL aarch64", starts no range and runs no range/down.sh. A light change runs no
# test. Then step 2 runs the range: range/up.sh, range/test-inspect.sh <dir>/run, range/test-fixes.sh
# <dir>/run <dir>/fixes-record, the case refused-forced of seawall-range-test (crates/range-test,
# step label range-test) on <dir>/run, its case signed-plans (step label signed-plans) on <dir>/run,
# and range/down.sh from a trap on every exit after up.sh succeeded or was
# interrupted. test-fixes.sh copies the checked export of its record to <dir>/fixes-record, which the
# workflow uploads; the script removes that folder of an earlier run before up.sh. A failed up.sh runs down.sh itself once
# it has created <dir>/run/. SEAWALL_RANGE_DIR comes from the environment. When <dir>/run/ exists
# before the run, another range may be live there: the script then stops at once with
# "FAIL setup" and touches nothing in <dir>. On a failure it prints the last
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
  # --no-renames: with rename detection, a rename lists only its new path, and a heavy file
  # moved to a light path would pass for a light change.
  git diff --no-renames --name-only "$merge_base" HEAD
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
if [ -e "$dir/run" ]; then
  echo "check-integration.sh: $dir/run exists: another range may run there; run range/down.sh first" >&2
  echo "check-integration.sh: FAIL setup"
  exit 1
fi

# The aarch64 tests of the helper. No range runs yet, so a failure needs no range/down.sh.
cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl || {
  echo "check-integration.sh: FAIL aarch64"
  exit 1
}

failed=""

# shellcheck disable=SC2329 # the EXIT trap calls it
finish() {
  local down_ok=1 f logs
  trap - EXIT HUP INT TERM
  # A failed up.sh has already run down.sh on its own <dir>/run/, if it created one.
  if [ "$failed" != up ]; then
    "$root/range/down.sh" || { down_ok=0; failed=${failed:-down}; }
  fi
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
# The same holds for the record of an earlier fix range test.
rm -rf "$dir/logs" "$dir/fixes-record"
"$root/range/up.sh" || { failed=up; exit 1; }
"$root/range/test-inspect.sh" "$dir/run" || { failed=test-inspect; exit 1; }
"$root/range/test-fixes.sh" "$dir/run" "$dir/fixes-record" || { failed=test-fixes; exit 1; }
cargo run --locked --release -p range-test -- --run "$dir/run" --case refused-forced || { failed=range-test; exit 1; }
cargo run --locked --release -p range-test -- --run "$dir/run" --case signed-plans || { failed=signed-plans; exit 1; }
exit 0
