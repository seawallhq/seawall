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
# test. Then step 2 runs the range: range/up.sh, one call of seawall-range-test (crates/range-test,
# step label range-test), which runs every range case on <dir>/run with --export <dir>/fixes-record
# and --out <dir>/signed-plans-record, the conformance check of <dir>/fixes-record and
# <dir>/signed-plans-record against the TLA+ specs of specs/ (step label conform, below), and
# range/down.sh from a trap on every exit after up.sh succeeded or was interrupted. The case
# verify-chain of seawall-range-test copies the checked export of the fix cases' record to
# <dir>/fixes-record, and the case signed-plans writes one line per helper call to
# <dir>/signed-plans-record/signed-plans.jsonl. The workflow uploads both folders, and the script
# removes them, as left by an earlier run, before up.sh. A failed up.sh runs down.sh itself once
# it has created <dir>/run/. SEAWALL_RANGE_DIR comes from the environment. When <dir>/run/ exists
# before the run, another range may be live there: the script then stops at once with
# "FAIL setup" and touches nothing in <dir>. An everystate that is missing or not the pinned
# version (docs/dependencies.md) also fails setup, before the range starts. On a failure it prints
# the last 50 lines of each console log of the run, the logs of a variant start
# (<machine>.<variant>.console) among them: from <dir>/logs/ after down.sh, which empties that
# folder and copies in the logs of this run, or from <dir>/run/ when down.sh failed.
#
# The last line is "check-integration.sh: PASS light", "check-integration.sh: PASS range" or
# "check-integration.sh: FAIL <step>" (exit 1). The steps of a FAIL line are setup, aarch64, up,
# range-test, conform, down and interrupted.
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

# The conform step needs the pinned everystate. Checked before the range starts, so that no
# range runs for nothing.
everystate_version="everystate 0.4.13"
if [ "$(everystate --version 2>/dev/null)" != "$everystate_version" ]; then
  echo "check-integration.sh: $everystate_version is required (docs/dependencies.md)" >&2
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
    # The glob takes the logs of a variant start, <machine>.<variant>.console, too.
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
# starts a machine. The same holds for the record of the fix cases and the calls of the case
# signed-plans of an earlier run.
rm -rf "$dir/logs" "$dir/fixes-record" "$dir/signed-plans-record"
"$root/range/up.sh" || { failed=up; exit 1; }
# Every range case, in the order of crates/range-test/README.md. The export folder must not exist.
cargo run --locked --release -p range-test -- --run "$dir/run" --export "$dir/fixes-record" \
  --out "$dir/signed-plans-record" || { failed=range-test; exit 1; }

# The conformance check (step label conform): seawall-record-trace (crates/record-trace) writes
# two traces for each plan of <dir>/fixes-record, the record of the fix cases, and everystate conform checks one against
# specs/Record.tla and the other against specs/FixFlow.tla. The case signed-plans sends its plans
# to the helper directly as seawall-write, not through the gateway, so it writes no record line.
# Its helper calls in <dir>/signed-plans-record/signed-plans.jsonl become one trace instead, which
# everystate conform checks against specs/SignedPlans.tla. A missing file or trace fails the step.
# The bounds of unlogged steps are those that specs/README.md gives. The step reads only those two
# folders, so it runs last, while the range is still up and down.sh still runs from the trap: a
# failure here does not hide the results of the range test. The proof that an
# altered record or call fails is scripts/tests/test_record_conform.sh in scripts/check.sh;
# scripts/tests/test_check_integration.sh tests this step with a stub everystate.
conform_hidden_record=3
conform_hidden_fixflow=12
conform_hidden_signedplans=1
conform() {
  local traces=$dir/traces trace plans=0 signed
  rm -rf "$traces"
  cargo run --locked --release -p record-trace -- "$dir/fixes-record" "$traces" || return 1
  for trace in "$traces"/*.record.jsonl; do
    [ -f "$trace" ] || continue
    everystate conform -config specs/Record.conform.cfg -hidden "$conform_hidden_record" \
      -trace "$trace" specs/Record.tla || return 1
    everystate conform -config specs/FixFlow.conform.cfg -hidden "$conform_hidden_fixflow" \
      -trace "${trace%.record.jsonl}.fixflow.jsonl" specs/FixFlow.tla || return 1
    plans=$((plans + 1))
  done
  if [ "$plans" = 0 ]; then
    echo "check-integration.sh: no plan in $dir/fixes-record" >&2
    return 1
  fi
  cargo run --locked --release -p record-trace -- --signed-plans \
    "$dir/signed-plans-record/signed-plans.jsonl" "$traces" || return 1
  signed=$traces/signed-plans.signedplans.jsonl
  if [ ! -f "$signed" ]; then
    echo "check-integration.sh: no signed-plans trace in $traces" >&2
    return 1
  fi
  everystate conform -config specs/SignedPlans.conform.cfg -hidden "$conform_hidden_signedplans" \
    -trace "$signed" specs/SignedPlans.tla || return 1
}
conform || { failed=conform; exit 1; }
exit 0
