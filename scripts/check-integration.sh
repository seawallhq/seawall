#!/usr/bin/env bash
# scripts/check-integration.sh: the integration check. The workflow integration
# (.github/workflows/integration.yml) runs it on a GitHub-hosted Linux runner, and AGENTS.md,
# "The integration check", describes it. It is a gate file (AGENTS.md rule 8): a change to it
# needs the owner's approval.
#
# Usage: scripts/check-integration.sh <base sha>
#        scripts/check-integration.sh --plan
#        scripts/check-integration.sh --result
#
# The two modes are the first and the last job of the workflow. Neither starts anything.
#
# --plan says which legs the workflow runs. It reads EVENT_NAME, BASE_SHA, BASE_REF, HEAD_SHA, BEFORE_SHA,
# GH_REPO and GH_TOKEN, and prints three lines, run=<yes or no>, reason=<text> and legs=<JSON list for the
# matrix>. Everything else goes to standard error. run=no has one of two reasons: "light", for a light change as
# step 1 below says, and "carried <old head>", when a pull request was rebased cleanly on main and the legs passed
# on the head before the push. "carried_head" below has the conditions, and any error there means that the range
# runs. The merge queue never carries. An event other than pull_request and merge_group gets every leg.
#
# --result says whether the job integration passes, which is the required check. NEEDS is the JSON of the needs
# context, with the jobs plan and range. It passes when every leg passed, or when the plan gave one of the two
# reasons and the legs were skipped. Everything else fails: a failed, cancelled or abandoned job, a skip without
# a reason, and a value that is missing. The last line is "check-integration.sh: PASS result" or
# "check-integration.sh: FAIL result".
#
# With a base, the script runs the check itself, in two steps.
#
# Step 1 lists the files that changed from the merge base of <base sha> and HEAD to HEAD. When
# every one is on a light path (any *.md file, docs/ and .claude/), the change cannot touch the
# range, so the script prints "check-integration.sh: PASS light" and exits 0. A renamed file
# counts as the deletion of its old path and the addition of its new path. A missing base, an
# all-zero base (the push of a new branch) or a failed git command counts as heavy.
#
# SEAWALL_INTEGRATION_PART names what step 2 runs: all, the default, or a comma-separated list of aarch64 (the
# aarch64 tests), domain (the domain range) and machines (the machine range). They always run in this order. An
# empty, unknown or repeated entry is "FAIL setup".
#
# SEAWALL_INTEGRATION_DISTRIBUTIONS names the distributions of the machine range, as a comma-separated list
# such as debian-12,ubuntu-22.04. The script passes it to range/up.sh and to seawall-range-test as
# --distribution. Unset, the machine range has every machine. A value with a character outside a-z, 0-9, dot,
# comma and hyphen, or an empty one, is "FAIL setup". An entry that no machine has fails the step up.
#
# Step 2 first runs the tests of the helper for aarch64-unknown-linux-musl under qemu-aarch64:
# cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl, from the
# repository root, after the setup checks below and before anything touches <dir>. A failure
# prints "FAIL aarch64", starts no range and runs no range/down.sh. A light change runs no
# test.
#
# Then comes the domain range: seawall-range-test --suite domain --run <dir>/domain, which starts and
# stops the containers of range/domain/ itself. On a failure the step is "domain <case>", from its last
# line, or "domain" without that line, and no virtual machine starts.
#
# Then step 2 runs the machine range: range/up.sh, one call of seawall-range-test (crates/range-test,
# step label range-test), which runs every range case on <dir>/run with --export <dir>/fixes-record
# and --out <dir>/signed-plans-record, the conformance check of <dir>/fixes-record and
# <dir>/signed-plans-record against the TLA+ specs of specs/ (step label conform, below), and
# range/down.sh from a trap. The case
# verify-chain of seawall-range-test copies the checked export of the fix cases' record to
# <dir>/fixes-record, and the case signed-plans writes one line per helper call to
# <dir>/signed-plans-record/signed-plans.jsonl. The workflow uploads both folders, and the script
# removes them, as left by an earlier run, before up.sh. A failed or interrupted up.sh runs down.sh
# itself once it has created <dir>/run/, and the trap runs it again when <dir>/run/ is still there.
# SEAWALL_RANGE_DIR comes from the environment.
#
# When <dir>/run/ or <dir>/domain/run/ exists before the run, another range may be live there: the script
# then stops at once with "FAIL setup" and touches nothing in <dir>, whatever the part is. It checks each
# folder again just before the step that uses it. The trap cleans up only what this run started: it calls
# range/down.sh only when <dir>/run/owner holds the token of this run, and range/domain/down.sh only when
# <dir>/domain/run/compose.env does. The script makes the token, and each up.sh writes it there
# (SEAWALL_RANGE_OWNER and SEAWALL_DOMAIN_OWNER).
#
# With the part machines, an everystate that is missing or not the pinned
# version (docs/dependencies.md) also fails setup, before the range starts. On a failure it prints
# the last 50 lines of each console log of the run, the logs of a variant start
# (<machine>.<variant>.console) among them: from <dir>/logs/ after down.sh, which empties that
# folder and copies in the logs of this run, or from <dir>/run/ when down.sh failed. When the domain step
# began, it also prints the last 50 lines of each log of <dir>/domain/logs/.
#
# The last line is "check-integration.sh: PASS light", "check-integration.sh: PASS range" or
# "check-integration.sh: FAIL <step>" (exit 1). The steps of a FAIL line are setup, aarch64,
# domain (with the case), up, range-test, conform, down and interrupted.
set -uo pipefail

# ---------------------------------------------------------------------------------------
# --result: the required check, from the results of the two jobs before it.

if [ "${1:-}" = --result ]; then
  verdict=$(jq -r '
    (.plan.result // "missing" | tostring) as $plan
    | (.range.result // "missing" | tostring) as $range
    | (.plan.outputs.run // "" | tostring) as $run
    | (.plan.outputs.reason // "" | tostring) as $reason
    | (if $plan != "success" then "FAIL"
       elif $run == "yes" and $range == "success" then "PASS"
       elif $run == "no" and $range == "skipped" and ($reason | test("^(light|carried [0-9a-f]{40})$")) then "PASS"
       else "FAIL" end)
      + " plan: " + $plan + ", run: " + ($run | tojson) + ", reason: " + ($reason | tojson) + ", range: " + $range' \
    <<<"${NEEDS:-}" 2>/dev/null) || verdict=""
  echo "check-integration.sh: ${verdict:-FAIL the needs context cannot be read}"
  if [[ $verdict == "PASS "* ]]; then
    echo "check-integration.sh: PASS result"
    exit 0
  fi
  echo "check-integration.sh: FAIL result"
  exit 1
fi

root=$(cd "$(dirname "$0")/.." && pwd) || exit 1
# shellcheck source=/dev/null
. "$root/scripts/lib/git-env.sh"
# Inside a git hook, GIT_DIR and the like point at another repository.
clear_git_repo_env || { echo "check-integration.sh: FAIL git-env"; exit 1; }
cd "$root" || exit 1

planning=0
base=${1:-}
if [ "$base" = --plan ]; then
  planning=1
  base=${BASE_SHA:-}
  # Only the three lines of the plan go to the real standard output.
  exec 3>&1 1>&2
fi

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

is_light() {
  case "$1" in
    *.md | docs/* | .claude/*) return 0 ;;
  esac
  return 1
}

# spares_domain <path>: whether the domain range cannot read the file, so that a change of it needs no domain
# leg. The image of range/domain/images/builder compiles most of the workspace, so a path that nobody thought of
# runs the leg. A test in crates/xtask/src/inputs.rs reads the crates between the two marker lines and fails when
# the image compiles one of them. scripts/tests/test_check_integration.sh checks that each file that the domain suite
# opens when it runs starts the leg, such as scripts/verify_chain.py.
spares_domain() {
  ! is_light "$1" || return 0
  case "$1" in
    scripts/check-integration.sh | scripts/lib/* | scripts/verify_chain.py | range/domain/*) return 1 ;;
    # The domain leg cannot read these: begin
    .agents/* | .githooks/* | specs/* | scripts/* | range/*) return 0 ;;
    crates/data-tool/* | crates/executor/* | crates/fetch/* | crates/generated-input/*) return 0 ;;
    crates/library-tool/* | crates/modeld/* | crates/record-trace/*) return 0 ;;
    # The domain leg cannot read these: end
  esac
  return 1
}

light=0
needs_domain=1
if files=$(changed_files); then
  light=1
  needs_domain=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ "$light" = 1 ] && ! is_light "$f"; then
      echo "check-integration.sh: heavy: $f"
      light=0
    fi
    if [ "$needs_domain" = 0 ] && ! spares_domain "$f"; then
      echo "check-integration.sh: the domain range runs: $f"
      needs_domain=1
    fi
  done <<<"$files"
else
  echo "check-integration.sh: heavy: no changed files from base '$base'"
fi

# The patterns of scripts/rebase-clean.sh, copied as in scripts/merge.sh. scripts/tests/test_merge_carry.sh checks
# that the copies are the same.
PAIR_RE='^ *([0-9]+|-): +[0-9a-f-]+ [<>] '
CHANGED_RE='^ {4}[-+]([-+]| ## )'

# carried_head <leg>...: whether the pass of the head before the push counts for this head. It follows one
# push only: a run that was light or carried itself has no leg that passed.
carried_head() {
  local before=${BEFORE_SHA:-} head=${HEAD_SHA:-} old_base new_base old_count new_count diff runs id jobs leg
  # no_carry <reason>
  no_carry() {
    echo "check-integration.sh: no carry: $1"
    return 1
  }
  [ "${EVENT_NAME:-}" = pull_request ] && [ "${BASE_REF:-}" = main ] || no_carry "not a pull request on main" || return 1
  [[ $before =~ ^[0-9a-f]{40}$ && ! $before =~ ^0+$ && $head =~ ^[0-9a-f]{40}$ ]] ||
    no_carry "no head before this push" || return 1

  git cat-file -e "$before^{commit}" 2>/dev/null || git fetch --quiet origin "$before" ||
    no_carry "the old head $before cannot be fetched" || return 1
  old_base=$(git merge-base "$before" origin/main) && new_base=$(git merge-base "$head" origin/main) ||
    no_carry "no merge base with main" || return 1
  old_count=$(git rev-list --count "$old_base..$before") && new_count=$(git rev-list --count "$new_base..$head") ||
    no_carry "the commits cannot be counted" || return 1
  [ "$old_count" = "$new_count" ] && [ "$new_count" -gt 0 ] || no_carry "$old_count commits became $new_count" || return 1
  # git range-diff leaves merge commits out.
  [ "$(git rev-list --merges --count "$old_base..$before")" = 0 ] &&
    [ "$(git rev-list --merges --count "$new_base..$head")" = 0 ] || no_carry "a merge commit" || return 1
  diff=$(git range-diff --no-color --creation-factor=100 "$old_base..$before" "$new_base..$head") ||
    no_carry "git range-diff failed" || return 1
  ! grep -qE -e "$PAIR_RE" -e "$CHANGED_RE" <<<"$diff" || no_carry "a commit changed" || return 1
  git diff --quiet --no-renames "$before" "$head" -- .github/workflows/integration.yml \
    scripts/check-integration.sh scripts/lib/git-env.sh || no_carry "a gate file changed" || return 1

  runs=$(gh api "repos/${GH_REPO:-}/actions/workflows/integration.yml/runs?head_sha=$before&event=pull_request&per_page=100") ||
    no_carry "the runs on $before cannot be read" || return 1
  # The newest run, when it passed. Two runs that started in the same second cannot be told apart.
  id=$(jq -er --arg sha "$before" '
    [.workflow_runs[] | select(.path == ".github/workflows/integration.yml" and .head_sha == $sha
      and .event == "pull_request")]
    | (map(.run_started_at) | max) as $newest | map(select(.run_started_at == $newest))
    | if length == 1 and .[0].status == "completed" and .[0].conclusion == "success" then .[0].id else empty end' \
    <<<"$runs") || no_carry "the newest run on $before did not pass" || return 1
  jobs=$(gh api "repos/$GH_REPO/actions/runs/$id/jobs?filter=latest&per_page=100") ||
    no_carry "the jobs of run $id cannot be read" || return 1
  for leg in "$@"; do
    jq -e --arg name "range ($leg)" '.total_count == (.jobs | length)
      and any(.jobs[]; .name == $name and .conclusion == "success")' <<<"$jobs" >/dev/null ||
      no_carry "run $id has no leg $leg that passed" || return 1
  done
  echo "check-integration.sh: carried from run $id on $before"
}

if [ "$planning" = 1 ]; then
  run=yes
  reason=heavy
  names=(newest older)
  case "${EVENT_NAME:-}" in
    pull_request | merge_group)
      # A light change runs no leg, so its list only has to be valid.
      [ "$needs_domain" = 0 ] && [ "$light" = 0 ] || names+=(domain)
      if [ "$light" = 1 ]; then
        run=no
        reason=light
      elif carried_head "${names[@]}"; then
        run=no
        reason="carried $BEFORE_SHA"
      fi
      ;;
    *)
      names+=(domain)
      reason="every leg, for the event ${EVENT_NAME:-}"
      ;;
  esac
  # The tests of the aarch64 helper need no machine and run once, in the shorter of the two machine legs.
  legs=$(jq -nc '[
      {leg: "newest", part: "aarch64,machines", distributions: "debian-13,ubuntu-24.04", suffix: ""},
      {leg: "older", part: "machines", distributions: "debian-12,ubuntu-22.04", suffix: "-older"},
      {leg: "domain", part: "domain", distributions: "", suffix: "-domain"}
    ] | map(select(.leg | IN($ARGS.positional[])))' --args "${names[@]}") || exit 1
  printf 'run=%s\nreason=%s\nlegs=%s\n' "$run" "$reason" "$legs" >&3
  exit 0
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

# Each is 1 when step 2 runs that part.
part=${SEAWALL_INTEGRATION_PART-all}
aarch64_part=0
domain_part=0
machines_part=0
# read_parts <list>: sets the three.
read_parts() {
  local rest="$1," entry
  while [ -n "$rest" ]; do
    entry=${rest%%,*}
    rest=${rest#*,}
    case "$entry:$aarch64_part$domain_part$machines_part" in
      aarch64:0*) aarch64_part=1 ;;
      domain:?0?) domain_part=1 ;;
      machines:??0) machines_part=1 ;;
      *) return 1 ;;
    esac
  done
}
if [ "$part" = all ]; then
  read_parts aarch64,domain,machines
elif ! read_parts "$part"; then
  echo "check-integration.sh: SEAWALL_INTEGRATION_PART is not all or a list of aarch64, domain and machines: $part" >&2
  echo "check-integration.sh: FAIL setup"
  exit 1
fi

# The arguments that name the distributions, for range/up.sh and seawall-range-test.
only=()
if [ -n "${SEAWALL_INTEGRATION_DISTRIBUTIONS+set}" ]; then
  if ! [[ $SEAWALL_INTEGRATION_DISTRIBUTIONS =~ ^[a-z0-9.,-]+$ ]]; then
    echo "check-integration.sh: SEAWALL_INTEGRATION_DISTRIBUTIONS is not a list of distributions: $SEAWALL_INTEGRATION_DISTRIBUTIONS" >&2
    echo "check-integration.sh: FAIL setup"
    exit 1
  fi
  only=(--distribution "$SEAWALL_INTEGRATION_DISTRIBUTIONS")
fi

# free <folder> <script>: whether the run folder does not exist. An existing one can hold a live range.
free() {
  [ -e "$1" ] || [ -L "$1" ] || return 0
  echo "check-integration.sh: $1 exists: another range may run there; run $2 first" >&2
  return 1
}
if ! free "$dir/run" range/down.sh || ! free "$dir/domain/run" "range/domain/down.sh $dir/domain"; then
  echo "check-integration.sh: FAIL setup"
  exit 1
fi

if [ "$machines_part" = 1 ]; then
  # The conform step needs the pinned everystate. Checked before the range starts, so that no
  # range runs for nothing.
  everystate_version="everystate 0.4.14"
  if [ "$(everystate --version 2>/dev/null)" != "$everystate_version" ]; then
    echo "check-integration.sh: $everystate_version is required (docs/dependencies.md)" >&2
    echo "check-integration.sh: FAIL setup"
    exit 1
  fi
fi

# The token of this run. It tells the ranges that this run starts from any other one.
owner=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
if [ "${#owner}" != 32 ]; then
  echo "check-integration.sh: cannot make the token of this run" >&2
  echo "check-integration.sh: FAIL setup"
  exit 1
fi
export SEAWALL_DOMAIN_OWNER=$owner SEAWALL_RANGE_OWNER=$owner

if [ "$aarch64_part" = 1 ]; then
  # The aarch64 tests of the helper. No range runs yet, so a failure needs no range/down.sh.
  cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl || {
    echo "check-integration.sh: FAIL aarch64"
    exit 1
  }
fi

failed=""
# Whether the domain step began, and whether range/up.sh runs or ran.
domain_began=0
up_called=0

# shellcheck disable=SC2329 # the EXIT trap calls it
finish() {
  local down_ok=1 f logs
  trap - EXIT HUP INT TERM
  # The range test stops its own range. This is for one that a kill of the range test left. A range of
  # someone else has another token or none.
  if grep -qxF "SEAWALL_DOMAIN_OWNER=$owner" "$dir/domain/run/compose.env" 2>/dev/null; then
    "$root/range/domain/down.sh" "$dir/domain" || failed=${failed:-domain}
  fi
  # A failed or interrupted up.sh runs down.sh itself, but a second signal can end that cleanup.
  if grep -qxF "$owner" "$dir/run/owner" 2>/dev/null; then
    "$root/range/down.sh" || { down_ok=0; failed=${failed:-down}; }
  fi
  if [ -n "$failed" ]; then
    if [ "$down_ok" = 1 ]; then
      logs=$dir/logs
    else
      logs=$dir/run
    fi
    # The glob takes the logs of a variant start, <machine>.<variant>.console, too. Without a call of
    # this run, a file there is of another run.
    set --
    [ "$domain_began" = 0 ] || set -- "$dir/domain/logs"/*.log
    [ "$up_called" = 0 ] || set -- "$@" "$logs"/*.console
    for f in "$@"; do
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
# interrupted: a signal came. Bash runs the trap when the call in the foreground has ended.
# shellcheck disable=SC2329 # the signal traps call it
interrupted() {
  failed=${failed:-interrupted}
  exit 1
}
trap finish EXIT
trap interrupted HUP INT TERM

# The domain range (range/domain/README.md). The range test runs up.sh, the cases and down.sh. Its output
# goes on to standard error, and only its last line stays here. awk ignores the signals, because the range
# test still writes while it cleans up.
domain_range() {
  local last rc=0
  last=$(cargo run --release --locked -p range-test -- --suite domain --run "$dir/domain" 2>&1 |
    (trap '' HUP INT TERM; exec awk '{ print >"/dev/stderr"; fflush("/dev/stderr"); last = $0 } END { print last }')) || rc=$?
  [ "$rc" != 0 ] || [ "$last" != "seawall-range-test: PASS domain" ] || return 0
  failed=domain
  if [[ $last =~ ^seawall-range-test:\ FAIL\ domain\ ([a-z][a-z0-9-]*)$ ]]; then
    failed="domain ${BASH_REMATCH[1]}"
  fi
  return 1
}
if [ "$domain_part" = 1 ]; then
  free "$dir/domain/run" "range/domain/down.sh $dir/domain" || { failed=setup; exit 1; }
  # The logs of an earlier run would pass for the logs of this one when no container starts.
  rm -rf "$dir/domain/logs"
  domain_began=1
  domain_range || exit 1
fi
[ "$machines_part" = 1 ] || exit 0

free "$dir/run" range/down.sh || { failed=setup; exit 1; }
# The logs of an earlier run would pass for the logs of this one when up.sh fails before it
# starts a machine. The same holds for the record of the fix cases and the calls of the case
# signed-plans of an earlier run.
rm -rf "$dir/logs" "$dir/fixes-record" "$dir/signed-plans-record"
up_called=1
# The + form: bash before 4.4 takes an empty array for an unset variable.
"$root/range/up.sh" ${only[@]+"${only[@]}"} || { failed=up; exit 1; }
# Every range case, in the order of crates/range-test/README.md. The export folder must not exist.
cargo run --locked --release -p range-test -- --run "$dir/run" --export "$dir/fixes-record" \
  --out "$dir/signed-plans-record" ${only[@]+"${only[@]}"} || { failed=range-test; exit 1; }

# The conformance check (step label conform): seawall-record-trace (crates/record-trace) writes
# two traces for each plan of <dir>/fixes-record, the record of the fix cases, and everystate conform checks one against
# specs/Record.tla and the other against specs/FixFlow.tla. The case signed-plans sends its plans
# to the helper directly as seawall-write, not through the gateway, so it writes no record line.
# Its helper calls in <dir>/signed-plans-record/signed-plans.jsonl become one trace instead, which
# everystate conform checks against specs/SignedPlans.tla. A missing file or trace fails the step.
# The bounds of unlogged steps are those that specs/README.md gives. The step reads only those two
# folders, so it runs last, while the range is still up and down.sh still runs from the trap: a
# failure here does not hide the results of the range test. The proofs that an altered record and an
# altered call fail are scripts/tests/test_record_conform.sh and test_signed_plans_conform.sh;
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
