#!/usr/bin/env bash
# scripts/check-integration.sh: the integration check. The workflow integration
# (.github/workflows/integration.yml) runs it on a GitHub-hosted Linux runner, and AGENTS.md,
# "The integration check", describes it. It is a gate file (AGENTS.md rule 8): a change to it
# needs the owner's approval.
#
# Usage: scripts/check-integration.sh <base sha>
#        scripts/check-integration.sh --plan
#        scripts/check-integration.sh --result
#        scripts/check-integration.sh --whole-pass <integration.yml|ci.yml>
#
# The first two modes are the first and the last job of the workflow. None of the three starts a machine or a
# container.
#
# --plan says which legs the workflow runs, and which cases. It reads EVENT_NAME, BASE_SHA, BASE_REF, HEAD_SHA,
# BEFORE_SHA, QUEUE_REF, GH_REPO and GH_TOKEN. It prints these lines, and everything else goes to standard error:
#   run     yes or no, whether a leg runs
#   reason  why
#   domain  yes or no, whether the leg domain is one of them
#   parts   every, or the comma-separated list of the parts that run. range_parts below has the parts and their cases
#   cases   the cases of these parts, as a comma-separated list
#   left    a JSON list of the parts that do not run, each with its cases and the reason
#   tree    the tree of HEAD
#   whole   yes when every case runs, in all legs
#   legs    a JSON list for the matrix
#   builds  yes or no, whether the job programs builds the programs of the legs
#   programs  a JSON list of the sets of programs for that job, from range_programs below
# Legs that do not run every case of the parts once on each distribution are an error. When no leg runs, the list legs still has every leg that
# parts needs, or all of them, because the matrix is read also when the job is skipped. For the same reason the list
# programs has every set when no leg needs one.
#
# On a pull request, the plan asks these questions in order:
#   1. Is every changed file on a light path, as step 1 below says? Then no leg runs, with the reason "light".
#   2. Has main GitHub's merge queue? The queue runs every case, so without one, or when GitHub does not say, the
#      pull request runs every leg and carries nothing. So a rerun of a run turns a selected one into a whole one.
#   3. Which parts can the change affect? "xtask range-plan" (crates/xtask/README.md) answers. This script asks it
#      only when the change leaves the rules themselves alone (changes_the_rules below). A plan that fails, is cut off
#      or names an unknown part gives every part. The leg domain has its own list, in spares_domain. When no part is
#      left, no leg runs, with the reason "nothing".
#   4. Did these parts pass on the head before a clean rebase? Then no leg runs, with the reason "carried <old head>".
#      carried_head below has the conditions, and any error there means that the legs run.
#
# In the merge queue, every case runs, whatever the change is. Only the pass of a whole run of the pull request on
# exactly the same tree counts instead, with the reason "whole run <run id> on <tree>".
#
# For pull_request and merge_group, the cases of the machine range are divided over the legs of the table range_legs
# below, each on a runner of its own, once for each pair of distributions: newest-<name> and older-<name>. A leg gets
# those of its cases that the parts need, and a leg without one does not run. Every other event gets newest and older,
# which run every case in one order on the same machines, and build their programs themselves.
#
# --result says whether the job integration passes, which is the required check. NEEDS is the JSON of the needs
# context, with the jobs plan, programs, range and passed, and EVENT_NAME the event. It passes when the parts that ran and the
# parts that were left out are together all parts and all cases of range_parts, once each, each part that was left out
# has a reason, the list of legs is the one that these parts need, the legs of each distribution have every case of
# these parts once, every set of programs that these legs need was built in this run, and every leg passed. It also
# passes when the legs were skipped for one of the reasons above, in the event that the reason belongs to. Everything else fails: a failed,
# cancelled or abandoned job, a skip without a reason, a leg or a case that is missing, and a missing value. The last
# line is "check-integration.sh: PASS result" or "check-integration.sh: FAIL result".
#
# --whole-pass <workflow file> says whether an entry of the merge queue can take the pass of its pull request. It reads
# QUEUE_REF, the branch of the entry, GH_REPO and GH_TOKEN. It prints "whole run <run id> on <tree>" and exits 0, or
# prints the reason to standard error and exits 1. whole_pass below has the conditions. ci.yml calls it too.
#
# With a base, the script runs the check itself, in two steps.
#
# Step 1 lists the files that changed from the merge base of <base sha> and HEAD to HEAD. When
# every one is on a light path (any *.md file, docs/ and .claude/, but not the files that is_light names), the change
# cannot touch the range, so the script prints "check-integration.sh: PASS light" and exits 0. A renamed file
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
# SEAWALL_INTEGRATION_CASES names the cases of the machine range that run, as a comma-separated list. The script passes
# it as --cases to seawall-range-test. Unset, every case runs. A value of another form, or a name that is not in the
# table range_parts, is "FAIL setup". In a workflow run of a pull request or of the merge queue (GITHUB_EVENT_NAME, which
# the runner sets), the plan gives each leg of the machine range its distributions and its cases, so there a machine
# range without one of the two lists is "FAIL setup" too. The list of the cases decides three more things:
#   *  Without the case verify-chain, the run writes no record and runs no conform.
#   *  Without the case build, the run builds no program of Seawall. With it, it builds those that the cases use.
#   *  When every case of the list is in a leg of the table range_legs with the word planted, only the planted machines
#      start (range/up.sh --planted).
#
# SEAWALL_INTEGRATION_PROGRAMS names the sets of programs that other jobs of the same workflow run build for the machine
# range, as a comma-separated list: runner, then host and machines when a case uses them (range_programs below). Then
# this script builds none of them. After range/up.sh it waits until the sets are in the folder
# SEAWALL_INTEGRATION_PROGRAMS_DIR, where .github/actions/range-programs downloads them. "xtask range-programs take" then
# checks each program against the list of its job: the commit, the run, the helper and the SHA-256. A set that does not
# come, or a program that is missing or another one, is "FAIL build", and the script never builds it instead. Unset or
# empty, the script builds the programs itself. In a workflow run of a pull request or of the merge queue that is "FAIL
# setup", and so is a list of another form.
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
# Then step 2 runs the machine range. It builds the helper and gives it to range/up.sh (SEAWALL_RANGE_HELPER), so
# that nothing writes helper/SHA256SUMS while the gateway build reads it. Two jobs run in the background, each in a
# process group of its own. The first is range/up.sh --fetch, which downloads the images and starts next to the build of
# the helper. The second is the release builds, with the lowest priority: the range test, the programs of its case build
# (seawall-range-test --build), and seawall-record-trace. They start when the
# helper is there and do not wait for the download. range/up.sh does, and then starts the machines next to the builds.
# With SEAWALL_INTEGRATION_PROGRAMS there is no second job. A failed download is no failure yet: range/up.sh tries
# again. The package lists are left to range/up.sh, so that their time limit counts once.
#
# The builds write to <dir>/build.<token>/ and <dir>/build.<token>.log, and the download to
# <dir>/build.<token>.fetch.log, where the token is that of this run. A log is printed when its job has ended. A failed
# build ends the run before the range test, once range/up.sh has ended. After a failed start or a signal, the trap stops
# the jobs. It removes the folder and the logs at the end.
#
# The script starts the built range test itself and not with cargo run. cargo run gives its CARGO_PKG_ variables to the
# program, and the builds that the program starts then compile ring again, as does the next build of the range test.
#
# After range/up.sh and the builds come one call of seawall-range-test (crates/range-test,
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
# With the part machines and the step conform, an everystate that is missing or not the pinned
# version (docs/dependencies.md) also fails setup, before the range starts. On a failure it prints
# the last 50 lines of each console log of the run, the logs of a variant start
# (<machine>.<variant>.console) among them: from <dir>/logs/ after down.sh, which empties that
# folder and copies in the logs of this run, or from <dir>/run/ when down.sh failed. When the domain step
# began, it also prints the last 50 lines of each log of <dir>/domain/logs/.
#
# The last line is "check-integration.sh: PASS light", "check-integration.sh: PASS range" or
# "check-integration.sh: FAIL <step>" (exit 1). The steps of a FAIL line are setup, aarch64,
# domain (with the case), build, up, range-test, conform, down and interrupted.
set -uo pipefail

# The parts of the range, one on each line: the name, then its cases, in the order of the range test. The cases of a
# part run together or not at all. aarch64 and domain are legs of their own. The rules that pick the parts are in
# crates/xtask/src/range_plan.rs. Tests there and in crates/range-test/src/main.rs compare both sides with this table.
# The cases of each part: begin
range_parts='build build
gateway full-check clean-target host-key helper-checksum helper-fails default-expected fix-closes reverse decline health-fails signed-plans verify-chain
setup setup
feed-service feed-service
helper guard-reverse state-kinds way-in check-service refused-forced hardware-keys-only
restarts firewall-persist firewall-reads firewall-reload-idle firewall-reload-busy firewall-load-tables by-hand way-in-cut way-in-old
aarch64
domain'
# The cases of each part: end

# The legs of the machine range, one on each line: the name, the machines that it starts (every or planted), then its
# cases, in the order of the range test. Each case is in one leg. Only build is in each leg whose cases use a program of
# Seawall, because each of these legs needs the programs. To move a case, move its name. These rules hold for a leg, and
# tests in crates/range-test/src/main.rs check them:
#   *  verify-chain checks the records of every case with a gateway, and conform reads the calls of signed-plans. So all
#      of them are in one leg.
#   *  A case is in the leg of each case that it needs, and fix-closes in that of reverse.
#   *  A leg with the word planted has only cases that use no other machine.
# Keep the times of the legs about equal, because the slowest one sets the time of the run.
# The cases of each leg: begin
range_legs='gateway every build full-check clean-target host-key helper-checksum helper-fails default-expected fix-closes reverse decline health-fails signed-plans verify-chain
services every build guard-reverse way-in check-service refused-forced hardware-keys-only setup feed-service
restarts planted firewall-persist firewall-reload-idle state-kinds by-hand way-in-cut way-in-old
reload planted firewall-reads firewall-reload-busy firewall-load-tables'
# The cases of each leg: end

# The sets of programs that the job programs builds, one on each line: the name, then the cases that use one of its
# programs. A set without cases is for every leg. crates/xtask/src/programs.rs has the programs of each set. A leg whose
# only case is build takes every set. A test in crates/range-test/src/main.rs compares this table with the program.
range_programs='runner
host full-check clean-target host-key helper-checksum helper-fails default-expected fix-closes reverse decline health-fails
machines setup feed-service'

# For jq: the three tables, and the legs that parts need, each as its entry in the matrix. The cases of a leg are a
# comma-separated list, which is empty for a leg that takes no list.
# shellcheck disable=SC2016 # The variables are those of jq.
range_jq='
  ($table | split("\n") | map(split(" ") | {part: .[0], cases: .[1:]})) as $all
  | ($rows | split("\n") | map(split(" ") | {name: .[0], cases: .[2:]})) as $leg_rows
  | [{pair: "newest", distributions: "debian-13,ubuntu-24.04", suffix: ""},
     {pair: "older", distributions: "debian-12,ubuntu-22.04", suffix: "-older"}] as $pairs
  | ($sets | split("\n") | map(split(" ") | {set: .[0], cases: .[1:]})) as $set_rows
  | def names: $all | map(.part);
    def cases_of($parts): [$all[] | select(.part | IN($parts[])) | .cases[]];
    # The rows that parts need, with the cases that run. A row that has only the case build left runs nothing of its
    # own, so it is left out. When build is the only case, the first row that has it runs it.
    def rows_of($parts): cases_of($parts) as $picked
      | ($leg_rows | map(.cases |= map(select(IN($picked[])))) | map(select(.cases != []))) as $some
      | ($some | map(select(.cases != ["build"]))) as $own
      | if any($own[]; .cases | any(. == "build")) then $own
        else ($some | map(select(.cases == ["build"])) | .[:1]) + $own end;
    # The last 4 of the minutes are for the record of the leg.
    def other_legs($parts): $parts | map(select(IN("aarch64", "domain"))
      | {leg: ., part: ., distributions: "", cases: "", suffix: "-\(.)", minutes: 64});
    # The sets of programs that a leg with these cases takes.
    def sets_of($cases): [$set_rows[] | select(.cases == [] or $cases == ["build"] or any(.cases[]; IN($cases[]))) | .set];
    # The sets that the legs need, each once.
    def sets_for($legs): [$legs[] | .programs // empty | split(",")[]] as $used | [$set_rows[].set | select(IN($used[]))];
    # The first row writes the records, and their artifacts have the names without the leg.
    def divided_legs($parts): [$pairs[] as $pair | rows_of($parts)[]
        | {leg: "\($pair.pair)-\(.name)", part: "machines", distributions: $pair.distributions, cases: (.cases | join(",")),
           programs: (sets_of(.cases) | join(",")),
           suffix: (if .cases | any(. == "verify-chain") then $pair.suffix else "-\($pair.pair)-\(.name)" end), minutes: 64}]
      + other_legs($parts);
    # The undivided legs run every case one after the other, so they get more minutes.
    def undivided_legs: [$pairs[] | {leg: .pair, part: "machines", distributions, cases: "", suffix, minutes: 94}]
      + other_legs(names);
    # Whether the legs run every case of the parts on each distribution, and each one once. build can be in several.
    def whole($legs; $parts): (cases_of($parts) | unique) as $want
      | all($pairs[]; .distributions as $on
        | [$legs[] | select(.distributions == $on) | .cases | if . == "" then cases_of(names)[] else split(",")[] end]
        | unique == $want and (map(select(. != "build")) | length) == ($want - ["build"] | length));
  '

# ---------------------------------------------------------------------------------------
# --result: the required check, from the results of the jobs before it.

if [ "${1:-}" = --result ]; then
  verdict=$(jq -r --arg event "${EVENT_NAME:-}" --arg table "$range_parts" --arg rows "$range_legs" --arg sets "$range_programs" "$range_jq"'
    def text($value): $value // "" | tostring;
    # list($value): the JSON list in an output, or null.
    def list($value): text($value) | try (fromjson | if type == "array" then . else null end) catch null;
    text(.plan.result) as $plan | text(.range.result) as $range | text(.passed.result) as $passed
    | text(.programs.result) as $made
    | .plan.outputs as $out
    | text($out.run) as $run | text($out.reason) as $reason | text($out.tree) as $tree
    | text($out.parts) as $picked | text($out.whole) as $whole
    | ($event | IN("pull_request", "merge_group")) as $divided
    | list($out.legs) as $legs | list($out.left) as $left
    | (if $picked == "every" then names else $picked | split(",") end) as $parts
    # Every part and every case of the table is in one of the two lists, once.
    | ($left != null
        and ($parts + ($left | map(.part)) | sort) == (names | sort)
        and (text($out.cases) | split(",") | sort) == (cases_of($parts) | sort)
        and all($left[]; . as $one | (.reason | type) == "string" and (.reason | test("[^ ]"))
          and .cases == cases_of([$one.part]))) as $complete
    | (text($out.domain) == (if $parts | any(. == "domain") then "yes" else "no" end)) as $domain_fits
    | (if $event == "" then null elif $divided then divided_legs($parts) else undivided_legs end) as $want
    | ($want != null and $legs != null and ($legs | sort) == ($want | sort) and whole($legs; $parts)) as $legs_fit
    | sets_for($want // []) as $sets_needed
    | (if $run == "yes" and $sets_needed != [] then "yes" else "no" end) as $builds
    | (if $plan != "success" then "the job plan did not pass"
       elif $made != (if $builds == "yes" then "success" else "skipped" end) then "the job programs did not end as it must"
       elif $passed != "success" then "the job passed did not pass"
       elif text($out.builds) != $builds then "the plan is wrong about the job programs"
       elif $run == "yes" then
         if $range != "success" then "a leg did not pass"
         elif $complete | not then "a part or a case is in neither list, in both, or without a reason"
         elif $domain_fits | not then "the plan does not say whether the leg domain runs"
         elif $legs_fit | not then "the legs are not those of the plan, or they do not run every case once: \($want | tojson)"
         elif $builds == "yes" and list($out.programs) != $sets_needed then "the job programs did not build what the legs need"
         elif $event != "pull_request" and $picked != "every" then "only a pull request leaves a part out"
         elif $whole != (if $picked == "every" then "yes" else "no" end) then "the plan is wrong about a whole run"
         else null end
       elif $run != "no" or $range != "skipped" then "the legs were skipped without a reason"
       elif $whole != "no" then "the plan is wrong about a whole run"
       elif $event == "merge_group" then
         if $reason | test("^whole run [0-9]+ on [0-9a-f]{40}$") and endswith(" on " + $tree) then null
         else "this is no reason to skip in the merge queue" end
       elif $event != "pull_request" then "only a pull request and the merge queue skip the legs"
       elif $reason == "light" then null
       elif $reason == "nothing" and $picked == "" and $complete then null
       elif ($reason | test("^carried [0-9a-f]{40}$")) and $complete then null
       else "this is no reason to skip" end) as $why
    | (if $why == null then "PASS" else "FAIL \($why)," end)
      + " plan: \($plan), run: \($run | tojson), reason: \($reason | tojson), programs: \($made), range: \($range), passed: \($passed)"
      + ", event: \($event | tojson), parts: \($picked | tojson), left out: \($left | tojson)"
      + ", legs: \($legs | tojson)"' \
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

# whole_pass <integration.yml|ci.yml>: prints "whole run <run id> on <tree>" when the newest pull request run of the
# workflow on the head of the pull request ran everything and passed, on exactly the tree of HEAD, less than 24 hours
# ago. Anything else fails, with the reason on standard error, and the caller then runs everything.
whole_pass() {
  local ref=${QUEUE_REF:-} name tree number head runs id jobs
  # no_pass <reason>
  no_pass() {
    echo "check-integration.sh: no whole pass: $1" >&2
    return 1
  }
  case "$1" in
    integration.yml) name="every case passed on" ;;
    ci.yml) name="every step passed on" ;;
    *) no_pass "no rule for the workflow $1" || return 1 ;;
  esac
  # An entry of the queue knows its pull request only by the name of its branch.
  [[ ${ref#refs/heads/} =~ ^gh-readonly-queue/main/pr-([1-9][0-9]*)-[0-9a-f]{40}$ ]] ||
    no_pass "not a branch of the merge queue: '$ref'" || return 1
  number=${BASH_REMATCH[1]}
  tree=$(git rev-parse 'HEAD^{tree}') || no_pass "the tree of HEAD cannot be read" || return 1
  head=$(gh api "repos/${GH_REPO:-}/git/ref/pull/$number/head" | jq -er '.object.sha | select(test("^[0-9a-f]{40}$"))') ||
    no_pass "the head of pull request $number cannot be read" || return 1
  runs=$(gh api "repos/$GH_REPO/actions/workflows/$1/runs?head_sha=$head&event=pull_request&per_page=100") ||
    no_pass "the runs on $head cannot be read" || return 1
  # The newest run, also when it has not ended. created_at is the time of the first attempt, so no job is older than it.
  # The run of ci.yml has macOS jobs, for which no merge waits, so there the jobs below decide and not the run.
  id=$(jq -er --arg workflow "$1" --arg sha "$head" '
    if .total_count != (.workflow_runs | length) then error("not every run") else . end
    | [.workflow_runs[] | select(.path == ".github/workflows/" + $workflow and .head_sha == $sha
      and .event == "pull_request")]
    | (map(.run_started_at) | max) as $newest | map(select(.run_started_at == $newest))
    | if length != 1 then error("not one newest run") else .[0] end
    | (now - (.created_at | fromdateiso8601)) as $age
    | if $age < 0 or $age >= 86400 then error("too old") else . end
    | if $workflow == "ci.yml" or (.status == "completed" and .conclusion == "success") then .id
      else error("not passed") end' <<<"$runs") ||
    no_pass "the newest run of $1 on $head is no pass of the last 24 hours" || return 1
  jobs=$(gh api "repos/$GH_REPO/actions/runs/$id/jobs?filter=latest&per_page=100") ||
    no_pass "the jobs of run $id cannot be read" || return 1
  jq -e --arg workflow "$1" --arg name "$name" --arg tree "$tree" '
    .total_count == (.jobs | length)
    and ([.jobs[] | select(.conclusion == "success") | .name | select(startswith($name))] == ["\($name) \($tree)"])
    and ($workflow != "ci.yml" or ([.jobs[] | select(.name == "check") | .conclusion] == ["success"]))' \
    <<<"$jobs" >/dev/null || no_pass "run $id did not run everything on the tree $tree" || return 1
  echo "whole run $id on $tree"
}

if [ "${1:-}" = --whole-pass ]; then
  whole_pass "${2:-}"
  exit
fi

planning=0
base=${1:-}
if [ "$base" = --plan ]; then
  planning=1
  base=${BASE_SHA:-}
  # Only the lines of the plan go to the real standard output.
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

# is_prose <path>: a file that is no code.
is_prose() {
  case "$1" in
    *.md | docs/* | .claude/*) return 0 ;;
  esac
  return 1
}

# is_light <path>: whether no part of the range reads the file. A test in crates/xtask/src/range_plan.rs compares the
# files between the two marker lines with the rules there.
is_light() {
  case "$1" in
    # Not light, because the range reads them: begin
    docs/install.md | docs/designs/check_library.md) return 1 ;;
    # Not light, because the range reads them: end
  esac
  is_prose "$1"
}

# changes_the_rules <path>: whether the file can change which parts are picked. The program that picks them is built
# from the change itself, so for such a change this script picks every part and does not ask it.
changes_the_rules() {
  case "$1" in
    .github/workflows/integration.yml | scripts/check-integration.sh | scripts/lib/* | crates/xtask/*) return 0 ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | .cargo/*) return 0 ;;
  esac
  return 1
}

# spares_domain <path>: whether the domain range cannot read the file, so that a change of it needs no domain
# leg. The image of range/domain/images/builder compiles most of the workspace, so a path that nobody thought of
# runs the leg. A test in crates/xtask/src/inputs.rs reads the crates between the two marker lines and fails when
# the image compiles one of them. scripts/tests/test_check_integration.sh checks that each file that the domain suite
# opens when it runs starts the leg, such as scripts/verify_chain.py.
spares_domain() {
  ! is_prose "$1" || return 0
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
# The first changed file that can change the rules, or another reason to pick every part.
every_reason=""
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
    if [ -z "$every_reason" ] && changes_the_rules "$f"; then
      every_reason="$f changed"
    fi
  done <<<"$files"
else
  echo "check-integration.sh: heavy: no changed files from base '$base'"
  every_reason="the changed files are not known"
fi

# The patterns of scripts/rebase-clean.sh, copied as in scripts/merge.sh. scripts/tests/test_merge_carry.sh checks
# that the copies are the same.
PAIR_RE='^ *([0-9]+|-): +[0-9a-f-]+ [<>] '
CHANGED_RE='^ {4}[-+]([-+]| ## )'

# carried_head <parts> <leg>...: whether the pass of the head before the push counts for this head, which needs these
# parts. It follows one push only: a run that was light or carried itself has no leg that passed. The job passed of the
# old run names the parts that ran there.
carried_head() {
  local parts=$1
  shift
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
  jq -e --arg parts "$parts" '[.jobs[] | select(.conclusion == "success") | .name
      | capture("^(?:(?<every>every case)|parts (?<parts>[a-z0-9,-]+)) passed on [0-9a-f]{40}$")]
    | length == 1 and (.[0] | .every != null or ($parts | split(",")) - (.parts | split(",")) == [])' \
    <<<"$jobs" >/dev/null || no_carry "run $id did not run each of the parts $parts" || return 1
  echo "check-integration.sh: carried from run $id on $before"
}

# has_queue: whether main has GitHub's merge queue, which runs every case. The rules of a branch are public. A pull
# request on another branch never gets to the queue.
has_queue() {
  local rules
  [ "${BASE_REF:-}" = main ] && rules=$(gh api "repos/${GH_REPO:-}/rules/branches/main?per_page=100") &&
    jq -e 'type == "array" and any(.[]; .type == "merge_queue")' <<<"$rules" >/dev/null
}

# range_plan: the output of xtask range-plan for the changed files. It fails when a command fails or when the plan has
# no last line. The program is code of the pull request, so it does not get the token.
range_plan() (
  unset GH_TOKEN
  # shellcheck source=/dev/null
  . "$root/scripts/lib/crates.sh" || exit 1
  work=$(mktemp -d "${TMPDIR:-/tmp}/range-plan.XXXXXX") || exit 1
  trap 'rm -rf "$work"' EXIT
  crate_graph >"$work/crates" && printf '%s\n' "$files" >"$work/files" &&
    out=$(cargo run --locked -q -p xtask -- range-plan "$work/crates" "$work/files") &&
    [ "${out##*$'\n'}" = "range plan complete" ] && printf '%s\n' "$out"
)

# left_parts <plan>: the parts that the plan leaves out, as the JSON of the output left, without the leg domain. It
# fails when the plan does not have each part once, or has another line.
left_parts() {
  # shellcheck disable=SC2016 # The variables are those of jq.
  jq -nc --arg table "$range_parts" --arg rows "$range_legs" --arg sets "$range_programs" --arg plan "$1" "$range_jq"'
    ($plan | rtrimstr("range plan complete") | split("\n") | map(select(. != "")
      | if test("^(run|leave) [a-z0-9-]+: .") then capture("^(?<verdict>run|leave) (?<part>[a-z0-9-]+): (?<reason>.+)$")
        else error("another line") end)) as $lines
    | if ($lines | map(.part) | sort) != (names - ["domain"] | sort) then error("not every part once") else . end
    | [$lines[] | select(.verdict == "leave") | {part, cases: cases_of([.part]), reason}]'
}

if [ "$planning" = 1 ]; then
  tree=$(git rev-parse 'HEAD^{tree}') || exit 1
  run=yes
  reason=heavy
  # The parts that are left out. Every other part of the table runs.
  left='[]'
  divided=true
  carries=0
  case "${EVENT_NAME:-}" in
    pull_request)
      if [ "$light" = 1 ]; then
        run=no
        reason=light
      elif ! has_queue; then
        echo "check-integration.sh: every leg runs, because main has no merge queue or GitHub did not say"
      else
        carries=1
        if [ -z "$every_reason" ]; then
          if ! plan=$(range_plan); then
            every_reason="xtask range-plan gave no whole plan"
          elif [[ $plan == "everything: "* ]]; then
            plan=${plan%%$'\n'*}
            every_reason=${plan#everything: }
          elif ! left=$(left_parts "$plan"); then
            left='[]'
            every_reason="the plan of xtask range-plan cannot be read"
          else
            printf '%s\n' "$plan"
          fi
        fi
        [ -z "$every_reason" ] || echo "check-integration.sh: every part runs, but domain has its own rule: $every_reason"
        if [ "$needs_domain" = 0 ]; then
          left=$(jq -c '. + [{part: "domain", cases: [], reason: "no changed file is one that it reads"}]' <<<"$left") || exit 1
        fi
      fi
      ;;
    merge_group)
      if pass=$(whole_pass integration.yml); then
        run=no
        reason=$pass
      fi
      ;;
    *)
      divided=false
      reason="every leg, for the event ${EVENT_NAME:-}"
      ;;
  esac
  # A run without a part prints every leg, because the matrix must have an entry also when the job is skipped.
  # shellcheck disable=SC2016 # The variables are those of jq.
  chosen=$(jq -nc --arg table "$range_parts" --arg rows "$range_legs" --arg sets "$range_programs" --argjson left "$left" --argjson divided "$divided" \
    "$range_jq"'
    (names - ($left | map(.part))) as $parts
    | (if $parts == [] then names else $parts end) as $shown
    | (if $divided then divided_legs($shown) else undivided_legs end) as $legs
    | if whole($legs; $shown) then {
        parts: (if $left == [] then "every" else $parts | join(",") end),
        cases: (cases_of($parts) | join(",")),
        domain: (if $parts | any(. == "domain") then "yes" else "no" end),
        names: ($legs | map(.leg)),
        programs: sets_for($legs),
        every_set: ($set_rows | map(.set)),
        legs: $legs
      } else error("the legs do not run every case once on each distribution") end') || exit 1
  parts=$(jq -r .parts <<<"$chosen") && cases=$(jq -r .cases <<<"$chosen") && domain=$(jq -r .domain <<<"$chosen") &&
    legs=$(jq -c .legs <<<"$chosen") && programs=$(jq -c .programs <<<"$chosen") || exit 1
  if [ "$carries" = 1 ]; then
    names=()
    while IFS= read -r leg; do names+=("$leg"); done < <(jq -r '.names[]' <<<"$chosen")
    all_parts=$parts
    [ "$parts" != every ] || all_parts=$(cut -d ' ' -f 1 <<<"$range_parts" | paste -sd , -)
    if [ -z "$parts" ]; then
      run=no
      reason=nothing
    elif carried_head "$all_parts" "${names[@]}"; then
      run=no
      reason="carried $BEFORE_SHA"
    fi
  fi
  whole=no
  [ "$run" != yes ] || [ "$parts" != every ] || whole=yes
  builds=no
  [ "$run" != yes ] || [ "$programs" = '[]' ] || builds=yes
  [ "$programs" != '[]' ] || programs=$(jq -c .every_set <<<"$chosen") || exit 1
  printf '%s=%s\n' run "$run" reason "$reason" domain "$domain" parts "$parts" cases "$cases" left "$left" \
    tree "$tree" whole "$whole" legs "$legs" builds "$builds" programs "$programs" >&3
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

# A leg that lost a list on its way from the plan would run every case, or every distribution, beside the other legs.
case "$machines_part:${GITHUB_EVENT_NAME:-}" in
  1:pull_request | 1:merge_group)
    if [ -z "${SEAWALL_INTEGRATION_DISTRIBUTIONS+set}" ] || [ -z "${SEAWALL_INTEGRATION_CASES+set}" ]; then
      echo "check-integration.sh: a leg of the machine range got no SEAWALL_INTEGRATION_DISTRIBUTIONS or no SEAWALL_INTEGRATION_CASES, and the event is $GITHUB_EVENT_NAME" >&2
      echo "check-integration.sh: FAIL setup"
      exit 1
    fi
    ;;
esac

# The sets of programs that come from the job programs. Empty: this script builds them.
program_sets=${SEAWALL_INTEGRATION_PROGRAMS:-}
programs_dir=${SEAWALL_INTEGRATION_PROGRAMS_DIR:-}
if [ "$machines_part" = 1 ]; then
  problem=""
  case "$program_sets:${GITHUB_EVENT_NAME:-}" in
    :pull_request | :merge_group) problem="a leg of the machine range got no SEAWALL_INTEGRATION_PROGRAMS, and the event is $GITHUB_EVENT_NAME" ;;
    :*) ;;
    *)
      if ! [[ $program_sets =~ ^runner(,host)?(,machines)?$ ]]; then
        problem="SEAWALL_INTEGRATION_PROGRAMS is not a list of sets of programs: $program_sets"
      elif [ -z "$programs_dir" ]; then
        problem="SEAWALL_INTEGRATION_PROGRAMS_DIR is not set"
      fi
      ;;
  esac
  if [ -n "$problem" ]; then
    echo "check-integration.sh: $problem" >&2
    echo "check-integration.sh: FAIL setup"
    exit 1
  fi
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

# The cases of the run: the arguments that name them for seawall-range-test and, for range/up.sh, the machines that they
# need. programs is 1 when the run has the case build, and records when it writes the records that the step conform
# reads, which the case verify-chain exports.
cases=()
planted=()
programs=1
records=1
if [ -n "${SEAWALL_INTEGRATION_CASES+set}" ]; then
  known=" $(cut -d ' ' -f 2- -s <<<"$range_parts" | tr '\n' ' ') "
  planted_cases=" $(sed -n 's/^[^ ]* planted //p' <<<"$range_legs" | tr '\n' ' ') "
  bad=0
  planted=(--planted)
  [[ $SEAWALL_INTEGRATION_CASES =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]] || bad=1
  for name in ${SEAWALL_INTEGRATION_CASES//,/ }; do
    [[ $known == *" $name "* ]] || bad=1
    [[ $planted_cases == *" $name "* ]] || planted=()
  done
  if [ "$bad" = 1 ]; then
    echo "check-integration.sh: SEAWALL_INTEGRATION_CASES is not a list of cases of the machine range: $SEAWALL_INTEGRATION_CASES" >&2
    echo "check-integration.sh: FAIL setup"
    exit 1
  fi
  cases=(--cases "$SEAWALL_INTEGRATION_CASES")
  [[ ,$SEAWALL_INTEGRATION_CASES, == *,build,* ]] || programs=0
  [[ ,$SEAWALL_INTEGRATION_CASES, == *,verify-chain,* ]] || records=0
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

if [ "$machines_part" = 1 ] && [ "$records" = 1 ]; then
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

# One build folder for every cargo below. This variable wins over CARGO_BUILD_TARGET_DIR and over build.target-dir of a
# cargo configuration, so the range test that the script starts is the one that it built.
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target}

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

# The two jobs in the background: the download of the images, and the builds. The number of the process group of the
# last one is $!, and fetch_job is that of the download until it has ended. job_state is none before the first job,
# running, and ended after both.
build_dir=$dir/build.$owner
build_log=$build_dir.log
fetch_log=$build_dir.fetch.log
fetch_job=""
job_state=none
# The range test that builds makes. The script starts it without cargo, as the head of this file says.
range_test=$CARGO_TARGET_DIR/release/seawall-range-test
# The seconds that a leg with ready machines waits for its programs. The download gives up earlier, after about 30
# minutes, so this limit is for a download that hangs, or for many that fail slowly. It ends before the time limit of
# the leg does.
programs_wait=2400
record_trace=(cargo run --locked --release -p record-trace --)
if [ -n "$program_sets" ]; then
  range_test=$build_dir/bin/seawall-range-test
  record_trace=("$build_dir/bin/seawall-record-trace")
fi

# in_background <log> <command> [<argument>...]: starts a job.
in_background() {
  local log=$1
  shift
  job_state=running
  # Under set -m, the job gets a process group of its own, so that the trap can end it with its children.
  set -m
  "$@" >"$log" 2>&1 </dev/null &
  set +m
}

# fetch_ended and builds_ended: each waits for its job, prints the output and returns the exit code. A signal ends the
# wait, and its trap then ends the script.
fetch_ended() {
  local rc=0
  wait "$fetch_job" || rc=$?
  fetch_job=""
  print_log "$fetch_log"
  return "$rc"
}
builds_ended() {
  local rc=0
  wait "$!" || rc=$?
  job_state=ended
  print_log "$build_log"
  return "$rc"
}

# builds: the release builds of the machine range, for the cases of this run.
# shellcheck disable=SC2329 # in_background calls it
builds() {
  nice -n 19 cargo build --locked --release -p range-test || return 1
  [ "$programs" = 0 ] || nice -n 19 "$range_test" --build "$build_dir" ${cases[@]+"${cases[@]}"} || return 1
  [ "$records" = 0 ] || nice -n 19 cargo build --locked --release -p record-trace
}

# take_programs: waits for the sets of programs of this leg and puts them in the folder of the builds. The download
# ends with a file: arrived when each set is there, and ended in any case. A set that is refused or that never came
# fails the run. Nothing here builds a program instead.
take_programs() {
  local waited=0
  while [ ! -e "$programs_dir/arrived" ]; do
    # The download writes arrived first, so a last look decides.
    if { [ -e "$programs_dir/ended" ] && [ ! -e "$programs_dir/arrived" ]; } || [ "$waited" -ge "$programs_wait" ]; then
      echo "check-integration.sh: the programs $program_sets of this run did not come to $programs_dir. See the job programs of the run" >&2
      return 1
    fi
    [ "$waited" != 0 ] || echo "check-integration.sh: the machines are ready and wait for the programs $program_sets"
    sleep 1
    waited=$((waited + 1))
  done
  # shellcheck disable=SC2086 # Each set is a word.
  cargo run --locked -p xtask -- range-programs take "$programs_dir" "$build_dir" "$(git rev-parse HEAD)" \
    "${GITHUB_RUN_ID:-}" ${program_sets//,/ }
}

# signal_jobs <signal>: sends it to the process group of each job, and fails when there is none. Signal 0 only asks.
# shellcheck disable=SC2329 # the EXIT trap calls it
signal_jobs() {
  local last job rc=1
  # bash 3.2 takes an unset $! for an error, also with a default. A signal can come before the start of the job.
  set +u
  last=$!
  set -u
  for job in "$fetch_job" "$last"; do
    [ -z "$job" ] || ! kill "-$1" -- "-$job" 2>/dev/null || rc=0
  done
  return "$rc"
}

# jobs_gone: waits at most 5 seconds for the end of the process groups.
# shellcheck disable=SC2329 # the EXIT trap calls it
jobs_gone() {
  local tries=50
  while signal_jobs 0; do
    [ "$tries" -gt 0 ] || return 1
    tries=$((tries - 1))
    sleep 0.1
  done
}

# print_log <log>
print_log() {
  [ ! -f "$1" ] || { echo "==> the output of a job in the background, ${1##*/}"; cat "$1"; }
}

# shellcheck disable=SC2329 # the EXIT trap calls it
finish() {
  local down_ok=1 f logs
  trap - EXIT HUP INT TERM
  # Before the scripts below, so that the jobs do not slow them.
  [ "$job_state" != running ] || signal_jobs TERM
  # The range test stops its own range. This is for one that a kill of the range test left. A range of
  # someone else has another token or none.
  if grep -qxF "SEAWALL_DOMAIN_OWNER=$owner" "$dir/domain/run/compose.env" 2>/dev/null; then
    "$root/range/domain/down.sh" "$dir/domain" || failed=${failed:-domain}
  fi
  # A failed or interrupted up.sh runs down.sh itself, but a second signal can end that cleanup.
  if grep -qxF "$owner" "$dir/run/owner" 2>/dev/null; then
    "$root/range/down.sh" || { down_ok=0; failed=${failed:-down}; }
  fi
  if [ "$job_state" = running ]; then
    jobs_gone || { signal_jobs KILL; jobs_gone; } ||
      echo "check-integration.sh: a job in the background still runs after KILL" >&2
    [ -z "$fetch_job" ] || print_log "$fetch_log"
    print_log "$build_log"
  fi
  rm -rf "$build_dir" "$build_log" "$fetch_log"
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

mkdir -p "$dir" || { failed=setup; exit 1; }
# At the normal priority, as the download of range/up.sh itself has.
in_background "$fetch_log" "$root/range/up.sh" --fetch ${only[@]+"${only[@]}"} ${planted[@]+"${planted[@]}"}
fetch_job=$!
# In the foreground, because it writes helper/SHA256SUMS, which the gateway build reads.
cargo run --locked -p xtask -- helper-build || { failed=build; exit 1; }
export SEAWALL_RANGE_HELPER=$root/target/helper/seawall-helper-x86_64

free "$dir/run" range/down.sh || { failed=setup; exit 1; }
# The logs of an earlier run would pass for the logs of this one when up.sh fails before it
# starts a machine. The same holds for the record of the fix cases and the calls of the case
# signed-plans of an earlier run.
rm -rf "$dir/logs" "$dir/fixes-record" "$dir/signed-plans-record"
[ -n "$program_sets" ] || in_background "$build_log" builds
# After the start of the builds, so that a slow download does not hold them.
fetch_ended || echo "check-integration.sh: the download failed, range/up.sh tries again" >&2
[ -z "$program_sets" ] || job_state=ended
up_called=1
# The + form: bash before 4.4 takes an empty array for an unset variable.
"$root/range/up.sh" ${only[@]+"${only[@]}"} ${planted[@]+"${planted[@]}"} || { failed=up; exit 1; }
if [ -n "$program_sets" ]; then
  take_programs || { failed=build; exit 1; }
else
  builds_ended || { failed=build; exit 1; }
fi

# The range cases, in the order of crates/range-test/README.md. The export folder must not exist.
range_args=(--run "$dir/run")
[ "${#cases[@]}" = 0 ] || range_args+=("${cases[@]}")
[ "$records" = 0 ] || range_args+=(--export "$dir/fixes-record" --out "$dir/signed-plans-record")
[ "$programs" = 0 ] || range_args+=(--built "$build_dir")
[ "${#only[@]}" = 0 ] || range_args+=("${only[@]}")
"$range_test" "${range_args[@]}" || { failed=range-test; exit 1; }
# Without the cases that write them, there is no record to check.
[ "$records" = 1 ] || exit 0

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
conform_hidden_signedplans=0
conform() {
  local traces=$dir/traces trace plans=0 signed
  rm -rf "$traces"
  "${record_trace[@]}" "$dir/fixes-record" "$traces" || return 1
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
  "${record_trace[@]}" --signed-plans \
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
