#!/usr/bin/env bash
# Checks its tools, then runs the local checks in order and stops at the first failure.
# The last line is "check.sh: PASS <sha>" or "check.sh: FAIL <step>".
# On PASS, <sha> gets "-dirty" when the tree had uncommitted changes when the run started.
# scripts/merge.sh accepts only a clean PASS line for the PR head.
# A missing tool, or one of the wrong version, gives "check.sh: FAIL tools" before the first step.
# A step that is left out prints SKIP with the reason and does not change the result line.
#
# Three sizes of a run:
#   selected    only the steps and the Rust test programs that the changed files can affect. The default on a machine.
#               With CI set, only SEAWALL_CHECK_SELECT=true asks for it. ci.yml does so for a pull request, but only
#               when the workflow integration does not run every part of the range for the change.
#   everything  every step and every test: SEAWALL_CHECK_SELECT=false, the merge queue, and any doubt. The merge queue
#               does not start the script when the pull request passed with everything on the same tree (ci.yml).
#   full        everything, and the full size of a Rust test that reads the variable SEAWALL_CHECK_ALL, such as the
#               stress test of crates/range-test: SEAWALL_CHECK_ALL=true, the daily run and a release.
# "xtask check-plan" selects (crates/xtask/README.md). Without a merge base, without a whole plan, or when the plan says
# so, a selected run runs everything. The workspace is always built whole, because "-p" gives outside crates other
# features. The steps tools, helper-sums-untracked, gitleaks, docs and fmt always run, before every long step.
#
# SEAWALL_CHECK_COMPILE_ONLY=true runs those steps, builds what helper-build, clippy, test, test-faults and test-ranges
# build, and starts no test. Its step shell-tests only builds record-trace, a program that two shell tests run. The last
# line is then "check.sh: COMPILED <sha>", which is no pass. ci.yml sets it on main, to fill the compile cache.
#
# A run of everything that passes prints "check.sh: every step ran" before the last line. A selected run, a reused pass,
# a run that only compiles and a part never do.
#
# SEAWALL_CHECK_PART=<part> runs one part of the steps, for the parallel jobs of ci.yml. scripts/lib/parts.sh has the
# parts. The steps keep their order. The last line of a part that passed is "check.sh: PART <part> PASS <sha>", which is
# no pass, and a part neither reuses nor stores a pass. With SEAWALL_CHECK_RECORD=<folder>, a part that passed writes
# what it ran there, and scripts/check-parts.sh judges the records of all parts together. The folder gets two files:
#   steps  the line "check.sh part <part>", the lines "commit <sha>" and "size everything" or "size selected", one line
#          "ran <step>" or "left-out <step>" for each step, and the last line "complete"
#   tests  the ledger of the Rust tests (crates/xtask/README.md, "test-run"), when the step test ran
#
# A reused pass: a commit that passed on this machine is not checked in full again. The script then runs only the
# steps that keep a secret or a private detail on the machine: helper-sums-untracked, gitleaks and docs. A result of
# another step sends nothing off the machine. It can be up to 24 hours old, and some of it can change without a
# commit, such as the advisories that deny reads. The last line is the same. The pass is a file in the common git
# folder. Its key holds HEAD, the merge base with origin/main, the size that was asked for, the system and the version
# of each tool. So the pass of a selected run never counts for a run of everything, also when it ran everything after a
# doubt. The pass does not count for a tree with a change or an untracked file, for another key, after 24 hours, when
# the file has another form, or when a part of the key is unknown. A failed run removes the passes of all three sizes.
# SEAWALL_CHECK_FRESH=true reuses no pass. With CI set, the script neither reuses a pass nor stores one.
#
# A shell test with the line "# check.sh runs this test when one of these changes: <paths>" is left out when none of
# them differs from the merge base with origin/main. A run of everything runs it.
set -uo pipefail

root="$(git rev-parse --show-toplevel)" || exit 1
cd "$root" || exit 1

sha="$(git rev-parse HEAD 2>/dev/null)" || sha="no-commit"
# tree_is_clean: no change and no untracked file, whatever status.showUntrackedFiles says. A git error is no clean tree.
tree_is_clean() {
  local changes
  changes="$(git status --porcelain --untracked-files=normal)" && [ -z "$changes" ]
}
result_sha="${sha}-dirty"
if tree_is_clean; then
  result_sha="$sha"
fi

# The programs that this script starts do not see these two, because some shell tests run this script again.
part="${SEAWALL_CHECK_PART:-}"
record="${SEAWALL_CHECK_RECORD:-}"
unset SEAWALL_CHECK_PART SEAWALL_CHECK_RECORD

# Read once, because a fetch in another worktree can move origin/main during the run.
merge_base="$(git merge-base origin/main HEAD 2>/dev/null)" || merge_base=""

# changed_since_main: every file that differs from the merge base with origin/main, in a commit, in the working tree
# or as a file that Git does not track. A renamed file counts with both names.
changed_since_main() {
  [ -n "$merge_base" ] || return 1
  git -c core.quotePath=false diff --no-renames --name-only "$merge_base" &&
    git -c core.quotePath=false ls-files --others --exclude-standard
}

# The size that was asked for.
size=everything
if [ "${SEAWALL_CHECK_ALL:-}" = true ]; then
  size=full
elif [ "${SEAWALL_CHECK_SELECT:-}" = true ] || { [ -z "${CI+set}" ] && [ -z "${SEAWALL_CHECK_SELECT:-}" ]; }; then
  size=selected
fi
export SEAWALL_CHECK_ALL="${SEAWALL_CHECK_ALL:-}"
compile_only="${SEAWALL_CHECK_COMPILE_ONLY:-}"

# run_all <reason>: this run leaves nothing out.
everything=""
run_all() {
  everything=true
  echo "check.sh: runs everything: $1"
}
changed_files=""
if [ "$compile_only" = true ]; then
  everything=true
elif [ "$size" != selected ]; then
  run_all "the size is $size"
elif ! changed_files="$(changed_since_main)"; then
  run_all "the files that differ from origin/main are not known"
fi

# The stored pass of this run: its folder, its key and its file, and the files of all three sizes. They are empty
# when the run has no key.
pass_store=""
pass_key=""
pass_file=""
pass_files=()

# drop_passes <file>...: removes stored passes. A store that is no folder holds no pass.
drop_passes() {
  [ -n "$pass_file" ] && [ -d "$pass_store" ] || return 0
  rm -f "$@"
}

fail() {
  [ -z "$pass_file" ] || drop_passes "${pass_files[@]}" ||
    echo "check.sh: cannot remove the stored pass of this commit, remove the folder seawall-check of the common git folder" >&2
  echo "check.sh: FAIL $1"
  exit 1
}

# The lines of the steps for the record of a part. Every part has the steps tools and plan, so they are not in it.
step_lines=""
note_step() {
  case "$2" in
    tools | plan) ;;
    *) step_lines+="$1 $2"$'\n' ;;
  esac
}

step() {
  note_step ran "$1"
  echo "==> $1"
}

# skip <step> <reason>: this run leaves the step out.
skip() {
  echo "SKIP $1: $2"
}

part_steps=""
if [ -n "$part" ]; then
  # shellcheck source=scripts/lib/parts.sh
  . "$root/scripts/lib/parts.sh" || fail parts
  part_steps="$(steps_of "$part")" || fail "parts (there is no part $part)"
  [ "$compile_only" != true ] || fail "parts (a run that only compiles has no parts)"
fi

# has_step <step>...: whether this run, or its part, has one of the steps.
has_step() {
  local one
  [ -n "$part" ] || return 0
  for one in "$@"; do
    [[ " $part_steps " != *" $one "* ]] || return 0
  done
  return 1
}

# The output of xtask check-plan, empty when there is none.
plan=""

# wants <step>: whether this run has the step. Otherwise it prints why not. A step without a line in the plan runs.
wants() {
  local reason
  if ! has_step "$1"; then
    in_a_part "$1" || fail "parts (no part has the step $1)"
    skip "$1" "the part $part does not have it"
    return 1
  fi
  if [ "$compile_only" = true ]; then
    case "$1" in
      helper-build | clippy | test | test-faults | test-ranges) return 0 ;;
    esac
    skip "$1" "this run only compiles"
    return 1
  fi
  [ "$everything" != true ] || return 0
  reason="$(sed -n "s/^skip $1: //p" <<<"$plan")"
  [ -n "$reason" ] || return 0
  note_step left-out "$1"
  skip "$1" "$reason"
  return 1
}

# The tools of every step of this tree, or of the part, all checked before the first step. A version is needed only
# where the repository asks for one, and it comes from the file that holds the pin.
everystate_version="everystate 0.4.14"
wrong_tools=""
tool_versions="bash $BASH_VERSION"
versions_known=true

# wrong_tool <tool> <needed> <found> [<help>]
wrong_tool() {
  echo "tools: $1: needed $2, found $3${4:+ ($4)}" >&2
  wrong_tools=true
}

# tool <tool> <needed> <wanted> <program> <argument>...: runs the command that prints the version, keeps its output
# in $printed and adds it to $tool_versions. <needed> is the version for the message. <wanted> is what the program
# prints for it, alone or before a build in brackets, and is empty when any version does.
tool() {
  local name=$1 needed=$2 wanted=$3 help=""
  shift 3
  [ "$name" != zig ] || help="install it, or set SEAWALL_ZIG to its path"
  if ! command -v "$1" >/dev/null 2>&1; then
    wrong_tool "$name" "$needed" none "$help"
    return 1
  fi
  printed="$("$@" 2>/dev/null)" || printed=""
  printed="${printed//$'\n'/ }"
  [ -n "$printed" ] || versions_known=false
  tool_versions+=$'\n'"$name $printed"
  if [ -n "$wanted" ] && [ "$printed" != "$wanted" ] && [[ "$printed" != "$wanted ("* ]]; then
    wrong_tool "$name" "$needed" "${printed:-no version}" "$help"
    return 1
  fi
}

check_tools() {
  local any="any version" rust="" min="" needed engines zig path
  tool git "$any" "" git --version
  # The shell tests run these two and node, too.
  if has_step gitleaks shellcheck shell-tests; then
    tool gitleaks "$any" "" gitleaks version
    tool shellcheck "$any" "" shellcheck --version
  fi
  if tool python3 "3.11 or later" "" python3 --version; then
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
      wrong_tool python3 "3.11 or later" "${printed:-no version}"
  fi
  if [ -f Cargo.toml ]; then
    if [ -f rust-toolchain.toml ]; then
      rust="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)"
      # A pin that cannot be read equals no version, so the tool is refused.
      rust="${rust:-the version of rust-toolchain.toml, which cannot be read}"
    fi
    tool cargo "${rust:-$any}" "${rust:+cargo $rust}" cargo --version
    tool rustc "${rust:-$any}" "${rust:+rustc $rust}" rustc --version
    tool openssl "$any" "" openssl version
    tool jq "$any" "" jq --version
    if [ -f deny.toml ] && has_step deny; then
      tool cargo-deny "$any" "" cargo-deny --version
    fi
  fi
  if [ -f specs/suite.json ] && has_step specs shell-tests; then
    tool everystate "$everystate_version" "$everystate_version" everystate --version
  fi
  if [ -f crates/xtask/src/cli.rs ] && has_step cli-check; then
    needed="$(sed -n 's/^const ZIG_VERSION: &str = "\([^"]*\)";.*/\1/p' crates/xtask/src/cli.rs)"
    needed="${needed:-the version of crates/xtask/src/cli.rs, which cannot be read}"
    # As in xtask, a relative path counts from the root of the repository.
    zig="${SEAWALL_ZIG:-zig}"
    case "${SEAWALL_ZIG:-/}" in
      /*) ;;
      *) zig="$root/$zig" ;;
    esac
    tool zig "$needed" "$needed" "$zig" version
  fi
  if [ -f web/package.json ] && has_step web shell-tests; then
    needed="$any"
    engines="$(sed -n '/"engines"/,/}/p' web/package.json)"
    if [ -n "$engines" ]; then
      min="$(sed -n 's/.*"node": *">=\([0-9][0-9.]*\)".*/\1/p' <<<"$engines")"
      needed="${min:+$min or later}"
      needed="${needed:-the version of web/package.json, which cannot be read}"
    fi
    if tool node "$needed" "" node --version; then
      if [ -n "$engines" ] && { [ -z "$min" ] || ! node -e \
        'process.exit(process.versions.node.localeCompare(process.argv[1], "en", { numeric: true }) < 0 ? 1 : 0)' "$min"; }; then
        wrong_tool node "$needed" "${printed:-no version}"
      fi
      # The browser of the page test, at the places where the test looks for it.
      if ! path="$(node web/test/chrome.mjs 2>/dev/null)"; then
        wrong_tool Chrome "$any" none
      elif [ -n "$path" ]; then
        tool Chrome "$any" "" "$path" --version
      else
        versions_known=false
      fi
    fi
    tool npm "$any" "" npm --version
  fi
  [ -z "$wrong_tools" ]
}
step tools
check_tools || fail tools

# No test runs twice in one run of this script. The function cargo gives each cargo test below a runner,
# xtask test-run, which starts every test binary (crates/xtask/README.md). The runner writes each test into a
# ledger. For a test that is there already, the mode refuse fails the step, and the mode skip starts the binary
# without the test. In a selected run, the runner leaves out the programs that are not on the list of the plan. In a
# run that only compiles, no program starts. The function sees only the calls of this script, so do not write
# "command cargo test" here, and do not call cargo test in a script that this one starts. It stands after the tool
# check, which looks for the real cargo. The step test sets xtask, ledger and host. In a part, it also sets tests_of, and
# the runner then leaves out the programs of the other parts, but writes their tests into the ledger.
ledger=""
only=()
tests_of=()
test_mode=refuse
cargo() {
  local word words=() is_test="" runner
  for word in "$@"; do
    words+=("$word")
    case "$is_test$word" in
      --) is_test=no ;;
      test | t)
        is_test=yes
        [ "$compile_only" != true ] || words+=(--no-run)
        ;;
    esac
  done
  if [ "$is_test" = yes ]; then
    runner="'$xtask','test-run','$ledger','$test_mode'"
    [ "${#only[@]}" -eq 0 ] || runner+=",'${only[0]}','${only[1]}'"
    [ "${#tests_of[@]}" -eq 0 ] || runner+=",'${tests_of[0]}','${tests_of[1]}'"
    command cargo --config "target.$host.runner=[$runner]" "${words[@]}"
  else
    command cargo "$@"
  fi
}

# find_key: sets the key of this run and its file in the store. It fails when a part of the key is unknown, in CI, for
# a run that only compiles and for one part of the steps. Then the run neither reads, removes nor stores a pass.
find_key() {
  local common system key one own="" files=()
  [ "$compile_only" != true ] && [ -z "$part" ] && [ -z "${CI+set}" ] && [ "$result_sha" = "$sha" ] && [ -n "$merge_base" ] && [ "$versions_known" = true ] || return 1
  system="$(uname -srm 2>/dev/null)" && [ -n "$system" ] || return 1
  common="$(git rev-parse --path-format=absolute --git-common-dir)" && [ -n "$common" ] || return 1
  for one in selected everything full; do
    key="$(printf '%s\n' "check.sh pass 2" "HEAD $sha" "merge base $merge_base" "size $one" \
      "system $system" "$tool_versions" | git hash-object --stdin)" || return 1
    [[ "$key" =~ ^[0-9a-f]+$ ]] || return 1
    files+=("$common/seawall-check/$key")
    [ "$one" != "$size" ] || own="$key"
  done
  pass_store="$common/seawall-check"
  pass_key="$own"
  pass_file="$pass_store/$own"
  pass_files=("${files[@]}")
}

# read_pass: sets pass_time when the store has a pass of this key that counts.
read_pass() {
  local text form now age
  [ -f "$pass_file" ] || return 1
  # The dot keeps the last line end, so a file that was cut off by one byte does not count.
  text="$(cat "$pass_file" 2>/dev/null && echo .)" || return 1
  form="^check\.sh pass 2"$'\n'"key $pass_key"$'\n'"passed ([1-9][0-9]{0,11}) ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"$'\n'"\.$"
  [[ "$text" =~ $form ]] || return 1
  pass_time="${BASH_REMATCH[2]}"
  now="$(date +%s)" || return 1
  age=$((now - BASH_REMATCH[1]))
  [ "$age" -ge 0 ] && [ "$age" -le 86400 ]
}

# write_pass: stores the pass in one step, then removes every file of the store that is older than 24 hours.
write_pass() {
  local now new
  now="$(date -u '+%s %Y-%m-%dT%H:%M:%SZ')" && mkdir -p "$pass_store" && new="$(mktemp "$pass_store/new.XXXXXX")" ||
    return 1
  if ! printf 'check.sh pass 2\nkey %s\npassed %s\n' "$pass_key" "$now" >"$new" || ! mv -f "$new" "$pass_file"; then
    rm -f "$new"
    return 1
  fi
  find "$pass_store" -type f -mmin +1440 -delete 2>/dev/null
  return 0
}

# The steps that protect a push. A reused pass runs them too, so each is a function.
# helper-build writes helper/SHA256SUMS and its digest for each tree, and .gitignore lists them. A tracked copy
# would make every two changes to the helper conflict. Git holds helper/SHA256SUMS.release instead.
check_helper_sums() {
  local tracked
  step helper-sums-untracked
  tracked="$(git ls-files -- helper/SHA256SUMS helper/SHA256SUMS.inputs)" || fail helper-sums-untracked
  if [ -n "$tracked" ]; then
    echo "helper-sums-untracked: Git tracks a generated file, run git rm --cached on it:" >&2
    echo "$tracked" >&2
    fail helper-sums-untracked
  fi
}

check_gitleaks() {
  step gitleaks
  # --log-opts=HEAD scans only the commits that HEAD reaches. Without it gitleaks runs git log --all, and the
  # task worktrees share one clone, so an unpushed commit on another branch would fail this check here. The
  # pre-push hook pushes only HEAD, so every pushed commit is still scanned.
  if git rev-parse HEAD >/dev/null 2>&1; then
    gitleaks git --no-banner --redact --log-opts=HEAD . || fail gitleaks
  fi
  gitleaks dir --no-banner --redact . || fail gitleaks
}

check_docs() {
  step docs
  python3 scripts/check_docs.py || fail docs
}

if find_key; then
  if [ "${SEAWALL_CHECK_FRESH:-}" != true ] && read_pass; then
    echo "check.sh: reuses the pass of $pass_time, SEAWALL_CHECK_FRESH=true runs the checks again"
    check_helper_sums
    check_gitleaks
    check_docs
    echo "check.sh: PASS $result_sha"
    exit 0
  fi
  # A run that fails or is killed must not leave an older pass of its size.
  drop_passes "$pass_file" || fail pass-store
fi

! has_step helper-sums-untracked || check_helper_sums
! has_step gitleaks || check_gitleaks
! has_step docs || check_docs

if [ -f Cargo.toml ]; then
  if has_step fmt; then
    step fmt
    cargo fmt --all --check || fail fmt
  fi
  work_dir="$(mktemp -d "${TMPDIR:-/tmp}/check-run.XXXXXX")" || fail plan
  trap 'rm -rf "$work_dir"' EXIT
fi

# make_plan: sets plan to the output of xtask check-plan for the changed files. It fails when a command fails or when
# the plan has no last line.
make_plan() {
  # shellcheck source=/dev/null
  . "$root/scripts/lib/crates.sh" &&
    crate_graph >"$work_dir/crates" &&
    printf '%s\n' "$changed_files" >"$work_dir/files" &&
    plan="$(cargo run --locked -q -p xtask -- check-plan "$work_dir/crates" "$work_dir/files")" &&
    [ "${plan##*$'\n'}" = "plan complete" ]
}

# A tree without Cargo.toml has no crates and no plan: its steps run when their files are there, and each shell test
# follows its own line of paths.
if [ "$everything" != true ] && [ -f Cargo.toml ]; then
  step plan
  if ! make_plan; then
    run_all "xtask check-plan gave no whole plan"
  elif [[ "$plan" == "everything: "* ]]; then
    plan="${plan%%$'\n'*}"
    run_all "${plan#everything: }"
  else
    sed -n 's/^program //p' <<<"$plan" >"$work_dir/only" || fail plan
    only=(--only "$work_dir/only")
    grep '^run ' <<<"$plan"
    echo "check.sh: runs the Rust tests of: $(paste -sd ' ' "$work_dir/only")"
  fi
fi

if [ -f Cargo.toml ]; then
  # The static helper of crates/helper for both musl targets, and its sums, which the gateway, the command
  # line, the executor and the range test embed. So it comes before every step that compiles them.
  if wants helper-build; then
    step helper-build
    cargo run --locked -p xtask -- helper-build || fail helper-build
  fi
  if wants clippy; then
    step clippy
    cargo clippy --workspace --all-targets --locked -- -D warnings || fail clippy
  fi
  if wants test; then
    step test
    ledger="$work_dir/ledger"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    [ -n "$host" ] || fail test
    # Cargo names the program that it built, because its output folder depends on the environment and on
    # the configuration files of cargo.
    xtask="$(cargo build --locked -p xtask --message-format=json-render-diagnostics |
      sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')" || fail test
    [ -x "$xtask" ] || fail test
    [ -z "$part" ] || tests_of=(--part "$part")
    cargo test --workspace --locked || fail test
    tests_of=()
    # A selected program can have no test without its feature, so only a run of everything needs a line.
    if [ "$compile_only" != true ] &&
      { [ ! -e "$ledger" ] || { [ "$everything" = true ] && [ ! -s "$ledger" ]; }; }; then
      echo "test: no test was recorded, so cargo did not use the runner xtask test-run" >&2
      fail test
    fi
  fi
  if [ ! -f deny.toml ]; then
    skip deny "no deny.toml yet"
  elif wants deny; then
    step deny
    cargo deny check || fail deny
  fi
else
  skip rust "no Cargo.toml yet"
fi

# check_shell_files: runs shellcheck on shell_files, in four groups at a time. It fails when a group has a finding, and
# when shellcheck does not start or is killed. A finding in a file that another file reads with "." can show in each
# group. shellcheck reports SC1091 for a file that is read and is not in the same call. So each group gets all of those
# files. The option -x would also hide SC1091, but for a file outside the repository too. When the pattern below misses a
# file, SC1091 fails the step. The body is a subshell with a trap of its own: bash starts a program in the background with
# Ctrl-C turned off, so the trap ends the groups and removes their folder.
check_shell_files() (
  local sourced size file group i logs="" count=0 bad=0
  local shared=() files=() group_of=() load=(0 0 0 0) jobs=()
  sourced=" $(grep -hoE '(source=|(^|[[:space:];&|(])(\.|source)[[:space:]]+)[^[:space:];&|)]+' "${shell_files[@]}" |
    sed -E "s/[\"']//g; s|.*[/=[:space:]]||" | sort -u | tr '\n' ' ') "
  # The largest file first, each to the group with the fewest bytes.
  while read -r size file; do
    [ "$file" != total ] || continue
    count=$((count + 1))
    if [[ "$sourced" == *" ${file##*/} "* ]]; then
      shared+=("$file")
      continue
    fi
    group=0
    for i in 1 2 3; do
      [ "${load[i]}" -ge "${load[group]}" ] || group=$i
    done
    load[group]=$((load[group] + size))
    files+=("$file")
    group_of+=("$group")
  done < <(wc -c "${shell_files[@]}" | sort -rn)
  if [ "$count" -ne "${#shell_files[@]}" ]; then
    echo "shellcheck: $count of ${#shell_files[@]} files are in a group" >&2
    return 1
  fi
  # shellcheck disable=SC2154 # The trap expands them.
  trap 'trap "" INT TERM HUP; [ "${#jobs[@]}" -eq 0 ] || kill "${jobs[@]}" 2>/dev/null; wait; [ -z "$logs" ] || rm -rf "$logs"' EXIT
  trap 'exit 130' INT TERM HUP
  logs="$(mktemp -d "${TMPDIR:-/tmp}/check-shellcheck.XXXXXX")" || return 1
  for group in 0 1 2 3; do
    (
      own=()
      for ((i = 0; i < ${#files[@]}; i++)); do
        [ "${group_of[i]}" != "$group" ] || own+=("${files[i]}")
      done
      [ "${#own[@]}" -gt 0 ] || [ "$group" = 0 ] || exit 0
      # With exec, the trap ends shellcheck itself. The + form: bash before 4.4 takes an empty array for an unset variable.
      exec shellcheck ${own[@]+"${own[@]}"} ${shared[@]+"${shared[@]}"}
    ) >"$logs/$group" 2>&1 </dev/null &
    jobs+=("$!")
  done
  for group in 0 1 2 3; do
    wait "${jobs[group]}" || bad=1
    # The system can give the number of an ended process to another one, so the trap must not see it.
    unset "jobs[group]"
    cat "$logs/$group"
  done
  return "$bad"
)

if wants shellcheck; then
  step shellcheck
  shell_files=()
  while IFS= read -r f; do
    [ -f "$f" ] && shell_files+=("$f")
  done < <(git ls-files --cached --others --exclude-standard '*.sh' '.githooks/*')
  [ "${#shell_files[@]}" -eq 0 ] || check_shell_files || fail shellcheck
fi

# The TLA+ specs of specs/, with the pinned everystate (docs/dependencies.md): each main config
# must check clean and each seeded config must find its violation, as specs/suite.json lists. A tree
# without specs/suite.json, such as the temporary repositories of the shell tests, has no specs to check.
# They run in the pool below, beside the shell tests. pool has the order of the starts, and results that of the output.
pool=()
results=()
pool_slots=4
if [ -f specs/suite.json ] && wants specs; then
  step specs
  pool+=(specs)
  results+=(specs)
  pool_slots=5
fi

# The shell tests that take longest, the longest first. They start first, so that none of them runs alone at the end. A
# test that is not in this list starts after them. scripts/tests/test_check_parallel.sh checks that each name exists.
slow_tests="test_record_conform test_specs_reductions test_merge_carry test_check_integration test_range_domain test_range_start"
slow_tests+=" test_check_parallel test_gateway_sums test_merge_queue test_check_gitleaks test_merge_integration test_merge_private"
slow_tests+=" test_rebase_clean test_merge_gate test_merge_records"

# is_left_out <test>: whether the test has the line with its paths and none of them changed. A path that ends in /
# is a folder. The test itself, this script, the shared shell files and the workflows always count. A path that does
# not exist fails the step, because a rename would otherwise turn the test off.
is_left_out() {
  local test="$1" line path file
  local paths=()
  line="$(sed -n 's/^# check\.sh runs this test when one of these changes: *//p' "$test")"
  [ -n "$line" ] || return 1
  read -r -d '' -a paths <<<"$line"
  for path in "${paths[@]}"; do
    if [ ! -e "$path" ]; then
      echo "$test: the path $path does not exist" >&2
      fail "shell-tests ($test)"
    fi
  done
  [ "$everything" != true ] || return 1
  paths+=("$test" scripts/check.sh scripts/tests/lib/ scripts/lib/ .github/workflows/)
  while IFS= read -r file; do
    for path in "${paths[@]}"; do
      case "$path" in
        */) [[ "$file" != "$path"* ]] || return 1 ;;
        *) [ "$file" != "$path" ] || return 1 ;;
      esac
    done
  done <<<"$changed_files"
}
if [ "$compile_only" = true ] && [ -d crates/record-trace ]; then
  # The program that two shell tests build. A part of a divided run has no other build to take it from.
  step shell-tests
  cargo build --locked -p record-trace || fail shell-tests
elif wants shell-tests; then
  step shell-tests
  # test_gateway_sums.sh runs cargo without the network. In a run of every step, the steps before got the packages.
  if [ -n "$part" ] && [ -f Cargo.toml ]; then
    cargo fetch --locked || fail shell-tests
  fi
  shell_tests=()
  for test in scripts/tests/*.sh; do
    [ -e "$test" ] || continue
    if is_left_out "$test"; then
      skip "shell-tests ($test)" "nothing that it tests changed"
      continue
    fi
    shell_tests+=("$test")
  done
  results+=(${shell_tests[@]+"${shell_tests[@]}"})
  # The place of a name in slow_tests is its rank. Every other test has the length of the whole list, so it comes last.
  while read -r _ test; do
    pool+=("$test")
  done < <(for test in ${shell_tests[@]+"${shell_tests[@]}"}; do
    name="${test##*/}"
    before=" $slow_tests "
    before="${before%% "${name%.sh}" *}"
    printf '%d %s\n' "${#before}" "$test"
  done | sort -k1,1n -k2)
fi

# The pool: the specs and four shell tests at a time. Each one writes its output and its exit code to files, so that no
# two outputs mix. When one ends, a line gives its seconds. After a failure, or after the end of this script, such as by a
# time limit, the running ones go on to their end and no other one starts.
# The specs use every core, so they run at a lower priority, because some shell tests have time limits.
if [ "${#results[@]}" -gt 0 ]; then
  pool_logs="$(mktemp -d "${TMPDIR:-/tmp}/check-pool.XXXXXX")" || fail shell-tests
  # shellcheck disable=SC2016 # The inner bash expands these variables.
  printf '%s\0' ${pool[@]+"${pool[@]}"} | xargs -0 -n 1 -P "$pool_slots" bash -c '
    [ ! -e "$1/failed" ] && kill -0 "$2" 2>/dev/null || exit 0
    log="$1/$(basename "$3")"
    if [ "$3" = specs ]; then
      nice -n 5 everystate test --no-history --format human --out "$1/specs" specs/suite.json
    else
      bash "$3"
    fi >"$log.log" 2>&1 </dev/null
    status=$?
    echo "$status" >"$log.status"
    [ "$status" -eq 0 ] || : >"$1/failed"
    echo "check.sh: $SECONDS s, exit $status: $3"' check-pool "$pool_logs" "$$"
  failed_test=""
  unfinished_test=""
  # Each step that this run has must have a result here, also one that never got into the pool.
  for test in "${results[@]}"; do
    log="$pool_logs/$(basename "$test")"
    if [ -f "$log.log" ]; then
      echo "--- $test"
      cat "$log.log"
    fi
    # A test without a status did not end, or never started after a failure of another one.
    status="$(cat "$log.status" 2>/dev/null)" || status=""
    case "$status" in
      0) ;;
      "") unfinished_test="${unfinished_test:-$test}" ;;
      *) failed_test="${failed_test:-$test}" ;;
    esac
  done
  rm -rf "$pool_logs"
  failed_test="${failed_test:-$unfinished_test}"
  case "$failed_test" in
    "") ;;
    specs) fail specs ;;
    *) fail "shell-tests ($failed_test)" ;;
  esac
fi

# The test-only switches of the gateway sit behind the Cargo feature test-faults
# (docs/designs/check_library_profiles.md, "The test clock and the test-only switches"). The steps
# above build without it. This one checks the gateway with it, and without test-ranges. The step test
# ran the tests that both builds have, so the mode skip leaves them out here.
if [ ! -f Cargo.toml ]; then
  skip test-faults "no Cargo.toml"
elif wants test-faults; then
  step test-faults
  cargo clippy --locked --all-targets -p gateway --features gateway/test-faults -- -D warnings || fail test-faults
  test_mode=skip
  cargo test --locked -p gateway --features gateway/test-faults || fail test-faults
  test_mode=refuse
fi

# The command line for Linux amd64, built in two folders with different paths and compared
# (docs/reproducible-builds.md). xtask refuses another version of zig than the pinned one. The
# release name stands for a real one: on a Linux amd64 host, the step also runs the program and
# checks that it prints the name.
if [ ! -f Cargo.toml ]; then
  skip cli-check "no Cargo.toml"
elif wants cli-check; then
  step cli-check
  cargo run --locked -p xtask -- cli-check --target x86_64-unknown-linux-musl --release v0.0.0 ||
    fail cli-check
fi

# The test hooks of domain assessment sit behind the Cargo feature test-ranges
# (docs/designs/domain_assessment.md, "Test hooks"). The steps above build without it. This one
# checks the crates that have the feature with it. The step test ran the tests that both builds
# have, so the mode skip leaves them out here. Every later cargo test refuses a known test again.
if [ ! -f Cargo.toml ]; then
  skip test-ranges "no Cargo.toml"
elif wants test-ranges; then
  step test-ranges
  hook_crates=(-p domain -p https -p lookup -p gateway -p cli -p range-stubs
    --features "domain/test-ranges,https/test-ranges,lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges")
  cargo clippy --locked --all-targets "${hook_crates[@]}" -- -D warnings || fail test-ranges
  test_mode=skip
  cargo test --locked "${hook_crates[@]}" || fail test-ranges
  test_mode=refuse
fi

# No manifest may turn test-ranges or test-faults on, so a normal build never has the hooks: no
# dependency entry enables one, and only a feature of the same name does. The query gives one
# output for both, because jq -e judges only the last output.
if [ ! -f Cargo.toml ]; then
  skip feature-leak "no Cargo.toml"
elif wants feature-leak; then
  step feature-leak
  cargo metadata --format-version 1 --locked --no-deps | jq -e '
    ["test-ranges", "test-faults"] as $hooks
    | [.packages[]
        | $hooks[] as $hook
        | (.dependencies[] | select(.features | index($hook))),
          (.features | to_entries[]
            | select(.key != $hook
                and any(.value[]; . == $hook or endswith("/" + $hook))))]
    | length == 0' || fail feature-leak
fi

# The page of web/: its forbidden words, its types, its size limits, its tests, and a second build in
# another folder that must give the same bytes (web/README.md). It is the only step that needs Node.
if [ ! -f web/package.json ]; then
  skip web "no web/package.json"
elif wants web; then
  step web
  cargo run --locked -p xtask -- web-build --check || fail web
fi

if [ "$compile_only" = true ]; then
  echo "check.sh: COMPILED $result_sha"
  exit 0
fi

if [ -n "$part" ]; then
  if [ -n "$record" ]; then
    size_line="size selected"
    [ "$everything" != true ] || size_line="size everything"
    mkdir -p "$record" || fail parts
    rm -f "$record/steps" "$record/tests" || fail parts
    [ -z "$ledger" ] || cp "$ledger" "$record/tests" || fail parts
    printf 'check.sh part %s\ncommit %s\n%s\n%scomplete\n' "$part" "$result_sha" "$size_line" "$step_lines" \
      >"$record/steps" || fail parts
  fi
  echo "check.sh: PART $part PASS $result_sha"
  exit 0
fi

# A pass counts only for the commit and the tree that every step read.
if [ -n "$pass_file" ]; then
  if [ "$(git rev-parse HEAD 2>/dev/null)" != "$sha" ] || ! tree_is_clean; then
    echo "check.sh: the pass is not stored, because HEAD or the tree changed during the run"
  elif ! write_pass; then
    echo "check.sh: the pass is not stored, because the common git folder cannot be written"
  fi
fi
[ "$everything" != true ] || echo "check.sh: every step ran"
echo "check.sh: PASS $result_sha"
