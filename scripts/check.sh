#!/usr/bin/env bash
# Checks its tools, then runs every local check in order and stops at the first failure.
# The last line is "check.sh: PASS <sha>" or "check.sh: FAIL <step>".
# On PASS, <sha> gets "-dirty" when the tree had uncommitted changes when the run started.
# scripts/merge.sh accepts only a clean PASS line for the PR head.
# A missing tool, or one of the wrong version, gives "check.sh: FAIL tools" before the first step.
# A step the project does not have yet prints SKIP and does not change the result line.
#
# A reused pass: a commit that passed on this machine is not checked in full again. The script then runs only the
# steps that keep a secret or a private detail on the machine: helper-sums-untracked, gitleaks and docs. A result of
# another step sends nothing off the machine. It can be up to 24 hours old, and some of it can change without a
# commit, such as the advisories that deny reads. The last line is the same. The pass is a file in the common git
# folder. Its key holds HEAD, the merge base with origin/main, SEAWALL_CHECK_ALL, the system and the version of each
# tool. The pass does not count for a tree with a change or an untracked file, for another key, after 24 hours, when
# the file has another form, or when a part of the key is unknown. A failed run removes the pass of its key.
# SEAWALL_CHECK_FRESH=true runs every step. CI and the merge queue always run every step: with CI set, the script
# neither reuses a pass nor stores one.
#
# A shell test with the line "# check.sh runs this test when one of these changes: <paths>" is left out when none of
# them differs from the merge base with origin/main. SEAWALL_CHECK_ALL=true runs every test, and the full size of a
# Rust test that reads the variable, such as the stress test of crates/range-test. The daily run and a release set it
# (.github/workflows/daily.yml).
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

# Read once, because a fetch in another worktree can move origin/main during the run.
merge_base="$(git merge-base origin/main HEAD 2>/dev/null)" || merge_base=""

# changed_since_main: every file that differs from the merge base with origin/main, in a commit, in the working tree
# or as a file that Git does not track. A renamed file counts with both names.
changed_since_main() {
  [ -n "$merge_base" ] || return 1
  git -c core.quotePath=false diff --no-renames --name-only "$merge_base" &&
    git -c core.quotePath=false ls-files --others --exclude-standard
}
# Without an answer, every test runs.
changed_files=""
if [ "${SEAWALL_CHECK_ALL:-}" != true ]; then
  changed_files="$(changed_since_main)" || SEAWALL_CHECK_ALL=true
fi
export SEAWALL_CHECK_ALL="${SEAWALL_CHECK_ALL:-}"

# The stored pass of this run: its folder, its key and its file. They are empty when the run has no key.
pass_store=""
pass_key=""
pass_file=""

# drop_pass: removes the stored pass of this key. A store that is no folder holds no pass.
drop_pass() {
  [ -n "$pass_file" ] && [ -d "$pass_store" ] || return 0
  rm -f "$pass_file"
}

fail() {
  drop_pass ||
    echo "check.sh: cannot remove the stored pass of this commit, remove the folder seawall-check of the common git folder" >&2
  echo "check.sh: FAIL $1"
  exit 1
}

step() {
  echo "==> $1"
}

# skip <step> <reason>: the project does not have this step yet.
skip() {
  echo "SKIP $1: $2"
}

# The tools of every step of this tree, all checked before the first step. A version is needed only where the
# repository asks for one, and it comes from the file that holds the pin.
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
  tool gitleaks "$any" "" gitleaks version
  tool shellcheck "$any" "" shellcheck --version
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
    if [ -f deny.toml ]; then
      tool cargo-deny "$any" "" cargo-deny --version
    fi
  fi
  if [ -f specs/suite.json ]; then
    tool everystate "$everystate_version" "$everystate_version" everystate --version
  fi
  if [ -f crates/xtask/src/cli.rs ]; then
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
  if [ -f web/package.json ]; then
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

# find_key: sets the key of this run and its file in the store. It fails when a part of the key is unknown, and in CI.
# Then the run neither reads, removes nor stores a pass.
find_key() {
  local common system key
  [ -z "${CI+set}" ] && [ "$result_sha" = "$sha" ] && [ -n "$merge_base" ] && [ "$versions_known" = true ] || return 1
  system="$(uname -srm 2>/dev/null)" && [ -n "$system" ] || return 1
  common="$(git rev-parse --path-format=absolute --git-common-dir)" && [ -n "$common" ] || return 1
  key="$(printf '%s\n' "check.sh pass 1" "HEAD $sha" "merge base $merge_base" "SEAWALL_CHECK_ALL $SEAWALL_CHECK_ALL" \
    "system $system" "$tool_versions" | git hash-object --stdin)" || return 1
  [[ "$key" =~ ^[0-9a-f]+$ ]] || return 1
  pass_store="$common/seawall-check"
  pass_key="$key"
  pass_file="$pass_store/$key"
}

# read_pass: sets pass_time when the store has a pass of this key that counts.
read_pass() {
  local text form now age
  [ -f "$pass_file" ] || return 1
  # The dot keeps the last line end, so a file that was cut off by one byte does not count.
  text="$(cat "$pass_file" 2>/dev/null && echo .)" || return 1
  form="^check\.sh pass 1"$'\n'"key $pass_key"$'\n'"passed ([1-9][0-9]{0,11}) ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"$'\n'"\.$"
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
  if ! printf 'check.sh pass 1\nkey %s\npassed %s\n' "$pass_key" "$now" >"$new" || ! mv -f "$new" "$pass_file"; then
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
    echo "check.sh: reuses the pass of $pass_time, SEAWALL_CHECK_FRESH=true runs every step"
    check_helper_sums
    check_gitleaks
    check_docs
    echo "check.sh: PASS $result_sha"
    exit 0
  fi
  # A run that fails or is killed must not leave an older pass.
  drop_pass || fail pass-store
fi

check_helper_sums

if [ -f Cargo.toml ]; then
  step fmt
  cargo fmt --all --check || fail fmt
  # The static helper of crates/helper for both musl targets, and its sums, which the gateway, the command
  # line, the executor and the range test embed. So it comes before every step that compiles them.
  step helper-build
  cargo run --locked -p xtask -- helper-build || fail helper-build
  step clippy
  cargo clippy --workspace --all-targets --locked -- -D warnings || fail clippy
  step test
  # No test runs twice in one run of this script. The function cargo gives each cargo test below a
  # runner, xtask test-run, which starts every test binary (crates/xtask/README.md). The runner
  # writes each test into a ledger. For a test that is there already, the mode refuse fails the
  # step, and the mode skip starts the binary without the test.
  # The function sees only the calls of this script, so do not write "command cargo test" here, and
  # do not call cargo test in a script that this one starts.
  ledger_dir="$(mktemp -d "${TMPDIR:-/tmp}/check-tests.XXXXXX")" || fail test
  trap 'rm -rf "$ledger_dir"' EXIT
  ledger="$ledger_dir/ledger"
  host="$(rustc -vV | sed -n 's/^host: //p')"
  [ -n "$host" ] || fail test
  # Cargo names the program that it built, because its output folder depends on the environment and on
  # the configuration files of cargo.
  xtask="$(cargo build --locked -p xtask --message-format=json-render-diagnostics |
    sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')" || fail test
  [ -x "$xtask" ] || fail test
  test_mode=refuse
  cargo() {
    local word
    for word in "$@"; do
      case "$word" in
        --) break ;;
        test | t)
          command cargo --config "target.$host.runner=['$xtask','test-run','$ledger','$test_mode']" "$@"
          return
          ;;
      esac
    done
    command cargo "$@"
  }
  cargo test --workspace --locked || fail test
  if [ ! -s "$ledger" ]; then
    echo "test: no test was recorded, so cargo did not use the runner xtask test-run" >&2
    fail test
  fi
  if [ -f deny.toml ]; then
    step deny
    cargo deny check || fail deny
  else
    skip deny "no deny.toml yet"
  fi
else
  skip rust "no Cargo.toml yet"
fi

check_gitleaks

step shellcheck
shell_files=()
while IFS= read -r f; do
  [ -f "$f" ] && shell_files+=("$f")
done < <(git ls-files --cached --others --exclude-standard '*.sh' '.githooks/*')
if [ "${#shell_files[@]}" -gt 0 ]; then
  shellcheck "${shell_files[@]}" || fail shellcheck
fi

check_docs

# The TLA+ specs of specs/, with the pinned everystate (docs/dependencies.md): each main config
# must check clean and each seeded config must find its violation, as specs/suite.json lists. A tree
# without specs/suite.json, such as the temporary repositories of the shell tests, has no specs to check.
if [ -f specs/suite.json ]; then
  step specs
  specs_logs="$(mktemp -d "${TMPDIR:-/tmp}/check-specs.XXXXXX")" || fail specs
  everystate test --no-history --format human --out "$specs_logs" specs/suite.json
  specs_rc=$?
  rm -rf "$specs_logs"
  [ "$specs_rc" -eq 0 ] || fail specs
fi

step shell-tests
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
  [ "$SEAWALL_CHECK_ALL" != true ] || return 1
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
for test in scripts/tests/*.sh; do
  [ -e "$test" ] || continue
  if is_left_out "$test"; then
    skip "shell-tests ($test)" "nothing that it tests changed"
    continue
  fi
  bash "$test" || fail "shell-tests ($test)"
done

# The test-only switches of the gateway sit behind the Cargo feature test-faults
# (docs/designs/check_library_profiles.md, "The test clock and the test-only switches"). The steps
# above build without it. This one checks the gateway with it, and without test-ranges. The step test
# ran the tests that both builds have, so the mode skip leaves them out here.
if [ -f Cargo.toml ]; then
  step test-faults
  cargo clippy --locked --all-targets -p gateway --features gateway/test-faults -- -D warnings || fail test-faults
  test_mode=skip
  cargo test --locked -p gateway --features gateway/test-faults || fail test-faults
  test_mode=refuse
else
  skip test-faults "no Cargo.toml"
fi

# The command line for Linux amd64, built in two folders with different paths and compared
# (docs/reproducible-builds.md). xtask refuses another version of zig than the pinned one. The
# release name stands for a real one: on a Linux amd64 host, the step also runs the program and
# checks that it prints the name.
if [ ! -f Cargo.toml ]; then
  skip cli-check "no Cargo.toml"
else
  step cli-check
  cargo run --locked -p xtask -- cli-check --target x86_64-unknown-linux-musl --release v0.0.0 ||
    fail cli-check
fi

# The test hooks of domain assessment sit behind the Cargo feature test-ranges
# (docs/designs/domain_assessment.md, "Test hooks"). The steps above build without it. This one
# checks the crates that have the feature with it. The step test ran the tests that both builds
# have, so the mode skip leaves them out here. Every later cargo test refuses a known test again.
if [ -f Cargo.toml ]; then
  step test-ranges
  hook_crates=(-p domain -p https -p lookup -p gateway -p cli -p range-stubs
    --features "domain/test-ranges,https/test-ranges,lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges")
  cargo clippy --locked --all-targets "${hook_crates[@]}" -- -D warnings || fail test-ranges
  test_mode=skip
  cargo test --locked "${hook_crates[@]}" || fail test-ranges
  test_mode=refuse
else
  skip test-ranges "no Cargo.toml"
fi

# No manifest may turn test-ranges or test-faults on, so a normal build never has the hooks: no
# dependency entry enables one, and only a feature of the same name does. The query gives one
# output for both, because jq -e judges only the last output.
if [ ! -f Cargo.toml ]; then
  skip feature-leak "no Cargo.toml"
else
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
else
  step web
  cargo run --locked -p xtask -- web-build --check || fail web
fi

# A pass counts only for the commit and the tree that every step read.
if [ -n "$pass_file" ]; then
  if [ "$(git rev-parse HEAD 2>/dev/null)" != "$sha" ] || ! tree_is_clean; then
    echo "check.sh: the pass is not stored, because HEAD or the tree changed during the run"
  elif ! write_pass; then
    echo "check.sh: the pass is not stored, because the common git folder cannot be written"
  fi
fi
echo "check.sh: PASS $result_sha"
