#!/usr/bin/env bash
# Runs every local check in order and stops at the first failure.
# The last line is "check.sh: PASS <sha>" or "check.sh: FAIL <step>".
# On PASS, <sha> gets "-dirty" when the tree had uncommitted changes when the run started,
# and " tool-skips=<steps>" is added when a step was skipped because its tool is missing.
# scripts/merge.sh accepts only a clean PASS line for the PR head with no tool skips.
# A step the project does not have yet prints SKIP and does not change the result line.
#
# A shell test with the line "# check.sh runs this test when one of these changes: <paths>" is left out when none of
# them differs from the merge base with origin/main. SEAWALL_CHECK_ALL=true runs every test, and the full size of a
# Rust test that reads the variable, such as the stress test of crates/range-test. The daily run and a release set it
# (.github/workflows/daily.yml).
set -uo pipefail

root="$(git rev-parse --show-toplevel)" || exit 1
cd "$root" || exit 1

sha="$(git rev-parse HEAD 2>/dev/null)" || sha="no-commit"
if [ -n "$(git status --porcelain)" ]; then
  result_sha="${sha}-dirty"
else
  result_sha="$sha"
fi

tool_skips=""

# changed_since_main: every file that differs from the merge base with origin/main, in a commit, in the working tree
# or as a file that Git does not track. A renamed file counts with both names.
changed_since_main() {
  local base
  base="$(git merge-base origin/main HEAD 2>/dev/null)" || return 1
  git -c core.quotePath=false diff --no-renames --name-only "$base" &&
    git -c core.quotePath=false ls-files --others --exclude-standard
}
# Read once, because a fetch in another worktree can move origin/main during the run. Without an answer, every test
# runs.
changed_files=""
if [ "${SEAWALL_CHECK_ALL:-}" != true ]; then
  changed_files="$(changed_since_main)" || SEAWALL_CHECK_ALL=true
fi
export SEAWALL_CHECK_ALL="${SEAWALL_CHECK_ALL:-}"

fail() {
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

# tool_skip <step> <reason>: a tool that the step needs is not installed.
tool_skip() {
  echo "SKIP $1: $2"
  tool_skips="${tool_skips:+$tool_skips,}$1"
}

# helper-build writes helper/SHA256SUMS and its digest for each tree, and .gitignore lists them. A tracked copy
# would make every two changes to the helper conflict. Git holds helper/SHA256SUMS.release instead.
step helper-sums-untracked
tracked="$(git ls-files -- helper/SHA256SUMS helper/SHA256SUMS.inputs)" || fail helper-sums-untracked
if [ -n "$tracked" ]; then
  echo "helper-sums-untracked: Git tracks a generated file, run git rm --cached on it:" >&2
  echo "$tracked" >&2
  fail helper-sums-untracked
fi

# The Rust workspace is shipped code, so a missing cargo fails the step instead of skipping it.
if [ -f Cargo.toml ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "rust: cargo is required, at the version in rust-toolchain.toml" >&2
    fail fmt
  fi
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
    if command -v cargo-deny >/dev/null 2>&1; then
      step deny
      cargo deny check || fail deny
    else
      tool_skip deny "cargo-deny is not installed"
    fi
  else
    skip deny "no deny.toml yet"
  fi
else
  skip rust "no Cargo.toml yet"
fi

if command -v gitleaks >/dev/null 2>&1; then
  step gitleaks
  # --log-opts=HEAD scans only the commits that HEAD reaches. Without it gitleaks runs git log --all, and the
  # task worktrees share one clone, so an unpushed commit on another branch would fail this check here. The
  # pre-push hook pushes only HEAD, so every pushed commit is still scanned.
  if git rev-parse HEAD >/dev/null 2>&1; then
    gitleaks git --no-banner --redact --log-opts=HEAD . || fail gitleaks
  fi
  gitleaks dir --no-banner --redact . || fail gitleaks
else
  tool_skip gitleaks "gitleaks is not installed"
fi

if command -v shellcheck >/dev/null 2>&1; then
  step shellcheck
  shell_files=()
  while IFS= read -r f; do
    [ -f "$f" ] && shell_files+=("$f")
  done < <(git ls-files --cached --others --exclude-standard '*.sh' '.githooks/*')
  if [ "${#shell_files[@]}" -gt 0 ]; then
    shellcheck "${shell_files[@]}" || fail shellcheck
  fi
else
  tool_skip shellcheck "shellcheck is not installed"
fi

step docs
python3 scripts/check_docs.py || fail docs

# The TLA+ specs of specs/, with the pinned everystate (docs/dependencies.md): each main config
# must check clean and each seeded config must find its violation, as specs/suite.json lists.
# Without everystate the step is a tool skip, and SEAWALL_SPECS_SKIPPED tells
# scripts/tests/test_record_conform.sh and test_signed_plans_conform.sh to skip too. A tree without specs/suite.json, such as
# the temporary repositories of the shell tests, has no specs to check.
everystate_version="everystate 0.4.14"
if [ ! -f specs/suite.json ]; then
  export SEAWALL_SPECS_SKIPPED=1
elif command -v everystate >/dev/null 2>&1; then
  step specs
  found="$(everystate --version 2>/dev/null)"
  if [ "$found" != "$everystate_version" ]; then
    echo "specs: $everystate_version is required, found: ${found:-no version}" >&2
    fail specs
  fi
  specs_logs="$(mktemp -d "${TMPDIR:-/tmp}/check-specs.XXXXXX")" || fail specs
  everystate test --no-history --format human --out "$specs_logs" specs/suite.json
  specs_rc=$?
  rm -rf "$specs_logs"
  [ "$specs_rc" -eq 0 ] || fail specs
else
  tool_skip specs "everystate is not installed"
  export SEAWALL_SPECS_SKIPPED=1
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
elif [ -n "${SEAWALL_ZIG:-}" ] || command -v zig >/dev/null 2>&1; then
  step cli-check
  cargo run --locked -p xtask -- cli-check --target x86_64-unknown-linux-musl --release v0.0.0 ||
    fail cli-check
else
  tool_skip cli-check "zig is not installed"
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
elif command -v jq >/dev/null 2>&1; then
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
else
  tool_skip feature-leak "jq is not installed"
fi

# The page of web/: its forbidden words, its types, its size limits, its tests, and a second build in
# another folder that must give the same bytes (web/README.md). It is the only step that needs Node.
if [ ! -f web/package.json ]; then
  skip web "no web/package.json"
elif ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  tool_skip web "node or npm is not installed"
else
  step web
  cargo run --locked -p xtask -- web-build --check || fail web
  # Without a Chrome the build skips the test of the page in a browser, and the rest of it counts.
  node web/test/chrome.mjs || tool_skip web "Chrome is not installed, so no browser tested the page"
fi

if [ -n "$tool_skips" ]; then
  echo "check.sh: PASS ${result_sha} tool-skips=${tool_skips}"
else
  echo "check.sh: PASS ${result_sha}"
fi
