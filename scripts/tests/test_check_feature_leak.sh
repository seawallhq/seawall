#!/usr/bin/env bash
# Tests the steps test-faults and feature-leak of scripts/check.sh on small temporary workspaces. A
# feature of the same name can pass test-ranges or test-faults on. A dependency entry, the default
# feature or the other one of the two features cannot turn one on. The real cargo metadata and the real
# jq run. The stand-in cargo prints the real version, keeps each other command in a log and runs none. The stand-ins for
# gitleaks, shellcheck and the docs step return at once. The workspaces have no deny.toml,
# specs/suite.json or scripts/tests/*.sh, so those steps skip or run nothing.
set -uo pipefail

# The workspaces have no shell tests, so the inner check.sh never runs this test again. This guard is a
# safety net.
if [ -n "${CHECK_FEATURE_LEAK_TEST:-}" ]; then
  exit 0
fi
export CHECK_FEATURE_LEAK_TEST=1

if ! command -v jq >/dev/null 2>&1; then
  echo "test_check_feature_leak: SKIP jq is not installed"
  exit 0
fi

die() {
  echo "test_check_feature_leak: FAIL $*"
  exit 1
}

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# shellcheck source=scripts/lib/git-env.sh
. "$root/scripts/lib/git-env.sh"
# Inside the pre-push hook, the GIT_* variables point at the real repository.
clear_git_repo_env || die "clearing the git variables"

REAL_CARGO="$(command -v cargo)" || die "cargo is not installed"
work="$(mktemp -d "${TMPDIR:-/tmp}/check-leak.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
CALLS_LOG="$work/cargo.log"
export REAL_CARGO CALLS_LOG

stand_ins="$work/stand-ins"
mkdir -p "$stand_ins" || die "making the stand-ins"
for cmd in gitleaks shellcheck; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$stand_ins/$cmd" || die "writing $cmd"
done
cat >"$stand_ins/cargo" <<'EOF' || die "writing cargo"
#!/usr/bin/env bash
# check.sh gives each cargo test the runner ['<xtask>','test-run','<ledger>','<mode>'], and fails when
# the ledger stays empty.
if [ "$1" = --config ]; then
  IFS="'" read -r -a runner <<<"$2"
  echo recorded >>"${runner[5]}"
  shift 2
fi
case "$1" in
  metadata | --version) exec "$REAL_CARGO" "$@" ;;
  build) printf '{"executable":"%s"}\n' "$0" ;;
esac
printf '%s\n' "$*" >>"$CALLS_LOG"
[ "$*" != "${FAILING_CALL:-}" ]
EOF
chmod +x "$stand_ins"/* || die "making the stand-ins executable"

clippy_command="clippy --locked --all-targets -p gateway --features gateway/test-faults -- -D warnings"
test_command="test --locked -p gateway --features gateway/test-faults"

# new_workspace <dir> <default> <test-ranges> <test-faults> <tables>: a workspace with the crate
# gateway, whose three features have these values, and the crate user, whose manifest ends with the
# tables. All of it is committed.
new_workspace() {
  local repo="$1" crate
  mkdir -p "$repo/scripts" || return 1
  cp "$root/scripts/check.sh" "$repo/scripts/check.sh" || return 1
  cp "$root/rust-toolchain.toml" "$repo/rust-toolchain.toml" || return 1
  printf 'raise SystemExit(0)\n' >"$repo/scripts/check_docs.py" || return 1
  printf '[workspace]\nmembers = ["gateway", "user"]\nresolver = "3"\n' >"$repo/Cargo.toml" || return 1
  for crate in gateway user; do
    mkdir -p "$repo/$crate/src" || return 1
    : >"$repo/$crate/src/lib.rs" || return 1
    printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\n\n' "$crate" \
      >"$repo/$crate/Cargo.toml" || return 1
  done
  printf '[features]\ndefault = %s\ntest-ranges = %s\ntest-faults = %s\n' "$2" "$3" "$4" \
    >>"$repo/gateway/Cargo.toml" || return 1
  printf '%s\n' "$5" >>"$repo/user/Cargo.toml" || return 1
  (cd "$repo" && "$REAL_CARGO" generate-lockfile --offline --quiet) || return 1
  git -C "$repo" init -q -b main || return 1
  git -C "$repo" config --local user.email "test@example.com" || return 1
  git -C "$repo" config --local user.name "check-feature-leak test" || return 1
  git -C "$repo" config --local commit.gpgsign false || return 1
  git -C "$repo" add -A || return 1
  git -C "$repo" commit -q -m "chore: a workspace"
}

# run_check <repo>: runs check.sh in the workspace and sets status, output and last.
run_check() {
  : >"$CALLS_LOG" || die "clearing the log"
  output="$(cd "$1" && PATH="$stand_ins:$PATH" bash scripts/check.sh 2>&1)"
  status=$?
  last="$(printf '%s\n' "$output" | tail -n 1)"
}

failures=0

# report <case> <want>: counts a failed case and prints the output of its run.
report() {
  echo "FAIL check feature leak ($1): exit $status, last line '$last', want $2"
  printf '%s\n' "$output" | sed 's/^/  /'
  failures=$((failures + 1))
}

# Only features of the same name name the two. check.sh passes, and the step test-faults ran clippy
# and then the tests.
repo="$work/clean"
new_workspace "$repo" '[]' '[]' '[]' '[dependencies]
gateway = { path = "../gateway" }

[features]
test-ranges = ["gateway/test-ranges"]
test-faults = ["gateway/test-faults"]' || die "making the clean workspace"
run_check "$repo"
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  report "features of the same name" "'$want'"
fi
ran="$(grep -F -- '--features gateway/test-faults' "$CALLS_LOG")"
if [ "$ran" != "$clippy_command
$test_command" ]; then
  report "the commands of test-faults" "clippy, then the tests, and got: $ran"
fi

# A failure of either command fails the step.
for command in "$clippy_command" "$test_command"; do
  export FAILING_CALL="$command"
  run_check "$repo"
  unset FAILING_CALL
  if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL test-faults" ]; then
    report "a failure of cargo $command" "non-zero and 'check.sh: FAIL test-faults'"
  fi
done

# leak <case> <new_workspace arguments after the folder>: check.sh fails because of the query, and not
# because of a manifest that cargo refuses.
leaks=0
leak() {
  local name="$1"
  shift
  leaks=$((leaks + 1))
  repo="$work/leak-$leaks"
  new_workspace "$repo" "$@" || die "making the workspace of: $name"
  run_check "$repo"
  if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL feature-leak" ] ||
    ! grep -qx false <<<"$output" || grep -q '^error:' <<<"$output"; then
    report "$name" "non-zero, 'false' and 'check.sh: FAIL feature-leak'"
  fi
}

for hook in test-ranges test-faults; do
  entry="gateway = { path = \"../gateway\", features = [\"$hook\"] }"
  leak "$hook in a dependency" '[]' '[]' '[]' "[dependencies]
$entry"
  leak "$hook in a dev-dependency of one platform" '[]' '[]' '[]' "[target.'cfg(windows)'.dev-dependencies]
$entry"
  leak "$hook in a build dependency" '[]' '[]' '[]' "[build-dependencies]
$entry"
  leak "$hook in default" "[\"$hook\"]" '[]' '[]' ""
done
leak "test-ranges in test-faults" '[]' '[]' '["test-ranges"]' ""
leak "test-faults in test-ranges" '[]' '["test-faults"]' '[]' ""

if [ "$failures" -ne 0 ]; then
  exit 1
fi
echo "test_check_feature_leak: OK"
