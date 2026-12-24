#!/usr/bin/env bash
# Tests that scripts/check.sh connects cargo to the runner "xtask test-run", so that a test that runs
# twice fails the run and no test is lost. The fault it finds: check.sh does not pass the runner on, or
# passes the wrong mode, and a double run passes.
# The real check.sh and the real xtask run in a temporary repository. The stand-in cargo starts the runner
# that check.sh sets on a stand-in test binary, whose test "shared" is in both builds and whose test
# "feature_only" needs a feature. The other tools are stand-ins that return at once.
set -uo pipefail

root="$(git rev-parse --show-toplevel)" || exit 1

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

work="$(mktemp -d "${TMPDIR:-/tmp}/check-twice.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
stand_ins="$work/stand-ins"
mkdir -p "$stand_ins" "$work/tmp"

# Only the output of the stand-in "cargo build" names this copy of xtask, so a guessed path fails run 1.
built="$(cd "$root" && cargo build --locked -q -p xtask --message-format=json-render-diagnostics |
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')" || exit 1
cp "$built" "$work/xtask" || exit 1

for cmd in shellcheck gitleaks jq; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$stand_ins/$cmd"
done
printf '#!/usr/bin/env bash\necho "host: stand-in"\n' >"$stand_ins/rustc"

# The stand-in cargo. With IGNORE_RUNNER, it starts the test binary directly.
cat >"$stand_ins/cargo" <<'STAND_IN'
#!/usr/bin/env bash
runner=()
if [ "$1" = --config ]; then
  list="${2#target.stand-in.runner=[}"
  IFS=, read -r -a runner <<<"$(printf '%s' "${list%]}" | tr -d "'")"
  shift 2
fi
test=""
build=normal
for word in "$@"; do
  case "$word" in
    build) printf '{"reason":"compiler-artifact","executable":"%s"}\n' "$XTASK" ;;
    test | t) test=1 ;;
    --features) build=feature ;;
  esac
done
[ -n "$test" ] || exit 0
export CARGO_PKG_NAME=pkg BUILD="$build"
binary="$(dirname "$0")/bin-0123456789abcdef"
if [ "${#runner[@]}" -eq 0 ] || [ -n "${IGNORE_RUNNER:-}" ]; then
  exec "$binary"
fi
exec "${runner[@]}" "$binary"
STAND_IN

# The stand-in test binary. It writes "<build> <test>" to RAN for each test that it runs.
cat >"$stand_ins/bin-0123456789abcdef" <<'STAND_IN'
#!/usr/bin/env bash
tests=(shared)
[ "$BUILD" = normal ] || tests+=(feature_only)
if [ "${1:-}" = --list ]; then
  printf '%s: test\n' "${tests[@]}"
  exit 0
fi
for name in "${tests[@]}"; do
  case " $* " in
    *" --skip $name "*) ;;
    *) echo "$BUILD $name" >>"$RAN" ;;
  esac
done
STAND_IN
chmod +x "$stand_ins"/*

repo="$work/repo"
mkdir -p "$repo/scripts"
printf 'raise SystemExit(0)\n' >"$repo/scripts/check_docs.py"
printf '[workspace]\n' >"$repo/Cargo.toml"
git -C "$repo" init -q -b main
git -C "$repo" config --local user.email "test@example.com"
git -C "$repo" config --local user.name "check-twice test"
git -C "$repo" config --local commit.gpgsign false

failures=0
report() {
  echo "FAIL check twice ($1): $2"
  printf '%s\n' "$output" | sed 's/^/  | /'
  failures=$((failures + 1))
}

# run_check: commits the check.sh of the repository, runs it and sets status, output, last and ran.
run_check() {
  git -C "$repo" add -A
  git -C "$repo" commit -q --allow-empty -m "chore: a check.sh"
  : >"$work/ran"
  output="$(cd "$repo" && PATH="$stand_ins:$PATH" RAN="$work/ran" TMPDIR="$work/tmp" \
    XTASK="$work/xtask" bash scripts/check.sh 2>&1)"
  status=$?
  last="$(printf '%s\n' "$output" | tail -n 1)"
  ran="$(cat "$work/ran")"
}

# plant <line> <new line> <before|after>: check.sh with one more line next to the given one.
plant() {
  LINE="$1" NEW="$2" WHERE="$3" awk '
    $0 == ENVIRON["LINE"] {
      found++
      if (ENVIRON["WHERE"] == "before") { print ENVIRON["NEW"]; print } else { print; print ENVIRON["NEW"] }
      next
    }
    { print }
    END { exit found == 1 ? 0 : 1 }' "$root/scripts/check.sh" >"$repo/scripts/check.sh" || {
    echo "FAIL check twice: check.sh does not have this line exactly once: $1"
    exit 1
  }
}

# Run 1: the unchanged check.sh. The shared test runs once, in the build that ships.
cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
run_check
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
want_ran="$(printf 'normal shared\nfeature feature_only')"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ] || [ "$ran" != "$want_ran" ]; then
  report unchanged "exit $status, last line '$last', want '$want', and these tests ran: $ran"
fi
if [ -n "$(ls -A "$work/tmp")" ]; then
  report unchanged "check.sh left a temporary folder: $(ls -A "$work/tmp")"
fi

# Run 2: a second plain cargo test, first in the step test, then after the step test-ranges.
plant "  cargo test --workspace --locked || fail test" "  cargo test --locked -p pkg || fail test" after
run_check
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL test" ] ||
  [[ "$output" != *"xtask: pkg bin shared runs twice"* ]]; then
  report "a second run in the step test" "exit $status, last line '$last', want 'check.sh: FAIL test' and the name of the test"
fi
plant "# No manifest may turn test-ranges on, so a normal build never has the hooks: no dependency entry" \
  "cargo -q t || fail planted" before
run_check
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL planted" ] ||
  [[ "$output" != *"xtask: pkg bin shared runs twice"* ]]; then
  report "a second run after test-ranges" "exit $status, last line '$last', want 'check.sh: FAIL planted' and the name of the test"
fi

# Run 3: a cargo that does not use the runner records no test.
cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
export IGNORE_RUNNER=1
run_check
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL test" ] ||
  [[ "$output" != *"no test was recorded"* ]]; then
  report "a cargo without the runner" "exit $status, last line '$last', want 'check.sh: FAIL test' for the empty ledger"
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
echo "test_check_twice: ok"
