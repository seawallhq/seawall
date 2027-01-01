#!/usr/bin/env bash
# Tests the step web and the tool check of scripts/check.sh in temporary repositories that hold
# web/package.json. A missing or wrong tool ends the run before the first step, and the output names each
# one. With node and npm, a failing `xtask web-build --check` fails check.sh. PATH holds only the real bash,
# git, sed and the commands of the step shellcheck, and stand-ins for the other commands. The repositories have no Cargo.toml,
# specs/suite.json or scripts/tests/*.sh, so the other steps skip or run nothing.
set -uo pipefail

root="$(git rev-parse --show-toplevel)" || exit 1

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

work="$(mktemp -d "${TMPDIR:-/tmp}/check-web.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
bash_path="$(command -v bash)" || exit 1
git_path="$(command -v git)" || exit 1
sed_path="$(command -v sed)" || exit 1

# new_tools <dir>: a PATH folder with the real commands, and stand-ins that return at once.
new_tools() {
  mkdir -p "$1"
  ln -s "$bash_path" "$1/bash"
  ln -s "$git_path" "$1/git"
  ln -s "$sed_path" "$1/sed"
  for cmd in cat grep mktemp rm sort tr wc; do
    ln -s "$(command -v "$cmd")" "$1/$cmd"
  done
  for cmd in gitleaks shellcheck python3; do
    stand_in "$1/$cmd" "exit 0"
  done
}

# stand_in <file> <line>: a script of one line.
stand_in() {
  printf '#!%s\n%s\n' "$bash_path" "$2" >"$1"
  chmod +x "$1"
}

# run_check <tools>: runs check.sh with that PATH only and sets status, output and last.
run_check() {
  output="$(cd "$repo" && PATH="$1" bash scripts/check.sh 2>&1)"
  status=$?
  last="$(printf '%s\n' "$output" | tail -n 1)"
}

repo="$work/repo"
mkdir -p "$repo/scripts" "$repo/web"
cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
printf '{}\n' >"$repo/web/package.json"
git -C "$repo" init -q -b main
git -C "$repo" config --local user.email "test@example.com"
git -C "$repo" config --local user.name "check-web test"
git -C "$repo" config --local commit.gpgsign false
git -C "$repo" add -A
git -C "$repo" commit -q -m "chore: a page"

failures=0

# refused <case> <line>...: the tool check ended the run before the first step and printed each line.
refused() {
  local name=$1 line
  shift
  if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL tools" ] || [ "$(grep '^==> ' <<<"$output")" != "==> tools" ]; then
    echo "FAIL check web ($name): exit $status, last line '$last', want 'check.sh: FAIL tools' before the first step"
    failures=$((failures + 1))
  fi
  for line in "$@"; do
    grep -qxF "$line" <<<"$output" || {
      echo "FAIL check web ($name): no line '$line' in: $output"
      failures=$((failures + 1))
    }
  done
}

# Case 1: no node.
new_tools "$work/no-node"
run_check "$work/no-node"
refused "no node" "tools: node: needed any version, found none"

# Case 2: node and npm are there, and the build of the page fails.
new_tools "$work/node"
stand_in "$work/node/node" "exit 0"
stand_in "$work/node/npm" "exit 0"
stand_in "$work/node/cargo" "echo \"\$*\" >\"$work/cargo-args\"; exit 1"
run_check "$work/node"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL web" ]; then
  echo "FAIL check web (failing build): exit $status, last line '$last', want non-zero and 'check.sh: FAIL web'"
  failures=$((failures + 1))
fi
args="$(cat "$work/cargo-args" 2>/dev/null)"
if [ "$args" != "run --locked -p xtask -- web-build --check" ]; then
  echo "FAIL check web (failing build): cargo got '$args'"
  failures=$((failures + 1))
fi

# Case 3: web/test/chrome.mjs finds no Chrome, so no browser could test the page.
new_tools "$work/no-chrome"
stand_in "$work/no-chrome/node" "[ \"\$*\" != web/test/chrome.mjs ]"
stand_in "$work/no-chrome/npm" "exit 0"
stand_in "$work/no-chrome/cargo" "exit 0"
run_check "$work/no-chrome"
refused "no Chrome" "tools: Chrome: needed any version, found none"

# Case 4: several wrong tools. SEAWALL_ZIG names a zig of another version than the pin, and shellcheck is
# missing. Both are named, and the path of the zig is not.
mkdir -p "$repo/crates/xtask/src"
echo 'const ZIG_VERSION: &str = "9.8.7";' >"$repo/crates/xtask/src/cli.rs"
new_tools "$work/several"
rm -f "$work/several/shellcheck"
stand_in "$work/several/node" "exit 0"
stand_in "$work/several/npm" "exit 0"
stand_in "$work/other-zig" "echo 9.8.6"
export SEAWALL_ZIG="$work/other-zig"
run_check "$work/several"
refused "several wrong tools" "tools: shellcheck: needed any version, found none" \
  "tools: zig: needed 9.8.7, found 9.8.6 (install it, or set SEAWALL_ZIG to its path)"
if [[ "$output" == *"$work/other-zig"* ]]; then
  echo "FAIL check web (several wrong tools): the output holds the path of SEAWALL_ZIG"
  failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
echo "test_check_web: ok"
