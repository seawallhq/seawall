#!/usr/bin/env bash
# Tests the step web of scripts/check.sh in temporary repositories that hold web/package.json. Without
# node on PATH, the step is a tool skip in the result line. With node and npm, a failing
# `xtask web-build --check` fails check.sh, and a build that passes without a Chrome is a tool skip. PATH
# holds only the real bash and git, and stand-ins for the other commands. The repositories have no
# Cargo.toml, specs/suite.json or scripts/tests/*.sh, so the other steps skip or run nothing.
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

# new_tools <dir>: a PATH folder with the real bash and git, and stand-ins that return at once.
new_tools() {
  mkdir -p "$1"
  ln -s "$bash_path" "$1/bash"
  ln -s "$git_path" "$1/git"
  for cmd in gitleaks shellcheck python3; do
    stand_in "$1/$cmd" "exit 0"
  done
}

# stand_in <file> <line>: a script of one line.
stand_in() {
  printf '#!%s\n%s\n' "$bash_path" "$2" >"$1"
  chmod +x "$1"
}

# run_check <tools>: runs check.sh with that PATH only and sets status and last.
run_check() {
  local output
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

# Case 1: no node. The step is a tool skip, so the result line is not a clean PASS.
new_tools "$work/no-node"
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD) tool-skips=web"
run_check "$work/no-node"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  echo "FAIL check web (no node): exit $status, last line '$last', want '$want'"
  failures=$((failures + 1))
fi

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

# Case 3: the build passes, and web/test/chrome.mjs finds no Chrome. The page was not tested in a browser,
# so the result line is not a clean PASS.
new_tools "$work/no-chrome"
stand_in "$work/no-chrome/node" "[ \"\$*\" != web/test/chrome.mjs ]"
stand_in "$work/no-chrome/npm" "exit 0"
stand_in "$work/no-chrome/cargo" "exit 0"
run_check "$work/no-chrome"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  echo "FAIL check web (no Chrome): exit $status, last line '$last', want '$want'"
  failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
echo "test_check_web: ok"
