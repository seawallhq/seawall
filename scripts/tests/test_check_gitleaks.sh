#!/usr/bin/env bash
# Tests that the gitleaks step of scripts/check.sh scans only the history of HEAD, in a temporary
# repository: a finding on another local branch does not fail check.sh, and a finding in the history of
# HEAD, removed from the working tree by a later commit, still does. The real gitleaks runs. The stand-in
# commands shellcheck, uv and node, and stand-in scripts for the docs and runner steps, return at once. The
# temporary repository has no pyproject.toml, ui/package.json or scripts/tests/*.sh, so the other steps
# skip or run nothing.
set -uo pipefail

# The temporary repository has no shell tests, so the inner check.sh never runs this test again. This guard
# is a safety net.
if [ -n "${CHECK_GITLEAKS_TEST:-}" ]; then
  exit 0
fi
export CHECK_GITLEAKS_TEST=1

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "test_check_gitleaks: SKIP gitleaks is not installed"
  exit 0
fi

root="$(git rev-parse --show-toplevel)" || exit 1

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

work="$(mktemp -d "${TMPDIR:-/tmp}/check-gitleaks.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
stand_ins="$work/stand-ins"
mkdir -p "$stand_ins"
for cmd in shellcheck uv node; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$stand_ins/$cmd"
  chmod +x "$stand_ins/$cmd"
done

# The secret is put together at run time, so this file holds no string that gitleaks flags.
key_id="AKIA""QXZ7WRT2VKP5MB3N"
secret="aws_access_key_id = $key_id"

failures=0

# new_repo <dir>: a repository whose main branch holds check.sh and the stand-in scripts.
new_repo() {
  local repo="$1"
  mkdir -p "$repo/scripts/tests/task-runner"
  cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
  printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/tests/task-runner/test_task_runner.sh"
  printf 'raise SystemExit(0)\n' >"$repo/scripts/check_docs.py"
  git -C "$repo" init -q -b main
  git -C "$repo" config --local user.email "test@example.com"
  git -C "$repo" config --local user.name "check-gitleaks test"
  git -C "$repo" config --local commit.gpgsign false
  git -C "$repo" add -A
  git -C "$repo" commit -q -m "chore: stand-ins"
}

# run_check <repo>: runs check.sh in the repository and sets status and last.
run_check() {
  local output
  output="$(cd "$1" && PATH="$stand_ins:$PATH" bash scripts/check.sh 2>&1)"
  status=$?
  last="$(printf '%s\n' "$output" | tail -n 1)"
}

# Case 1: the finding is on another local branch. check.sh on main passes.
repo="$work/other-branch"
new_repo "$repo"
git -C "$repo" checkout -q -b other
printf '%s\n' "$secret" >"$repo/config.ini"
git -C "$repo" add config.ini
git -C "$repo" commit -q -m "chore: add a secret"
git -C "$repo" checkout -q main
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
run_check "$repo"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  echo "FAIL check gitleaks (other branch): exit $status, last line '$last', want '$want'"
  failures=$((failures + 1))
fi

# Case 2: the finding is in the history of HEAD only. A later commit removed it from the working tree.
repo="$work/this-branch"
new_repo "$repo"
printf '%s\n' "$secret" >"$repo/config.ini"
git -C "$repo" add config.ini
git -C "$repo" commit -q -m "chore: add a secret"
git -C "$repo" rm -q config.ini
git -C "$repo" commit -q -m "chore: remove the secret"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (this branch): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi
echo "test_check_gitleaks: ok"
