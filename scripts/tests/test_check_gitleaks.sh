#!/usr/bin/env bash
# Tests the gitleaks step of scripts/check.sh in temporary repositories. It scans only the history of
# HEAD: a finding on another local branch does not fail check.sh, and a finding in the history of HEAD,
# removed from the working tree by a later commit, still does. With the repository's .gitleaks.toml, the
# fixture allowlist hides a fake secret seawall-fixture-secret-<n> under crates/protocol/tests/fixtures/
# only, and never a real key on the same line, nor a real value whose rule match takes in the fake secret. The
# host-key allowlist hides a line "host-key SHA256:<43 chars>" in a record export
# docs/runs/<name>/evidence-<6 digits>.jsonl only, and never a generic key on another field of the same line.
# A reused pass still finds a secret in a file that Git ignores, and the failure removes the pass.
# The real gitleaks runs. The stand-in
# commands shellcheck and uv, and the stand-in script for the docs step, return at once. The
# temporary repository has no pyproject.toml, web/package.json, specs/suite.json or scripts/tests/*.sh, so the other steps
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
# With one of these, check.sh reuses no pass.
unset CI SEAWALL_CHECK_FRESH

work="$(mktemp -d "${TMPDIR:-/tmp}/check-gitleaks.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
stand_ins="$work/stand-ins"
mkdir -p "$stand_ins"
for cmd in shellcheck uv; do
  printf '#!/usr/bin/env bash\necho 1.0\n' >"$stand_ins/$cmd"
  chmod +x "$stand_ins/$cmd"
done

# The secret is put together at run time, so this file holds no string that gitleaks flags.
key_id="AKIA""QXZ7WRT2VKP5MB3N"
secret="aws_access_key_id = $key_id"
# A line that the default rule curl-auth-user flags, whose matched text holds a fake fixture secret.
fake_user="admin:""seawall-fixture-secret-1"
fake_line="curl -u $fake_user https://example.invalid/"
# A line that curl-auth-user flags for a real -u value, with a fake fixture secret between curl and -u.
real_user="admin:""RealPassw0rdQ7"
mixed_line="curl -H 'X-Note: seawall-fixture-secret-1' -u $real_user https://example.invalid/"
# A record line whose plan block names a made-up host-key fingerprint of 43 characters, which the default rule
# generic-api-key flags.
host_key="SHA256:""Qm7Vx2Lp9Rt4Kc8Wn3Hz6Yb1Jf5Gd0SaUe7Xo2Ni4Mw"
host_key_block='"block":"seawall-plan 1\ntarget debian-planted\nhost-key '"$host_key"'\nplan p1\n"'
host_key_line="{$host_key_block}"
# The same record line with a made-up generic key on another field.
api_key="Zr8Tq2Wv""5Xn7Kp3Lm9Bc4Hd6Fj1Gs0Ya"
host_key_api_line="{$host_key_block,\"api_key\":\"$api_key\"}"

failures=0

# new_repo <dir>: a repository whose main branch holds check.sh and the stand-in scripts.
new_repo() {
  local repo="$1"
  mkdir -p "$repo/scripts"
  cp "$root/scripts/check.sh" "$repo/scripts/check.sh"
  printf 'raise SystemExit(0)\n' >"$repo/scripts/check_docs.py"
  git -C "$repo" init -q -b main
  git -C "$repo" config --local user.email "test@example.com"
  git -C "$repo" config --local user.name "check-gitleaks test"
  git -C "$repo" config --local commit.gpgsign false
  git -C "$repo" add -A
  git -C "$repo" commit -q -m "chore: stand-ins"
}

# run_check <repo>: runs check.sh in the repository and sets status, output and last.
run_check() {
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

# new_config_repo <dir>: new_repo with the repository's .gitleaks.toml.
new_config_repo() {
  new_repo "$1"
  cp "$root/.gitleaks.toml" "$1/.gitleaks.toml"
  git -C "$1" add .gitleaks.toml
  git -C "$1" commit -q -m "chore: the gitleaks configuration"
}

# commit_file <repo> <path> <line>: commits a file of one line on main.
commit_file() {
  mkdir -p "$(dirname "$1/$2")"
  printf '%s\n' "$3" >"$1/$2"
  git -C "$1" add "$2"
  git -C "$1" commit -q -m "test: add $2"
}

# Case 3: a real key on the same line as a fake fixture secret, in a fixture. check.sh fails.
repo="$work/fixture-key"
new_config_repo "$repo"
commit_file "$repo" crates/protocol/tests/fixtures/sshd/x "$secret seawall-fixture-secret-1"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (real key in a fixture): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 4: a flagged line whose match is a fake fixture secret, in a fixture. The allowlist hides it.
repo="$work/fixture-fake"
new_config_repo "$repo"
commit_file "$repo" crates/protocol/tests/fixtures/sshd/x "$fake_line"
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
run_check "$repo"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  echo "FAIL check gitleaks (fake secret in a fixture): exit $status, last line '$last', want '$want'"
  failures=$((failures + 1))
fi

# Case 6: a fake fixture secret inside the match of a real -u value, in a fixture. check.sh fails, because
# the allowlist tests the captured secret and not the whole match.
repo="$work/fixture-mixed"
new_config_repo "$repo"
commit_file "$repo" crates/protocol/tests/fixtures/sshd/x "$mixed_line"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (fake secret inside a real match in a fixture): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 5: the same line outside the fixtures. check.sh fails, so the allowlist is what hides case 4.
repo="$work/fake-elsewhere"
new_config_repo "$repo"
commit_file "$repo" crates/protocol/tests/x "$fake_line"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (fake secret outside the fixtures): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 7: a host-key fingerprint in a record export under docs/runs/. The allowlist hides it.
repo="$work/runs-host-key"
new_config_repo "$repo"
commit_file "$repo" docs/runs/demo/evidence-000001.jsonl "$host_key_line"
want="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
run_check "$repo"
if [ "$status" -ne 0 ] || [ "$last" != "$want" ]; then
  echo "FAIL check gitleaks (host key in a record export): exit $status, last line '$last', want '$want'"
  failures=$((failures + 1))
fi

# Case 8: the same line with a generic key on another field, in a record export. check.sh fails, so the
# allowlist hides only the fingerprint.
repo="$work/runs-api-key"
new_config_repo "$repo"
commit_file "$repo" docs/runs/demo/evidence-000001.jsonl "$host_key_api_line"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (generic key next to a host key in a record export): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 9: the host-key line of case 7 outside docs/runs/. check.sh fails, so the allowlist is what hides
# case 7.
repo="$work/host-key-elsewhere"
new_config_repo "$repo"
commit_file "$repo" docs/other/evidence-000001.jsonl "$host_key_line"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (host key outside docs/runs): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 10: the host-key line of case 7 under docs/runs/<name>/ in a file that is not a record export. check.sh
# fails, so the allowlist path takes in only the file name evidence-<6 digits>.jsonl.
repo="$work/host-key-not-export"
new_config_repo "$repo"
commit_file "$repo" docs/runs/demo/notes.jsonl "$host_key_line"
run_check "$repo"
if [ "$status" -eq 0 ] || [ "$last" != "check.sh: FAIL gitleaks" ]; then
  echo "FAIL check gitleaks (host key in another file under docs/runs): exit $status, last line '$last', want non-zero and 'check.sh: FAIL gitleaks'"
  failures=$((failures + 1))
fi

# Case 11: a reused pass. Only this repository has origin/main, without which check.sh stores no pass. The
# secret is in a file that Git ignores, so the tree stays clean and the pass still counts.
repo="$work/reused"
new_repo "$repo"
commit_file "$repo" .gitignore "ignored.ini"
git -C "$repo" update-ref refs/remotes/origin/main HEAD
pass="check.sh: PASS $(git -C "$repo" rev-parse HEAD)"
# expect <name> <last line> <reused or full>: runs check.sh in the repository.
expect() {
  local got=full
  run_check "$repo"
  ! grep -q "^check.sh: reuses the pass of " <<<"$output" || got=reused
  if [ "$last" != "$2" ] || [ "$got" != "$3" ]; then
    echo "FAIL check gitleaks ($1): $got run, last line '$last', want a $3 run and '$2'"
    failures=$((failures + 1))
  fi
}
expect "the first run" "$pass" full
expect "the second run" "$pass" reused
printf '%s\n' "$secret" >"$repo/ignored.ini"
expect "a secret before a reused pass" "check.sh: FAIL gitleaks" reused
rm -f "$repo/ignored.ini"
expect "the run after a failed reused pass" "$pass" full

if [ "$failures" -gt 0 ]; then
  exit 1
fi
echo "test_check_gitleaks: ok"
