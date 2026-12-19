#!/usr/bin/env bash
# Tests scripts/check-comment.sh, the check that every task step runs on a pull request comment before it posts
# it: a secret, a local absolute path, an AI attribution line and a body over 65,536 characters are refused,
# and a missing gitleaks or an unreadable file is an error. The test builds each secret and path at run time,
# so this file holds none.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/check-comment.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-comment-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT

failures=0
# expect <name> <file> <exit code> <last line>: runs the check and compares the result.
expect() {
  local name="$1" file="$2" want_code="$3" want_line="$4" out code
  out="$(bash "$script" "$file" 2>/dev/null)"
  code=$?
  if [ "$code" != "$want_code" ] || [ "$(tail -n 1 <<<"$out")" != "$want_line" ]; then
    echo "FAIL check-comment ($name): exit $code, last line '$(tail -n 1 <<<"$out")', want $want_code '$want_line'"
    failures=$((failures + 1))
  fi
}

lgtm='[✅ LGTM]'
printf '## Diff review round 1\n\nReviewed head: %040d\n\n%s\n\n### Triage\n\nNone.\n\nFinal verdict: LGTM\n' 0 "$lgtm" \
  >"$tmp/clean.md"
expect "a clean round" "$tmp/clean.md" 0 "check-comment: OK"

{
  cat "$tmp/clean.md"
  printf 'token = "%s%s"\n' "ghp_" "1234567890abcdefghijABCDEFGHIJ123456"
} >"$tmp/secret.md"
expect "a secret" "$tmp/secret.md" 1 "check-comment: REFUSED secret"

{
  cat "$tmp/clean.md"
  printf 'The log is in /%s/someone/x.log.\n' Users
} >"$tmp/path.md"
expect "a local absolute path" "$tmp/path.md" 1 "check-comment: REFUSED local-path"

{
  cat "$tmp/clean.md"
  printf '%s with a tool\n' "Generated"
} >"$tmp/attribution.md"
expect "an AI attribution line" "$tmp/attribution.md" 1 "check-comment: REFUSED ai-attribution"

python3 -c 'print("## Code review\n\n" + "é" * 65536)' >"$tmp/long.md"
expect "a body over 65,536 characters" "$tmp/long.md" 1 "check-comment: REFUSED too-long"
python3 -c 'import sys; sys.stdout.write("é" * 65536)' >"$tmp/limit.md"
expect "a body of exactly 65,536 characters" "$tmp/limit.md" 0 "check-comment: OK"

expect "an unreadable file" "$tmp/missing.md" 2 "check-comment: ERROR unreadable file $tmp/missing.md"

# No gitleaks on PATH: only the tools that the script needs besides it.
mkdir -p "$tmp/bin"
for tool in bash python3 dirname grep cat tail; do
  ln -s "$(command -v "$tool")" "$tmp/bin/$tool"
done
out="$(PATH="$tmp/bin" "$tmp/bin/bash" "$script" "$tmp/clean.md" 2>/dev/null)"
code=$?
if [ "$code" != 2 ] || [ "$(tail -n 1 <<<"$out")" != "check-comment: ERROR gitleaks is not installed" ]; then
  echo "FAIL check-comment (no gitleaks): exit $code: $out"
  failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || exit 1
echo "test_check_comment: ok"
