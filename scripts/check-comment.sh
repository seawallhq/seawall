#!/usr/bin/env bash
# check-comment.sh <file>
#
# Checks a review record or a pull request comment before it is posted. A comment on a public repository is
# published at once, so it gets the scans that scripts/check.sh gives every tracked file. A review record is a
# file of the task's round folder (AGENTS.md rule 3) and gets the same scans. In order:
#   1. gitleaks dir with the repository's .gitleaks.toml finds no secret.
#   2. python3 scripts/check_docs.py --comment finds no local absolute path and no AI attribution line.
#   3. The file has at most 65,536 characters, GitHub's limit for a comment body.
# Every task step that posts a record or a comment runs it first: the runner's steps, scripts/rebase-clean.sh and the
# manual flow of the global task skill.
#
# The last line is the result, with its exit code:
#   check-comment: OK                                                  0
#   check-comment: REFUSED <secret|local-path|ai-attribution|too-long> 1
#   check-comment: ERROR <reason>                                      2  no gitleaks, an unreadable file
set -uo pipefail

MAX_CHARS=65536
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 2

result() {
  echo "check-comment: $2"
  exit "$1"
}

[ $# -eq 1 ] || result 2 "ERROR usage: check-comment.sh <file>"
file="$1"
[ -f "$file" ] && [ -r "$file" ] || result 2 "ERROR unreadable file $file"
command -v gitleaks >/dev/null 2>&1 || result 2 "ERROR gitleaks is not installed"
command -v python3 >/dev/null 2>&1 || result 2 "ERROR python3 is not installed"

# 1. Secrets. --exit-code 3 tells a finding apart from a gitleaks error, which exits 1.
gitleaks dir --no-banner --redact --exit-code 3 --config "$root/.gitleaks.toml" "$file" >&2
status=$?
case "$status" in
  0) ;;
  3) result 1 "REFUSED secret" ;;
  *) result 2 "ERROR gitleaks exited $status" ;;
esac

# 2. Local paths and AI attribution.
out="$(python3 "$root/scripts/check_docs.py" --comment "$file")"
status=$?
case "$status" in
  0) ;;
  1)
    printf '%s\n' "$out" >&2
    if grep -q ': local path: ' <<<"$out"; then
      result 1 "REFUSED local-path"
    fi
    result 1 "REFUSED ai-attribution"
    ;;
  *) result 2 "ERROR check_docs.py exited $status" ;;
esac

# 3. The size, in characters as GitHub counts them.
chars="$(python3 -c 'import sys; print(len(open(sys.argv[1], encoding="utf-8").read()))' "$file")" ||
  result 2 "ERROR unreadable file $file"
[ "$chars" -le "$MAX_CHARS" ] || result 1 "REFUSED too-long"
result 0 "OK"
