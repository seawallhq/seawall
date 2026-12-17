#!/usr/bin/env bash
# Tests .claude/hooks/guard-bash.sh with sample commands.
set -uo pipefail
root="$(git rev-parse --show-toplevel)"
guard="$root/.claude/hooks/guard-bash.sh"
failures=0

expect() {
  local want="$1" cmd="$2" out got
  out="$(jq -n --arg c "$cmd" '{tool_input: {command: $c}}' | bash "$guard")"
  if grep -q '"deny"' <<<"$out"; then got=deny; else got=allow; fi
  if [ "$got" != "$want" ]; then
    echo "FAIL guard: want $want, got $got: $cmd"
    failures=$((failures + 1))
  fi
}

expect deny  'git push --no-verify origin task/x'
expect deny  'git push origin main'
expect deny  'git push origin HEAD:refs/heads/main'
expect deny  'cd x && gh pr merge 12 --squash'
expect deny  'gh api repos/o/r/pulls/12/merge -X PUT'
expect deny  'git config core.hooksPath /tmp'
expect allow 'git push origin task/aid-12'
expect allow 'git commit -m "docs: explain why gh pr merge is blocked"'
expect allow 'grep -n "git push origin main" AGENTS.md'
expect allow 'scripts/merge.sh 12'
expect allow 'git config --get core.hooksPath'
expect allow 'git log --grep core.hooksPath'
expect deny  'git config --unset core.hooksPath'

if [ "$failures" -gt 0 ]; then
  echo "test_guard_bash: $failures failures"
  exit 1
fi
echo "test_guard_bash: ok"
