#!/usr/bin/env bash
# PreToolUse hook for shell commands. It denies commands that bypass the merge gate.
# It reads the hook input as JSON on stdin and checks only commands whose word is git or gh.
# It is a guard against mistakes, not a security boundary.
set -uo pipefail

input="$(cat)"
cmd="$(jq -r '.tool_input.command // ""' <<<"$input")"

deny() {
  jq -n --arg reason "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: $reason}}'
  exit 0
}

# Split the command line into simple commands at ;, &&, || and |.
while IFS= read -r part; do
  # Drop leading spaces and environment assignments.
  part="$(sed -E 's/^[[:space:]]*//; s/^([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*//' <<<"$part")"
  word="${part%% *}"
  case "$word" in
    git)
      if grep -Eq '(^|[[:space:]])push([[:space:]]|$)' <<<"$part"; then
        grep -Eq -- '--no-verify' <<<"$part" && deny "git push --no-verify bypasses the pre-push hook (AGENTS.md rule 9)."
        grep -Eq '(^|[[:space:]:])(refs/heads/)?main([[:space:]]|$)' <<<"$part" && deny "Never push to main (AGENTS.md rule 9)."
      fi
      if grep -Eq '(^|[[:space:]])config([[:space:]]|$)' <<<"$part" && grep -Eq 'core\.hooksPath' <<<"$part"; then
        grep -Eq -- '--get|--list|(^|[[:space:]])-l([[:space:]]|$)' <<<"$part" || deny "Change core.hooksPath only through scripts/setup-hooks.sh (AGENTS.md rule 9)."
      fi
      ;;
    gh)
      grep -Eq '(^|[[:space:]])pr[[:space:]]+merge([[:space:]]|$)' <<<"$part" && deny "Merge only with scripts/merge.sh (AGENTS.md rule 8)."
      if grep -Eq '(^|[[:space:]])api([[:space:]]|$)' <<<"$part"; then
        grep -Eq 'pulls/[0-9]+/merge|mergePullRequest|enablePullRequestAutoMerge' <<<"$part" && deny "Merge only with scripts/merge.sh (AGENTS.md rule 8)."
      fi
      ;;
  esac
done < <(sed -E 's/(\|\||&&|;|\|)/\n/g' <<<"$cmd")

exit 0
