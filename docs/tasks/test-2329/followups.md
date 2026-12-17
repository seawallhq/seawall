# Follow-ups: TEST-2329

*   [P2] From spec review round 1: `.claude/hooks/guard-bash.sh` denies `gh pr merge` and the `gh api` mutations `mergePullRequest` and `enablePullRequestAutoMerge`, but not `enqueuePullRequest`, which adds a pull request to GitHub's merge queue outside `scripts/merge.sh`. Add it to the guard's `gh api` pattern, to the denied list in AGENTS.md "Enforcement", and to the guard's shell test if one exists.
