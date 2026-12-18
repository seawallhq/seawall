# Code review: TEST-2332

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #17 at head `c79ab24e627fbf16e25f84c29496a05efc406182`. The instructions that the forked run received name "high effort" and four finder angles; they ask for no subagents, and one agent ran every angle. The repository has no CLAUDE.md file, so the conventions angle checked only the user-level instructions and found nothing.

## Output

```json
[
  {
    "file": "scripts/merge.sh",
    "line": 8,
    "summary": "The header comment of scripts/merge.sh says that --dry-run runs every check, finds out whether main has GitHub's merge queue, and prints the merge command, but it does not say that with GitHub's merge queue the dry run now also refuses when the repository does not allow auto-merge. The change adds that refusal at lines 562-574 and documents it in AGENTS.md rule 8, but not in the script's own usage comment. Fix: add \"and, with GitHub's merge queue, whether the repository allows auto-merge\" to the --dry-run sentence.",
    "failure_scenario": "A coordinator reads only the script header to learn what --dry-run checks, runs it on a repository with a merge queue and auto-merge off, and gets a REFUSE line that the header does not mention. Nothing breaks; the comment is incomplete.",
    "severity": "nit"
  }
]
```

## Triage

*   [nit] scripts/merge.sh line 8, header comment on `--dry-run`: fix. The fix is trivial and clearly right: one clause in a comment, with no change in behavior. The diff review round 1 raised the same point as a P3 and deferred it to [followups.md](followups.md). This fix closes that follow-up, and it gets the fix-diff round of AGENTS.md rule 16.

Evidence for the review: `bash scripts/tests/test_merge_queue.sh` at the head ends with `test_merge_queue: ok (26 cases)`. The new check runs only on the queue path, after the `mergeQueue` parse, through `refuse_now`, before the `--dry-run` exit and before `gh pr merge`. `start_case` removes `GH_STATE`, so the `auto_merge` state file does not leak between cases.

Blocking issues: none
