# Code review: TEST-2377

Note: the `code-review` skill (`code-review medium 60`) ran forked and returned no review text. The output below comes from its instructions, run again at level medium on pull request #60 at head 833be3c882c14130e2bf68695aef4297b23dd239. The instruction text was read from the forked run's own prompt, which names high effort in its header (four finder angles, dedup, at most 10 findings); it was followed as written. The instructions call for four finder angles; they were all followed in this one agent, with no subagents. `gh pr diff 60` and its `gh api` fallback both failed with HTTP 406 because the pull request changes more than 300 files, so, as the instructions say, the review ran on the checked-out branch `task/test-2377`, whose HEAD is the pull request head, with `git diff origin/HEAD...HEAD`. The deleted `docs/tasks/test-*` record folders were read only for what they remove. The output held no local absolute path, so no path was replaced.

## Output

Could not read GitHub pull request 60: `gh pr diff 60` was refused or failed. This review is of the checked-out branch instead, which may not be that pull request.

```json
[
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 354,
    "summary": "The escalation list still tells the coordinator that contesting a P0 or P1 \"gives the checklist entry `Accepted by: coordinator`\", but this change moves every decision to the `## Coordinator decisions` comment (AGENTS.md rules 15 and 17, and line 356 of the same section). A coordinator who follows line 354 writes the line into the checklist in the round folder, where no reviewer and no check reads it. Fix: say that contesting it gives an entry with `Accepted by: coordinator` in a `## Coordinator decisions` comment.",
    "failure_scenario": "A runner escalates an open P1 after diff round 3; the coordinator contests it as line 354 says and writes `Accepted by: coordinator` in the round-folder checklist; the `(decision)` round finds no `## Coordinator decisions` entry, so by rule 17 the P1 is not recorded and the reviewer raises it again.",
    "severity": "nit"
  },
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 209,
    "summary": "Section 7 says the runner writes the code review to `code-review.md` in the round folder, but the runner writes `code-review.comment.md`, `code-review-continued.comment.md` and `followups-code-review.md` (task-runner.js CR_COMMENT, CR_CONTINUED, crFollowups). It happens whenever the coordinator looks for the runner's file after a `code-review` escalation. Fix: name the runner's three files in section 7 and keep `code-review.md` only for the manual steps.",
    "failure_scenario": "A run escalates in phase code-review with a refused comment; the coordinator opens `<round folder>/code-review.md` as section 7 says, finds nothing, and reruns the review instead of posting the file the runner already wrote.",
    "severity": "nit"
  },
  {
    "file": "scripts/rebase-clean.sh",
    "line": 118,
    "summary": "The round number counts every `## Diff review round ` comment of any user account, collaborator or not, while scripts/merge.sh and the runner ignore comments from authors without write permission. On a public repository, a passer-by's comment that starts with that heading moves the count, so `--round <n>` from the coordinator refuses with `ERROR round` on every rebase-mode run of that pull request. Fix: count only authors with write, maintain or admin permission, as scripts/merge.sh does, or drop the count check when `--round` is given.",
    "failure_scenario": "Anyone comments \"## Diff review round 9\" on an open task pull request; each batch rebase after a merge runs `rebase-clean.sh <id> --round 4`, which prints `rebase-clean: ERROR round: --round 4, but the next diff review round of the pull request is 5` and escalates, so the task can only rebase in the manual flow.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] [nit] .claude/skills/task/SKILL.md:354: fix. The finding is right: line 354 reads "You can decide it by contesting it, which gives the checklist entry `Accepted by: coordinator`", while line 356, AGENTS.md rule 15 ("the finding goes into the `## Coordinator decisions` comment") and rule 17 ("counts as recorded only with a line ... in a `## Coordinator decisions` comment") put the line in the comment. The fix is one phrase of the skill and changes no behavior of a script, so it is trivial and marked to fix. It gets the fix-diff round of AGENTS.md rule 16.
*   [2] [nit] .claude/skills/task/SKILL.md:209: follow-up. The finding is right: task-runner.js defines `CR_COMMENT = A.round_dir + '/code-review.comment.md'`, `CR_CONTINUED` and `crFollowups`, and section 7 names `code-review.md`. The same item is already in `followups.md` from diff review round 2 ("section 7 says the runner writes `code-review.md` in the round folder"), so it stays there and adds no new entry.
*   [3] [nit] scripts/rebase-clean.sh:118: follow-up. The finding is right: the jq filter selects `.user.type == "User"` with no permission lookup, and the comment on line 114 accepts it ("A foreign round comment of a user still does, and --round then refuses"). The refusal is safe (nothing is pushed, the manual flow still rebases), and the fix needs the permission lookups of scripts/merge.sh plus new rebase-clean test cases, so it is not trivial. It goes to `followups.md`.

Blocking issues: none
