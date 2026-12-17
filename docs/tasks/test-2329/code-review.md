# Code review: TEST-2329

Note: the `code-review` skill ran forked and returned no text to the step that started it ("Skill execution completed" with no report). The output below is the forked run's final reply, copied verbatim from that run's transcript. It reviewed pull request #13 at head f37f2cd3acae78bede4aef6b9e9768ced14d38b4 with the skill's instructions for this level. It holds no local absolute paths, so nothing in it was replaced.

Skill: code-review medium 13

```json
[
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 271,
    "summary": "The recovery step after a drop or timeout error fails at once. It tells the coordinator to run `gh pr view <pr-number> --json state,isInMergeQueue,autoMergeRequest`, and gh has no `isInMergeQueue` JSON field. Fix: read the state with the same `gh api graphql` query that merge.sh's wait loop uses (`pullRequest(number:) { state isInMergeQueue autoMergeRequest { enabledAt } mergeCommit { oid } }`), and say the same wherever AGENTS.md rule 8 refers to this confirmation.",
    "failure_scenario": "merge.sh prints `ERROR: merge queue wait timed out for PR #n`. The coordinator runs the documented command, and gh exits 1 with `Unknown JSON field: \"isInMergeQueue\"` (checked against this gh, whose field list has autoMergeRequest but not isInMergeQueue). The coordinator cannot tell whether the PR is still queued or on auto-merge, which is exactly what this step exists to decide.",
    "severity": "important"
  },
  {
    "file": "scripts/merge.sh",
    "line": 549,
    "summary": "`--dry-run` now depends on a GraphQL call that it did not need before. When the merge-queue query fails, a dry run whose record checks all passed ends with `REFUSE: cannot tell whether main has a merge queue`. Step 3 of the SKILL.md ledger queue treats any result that is not a pass as 'merge nothing', so a GitHub API hiccup blocks the carry decision. Fix: in dry-run mode, print the checks' pass and report the queue path as unknown instead of refusing, or make step 3 say how to read this REFUSE line.",
    "failure_scenario": "The coordinator runs `merge.sh --dry-run N` for the integration carry while GitHub GraphQL returns 502. The output is a REFUSE line even though the carry held, and the coordinator waits on or stops the whole queue.",
    "severity": "nit"
  },
  {
    "file": "scripts/merge.sh",
    "line": 671,
    "summary": "When the merge commit is not in the local clone (for example, main has not been fetched to it yet), `git rev-parse --verify --quiet` prints nothing, and the empty string counts as 'trees differ'. On the queue path, the script then accepts the merge through the check run without ever comparing a local tree. On the direct path, it prints the misleading 'merged tree differs' error. Fix: stop with a separate error when `$merge_commit^{tree}` cannot be resolved after the fetch, and check the result of `git fetch origin refs/heads/main`.",
    "failure_scenario": "PR state is MERGED, but the fetch fails or misses the commit. The direct path tells the coordinator that main has commits the branch lacked and sends it to the owner escalation path, when the real cause is a missing local object.",
    "severity": "nit"
  },
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 274,
    "summary": "Section 9 still says to 'start the batch rebase of section 8, step 6' after every merge that holds. That contradicts the new section 8 paragraph and AGENTS.md rule 6, which say step 6 does not apply when GitHub's merge queue is on. AGENTS.md rule 18: 'A task that changes behavior updates, in the same pull request, every document that describes it.' Fix: add 'unless GitHub's merge queue is on (section 8)'.",
    "failure_scenario": "Breaks AGENTS.md rule 18. A coordinator following section 9 on the queue path rebases every ready task after each merge, which is the work this change meant to remove.",
    "severity": "nit"
  },
  {
    "file": "AGENTS.md",
    "line": 51,
    "summary": "The ci.yml paragraph, and the top comment of `.github/workflows/ci.yml`, still say that `scripts/merge.sh` 'does not wait for' the `check` job. On the queue path, merge.sh now reads that job's `merge_group` run to accept a merged tree that differs from the checked tree. AGENTS.md rule 18 requires that every document describing changed behavior is updated in the same PR. Fix: add that merge.sh reads the job's `merge_group` run on the merge commit on the queue path.",
    "failure_scenario": "Breaks AGENTS.md rule 18. A reader concludes that ci.yml can be renamed, or its job renamed, without affecting merge.sh. That would silently disable the queue-path acceptance and turn every moved-main merge into an ERROR.",
    "severity": "nit"
  },
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 258,
    "summary": "The manual merge confirmation filters check runs on `conclusion == \"success\"` only. `queue_check_run` in merge.sh also requires `name == \"check\"`, `app.slug == \"github-actions\"`, `status == \"completed\"` and `head_sha` equal to the merge commit. Fix: use the same select filter as `queue_check_run`.",
    "failure_scenario": "A non-Actions check named `check` on the merge commit prints a details_url that is not an Actions run. The coordinator's second command then fails or reads the wrong run, and the manual confirmation diverges from what merge.sh accepts.",
    "severity": "nit"
  }
]
```

### Triage

Each finding was checked against the worktree at f37f2cd3acae78bede4aef6b9e9768ced14d38b4.

1.  [important] `.claude/skills/task/SKILL.md`:271, `gh pr view ... --json state,isInMergeQueue,autoMergeRequest`: FIX. Confirmed: `gh pr view 13 --json isInMergeQueue` exits 1 with `Unknown JSON field: "isInMergeQueue"`, and the list of fields has `autoMergeRequest` and `state` but no `isInMergeQueue`. Replace the command with a `gh api graphql` query on `pullRequest(number:) { state isInMergeQueue autoMergeRequest { enabledAt } }`, as the wait loop of `scripts/merge.sh` reads it, and update any other place that names the command.
2.  [nit] `scripts/merge.sh`:549, `--dry-run` refuses when the merge-queue query fails: FOLLOW-UP. Confirmed: the query runs before the mode split and calls `refuse_now`. The fix is a design choice about what a dry run reports and how section 8, step 3 of the skill reads it, so it is not trivial. Written to followups.md.
3.  [nit] `scripts/merge.sh`:671, an unresolvable merge commit counts as a tree mismatch: FOLLOW-UP. Confirmed: `git rev-parse --verify --quiet` prints nothing for a missing object, and `git fetch` is not checked. The fix adds a new error path to the merge gate and needs a test, so it is not trivial. Written to followups.md.
4.  [nit] `.claude/skills/task/SKILL.md`:274, section 9 still starts the batch rebase after every merge: FIX (trivial). Confirmed at line 274. Add "unless GitHub's merge queue is on (section 8)". This was already a P2 of diff review round 1; the fix-diff round of rule 16 for finding 1 also covers it.
5.  [nit] `AGENTS.md`:51 and the top comment of `.github/workflows/ci.yml` say merge.sh does not wait for the `check` job: FIX (trivial). Confirmed in both files. Add that on the path of GitHub's merge queue, `scripts/merge.sh` reads the job's `merge_group` run on the merge commit. Already a P2 of diff review round 1.
6.  [nit] `.claude/skills/task/SKILL.md`:258, the manual confirmation filters check runs on `conclusion` only: FIX (trivial). Confirmed: `queue_check_run` in `scripts/merge.sh` (lines 655-657) also filters on `name`, `app.slug`, `status` and `head_sha`. Copy that `select` filter. Already a P3 of diff review round 1.

To fix: 4 (findings 1, 4, 5 and 6). Contested: none. Follow-ups: findings 2 and 3.

Blocking issues: none
