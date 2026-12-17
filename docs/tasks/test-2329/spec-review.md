# Spec review: TEST-2329

## Round 1

[✅ LGTM]

No P0 or P1 is open. The checklist covers the queue path, the path without a queue, the CI records check, the rule 6 and rule 8 documentation, and a stub-gh test plan. Each external contract it depends on is tagged [⚠️ UNVERIFIED] or [⏳ ACK]. These findings are follow-ups:

[P2] Change target ".github/workflows/records.yml": the job runs `scripts/merge.sh` from the pull request checkout. On `pull_request` that checkout is `refs/pull/<n>/merge`, so the copy that parses the arguments and decides whether to re-run main's copy is the pull request's own. A pull request can change that copy to exit 0 before the re-exec, and nobody has to edit `records.yml`. When the pull request conflicts with `main`, the merge ref does not exist and checkout fails before any record check runs. Fix: in the step, run main's copy the way the snippet in AGENTS.md rule 8 does (`git fetch origin main`, `git show origin/main:scripts/merge.sh` to a file under `RUNNER_TEMP`, `bash <file> --check-only "$PR"`), or check out `main` (`ref: main`) and run it from there. The known-gap comment then covers only `records.yml` itself.

[P2] Change target "scripts/merge.sh", merged-tree check on the queue path: the plan filters check runs by name `check` and app `github-actions`. A job named `check` in any other workflow of the merged commit would match too. Fix: also require that the workflow run's `path` is `.github/workflows/ci.yml`, and that its `head_sha` is the merge commit. Add a test case with a successful `merge_group` run named `check` from another workflow, and expect the `ERROR: ... the merged tree differs` line.

[P2] Change target "scripts/merge.sh", wait loop: the drop rule (OPEN, not in the queue, no auto-merge request) is read from a single poll. GitHub may clear `autoMergeRequest` before `isInMergeQueue` turns true, so one poll in that gap would report a false drop. merge.sh then exits with an error even though the pull request merges later, and the merged-tree check never runs. On a timeout, the pull request stays in the queue and can still merge after merge.sh has exited. Fix: count a drop only after two consecutive polls see it. Say in rule 8 and SKILL.md section 9 that after a timeout or a drop error, the pull request can still be in the queue or on auto-merge, and that the confirmation is repeated until the state is `MERGED` or the pull request is out of the queue with no auto-merge request.

[P2] Test plan, `scripts/tests/test_merge_queue.sh`: the case list has no test for "three failed polls in a row end with `ERROR: merge not confirmed`", or for one failed poll followed by a merge, which must still succeed. Add both. The merged-after-two-polls case should also pass through the auto-merge state (OPEN, not in the queue, `autoMergeRequest` set) and show that the loop keeps waiting.

[P2] AGENTS.md "Enforcement" and `.claude/hooks/guard-bash.sh`: the guard denies `gh pr merge` and the `gh api` mutations `mergePullRequest` and `enablePullRequestAutoMerge`. Once the queue is on, the GraphQL mutation `enqueuePullRequest` adds a pull request to the queue directly, outside `scripts/merge.sh`, and the guard does not catch it. Fix: add `enqueuePullRequest` to the guard's `gh api` pattern and to the denied list in "Enforcement", with a case in the guard's shell test if one exists. Otherwise record this as a follow-up.

[P2] Blind-spot risk 1, verification at exec: the guard hook denies every command that contains `gh pr merge`, `gh pr merge --help` included, so the builder cannot read the installed manual that way. Also, the tag names only the merge method flag. It should also name `--delete-branch=false` and `--auto` on a queue-required branch. Fix: verify against the online manual (cli.github.com) and the gh source of `pr merge` for the queue case, and record which flags the queue path passes.

[P2] AGENTS.md rule 8 and SKILL.md section 8: two different things will both be called "the merge queue", the ledger queue of the /task skill (its section 8 heading) and GitHub's merge queue. Fix: use one fixed name for each, for example "the ledger queue" and "GitHub's merge queue", in every sentence that this change adds or edits.

[P3] Bootstrap: after the merge, every open pull request's last `records` run came from main's old `merge.sh`, which has no `--check-only` and fails with the usage error. When the owner makes `records` required, those pull requests cannot join the queue until they get a new run (a push, or a body edit). Add one line to the checklist's "After the merge" section and to SKILL.md section 8.

[P3] Test plan: the `merge_group` head-ref parsing in `records.yml` is checked only by a YAML parse. Fix: keep the regex in a form that a shell test can run against a sample `refs/heads/gh-readonly-queue/main/pr-12-<sha>` and a ref that does not match, or say that the empirical test covers it after the queue is on.

### Triage

1.  [P2] `records.yml` runs the pull request's copy of `merge.sh`: PROPOSE FIX, applied to the checklist. The step runs main's copy as the rule 8 snippet does, and the checkout falls back to the pull request head when the merge ref does not exist.
2.  [P2] `check` run filter can match another workflow: PROPOSE FIX, applied to the checklist. The filter also requires the workflow path `.github/workflows/ci.yml` and `head_sha` equal to the merge commit, with a test case for a `check` run from another workflow.
3.  [P2] Drop read from a single poll: PROPOSE FIX, applied to the checklist. A drop needs two consecutive polls, and rule 8 and SKILL.md section 9 say the confirmation is repeated after a timeout or a drop error.
4.  [P2] Missing poll test cases: PROPOSE FIX, applied to the checklist. Cases for three failed polls, one failed poll then a merge, a one-poll drop look then a merge, and the auto-merge state on the way to the merge.
5.  [P2] Guard hook misses `enqueuePullRequest`: PROPOSE FIX as a follow-up. It changes `.claude/hooks/guard-bash.sh`, outside the Macro task's change list, so it goes to followups.md.
6.  [P2] `gh pr merge --help` is denied by the guard, and the tag names one flag only: PROPOSE FIX, applied to the checklist. Verification uses the online manual and the gh source, and covers `--delete-branch=false` and `--auto`.
7.  [P2] Two things named "the merge queue": PROPOSE FIX, applied to the checklist. A naming change target fixes "the ledger queue" and "GitHub's merge queue".
8.  [P3] Bootstrap of the `records` check for open pull requests: PROPOSE FIX, applied to the checklist, in "After the merge" and in the SKILL.md change target.
9.  [P3] Head-ref regex tested by YAML parse only: PROPOSE FIX, applied to the checklist as an `[⏳ ACK]` that the first `merge_group` run confirms.

Final verdict: LGTM
