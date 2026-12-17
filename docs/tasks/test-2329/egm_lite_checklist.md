# Checklist: M0-P Merge through GitHub's merge queue

Macro task: 01a2842c-5939-7814-b681-f784b5f9ca4e
Task id: test-2329
Branch: task/test-2329
Review baseline: 3900be8b788faa20978cae9ac949db6db3b5fb45
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Target Files to Create/Modify" > "1. Repository root (M0)", and [SKILL.md](../../../.claude/skills/task/SKILL.md) "8. The merge queue" and "9. Merge"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the `ci.yml` paragraph and "The integration check"), rule 6 (Updating from main), rule 7 (Pull requests), rule 8 (Merging), rule 9 (Pushing), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (stub `gh`, cleared `GIT_*` variables), "Enforcement"

## Goal

With a required merge queue on `main`, `gh pr merge --squash --match-head-commit` adds the pull request to the queue instead of merging it, so `scripts/merge.sh` checks the merged tree before the merge happens. This task makes `scripts/merge.sh` queue the pull request after its record checks, wait for the queue to merge or drop it, and only then check the merged tree. A repository without the queue keeps today's direct merge. A new `records` check runs the record checks of `scripts/merge.sh` in CI, so that the queue itself refuses a pull request whose records do not hold. The owner turns on the queue after the merge.

## Checked on 2026-12-17

*   M0-O (TEST-2328) has merged to `main` (commit 3900be8). It added `merge_group:` to `ci.yml` and moved CI to GitHub-hosted runners. The review baseline is `origin/main`.
*   `scripts/merge.sh` today: usage `scripts/merge.sh [--dry-run] <pr-number>`. It re-runs the copy on `main`, collects refusals (rules 2, 3, 4, 5, 7, the gate files of rule 8, and the `integration` rule once `main` has `.github/workflows/integration.yml`), then runs `gh pr merge "$pr" --squash --match-head-commit "$head" --delete-branch=false`, reads `state` and `mergeCommit` with `gh pr view`, and compares the merge commit's tree with the head's tree.
*   The existing merge tests (`scripts/tests/test_merge_gate.sh`, `test_merge_integration.sh`, `test_merge_carry.sh`, `test_merge_usage.sh`) use a stand-in `gh` on `PATH` and a fixture repository whose `origin` is a local bare repository. `scripts/check.sh` runs every `scripts/tests/*.sh`, so a new test file joins step 9 without a change to `check.sh`.
*   `ci.yml` has one job, `check`, with `concurrency` `cancel-in-progress: true`. When a pull request body edit re-runs that workflow, it cancels a running `check` job, so the `records` check goes into a workflow of its own.

## Change targets

- [x] [scripts/merge.sh](../../../scripts/merge.sh) (modify):
    *   Usage becomes `scripts/merge.sh [--dry-run | --check-only] <pr-number>`. The header comment and the usage line say what each mode does.
    *   `--check-only` runs every record check (rules 2, 3, 4, 5 and 7, and the gate files of rule 8) and skips the `integration` rule, because the queue requires that check by name once it exists. It prints `merge.sh: records hold for PR #<n>` and exits 0, or prints the `REFUSE:` lines and exits 1. It never calls `gh pr merge`. It still runs the copy on `main` first, as every mode does.
    *   Queue detection, after the checks: one GraphQL query `repository(owner, name) { mergeQueue(branch: "main") { url } }` on the pull request's repository (`pr_host`/`pr_repo`). A non-null `mergeQueue` means the queue path. A failed query refuses with `REFUSE: cannot tell whether main has a merge queue: <gh error>`, so merge.sh never guesses.
    *   Path without the queue: as today. `--dry-run` prints the merge command and `(no merge queue)`.
    *   Queue path: `gh pr merge <n> --match-head-commit <head>` with the flags the gh manual gives for a queue (checked at exec, see the blind-spot risks), then `merge.sh: PR #<n> added to the merge queue`. Then it waits in a loop: every `MERGE_SH_QUEUE_POLL` seconds (default 30), up to `MERGE_SH_QUEUE_WAIT` seconds (default 3600), one GraphQL query reads the pull request's `state`, `isInMergeQueue`, `autoMergeRequest` and `mergeCommit`. `MERGED` ends the wait. A pull request that is `OPEN`, not in the queue and has no auto-merge request in two consecutive polls was dropped: `ERROR: PR #<n> left the merge queue without a merge`, exit 1. One poll alone never counts as a drop, because GitHub can clear `autoMergeRequest` before `isInMergeQueue` turns true. `CLOSED`: the same error. The time limit: `ERROR: merge queue wait timed out for PR #<n>`, exit 1. A failed query counts as one failed poll. Three failed polls in a row end with `ERROR: merge not confirmed`. `--dry-run` prints the queue command and `(merge queue)`, and does not wait.
    *   The merged-tree check, on both paths, after the merge: the merge commit's tree equals the head's tree, as today. On the queue path, when the trees differ because `main` moved, the check also accepts a merge commit that has a successful `check` check run of event `merge_group` (`gh api repos/<repo>/commits/<merge commit>/check-runs`, filtered by name `check` and app `github-actions`, with the run's event, its workflow `path` `.github/workflows/ci.yml` and its `head_sha` equal to the merge commit read from its workflow run). The queue fast-forwards `main` to the merge group commit that it tested, so that run is `scripts/check.sh` on the merged tree. It prints `merge.sh: merged tree checked by the merge queue (run <id>)`. Otherwise it prints the existing `ERROR: ... the merged tree differs from the checked tree` line.
- [x] `.github/workflows/records.yml` (create): workflow `records`, job `records`.
    *   Triggers: `pull_request` with types `opened`, `synchronize`, `reopened`, `edited` (the PASS line of rule 7 is added to the body after the push, and an edit must re-run the check), and `merge_group`. Its own `concurrency` group per pull request number or ref, with `cancel-in-progress: true`.
    *   `permissions: contents: read, pull-requests: read`. Checkout with `fetch-depth: 0` and `persist-credentials: false`, at the same pinned sha as `ci.yml` after the rule 20 check below. `GH_TOKEN: ${{ github.token }}`.
    *   The pull request number comes from `github.event.pull_request.number`, or on `merge_group` from `github.event.merge_group.head_ref` (`refs/heads/gh-readonly-queue/main/pr-<n>-<sha>`). A head ref that does not match fails the job. The number goes through an `env:` variable, never into the `run:` text.
    *   The step runs the copy of `scripts/merge.sh` on `main` the way the snippet in rule 8 does: `git fetch origin main`, `git show origin/main:scripts/merge.sh` to a file under `RUNNER_TEMP`, then `bash <file> --check-only "$PR"`. The pull request's own copy never decides. When the pull request conflicts with `main` and the merge ref does not exist, the checkout uses the pull request head (`github.event.pull_request.head.sha`) instead of the merge ref. It uses the runner image's `gh`, `jq` and `git` and adds no version pin.
    *   The top comment says that `scripts/merge.sh` stays the gate: the workflow is the queue's own refusal for a merge outside `scripts/merge.sh`, and it runs from the pull request, so a pull request can change `records.yml` itself, as the "known gap" paragraph of rule 8 says for the test files.
- [x] `scripts/tests/test_merge_queue.sh` (create): stand-in `gh` and a fixture repository, as in `test_merge_gate.sh`, with every `GIT_*` variable cleared. `MERGE_SH_QUEUE_POLL=0`. Cases:
    *   No queue: `gh pr merge` gets `--squash --match-head-commit`, the trees are equal, the output ends with `merge.sh: merged PR #<n> as <sha>`.
    *   Queue, merged after two polls, trees equal: the first poll shows the auto-merge state (`OPEN`, not in the queue, `autoMergeRequest` set) and the loop keeps waiting. The stand-in records that `gh pr merge` got no `--squash` if the manual says so, and the output has `added to the merge queue` and `merged PR`.
    *   Queue, one failed poll followed by a merge: succeeds. Three failed polls in a row: `ERROR: merge not confirmed`.
    *   Queue, one poll that looks like a drop followed by a merge: succeeds.
    *   Queue, trees differ, merge commit with a successful `check` run of event `merge_group`: accepted. Trees differ with no such run, or with a failed one, or with a `check` run of event `pull_request`, or with a successful `merge_group` run named `check` from another workflow: `ERROR: ... the merged tree differs`.
    *   Queue, dropped (open, not in the queue, no auto-merge): `ERROR: PR #<n> left the merge queue without a merge`. Closed: the same. Wait limit reached (`MERGE_SH_QUEUE_WAIT=0`): `ERROR: merge queue wait timed out`.
    *   Queue detection fails: `REFUSE: cannot tell whether main has a merge queue`, and `gh pr merge` is never called.
    *   `--check-only` with records that hold: exit 0, `records hold`, no `gh pr merge` and no `gh pr checks` call, also when `main` has `integration.yml`. With a missing `code-review.md`: exit 1 with its `REFUSE:` line.
    *   `--dry-run` on each path prints the command and the path, and calls no `gh pr merge`.
- [x] [scripts/tests/test_merge_usage.sh](../../../scripts/tests/test_merge_usage.sh) (modify): the new usage line, and `--dry-run --check-only` together is a usage error.
- [x] [AGENTS.md](../../../AGENTS.md) (modify, rule 18):
    *   "Build and test": a paragraph after the `ci.yml` paragraph on `.github/workflows/records.yml` (workflow `records`, job `records`): when it runs, what it runs, that it is not a gate file, and that `scripts/merge.sh` stays the gate.
    *   Rule 8: the two merge paths. Without a queue, as today. With a required queue, `scripts/merge.sh` runs every check, adds the pull request to the queue, waits, and then checks the merged tree, which a passing `check` run of the merge group can confirm. The new `ERROR:` lines and what the coordinator does after each (never run `scripts/merge.sh` again, and confirm as the skill says). After a timeout or a drop error, the pull request can still be in GitHub's merge queue or on auto-merge, so the confirmation is repeated until the state is `MERGED` or the pull request is out of the queue with no auto-merge request. The queue settings that the gate relies on: squash merge, groups of one pull request, `check` and `records` required. The paragraph on `gh pr merge` names the queue.
    *   Rule 6: which rebases the queue replaces. The queue tests each pull request's squash on top of `main` and the pull requests ahead of it, so the rebase only to catch up with `main` before a merge (skill section 8, step 4) and the batch rebase after each merge (step 6) are not needed on the queue path. These stay: a rebase after a conflict with `main` or a queue drop, a rebase when `main` changed a gate file after the branch started (rule 8 refuses until then), the integration carry of rule 8, which needs a clean scripted rebase, and the runner's own final rebase step.
    *   "Enforcement": the `records` check is the queue's own copy of the record checks.
- [x] Naming, in every sentence that this change adds or edits in AGENTS.md and SKILL.md: "the ledger queue" for the queue of the /task skill (its section 8) and "GitHub's merge queue" for GitHub's queue. Neither is called "the merge queue" alone.
- [x] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (modify, rule 18): section 8 says when GitHub's merge queue is on, and that after the merge every open pull request needs a new `records` run (a push or a body edit) before it can join GitHub's merge queue, because its last run came from the old `merge.sh` without `--check-only`. It also says which steps of the ledger queue still apply, and that steps 4 and 6 apply only without the queue or after a drop or a refused merge. Section 9 gives the confirmation on the queue path (state `MERGED`, trees equal, or a passing `check` run of event `merge_group` on the merge commit), the new `ERROR:` lines, that a merge command that moved to the background is waited for, never run again, and that after a timeout or a drop error the confirmation is repeated until the state is `MERGED` or the pull request is out of GitHub's merge queue with no auto-merge request.
- [x] [seawall.md](../../designs/seawall.md) "1. Repository root (M0)" (modify, rule 18): one line for `.github/workflows/records.yml` (Create), after the `ci.yml` line.
- [x] Rule 20 check at exec: the newest stable `actions/checkout` release on the day, at its release page. `records.yml` uses its commit sha. When it is newer than the `ci.yml` pin, `records.yml` uses the newest and `ci.yml` stays (a pin that the change leaves alone is not raised).
- [x] Targeted checks while iterating: `shellcheck scripts/merge.sh scripts/tests/test_merge_queue.sh scripts/tests/test_merge_usage.sh`, the four merge tests and the new one, `scripts/check_docs.py`, a YAML parse of `records.yml`, and `actionlint` when it is installed.
- [x] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.
- [ ] Empirical test after the push: the `records` run of this pull request runs the copy of `scripts/merge.sh` on `main`, which has no `--check-only` until this task merges, so it fails with the usage error. Record its run id. Then run this tree's copy from the worktree with `MERGE_SH_FROM_MAIN=<main sha> scripts/merge.sh --check-only <pr-number>` once before `code-review.md` exists (it refuses with that `REFUSE:` line) and record the output here. The first passing `records` run comes after the merge (see "After the merge").

## Test plan

*   `scripts/tests/test_merge_queue.sh` passes, with every case above.
*   The existing merge tests pass unchanged, apart from the usage line in `test_merge_usage.sh`.
*   `records.yml` parses as YAML, every `uses:` names a 40-character commit sha, and no `${{ }}` expression appears inside a `run:` block.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   [✅ VERIFIED] `gh pr merge` on a branch with a required merge queue adds the pull request to the queue, honours `--match-head-commit`, and either ignores or refuses a merge method flag. When required checks are still pending, it turns on auto-merge, and the pull request joins the queue once they pass. Verification at exec: the online `gh pr merge` manual (cli.github.com) and the gh source of `pr merge` for the queue case, because the guard hook denies every command with `gh pr merge`, `--help` included. The check covers the merge method flag, `--delete-branch=false` and `--auto`, and the checklist records which flags the queue path passes. The stand-in `gh` follows what the manual says.
*   [✅ VERIFIED] The GraphQL field `Repository.mergeQueue(branch:)` is null when the branch has no merge queue, and `PullRequest.isInMergeQueue` and `autoMergeRequest` tell a queued pull request from a dropped one. Verification at exec: the GitHub GraphQL reference, and a live `gh api graphql` query on `seawallhq/seawall`, which has no queue yet, so it must print null.
*   With the squash merge method, the queue fast-forwards `main` to the merge group commit that its required checks ran on, so the merged commit is the commit that the `check` run of event `merge_group` tested. Verification at exec: GitHub's merge queue documentation. [⏳ ACK] The first real queued merge after the owner turns on the queue confirms it. The coordinator records that merge in the Macro report.
*   On `merge_group`, `github.event.merge_group.head_ref` has the form `refs/heads/gh-readonly-queue/main/pr-<n>-<sha>`. Verification at exec: the GitHub webhook payload reference for `merge_group`. [⏳ ACK] The YAML parse does not run the head-ref regex, so the first `merge_group` run after the owner turns on the queue confirms it.
*   [⏳ ACK] The `records` job can fetch `main` and the task branch without credentials, because `seawallhq/seawall` is public since 2026-12-17. The empirical-test change target shows it.

## Pre-review exclusions

*   The queue settings themselves (turn on, squash method, groups of one, required checks) are for the owner after the merge.
*   The `integration` workflow does not exist yet. The task that adds it also adds `merge_group:` to it and makes it a required check of the queue. The carry of rule 8 stays as it is.
*   `.github/workflows/records.yml` is not a gate file: `scripts/merge.sh` runs the same checks from `main` before it queues. No gate file changes, so the checklist has no `## Gate changes` section.
*   `.claude/workflows/task-runner.js` and `scripts/rebase-clean.sh` stay unchanged: the runner's final rebase step and the rebase mode keep working on both paths.
*   A pull request from a fork fails `records`, because its branch is not `task/<task-id>` on `origin`. Outside proposals go through issues (`CONTRIBUTING.md`).
*   No version change in `ci.yml`.

## After the merge (coordinator and owner)

*   Turn on the merge queue for `main`: squash merge method, a group size of one, and the checks `check` and `records` required.
*   Every open pull request's last `records` run came from the old `merge.sh`, which has no `--check-only`. Give each one a new run (a push or a body edit) before it joins GitHub's merge queue.
*   Record the first queued merge (its `merge.sh` output and the `merge_group` run) and the first passing `records` run in the Macro report, for the `[⏳ ACK]` items above.

## Exec notes (2026-12-17)

*   `gh pr merge`: the manual at cli.github.com says that with a required merge queue "no merge strategy is required", that pending required checks turn on auto-merge, and that passed checks add the pull request to the queue. The gh source (`pkg/cmd/pr/merge/merge.go` on `trunk`) adds to the queue through the auto-merge mutation with `expectedHeadOid` from `--match-head-commit`, only warns about a merge method flag, refuses `--delete-branch` (true) with a queue, and returns success when the pull request is already queued. So the queue path passes `--match-head-commit <head> --delete-branch=false` and no `--squash`.
*   GraphQL: `gh api graphql` on `seawallhq/seawall` printed `{"data":{"repository":{"mergeQueue":null}}}` (no queue yet). The same query on pull request 9 printed `state`, `isInMergeQueue` (false), `autoMergeRequest` (null) and `mergeCommit`, so the fields exist.
*   GitHub's merge queue documentation names the `gh-readonly-queue/{base_branch}` prefix, but says nothing about how `main` is moved, and the webhook reference shows no `head_ref` example. Both stay `[⏳ ACK]` for the first queued merge.
*   Rule 20: the newest `actions/checkout` release is v7.0.1 (2026-07-20), commit `3d3c42e5aac5ba805825da76410c181273ba90b1`, the same pin as `ci.yml`.
*   `actionlint` reports only the runner label `ubuntu-26.04`, which it does not know yet, for `records.yml` and `ci.yml` alike.
*   The stand-in `gh` of `test_merge_gate.sh`, `test_merge_integration.sh` and `test_merge_carry.sh` answers the merge queue query with null. Their `--dry-run` cases reach the query now, and each stand-in fails every call it does not know.
*   `records.yml` always checks out the pull request head (or the merge group commit), never the merge ref.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: required

## Handoff

*   Step done: code-review fixes (findings 1, 4, 5 and 6 of code-review.md); findings 2 and 3 are in followups.md.
*   Last reviewed head: 1d575fea47f498fa190baa1468fc6876d664a880; this fix commit is on top of it.
*   Next: diff review round 2 (fix-diff, rule 16) of `git diff 1d575fea47f498fa190baa1468fc6876d664a880`.
*   Read: docs/tasks/test-2329/code-review.md, docs/tasks/test-2329/egm_lite_checklist.md "## Code-review fixes".

## Code-review fixes

*   Finding 1: `.claude/skills/task/SKILL.md` section 9 reads the queue state with the `gh api graphql` query of the wait loop of `scripts/merge.sh`, since `gh pr view` has no `isInMergeQueue` field.
*   Finding 4: `.claude/skills/task/SKILL.md` section 9 starts the batch rebase of section 8, step 6, only when GitHub's merge queue is off.
*   Finding 5: `AGENTS.md` (ci.yml paragraph) and the top comment of `.github/workflows/ci.yml` say that `scripts/merge.sh` reads the job's `merge_group` run on the merge commit on the queue path.
*   Finding 6: the manual confirmation in `.claude/skills/task/SKILL.md` uses the `select` filter of `queue_check_run` in `scripts/merge.sh`.
