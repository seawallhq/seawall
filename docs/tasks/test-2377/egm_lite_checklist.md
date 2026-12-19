# Checklist: Task records out of the repository

Macro task: 01a28d9c-b269-7122-9660-6c135f6a6f9b
Task id: test-2377
Branch: task/test-2377
Review baseline: 262b83f29bbfdc431fa668d2efe4d305e3901303
Design sections for the reviewers: no design document describes the task process: it lives in AGENTS.md, [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (sections 5 "Start the runner" and "The rebase mode", 6 "Handle a runner result" and "The manual flow", 7 "The code review", 8 "The merge queue", 9 "Merge", 10 "Report on the Macro task") and [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js). The designs only name the gate acceptance "in the checklist under `## Gate changes` with `Accepted by: owner`", which this task changes: [check_library.md](../../designs/check_library.md) "Still open" (O3), "How the tasks are cut" and the CL9 "Verification Plan" ("Owner decisions"). [domain_assessment.md](../../designs/domain_assessment.md) "Dependencies on earlier slices" (the gate files row), the section that lists the `scripts/tests/test_merge_gate.sh` cases and the first DA5 task (lines 1727 and 1734 on the baseline), and "Target Files to Create/Modify", "1. Repository root and CI" (`.github/workflows/integration.yml`). [models_local_operation.md](../../designs/models_local_operation.md) "9. `scripts/`" (`check-integration.sh`).
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 5 gitleaks, step 7 docs, the `records` workflow paragraph), rule 1 (Start: the verify step), rule 2 (Task id: the records folder), rule 3 (Records), rule 4 (Review file format), rule 5 (No change after the last diff review), rule 6 (Updating from main: `scripts/rebase-clean.sh`), rule 7 (Pull requests), rule 8 (Merging: the record checks, the integration carry, `## Gate changes` and `Accepted by: owner`), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: the dependencies), rules 13 to 17 (follow-ups, caps, decision rounds, fix-diff round, contested findings), rule 18 (Documentation is part of the change: the writing audit), "Enforcement"

## Goal

The repository holds the tool, not the record of how it was built. Task records leave the repository: `docs/tasks/` is deleted, except this task's own folder, which the copy of `scripts/merge.sh` on `main` still needs to merge this pull request. Every record that a task keeps today moves to its pull request (body block and comments), its round folder outside the worktree, or its Macro task. `scripts/merge.sh`, `.github/workflows/records.yml` (through `merge.sh --check-only`) and `scripts/rebase-clean.sh` read and write the pull request instead of files, with the same checks, plus the owner's gate acceptance as a pull request comment. Git history stays as it is. This task itself merges under the current process: its records stay in `docs/tasks/test-2377/`.

## Dependency

TEST-2367 (dd9b94e), TEST-2368 (a9d859c), M4-A (TEST-2369, eb393c9) and M4-B (TEST-2370, 314ebd3, "CL1 task 2", the task after M4-A) are on `main`. The branch starts at 262b83f, the head of `main`, with a clean tree. No code of an unmerged task is needed.

## Decisions

### Where each record lives

*   **Checklist.** `<round folder>/checklist.md`, the round folder that the coordinator already passes to the runner as `round_dir` (SKILL.md section 5). Never committed. Same content as today: header, `Spec review:` line, `## Handoff`, `## Known risks`, `## Writing audit`, `## Code-review fixes`, legend.
*   **Spec round.** One pull request comment per round, posted by the triage step: `## Spec review round N`, the reviewer's answer verbatim, `### Triage`, and its `Final verdict:` line. A spec round that runs before the pull request exists is written to `<round folder>/spec-review-round-N.md` in the same form, and the publish step that opens the pull request posts each of them, in order, before it fills the block. After the last spec round with `Final verdict: known risks` (rule 14), that round's comment holds a `### Known risks` section after the triage and before the verdict line, with every open P0 or P1.
*   **Diff round.** One comment per round: `## Diff review round N` or `## Diff review round N (<kind>)` for `decision`, `fix-diff` and `rebase`, then `Reviewed head: <full sha>` on its own line, the reviewer's answer verbatim, `### Triage`, and the `Final verdict:` line. The comment form of the `(rebase)` round of `scripts/rebase-clean.sh` keeps today's body (the `[✅ LGTM]` line, the four shas, the commit pairs, the checked line).
*   **Code review.** One comment `## Code review`: the skill output verbatim, then the triage, ending with `Blocking issues: none` when nothing blocks. The code-review step posts it. The code-review fixes and the tail step never edit it: a fix or the closing line goes into a new comment `## Code review (continued)` whose last `Blocking issues:` line counts, so the comments together keep the "only add lines" rule of today.
*   **Follow-ups.** A comment `## Follow-ups`, one per step that has any (a later step posts a new one). The coordinator collects them into the follow-up Macro task at the report (SKILL.md section 10).
*   **Coordinator decisions and contested findings.** A contested finding stays in the triage of its round comment. The coordinator posts a `## Coordinator decisions` comment with each decision and its line `Accepted by: coordinator` or `Accepted by: owner`. A `(decision)` round runs only when such a comment has an entry for it (rule 15). A contested P0 or P1 counts as recorded only with that line (rule 17).
*   **Local paths.** Comments follow today's rule for records: a local absolute path in the reviewer output becomes a repository-relative path or a named placeholder in backticks, with one note at the top of the comment. No `check_docs.py` run reads comments, so the triage step greps its comment file for the patterns of `LOCAL_PATH` before it posts.
*   **Posting.** Every comment is posted with `gh pr comment <n> --body-file <file>`, the file in the round folder, so the text is never cut or shell-quoted. A comment is never edited after it is posted.

### The pull request body block

*   Six lines, each alone on its line, in a section `## Records` of the body:
    `Spec review: <required|not required>`, `Spec verdict: <the last Final verdict: line of the spec rounds>`, `Diff verdict: <the last Final verdict: line of the diff rounds>`, `Last reviewed head: <full sha>`, `Blocking issues: none`, `check.sh: PASS <full sha>`. `Spec verdict:` is `Spec verdict: none` when the spec review is not required. Before the code review, the `Blocking issues:` line is `Blocking issues: pending`.
*   The step that posts a round comment updates the block with `gh pr edit <n> --body-file <file>` (read with `gh pr view <n> --json body --jq .body` to a file, change the lines, write back). The `check.sh: PASS` line keeps its rule 7 role.
*   The body also holds `## Gate changes` with the changed gate files in backticks, when a gate file differs from `main`.

### scripts/merge.sh

It keeps every check of today and reads the pull request instead of files. `gh pr view` adds no new field. Comments come from `gh api repos/<repo>/issues/<n>/comments --paginate` (`id`, `body`, `user.login`, `created_at`, `updated_at`). A failed or unreadable `gh` answer refuses with its reason.

*   **Which comments count.** Only comments whose author has the `write`, `maintain` or `admin` permission (`gh api repos/<repo>/collaborators/<login>/permission --jq .permission`, one call per distinct login), so a passer-by on a public repository cannot post a round. A round comment is recognised by its first line.
*   **Rule 3 and 4.** Exactly one `Spec review:` line in the block, `required` or `not required`. When required: `Spec verdict:` is `Final verdict: LGTM` or `Final verdict: known risks`, it equals the last `Final verdict:` line of the last `## Spec review round` comment, and for known risks that comment has a `### Known risks` section. `Diff verdict:` is `Final verdict: LGTM` and equals the last `Final verdict:` line of the last `## Diff review round` comment, whose `Reviewed head:` line equals `Last reviewed head:`. The last `Blocking issues:` line of the `## Code review` comments (in posting order) is `Blocking issues: none`, and so is the block's line. Each line is matched exactly, as today.
*   **Rule 5.** `Last reviewed head` equals the pull request head. Records commits no longer exist, so the old "only the records folder changed after it" pathspec goes away. A clean rebase keeps this through `scripts/rebase-clean.sh`, which names the new head as the reviewed head of its round and in the block.
*   **Rule 7, draft, branch, base, head.** Unchanged.
*   **Integration carry (rule 8).** Unchanged checks. The last diff round comment is a `(rebase)` round that `scripts/rebase-clean.sh` posted, with its checked line and one `Old base:`, `Old head:`, `New base:`, `New head:` line each, and its `Reviewed head:` is the pull request head. The chain back follows earlier `(rebase)` round comments of the same pull request whose `New head:` is the current `Old head:`, at most 10 hops, as today. A rebase round that is not the last round still counts in the chain only through that link.
*   **Gate acceptance (rule 8).** When a gate file differs between `main` and the head (today's diff, renames and deletions included): the body's `## Gate changes` section names each changed gate file in backticks (today's check, now on the body, with today's fence handling), and a comment exists whose whole body (trailing newline stripped) is `Accepted by: owner <full sha>`, whose author has the `admin` permission, whose `updated_at` equals `created_at`, and for which `git diff <merge base> <sha> -- <gate files> | git patch-id --stable` equals the same for the head. The merge base is `git merge-base origin/main <head>` for the head and `git merge-base origin/main <sha>` for the accepted sha. Any matching comment is enough. The refusal names what each candidate failed. A missing `<sha>` commit is fetched once from `origin`, as the carry does. An empty gate diff at `<sha>` never matches a non-empty one. No login is written to a tracked file.
*   **`--check-only` and `--dry-run`.** Same scope as today.

### scripts/rebase-clean.sh

*   Same arguments, same result lines and exit codes. The `<task-id>` names the branch `task/<task-id>` only.
*   Reviewed code: `Last reviewed head` of the body block must equal the old head (records commits no longer exist), checked before the fetch, otherwise `NOT-CLEAN unreviewed`. `--onto`: the `ERROR` for a dropped commit that changes the records folder goes away with the folder. The dropped commits are still listed in the round.
*   The round number is the count of `## Diff review round ` comments plus one, unless `--round` is given.
*   After a clean rebase it makes no records commit. It runs `scripts/check.sh` on the rebased head, pushes with `--force-with-lease`, posts the `## Diff review round N (rebase)` comment with `Reviewed head: <new head>`, and updates the block: `Diff verdict: Final verdict: LGTM`, `Last reviewed head: <new head>`, `check.sh: PASS <new head>`. The push comes before the comment, so the round never names a head that is not on GitHub.
*   `## Handoff`: when `TASK_ROUND_DIR` is set and `$TASK_ROUND_DIR/checklist.md` exists, it updates the section there, as it does today in the tracked checklist. Otherwise it skips it.
*   A failure after the push (comment or body edit) ends with `rebase-clean: ERROR records` (exit 1). The head is pushed, so the runner escalates and the coordinator posts the round by hand.

### Runner and skill

*   `CHECKLIST` becomes `A.round_dir + '/checklist.md'`. No step commits it. The `REC` records folder, `SPEC_FILE`, `DIFF_FILE` and `CR_FILE` go. The round comment files live in the round folder.
*   Triage steps post the round comment and update the block (once the pull request exists). Spec rounds before the pull request stay in the round folder, and the publish step that opens the pull request posts them. The verdict guard of TEST-2367 stays and reads the triage's `final_verdict`. The `verdict-fix` step corrects the comment file and posts a corrected comment only when the round is not posted yet. When the wrong line is already posted, the run escalates in the round's phase (a posted comment is never edited).
*   The verify step reads the pull request with `gh` (body block and comments) instead of files, and compares the same lines exactly, plus `Last reviewed head` equal to `st.lastRoundHead` and to the head.
*   The common brief and each builder prompt under `.claude/skills/task/references/` gain the safe-read rule: read a whole file with `cat` or the Read tool, never a cut or filtered output, and never write back a file that was read only in part.
*   SKILL.md: the round folder holds the checklist. The manual flow posts rounds and the block the same way. Section 9 states the owner's one command `gh pr comment <n> --body "Accepted by: owner <sha>"` with `<sha>` the full head sha, and that a gate change after it needs a new one. After the owner's comment, the coordinator reruns the newest `records` run of the pull request (`gh run rerun <run id>`), because a new comment does not trigger the workflow. Section 10 collects the `## Follow-ups` comments.

### Scope limits on cleanup

*   **`.gitleaks.toml` keeps its two `docs/tasks/` allowlists.** Step 5 of `scripts/check.sh` runs `gitleaks git --log-opts=HEAD` on the history of `HEAD`, and git history stays, so the files of TEST-2322 and TEST-2357 are still scanned in old commits. Only their comments change, to say they cover the history. This is a contest of the Macro task's "drop what exists only for `docs/tasks/`" for this file, with that evidence.
*   **`scripts/check_docs.py` keeps its `docs/tasks/` exclusion and verdict rule until the folder is gone.** This task's own `docs/tasks/test-2377/` stays and holds reviewer output verbatim, which fails the wording rules. The two rules narrow to that folder (`docs/tasks/test-2377/`), with a comment that the next task deletes them with the folder. That cleanup goes into `followups.md` for the next task.
*   **`docs/m0-answers.md` and `docs/agents.md`** link into `docs/tasks/`. Each link becomes a permalink to the same file at the baseline commit on GitHub (`https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/...`), so the record stays readable from git history.
*   `README.md`, `CONTRIBUTING.md` and `llms.txt` name no records file on the baseline (grep of `docs/tasks`, `records`, `review`, `checklist`). Exec greps them again and changes only what names the records.

## Targets

- [ ] [scripts/merge.sh](../../../scripts/merge.sh) (Modify): the "merge.sh" decisions: the comments read with author permission, the body block, the spec/diff/code-review checks against the comments, rule 5 as `Last reviewed head` equal to the head, the carry from `(rebase)` round comments, the gate acceptance from an unedited comment by an `admin` with the patch-id comparison, `## Gate changes` read from the body. The header comment and the refusal texts name the pull request, not files.
- [ ] [scripts/rebase-clean.sh](../../../scripts/rebase-clean.sh) (Modify): the "rebase-clean.sh" decisions. The patterns shared with `scripts/merge.sh` stay identical (`test_merge_carry.sh` checks it).
- [ ] [scripts/tests/test_merge_gate.sh](../../../scripts/tests/test_merge_gate.sh), [test_merge_carry.sh](../../../scripts/tests/test_merge_carry.sh), [test_merge_queue.sh](../../../scripts/tests/test_merge_queue.sh), [test_merge_integration.sh](../../../scripts/tests/test_merge_integration.sh), [test_merge_usage.sh](../../../scripts/tests/test_merge_usage.sh) (Modify as needed): the stub `gh` answers the body, the comments and the permission calls. Each refusal has a case: no block, two `Spec review:` lines, a spec or diff verdict that differs from its last round comment, a `Reviewed head:` that differs from `Last reviewed head`, `Last reviewed head` not the head, no `## Code review` comment, a last `Blocking issues:` line that is not none (including one in a `## Code review (continued)` comment), a round comment by a `read`-only author that does not count, known risks without `### Known risks`, an unreadable comments answer. Gate: no `## Gate changes` in the body, a file not named, no acceptance comment, an acceptance by a non-admin author, an edited acceptance comment (`updated_at` after `created_at`), a gate diff changed after the accepted sha, an extra line in the comment body. And passing cases: an accepted sha whose clean rebase is the head (same patch-id) and an acceptance among other comments. The carry cases read the `(rebase)` round comments.
- [ ] [scripts/tests/test_rebase_clean.sh](../../../scripts/tests/test_rebase_clean.sh) (Modify): stub `gh` for the body, the comments, `gh pr comment` and `gh pr edit`. Cases: `Last reviewed head` not the old head (`NOT-CLEAN unreviewed`), a clean rebase posts the round comment after the push with the new head and updates the three block lines, no records commit, the Handoff of `$TASK_ROUND_DIR/checklist.md` updated and skipped when absent, a failed `gh pr comment` gives `ERROR records`, the round number from the comment count and from `--round`.
- [ ] [.github/workflows/records.yml](../../../.github/workflows/records.yml) (Modify): the header comment says the records are the body block and comments. The draft reason names the `## Code review` comment. `permissions` gain what the comment and permission reads need (see the `[⚠️ UNVERIFIED]` below).
- [ ] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (Modify): the "Runner and skill" decisions: `CHECKLIST` in the round folder, triage, publish, code-review, code-review-count, fixes, tail, rebase, rebase-clean and verify steps, the safe-read rule in the common brief, the writing-audit line without `docs/tasks/`.
- [ ] [scripts/tests/task-runner/stub.mjs](../../../scripts/tests/task-runner/stub.mjs) (Modify): the stub answers and the asserted prompt texts follow the runner: the checklist path in the round folder, a triage prompt that posts the round comment and updates the block, a spec round before the pull request kept in the round folder and posted by the publish step, a verify step that reads the pull request, the escalation for a wrong verdict line already posted, and the safe-read rule in every builder brief.
- [ ] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (Modify): the "Runner and skill" decisions, sections 3, 5, 6 (the manual flow), 7, 8, 9 (the owner command and the records rerun) and 10.
- [ ] [.claude/skills/task/references/spec-review-prompt.md](../../../.claude/skills/task/references/spec-review-prompt.md) and [diff-review-prompt.md](../../../.claude/skills/task/references/diff-review-prompt.md) (Modify): the builder text names the round comment instead of the records files, and holds the safe-read rule. The reviewer's text block names the checklist path it is given and keeps "recorded contested findings are not raised again", now in the round comments and the `## Coordinator decisions` comment.
- [ ] [AGENTS.md](../../../AGENTS.md) (Modify): "Build and test" step 7 and the `records` paragraph. Rules 1, 2, 3, 4, 5, 6, 7, 8, 13, 14, 15, 16, 17 and 18, and "Enforcement": every place that names `docs/tasks/`, the records folder or a records file says where the record lives now, per the decisions above.
- [ ] [scripts/check_docs.py](../../../scripts/check_docs.py) and [scripts/tests/test_check_docs.sh](../../../scripts/tests/test_check_docs.sh) (Modify): the exclusion and the verdict rule narrow to `docs/tasks/test-2377/`, with the docstring. The test cases move their review records under that folder.
- [ ] [.gitleaks.toml](../../../.gitleaks.toml) (Modify): comments only, as "Scope limits" says.
- [ ] [scripts/README.md](../../../scripts/README.md) (Modify): the `check_docs.py`, `merge.sh` and `rebase-clean.sh` rows. Writing audit.
- [ ] [docs/m0-answers.md](../../m0-answers.md) and [docs/agents.md](../../agents.md) (Modify): the permalinks. Writing audit.
- [ ] [docs/designs/check_library.md](../../designs/check_library.md), [domain_assessment.md](../../designs/domain_assessment.md), [models_local_operation.md](../../designs/models_local_operation.md) (Modify): the gate acceptance sentences name the pull request body's `## Gate changes` and the owner's `Accepted by: owner <sha>` comment.
- [ ] `README.md`, `CONTRIBUTING.md`, `llms.txt` (Check, modify only if they name the records). Writing audit for each changed Markdown file.
- [ ] `docs/tasks/` (Delete): every folder except `docs/tasks/test-2377/`, with `git rm -r`.
- [ ] A final grep of the tree for `docs/tasks`, `egm_lite_checklist`, `spec-review.md`, `diff-review.md`, `code-review.md`, `followups.md` and "records folder" finds only this task's folder, `.gitleaks.toml`, the narrowed `scripts/check_docs.py` rules and their tests, and historic permalinks.
- [ ] Targeted checks while iterating: `bash scripts/tests/test_merge_*.sh`, `bash scripts/tests/test_rebase_clean.sh`, `bash scripts/tests/test_check_docs.sh`, `scripts/tests/task-runner/test_task_runner.sh`, `node --check .claude/workflows/task-runner.js`, `shellcheck` on the changed shell files, `python3 scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The first runner run after the merge (the next task, which deletes `docs/tasks/test-2377/`): the round comments, the block, the verify step and `scripts/merge.sh` on `main` hold end to end. The stub tests cover the logic before that.
*   The first gate-changing task after the merge: the owner's comment, the `records` rerun and the merge.

## Unverified blind-spot risks

*   `[⚠️ UNVERIFIED]` The `GITHUB_TOKEN` of the `records` workflow, with `contents: read` and `pull-requests: read`, can read the issue comments of a pull request and `repos/<repo>/collaborators/<login>/permission`. Exec checks the GitHub REST documentation for the permissions each endpoint needs (for example `issues: read`, `metadata`) and sets `permissions` to them. The first `records` run on this pull request confirms it.
*   `[⚠️ UNVERIFIED]` `created_at` and `updated_at` of an issue comment that was never edited are equal strings in the REST answer. Exec confirms on a real comment of an earlier pull request with `gh api`.
*   `[⚠️ UNVERIFIED]` `git patch-id --stable` of an empty diff prints nothing, so two empty gate diffs compare equal as empty strings. merge.sh only compares when the head's gate diff is not empty, and refuses an accepted sha whose gate diff is empty. Exec checks the output on the installed git.

## Pre-review exclusions

*   Git history: no rewrite. Old records stay readable in history.
*   The Macro side of follow-ups: the coordinator's report creates the Macro task as today. No Macro code changes here.
*   Deleting `docs/tasks/test-2377/` and the narrowed `check_docs.py` rules: the next task.
*   `.github/workflows/integration.yml`, `scripts/check-integration.sh` and `scripts/lib/git-env.sh` do not change, so this pull request needs no gate acceptance.

> **BLUF:** The change rewrites the record checks of two gate scripts (`scripts/merge.sh`, `scripts/rebase-clean.sh`), the runner workflow and `scripts/check_docs.py`, changes the runner's asynchronous agent steps and the pull request interface that `scripts/merge.sh` reads, and has `[⚠️ UNVERIFIED]` tags, so a spec review comes before the build.

---

Spec review: required

## Handoff

*   Step done: checklist written and committed.
*   Head: the commit "docs: checklist of TEST-2377" on task/test-2377, on the baseline 262b83f29bbfdc431fa668d2efe4d305e3901303.
*   Next: spec review round 1.
*   Read: docs/tasks/test-2377/egm_lite_checklist.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
