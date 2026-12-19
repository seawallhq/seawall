# Checklist: Remove rtk from the task process

Macro task: 01a28db2-faee-787a-b317-4cbc132f3c6e
Task id: test-2380
Branch: task/test-2380
Review baseline: eb393c91c677deeef7dfb78841c53e4b9dbf1a71
Design sections for the reviewers: none. No design document under `docs/designs/` describes the runner's step briefs, the `/task` skill's builder brief or the diff commands (`grep -rn 'rtk\|command-output filter' docs/designs` finds nothing).
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the change is light for "The integration check": only `*.md` files and `.claude/` change, and the runner stub test of step 8 must pass), rule 1 (Start), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change: AGENTS.md and the skill change with the runner, and no user-facing document changes, so no writing audit), "Lessons from earlier repositories" (the diff line that changes)

## Goal

The owner uninstalled the rtk command-output filter on 2026-12-19, so every `rtk bypass <cmd>` in the repository fails with "command not found". Remove every mention of rtk outside the records, write diffs and range-diffs with plain `git`, and tell every builder to read a whole file to its end (the Read tool part by part, or long shell output written to a file) and never to write back a file that it read only in part. The code-review fix of [2] replaced the first wording, which named `cat`.

## Dependency

None. Every file the task changes is on `main` at the review baseline, and the branch starts there with a clean tree.

## Decisions

*   **The search.** `git grep -n -i rtk -- . ':!docs/tasks'` at the baseline finds exactly three lines: `.claude/workflows/task-runner.js` lines 282 and 549, and `AGENTS.md` line 319. The two hits under `docs/tasks/test-2330/` are records and stay, as the task says.
*   **Runner, `diffInstruction`** (line 282): the sentence becomes "Then write the diff for the next review to <diff file> with plain git, using <base text>. For example: git diff <base> > <diff file>." It drops "with rtk bypass", and the example has no `rtk bypass`.
*   **Runner, rebase step** (line 549): step 4 becomes `4. git range-diff --creation-factor=100 <old base>..<old head> <new base>..<new head> > <range-diff file>.`
*   **AGENTS.md** (line 319): the lesson becomes "Pass diffs to reviewers as files: `git diff <base> > FILE`. A reviewer reads the whole diff from the file." The sentence about the output filter goes.
*   **Whole-file reads, runner.** The `BUILDER` brief (lines 92 to 112) is the shared preamble of every builder step brief, so one new line there reaches every step. The code-review fix of [2] replaced the first wording ("Read a whole file with cat or the Read tool. ...") with the line that starts "When you need a whole file, read all of it": read with the Read tool part by part, with offset and limit, until the end, or write long shell output to a file and read that file, prefer exact-string edits, and never write back a file read only in part. It goes right after the line "Read sections of large files by grep. ...", which it qualifies.
*   **Whole-file reads, skill.** `.claude/skills/task/references/` holds only the two reviewer prompts (`spec-review-prompt.md`, `diff-review-prompt.md`). Reviewers change no file, so the write-back rule does not apply to them, and the prompts stay as they are. The builder prompt of the manual flow is the brief list in [SKILL.md](../../../.claude/skills/task/SKILL.md) "The manual flow", step 1 (line 195), which lists what "the runner's builder steps hold". The new rule is added to that list, so the manual-flow builder gets it too.
*   **The stub test.** `scripts/tests/task-runner/stub.mjs` checks no rtk text (`git grep` finds none) and checks `'git diff ' + H.h2 + ' '` in a fix-diff prompt (line 274), which the plain `git diff <base>` keeps. No test change is needed. The stub test must still pass.

## Change targets

- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (Modify, line 282 in `diffInstruction`): the diff file written with plain `git diff <base> > FILE`, no rtk.
- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (Modify, line 549 in the rebase step): `git range-diff ... > FILE`, no rtk.
- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (Modify, the `BUILDER` constant, after line 102): the whole-file read and no-partial-write-back line.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify, line 319, "Lessons from earlier repositories"): plain `git diff <base> > FILE`, and the reviewer reads the whole diff from the file.
- [x] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (Modify, line 195, "The manual flow" step 1): the brief list names the whole-file read rule.
- [x] Targeted checks: the parse check of the runner (`node --check` rejects the workflow's top-level `return`, so the parse check is the one in `test_task_runner.sh`), `scripts/tests/task-runner/test_task_runner.sh`, `scripts/check_docs.py`, and `git grep -n -i rtk -- . ':!docs/tasks'` finds nothing. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The `integration` run of the pull request: the change is light, so it must print `check-integration.sh: PASS light`.
*   The next runner run after the merge writes its diff files with plain `git diff`. Each diff file must be whole: its `diff --git` headers must match `git diff --name-only <base>`.

## Unverified blind-spot risks

*   None. Every claim above comes from the files at the review baseline.

## Pre-review exclusions

*   The records under `docs/tasks/`, `docs/tasks/test-2330/egm_lite_checklist.md` among them, keep their rtk text: they record what was run then.
*   The reviewer prompts under `.claude/skills/task/references/` do not change (see "Decisions").
*   The owner's global agent settings outside the repository are not part of this task.

## Coordinator decisions

*   Code review finding [1] (contested): the coordinator accepts the contest. rtk is uninstalled on the machine that runs the runner: no rtk binary, no hook that calls rtk and no RTK.md, so nothing shortens the output of `git diff` or `git range-diff`. Accepted by: coordinator

## Contested findings

*   Code review finding [1], important, `.claude/workflows/task-runner.js` line 283 and rebase step 4 (line 550): an rtk rewrite hook shortens a diff file written with plain `git`. Evidence: `command -v rtk` finds nothing, no user, project or worktree `settings.json` has a hook that calls rtk, the user's global `CLAUDE.md` names no `RTK.md`, and without an rtk binary a leftover hook makes `git diff` fail and leaves an empty file, never a condensed one (code-review.md, "Triage", [1]). A standing completeness check of each diff file is in followups.md. Accepted by: coordinator

Spec review: not required

## Handoff

*   Step done: diff review round 3 (rebase) passed (LGTM, one P3 to followups.md, one P3 fixed in the records).
*   Head: the records commit after 6af0643, the last reviewed head.
*   Next: the rebase push and result line, then the coordinator merges.
*   Read: diff-review.md, followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
