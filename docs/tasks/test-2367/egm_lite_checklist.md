# Checklist: Runner: close a diff round with LGTM when only P2/P3 remain

Macro task: 01a28d5f-c6a4-796a-9db7-80e5b3a453eb
Task id: test-2367
Branch: task/test-2367
Review baseline: 1678adaced2126eb8710541ec8b8776680d27b14
Design sections for the reviewers: none. No design document describes the task runner or the records format: the process lives in AGENTS.md and [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (section 5 "Start the runner", the verify step, and section 6 "Handle a runner result", phase `verify` and "The manual flow"). [check_library.md](../../designs/check_library.md) "Testing" lists the `docs` and `runner` steps of `scripts/check.sh` by name only, and this task keeps those names.
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 7 `docs` and step 8 `runner`), rule 1 (Start: the verify step), rule 3 (Records), rule 4 (Review file format: the round, its first line and the exact verdict lines), rule 5 (No change after the last diff review: a records-only fix needs no new round), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block: P2 and P3 go to `followups.md`), rule 17 (Contested findings), rule 18 (Documentation is part of the change)

## Goal

TEST-2358, TEST-2364 and TEST-2366 stopped at the runner's verify step: the triage of a diff round whose reviewer answered `[✅ LGTM]` and listed only P2 or P3 findings ended the section with `Final verdict: findings N P3` instead of `Final verdict: LGTM` (for example commit 6ef2e63, `docs/tasks/test-2366/diff-review.md`, before its records-only fix). Each needed a manual fix. This task makes the triage write `Final verdict: LGTM` for such a round, and catches a wrong verdict line right after the triage, before the verify step, in two places: in the runner, from a value the triage returns, and deterministically in `scripts/check_docs.py`, which the triage runs before it commits and `scripts/check.sh` runs before every push. The deterministic catch before the verify step is the `scripts/check.sh` run of the publish step. The runner guard reads a value that the triage reports, and the triage's own `scripts/check_docs.py` run depends on the builder.

## Dependency

None. The branch starts at 1678ada, the head of `main`, with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **What passes.** Unchanged: a round passes when the first line of the reviewer output is exactly `[✅ LGTM]` (rule 4), which means no P0 or P1 is open (rule 13). The verdict line follows that line only: `Final verdict: LGTM` for a passing round, whatever P2 or P3 findings it lists after the first line, and `Final verdict: findings ...` with a count otherwise (or `Final verdict: known risks` after the last spec round, rule 14).
*   **Triage prompt.** Item 3 of the triage prompt in `reviewRound` says it in those words: on a passing round, P2 and P3 findings listed after `[✅ LGTM]` go to `followups.md` (or are fixed as item 4 allows) and do not change the verdict, which is exactly `Final verdict: LGTM`. A new item before the commit runs `scripts/check_docs.py` on the records file and fixes what it reports. The step returns the verdict line it wrote.
*   **Runner guard.** A new `TRIAGE_SCHEMA` (the fields of `STEP_SCHEMA` plus a required `final_verdict`, "the last line of the section that starts with Final verdict:, exactly as written") for the triage steps of every review round, spec and diff, kinded rounds included. After the triage, the runner compares the line in code with the expected one (`exact` as in the verify step: only a trailing carriage return stripped): `Final verdict: LGTM` for a passing round. For a failing round, it expects a line that starts with `Final verdict: findings `, or exactly `Final verdict: known risks` after the last spec round. On a mismatch it runs one builder step `verdict-fix:<kind>-<n>` (STEP_SCHEMA plus `final_verdict`): replace that section's verdict line with the expected one in the records file only, run `scripts/check_docs.py` on it, update `## Handoff`, commit, and return the head and the line. A records-only change needs no new round (rule 5), so `st.lastReviewed` and `st.lastRoundHead` stay. When the line is still wrong, the run escalates in the round's phase key with a reason that quotes the line and names the records file. `st.head` takes the fix step's head. In a failing, non-last diff round, the fix step runs before the `scripts/check.sh` run and the next round's diff file of triage item 4, so the next round's `Reviewed head:`, its diff file and its check log name the same commit. The runner never repeats the fix step.
*   **`scripts/check_docs.py` rule `verdict`.** For `docs/tasks/*/spec-review.md` and `docs/tasks/*/diff-review.md`: a section runs from its `## Round ` heading to the next `## Round ` heading outside a fenced block, or to the end of the file, so a `## ` heading in the reviewer output does not end it. Each section starts its reviewer output at the first non-blank line after the heading, after a `Reviewed head:` line when there is one. When that line is exactly `[✅ LGTM]`, the last line of the section that starts with `Final verdict:` must be exactly `Final verdict: LGTM`. When it is not, that last line must not be `Final verdict: LGTM`. A section with no `Final verdict:` line is a finding too. Lines inside fenced code blocks do not count. The finding prints as `PATH:LINE: verdict: TEXT` with the line of the verdict, or of the heading when the section has none. The rule reads review records, which the wording rules skip. A scan of every existing `spec-review.md` and `diff-review.md` on the baseline found no violation, so the rule needs no exception for old records (exec runs the rule on the whole tree to confirm).
*   **Scope of rounds.** The `(rebase)` rounds that `scripts/rebase-clean.sh` writes start with `[✅ LGTM]` and end with `Final verdict: LGTM`, so they pass the new rule unchanged. `scripts/merge.sh` and the verify step stay as they are.

## Targets

- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (Modify): `reviewRound` triage prompt item 3 and the new check_docs item, `TRIAGE_SCHEMA`, the comparison after the triage and the one `verdict-fix` step with its escalation, as "Decisions" says. A comment on the guard names the three tasks it comes from.
- [x] [scripts/tests/task-runner/stub.mjs](../../../scripts/tests/task-runner/stub.mjs) (Modify): the stub triage answers return `final_verdict` through a helper `triaged(head)`, a function answer `(prompt) => ...` that derives the expected line from the triage prompt: `Final verdict: LGTM`, `Final verdict: findings 1 P1`, or `Final verdict: known risks` when the prompt asks for it. `cleanScript` and the existing flows use it, and only the new flows override it with a wrong line. New flows: (1) a passing diff round whose triage returns `Final verdict: findings 2 P3` runs `verdict-fix:diff-1` and ends `ready`, and the fix step's prompt names the records file and `Final verdict: LGTM`. (2) the same with a fix step that returns the wrong line again escalates in phase `diff` and quotes the line. (3) a passing spec round with the wrong line runs `verdict-fix:spec-1`. (4) a failing, non-last diff round whose triage returns `Final verdict: LGTM` runs the fix step with `Final verdict: findings` in its prompt, and the next round's prompt names the fix step's head as its reviewed head. (5) a passing round with the right line runs no fix step. (6) a triage answer without `final_verdict` escalates `agent failed: triage:diff-1`. (7) the triage prompt of a passing round says that P2 and P3 findings do not change `Final verdict: LGTM`.
- [x] [scripts/check_docs.py](../../../scripts/check_docs.py) (Modify): the rule `verdict` of "Decisions", and the docstring.
- [x] [scripts/tests/test_check_docs.sh](../../../scripts/tests/test_check_docs.sh) (Modify): cases in temporary folders: a passing round that lists P3 findings and ends `Final verdict: findings 1 P3` (finding), the same ending `Final verdict: LGTM` (clean), a round with `Reviewed head:` before `[✅ LGTM]` (clean), a failing round that ends `Final verdict: LGTM` (finding), a section with no verdict line (finding), a passing round whose reviewer output holds a `## Findings` heading and ends `Final verdict: LGTM` (clean), a `Final verdict:` line inside a fenced block that does not count, a spec round with `Final verdict: known risks` after a P1 (clean), a `(rebase)` round in the form `scripts/rebase-clean.sh` writes (clean), and a `code-review.md` that the rule does not read.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify): in rule 4, one sentence that a passing round ends with `Final verdict: LGTM` also when it lists P2 or P3 findings, which go to `followups.md` (rule 13). In "Build and test" step 7, one clause that `scripts/check_docs.py` also checks the verdict line of each round of `spec-review.md` and `diff-review.md` against its first line.
- [x] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (Modify): section 5, the triage returns its verdict line and the runner corrects a wrong one with one records-only step before it escalates. The triage of "The manual flow" states the same rule for the verdict line.
- [x] [.claude/skills/task/references/diff-review-prompt.md](../../../.claude/skills/task/references/diff-review-prompt.md) and [spec-review-prompt.md](../../../.claude/skills/task/references/spec-review-prompt.md) (Modify): the opening paragraph (builder text, outside the reviewer's text block) says that the builder's triage ends a round whose first line is `[✅ LGTM]` with `Final verdict: LGTM`, P2 and P3 findings included. The reviewer's text block stays as it is.
- [x] [scripts/README.md](../../../scripts/README.md) (Modify): the `check_docs.py` row names the verdict check. The writing audit of rule 18 runs on it (better-writing, no-ai-slop, humanizer, in that order), recorded under a `## Writing audit` heading in the checklist.
- [x] Targeted checks while iterating: `scripts/tests/task-runner/test_task_runner.sh`, `bash scripts/tests/test_check_docs.sh`, `python3 scripts/check_docs.py` on the whole tree, `shellcheck` on the changed shell test. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The next real runner run of a task whose diff round passes with P2 or P3 findings: it ends `ready` with no manual records fix. The stub flows cover the logic before that.

## Unverified blind-spot risks

None. The runner's agent results and the records are under this repository's control, and the stub test exercises every new path.

## Pre-review exclusions

*   A reviewer that lists only P2 or P3 findings without `[✅ LGTM]` as its first line: rule 4 makes that a failing round, and changing what passes is outside the task.
*   `scripts/merge.sh`, `.github/workflows/records.yml` and the verify step: they already refuse a wrong verdict line, and this task moves the catch earlier.
*   `code-review.md` and its `Blocking issues:` line.

## Code-review fixes

*   Finding 1 (important), `scripts/check_docs.py`: in `check_verdicts`, an open fence ends at a `### Triage` heading, or at a `## Round ` heading when it does not close before the next `### Triage` heading (`closes_before_triage`, `FenceTracker.close`). Docstring updated. Two cases in `scripts/tests/test_check_docs.sh`: an unclosed reviewer fence with clean rounds (clean), and the same with a wrong round 2 verdict (finding on its line). The clean case fails on the previous `check_docs.py`.
*   Finding 2 (important), `.claude/workflows/task-runner.js`: triage item 3 of the last failing spec round asks only for `Final verdict: known risks`. Its verdict-fix step adds the `## Known risks` section when the checklist has none. New stub flow "the last failing spec round asks for known risks only, and its verdict-fix step adds the Known risks section". The matching entry left followups.md.
*   Finding 5 (nit), `.claude/workflows/task-runner.js`: verdict-fix item 1 now says that outside the records file only the checklist's `## Handoff` section changes (and `## Known risks` after the last spec round).
*   Finding 6 (nit), `scripts/tests/task-runner/stub.mjs`: the assertion uses the literal `'Return the head sha and final_verdict'`. The matching entry left followups.md.
*   Findings 3 and 4 stay in followups.md.

## Coordinator decisions

*   Diff review round 2 (fix-diff), finding 1 (P1): an earlier step truncated this checklist, and the triage of round 2 restored it from 8ed7b8f, a records-only repair. That repair closes the finding. One decision round reviews it.

Accepted by: coordinator

> **BLUF:** The change touches two production code files, the runner workflow and the docs checker, and changes the control flow of the runner's asynchronous agent steps, so a spec review comes before the build.

---

Spec review: required

## Handoff

*   Step done: diff review round 3 (decision) on the records-only repair of the round 2 P1, which the coordinator accepted: LGTM. code-review.md ends with "Blocking issues: none".
*   Reviewed head: 75116f8eda45d0ccf1d6ff6a20e2a4e71158db5f. Head: the commit "docs: record decision round 3 of TEST-2367".
*   Next: the coordinator merges with scripts/merge.sh.
*   Read: this checklist, diff-review.md, code-review.md, followups.md.

## Writing audit

*   scripts/README.md, the `check_docs.py` row. better-writing: the first draft was one sentence of 26 words, over the concept limit of 22. Split into two sentences. no-ai-slop (detect, then edit): no pattern found, no change. humanizer: no pattern found, no change.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
