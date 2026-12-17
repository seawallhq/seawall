# Checklist: M0-Q Writing audit of the user-facing documents

Macro task: 01a2843f-0428-7a5d-abcf-9ed6578b8aa6
Task id: test-2330
Branch: task/test-2330
Review baseline: 76765aeb67b7a5fd34c4007255356f5e414c85d2
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "What the tool claims", "The helper", "Record", "Test range", "Target Files to Create/Modify" > "1. Repository root (M0)", "2. `helper/` (M0)", "9. `range/` (M0)" and "10. `docs/`". The change edits no design section. These sections hold the facts that the audited documents restate, and the audit must keep them.
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) rule 3 (Records), rule 10 (No AI attribution), rule 12 (Small tasks), rule 18 (Documentation is part of the change), "Build and test" (step 8, the runner stub test)

## Goal

Run a full writing audit of every user-facing document with three skills, in this order: better-writing, no-ai-slop and humanizer. Apply what each finds. The audit changes wording, never behavior: every fact, command, path, version and link stays as it is. Then make the audit a standing rule: AGENTS.md rule 18, the diff-review prompt and the runner's builder brief ask for it whenever a user-facing document changes.

## Checked on 2026-12-17

*   The six documents of the Macro task exist at the baseline: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `helper/install.md`, `range/README.md` and `docs/evidence-schema.md`.
*   `git ls-files '*.md'` outside `docs/designs/`, `docs/tasks/` and `.claude/` lists exactly those six and `AGENTS.md`. So the rule "every Markdown file outside `docs/designs/`, `docs/tasks/`, `.claude/` and `AGENTS.md`" picks out the same six documents.
*   AGENTS.md rule 18 already says that documentation follows the three skills. It does not ask for an audit or a record of one.
*   The runner's builder brief is the array `BUILDER` in [task-runner.js](../../../.claude/workflows/task-runner.js). The build step adds the rule 18 sentence "Update every document that describes the changed behavior". The stub flow "brief: verdict lines stand alone, ..." in [stub.mjs](../../../scripts/tests/task-runner/stub.mjs) checks sentences of the build prompt with `includes`.
*   The skill files are on the builder's machine. Tracked files name the skills only, never their paths.

## Change targets

- [ ] Writing audit of the six documents. For each document, run better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, in full, and apply each skill's fixes before the next skill runs:
    *   [README.md](../../../README.md)
    *   [SECURITY.md](../../../SECURITY.md)
    *   [CONTRIBUTING.md](../../../CONTRIBUTING.md)
    *   [helper/install.md](../../../helper/install.md)
    *   [range/README.md](../../../range/README.md)
    *   [docs/evidence-schema.md](../../evidence-schema.md)

    Keep every fact, command, path, version, link, heading anchor that a link points to, code block and table value as it is. Record the result in the section "Writing audit" below: for each document and each skill, the findings and what changed, or "no finding".
- [ ] [AGENTS.md](../../../AGENTS.md) rule 18 (modify): a change that adds or edits a user-facing document runs the three audits on the changed document before the diff review, in the order above, and records them in the checklist under the heading `## Writing audit`, per document and skill, with the findings and what changed or "no finding". A later edit of an audited document updates its entry. A user-facing document is every Markdown file outside `docs/designs/`, `docs/tasks/`, `.claude/` and `AGENTS.md`. The rule names the six current ones as examples. The audit changes wording only. Rule 3 (modify) gets one sentence: when rule 18 asks for a writing audit, the checklist also holds its record under `## Writing audit`.
- [ ] [diff-review-prompt.md](../../../.claude/skills/task/references/diff-review-prompt.md) (modify): the rubric asks the reviewer to check, when the change adds or edits a user-facing document (the rule 18 definition), that the checklist holds the audit record for each changed document and each of the three skills, and that the audit's own edits change no fact, command, path, version or link. Fact changes that the checklist plans are reviewed as usual. A missing record is a `[P1]`.
- [ ] [spec-review-prompt.md](../../../.claude/skills/task/references/spec-review-prompt.md) (modify): one rubric clause: a checklist that adds or edits a user-facing document (the rule 18 definition) plans the three audits and a `## Writing audit` section.
- [ ] [task-runner.js](../../../.claude/workflows/task-runner.js) (modify): one new string in the `BUILDER` array, so every builder step gets it: a step that adds or edits a user-facing document runs the three audits on it and records them under `## Writing audit` in the checklist, and a later edit of an audited document updates its entry (AGENTS.md rule 18). The builder starts each skill by name. When it cannot start one and has no path to its SKILL.md, it returns outcome "escalate" with a reason such as `writing skill unavailable: <name>`, so the coordinator runs the audit in the manual flow. No control flow changes.
- [ ] [stub.mjs](../../../scripts/tests/task-runner/stub.mjs) (modify): the brief flow also checks that the build prompt, which holds `BUILDER`, holds the audit sentence.
- [ ] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) section 5 (modify, rule 18): the bullet list of builder duties says that a builder step that adds or edits a user-facing document runs the three audits and records them (AGENTS.md rule 18). A builder that cannot start a skill by name and has no path to its SKILL.md escalates, and the coordinator runs the audit in the manual flow.
- [ ] Targeted checks: `scripts/check_docs.py`, `scripts/tests/task-runner/test_task_runner.sh`, and the fact check below.
- [ ] Fact check of the audit: `rtk bypass git diff 76765aeb67b7a5fd34c4007255356f5e414c85d2 -- <the six documents>` to a file, and a comparison of the sets of code spans, fenced code blocks, link targets, numbers, paths and headings before and after. A changed heading counts as a fact change unless no link in the repository points to its anchor and the record says so. Record the result under "Writing audit". Each difference must be a wording change inside prose, or is undone.
- [ ] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>`, with no `-dirty` and no `tool-skips=`.

## Test plan

*   `scripts/check_docs.py` passes.
*   `scripts/tests/task-runner/test_task_runner.sh` passes, with the new assertion of the brief flow.
*   The fact check finds no changed command, path, version, link target, code block or linked heading in the six documents.
*   "Writing audit" has 18 entries: six documents times three skills.
*   `git grep -n -e '\.claude/skills/better-writing' -e 'no-ai-slop/SKILL' -e 'humanizer/SKILL'` finds no local skill path in a tracked file.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   None open. The three skills are files on the builder's machine. A builder that cannot start a skill reads its SKILL.md and follows it, as the Macro task says. An unattended builder with no path to the SKILL.md escalates instead (spec review round 2).

## Pre-review exclusions

*   The design documents in `docs/designs/`, `AGENTS.md`, the skills and the task records get no audit in this task: the Macro task puts them out of scope, and rule 18 already covers them. The new sentences in `AGENTS.md`, the diff-review prompt and `SKILL.md` still follow the three skills.
*   No change to `scripts/check_docs.py`: the audit is a judgment of the skills, and no script checks it.
*   No gate file changes, so the checklist has no `## Gate changes` section. No dependency changes (rule 20).

## Spec gating

Rule 3 asks for the spec review: the change edits [task-runner.js](../../../.claude/workflows/task-runner.js), an async workflow script whose steps the runner awaits in turn, and it changes the instructions that the runner, the reviewers and every later builder follow.

## Writing audit

The build step fills this section: for each document, one entry per skill, with the findings and what changed, or "no finding". Then the result of the fact check. An entry quotes a removed phrase only in a code span, or describes it without a quote, because `scripts/check_docs.py` checks the wording of this checklist. Run `scripts/check_docs.py` after the section is filled.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: required

## Handoff

*   Step done: triage of spec review round 2 (LGTM; 2 P2, 1 P3, all fixed in this checklist).
*   Head: the commit "docs: triage of spec review round 2 of TEST-2330" on task/test-2330.
*   Next: build (change targets of this checklist).
*   Read: this checklist.
