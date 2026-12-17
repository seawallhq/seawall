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

- [x] Writing audit of the six documents. For each document, run better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, in full, and apply each skill's fixes before the next skill runs:
    *   [README.md](../../../README.md)
    *   [SECURITY.md](../../../SECURITY.md)
    *   [CONTRIBUTING.md](../../../CONTRIBUTING.md)
    *   [helper/install.md](../../../helper/install.md)
    *   [range/README.md](../../../range/README.md)
    *   [docs/evidence-schema.md](../../evidence-schema.md)

    Keep every fact, command, path, version, link, heading anchor that a link points to, code block and table value as it is. Record the result in the section "Writing audit" below: for each document and each skill, the findings and what changed, or "no finding".
- [x] [AGENTS.md](../../../AGENTS.md) rule 18 (modify): a change that adds or edits a user-facing document runs the three audits on the changed document before the diff review, in the order above, and records them in the checklist under the heading `## Writing audit

Each document was read in full with each skill, in the order better-writing, no-ai-slop (detect mode first, then edit) and humanizer. Classes for better-writing: `README.md`, `docs/evidence-schema.md` and the reference parts of `helper/install.md` and `range/README.md` are concepts. `SECURITY.md`, `CONTRIBUTING.md` and the numbered steps are tasks.

### README.md

*   better-writing: two findings, both fixed. Passive voice: `a record that can be verified without the tool` became `a record that anyone can verify without the tool`. Perfect tense: `No organisation has been asked` became `So far, nobody asked an organisation`. The goal table keeps its passive cells, such as `The range is built by the author.`, because it copies the goal table of the design word for word.
*   no-ai-slop: detect found no pattern to cut. The line `It does not mean the target is secure.` is a real correction, not a binary-contrast tic, so it stays. The list under "What the tool does not claim" is the scope list of the design and stays.
*   humanizer: no finding. The four sentences of the opening that start with `It` each carry one goal, and no dash, bold label, triad or closer appears.

### SECURITY.md

*   better-writing: one finding, fixed. Passive voice: `The fix is not developed in public until it is released.` became `Nobody works on the fix in public before its release.`
*   no-ai-slop: no finding.
*   humanizer: no finding.

### CONTRIBUTING.md

*   better-writing: two findings, both fixed. Shape: the page opened with a heading and no opening sentence. It now opens with one sentence that says what the file covers. Prohibition wording: the sentence that sent a security flaw to `SECURITY.md` became an instruction and a `Never` sentence.
*   no-ai-slop: one finding, fixed by the same edit. The old sentence was a binary contrast of the form `goes to X, not to Y`.
*   humanizer: no further finding.

### helper/install.md

*   better-writing: six findings, all fixed. Sentence length over 20 words: the `UsePAM` sentence, the `command=` bullet, the `StrictModes` sentence and the `blocked`, `restricted` and `allowed` sentence were split. Passive voice: `A prefix length of 0 is refused` now names the helper as the actor. Swap table: `performs the step` became `does the step`.
*   no-ai-slop: detect found no pattern. No change.
*   humanizer: no finding. The exit code lists repeat one shape on purpose, as reference lists.

### range/README.md

*   better-writing: seven findings, all fixed. Banned person: the four uses of `the user` became `the account that runs the range`, `that account` and `your own`. Sentence length over 20 words: the sentence on the owner's range host, the refusal and start-up sentences of `up.sh` (now a lead-in, a list of the four refusal cases and four sentences), the tunnel sentence, the `CIDATA` sentence and the sentence on `libde265-0` were split.
*   no-ai-slop: one finding, fixed. Colon reveal: ``a failed download in `up.sh` means: move the pin`` became a condition before the command, ``If a download in `up.sh` fails, move the pin``.
*   humanizer: no further finding.

### docs/evidence-schema.md

*   better-writing: two findings, both fixed. Passive voice: `object keys ... are sorted, and strings are escaped` now names the crate as the actor. Sentence length over 22 words: the sentence on the canonical check of the crate's `verify_chain` was split.
*   no-ai-slop: one finding, fixed by the first edit above. The colon after `serde_json` introduced a reveal, and the new text uses two sentences.
*   humanizer: no further finding.

### Fact check

`rtk bypass git show 76765aeb67b7a5fd34c4007255356f5e414c85d2:<file>` against the working file, for the six documents: the multisets of fenced code blocks, inline code spans, link targets, headings and numbers in prose are the same before and after. No heading changed. Every difference is a wording change inside prose. `scripts/check_docs.py` passes on the six files.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: required

## Handoff

*   Step done: build. All change targets done, writing audit recorded, targeted checks pass.
*   Head: the commit "feat: writing audit of the user-facing documents (TEST-2330)" on task/test-2330.
*   Next: diff review round 1 of the diff from the merge base with origin/main.
*   Read: this checklist, section "Writing audit".
