# Diff review: TEST-2330

## Round 1

Reviewed head: 2360ea0a65855a9a2161811dbf229164af86cd67

[P1] docs/tasks/test-2330/egm_lite_checklist.md lines 33-80: the build commit (2360ea0) overwrote most of the spec-reviewed checklist. The rule 18 change target at line 33 now ends inside an unclosed code span ("under the heading `## Writing audit"), and the audit text follows directly in its place. Compared with b53161b, the commit dropped the change targets for diff-review-prompt.md, spec-review-prompt.md, task-runner.js, stub.mjs and SKILL.md section 5, the targeted-checks, fact-check and full check.sh targets, and the sections "## Test plan", "## Blind-spot risks", "## Pre-review exclusions", "## Spec gating" and the heading "## Writing audit" itself (`grep -n '^## '` on the checklist now lists only Goal, Checked on 2026-12-17, Change targets and Handoff). Effects: (a) the checklist has no "## Writing audit" section. AGENTS.md rule 3, rule 18, the runner's builder brief and the diff-review prompt all name that heading, so the audit record that the task's acceptance criteria ask for is not where the rules put it. The 18 entries are there, but under the rule 18 bullet, and the sub-headings "### README.md" and the rest now sit under "## Change targets". (b) The spec-reviewed plan that this round checks the code against is gone: the test plan (including the `git grep` for local skill paths and the 18-entry count), the exclusions (no audit of AGENTS.md, the skills or the designs; no check_docs.py change; no gate or dependency change) and the spec-gating reason. (c) The checklist no longer shows that the prompt, runner, stub and SKILL.md targets were planned or done. Fix: restore the checklist from b53161b and re-apply only the build's changes. Tick every change target, close the code span at the end of the rule 18 target, and put the audit text (the intro paragraph, the six "### <document>" entries and "### Fact check") under the restored "## Writing audit" heading, replacing its placeholder paragraph. Keep the new Handoff. Then rerun scripts/check_docs.py.

[P3] helper/install.md line 78: the split of the StrictModes sentence turns the conditions into plain statements: "`.ssh` has mode 0700 and `authorized_keys` mode 0600 ... The home folder is not group-writable or world-writable." The earlier colon list read as what StrictModes requires. The next sentence, "The steps above set them.", keeps the facts intact, but a reader can now take the lines as a description of every host. A lead-in such as "StrictModes requires these:" followed by the same facts would keep the condition.

Checked with no finding: the edits to the six user-facing documents keep every code span, code block, link target, heading, number and table value (I read the whole diff of each file). The new AGENTS.md rule 18 and rule 3 bullets, the diff-review and spec-review prompt clauses, the SKILL.md section 5 bullet and the BUILDER string agree on the definition of a user-facing document, on the order of the skills, on the "## Writing audit" heading and on the escalation reason "writing skill unavailable: <name>". `git ls-files '*.md'` outside docs/designs/, docs/tasks/ and .claude/ lists the six documents and AGENTS.md, as the checklist says. scripts/check_docs.py reports 0 problems on 70 files. scripts/tests/task-runner/test_task_runner.sh passes 74 of 74 flows, the brief flow with its two new assertions among them. No tracked file holds a local skill path. The change adds or updates no dependency and no gate file.

### Triage

*   [P1] checklist overwritten by the build commit: PROPOSE FIX, applied. The checklist is restored from b53161b with every change target ticked. The audit text (the intro paragraph, the six document entries and "### Fact check") now sits under the restored `## Writing audit` heading in place of its placeholder paragraph. The Test plan, Blind-spot risks, Pre-review exclusions and Spec gating sections are back, and the new Handoff is kept. `scripts/check_docs.py` passes.
*   [P3] helper/install.md line 78, the split `StrictModes` sentence reads as a statement: PROPOSE FIX, applied (trivial). The sentence now ends in the lead-in `StrictModes requires these:` and a two-item list of the same facts, followed by `The steps above set them.` No fact changed. The helper/install.md entry of the writing audit records the edit.

Final verdict: findings 2

## Round 2

Reviewed head: dd065cbda98f57d853d1306cc147e475fc1c50bf

[✅ LGTM]

The review covers head dd065cbda98f57d853d1306cc147e475fc1c50bf. The diff file equals `git diff 76765aeb67b7a5fd34c4007255356f5e414c85d2 HEAD` (the merge base with origin/main).

Checks run in the worktree: `scripts/check_docs.py` (72 files, 0 problems); `scripts/tests/task-runner/test_task_runner.sh` (74 of 74 flows, the brief flow includes the two new assertions); `git grep` for local skill paths finds none outside the checklist's own test-plan line. Mechanical fact check of the six documents against the baseline: fenced code blocks, link targets, headings and numbers in prose are identical; inline code spans are identical except for one added span (see the P3 below). The runner handles outcome "escalate" from any builder step generically (`.claude/workflows/task-runner.js` line 242), so the new "writing skill unavailable" reason needs no control-flow change. The checklist's "## Writing audit" holds all 18 entries (six documents times three skills). AGENTS.md rules 3 and 18, `diff-review-prompt.md`, `spec-review-prompt.md`, the `BUILDER` string and `.claude/skills/task/SKILL.md` section 5 give the same definition of a user-facing document and the same record heading.

[P3] docs/tasks/test-2330/egm_lite_checklist.md, section "Writing audit" > "Fact check": it says the multisets of inline code spans are the same before and after. After the round 1 fix, `helper/install.md` lines 78-83 add the lead-in `StrictModes` requires these:, so the document now has one more `StrictModes` span (151 to 152 spans). No fact changed. Fix: add a sentence saying that the round 1 lead-in repeats `StrictModes` once, or rerun the comparison and record the result.

[P3] README.md line 39: "So far, nobody asked an organisation whether it wants the tool." The simple past with "So far" reads awkwardly, and it replaces a perfect tense that fit the meaning. The fact is unchanged. Fix, if wanted: "Nobody has asked an organisation yet whether it wants the tool."

### Triage

*   [P3] checklist "Fact check" says the inline code spans are the same before and after, but the round 1 lead-in in helper/install.md adds one `StrictModes` span: PROPOSE FIX, deferred to followups.md. No fact changed. A fix now would change only the records, but the round passed and the note is a nit.
*   [P3] README.md line 39, "So far, nobody asked an organisation whether it wants the tool." reads awkwardly: PROPOSE FIX, deferred to followups.md. A fix changes a file outside the records folder after the last reviewed head and would need a new round (rule 5).

Final verdict: LGTM
