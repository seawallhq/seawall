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

## Round 3 (fix-diff)

Reviewed head: 1c0d78034892a744c29c62f9b75c843d9a739c71

[✅ LGTM]

Fix-diff round (AGENTS.md rule 16): the review covers only `git diff dd065cbda98f57d853d1306cc147e475fc1c50bf` at head 1c0d78034892a744c29c62f9b75c843d9a739c71. The diff file equals that diff regenerated in the worktree, and the tree is clean at that head.

Checked with no finding:

*   README.md line 39: "Nobody has asked an organisation yet whether it wants the tool." is grammatical and keeps the fact (no organisation asked, demand gate before M1). The README.md entry of the writing audit records the change.
*   range/README.md line 94: "nothing of the SSH setup of the account that runs the range" matches the other former "the user" replacements in the file and keeps the command block below it unchanged. No "your own" or "the user" remains in the file.
*   Checklist "Fact check": I reran the comparison of inline code spans outside fenced blocks against 76765aeb67b7a5fd34c4007255356f5e414c85d2 for the six documents. The only difference is one added `StrictModes` span in helper/install.md (151 to 152), as the record now says.
*   code-review.md holds the output and a triage for each of the five findings; findings 2 and 3 are in followups.md, and the round 2 P3 follow-ups are marked fixed.
*   `scripts/check_docs.py` passes (73 files, 0 problems).

[P3] docs/tasks/test-2330/egm_lite_checklist.md, "### range/README.md", better-writing entry: its first sentence still lists `your own` among the replacements of `the user`, and the next sentence says finding 4 replaced it. The record reads correctly in order, but a reader of only the first sentence gets the old wording. Fix, if wanted: drop `and \`your own\`` from the first sentence or say "(later replaced, see below)".

### Triage

*   [P3] checklist "### range/README.md", better-writing entry: the first sentence still listed `your own` among the replacements of `the user`: PROPOSE FIX, applied (trivial, records folder only). The first sentence now says the fourth use became `your own`, later replaced by code review finding 4. No file outside the records folder changed.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: f27b485cf2b1bb215b2f8dada64e82fde2a7a88f

[✅ LGTM]

Clean claim checked. I ran `git range-diff --creation-factor=100 76765aeb67b7a5fd34c4007255356f5e414c85d2..3fd6eeda5a5abb47777be5f09af9dcf7232a0b0e c2f6a2eef4c00c3e75bef9ef9c26843820a300bd..f27b485cf2b1bb215b2f8dada64e82fde2a7a88f` in the worktree. Its output matches the range-diff file byte for byte.

- All 10 task commits are paired with `=`. No commit is unpaired, and no pair shows a changed added or removed line, a changed file header or a changed hunk header.
- Both ranges have 10 commits.
- The new head f27b485cf2b1bb215b2f8dada64e82fde2a7a88f is the reviewed head and the worktree `HEAD`. The tree is clean. The new base c2f6a2eef4c00c3e75bef9ef9c26843820a300bd is `origin/main` and the merge base of the new head.
- The old base 76765aeb67b7a5fd34c4007255356f5e414c85d2 is the merge base of the old head.
- The last reviewed head 1c0d78034892a744c29c62f9b75c843d9a739c71 is an ancestor of the old head 3fd6eeda5a5abb47777be5f09af9dcf7232a0b0e. `git diff --name-only` between them lists only `docs/tasks/test-2330/code-review.md`, `diff-review.md`, `egm_lite_checklist.md` and `followups.md`, all in the records folder. The old head holds no unreviewed code.

[P3] The new base brings in a user-facing document that the audit never saw. Main added `docs/dagger-pilot.md` (TEST-2326) and a README.md line that links to it (README.md:47). The new AGENTS.md rule 18 (AGENTS.md:273-274) counts every Markdown file outside `docs/designs/`, `docs/tasks/`, `.claude/` and `AGENTS.md` as user-facing, so `docs/dagger-pilot.md` is one, but it has no writing audit record. The Macro task fixed its document list on main as of 2026-12-17, so this round does not block on it. Fix: add a follow-up in `docs/tasks/test-2330/followups.md` to audit `docs/dagger-pilot.md` and the new README.md line with the three skills.

### Triage

*   [P3] the new base adds `docs/dagger-pilot.md` and a README.md line that links to it, with no writing audit record: PROPOSE FIX, deferred to followups.md. The Macro task fixes its document list as of main on 2026-12-17, and a fix now would change files outside the records folder after the last reviewed head (rule 5).

Final verdict: LGTM
