# Spec review: TEST-2330

## Round 1

[P1] Change target "task-runner.js (modify)": the checklist puts the audit sentence in the build step prompt only (the array at the build step, next to "Update every document that describes the changed behavior (AGENTS.md rule 18)"). The Macro task asks for it in "the runner's builder brief", and the checklist's own "Checked on 2026-12-17" names that brief as the array `BUILDER` in .claude/workflows/task-runner.js. The new rule 18 text covers every change that adds or edits a user-facing document, but the triage and fix steps of the capped diff rounds, the code-review fix step and the rebase fix step also start from `BUILDER` and can edit README.md or another user-facing document. With the sentence in the build step only, those edits reach the next review with no audit and no updated record, and the diff reviewer then raises a missing record that the builder brief never asked for. Fix: add the audit sentence as one string of the `BUILDER` array (it then reaches every builder step, the build step included), say there that a later edit of an audited document updates its entry under "Writing audit", and keep the stub.mjs assertion on the build prompt, which includes `BUILDER`. Update the change target text and the SKILL.md section 5 bullet to match ("a builder step that adds or edits a user-facing document", not only the build).

[P2] Change target "Fact check of the audit": the compared sets are code spans, fenced code blocks, link targets, numbers and paths. Headings are missing, yet the change target promises to keep "heading anchors that a link points to", and scripts/check_docs.py checks only the file part of a link target, not its `#anchor`. No tracked file links to an anchor in the six documents today (git grep finds none), but readers and outside pages can. Fix: add the set of headings of each document to the fact check, and treat a changed heading as a fact change unless no link in the repository points to its anchor and the record says so.

[P2] Change target "diff-review-prompt.md (modify)": the spec-review prompt (.claude/skills/task/references/spec-review-prompt.md) is not changed, so a later spec review does not check that a checklist which plans to edit a user-facing document also plans the audit and its "Writing audit" section. The gap surfaces only at the diff review, as a P1. Fix: either add one rubric clause to the spec-review prompt (a checklist that adds or edits a user-facing document plans the three audits and a "Writing audit" section), or list its omission under "Pre-review exclusions" with the reason.

[P3] Change target "AGENTS.md rule 18 (modify)": rule 3 lists what the checklist holds (the reviewer lines, "## Handoff"). The audit record becomes a required part of the checklist for some tasks but rule 3 will not mention it. Fix: add one sentence to rule 3 that points to the rule 18 audit record, or say in rule 18 under which heading the record goes ("## Writing audit", as this checklist uses).

### Triage

*   [1] [P1] PROPOSE FIX. Verified: the build step prompt (task-runner.js, the line "Update every document that describes the changed behavior (AGENTS.md rule 18)") is one of several prompts that start from the `BUILDER` array, and the triage, fix, code-review fix and rebase fix steps can also edit a user-facing document. Fix: the task-runner.js change target now adds the audit sentence as one string of the `BUILDER` array, with the clause that a later edit of an audited document updates its entry under "## Writing audit". The stub.mjs assertion stays on the build prompt, which holds `BUILDER`. The SKILL.md section 5 target now says "a builder step that adds or edits a user-facing document".
*   [2] [P2] PROPOSE FIX, trivial. Fix: the fact check now also compares the set of headings of each document. A changed heading counts as a fact change unless no link in the repository points to its anchor and the record says so.
*   [3] [P2] PROPOSE FIX, trivial. Fix: a new change target adds one rubric clause to spec-review-prompt.md: a checklist that adds or edits a user-facing document plans the three audits and a "## Writing audit" section.
*   [4] [P3] PROPOSE FIX, trivial. Fix: the AGENTS.md rule 18 target now names the heading of the record, "## Writing audit", and adds one sentence to rule 3 that points to it.

All four fixes are in the checklist. No follow-up is left for followups.md.

Final verdict: findings 1 P1, 2 P2, 1 P3

## Round 2

[✅ LGTM]

[P2] Change target task-runner.js (BUILDER sentence) and SKILL.md section 5: the standing rule tells every later builder step to run better-writing, no-ai-slop and humanizer, but the runner passes no way to reach them. The egm-lite skill gets an explicit path through the `egm_lite` argument, while the three writing skills get none, and the tracked files may not hold their local paths. An unattended builder that cannot start a skill by name (humanizer is a plugin skill) then has no SKILL.md to read, and could skip the audit or write a record without running it. Fix: make the BUILDER sentence say that the builder starts each skill by name and, when it cannot, returns outcome "escalate" with a reason such as "writing skill unavailable: <name>", so the coordinator can run the audit in the manual flow. Say the same in the SKILL.md section 5 bullet.

[P2] Change target diff-review-prompt.md: "check that the audit changed no fact, command, path, version or link" fits this task, where the whole change is wording, but not a later task that changes behavior and updates README.md on purpose. There the reviewer cannot tell an audit edit from an intended fact change. Fix: word the clause as "the audit's own edits change no fact, command, path, version or link. Fact changes that the checklist plans are reviewed as usual."

[P3] Section "## Writing audit": `scripts/check_docs.py` applies its wording rules to `egm_lite_checklist.md`, which is not a review record. An audit entry that quotes the tell it removed (a dash, "leverage", "robust", a semicolon, a modal) fails the check. Fix: quote each removed phrase in a code span, or describe it without quoting, and run `scripts/check_docs.py` after the section is filled.

### Triage

*   [1] [P2] PROPOSE FIX, trivial. Fix: the task-runner.js target now says that the builder starts each skill by name and, when it cannot start one and has no path to its SKILL.md, returns outcome "escalate" with a reason such as `writing skill unavailable: <name>`. The SKILL.md section 5 target and the blind-spot risk say the same.
*   [2] [P2] PROPOSE FIX, trivial. Fix: the diff-review-prompt.md target now says that the audit's own edits change no fact, command, path, version or link, and that fact changes the checklist plans are reviewed as usual.
*   [3] [P3] PROPOSE FIX, trivial. Fix: the "Writing audit" section now says that an entry quotes a removed phrase only in a code span, or describes it without a quote, and that `scripts/check_docs.py` runs after the section is filled.

All three fixes are in the checklist. No follow-up is left for followups.md.

Final verdict: LGTM
