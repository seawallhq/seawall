# Checklist: M0 close: documentation drift

Macro task: 01a28963-6f90-7165-b701-bb14208bbe33
Task id: test-2336
Branch: task/test-2336
Review baseline: 1139f107eac7e8682faf0d1882731d46e3a92da4
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Milestones" and "7. `crates/cli/` (M0 to M2)" (the command line)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change, with the writing audit)

## Goal

Fix the one contradiction that the M0 drift check found on `main`: [README.md](../../../README.md), section "State of the project", says "The tool does nothing yet." The section says what M0 delivers and that checking and fixing weaknesses from the tool is M1 and M2 work.

## Checked on 2026-12-18

*   [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) on `main` (1139f10) has the commands `init`, `scope check`, `evidence verify`, `evidence export` and `evidence anchor`, the M0 commands of "7. `crates/cli/` (M0 to M2)" in the design. `scope check` sends `scope_check` to the gateway ([crates/gateway](../../../crates/gateway)), which checks each target's host key and helper checksum over SSH.
*   [helper/seawall-helper](../../../helper/seawall-helper) has the four modes `inspect`, `apply`, `confirm` and `reverse`, run on a target.
*   The design's "Milestones" puts the checks in M1 (`check`, `status`) and the fixes in M2 (`fix plan`, `fix approve`, `fix reverse`, `retest`). The command line has none of them yet.
*   README.md has no other sentence that says the tool does nothing. Its sections "What the tool claims" and "What the tool does not claim" describe the slice, not the state, and stay.

## Change targets

- [x] [README.md](../../../README.md) "State of the project" (modify): replace "The tool does nothing yet." with what M0 delivers: setup (`seawall init`), scope checks (`seawall scope check`, the host key and helper checksum of each target, through the gateway), the verifiable record (`seawall evidence verify`, `export` and `anchor`), and the helper's `inspect`, `apply`, `confirm` and `reverse` on a target. Say that the tool does not yet check or fix weaknesses itself: that is M1 (checks) and M2 (fixes) work. Keep the milestone line, the line on later slices and the install links. No other section changes.
- [x] Writing audit (rule 18) of the changed text of README.md: the better-writing, no-ai-slop (detect mode first, then edit) and humanizer skills in full, in that order, each started by name. The findings and what changed go under "## Writing audit" in this checklist.
- [x] Targeted check: `scripts/check_docs.py`.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`. Passed: `check.sh: PASS c3a2914e429ec7585e82f80e73f94675d94ac6b0`.

## Test plan

*   Each command and helper mode that the new text names exists on `main`: `grep` of `crates/cli/src/main.rs` for the command enums and of `helper/seawall-helper` for the mode dispatch.
*   The text assigns checks to M1 and fixes to M2, as the design's "Milestones" does.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   The drift report itself stays outside git (it is in the coordinator's checkout). The task fixes only the one contradiction it names.
*   No change to the design document, AGENTS.md or code.

Spec review: not required

## Writing audit

README.md, section "State of the project" (the changed text):

*   better-writing: two sentences over the concept limit of 22 words, the `scope check` item and the `evidence` item with three facts in one sentence. Split each into one fact per sentence. "a file to keep off the machine" became "a file that you keep off the machine".
*   no-ai-slop (detect, then edit): no finding. The colon labels of the list name the M0 parts, and the closing sentences state the M1 and M2 split as facts.
*   humanizer: no finding. The labels help the reader match each item to the design, and the three `seawall evidence` sentences start with the command they describe.

## Handoff

*   Step done: build. README.md "State of the project" rewritten, writing audit recorded, `scripts/check_docs.py` passes. `scripts/check.sh` passed on c3a2914. The next commit changes only this checklist.
*   Head: the commit "docs: record the check of TEST-2336", after c3a2914.
*   Next step: diff review of round 1 (the diff against the merge base with `origin/main`).
*   Files to read: this checklist, README.md "State of the project".

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
