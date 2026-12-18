# Checklist: Designs: check library, domain assessment, models

Macro task: 01a28b03-1b45-7e40-857c-81de8b2e4192
Task id: test-2352
Branch: task/test-2352
Review baseline: 5653113078c5cde562f3dbc355f1861df80781bc
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Overview" (line 11, the first slice of a larger product) and the milestone names M0, M1 and M2 of "Technical Plan", which keep their names. The six new design documents are the content of the change, copied from reviewed drafts.
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) introduction (line 3), "Build and test" (step 5, gitleaks, and step 7, docs: `scripts/check_docs.py` and local absolute paths), "The integration check" (light paths), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change: design template headings, writing audit of user-facing documents)

## Goal

Commit the reviewed designs of the next three slices to `docs/designs/`, so later tasks can name them: the check library (four files), domain assessment and models and local operation. The drafts passed two or three review rounds outside the repository, and the owner decided every open question. The copy changes only the milestone labels, the references to review records outside the repository, and what `scripts/check.sh` needs. AGENTS.md, README.md and llms.txt then name the designs and their order. No code changes.

## Dependency

None. Documentation only. The branch starts at 5653113 (TEST-2347), the review baseline.

## Change targets

- [x] `docs/designs/check_library.md` (create, from the draft of the same name in the coordinator's scratchpad): copy as is. Milestones CL0 to CL9 keep their names, and M1 and M2 of seawall.md keep theirs. The "Decisions" table cites review finding ids in its source column: "Review (B2)", "Review (B5)", "Review (B7)", "Review (M2)" and "Review (M4)". These ids point to the review records outside the repository, so drop the id and keep the decision (for example "Review"). "Review (M2)" and "Review (M4)" are review ids, not milestones: never relabel them. The status line "Draft, revision 3 (after the second review of 2026-12-18)" drops the review reference. "owner (O5)" and O4 name the document's own open questions and stay.
- [x] `docs/designs/check_library_catalogue.md`, `docs/designs/check_library_advisories.md` and `docs/designs/check_library_profiles.md` (create, from the drafts of the same names): copy as is, labels CL0 to CL9 unchanged. The status lines of advisories and profiles drop "(after the second review of 2026-12-18)". Words such as "reviewed", "review of each mapping line" and "the mapping review" describe the product's own process and stay.
- [x] `docs/designs/domain_assessment.md` (create, from the draft of the same name): rename the local milestones M3, M4, M5, M6, M7, M8 to DA1, DA2, DA3, DA4, DA5, DA6, in that order, in every occurrence (headings, tables, ranges such as "M6 to M8", task lists). M0 and M2 of seawall.md and every CLn reference keep their names. Add or keep one sentence that says the DA labels are local and the owner keeps the global milestone list outside the repository. The status line drops the reference to the review round. "Owner (Qn)" and "review (Qn)" name the document's own open questions and stay. The section "Source in the roadmap" quotes the owner's roadmap, which is not a review record or a resolution file, so it stays.
- [x] `docs/designs/models_local_operation.md` (create, from the draft of the same name): rename its local milestones M8, M9, M10, M11, M12, M13 to MO1, MO2, MO3, MO4, MO5, MO6, in that order. Its references to the domain assessment milestones (M3 to M7 in the draft) become the DA labels of the mapping above. M0, M1 and M2 of seawall.md keep their names. Add or keep one sentence that the MO labels are local and the global list is kept outside the repository. Exec reads each M-number in context before it renames it, because M8 means DA6 in domain_assessment.md and MO1 here. "Draft, revised after review" drops nothing unless it names a review record.
- [x] Cross-references between the six files: every milestone a file names in another file uses the new label. Exec checks with `grep -nE '\bM([3-9]|1[0-3])\b' docs/designs/*.md`: every remaining hit is a review id of check_library.md that the first target already removed, or none.
- [x] Every relative link of the six files resolves: seawall.md, the check library files, `../threat-model.md`, `../m0-answers.md`, `../evidence-schema.md`, `../agents.md`, `../../AGENTS.md`, `../../README.md`, `../../deny.toml`, `../../helper/install.md` and `../../range/README.md` all exist. The drafts `roadmap.md` and `model-research.md` are not committed, and no file links to them.
- [x] [AGENTS.md](../../../AGENTS.md) line 3 (modify): replace "Later slices are planned outside this repository." with a statement that the designs of the next slices are in `docs/designs/`, named and in order: the check library first, after M2 closes (`docs/designs/check_library.md` and its three companion files), then domain assessment (`docs/designs/domain_assessment.md`), then models and local operation (`docs/designs/models_local_operation.md`). AGENTS.md is outside the writing audit (rule 18).
- [x] [README.md](../../../README.md) line 53 (modify, rule 18): the same replacement as AGENTS.md, and the list of documents at line 59 adds the six design documents next to the design of the first slice.
- [x] [llms.txt](../../../llms.txt) line 21 (modify): the index lists the six new design documents after seawall.md, each with a short description.
- [x] [docs/agents.md](../../agents.md) (read, no change expected): its line 3 names seawall.md as the design of the code on `main`, which stays true. It lists no design documents. Change it only if exec finds a statement that later slices are planned outside the repository.
- [x] No local path, host name, address or SSH user from the owner's machine in any committed file: `grep -rnE 'Users/|private/|tmp/|scratchpad' docs/designs` finds nothing. The reserved address blocks of domain_assessment.md ("Reserved blocks", RFC ranges such as 192.168.0.0/16) are content, not the owner's addresses, and stay.
- [x] Section "Writing audit" of this checklist (fill during exec): README.md is the only changed user-facing document (and docs/agents.md if it changes). Its changed text gets the better-writing, no-ai-slop (detect mode first, then edit) and humanizer skills in full, in that order, with the findings and changes per skill. The design documents are under `docs/designs/` and outside the audit.
- [x] Run `scripts/check_docs.py` while iterating. A check failure in a copied draft gets the smallest wording fix that passes, recorded below under "Changes for scripts/check.sh". Then run `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

No behavior changes, so no new test. `scripts/check_docs.py` checks the links, the wording and local absolute paths in the new files. gitleaks checks the new files for secrets. A reviewer compares each new file with its draft: `diff` of draft and committed file shows only the relabelling, the dropped review references and the fixes for `scripts/check.sh`. The grep of the cross-references target shows no stale local M-label.

## Changes for scripts/check.sh

None. `scripts/check_docs.py` passed on the six copies without a wording fix.

Exec changes besides the relabelling and the dropped review references:

*   domain_assessment.md: the two sentences that said the labels "get their final numbers when the design is committed" (Overview and "Milestone labels") now say that the owner keeps the global milestone list outside the repository.
*   models_local_operation.md: one sentence under "Milestones" says that MO1 to MO6 are local labels and the owner keeps the global list outside the repository. The range test subcommands and files named after the milestones (`seawall-rangetest m8`, `m10`, `m13`, `src/m8.rs`, `src/m10.rs`, `src/m13.rs`) became `mo1`, `mo3` and `mo6`. "MiniMax M3" is a model name and stays. Task numbers such as 8.6 and 12.1 are task ids and stay.
*   check_library.md: "Review (M2)" and "Review (M4)" became "Review", as the other review ids did.

## Writing audit

README.md (the replaced sentence on the next slices and six new lines in "Links"). docs/agents.md did not change.

*   better-writing: concept page, all sentences within 22 words, no banned modal, no "-ing" clause after a comma. No change.
*   no-ai-slop (detect, then edit): one finding, robotic rhythm in "comes first ... comes second ... come third". Edit: the last two sentences joined into one ("Domain assessment comes second (...), and models and local operation third (...)."). AGENTS.md got the same wording.
*   humanizer: plain reference text, no pattern found. No change.

## Pre-review exclusions

*   [seawall.md](../../designs/seawall.md) lines 11, 398 and 429 also say that later slices are planned outside the repository. The task names only AGENTS.md and README.md for that change, and seawall.md is the reviewed design of the first slice, so it stays as it is. A follow-up task can update it.
*   The drafts `roadmap.md` and `model-research.md` and the review folders next to the drafts are not part of the task and are not committed.
*   The content of the six drafts is reviewed already. The reviewers of this task check the copy, the relabelling and the index changes, not the designs themselves.

## Contested findings

None yet.

Spec review: not required

## Code-review fixes

*   Finding 1 (fixed): docs/designs/domain_assessment.md title and Overview say "third slice".
*   Finding 2 (fixed): domain_assessment.md "Placement" says the design task committed the file and named it in AGENTS.md, README.md and llms.txt, and keeps only the seawall.md and crate-count edits. models_local_operation.md drops the AGENTS.md first-paragraph edit of task 8.1. The P2 entry of followups.md is closed.
*   Finding 3 (fixed): check_library.md CG1 says 45 facts and 342 checks, against the owner's target of about 280.
*   Finding 4 (fixed): models_local_operation.md entry condition and the event.rs entry of task 8.1 name `Kind::exists_in(version)`, `Kind::allows(version, state)` and `Event.version` from CL1.
*   Finding 5 (fixed): CL5 task 7 creates `crates/gateway/src/clock.rs` with `now()` (check_library_advisories.md). CL6 task 1 modifies it (check_library_profiles.md).
*   Finding 6 (fixed): models_local_operation.md "Readiness" explains the task ids 8.1 to 13.1.
*   Finding 9 (fixed): domain_assessment.md names CL6 for `test-faults` and `release-check`.
*   Finding 10 (fixed): models_local_operation.md "Additional Resources" links check_library.md and domain_assessment.md.
*   Findings 7 and 8: follow-ups in followups.md, as the triage decided.

## Coordinator decisions

*   The fix-diff round (diff review round 2) found a P1 and a P3. The P1: task 8.1 of models_local_operation.md still names the first paragraph of `AGENTS.md`. The P3: the Limit cell of CG1 in check_library.md still calls the count an estimate. The coordinator approves both proposed fixes, and both are fixed: task 8.1 ends its list at `docs/evidence-schema.md`, and the CG1 Limit cell reads "The count is the catalogue's. CL8 records the count that ships." The P3 entry of followups.md is removed. One decision round follows.

Accepted by: coordinator

## Handoff

*   Step done: diff review round 3 (decision) on 45026d5, `[✅ LGTM]`, triaged. Its two P3 findings are in followups.md. code-review.md ends with "Blocking issues: none".
*   Head: the commit "docs: diff review round 3 (decision) (TEST-2352)" on top of 45026d5.
*   Next step: the coordinator's merge with scripts/merge.sh.
*   Files to read: docs/tasks/test-2352/diff-review.md, docs/tasks/test-2352/code-review.md, docs/tasks/test-2352/followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
