# Diff review: TEST-2352

## Round 1

Reviewed head: 54585b1d488d001b133fc6e4012efe669b7f7558

[✅ LGTM]

Checked: each committed design against its draft. check_library_catalogue.md is byte-identical to its draft. check_library.md, check_library_advisories.md and check_library_profiles.md differ only in the dropped review references (the status lines, and "Review (B2/B5/B7/M2/M4)" became "Review"). domain_assessment.md and models_local_operation.md were compared after a mechanical relabel of the drafts (DA: M3-M8 to DA1-DA6; MO: M8-M13 to MO1-MO6 and M3-M7 to DA1-DA5). The only remaining differences are the status line, the two "local labels" sentences, the new MO label sentence, the `seawall-rangetest m8/m10/m13` and `src/m8.rs`-style names (now `mo1/mo3/mo6`), and "MiniMax M3", which keeps its name as a model name. The checklist records each of these. `grep -nE '\bM([3-9]|1[0-3])\b' docs/designs/*.md` finds only "MiniMax M3". `scripts/check_docs.py`: 209 files, 0 problems. No local path, host name or SSH user is in the six designs. The AGENTS.md, README.md and llms.txt edits name all six files in the required order, and the README writing audit has an entry for each of the three skills.

[P2] docs/designs/domain_assessment.md lines 1386-1393 ("Placement") and docs/designs/models_local_operation.md line 953 (task 8.1, `AGENTS.md` (Modify)) are stale after this change. "Placement" tells the first task of DA1 to move the document to `docs/designs/domain_assessment.md`, where it already is. It also tells that task to edit AGENTS.md and README.md around the sentence "Later slices are planned outside this repository.", which this change removes from both files. Task 8.1 of the models design adds this design to the first paragraph of AGENTS.md, and this change has already done that. A later DA1 or MO1 builder who follows these steps literally will find neither the anchor sentence nor anything left to place. The task forbids other content changes, so this is not a copy defect. Fix: record it under "Pre-review exclusions" or "Known risks" next to the seawall.md note, so that the follow-up task (or the first DA1 and MO1 checklists) rewrites or drops these steps. The other option is a coordinator decision that lets this task replace "Placement" with one line saying that the design was committed by the design task.

[P3] docs/designs/models_local_operation.md lines 672, 1076-1078 and the CUJ table: the range-test subcommands and source files renamed from `m8`/`m10`/`m13` to `mo1`/`mo3`/`mo6` still carry milestone labels. domain_assessment.md line 1384 sets the opposite rule for its own slice ("No file name, module, test ... holds a milestone label"). This is consistent with the task's rename instruction and the checklist records it, so no change is required in this task. A later MO1 task may want names after what is tested instead.

### Triage

*   [1] [P2] docs/designs/domain_assessment.md "Placement" (lines 1386 to 1393) and docs/designs/models_local_operation.md task 8.1 (line 953): PROPOSE FIX, deferred to `followups.md`. The claim holds: "Placement" tells the first DA1 task to move the document to `docs/designs/domain_assessment.md` and to edit around the sentence "Later slices are planned outside this repository.", and `grep -n 'planned outside' AGENTS.md README.md` now finds nothing. The models design's `AGENTS.md` (Modify) line names task 8.1 for a first-paragraph edit this task has already made. The task allows no content change to the designs beyond the relabelling and the dropped review references, the round passed, and a change outside the records folder after the reviewed head would need a new round (rule 5). The follow-up records the steps that the first DA1 and MO1 tasks rewrite or drop.
*   [2] [P3] docs/designs/models_local_operation.md lines 672 and 1076 to 1077: PROPOSE FIX, deferred to `followups.md`. The claim holds: `seawall-rangetest mo1`, `mo3`, `mo6` and `src/mo1.rs`, `src/mo3.rs` carry milestone labels, against the rule of domain_assessment.md line 1384. The names follow the task's rename instruction, so no change belongs in this task. The MO1 task can name them after what they test.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: e7699da8ca88c453a3173ba2dc67e77a2de334ed

[P1] docs/designs/models_local_operation.md line 914 (task list under "MO1", task 8.1): the fix for code-review finding 2 is incomplete, and the document now contradicts itself. The fix dropped the AGENTS.md first-paragraph edit from the file entry at line 953, which now reads only `AGENTS.md` (Modify): "The integration check" names the MO1 and MO3 range steps (8.6, 10.4). But the task list at line 914 still says "8.1 Record version 4: the evidence crate, ..., `docs/evidence-schema.md`, and the first paragraph of `AGENTS.md`." Line 908 says "a task writes only the files that carry its number", so the two places disagree about whether 8.1 edits AGENTS.md. An MO1 builder who follows line 914 edits a paragraph that this task has already written, which is the defect that finding 2 raised. The checklist record ("models_local_operation.md drops the AGENTS.md first-paragraph edit of task 8.1") is therefore not yet true. Fix: in line 914, delete ", and the first paragraph of `AGENTS.md`" (end the list at "`docs/evidence-schema.md`"). The "Place of this document" decision row at line 206 records the owner's decision and can stay.

[P3] docs/designs/check_library.md line 68 (CG1, "Limit" column): the claim now gives the catalogue's real count ("342 checks in the catalogue at the end of CL8, against the owner's target of about 280"), but the Limit cell still reads "The count is an estimate from the areas table. CL8 records the real count." That sentence was written for the "About 280" estimate. Fix (optional): change the Limit to something like "The count is the catalogue's. CL8 records the count that ships."

Checked, no finding: the "third slice" wording of domain_assessment.md lines 1 and 11 agrees with check_library.md line 1, AGENTS.md line 3, README.md line 53 and llms.txt lines 22 to 27. "Placement" (domain_assessment.md lines 1386 to 1391) matches AGENTS.md, README.md and the llms.txt "Design" section, and it no longer anchors on the removed sentence. CG1 now gives 45 facts and 342 checks, matching lines 62, 221, 614 and 751 and check_library_catalogue.md line 7. models_local_operation.md lines 855 and 957 name `Kind::exists_in(version)`, `Kind::allows(version, state)` and `Event.version`, as check_library.md lines 672 and 1029 and domain_assessment.md line 1399 do. The clock moved to CL5: check_library_advisories.md task 7 creates clock.rs (line 387), line 206 says so, and check_library_profiles.md line 156 and task 1 (line 311) now modify it. Neither file has another clock.rs creation. domain_assessment.md lines 1407, 1413 and 1809 now say CL6, which matches check_library.md lines 705, 733 and 960. The "Readiness" sentence on task ids is correct, and the Additional Resources links resolve. `scripts/check_docs.py` at e7699da: 212 files, 0 problems. The records changes (code-review.md, diff-review.md, followups.md, the checklist) hold no local absolute path.

### Triage

*   [1] [P1] docs/designs/models_local_operation.md line 914 (task 8.1 under "MO1"): PROPOSE FIX, for the coordinator to decide (this is the last round of its kind, so this step changes no design file). The claim holds: line 914 still ends "`docs/evidence-schema.md`, and the first paragraph of `AGENTS.md`.", while the file entry at line 953 now gives `AGENTS.md` (Modify) only for "The integration check" (8.6, 10.4), and line 908 says a task writes only the files that carry its number. The checklist record of code-review finding 2 ("models_local_operation.md drops the AGENTS.md first-paragraph edit of task 8.1") is true of line 953 only. Proposed fix: in line 914, delete ", and the first paragraph of `AGENTS.md`", so the list ends at "`docs/evidence-schema.md`". The decision row at line 206 records the owner's decision and stays.
*   [2] [P3] docs/designs/check_library.md line 68 (CG1, "Limit" column): PROPOSE FIX, deferred to `followups.md`. The claim holds: the Claim cell now gives 342 checks at the end of CL8, but the Limit cell still says "The count is an estimate from the areas table. CL8 records the real count.", which was written for the "About 280" estimate. Proposed fix: "The count is the catalogue's. CL8 records the count that ships."

Final verdict: findings 2 (1 P1, 1 P3)

## Round 3 (decision)

Reviewed head: 45026d59f5500416ad113e328b0c77c277c51adb

[✅ LGTM]

Checked: the diff file equals `git diff c285266 45026d5` (4 files: check_library.md, models_local_operation.md, the checklist, followups.md).

- P1 of round 2 (fixed): docs/designs/models_local_operation.md line 914, task 8.1 now ends its list at `docs/evidence-schema.md`. `grep -n AGENTS.md` on the file finds no other 8.1 claim on AGENTS.md: line 953 gives `AGENTS.md` (Modify) only for "The integration check" (8.6, 10.4), and lines 919 and 931 agree. Line 206 (the "Place of this document" decision row) records the owner's decision and stays, as the round 2 finding said. Task list and file list now agree under the rule of line 910.
- P3 of round 2 (fixed): docs/designs/check_library.md line 68, the CG1 Limit cell reads "The count is the catalogue's. CL8 records the count that ships.", which agrees with the 342 of the Claim cell and line 614. The followups.md entry for it is removed, and the other two follow-ups stay.
- Records: the checklist "Coordinator decisions" entry has an "Accepted by: coordinator" line and describes the two fixes exactly as made. The Handoff names the new head commit and the next step. No local absolute path in the changed records.
- `scripts/check_docs.py` at 45026d5: 212 files, 0 problems.

[P3] docs/designs/models_local_operation.md line 914: after the cut, the list of task 8.1 has no "and" before its last item ("`test_verify_chain.sh`, `docs/evidence-schema.md`."). Fix: "`test_verify_chain.sh` and `docs/evidence-schema.md`."

[P3] Outside the reviewed fixes, the same stale claim as the round 2 P1 is in docs/designs/domain_assessment.md line 1747: the `AGENTS.md` (Modify) entry still begins "the first paragraph's list of designs (DA1, "Placement")", while "Placement" (line 1386) says this task already named the document in the first paragraph of AGENTS.md and the DA1 edits it lists are only seawall.md and llms.txt. Fix: drop "the first paragraph's list of designs (DA1, "Placement")." from line 1747, in this task or as a follow-up in followups.md.

### Triage

No P0 or P1 is open. The round passes with `[✅ LGTM]`. Its two P3 findings go to `followups.md` (rule 13). Neither is fixed in this task, because a change to a design file after this round would need a new diff-review round (rule 5).

*   [1] [P3] docs/designs/models_local_operation.md line 914 (task 8.1, missing "and" before the last item): follow-up.
*   [2] [P3] docs/designs/domain_assessment.md line 1747 (the `AGENTS.md` (Modify) entry still names the first paragraph's list of designs): follow-up.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: b753665dc5e8230b19beafdc23bc2155192b8bd2

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 8 task commits with no changed added or removed line and no changed file header line.

*   Old base: 5653113078c5cde562f3dbc355f1861df80781bc
*   Old head: c184e4ab1af0f3a72bb1edb6494154f6b0505d3f
*   New base: 52712fab4eaf93bc550238860ac9f2707b08fad4
*   New head: b753665dc5e8230b19beafdc23bc2155192b8bd2
*   Last reviewed head: 45026d59f5500416ad113e328b0c77c277c51adb
*   Range-diff file: rebase-clean-test-2352-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
    1:  d8e8089 = 1:  a6a4547 docs: checklist for the designs of the next slices (TEST-2352)
    2:  54585b1 = 2:  ef2ae71 docs: designs of the check library, domain assessment and models (TEST-2352)
    3:  c7a0cc6 = 3:  d512ee3 docs: diff review round 1 and its triage (TEST-2352)
    4:  dccc2e4 = 4:  8d93be0 docs: code review of pull request 38 and its triage (TEST-2352)
    5:  e7699da = 5:  2c2cfbb docs: code-review fixes (TEST-2352)
    6:  c285266 = 6:  f594369 docs: diff review round 2 and its triage (TEST-2352)
    7:  45026d5 = 7:  4b52726 docs: coordinator decision fixes after the fix-diff round (TEST-2352)
    8:  c184e4a = 8:  b753665 docs: diff review round 3 (decision) (TEST-2352)
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
