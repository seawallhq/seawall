# Code review: TEST-2352

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #38 at head c7a0cc60e2eed1ad179c813809a24e7078e4799a, by the agent that records this review. The instructions that the forked run received carry a "high effort" header and ask for four finder angles run inline with no subagents. This one agent ran them itself and started no subagent. The output holds no local absolute path, so no path was replaced and no backticks were added.

## Output

```json
[
  {
    "file": "docs/designs/domain_assessment.md",
    "line": 1,
    "summary": "The domain assessment design calls itself the second slice, in its title (line 1) and in the first sentence of its Overview (line 11). The same document says on line 24 that it comes third, and this PR's AGENTS.md, README.md and llms.txt put it after the check library, which check_library.md calls the \"second slice of Seawall\". Fix: change line 1 to \"third slice\" and line 11 to \"This document designs the third slice of Seawall\".",
    "failure_scenario": "A reader opens domain_assessment.md from the new llms.txt or README link and reads \"second slice\" in its title, while check_library.md, its companion files and the new AGENTS.md paragraph make the check library the second slice. Two documents claim the same place in the build order.",
    "severity": "important"
  },
  {
    "file": "docs/designs/domain_assessment.md",
    "line": 1386,
    "summary": "The \"Placement\" steps (lines 1386-1393) are wrong after this PR. They tell the first DA1 task to move the document to docs/designs/domain_assessment.md, where it already is, to edit AGENTS.md and README.md around the sentence \"Later slices are planned outside this repository.\", which this PR deletes from both files, and to add an llms.txt line that this PR already added. models_local_operation.md line 953 (`AGENTS.md` (Modify), task 8.1) likewise schedules the AGENTS.md first-paragraph edit that this PR already made. Fix: rewrite or drop those steps in this PR.",
    "failure_scenario": "A builder runs the first DA1 task as written, looks for the quoted anchor sentence in AGENTS.md and README.md, does not find it, and either stops or invents an edit; it may also add a second llms.txt entry for the same design. MO task 8.1 does the same with its AGENTS.md edit.",
    "severity": "important"
  },
  {
    "file": "docs/designs/check_library.md",
    "line": 68,
    "summary": "Goal CG1 says \"42 facts\" and \"About 280 checks at the end of CL8\". Line 62, the comparison table (line 221) and line 751 say 45 facts, and the Overview (line 20), lines 614 and 751 and the catalogue say 342 checks. Fix: in CG1, write 45 facts, and give 342 as the catalogue count with about 280 as the owner's target.",
    "failure_scenario": "CL8 checks its pass condition and the coverage claim against CG1. A reviewer counts 45 facts in the helper and 342 checks in the catalogue against CG1's 42 and about 280, and cannot tell whether the helper has 3 facts too many or CG1 is out of date.",
    "severity": "important"
  },
  {
    "file": "docs/designs/models_local_operation.md",
    "line": 855,
    "summary": "The models slice's entry condition names a record API that no earlier slice builds. It requires `Kind::since`, `State::since` and `Writer::append_at_version`, and task 8.1 (event.rs entry) gives each new kind \"`since` 4\". CL1 (check_library.md lines 672 and 1029) and the DA1 entry list (domain_assessment.md line 1401) define `Kind::exists_in(version)` and `Kind::allows(version, state)` instead. Fix: name the CL1 functions in the MO entry condition and in task 8.1, or add `since` and `append_at_version` to CL1's record task.",
    "failure_scenario": "CL1 and DA1 merge as designed. Task 8.1 checks its entry condition, finds no `Kind::since`, `State::since` or `Writer::append_at_version` in crates/evidence, and either fails the condition or adds a second version API next to `exists_in` and `allows`.",
    "severity": "important"
  },
  {
    "file": "docs/designs/check_library_advisories.md",
    "line": 206,
    "summary": "CL5 (Packages) computes advisory staleness with \"the gateway's clock (from CL6, `crates/gateway/src/clock.rs`)\", but CL6 merges after CL5 (check_library_profiles.md task 1 creates clock.rs and needs CL5). check_library.md line 22 says each milestone \"uses nothing that a later milestone adds\". Fix: create clock.rs with `now()` in CL5 and let CL6 add `test-faults` and `SEAWALL_TEST_NOW` to it, or give CL5 its own time source that CL6 reuses.",
    "failure_scenario": "The CL5 tasks start in milestone order. The `advisory_data_stale` evaluation needs clock.rs, which does not exist until CL6, so CL5 cannot meet its pass condition on its own, or it builds a clock that CL6 then creates again.",
    "severity": "important"
  },
  {
    "file": "docs/designs/models_local_operation.md",
    "line": 914,
    "summary": "The milestones are MO1 to MO6, but the task ids keep the draft's numbers: task 8.1 sits under MO1 and task 13.1 under MO6, and file headings read \"crates/checks/ (8.2)\" and \"crates/rangetest/ (Create, 8.6, grown in 10.4 and 13.1)\". Nothing in the repository explains the numbering. Fix: renumber the tasks to their milestone, or add one sentence that says where the numbers come from.",
    "failure_scenario": "A builder reads \"Task 8.1 does not start without them\" and \"Depends on 9.4\", finds no milestone 8 or 9 in this document or the repository, and must work out that 8.x means MO1; it can also confuse these with domain_assessment.md, whose old M8 is now DA6.",
    "severity": "nit"
  },
  {
    "file": "docs/designs/models_local_operation.md",
    "line": 672,
    "summary": "The range-test subcommands and source files carry milestone labels: `seawall-rangetest mo1`, `mo3`, `mo6` and `src/mo1.rs`, `src/mo3.rs`, `src/mo6.rs` (also lines 919, 1059, 1076-1078 and the CUJ table). domain_assessment.md line 1384, added in the same PR, says no file name, module or test holds a milestone label so that renumbering renames nothing. Fix: name them after what they test, such as `approved-files`, `model-drafts` and `model-evaluation`.",
    "failure_scenario": "The owner renumbers the global milestone list again, and the subcommands, source files, scripts/check-integration.sh and range/README.md must all be renamed, the cost the domain assessment rule exists to avoid.",
    "severity": "nit"
  },
  {
    "file": "AGENTS.md",
    "line": 3,
    "summary": "AGENTS.md and README.md now say the designs of the next slices are in docs/designs/, but the unchanged docs/designs/seawall.md still says on lines 11 and 429 (and in the rejection reason at line 398) that later slices are planned outside this repository. Fix: update the seawall.md first paragraph and \"Additional Resources\" line, as domain_assessment.md \"Placement\" plans.",
    "failure_scenario": "An agent follows CLAUDE.md to AGENTS.md and then reads seawall.md, the design of the code on main: one says the later designs are in docs/designs/, the other that they are planned outside the repository.",
    "severity": "nit"
  },
  {
    "file": "docs/designs/domain_assessment.md",
    "line": 1409,
    "summary": "The rebase table of \"Dependencies on earlier slices\" says the `test-faults` feature comes from CL7 (lines 1409 and 1811) and `release-check` from CL7 (line 1415). check_library.md (lines 705, 733, 960) and check_library_profiles.md tasks 1 and 2 create both in CL6. Fix: change those references to CL6.",
    "failure_scenario": "DA1 merges while CL6 is merged and CL7 is not. A builder uses the table to predict conflicts, assumes `test-faults` and `release-check` are not on main yet, and misses them when resolving crates/gateway/Cargo.toml or scripts/check.sh.",
    "severity": "nit"
  },
  {
    "file": "docs/designs/models_local_operation.md",
    "line": 830,
    "summary": "\"Additional Resources\" says the check library design and the domain assessment design are \"Neither ... in the repository yet\", while this PR commits both to docs/designs/. Fix: drop the sentence and link [check_library.md](check_library.md) and [domain_assessment.md](domain_assessment.md).",
    "failure_scenario": "A reader of models_local_operation.md reads that the record version 2 and 3 designs are not in the repository and stops looking, though both sit next to it in docs/designs/.",
    "severity": "nit"
  }
]
```

## Triage

Each finding was checked against the files at c7a0cc60e2eed1ad179c813809a24e7078e4799a.

1.  [important] docs/designs/domain_assessment.md lines 1 and 11, "second slice": **fix**. The claim holds: line 1 reads "Domain assessment (second slice of Seawall)" and line 11 "This document designs the second slice of Seawall", while line 24 says "This slice comes third" and check_library.md line 1 is "Check library (second slice of Seawall)". A two-line wording fix.
2.  [important] docs/designs/domain_assessment.md "Placement" (lines 1386 to 1393) and docs/designs/models_local_operation.md line 953: **fix**. The claim holds: `grep -n 'Later slices are planned' AGENTS.md README.md` finds nothing, "Placement" still anchors on that sentence and moves the file to where it already is, and line 953 schedules the AGENTS.md first-paragraph edit for task 8.1. Diff review round 1 sent this to followups.md as a P2. The code review raises it as important, which blocks, so this PR rewrites the AGENTS.md, README.md, move and llms.txt design-line bullets to say that the design task committed them, keeps the seawall.md and crate-count bullets, and drops the first-paragraph edit from line 953. The followups.md entry is then closed by the fix.
3.  [important] docs/designs/check_library.md line 68, CG1 "42 facts" and "About 280 checks": **fix**. The claim holds: lines 62, 221 and 751 say 45 facts, and lines 20, 614 and 751 and check_library_catalogue.md line 7 say 342 checks, with 280 as the owner's target. CG1 gets 45 facts and 342 checks against the target of about 280.
4.  [important] docs/designs/models_local_operation.md line 855 and the event.rs entry of task 8.1: **fix**. The claim holds: line 855 names `Kind::since`, `State::since` and `Writer::append_at_version`, which appear nowhere in check_library.md or domain_assessment.md, and CL1 (check_library.md lines 672 and 1029) and domain_assessment.md line 1401 define `Kind::exists_in(version)` and `Kind::allows(version, state)`. The MO entry condition and task 8.1 name the CL1 functions.
5.  [important] docs/designs/check_library_advisories.md line 206, CL5 uses CL6's clock: **fix**. The claim holds: check_library_profiles.md task 1 creates `crates/gateway/src/clock.rs` in CL6 and "Needs: CL5", and check_library.md line 22 says each milestone "uses nothing that a later milestone adds". CL5 creates clock.rs with `now()`, and CL6 task 1 adds `today_utc`, `Date`, `test-faults` and `SEAWALL_TEST_NOW` to it.
6.  [nit] docs/designs/models_local_operation.md line 914, task ids 8.1 to 13.x under MO1 to MO6: **fix** (trivial). The claim holds: the checklist ("Exec changes") kept the task ids on purpose, but nothing in the document explains them. One sentence under "Readiness" says that the task ids keep the numbers of the reviewed draft, where MO1 to MO6 were M8 to M13.
7.  [nit] docs/designs/models_local_operation.md line 672, `mo1`, `mo3`, `mo6` names: **follow-up**. The claim holds, and diff review round 1 already sent it to followups.md as a P3. The rename touches the range plan in several places (lines 672, 798, 900, 902, 919, 931, 941, 1059, 1072 to 1081, 1111 to 1119), so it is not trivial. The existing followups.md entry stands.
8.  [nit] AGENTS.md line 3 against docs/designs/seawall.md lines 11, 398 and 429: **follow-up**. The claim holds. The checklist's "Pre-review exclusions" keeps seawall.md, the reviewed design of the first slice, out of this task, and line 398 records a reason of a past decision and stays. Added to followups.md.
9.  [nit] docs/designs/domain_assessment.md lines 1409, 1415 and 1811, `test-faults` and `release-check` from CL7: **fix** (trivial). The claim holds: check_library.md lines 705, 733 and 960 and check_library_profiles.md tasks 1 and 2 create both in CL6. Three label changes from CL7 to CL6.
10. [nit] docs/designs/models_local_operation.md line 830, "Neither is in the repository yet": **fix** (trivial). The claim holds: both designs are in docs/designs/ in this PR. The sentence becomes links to [check_library.md](../../designs/check_library.md) and [domain_assessment.md](../../designs/domain_assessment.md).

Marked to fix: 1, 2, 3, 4, 5, 6, 9 and 10. Contested: none. Follow-ups: 7 (already recorded) and 8.

Blocking issues: none
