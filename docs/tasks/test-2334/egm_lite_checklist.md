# Checklist: Move roadmaps and business documents out of the repository

Macro task: 01a28472-2c07-7f47-9748-92389d248eb8
Task id: test-2334
Branch: task/test-2334
Review baseline: cd5f2f2bd9cec0a109fb229de04c4a0048917a0c
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Overview", "The Problem", "Non-Goals", "Open Questions", "Alternatives Considered" (the entries "Checks from outside the network with a probe", "A benchmark with an AI attack agent in the first slice", "All eight product behaviors designed in one document" and "Product directions set aside earlier"), "Risks and Mitigations", "Additional Resources" and "Milestones".
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) the opening paragraph, rule 3 (Records), rule 10 (No AI attribution), rule 12 (Small tasks), rule 18 (Documentation is part of the change, with the writing audit)

## Goal

The owner decided on 2026-12-17 that the repository holds the platform and its code only. Roadmaps, business plans and revenue plans live in Macro. This task deletes `docs/designs/roadmap.md` and `docs/designs/managed_service.md`, removes every link to them and every name of them outside the records of merged tasks, and removes the business text of `docs/designs/seawall.md` that the first slice does not need to be built or run.

## Checked on 2026-12-17

*   `git grep -n -e roadmap.md -e managed_service.md` outside `docs/tasks/` finds the two files themselves, [AGENTS.md](../../../AGENTS.md) line 3, [README.md](../../../README.md) line 46 and [seawall.md](../../designs/seawall.md) lines 11, 369 and 370. No script, workflow or skill names them.
*   `git grep -n -i roadmap` outside `docs/tasks/` also finds [seawall.md](../../designs/seawall.md) lines 313, 325 and 337, which name the roadmap without a link.
*   Business text in [seawall.md](../../designs/seawall.md): the demand sentence of "The Problem" (line 47), Q1 of "Open Questions" (line 79), the "No demand" row of "Risks and Mitigations" (line 363), the "Demand gate" bullet of "Milestones" (line 410) and "Closed-source sale from day one" and "A paid feed" in "Product directions set aside earlier" (line 341). [README.md](../../../README.md) line 39 restates the demand gate.
*   The demand gate decides whether work goes on after M0. It decides nothing that the code does: no milestone pass condition, file, command or check depends on it. So it moves out of the repository whole (see "Text for Macro").
*   The Non-Goal "No managed service, console or hosting by the author." in [seawall.md](../../designs/seawall.md) line 70 and [README.md](../../../README.md) line 30 is a scope limit of the first slice. It names no file, price or plan, so it stays.
*   "Dagger Cloud pricing" in [docs/dagger-pilot.md](../../dagger-pilot.md) is the cost of a third-party tool for the CI pilot, not a business plan of this project, so it stays.
*   Q4 of "Open Questions" is cited twice as "see Q4" in line 341. No other file cites Q1 to Q4.
*   Of the changed files, only [README.md](../../../README.md) is a user-facing document under rule 18. `AGENTS.md` and `docs/designs/` are outside the audit's definition.

## Change targets

- [x] Delete `docs/designs/roadmap.md` and `docs/designs/managed_service.md` with `git rm`. Their content is in the Macro documents "Seawall: roadmap" and "Seawall: managed service".
- [x] [AGENTS.md](../../../AGENTS.md) line 3 (modify): keep the link to `docs/designs/seawall.md`. Replace the roadmap clause with the sentence "Later slices are planned outside this repository." with no link.
- [x] [README.md](../../../README.md) (modify): remove the "roadmap of the later slices" link of "Links" (line 46) and add "Later slices are planned outside this repository." under "State of the project". Remove the demand-gate sentence of line 39.
- [x] [seawall.md](../../designs/seawall.md) "Overview" line 11 (modify): keep "This document designs the first slice of a larger open-source product." and replace the two link sentences with "Later slices are planned outside this repository."
- [x] [seawall.md](../../designs/seawall.md) "The Problem" line 47 (delete): the demand sentence.
- [x] [seawall.md](../../designs/seawall.md) "Open Questions" (modify): delete Q1 and renumber Q2, Q3 and Q4 to Q1, Q2 and Q3. The two "see Q4" in line 341 become "see Q3".
- [x] [seawall.md](../../designs/seawall.md) "Alternatives Considered" (modify): "Deferred to the roadmap." (line 313) becomes "Deferred to a later slice.", "Deferred to the roadmap's attack-sandbox slice." (line 325) becomes "Deferred to a later slice.", and "The product stays whole on the roadmap." (line 337) becomes "The later slices are planned outside this repository." In "Product directions set aside earlier", delete "Closed-source sale from day one." and change "A paid feed of attacker fingerprints" to "A feed of attacker fingerprints".
- [x] [seawall.md](../../designs/seawall.md) "Risks and Mitigations" (modify): delete the row "No demand".
- [x] [seawall.md](../../designs/seawall.md) "Additional Resources" (modify): the two links go. The heading stays (rule 18 keeps the template headings) with the one line "Later slices are planned outside this repository."
- [x] [seawall.md](../../designs/seawall.md) "Milestones" (modify): delete the "Demand gate" bullet. M0, M1 and M2 keep their pass conditions word for word.
- [x] Writing audit of [README.md](../../../README.md) (rule 18): better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in full, in that order. Record the findings and what changed under "## Writing audit" below, per skill. The audit changes wording only. The new sentences in `AGENTS.md` and `seawall.md` follow the three skills too.
- [x] Targeted checks: `scripts/check_docs.py`, and the acceptance grep `git grep -n -e roadmap.md -e managed_service.md -- ':!docs/tasks'`, which must find nothing.
- [x] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>`, with no `-dirty` and no `tool-skips=`.

## Text for Macro

The coordinator copies this text to the Macro document "Seawall: roadmap" (or a business document that the owner names), because the task removes it from the repository:

*   From `docs/designs/seawall.md`, "The Problem": "No organisation has been asked whether it wants this tool. The demand gate under Milestones exists for that reason."
*   From "Open Questions": "Q1. Demand. Resolved by the demand gate."
*   From "Milestones": "Demand gate. Before M1. Five organisations or providers in the target group are shown the M0 result. Pass when at least two say they are ready to install it on a test server. Otherwise work stops and the direction is revisited."
*   From "Risks and Mitigations": the row "No demand | No users | Demand gate before M1".
*   From "Product directions set aside earlier": "Closed-source sale from day one." and the word "paid" in "A paid feed of attacker fingerprints".
*   From `README.md`, "State of the project": "Nobody has asked an organisation yet whether it wants the tool. A demand gate comes before milestone M1, and it decides whether the work goes on."
*   From `docs/designs/roadmap.md`: "No later slice starts before the demand gate in that document passes." The rest of both deleted files is already in Macro.

## Test plan

*   `git grep -n -e roadmap.md -e managed_service.md -- ':!docs/tasks'` finds nothing.
*   `git grep -n -i -e roadmap -e 'demand gate' -e 'closed-source sale' -- ':!docs/tasks'` finds nothing.
*   `scripts/check_docs.py` passes, so no link points at a deleted file.
*   "Writing audit" has three entries for `README.md`, one per skill.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   None open. The change touches Markdown only, and `scripts/check_docs.py` finds a broken link.

## Pre-review exclusions

*   The records of merged tasks in `docs/tasks/` keep their mentions of the two files: the Macro task excludes them, and they record what happened.
*   Git history: the deleted files stay readable in earlier commits and in the merged pull requests. Removing them from history needs a rewrite of `main` and a force push, which rule 9 forbids to every agent and which changes the shas that the records of merged tasks cite. This task does not do it. The owner decides whether to rewrite history outside the task process.
*   No change to scripts, workflows, skills or gate files, so the checklist has no `## Gate changes` section. No dependency changes (rule 20).
*   No change to the M0, M1 and M2 pass conditions or to any part of the design that the code follows.

## Spec gating

Rule 3 asks for no spec review: the change edits Markdown files only, with no production code file, no async or concurrent code and no public API, and the checklist has no `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag.

## Writing audit

[README.md](../../../README.md), read in full after the task edits (all five sections). The task edits removed the demand-gate sentence and the roadmap link, and added "Later slices are planned outside this repository."

*   better-writing (class: concept, limit 22 words): the three longest sentences have 22, 20 and 17 words, within the limit. No banned modal, semicolon, "-ing" clause after a comma or contraction. The new sentence keeps the passive because the actor does not matter to the reader, and its wording is the one the Macro task sets. No change.
*   no-ai-slop (detect, then edit): no banned word, empty adverb or empty phrase. "A closed finding means: ..." is a definition, not a colon reveal. "It does not mean the target is secure." is a real limit, not a staged contrast. No change.
*   humanizer: no staged run-up, one-line closer, forced triad, sales language or chatbot residue. The goals table keeps its labels, which help the reader compare goals. No change.
*   Left alone, outside the task: "The tool does nothing yet." in "State of the project" is a statement of fact, not wording. Whether it still holds after TEST-2323 is a question for a follow-up, not for this audit.
*   The new sentence in `AGENTS.md` and `docs/designs/seawall.md` is the same sentence, and "Deferred to a later slice." follows the same three skills.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: not required

## Handoff

*   Step done: build. All change targets done the full `scripts/check.sh` runs on this commit.
*   Head: the commit "docs: move the roadmap and business text out of the repository (TEST-2334)" on task/test-2334.
*   Next: diff review round 1 (no spec review).
*   Read: this checklist, "Change targets", "Text for Macro", "Writing audit" and "Pre-review exclusions".
