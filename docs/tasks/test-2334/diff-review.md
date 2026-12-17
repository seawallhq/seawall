# Diff review: TEST-2334

## Round 1

Reviewed head: e14573bfe772f4dd6fd34f5d105a3fc6051cbb8b

[✅ LGTM]

Reviewed head e14573bfe772f4dd6fd34f5d105a3fc6051cbb8b against the merge base cd5f2f2bd9cec0a109fb229de04c4a0048917a0c.

Checked:

*   Acceptance: `git grep -n -e roadmap.md -e managed_service.md -- ':!docs/tasks'` finds nothing. `git grep -n -i -e roadmap -e demand -- ':!docs/tasks'` finds nothing. `scripts/check_docs.py` reports 0 problems on 88 files.
*   Both files are deleted. AGENTS.md line 3, README.md "State of the project" and "Links", and docs/designs/seawall.md "Overview" and "Additional Resources" say "Later slices are planned outside this repository." with no link, business detail or revenue plan.
*   docs/designs/seawall.md: the demand sentence, Q1 Demand, the "No demand" risk row, the "Demand gate" milestone bullet, "Closed-source sale from day one." and "paid" are gone. Q2 to Q4 are renumbered to Q1 to Q3, and both "see Q4" in "Product directions set aside earlier" (line 337) now say "see Q3". No other file cites Q1 to Q4. M0, M1 and M2 keep their pass conditions word for word. The "Additional Resources" heading stays, as the EGM template needs (rule 18).
*   No milestone pass condition, file, command or check depends on the demand gate, so moving it out whole matches the task ("Keep the demand gate only as far as it decides what the code does"). The removed text is recorded under "Text for Macro" in the checklist, as the task asks.
*   The Non-Goal "No managed service, console or hosting by the author." (README.md line 30, docs/designs/seawall.md line 67) is a scope limit and names no price or plan. Keeping it is reasonable.
*   Writing audit (rule 18): README.md is the only changed user-facing document, and "## Writing audit" has one entry per skill (better-writing, no-ai-slop, humanizer), with no edit that changes a fact, path or link.
*   No AI attribution in the commit or the changed files (rule 10). No script, workflow, gate file or dependency changes.

Findings:

*   [P3] docs/tasks/test-2334/egm_lite_checklist.md "Text for Macro": the demand-gate and sale text that the task removes from the design now lands on `main` inside this records folder. The task body asks for it there, so this is not a defect. Fix, if the owner wants the business text gone from the tree too: after the coordinator copies it to Macro, replace the quoted text with one line that names the Macro document, before the merge (a records-only change, rule 5).
*   [P3] docs/tasks/test-2334/egm_lite_checklist.md "Checked on 2026-12-17": the line numbers (for example seawall.md line 70 for the Non-Goal) are those of the merge base, not of the head (line 67). Fix: say "at the merge base" once, or leave as is.

### Triage

*   [P3] "Text for Macro" keeps the business text in the records folder: PROPOSE FIX, done in this round. The owner asked for the text to be deleted completely. The section now says the text went to the coordinator outside the repository, and it quotes none of it. A records-only change (rule 5). The text stays in the branch commits 847efa7 and e14573b, which are not pushed yet. Removing it from them needs a rewrite of those commits before the first push, which changes the reviewed head. That is a coordinator decision.
*   [P3] "Checked on 2026-12-17" line numbers are those of the merge base: PROPOSE FIX, done in this round. The section now says once that its line numbers are those of the merge base.

Final verdict: LGTM
