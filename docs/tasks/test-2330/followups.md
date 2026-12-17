# Follow-ups: TEST-2330

## Diff review round 1

*   [P3] helper/install.md: the `StrictModes` conditions read as plain statements after the audit split. Fixed in the triage of round 1 with a lead-in and a list.

## Diff review round 2

*   [P3] docs/tasks/test-2330/egm_lite_checklist.md, "Writing audit" > "Fact check": add that the round 1 lead-in in helper/install.md repeats `StrictModes` once (151 to 152 inline code spans), or rerun the comparison and record the result. Fixed in the code-review fixes (code review finding 5).
*   [P3] README.md line 39: "So far, nobody asked an organisation whether it wants the tool." Suggested wording: "Nobody has asked an organisation yet whether it wants the tool." Fixed in the code-review fixes (code review finding 1).

## Code review

*   [nit] .claude/skills/task/SKILL.md line 134: the escalation reason `writing skill unavailable: <name>` has no handler in section 6, and line 181 forbids the coordinator to edit the change. Add a section 6 bullet that says who runs the audit and how the task goes on.
*   [nit] .claude/workflows/task-runner.js line 108 and .claude/skills/task/SKILL.md line 134: add "(detect mode first, then edit)" after no-ai-slop, as AGENTS.md rule 18 says, and update the stub.mjs assertion.

## Diff review round 3 (fix-diff)

*   [P3] docs/tasks/test-2330/egm_lite_checklist.md, "### range/README.md", better-writing entry: the first sentence still listed `your own` among the replacements of `the user`. Fixed in the triage of round 3 with "(later replaced, see below)".

## Diff review round 4 (rebase)

*   [P3] docs/dagger-pilot.md and README.md line 47: main added them (TEST-2326) after this task's document list was fixed. Run the three writing audits (better-writing, no-ai-slop, humanizer) on `docs/dagger-pilot.md` and the new README.md line, as AGENTS.md rule 18 asks.
