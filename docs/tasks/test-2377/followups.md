# Follow-ups: TEST-2377

*   [P2] From spec review round 1, finding [4]: a pull request comment longer than GitHub's 65,536-character limit escalates the run. Fix: split a long round or code-review comment into numbered parts (`(part 2)` headings, as `## Code review (continued)` does for the code review) that `scripts/merge.sh` reads as one round, with runner stub tests.
*   [P3] From the checklist, "Scope limits on cleanup": the next task deletes `docs/tasks/test-2377/`, the `docs/tasks/test-2377/` exclusion and verdict rule of `scripts/check_docs.py` with their cases in `scripts/tests/test_check_docs.sh`, and the sentence about that folder in AGENTS.md "Build and test" step 7.
