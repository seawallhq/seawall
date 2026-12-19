# Follow-ups: TEST-2377

*   [P2] From spec review round 1, finding [4]: a pull request comment longer than GitHub's 65,536-character limit escalates the run. Fix: split a long round or code-review comment into numbered parts (`(part 2)` headings, as `## Code review (continued)` does for the code review) that `scripts/merge.sh` reads as one round, with runner stub tests.
