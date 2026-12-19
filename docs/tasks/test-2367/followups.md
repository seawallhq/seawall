# Follow-ups: TEST-2367

*   Diff review round 1, finding 1 (P3): in `scripts/tests/task-runner/stub.mjs`, the flow "verdict: the triage prompt keeps LGTM for P2 and P3 findings and runs check_docs.py" asserts `passed.includes('return the head sha and final_verdict'.replace('return', 'Return'))`. Write the literal `'Return the head sha and final_verdict'`.
*   Diff review round 1, finding 2 (P3): in `.claude/workflows/task-runner.js`, `reviewRound` triage item 3 for the last failing spec round says to end the section with "Final verdict: findings ..." or with "Final verdict: known risks", while item 5 and the guard accept only "Final verdict: known risks". For `last && isSpec`, make item 3 say only: end the section with "Final verdict: known risks" as item 5 says.
