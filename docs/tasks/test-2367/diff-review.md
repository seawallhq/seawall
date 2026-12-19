# Diff review: test-2367

## Round 1

Reviewed head: 84d173637b46a87bbfd7ba3899feb392bda7ab83

[✅ LGTM]

[P3] scripts/tests/task-runner/stub.mjs, flow "verdict: the triage prompt keeps LGTM for P2 and P3 findings and runs check_docs.py": the assertion `passed.includes('return the head sha and final_verdict'.replace('return', 'Return'))` builds a literal string in a roundabout way. Fix: write the literal `'Return the head sha and final_verdict'`.

[P3] .claude/workflows/task-runner.js, `reviewRound` triage prompt item 3 for the last failing spec round: it says to end the section with "Final verdict: findings ..." "or with" known risks "as item 5 says", while item 5 and the guard (`want = VERDICT_KNOWN_RISKS`) accept only "Final verdict: known risks" there. A builder that reads item 3 alone can write a findings line and cost one verdict-fix step. Fix: for `last && isSpec`, make item 3 say only: end the section with "Final verdict: known risks" as item 5 says.

Notes (no finding): the targeted checks pass at the reviewed head: `scripts/tests/task-runner/test_task_runner.sh` (84 of 84 flows), `bash scripts/tests/test_check_docs.sh`, and `python3 scripts/check_docs.py` on the whole tree (0 problems). The check log for the reviewed head in the round folder ends with `check.sh: PASS 84d173637b46a87bbfd7ba3899feb392bda7ab83`. The triage prompt of a passing round asks for exactly "Final verdict: LGTM" whatever P2 or P3 findings follow, the runner checks the returned line and runs one records-only verdict-fix step before it escalates, and `scripts/check_docs.py` catches a "findings" verdict after a `[✅ LGTM]` first line, which `scripts/check.sh` runs before the publish and the verify step. `check_docs.py` resolves the absolute records path that the runner passes to a repository-relative path, so the `VERDICT_RECORD` match holds. No dependency changes. The writing audit covers scripts/README.md, the one changed user-facing document under rule 18.

### Triage

1.  [P3] Roundabout literal in the stub flow "verdict: the triage prompt keeps LGTM for P2 and P3 findings and runs check_docs.py": PROPOSE FIX. Confirmed: `scripts/tests/task-runner/stub.mjs` line 293 builds the string with `.replace('return', 'Return')`. The round passed, so the fix goes to followups.md.
2.  [P3] Item 3 of the triage prompt for the last failing spec round offers a findings line: PROPOSE FIX. Confirmed: `.claude/workflows/task-runner.js` line 356 adds "or with known risks" to the findings sentence, while line 377 expects only "Final verdict: known risks". The round passed, so the fix goes to followups.md.

Final verdict: LGTM
