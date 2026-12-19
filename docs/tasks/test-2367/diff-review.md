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

## Round 2 (fix-diff)

Reviewed head: 14e0eb400bedc57ab59f2baa64f40ec557ea883b

[P1] docs/tasks/test-2367/egm_lite_checklist.md lines 22-39 (diff hunk `@@ -19,20 +19,22 @@`): the fix commit spliced the new "## Code-review fixes" and "## Handoff" sections into the middle of the "Runner guard" decision, at the text "update `## Handoff`" inside that bullet. The insert replaced the rest of that bullet, the decisions "`scripts/check_docs.py` rule `verdict`" and "Scope of rounds", the whole "## Targets" heading, and every Target line except the last. It also replaced most of the Targets line on scripts/README.md, which now survives as a broken heading at line 37: "## Writing audit` heading in the checklist." followed by the orphaned "Targeted checks" checkbox. The checklist now has two "## Handoff" sections (line 30, current, and line 60, stale: "Next: publish (pull request) and code review"). It has two "## Writing audit" headings and no "## Targets" section. The checklist is the spec that the reviewers and the next fresh builder read (AGENTS.md rule 3). It no longer records the verdict rule decision, the Targets, or one Handoff. Compare `git show 84d1736:docs/tasks/test-2367/egm_lite_checklist.md`, which has "## Targets" at line 26 and one "## Handoff". Fix: restore the Decisions bullets and the "## Targets" section from 8ed7b8f as written. Add the "## Code-review fixes" section as a separate section, for example after "## Pre-review exclusions" and above the legend. Then keep one "## Handoff" section, updated in place to the code-review fixes step. `python3 scripts/check_docs.py` reports 0 problems on this file, so the corruption needs a manual check.

[P3] scripts/check_docs.py `check_verdicts` (the new close at `line == TRIAGE_HEADING`): a `### Triage` line ends any open fence without condition. That includes a fence that the reviewer output closes properly and that quotes a records file holding "### Triage". The lines after it until the closing fence then count as outside a fence, and a quoted `Final verdict:` line can become the round's verdict. This is rare, and the round-heading branch already uses lookahead. Fix (optional): apply the same lookahead to the triage heading, closing only when the fence does not close before the next `## Round ` heading. Or record this case in followups.md.

Notes (no finding): the other fixes match the code-review triage. Triage item 3 of the last failing spec round now asks only for "Final verdict: known risks" (.claude/workflows/task-runner.js line 356). In that case the verdict-fix step adds the "## Known risks" section and names the sections it may change outside the records file. The stub assertion uses the literal. `closes_before_triage` reads `lines[number:]`, the lines after the heading, which is correct for 1-based `number`. At the reviewed head: `bash scripts/tests/test_check_docs.sh` ok, `scripts/tests/task-runner/test_task_runner.sh` 85 of 85 flows, `python3 scripts/check_docs.py` 306 files and 0 problems. followups.md holds findings 3 and 4 and no longer holds the two fixed entries.

### Triage

1.  [P1] The fix commit spliced "## Code-review fixes" and a second "## Handoff" into the "Runner guard" decision of the checklist: PROPOSE FIX. Confirmed: at 14e0eb4, `egm_lite_checklist.md` line 22 breaks off at "update `## Code-review fixes`", the "`scripts/check_docs.py` rule `verdict`" and "Scope of rounds" decisions and the "## Targets" section are gone except their last line, line 37 is the broken heading "## Writing audit` heading in the checklist.", and the file has two "## Handoff" sections. `git show 8ed7b8f:docs/tasks/test-2367/egm_lite_checklist.md` holds the full text. Cause: the earlier step read the file through a shell output filter that cut its middle and wrote that text back. The fix touches the records folder only (rule 5), so this step applied it: the checklist is restored from 8ed7b8f as written, "## Code-review fixes" is its own section after "## Pre-review exclusions", and the one "## Handoff" section is updated in place. No code changed. The round failed, so the coordinator decides whether that repair closes the finding.
2.  [P3] In `check_verdicts`, a `### Triage` line closes an open fence without lookahead, so a properly closed fence that quotes "### Triage" ends early: PROPOSE FIX. Confirmed: `scripts/check_docs.py` line 253 closes on `line == TRIAGE_HEADING` without condition, while line 254 applies `closes_before_triage` only to a `## Round ` heading. Rare in practice. Recorded in followups.md.

Final verdict: findings 1 P1, 1 P3

## Round 3 (decision)

Reviewed head: 75116f8eda45d0ccf1d6ff6a20e2a4e71158db5f

[✅ LGTM]

Notes (no finding): the records-only repair of the round 2 P1 holds at the reviewed head 75116f8. docs/tasks/test-2367/egm_lite_checklist.md was read in full (82 lines) and compared line by line with `git show 8ed7b8f:docs/tasks/test-2367/egm_lite_checklist.md` (74 lines).

*   Every section of 8ed7b8f is back, in its order: Goal, Dependency, Decisions (lines 18-24, with the full "Runner guard" bullet, "`scripts/check_docs.py` rule `verdict`" and "Scope of rounds"), Targets (line 26, all nine Target lines with their full text, scripts/README.md included), Deferred empirical tests, Unverified blind-spot risks, Pre-review exclusions, the BLUF and "Spec review: required" lines, Handoff, Writing audit and the legend. Lines 1-51 match 8ed7b8f exactly.
*   Every line of 8ed7b8f is in the file except the three Handoff bullets "Step done", "Reviewed head" and "Next", which the triage updated in place. The file has one "## Targets" (line 26), one "## Handoff" (line 66) and one "## Writing audit" (line 73). The broken heading "## Writing audit` heading in the checklist." is gone.
*   "## Code-review fixes" (lines 52-58) is a separate section after "## Pre-review exclusions". Its five bullets (findings 1, 2, 5, 6, and "Findings 3 and 4 stay in followups.md.") match the ones that 14e0eb4 added, word for word.
*   The only lines new against 8ed7b8f are that section and the updated Handoff bullets. The diff touches records files only (diff-review.md, egm_lite_checklist.md, followups.md), so rule 5 needs no code round.
*   `python3 scripts/check_docs.py` on the checklist and diff-review.md: 2 files, 0 problems.

### Triage

No P2 or P3 findings, so nothing goes to followups.md. No change outside the records folder.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: e405a7bb55e6718637db75160c5f4f1bd2f64b71

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 8 task commits with no changed added or removed line and no changed file header line.

*   Old base: 1678adaced2126eb8710541ec8b8776680d27b14
*   Old head: ed71f8db2727b33c706d1303e04c4fd71e2ad52c
*   New base: a9d859c96eddd04fb8d27c5463454f27d903bce1
*   New head: e405a7bb55e6718637db75160c5f4f1bd2f64b71
*   Last reviewed head: 75116f8eda45d0ccf1d6ff6a20e2a4e71158db5f
*   Range-diff file: rebase-clean-test-2367-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
    1:  41b330e = 1:  0717875 docs: checklist of TEST-2367
    2:  c57cdcd = 2:  67cc8a0 docs: triage spec review round 1 of TEST-2367
    3:  84d1736 = 3:  569790e feat: verdict guard after each review triage (TEST-2367)
    4:  8ed7b8f = 4:  409bce4 docs: triage diff review round 1 of TEST-2367
    5:  7ef20d1 = 5:  571f1e3 docs: record code review of TEST-2367
    6:  14e0eb4 = 6:  c0b8184 fix: code-review findings of TEST-2367
    7:  75116f8 = 7:  4abc12b docs: triage diff review round 2 of TEST-2367
    8:  ed71f8d = 8:  e405a7b docs: record decision round 3 of TEST-2367
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
