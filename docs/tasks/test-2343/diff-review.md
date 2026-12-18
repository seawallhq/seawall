# Diff review: TEST-2343

## Round 1

Reviewed head: c4a52d30245e2d8555b98cf9901c102ca4928700

[P1] .claude/workflows/task-runner.js:478-491 (codeReviewPhase), with .claude/skills/task/SKILL.md section 7 and AGENTS.md rule 7: the change makes the code review run on a draft pull request, and nothing checks or records that the code-review skill reviews a draft. The runner opens the pull request with gh pr create --draft (task-runner.js:451) and marks it ready only in the publish after the code-review tail, so "code-review medium <n>" now always runs while the pull request is a draft. The code-review command of the installed claude-plugins-official code-review plugin starts with an eligibility check that stops without a review when "The pull request is a draft". Whether the built-in code-review skill that the runner loads has the same check is not shown anywhere: the checklist has no [⚠️ UNVERIFIED] or [⏳ ACK] item for it, and no deferred test covers it. If the skill stops on a draft, the code-review step can save an empty or "not eligible" output, triage zero findings and write "Blocking issues: none", and the pull request then gets marked ready with no review behind it. The count check does not catch this, because a file with no findings and no triage lines can count as complete. Fix: (1) Find out whether the built-in code-review skill reviews a draft pull request, and record the answer in the checklist as a verified fact or as a [⏳ ACK] deferred test on this task's own draft pull request. (2) Add a line to the code-review step prompt (and to section 7, step 1, of the manual flow): "The pull request is a draft on purpose until this review is recorded. If the skill declines to review it, or stops because it is a draft, return outcome unavailable and change nothing." (3) Add a stub test assertion that the code-review prompt includes that line. If (1) shows that the skill stops on drafts, run the review on the draft some other way, or escalate, rather than open the pull request ready.

[P2] .github/workflows/records.yml:17-21: the ordering risk is written down and accepted, but nothing in the flow notices when it happens. If the skipped edited run cancels the ready_for_review run, the ready head shows records as skipped until the merge_group run, and that is the "looks fine but isn't checked" state the task is meant to remove. One fix, if wanted: put the PASS line into the body in the same publish, before the draft state changes, and in item 6 of publish run gh pr ready, then wait about 10 seconds and check that gh run list --workflow records --branch task/<id> shows a run for the head that is not skipped. If it shows none, rerun it with gh workflow run, or edit the body once more. A follow-up is fine too.

### Triage

*   [P1] code-review on a draft: PROPOSE FIX, applied in this round. The `code-review` command of the `claude-plugins-official` code-review plugin stops on a draft (its `commands/code-review.md` holds "is a draft"), and the text of the built-in `code-review` skill that the runner loads is not on disk, so whether it does the same is not shown. The code-review step prompt in `.claude/workflows/task-runner.js` now says: "The pull request is a draft on purpose until this review is recorded. If the skill declines to review it, or stops because it is a draft, return outcome "unavailable" and change nothing." An `unavailable` outcome escalates `code-review` before any count or tail step, so the pull request is never marked ready without a review. `scripts/tests/task-runner/stub.mjs` asserts the line. `.claude/skills/task/SKILL.md` section 7, item 1, says the same for the manual flow. The checklist adds a `[⏳ ACK]` deferred test: the first code review on a draft pull request.
*   [P2] records ordering risk: PROPOSE FIX, deferred to `followups.md`. The checklist already names the risk as a `[⏳ ACK]` deferred test, and the `merge_group` run still refuses bad records, so no merge path opens.

Final verdict: findings 2

## Round 2

Reviewed head: 5ea4a40b39340401aadd608c23a95eecb84b0543

[✅ LGTM]

Reviewed head 5ea4a40b39340401aadd608c23a95eecb84b0543 against the checklist and the task requirements. No P0 or P1 is open.

What I checked:
- `.claude/workflows/task-runner.js` (publish, lines 431-457): the first publish (no `st.pr`) runs `gh pr create --draft`. Item 6 (the `isDraft` check, then `gh pr ready`) is added only when `st.codeReviewRan` is true, so it appears in the publish after the code-review tail (line 523, after the tail has made sure that code-review.md ends with "Blocking issues: none"), in each rebase-phase publish (line 572) and in rebase mode (lines 695-699). `st.pr` is always set when `st.codeReviewRan` is true. A "gh pr ready failed" escalation goes through the generic `outcome === 'escalate'` handling in `step()`, and PUBLISH_SCHEMA already allows it. The "unreviewed" and "fixed" outcomes stop before item 6 and loop back to a publish that holds item 6 again, so the runner cannot mark the pull request ready on an unchecked head.
- The draft guard in the code-review prompt (line 484) returns "unavailable", which escalates before any publish, so a pull request is never marked ready without a recorded review.
- `.github/workflows/records.yml`: `ready_for_review` is added to the types, and `if: github.event_name != 'pull_request' || github.event.pull_request.draft == false` skips the job for drafts and always runs it for `merge_group`. The run step is unchanged, so a pull request marked ready without code-review.md still fails through main's `merge.sh --check-only`.
- `scripts/merge.sh` (lines 72-86): `isDraft` is read, and a `true` value refuses through `refuse_now` in every mode, right after the OPEN check. `null` or `false` does not refuse. `scripts/tests/test_merge_gate.sh` covers the draft case with exactly one REFUSE line, and the other cases default to `false`.
- Ran locally at the reviewed head: `bash scripts/tests/test_merge_gate.sh` (ok), `scripts/tests/task-runner/test_task_runner.sh` (77 of 77 flows, the three new publish flows included), `shellcheck scripts/merge.sh scripts/tests/test_merge_gate.sh` (clean). Note: `node --check .claude/workflows/task-runner.js` reports "Illegal return statement" at line 51. That is the workflow script's top-level return, and main (42bf95b) fails the same way, so the change does not cause it. The checklist's run line that names `node --check` cannot pass as written. See the P3 below.
- Documentation: AGENTS.md ("Build and test" records paragraph, rule 7, rule 8 list), .claude/skills/task/SKILL.md (sections 5, 6, 7, item 4 of the manual flow, 9), docs/designs/seawall.md (section 1, the records.yml item) and scripts/README.md all match the code. A grep for other descriptions of opening the pull request found none outside these files. The writing audit has entries for scripts/README.md for all three skills, and its edits change no fact.
- No dependency is added or updated (rule 20 does not apply). The remaining `[⏳ ACK]` tags are under "Deferred empirical tests", and each one names the test that checks it.

[P3] `docs/tasks/test-2343/egm_lite_checklist.md`, the last change-target line: it lists `node --check .claude/workflows/task-runner.js` as a passing check, but that command fails on this file and on main because of the workflow script's top-level `return`. Fix: drop that command from the line, or say that the stub test (`scripts/tests/task-runner/test_task_runner.sh`) is the syntax check for the runner.

### Triage

*   [P3] `node --check` in the checklist run line: PROPOSE FIX, applied in this round in the records folder. `node --check .claude/workflows/task-runner.js` fails with "Illegal return statement" at line 51, and the same file at main (42bf95b) fails the same way. The run line in `egm_lite_checklist.md` now names `scripts/tests/task-runner/test_task_runner.sh` as the syntax check for the runner and drops `node --check`.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: be7f45113295f0899e3067b43fbe11d1d26f8b12

[✅ LGTM]

Clean-claim check (rebase round, reviewed head be7f45113295f0899e3067b43fbe11d1d26f8b12):
- Re-ran git range-diff --creation-factor=100 42bf95b..1844475 2077e4c..be7f451 in the worktree; the output is identical to the range-diff file.
- All 7 task commits pair as "=" (no unpaired < or > lines, no changed added/removed lines, no changed file headers).
- New head be7f451 equals the reviewed head and the worktree HEAD; the worktree is clean.
- Last reviewed head 5ea4a40 is an ancestor of the old head 1844475, and git diff --name-only 5ea4a40 1844475 lists only records-folder files (docs/tasks/test-2343/code-review.md, diff-review.md, egm_lite_checklist.md), so the old head holds no unreviewed code.
- The new base (one commit from main, TEST-2340) overlaps the task only in docs/designs/seawall.md; the task's commit there pairs as "=", so its hunks applied unchanged.

No findings.

### Triage

No findings: the reviewer reported none, so there is nothing to fix or contest.

Final verdict: LGTM
