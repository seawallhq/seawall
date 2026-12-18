# Diff review: TEST-2332

## Round 1

Reviewed head: 4449e4463db88af43c47ec8099cba9648e4b11db

[✅ LGTM]

Reviewed head: 4449e4463db88af43c47ec8099cba9648e4b11db. The change matches every change target of the checklist. The query adds `autoMergeAllowed` next to `mergeQueue(branch: "main")`. On the queue path only, `false` refuses with `REFUSE: auto-merge is off for <owner>/<repo> ...`, and a missing or non-boolean value refuses with `REFUSE: cannot tell whether auto-merge is allowed`. Both go through `refuse_now` before the `--dry-run` branch and before `gh pr merge`. The no-queue path does not read the field, so the stand-ins of the other merge tests, which answer without the field, still pass. `start_case` clears `GH_STATE`, so the new `auto_merge` state file does not leak into later cases. I ran `shellcheck` on both scripts, which is clean, and the five merge tests: `test_merge_queue: ok (26 cases)`, gate, integration, carry and usage all pass. AGENTS.md rule 8 and SKILL.md section 9 agree with the code. They use "GitHub's merge queue" as the naming rule asks.

[P3] .claude/skills/task/SKILL.md lines 271 and 282: the new item for `REFUSE: auto-merge is off` comes after the `ERROR:` items, 11 lines below the generic item `If the output says \`REFUSE: ...\`, nothing was merged. Fix the cause and run the snippet again.` A reader who matches the first `REFUSE:` item stops there and never learns that the fix is an owner setting. Fix: move the new item directly under the generic `REFUSE:` item, or fold it into that item as its example.

[P3] scripts/merge.sh lines 8-9: the header comment says that `--dry-run` "runs every check, finds out whether main has GitHub's merge queue, and prints the merge command". It does not say that, with GitHub's merge queue, the dry run also refuses when auto-merge is off. Fix: add "and, with GitHub's merge queue, whether the repository allows auto-merge" to the sentence.

### Triage

*   [P3] SKILL.md, order of the `REFUSE:` items: PROPOSE FIX, deferred. The round passed, and a change outside the records folder now would need a new round (rule 5). Written to followups.md.
*   [P3] scripts/merge.sh header comment on `--dry-run`: PROPOSE FIX, deferred for the same reason. Written to followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 0ffa02352e2be64ca419d2f2653a086c94531a94

[✅ LGTM]

Fix-diff round on `git diff 4449e4463db88af43c47ec8099cba9648e4b11db`, reviewed head 0ffa02352e2be64ca419d2f2653a086c94531a94. The only change outside the records folder is the header comment of `scripts/merge.sh` (lines 8-9). The new `--dry-run` sentence matches the code: on the queue path only, the dry run reads `autoMergeAllowed` and refuses through `refuse_now` before it prints the merge command. It uses "GitHub's merge queue" as the checklist's naming rule asks. The change is a comment only, so behavior is unchanged. `shellcheck scripts/merge.sh` is clean, and `scripts/tests/test_merge_queue.sh` (26 cases) and `scripts/tests/test_merge_gate.sh` pass at the head. The records changes (`code-review.md`, `diff-review.md`, `followups.md`, the checklist's Handoff and "Code-review fixes" sections) agree with the fix. The round 1 output in `diff-review.md` has a prose line that starts with "Reviewed head: <sha>." and more text. It does not match the exact pattern `^Reviewed head: [0-9a-f]{40}$` that `scripts/merge.sh` (line 132) and the runner's verify step use, so the gate still reads the standalone line.

[P3] docs/tasks/test-2332/followups.md line 4: the second item is now fixed, but it still reads as an open follow-up, with "Fixed in the code-review fixes" added at the end. The coordinator collects follow-ups from this file (AGENTS.md rule 13), so it could file a fixed item. Fix: remove the item, or mark it at the start, for example "[P3] (fixed) ...".

### Triage

*   [P3] followups.md, the fixed item still reads as open: PROPOSE FIX, fixed in this round. The item now starts with "(fixed)", so the coordinator does not file it. The change is in the records folder only (rule 5).

Final verdict: LGTM
