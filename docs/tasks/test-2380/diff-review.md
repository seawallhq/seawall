# Diff review: TEST-2380

## Round 1

Reviewed head: ed45923fd8de1348c612a0852def79be92ff92d2

[✅ LGTM]

[P3] .claude/workflows/task-runner.js lines 102-103: the new line "Read a whole file with cat or the Read tool." comes right after "Read sections of large files by grep." Read alone, the two lines can look like they conflict: is the builder to read whole files or sections? The clause "such as a section found by grep" in the second sentence settles it, but the first sentence works better as a condition. Fix (optional): "When you need a whole file, read it with cat or the Read tool. Never write back a file that you read only in part, such as a section found by grep." The SKILL.md line 195 wording can stay as it is.

Checked: `git grep -n -i rtk -- . ':!docs/tasks'` at the head finds nothing. The diff matches each change target and decision in the checklist (task-runner.js `diffInstruction` and rebase step 4, the `BUILDER` line, AGENTS.md "Lessons from earlier repositories", SKILL.md "The manual flow" step 1). `.claude/skills/task/references/` holds only the two reviewer prompts, as the checklist says. `scripts/tests/task-runner/test_task_runner.sh` passes 77 of 77 flows, and `scripts/check_docs.py` reports 0 problems.

### Triage

*   [P3] .claude/workflows/task-runner.js lines 102-103, the whole-file read line next to the grep line: PROPOSE FIX. The finding holds: "Read a whole file with cat or the Read tool." follows "Read sections of large files by grep." and reads as a conflict until the second sentence. The reviewer's wording fixes it. The round passed, and a change after the reviewed head needs a new round (rule 5), so the fix goes to followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 4c75477c29954dffcd074933a23d972af01f86df

[✅ LGTM]

[P2] docs/tasks/test-2380/egm_lite_checklist.md lines 12 and 24: the checklist still states the old rule. The "## Goal" line says to "tell every builder to read a whole file with `cat` or the Read tool", and the "Whole-file reads, runner" decision quotes the old `BUILDER` line "Read a whole file with cat or the Read tool. ...". After the fix of code-review finding [2], the runner (.claude/workflows/task-runner.js line 103) and SKILL.md manual-flow step 1 (line 195) no longer name `cat`, and say to read with the Read tool part by part with offset and limit until the end, or to write long shell output to a file and read that file. The checklist is the spec the reviewers check the code against, so it now contradicts the code. Fix: update both lines to the shipped wording, or add one line under "Decisions" that the code-review fix of [2] replaced it.

[P2] docs/tasks/test-2380/followups.md line 3: the round-1 P3 is still listed as an open follow-up, with the fix "read it with cat or the Read tool". code-review.md triage [5] says the fix of [2] took it in, and the shipped line does. The follow-up task would then reintroduce the wording that [2] found unsafe. Fix: drop the entry, or mark it fixed in 57d6794.

[P3] docs/tasks/test-2380/code-review.md, "Triage", [2]: the triage quotes the planned wording ("read it with cat or the Read tool, and check that you got all of it: the line count matches `wc -l`, ..."), but the commit shipped other wording (no `cat`, no `wc -l`, the Read tool with offset and limit until the end, shell output written to a file). The shipped wording is the better fix of the finding, but the record does not match it. Fix: quote the shipped line in the triage.

Checked:
*   Fix of [2]: the `BUILDER` line (task-runner.js line 103) now names a read that reaches the end of a large file (the Read tool with offset and limit until the end; long shell output written to a file, so the shell tool's middle cut does not apply), prefers exact-string edits, and keeps the no-write-back rule. It starts with "When you need a whole file", which settles the apparent conflict with the grep line above it (finding [5] and the round-1 P3). The SKILL.md step 1 brief entry matches it. `git grep` at the reviewed head finds no other copy of the old "cat or the Read tool" rule outside the task records. Line 51 of the runner fails `node --check` with a top-level `return` at the base too, so the fix adds no parse error.
*   Acceptance of [1]: the contest is recorded as rule 17 asks: the finding under "Contested findings" with its evidence and `Accepted by: coordinator`, and an entry under "Coordinator decisions" with the same line. The evidence holds on the machine at review time: `command -v rtk` prints nothing, the global agent settings file names no rtk and no RTK.md file exists, and no user, project or worktree settings file mentions rtk. The completeness check of diff files is in followups.md and in "Deferred empirical tests". Per the reviewer prompt, the accepted contest is not raised again.

### Triage

*   [P2] docs/tasks/test-2380/egm_lite_checklist.md lines 12 and 24, the checklist still quotes the old whole-file read rule: follow-up. The finding holds: the "## Goal" line and the "Whole-file reads, runner" decision name `cat`, and the shipped `BUILDER` line does not. The fix touches only the records folder, and the coordinator sent every P2 and P3 of this round to followups.md, so it goes there.
*   [P2] docs/tasks/test-2380/followups.md line 3, the round-1 P3 is still open with the unsafe wording: follow-up. The finding holds: the fix of code-review finding [2] in 57d6794 took that P3 in. The new follow-up entry says that the line-3 entry is done and must not be applied.
*   [P3] docs/tasks/test-2380/code-review.md, "Triage", [2], the triage quotes the planned wording, not the shipped one: follow-up. The finding holds: the shipped line has no `cat` and no `wc -l`. It goes to followups.md.

No change outside the records folder follows from this round.

Final verdict: LGTM
