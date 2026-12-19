# Diff review: TEST-2380

## Round 1

Reviewed head: ed45923fd8de1348c612a0852def79be92ff92d2

[✅ LGTM]

[P3] .claude/workflows/task-runner.js lines 102-103: the new line "Read a whole file with cat or the Read tool." comes right after "Read sections of large files by grep." Read alone, the two lines can look like they conflict: is the builder to read whole files or sections? The clause "such as a section found by grep" in the second sentence settles it, but the first sentence works better as a condition. Fix (optional): "When you need a whole file, read it with cat or the Read tool. Never write back a file that you read only in part, such as a section found by grep." The SKILL.md line 195 wording can stay as it is.

Checked: `git grep -n -i rtk -- . ':!docs/tasks'` at the head finds nothing. The diff matches each change target and decision in the checklist (task-runner.js `diffInstruction` and rebase step 4, the `BUILDER` line, AGENTS.md "Lessons from earlier repositories", SKILL.md "The manual flow" step 1). `.claude/skills/task/references/` holds only the two reviewer prompts, as the checklist says. `scripts/tests/task-runner/test_task_runner.sh` passes 77 of 77 flows, and `scripts/check_docs.py` reports 0 problems.

### Triage

*   [P3] .claude/workflows/task-runner.js lines 102-103, the whole-file read line next to the grep line: PROPOSE FIX. The finding holds: "Read a whole file with cat or the Read tool." follows "Read sections of large files by grep." and reads as a conflict until the second sentence. The reviewer's wording fixes it. The round passed, and a change after the reviewed head needs a new round (rule 5), so the fix goes to followups.md.

Final verdict: LGTM
