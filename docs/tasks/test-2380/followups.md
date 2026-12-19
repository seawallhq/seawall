# Follow-ups: TEST-2380

*   [P3] From diff review round 1: in .claude/workflows/task-runner.js (lines 102 and 103), "Read a whole file with cat or the Read tool." comes right after "Read sections of large files by grep.", and the two lines can read as a conflict. Fix: "When you need a whole file, read it with cat or the Read tool. Never write back a file that you read only in part, such as a section found by grep."
