# Follow-ups: TEST-2367

*   Code review, finding 3 (nit): in `.claude/workflows/task-runner.js`, the verdict guard in `reviewRound` runs a verdict-fix step after a failing last diff, fix-diff or rebase round, whose caller escalates right after. Skip the guard, or its escalation, when `!pass && last && !isSpec`, so the escalation names the real cause.
*   Code review, finding 4 (nit): in `scripts/check_docs.py`, `check_verdicts` treats any unfenced line that starts with `## Round ` as a new round, including one in reviewer output. Match only the heading formats the runner writes, such as `^## Round \d+( \((decision|fix-diff|rebase)\))?$`, after checking every format the runner uses.
