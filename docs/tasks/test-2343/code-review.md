# Code review: TEST-2343

Note: the code-review skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #30 at head `ad20d82ce10a0753517816cee24294741cde31ab`. The instructions were the ones the skill gave its forked run for `code-review medium 30`. They ask for four finder angles run in one context and no subagents, and this one agent ran all of them itself. The output holds no local absolute path, so no path was replaced and no placeholder in backticks was added (AGENTS.md rule 4).

## Output

```json
[
  {
    "file": ".github/workflows/records.yml",
    "line": 34,
    "summary": "A ready task pull request can show the records check as skipped instead of run. The publish after the code review edits the body while the pull request is still a draft, which starts a skipped edited run, and then runs gh pr ready, which starts the real ready_for_review run; both share the records-<n> concurrency group with cancel-in-progress: true, so a skipped run that GitHub queues second cancels the real one. Fix: after gh pr ready, check that the head has a records run that is not skipped and rerun it when there is none, or give the skipped draft runs a concurrency group of their own.",
    "failure_scenario": "Publish step 4 runs gh pr edit on the draft (edited event, job skipped by the if), then step 6 runs gh pr ready (ready_for_review event). If the edited run is queued after the ready_for_review run, cancel-in-progress cancels the ready_for_review run; the head then has only a skipped records run, which a required check counts as passing, until a merge_group run happens. scripts/merge.sh and the merge_group run still check the records.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] nit, `.github/workflows/records.yml` line 34 (concurrency group): not marked to fix in this task, and not contested. The ordering risk is real, and this change adds it: the skipped `edited` run and the `ready_for_review` run share `records-${{ github.event.pull_request.number || github.ref }}` with `cancel-in-progress: true` (lines 33 to 35), and the job's `if:` (line 43) skips the draft run. It is not trivial: a fix needs a wait and a rerun in the publish step of `.claude/workflows/task-runner.js`, or a second concurrency group, plus a test. The harm is bounded: `scripts/merge.sh` refuses bad records itself (rule 8), and the `merge_group` run of `records` always runs the job. The header comment of `records.yml` (lines 19 to 21) names the risk. It is already recorded in [followups.md](followups.md) (diff review round 1, P2), with the same fix, so it needs no new entry.

Blocking issues: none
