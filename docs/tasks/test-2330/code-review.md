# Code review: TEST-2330

Note: the `code-review` skill (`code-review medium 15`) ran forked and returned no review text. The output below comes from its instructions, run again at level medium on pull request #15 at head d1f6aab3485a1a38d3a7002a439c0e062b597344. The instruction text was read from the forked run's own prompt, which names high effort in its header; it was followed as written. The instructions call for four finder angles; they were all followed in this one agent, with no subagents. The output held no local absolute path, so no path was replaced and no backticks were added.

## Output

```json
[
  {
    "file": "README.md",
    "line": 39,
    "summary": "The audit made the sentence on the status of demand ungrammatical: \"So far, nobody asked an organisation whether it wants the tool.\" \"So far\" needs the present perfect, which the old sentence had. Fix: \"Nobody has asked an organisation yet whether it wants the tool.\"",
    "failure_scenario": "A reader of the repository's front page meets an ungrammatical sentence that a writing audit introduced; diff review round 2 only deferred it, so it merges as is.",
    "severity": "nit"
  },
  {
    "file": ".claude/skills/task/SKILL.md",
    "line": 134,
    "summary": "The new bullet tells the coordinator to \"run the audit in the manual flow\" after a `writing skill unavailable: <name>` escalation, but section 6 has no handler for that reason and line 181 says \"Never edit the change yourself\". The manual-flow builder gets the same brief and, without the skill, escalates the same way again. Fix: add a section 6 bullet for this reason that says who runs the audit (for example a builder given the SKILL.md path) and how the task then goes on.",
    "failure_scenario": "A runner escalates with `writing skill unavailable: humanizer`; the coordinator finds no step for it, may not edit the change itself, and a manual-flow builder without the skill escalates again, so the task stalls or the audit is skipped and the next diff round raises a [P1].",
    "severity": "nit"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 108,
    "summary": "The BUILDER brief says to run the three skills \"in full, in that order\" but drops the \"no-ai-slop (detect mode first, then edit)\" part of AGENTS.md rule 18, and SKILL.md line 134 drops it too. Fix: add \"(detect mode first, then edit)\" after no-ai-slop in the BUILDER string and update the stub.mjs assertion to match.",
    "failure_scenario": "An unattended builder follows only the BUILDER brief, runs no-ai-slop straight in edit mode and records an audit that breaks rule 18 as written; the diff-review prompt checks the record, not the mode, so nobody notices.",
    "severity": "nit"
  },
  {
    "file": "range/README.md",
    "line": 94,
    "summary": "The audit replaced \"the user\" with \"the account that runs the range\" everywhere except this line, which now says \"nothing of your own SSH setup\". The reader is not necessarily that account, so the second person names the wrong party. Fix: \"nothing of the SSH setup of the account that runs the range\".",
    "failure_scenario": "A reader who runs the range on the owner's host under another account reads \"your own SSH setup\" and takes the isolation to be of their local setup instead of the range account's.",
    "severity": "nit"
  },
  {
    "file": "docs/tasks/test-2330/egm_lite_checklist.md",
    "line": 109,
    "summary": "The \"### Fact check\" record says the multisets of inline code spans of the six documents are the same before and after, but the round 1 fix added a second `StrictModes` span to helper/install.md. The record that rule 18 asks for as evidence no longer matches the tree. Fix: rerun the comparison and record the one added span (records only, no new round).",
    "failure_scenario": "Someone who relies on the audit record to show that the audit changed no fact reads a claim that the current tree contradicts.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] [nit] README.md:39: fix. The finding is right: line 39 reads "So far, nobody asked an organisation whether it wants the tool.", and the baseline sentence used the present perfect. The fix is one sentence and changes no fact, so it is trivial and marked to fix. It closes the matching item of diff review round 2 in `followups.md`. The fix gets the fix-diff round of AGENTS.md rule 16, and the README.md entry of the writing audit records it.
*   [2] [nit] .claude/skills/task/SKILL.md:134: follow-up. The finding is right: section 6 handles only phase `verify` and the reason `dependency not merged` by name, and line 181 says "Never edit the change yourself". The fix needs a decision on who runs the audit when the skills are missing, so it is not trivial. It goes to `followups.md`.
*   [3] [nit] .claude/workflows/task-runner.js:108: follow-up. The finding is right: AGENTS.md rule 18 says "no-ai-slop (detect mode first, then edit)", and the BUILDER string and SKILL.md line 134 do not. The fix touches the runner, its stub test and the skill, so it goes to `followups.md`.
*   [4] [nit] range/README.md:94: fix. The finding is right: every other former "the user" in the file now says "the account that runs the range" or "that account", and line 94 says "your own SSH setup". The fix is one phrase and changes no fact, so it is trivial and marked to fix. It gets the fix-diff round, and the range/README.md entry of the writing audit records it.
*   [5] [nit] docs/tasks/test-2330/egm_lite_checklist.md:109: fix. The finding is right and matches diff review round 2. The fix is one sentence in the records folder, so it is trivial and marked to fix. It closes the matching item of diff review round 2 in `followups.md`.

Blocking issues: none
