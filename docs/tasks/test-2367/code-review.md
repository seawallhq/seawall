# Code review: test-2367

Note: the code-review skill ran forked and returned no text to this agent ("this skill ended without a final reply"). The output below is not a new run: it is the forked run's own final output, copied verbatim from that run's transcript. That run followed the skill's instructions for `code-review medium 56` (the instructions it received open with "high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings") on pull request #56 at head 8ed7b8fda25a47ae089c90e51d9451680b0bf0ec, and ran all finder angles itself in one agent, with no subagents. The output holds no local absolute path, so nothing in it is changed.

Reviewed head: 8ed7b8fda25a47ae089c90e51d9451680b0bf0ec

```json
[
  {
    "file": "scripts/check_docs.py",
    "line": 232,
    "summary": "The new verdict rule reports a passing round as having no verdict line, and it stops checking every round that comes after it. The cause is that `check_verdicts` treats every line after an unclosed fence in the reviewer's output as fenced (`inside = fences.feed(...) or fences.is_open()`), so it skips the triage's `Final verdict:` line and all later `## Round ` headings. The same file already accepts an open plain fence in a review record, and rule 4 forbids editing the reviewer's text, so the builder has no allowed way to clear the finding. Fix: in `check_verdicts`, close any open fence at each `## Round ` / `### Triage` heading at column 0 (or ignore fences that never close), and add a test case for an unclosed reviewer fence.",
    "failure_scenario": "Reviewer output in round 1 contains a ```text block with no closing fence, followed by the triage and `Final verdict: findings 1 P1`, then round 2 with LGTM. Running the PR's check_docs.py on this file prints only `verdict: no 'Final verdict:' line in '## Round 1'` (I reproduced this in a temp repo). Round 2 is never checked, `scripts/check.sh` fails at the docs step, and fixing it means changing verbatim reviewer output.",
    "severity": "important"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 356,
    "summary": "On a failing last spec round, item 3 of the triage prompt allows a `Final verdict: findings ...` line ('or with known risks as item 5 says'), but the guard accepts only `Final verdict: known risks`. The verdict-fix step (line 388) then swaps in `known risks` but says 'Change nothing else', so it never adds the `## Known risks` section to the checklist. The verify step then escalates because the checklist has no Known risks section, after the whole run has been spent. Fix: for `last && isSpec`, make item 3 ask only for `Final verdict: known risks`, and let the verdict-fix step add the `## Known risks` section when it writes that line.",
    "failure_scenario": "Spec round 2 is the last spec round and has a P1. The triage follows item 3, writes `Final verdict: findings 1 P1` and fixes the P1 in the checklist. The guard runs verdict-fix, which writes `Final verdict: known risks` and nothing else. Build, diff review and publish all run, then verify escalates with 'spec-review.md ends with \"Final verdict: known risks\", and the checklist has no \"## Known risks\" section'.",
    "severity": "important"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 377,
    "summary": "The verdict guard also runs a verdict-fix agent after rounds whose escalation is already certain: a failing diff round 3, a failing fix-diff round and a failing rebase round. If that fix also returns a wrong line, the escalation reason is about the verdict line instead of the real cause (the P1 cap, or 'P0 or P1 in the fix-diff round'). Fix: skip the guard, or skip only its escalation, when `!pass && last && !isSpec`, because the caller escalates right after.",
    "failure_scenario": "Fix-diff round fails with a P1 and the triage writes 'Final verdict: known risks'. The runner spends a verdict-fix step. If that step returns the same line, the run escalates with 'the verdict line of ... after the verdict-fix step', and the coordinator sees a records problem instead of the open P1 that rule 16 asks them to decide.",
    "severity": "nit"
  },
  {
    "file": "scripts/check_docs.py",
    "line": 233,
    "summary": "`check_verdicts` treats any unfenced line that starts with `## Round ` as a new round, including a line inside the reviewer's verbatim output. A reviewer that quotes a records heading outside a code block splits the round in two. Each half is then checked on its own, which gives either a false 'no Final verdict line' finding or a wrong first line for the second half. Fix: only count headings that match the heading format the runner writes (`^## Round \\d+( \\((decision|fix-diff|rebase)\\))?$`), and treat later lines that do not match it as part of the current round.",
    "failure_scenario": "A diff reviewer writes '[✅ LGTM]' and then a paragraph that starts with '## Round 2 of the spec review missed...'. check_docs reports round 1 as having no verdict line. The text after that line counts as a new round whose first line is not LGTM, and the triage's LGTM verdict is flagged. check.sh fails, and the only fix is editing reviewer text.",
    "severity": "nit"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 390,
    "summary": "The verdict-fix prompt contradicts itself. Item 1 says 'In <records> only ... Change nothing else', and item 3 says 'Update \"## Handoff\"', a section in the checklist, which is a different file. A careful agent will either skip the Handoff update or break item 1. Fix: in item 1, say that only the verdict line of the records file and the checklist's `## Handoff` section may change.",
    "failure_scenario": "The verdict-fix agent follows item 1 to the letter and leaves `## Handoff` stale. The next fresh builder (AGENTS.md rule 3) reads Handoff first and resumes from the step before the verdict fix.",
    "severity": "nit"
  },
  {
    "file": "scripts/tests/task-runner/stub.mjs",
    "line": 293,
    "summary": "One assertion in the flow 'verdict: the triage prompt keeps LGTM for P2 and P3 findings and runs check_docs.py' builds a plain string in a roundabout way: `'return the head sha and final_verdict'.replace('return', 'Return')`. The PR's own diff-review round 1 recorded this as a P3 and sent it to followups.md without fixing it. Fix: assert the literal `'Return the head sha and final_verdict'`.",
    "failure_scenario": "No wrong behavior. The test is just harder to read and to search for the exact prompt text.",
    "severity": "nit"
  }
]
```

## Triage

1.  [important] `scripts/check_docs.py` line 232, an unclosed fence in reviewer output hides later verdict lines and rounds: FIX. Confirmed: a records file whose round 1 reviewer output opens a ```text fence that never closes, followed by `Final verdict: findings 1 P1` and a round 2 that opens with `[✅ LGTM]` and ends with `Final verdict: findings 1 P3`, gives only `verdict: no 'Final verdict:' line in '## Round 1'` from this head's `check_docs.py`. Round 1 is flagged falsely, and the wrong round 2 verdict is not reported. `check_file` already accepts an open plain fence in a review record (line 301, `not is_review_record(rel)`), and AGENTS.md forbids editing reviewer output, so the builder has no allowed way out. Fix in `check_verdicts`: close an open fence at a column-0 `## Round ` or `### Triage` heading, and add a test case to `scripts/tests/test_check_docs.sh`.
2.  [important] `.claude/workflows/task-runner.js` line 356, the last failing spec round can end with known risks and no Known risks section: FIX. Confirmed: item 3 (line 356) allows `Final verdict: findings ...` for `last && isSpec`, the guard (line 377) wants only `Final verdict: known risks`, the verdict-fix step (line 388) says "Change nothing else" and so adds no `## Known risks` section, and the verify step (line 725) escalates on known risks with no such section. Diff review round 1 recorded the item 3 wording as a P3 follow-up; this finding shows the full path to an escalation at the end of the run. Fix: for `last && isSpec`, make item 3 ask only for `Final verdict: known risks` as item 5 says, and let the verdict-fix step add the `## Known risks` section to the checklist when it writes that line. Remove the matching entry from followups.md.
3.  [nit] `.claude/workflows/task-runner.js` line 377, the guard runs a verdict-fix step before an escalation that is already certain: FOLLOW-UP. Confirmed: `fits` is checked for every round, including a failing last diff, fix-diff or rebase round, whose caller escalates right after. The cost is one extra step and, only when that step also fails, a less useful escalation reason. Not trivial (it touches the escalation flow), so it goes to followups.md.
4.  [nit] `scripts/check_docs.py` line 233, an unfenced `## Round ` line in reviewer output starts a new round: FOLLOW-UP. Confirmed: `check_verdicts` matches any unfenced line that starts with `ROUND_HEADING`. A reviewer that writes a level-2 heading starting with "Round " is unlikely, and a strict heading regex must match every heading format the runner writes, so it goes to followups.md.
5.  [nit] `.claude/workflows/task-runner.js` line 390, the verdict-fix prompt says "Change nothing else" in the records file and then asks for a Handoff update in the checklist: FIX. Confirmed: item 1 of the verdict-fix prompt limits changes to the records file, and item 3 asks to update "## Handoff", which is in the checklist. Trivial wording fix: say in item 1 that only that verdict line and the checklist's `## Handoff` section change.
6.  [nit] `scripts/tests/task-runner/stub.mjs` line 293, a literal built with `.replace('return', 'Return')`: FIX. Confirmed: the same finding is diff review round 1, finding 1, in followups.md. Trivial: assert the literal `'Return the head sha and final_verdict'`, and remove the entry from followups.md.

Findings to fix: 4 (1, 2, 5, 6), 2 of them important. Contested: none. Follow-ups: 2 (3, 4).

Blocking issues: none
