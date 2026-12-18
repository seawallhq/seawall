# Code review: TEST-2340

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #29 at head 668140d15919079c3edbec4821a17fc29755bd74. The instructions run the finder angles in one agent and start no subagents, so this one agent followed all of them. The output holds no local absolute path, so no path was replaced.

Reviewed head: 668140d15919079c3edbec4821a17fc29755bd74

## Output

```json
[
  {
    "file": "crates/cli/src/main.rs",
    "line": 64,
    "summary": "`seawall check` can fail with `bad_response` and print no state for a run that the gateway finished. `CHECK_LIMITS.max_response` is 16 MiB, sized from 20 targets x 12 reads x 64 KiB of raw read output, but the gateway sends `value` and `detail` JSON-escaped, and `MAX_OUTPUT` in crates/gateway/src/read.rs caps only the raw bytes; docs/agents.md line 127 and docs/designs/seawall.md line 521 repeat the claim that the limit holds the worst case. Fix: size the limit for the escaped worst case (6 bytes per control byte), or state in the docs that the limit covers the raw output and that `seawall status` reads the states after a `bad_response`.",
    "failure_scenario": "Several targets whose helper output or stderr is full of control bytes, quotes or backslashes: each byte becomes up to 6 bytes in the response, so 20 targets push the line past 16 MiB. The CLI stops reading at the limit, exits 1 with bad_response and prints none of the states, although the record holds them all.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] nit, `CHECK_LIMITS` response size. Not fixed here: follow-up. Evidence: `max_response: 16 * 1024 * 1024` (crates/cli/src/main.rs line 64) and `MAX_OUTPUT` of 64 KiB of raw bytes (crates/gateway/src/read.rs line 24). The result is exit 1 with `bad_response`, the same exit code that the findings would give, and the record and `seawall status` keep every state, so nothing is lost. The fix is not trivial: it needs a choice between a larger limit and a narrower claim in the docs and the design. The same defect is diff review round 1, finding 1, which followups.md already records, so followups.md needs no new entry.

Blocking issues: none
