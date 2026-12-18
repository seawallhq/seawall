# Code review: TEST-2331

Output of the `code-review` skill at level medium on pull request #18, verbatim.

```json
[
  {
    "file": "docs/agents.md",
    "line": 230,
    "summary": "Step 4 of \"Check your own work\" tells an agent to run `scripts/verify_chain.py` on the live record and to treat any exit other than 0 as a failed step that it reports to the person. The Python verifier does not retry, unlike the `seawall` evidence commands (which this page says retry after 100 ms because the gateway can be in the middle of an append). Fix: tell the agent to run the verifier on a copy from `seawall evidence export`, or to run it again once before it reports a failure on the live record.",
    "failure_scenario": "An agent runs `python3 scripts/verify_chain.py --anchor a <record dir>` while the gateway is appending a line. The last line has no line feed yet, so the verifier prints `verify_chain: FAIL ...: no line feed at the end` and exits 1. Following the page, the agent reports a broken or tampered record to the person, though nothing is wrong.",
    "severity": "important"
  }
]
```

## Triage

*   docs/agents.md, step 4 of "Check your own work" (line 244 at the reviewed head), verifier on the live record: fix (important). Confirmed: `scripts/verify_chain.py` reads the folder once and raises `no line feed at the end` for a last line without a line feed (line 235), while `crates/cli/src/main.rs` retries a failed record read once after `RETRY_DELAY` (100 ms, lines 44-45, 259, 343). Step 4 offered the live record first, and the text under the exit-code table says to report every exit other than 0.
    Fixed: step 4 now runs the verifier on a copy from `seawall evidence export <dir>` and says why the live record is not used.

Blocking issues: none
