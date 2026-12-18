# Code review: TEST-2347

Note: the `code-review` skill ran forked and returned no text (its result was "this skill ended without a final reply. No report is included."). The output below comes from the skill's instructions, read from that forked run, run again in this one agent at level medium on pull request #36 at head `021d41fffb614c89338d1a2c61f1f26b3a9543d6`, with the diff from `gh pr diff 36`. The instructions ask for no subagents: the four finder angles and the dedup ran in this one agent. The output holds no local absolute path, so no path was replaced (AGENTS.md rule 4).

Reviewed head: 021d41fffb614c89338d1a2c61f1f26b3a9543d6

## Output

```json
[
  {
    "file": "docs/agents.md",
    "line": 462,
    "summary": "A reader of the resume operation is told that a failed write leaves the gateway stopped, which is wrong for a resume of a gateway that is not stopped. The sentence at the end of \"The resume operation\" says \"the gateway stays stopped\", while `Gateway::control` in crates/gateway/src/main.rs returns `record_failed` before it touches the flag, as the design says (\"A failed write is `record_failed` and does not change the flag\"). Fix: write \"the response is `record_failed` and the stop state does not change\".",
    "failure_scenario": "The gateway is not stopped, an approver sends {\"op\":\"resume\"} and the record write fails: the response is record_failed and the gateway is still not stopped, but the page says it stays stopped.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/recover.rs",
    "line": 261,
    "summary": "A plan that ended `reverse_failed` and whose apply intent `outputs` do not parse is dropped at start with no record line, so its target is free while the step is still applied. In `resolve`, the `Open::ReverseFailed if listed || pending.is_err()` arm writes no line, and when `Plan::from_json` fails the plan only goes to `unparsed`, which `recover` in main.rs logs to standard error. The design says of an unparsed plan that \"the outcome is still written\", which holds only for the unsettled plans. Fix: keep the target busy for such a plan, or write a recovery line for it, or say in the design that a `reverse_failed` plan that does not parse is dropped with only the log line.",
    "failure_scenario": "The record holds an apply intent whose outputs a later version cannot parse (for example a step name it no longer knows) and a reverse outcome `failed`; `pending` lists the plan. At start nothing is written, the plan is not kept, and a new fix_plan on the target is accepted while the earlier step is still applied.",
    "severity": "nit"
  }
]
```

## Triage

1.  [nit] docs/agents.md:462, "the gateway stays stopped" after a failed resume write. Fix. Evidence: `Gateway::control` in crates/gateway/src/main.rs reads `let Some(fingerprint) = self.write(...) else { return record_failed(); };` before `self.plans.resume()`, so a failed write leaves the flag as it was, stopped or not. docs/designs/seawall.md ("Stop") says "A failed write is `record_failed` and does not change the flag". The fix is one sentence in docs/agents.md, so it is trivial and marked to fix.
2.  [nit] crates/gateway/src/recover.rs:261, a `reverse_failed` plan whose plan does not parse is dropped with no record line. Follow-up, in docs/tasks/test-2347/followups.md. Evidence: the gateway writes every apply intent's `outputs` with `Plan::json`, and `a_plan_restored_from_its_intent_equals_the_plan_of_the_flow` shows that `Plan::from_json` reads it back, so only a hand-edited record or a later format change reaches this path. The fix needs a design decision (keep the target busy, or write a line), so it is not trivial.

Blocking issues: none
