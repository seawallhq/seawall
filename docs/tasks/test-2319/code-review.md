# Code review: TEST-2319

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again by the code-review step on pull request #8 at head `d04d0ef01a975c038d37c17bf5ce27616f2f6422`, at level medium as asked. The instructions were read from the forked run's prompt, whose header names the high-effort recipe (four finder angles, dedup, at most 10 findings). The instructions run the angles in one context with no subagents, so this one agent ran all four. The output has no local absolute paths, so no path was replaced.

## Output

```json
[
  {
    "file": "helper/seawall-helper",
    "line": 1266,
    "summary": "An interrupted `confirm` cannot be resolved from `inspect pending`, because `confirm` now keeps the saved state and `pending` lists a plan id for a saved state or a timer alike. The plan id is listed before and after a `confirm`, so the gateway's unfinished-actions pass (design, \"Unfinished actions\") cannot tell a confirmed step from one whose guard still runs. Fix: let `pending` mark the plan ids that still have a loaded timer (for example `<plan id> guarded`), or define in the design how the gateway resolves a `confirm` intent with no outcome.",
    "failure_scenario": "The gateway sends `confirm p1` and crashes before it writes the outcome. At start it asks `pending`, which prints `p1` whether or not the timer was stopped. It cannot write a correct outcome for the confirm intent, and if the confirm never ran, the timer later reverses a step that the record may show as kept.",
    "severity": "nit"
  },
  {
    "file": "helper/seawall-helper",
    "line": 1031,
    "summary": "`account_lock` locks only the password, so the account can still log in over SSH with a key. `perform_account` runs `usermod -L`, and with `UsePAM yes`, the default on Debian 13 and Ubuntu 24.04, sshd does not refuse a locked password for public-key login. Fix: say in `helper/install.md` and the design that the step blocks password login only, or also expire the account (`usermod -e 1`) and save and restore the prior expiry date.",
    "failure_scenario": "The default account `ubuntu` has a key in `~/.ssh/authorized_keys`. `apply account_lock ubuntu p1` succeeds and `account_state ubuntu` reads `locked`, so the finding is closed, but `ssh ubuntu@target` with that key still logs in.",
    "severity": "nit"
  }
]
```

## Triage

1.  [nit] `pending` cannot tell a confirmed plan from a guarded one: follow-up. The gateway that reads `pending` for unfinished actions does not exist yet, and the fix changes the format of a fact or the gateway's design, which is not a trivial change. Written to `followups.md`.
2.  [nit] `account_lock` leaves key login open: follow-up. The step matches the checklist and the spec review, and the `account_state` fact reads `passwd -S`. Whether to expire the account or only document the limit is a design decision, so the fix is not trivial. Written to `followups.md`.

No finding is marked to fix, and none is contested.

Blocking issues: none
