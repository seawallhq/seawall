# Code review: TEST-2344

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #34 at head cd5d775876c86c2779c8baf127c0a93eb8be85b9. The instructions as delivered to the forked run were headed "high effort"; they were followed at level medium, with the same phases. They call for no subagents: the four finder angles ran in this one agent, as the instructions say. The output holds no local absolute path, so no path was replaced and no backticks were added.

```json
[
  {
    "file": "docs/install.md",
    "line": 77,
    "summary": "The install guide still says that `seawall-executord` comes with milestone M2, so a reader thinks the program does not exist yet. This PR adds the program and changes the comment of `packaging/seawall-executord.service` to a new reason (wait for the gateway's fix flow), but docs/install.md line 77 keeps the old one. Fix: give the reason of the unit's comment on line 77: do not install or enable the unit before the fix flow of M2 calls the executor.",
    "failure_scenario": "AGENTS.md rule 18: \"A task that changes behavior updates, in the same pull request, every document that describes it.\" docs/install.md line 77 says \"Its program, `seawall-executord`, comes with that milestone\", while the program is in crates/executor/ after this change.",
    "severity": "nit"
  },
  {
    "file": "crates/executor/src/main.rs",
    "line": 400,
    "summary": "When the target refuses the sign-in as `seawall-write`, the response is `unreachable` with no `host_key`, although the pin was already checked and passed. `read::connect` maps a refused sign-in to `ReadError::Unreachable` (crates/gateway/src/read.rs line 305), and `gate_failure` only adds `host_key` for CannotRead, HelperRefused and HelperFailed. The design says the failure carries `host_key` \"when the gate learned them\". Fix: give a refused sign-in its own `ReadError` variant, or a flag on the connection error, and add the pinned fingerprint to the failure in that case.",
    "failure_scenario": "A target has only the read key in `authorized_keys`. Every executor request returns `{\"ok\":false,\"error\":\"unreachable\",\"detail\":\"the target refused the sign-in as seawall-write\"}` with no `host_key`, the same shape as a network failure, though the host key matched the pin.",
    "severity": "nit"
  }
]
```

## Triage

1.  [nit] docs/install.md line 77, the stale sentence about `seawall-executord`: fix. Evidence: line 77 reads "Never install or enable `packaging/seawall-executord.service` before M2. Its program, `seawall-executord`, comes with that milestone.", and crates/executor/src/main.rs now builds that program. The fix is one sentence, so it is trivial and marked to fix. It also closes the P3 item of diff review round 1 in followups.md.
2.  [nit] crates/executor/src/main.rs line 400, no `host_key` after a refused sign-in: follow-up. Evidence: `read::connect` returns `ReadError::Unreachable("the target refused the sign-in as ...")` for a refused sign-in (crates/gateway/src/read.rs line 305), and `gate_failure` sets `host_key` only for `CannotRead`, `HelperRefused` and `HelperFailed`. No target changes and the request fails closed, so it harms nobody. The fix needs a new `ReadError` variant in the shared gateway module, which is not trivial. Recorded in followups.md.

To fix: 1 (finding 1). Contested: none.

Blocking issues: none
