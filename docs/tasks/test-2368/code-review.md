# Code review: TEST-2368

The built-in `code-review` skill ran as `code-review medium 55`. The skill ran forked and returned no text: the Skill tool result held only a note that the skill ended without a final reply. The output below comes from the skill's instructions run again at level medium, on pull request #55 and its head `318f3b22ce8d98e0eb8273c7f89aac7f7a7b0641`, by the agent of this step. The instructions were read from the forked run's prompt. That prompt was headed "high effort" although the skill was started at level medium, and it was followed as written. The instructions ask for the four finder angles inline, with no subagents, so none were needed. The output holds no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": "crates/cli/src/commands/fix.rs",
    "line": 215,
    "summary": "The `health check:` line that `seawall fix plan` prints for `ssh_reconnect` does not say that the checksum must be the one of the helper that ships with Seawall, while the docs/agents.md row that documents that line now says so. `health_text` in crates/cli/src/commands/fix.rs keeps the old text, and the pull request changed only the docs/agents.md row (line 260). Fix: add the sentence to `health_text` and to the expected lines in crates/cli/src/commands/fix.rs (line 475) and crates/cli/tests/cli_tests.rs (line 1131), or keep the docs/agents.md row to what the CLI prints.",
    "failure_scenario": "An agent reads docs/agents.md, then compares it with the `health check: ssh_reconnect: ...` line of a real plan. The printed line omits the restriction on the helper, so the person who approves the plan does not see that a target on the previous release's helper fails the health check. The two texts also differed before this change (the old row said \"which must pass the gate of `check`\"), so the change widens a gap that already existed.",
    "severity": "nit"
  }
]
```

## Triage

The finding is numbered [1]. It was checked against the pull request head `318f3b22ce8d98e0eb8273c7f89aac7f7a7b0641`. It is a `nit`, so it does not block.

*   [1] nit, `crates/cli/src/commands/fix.rs` line 215: follow-up. Confirmed: `health_text("ssh_reconnect")` returns "a new SSH connection as seawall-read with the pinned host key reads the helper checksum. It does not test other accounts, other services or other clients", and the tests at crates/cli/src/commands/fix.rs line 475 and crates/cli/tests/cli_tests.rs line 1131 pin that text. The docs/agents.md row at line 260 now adds "It must be the checksum of the helper that ships with Seawall." The behavior is right: `ssh_reconnect` passes only on a current line (crates/gateway/src/health.rs, lines 99 to 112), as the row says, and docs/designs/seawall.md "Closed lists" agrees. Only the printed summary is shorter than the documented one, and the two already differed before this change. The fix changes a production string in the `cli` crate and two tests, which needs a fix-diff round (rule 16), so it is not trivial. It goes to `followups.md`.

To fix: none. Contested: none.

Blocking issues: none
