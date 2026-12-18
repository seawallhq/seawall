# Code review: TEST-2348

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #37 at head 3125527997b8e253bff816d4e398b8b460706988, by the agent that records this review. The instructions that the forked run received name the high level in their header. This run applied the medium level's filter, which leaves out nits and bugs that predate the change. Where the instructions call for subagents, this one agent did that work itself and started none. The output holds no local absolute path, so no path was replaced and no backticks were added.

## Output

Reviewed: pull request #37, "M2-E: command line fix plan, fix approve, fix reverse, stop and resume (TEST-2348)", `gh pr diff 37` at 3125527997b8e253bff816d4e398b8b460706988. Level: medium (correctness bugs and broken AGENTS.md or CLAUDE.md rules; nits and bugs that predate the change are left out).

No findings.

What was checked:

*   crates/cli/src/fix.rs, the form checks against the responses that the gateway builds on the branch: `Plan::json` (crates/gateway/src/fix_flow.rs) for `plan`, `Lines::response` for `fix_approve` and `fix_reverse` (an accepted response with `plan_id`, `target`, `state`, `health` and `fingerprint`, and `record_failed` with `plan_id` and `state`), `not_sent` (`record_failed` with neither), `health::Outcome::outputs` for the health entries (`passed` and a string `reason` when it failed), `control` in crates/gateway/src/main.rs for `stop` and `resume` (`stopped` and `fingerprint`), `refuse` and `not_a_finding`. Each form that the gateway sends passes, and the plan states of `PlanState::name` match the exit codes.
*   The fix card: the three step types and their word counts, the two health types, and `guard_delay`, which the gateway sets only for a reachability-affecting step (`then_some(settings.guard_delay)`, a u64).
*   The read timeouts: `EXECUTOR_WRITE_TIMEOUT` 60 and `EXECUTOR_READ_TIMEOUT` 180 give 240 seconds per executor request, and `SSH_RECONNECT_TIMEOUT` 20 and `TCP_CONNECT_TIMEOUT` 10 give the health checks. The 570, 300 and 60 seconds of the command line cover the gateway's bounds with a minute to spare. `control` holds only its own mutex, so a `stop` does not wait for a running `fix approve`.
*   crates/cli/src/main.rs: the split of `parse_response` into `parse_gateway` and `check_list` keeps the checks and their order for `scope check` and `check`. `check_line` gives the same text as the removed loop body. The `timeout_hint` texts of `scope check` and `check` keep the sentence that the removed format string added. `ask` takes `impl FnOnce`, which every caller passes.
*   docs/agents.md, docs/designs/seawall.md and crates/cli/README.md describe the requests, outputs, exit codes and timeouts that the code has.
*   Records: the checklist has one `Spec review: required` line, and spec-review.md and diff-review.md each end with `Final verdict: LGTM`. The commit after the reviewed head f7ba4415f8329c4ed1f64ec645d5dbe095304730 changes only the records folder (rule 5). The three P3 findings of diff review round 1 are in followups.md (rule 13). The commits use Conventional Commits (rule 11) and carry no AI attribution (rule 10).

## Triage

No finding to triage. The negative `guard_delay` that `parse_plan` accepts is a nit that the gateway cannot trigger, and it is already in followups.md from diff review round 1.

Blocking issues: none
