# Diff review: TEST-2335

## Round 1

Reviewed head: 2b989974c0a4497990337d754dcc14f61407311f

[✅ LGTM]

All nine follow-ups are fixed or contested with evidence (code review finding 1 is contested and moved to `docs/tasks/test-2335/followups.md`, and the record holds no `confirm` intent to resolve). The helper changes match the checklist and the design's "The helper" and "Closed lists". The marker is written on every exit 2 of `reverse` and on the exit 2 of `apply`. `confirm` checks the marker after the lock and before it stops the units. The `mkdir` race and the `systemd-run` failure paths now clean up. The timer's own run is told apart by the exact `/proc/self/cgroup` line, which suits the cgroup v2-only targets that the design names (Debian 13 and Ubuntu 24.04). The `refused_input.sh` cases cover the narrower plan-id rule. `shellcheck` and `dash -n` pass, and `sh helper/tests/refused_input.sh` passes 343 cases at the reviewed head.

[P3] docs/threat-model.md:49: the bullet now reads "The timer's reverse waits for the lock with no time limit. Every other run of the helper waits at most 60 seconds." It sits under "The M0 runs found these limits. [M0 answers](m0-answers.md) names the run behind each.", but it no longer states a limit, and `docs/m0-answers.md` no longer names a run behind it. Fix: either remove the bullet, or reword it as the limit it leaves behind, for example "The timer's reverse waits for the lock with no time limit, so a run that holds the lock and hangs also holds back the scheduled reverse." Keep the 60-second wait of the other runs as a separate fact if it stays.

[P3] docs/tasks/test-2335/egm_lite_checklist.md, the change target "Diff review round 2 (rebase), finding 1 (P3), the CI run", is still open. Check it off only after the first `check` run of the pull request passes, and record the run there.

### Triage

*   [1] [P3] PROPOSE FIX, deferred. Confirmed: docs/threat-model.md line 49 sits under "The M0 runs found these limits. [M0 answers](m0-answers.md) names the run behind each.", and `docs/m0-answers.md` holds no run behind the timer's wait with no time limit. The round passed, and a change outside the records folder needs a new round (rule 5), so the rewording goes to followups.md: state the limit that stays, that a run that holds the lock and hangs also holds back the scheduled reverse, and keep the 60-second wait of the other runs as a separate fact.
*   [2] [P3] PROPOSE FIX, deferred. Confirmed: the change target "Diff review round 2 (rebase), finding 1 (P3), the CI run" in egm_lite_checklist.md is open on purpose, because no pull request exists yet. The step after the pull request opens checks it off once the first `check` run passes, and records the run there. It goes to followups.md so that it is not lost.

Both findings go to followups.md.

Final verdict: LGTM
