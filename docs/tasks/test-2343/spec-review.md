# Spec review: TEST-2343

## Round 1

[✅ LGTM]

[P2] Test plan and "Deferred empirical tests": the plan relies on several GitHub contracts that it states as facts, with no tag: a job skipped by its `if:` reports as skipped and a required check accepts it as passing; a draft pull request cannot join GitHub's merge queue; `pull_request` accepts the `ready_for_review` activity type, and `github.event.pull_request.draft` holds the draft state in the payload of the `opened`, `synchronize`, `edited` and `ready_for_review` events. Fix: tag each one [⏳ ACK] (or [⚠️ UNVERIFIED] until a GitHub documentation link is cited) and name the deferred test that checks it. The first deferred test already covers the skipped and ready cases.

[P3] `.github/workflows/records.yml` concurrency: the publish after the code review edits the body while the pull request is still a draft (an `edited` run, skipped), then runs `gh pr ready` (a `ready_for_review` run), in the same `records-<n>` group with `cancel-in-progress: true`. Events usually arrive in order, so the ready run is the later one. If the skipped `edited` run were queued after it, it would cancel the real run and leave the check as skipped. The merge queue's `merge_group` run still refuses bad records, so no merge path opens. Fix: one sentence in the header comment, or in "Deferred empirical tests", that names this ordering.

[P3] `scripts/tests/task-runner/stub.mjs`: the plan checks the `gh pr ready` item in the publish after the code-review tail and in the rebase-mode fallback publish. It does not check the publish after a rebase in the normal run (`rebasePhase` → `publish(true)` with `st.codeReviewRan` true), and has no flow where the builder returns escalate with "gh pr ready failed". Fix: add one assertion on a rebase-phase publish prompt in normal mode. The escalation needs no new flow, because `step()` already handles every `outcome: "escalate"`.

### Triage

*   [1] [P2] PROPOSE FIX: the GitHub contracts of the test plan carry no tag. Applied to the checklist: "Deferred empirical tests" now tags each contract `[⏳ ACK]` (a job skipped by its `if:` reports as skipped and a required check accepts it; a draft cannot join the merge queue; `pull_request` accepts the `ready_for_review` type; `github.event.pull_request.draft` holds the draft state in the `opened`, `synchronize`, `edited` and `ready_for_review` payloads) and names the deferred test that checks each one.
*   [2] [P3] PROPOSE FIX: `.github/workflows/records.yml` has `cancel-in-progress: true` in the group `records-<n>`, so a skipped `edited` run queued after the `ready_for_review` run would cancel the real run. Trivial: the checklist's `records.yml` target and "Deferred empirical tests" now name this ordering, and the header comment says it. The `merge_group` run still refuses bad records.
*   [3] [P3] PROPOSE FIX: `rebasePhase` calls `publish(true)` (`.claude/workflows/task-runner.js` line 562) after `st.codeReviewRan` is set (line 482), and the stub plan does not check that prompt. Trivial: the stub target now adds one assertion that a rebase-phase publish prompt in normal mode includes `gh pr ready 7`. The escalation needs no new flow, because `step()` handles every `outcome: "escalate"`.

No finding goes to `followups.md`: all three fixes are trivial and applied to the checklist.

Final verdict: LGTM
