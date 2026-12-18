# Checklist: Open task pull requests as drafts until the code review is recorded

Macro task: 01a28a13-b8bf-7b03-820d-01c043cb41d9
Task id: test-2343
Branch: task/test-2343
Review baseline: 42bf95b213ff1928499ae305cc4e7dfe9403b42e
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "1. Repository root (M0)" (the `.github/workflows/records.yml` item)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the `records` workflow paragraph, step 8, the runner stub test, step 9, the shell tests), rule 1 (Start), rule 3 (Records), rule 7 (Pull requests), rule 8 (Merging, `--check-only` and the gate files), rule 9 (Pushing), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change), "Lessons from earlier repositories" (clear `GIT_*` in tests), "Enforcement"

## Goal

The `records` check fails on every new pull request until `code-review.md` exists, because the runner opens the pull request before the code review runs. Open the pull request as a draft, skip the `records` job while it is a draft, and mark it ready as the last action of the step that pushes the "Blocking issues: none" line. A pull request then shows red only for a real problem. `ci` still runs on drafts, `merge_group` runs of `records` are unchanged, and `scripts/merge.sh` refuses a draft.

## Dependency

None open. The branch starts at 42bf95b (TEST-2339), the head of `main`. No gate file changes: `.github/workflows/records.yml` is not a gate file (AGENTS.md "Build and test").

## Change targets

- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (modify), `publish`, item 4: the first publish (no `st.pr`) runs `gh pr create --draft --base main --head <branch> --body-file <file>`. The body text stays as now.
- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (modify), `publish`: a new last item, only when `st.codeReviewRan` is true (the publish after the code-review tail, every later publish of the rebase phase, and the rebase mode): after the body holds the new `check.sh: PASS` line and the gate files are listed, run `gh pr view <n> --json isDraft --jq .isDraft`, and when it prints `true`, `gh pr ready <n>`. The check before `gh pr ready` keeps a ready pull request untouched, so the runner does not depend on what `gh pr ready` does to a pull request that is already ready. A failed `gh pr ready` makes the step return outcome escalate with reason "gh pr ready failed". The first publish, before the code review, never marks it ready. The comment above `publish` says so.
- [x] [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) (no change), `PUBLISH_SCHEMA`: its outcome enum already has `escalate` with a `reason`, so the "gh pr ready failed" escalation needs no new field.
- [x] [scripts/tests/task-runner/stub.mjs](../../../scripts/tests/task-runner/stub.mjs) (modify): the first publish prompt includes `gh pr create --draft`. The publish prompt after the code-review tail includes `gh pr ready 7` and the `isDraft` check, and the first one does not. A rebase-mode publish (fallback path) includes it too, and so does a rebase-phase publish in normal mode (`rebasePhase` → `publish(true)` with `st.codeReviewRan` true). Run with `scripts/tests/task-runner/test_task_runner.sh`.
- [x] [.github/workflows/records.yml](../../../.github/workflows/records.yml) (modify): `pull_request` types add `ready_for_review`. The job gets `if: github.event_name != 'pull_request' || github.event.pull_request.draft == false`, so a draft skips the job (a skipped job, not a failed one) and a `merge_group` run always runs. The header comment says why: the runner opens a draft, and `code-review.md` exists only after the code review, which marks it ready. The header comment also names the ordering risk of the shared concurrency group: a skipped `edited` run queued after the `ready_for_review` run cancels the real run, and the `merge_group` run still refuses bad records. The run step and `scripts/merge.sh --check-only` stay as they are.
- [x] [scripts/merge.sh](../../../scripts/merge.sh) (modify): `gh pr view` also reads `isDraft`. When it is `true`, the script refuses with `REFUSE: PR #<n> is a draft: mark it ready with gh pr ready <n> after the code review is recorded` (through `refuse_now`, next to the `OPEN` check), in every mode, `--dry-run` and `--check-only` included. A field that is `false` or missing (`null`, as in the fixed JSON of the other merge tests) does not refuse. The usage comment at the top lists the new refusal with the other checks it names, if it lists them.
- [x] [scripts/tests/test_merge_gate.sh](../../../scripts/tests/test_merge_gate.sh) (modify): the `gh pr view` stub prints `isDraft`, `false` by default and `true` in a new case. The new case expects exit 1 and exactly that one `REFUSE:` line, through the existing `expect` helper. The other merge tests still pass unchanged.
- [x] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) (modify), sections 5 to 9: section 5 says the runner opens the pull request as a draft and marks it ready after the code review records "Blocking issues: none". Section 6, the ready checks: the pull request is not a draft (`gh pr view <n> --json isDraft`). The manual flow, item 4: the phase (c) builder opens the pull request with `gh pr create --draft`, and its last action after the push with "Blocking issues: none" and the PASS line in the body is `gh pr ready <n>`. A runner that escalated after the draft opened leaves it a draft, and the manual flow marks it ready the same way. Section 7 or 9 notes that `scripts/merge.sh` refuses a draft. Read only the lines that describe the pull request steps.
- [x] [AGENTS.md](../../../AGENTS.md) (modify, rule 18): the `records` paragraph of "Build and test" says the job also runs when a pull request is marked ready and is skipped while it is a draft, and that `merge_group` runs are unchanged. Rule 7 says a task pull request opens as a draft and the step that records "Blocking issues: none" and pushes marks it ready as its last action. Rule 8's list adds "The pull request is not a draft." The `ci` paragraph is unchanged: `ci.yml` has no `types:` filter, so it runs on drafts.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18), "1. Repository root (M0)": the `records.yml` item adds that the job is skipped while a pull request is a draft.
- [x] [scripts/README.md](../../../scripts/README.md) (modify, rule 18): the `merge.sh` row says it also refuses a draft pull request, and the closing sentence says `records.yml` skips drafts.
- [x] Section "Writing audit" of this checklist (fill during exec): `scripts/README.md` is the one user-facing document changed (AGENTS.md, `.claude/` and `docs/designs/` are outside the audit). It gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per skill.
- [x] Run `bash scripts/tests/test_merge_gate.sh` and the other `scripts/tests/test_merge_*.sh`, `shellcheck scripts/merge.sh scripts/tests/test_merge_gate.sh`, `scripts/tests/task-runner/test_task_runner.sh` (the syntax check for the runner: `node --check` refuses the workflow script's top-level `return`, on main too), `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   Local: the merge gate test covers the draft refusal and the not-draft path. The runner stub test covers the `--draft` create, the `gh pr ready` item after the code review and its absence before.
*   `records.yml` runs only on GitHub. The diff review reads its `if:` and `types:` lines, and the deferred tests below run them.

## Deferred empirical tests

*   This task's own pull request opens as a non-draft, because its run uses the runner on `main`. The coordinator converts it to a draft by hand (`gh pr ready --undo <n>`): the `records` check then shows skipped, and after `gh pr ready <n>` it runs and passes. The result goes under "Test results" or in the coordinator's report.
*   A pull request marked ready while `code-review.md` is missing still fails `records`: the `ready_for_review` run calls the same `scripts/merge.sh --check-only` from `main`, whose refusal of a missing `code-review.md` this task does not touch. The coordinator can show it on this task's pull request by marking it ready before the code review is recorded, when it converts it.
*   `[⏳ ACK]` GitHub reports a job skipped by its `if:` as skipped, which a required check accepts as passing. Checked by the first deferred test (skipped while a draft, passing after ready).
*   `[⏳ ACK]` `pull_request` accepts the `ready_for_review` activity type, and `github.event.pull_request.draft` holds the draft state in the `opened`, `synchronize`, `edited` and `ready_for_review` payloads. Checked by the first deferred test: the draft runs skip and the `ready_for_review` run runs.
*   `[⏳ ACK]` A draft cannot join GitHub's merge queue, and the `merge_group` run still runs the checks, so the skip opens no merge path. Checked by the first deferred test: the coordinator tries `scripts/merge.sh` while the pull request is a draft (it refuses) and reads the merge queue state.
*   `[⏳ ACK]` The built-in `code-review` skill reviews a draft pull request. Its text is not on disk, so this is not verified. The `code-review` command of the `claude-plugins-official` code-review plugin, a different command, stops on a draft. The code-review step prompt says: when the skill declines or stops because the pull request is a draft, return outcome `unavailable` and change nothing, so the run escalates `code-review` and never marks the pull request ready without a review. The stub test checks that line. Checked by the first code review that runs on a draft pull request: `code-review.md` holds a review of the diff.
*   `[⏳ ACK]` Ordering: the publish after the code review edits the body while the pull request is a draft (a skipped `edited` run), then runs `gh pr ready` (a `ready_for_review` run), in the same `records-<n>` group with `cancel-in-progress: true`. Events usually arrive in order. When the skipped run comes last, it cancels the real run and leaves the check skipped. The `merge_group` run still refuses bad records. Checked by the first deferred test: the `records` check of the ready head shows a real run.

## Pre-review exclusions

*   No change to `.github/workflows/ci.yml`: it has no `types:` filter, so it already runs on drafts.
*   No change to `scripts/rebase-clean.sh`: it runs only on a pull request that is ready, and it edits the body only.
*   No change to the verify step of the runner: `scripts/merge.sh` refuses a draft, and the skill's ready checks catch it first.
*   Pull requests that are already open stay as they are.

**Spec Review Status:** Verified [✅ LGTM] (round 1)

## Writing audit

*   `scripts/README.md`, better-writing: two findings in the changed lines. The `merge.sh` row held two facts in one sentence: split into "It checks the records and the check result first. It refuses a draft pull request." The closing sentence was passive ("is skipped while a pull request is a draft"): now "The `records` job skips a draft pull request."
*   `scripts/README.md`, no-ai-slop: no finding.
*   `scripts/README.md`, humanizer: no finding.

## Diff-review fixes

*   [x] Round 1, P1: the code-review step prompt of [.claude/workflows/task-runner.js](../../../.claude/workflows/task-runner.js) tells the agent to return `unavailable` when the skill declines a draft. The stub test asserts the line. [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) section 7, item 1, says the same for the manual flow. A `[⏳ ACK]` deferred test records the open fact.
*   Round 1, P2: the ordering risk of `records.yml` goes to [followups.md](followups.md).

## Contested findings

None yet.

> **BLUF:** The change touches three code files (the runner, the merge script and the records workflow) plus their tests and documents, and the runner is asynchronous code, so a spec review runs before implementation.

---

Spec review: required

## Handoff

*   Step done: code-review tail. code-review.md already ends with `Blocking issues: none`, so no line was added.
*   Head: the code-review tail commit on task/test-2343, after 6d5119a (code review of pull request 30).
*   Next step: verify, then push and mark pull request 30 ready.
*   Files to read: docs/tasks/test-2343/code-review.md, docs/tasks/test-2343/egm_lite_checklist.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
