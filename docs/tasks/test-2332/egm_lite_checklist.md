# Checklist: merge.sh checks that auto-merge is allowed before it queues

Macro task: 01a28470-a5aa-7c31-84a2-40c176e53cc0
Task id: test-2332
Branch: task/test-2332
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [SKILL.md](../../../.claude/skills/task/SKILL.md) "8. The merge queue" and "9. Merge". The design document [seawall.md](../../designs/seawall.md) has no section on `scripts/merge.sh`, and this change touches none of it.
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) rule 8 (Merging, the paragraphs on GitHub's merge queue), rule 18 (Documentation is part of the change), "Lessons from earlier repositories" (stub `gh`, cleared `GIT_*` variables)

## Goal

With a required merge queue on `main`, `gh pr merge` joins the queue through auto-merge. On 2026-12-17 the repository had auto-merge off, and `scripts/merge.sh` failed only at `gh pr merge`, with `Auto merge is not allowed for this repository (enablePullRequestAutoMerge)`, after it had printed nothing about the cause. This task makes `scripts/merge.sh` read the repository's auto-merge setting (REST `allow_auto_merge`, GraphQL `Repository.autoMergeAllowed`) before it queues, and refuse with a clear `REFUSE:` line when the setting is off.

## Checked on 2026-12-18

*   `scripts/merge.sh` at the baseline already asks one GraphQL query after the record checks: `repository(owner, name) { mergeQueue(branch: "main") { url } }` on `pr_host`/`pr_repo`. A failed query or an answer without the `mergeQueue` field refuses with `REFUSE: cannot tell whether main has a merge queue: ...` through `refuse_now`. `--check-only` exits before this query. `--dry-run` runs it and prints the merge command with `(merge queue)` or `(no merge queue)`.
*   [✅ VERIFIED] A live `gh api graphql` query on `seawallhq/seawall` that asks `autoMergeAllowed` next to `mergeQueue(branch: "main")` answers `{"autoMergeAllowed":true,"mergeQueue":{"url":".../queue/main"}}`, and `gh api repos/seawallhq/seawall` answers `allow_auto_merge: true`. The owner has turned the setting on since 2026-12-17. So the field exists, is a plain boolean, and reads the same setting as `allow_auto_merge`. GraphQL is used, because the existing query already goes there, so the check adds no `gh` call.
*   `scripts/tests/test_merge_gate.sh`, `test_merge_integration.sh` and `test_merge_carry.sh` have stand-ins that answer the queue query with `{"mergeQueue":null}` and no `autoMergeAllowed`. The check reads the field only on the queue path, so those tests stay unchanged.

## Change targets

- [x] [scripts/merge.sh](../../../scripts/merge.sh) (modify), at the queue detection after the record checks:
    *   The query becomes `repository(owner, name) { autoMergeAllowed mergeQueue(branch: "main") { url } }`. The error handling of a failed query stays.
    *   When `mergeQueue` is not null, `autoMergeAllowed` must be `true`. When it is `false`, `refuse_now "auto-merge is off for <owner>/<repo>, and GitHub's merge queue needs it: turn on 'Allow auto-merge' in the repository settings"`. When it is missing or not a boolean, `refuse_now "cannot tell whether auto-merge is allowed: unexpected answer <answer>"`. Both refuse before `gh pr merge`, in `--dry-run` too, so a dry run tells the coordinator before the real merge.
    *   Without a merge queue the field is not read, and the direct squash merge stays as it is.
    *   The comment above the query says why: with a queue, `gh pr merge` joins the queue through auto-merge, and GitHub refuses it when the repository does not allow auto-merge.
    *   `--check-only` stays unchanged: auto-merge is a repository setting, not a record check.
- [x] [scripts/tests/test_merge_queue.sh](../../../scripts/tests/test_merge_queue.sh) (modify): the stand-in `gh` answers the queue query with `autoMergeAllowed` from a new state file `GH_STATE/auto_merge` (`true` when the file is missing, `false`, or `missing` for an answer without the field). The header comment of the stand-in names the file. New cases:
    *   Queue, auto-merge off: exit 1, the output has `REFUSE: auto-merge is off for o/real` and `merge.sh: refusing to merge PR #1`, and no `pr merge` call is logged.
    *   The same with `--dry-run`: exit 1, the same `REFUSE:` line, no `pr merge` call.
    *   Queue, answer without `autoMergeAllowed`: exit 1, `REFUSE: cannot tell whether auto-merge is allowed`, no `pr merge` call.
    *   No queue, auto-merge off: the direct squash merge goes on, exit 0, `merge.sh: merged PR #1 as <sha>`.
    *   The existing cases keep passing with the default `true`.
- [x] [AGENTS.md](../../../AGENTS.md) rule 8 (modify, rule 18): the paragraph on the settings that the queue path relies on adds "Allow auto-merge" on the repository. The paragraph on the two merge paths says that, with GitHub's merge queue, `scripts/merge.sh` refuses with `REFUSE: auto-merge is off ...` when the repository does not allow auto-merge, and with `REFUSE: cannot tell whether auto-merge is allowed` when the answer lacks the setting.
- [x] [.claude/skills/task/SKILL.md](../../../.claude/skills/task/SKILL.md) section 9 (modify, rule 18): after the `ERROR:` lines, one item: when `scripts/merge.sh` refuses with `REFUSE: auto-merge is off`, nothing was merged or queued. Ask the owner to turn on "Allow auto-merge" in the repository settings, then run the merge again.
- [x] Naming as in TEST-2329: "GitHub's merge queue" for GitHub's queue, never "the merge queue" alone in a sentence that this change adds.
- [x] Targeted checks while iterating: `shellcheck scripts/merge.sh scripts/tests/test_merge_queue.sh`, the five merge tests (`test_merge_queue.sh`, `test_merge_gate.sh`, `test_merge_integration.sh`, `test_merge_carry.sh`, `test_merge_usage.sh`), and `scripts/check_docs.py`.
- [x] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `scripts/tests/test_merge_queue.sh` passes with the four new cases and every existing case.
*   The other merge tests pass unchanged.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   With GitHub's merge queue and every required check already passed, `gh pr merge` still goes through auto-merge and fails when auto-merge is off. Evidence: the failure of 2026-12-17 in the Macro task, with the error `Auto merge is not allowed for this repository (enablePullRequestAutoMerge)`. So the check applies on the whole queue path, whatever the state of the checks.

## Pre-review exclusions

*   No change to `.github/workflows/records.yml` or `--check-only`: the setting is not a record, and the `records` check runs inside the queue, where auto-merge is on already.
*   No gate file changes, so the checklist has no `## Gate changes` section.
*   No change to the design document: it does not describe `scripts/merge.sh`.
*   No user-facing document changes: AGENTS.md and `.claude/` are outside the writing audit, so the checklist has no `## Writing audit` section.

## Spec gating

One production code file changes (`scripts/merge.sh`). The test file and the documents do not count. No async or concurrent code changes. The usage line and the modes of `scripts/merge.sh` stay as they are, so no public API changes. The change adds one refusal. No `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag is open above the legend.

Spec review: not required

## Handoff

*   Step done: triage of diff review Round 2 (fix-diff), LGTM. The P3 on followups.md is fixed in the records.
*   Last reviewed head: `0ffa02352e2be64ca419d2f2653a086c94531a94`. Only records change after it.
*   Next: the code-review tail step (`Blocking issues: none` in code-review.md), then verify.
*   Read: this checklist, [code-review.md](code-review.md), [diff-review.md](diff-review.md).

## Code-review fixes

*   [nit] `scripts/merge.sh` header comment: the `--dry-run` sentence now says that, with GitHub's merge queue, the dry run also checks whether the repository allows auto-merge. Comment only, no change in behavior. This also closes the second P3 in [followups.md](followups.md).

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
