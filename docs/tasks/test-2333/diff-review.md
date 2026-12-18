# Diff review: TEST-2333

## Round 1

Reviewed head: 7723c855eea434a8c67e159efa6592cc9fa0c89a

[✅ LGTM]

Checked: the whole task diff against the merge base 3dab3c16ce52301c34e0f825c9ffebc016ad9d83 at the reviewed head 7723c855eea434a8c67e159efa6592cc9fa0c89a. The Dagger files are gone, and `git grep` finds no reference to `.dagger`, `dagger.toml` or `dagger.lock` outside `docs/`. `ci.yml` has the `push` trigger on `main`, the "Install sccache" step and the sccache variables on the check step only. `sccache --show-stats` runs in the same step, before the exit. Rule 20 holds on 2026-12-18: sccache `v0.21.0` (2026-12-04) and `mozilla-actions/sccache-action` `v0.0.11` (2026-07-29) are the newest releases, and the annotated tag fd02668681acd5f960e1372061bee5e3e987195c points at the pinned commit fc920bf0ec8de6ee65d409111f7ec508035751ba. `src/setup.ts` at that sha checks the download against `<archive>.sha256` and exports the `ACTIONS_*` variables, as the `ci.yml` comment says. `scripts/merge.sh` `queue_check_run` loops over every successful `check` run and accepts only `merge_group .github/workflows/ci.yml <mc>`, so a `push` run on the merge commit changes nothing there. The new case passes: `scripts/tests/test_merge_queue.sh` gives "ok (23 cases)". `scripts/check_docs.py` reports 0 problems. `actionlint` flags only the existing `ubuntu-26.04` label. The writing audit covers all three changed documents with the three skills.

[P2] `.claude/skills/task/SKILL.md` lines 255-265 (manual check of a merge on the queue path) are out of date after this change (rule 18). With the new `push` trigger, the merge commit on `main` gets two successful `check` runs of `ci.yml`: the `merge_group` run and the `push` run. The first command then prints two `details_url` lines. The skill still says "the run id from the details_url" and "The second command must print `merge_group .github/workflows/ci.yml <mergeCommit oid>`". A coordinator who takes the `push` run's id sees `push ...` and concludes that the merge does not hold, then escalates when it should not. `scripts/merge.sh` itself is correct, because it loops over every run. Fix: say that the first command can print more than one URL, one of them from the `push` run on `main`, and that the merge holds when the second command prints `merge_group .github/workflows/ci.yml <mergeCommit oid>` for one of them.

[P2] `docs/tasks/test-2333/egm_lite_checklist.md`, "Blind-spot risks": the item on fork pull requests and the cache scope still has `[⏳ ACK]` and says "Verification at exec: GitHub's cache documentation ('Restrictions for accessing a cache')". Exec is done, but the item records no result. Fix: record what the documentation says (a pull_request run writes to the `refs/pull/<n>/merge` scope, which `main` and other pull requests cannot read) and change the tag to "Verified at exec". If it was not checked, say so. The second `[⏳ ACK]` item (the first pull request after the merge restores `main`'s cache) has an empirical test after the merge, so it can stay.

[P3] `.github/workflows/ci.yml`, above "Run scripts/check.sh": the new two-line comment on sccache follows the "Only a clean PASS counts" comment with no blank comment line between them, so the two read as one paragraph. Fix: put a `#` line between them, or move the sccache comment next to the `env:` block.

[P3] `.github/workflows/ci.yml` `concurrency`: a `push` run on `main` gets the group `ci-refs/heads/main` with `cancel-in-progress: true`. Two merges close together cancel the first push run, so its cache writes stop partway. That costs time only, never the result. Fix (optional): note this in the top comment, or set `cancel-in-progress` to `${{ github.event_name != 'push' }}`.

### Triage

*   [P2] `.claude/skills/task/SKILL.md`, manual check of a merge on the queue path: PROPOSE FIX, deferred to `followups.md`. The round passed, and a change outside the records folder now needs a new round (rule 5). `scripts/merge.sh` is correct, so only the manual text is out of date.
*   [P2] Checklist, "Blind-spot risks", fork pull requests and the cache scope: PROPOSE FIX, fixed in this round in the records folder. GitHub's "Dependency caching" reference, "Restrictions for accessing a cache", says that a cache created by a `pull_request` run is created for the merge ref (`refs/pull/.../merge`), and that a run cannot restore caches of child or sibling branches. The item now says "Verified at exec" with that result. Write rules for low-trust triggers are in another section of the page, which the item names as not checked.
*   [P3] `.github/workflows/ci.yml`, comment paragraphs above "Run scripts/check.sh": PROPOSE FIX, deferred to `followups.md` (rule 5).
*   [P3] `.github/workflows/ci.yml` `concurrency` cancels a `push` run on `main` when a second merge follows: PROPOSE FIX, deferred to `followups.md` (rule 5). It costs cache writes only, never the result.

Final verdict: LGTM

## Round 2 (rebase)

Reviewed head: 4c7e4bca2b32d421593cc1831b43ed42b8229a21

[✅ LGTM]

Clean-rebase round for TEST-2333. Reviewed head: 4c7e4bca2b32d421593cc1831b43ed42b8229a21.

Clean claim, checked in the task worktree:

*   I re-ran `git range-diff --creation-factor=100 3dab3c16ce52301c34e0f825c9ffebc016ad9d83..d0bca229312126104d5a3f004fe865fec9034df8 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca..4c7e4bca2b32d421593cc1831b43ed42b8229a21`. Its output matches the range-diff file line for line. The only difference is the file's final newline.
*   All 8 task commits pair as `=`. No commit is unpaired, and no pair shows a changed added or removed line or a changed file header line. Both ranges have 8 commits.
*   The new head, 4c7e4bca2b32d421593cc1831b43ed42b8229a21, is the reviewed head and the worktree HEAD. No commit comes after the rebase.
*   The new base, 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca, is the merge base of the head and `origin/main`. The old base, 3dab3c16ce52301c34e0f825c9ffebc016ad9d83, is an ancestor of it.
*   The last reviewed head, 7723c855eea434a8c67e159efa6592cc9fa0c89a, is an ancestor of the old head, d0bca229312126104d5a3f004fe865fec9034df8. `git diff --name-only` between them lists only `docs/tasks/test-2333/code-review.md`, `diff-review.md`, `egm_lite_checklist.md` and `followups.md`, all in the records folder. The old head holds no unreviewed code.

Overlap with main: the new base brings TEST-2332, which changes `scripts/merge.sh`, `scripts/tests/test_merge_queue.sh` and `AGENTS.md`. The task also changes `scripts/tests/test_merge_queue.sh` and `AGENTS.md`. The task commit still pairs as `=`, and `scripts/tests/test_merge_queue.sh` passes at the head (`test_merge_queue: ok (27 cases)`). That includes the task's new `push` case, run against the new `merge.sh`.

No findings.

### Triage

None: the round has no findings.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 6b3e7a108d4c5612b5f8a54ce8206eddf4f8be03

[✅ LGTM]

Whole-diff review of TEST-2333 at 6b3e7a108d4c5612b5f8a54ce8206eddf4f8be03 against the new base be2caea71e6bbace6d0afddf4bd4b447f73e3c64 (origin/main, TEST-2331).

Checked:

*   The Dagger files are gone (`.dagger/`, `dagger.toml`, `dagger.lock`), and commit f849ffc, which the pilot page names, holds all four and is on `main`. Outside `docs/`, only `README.md` and `llms.txt` name Dagger, and both only link the pilot page, which stays.
*   The rebase base adds `docs/agents.md`, `llms.txt`, `scripts/README.md`, the crate READMEs and eight lines of `docs/designs/seawall.md`. None of them describes the triggers of `ci.yml`, sccache or the Dagger files, so no document that the base added goes stale with this change.
*   `.github/workflows/ci.yml`: the `push` trigger on `main`, the step "Install sccache" pinned by commit sha with a version comment, and the `env:` block on the step "Run scripts/check.sh" only, as the checklist plans. With `shell: bash`, GitHub runs the step with `-eo pipefail`, so `status` holds the exit status of `scripts/check.sh`, `sccache --show-stats || true` runs also after a failure, and the step then exits with that status. The concurrency group of a push is `ci-refs/heads/main` and does not share a group with a pull request.
*   Rule 20: `mozilla-actions/sccache-action` `v0.0.11` (2026-07-29) and sccache `v0.21.0` (2026-12-04) are the newest releases today. The annotated tag fd02668681acd5f960e1372061bee5e3e987195c of `v0.0.11` points at fc920bf0ec8de6ee65d409111f7ec508035751ba, the pinned sha.
*   `scripts/tests/test_merge_queue.sh`: the new `push` case refuses, and the test passes (27 cases). `scripts/merge.sh` does not change.
*   `AGENTS.md`, `docs/designs/seawall.md` and `docs/dagger-pilot.md` match the workflow. `docs/tasks/test-2333/ci-times.md` exists, so the pilot page's link resolves. `scripts/check_docs.py` passes.
*   The checklist has a "## Writing audit" entry for each changed user-facing document and each of the three skills.

[P3] docs/dagger-pilot.md lines 9 and 18: the "Recommendation" section still opens with "sccache for CI on the homelab store, after one measurement there", and the paragraph about the smallest next task still describes the homelab measurement. The new paragraph at line 20 corrects both, as the checklist plans. A reader who stops at the first line still gets the old plan. To fix it, add "(superseded, see below)" after the first line.

### Triage

*   [P3] `docs/dagger-pilot.md`, "Recommendation" section opens with the superseded homelab plan: PROPOSE FIX, deferred to `followups.md` (rule 5: the round passed and no change outside the records folder follows it).

Final verdict: LGTM
