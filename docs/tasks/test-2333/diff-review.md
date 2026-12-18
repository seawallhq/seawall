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
