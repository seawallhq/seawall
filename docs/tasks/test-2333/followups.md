# Follow-ups: TEST-2333

## Spec review round 2

*   [P2] When `mozilla-actions/sccache-action` does not check the checksum of the sccache binary it downloads, install sccache like the other tools of `ci.yml` (`curl` plus `sha256sum -c` with an `SCCACHE_SHA256` pin) and use the action only to export `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN`.
*   [P3] `scripts/tests/test_merge_queue.sh`: when the `gh` stub can return two check runs for one commit, add a case with a `push` run of `ci` listed first and a `merge_group` run second (accept), which covers the loop in `queue_check_run` of `scripts/merge.sh`.

## Diff review round 1

*   [P2] `.claude/skills/task/SKILL.md`, manual check of a merge on the queue path (about lines 255-265): with the `push` trigger, the merge commit on `main` has two successful `check` runs of `ci.yml`. Say that the first command can print more than one `details_url`, one from the `push` run, and that the merge holds when the second command prints `merge_group .github/workflows/ci.yml <mergeCommit oid>` for one of them.
*   [P3] `.github/workflows/ci.yml`: put a `#` line between the "Only a clean PASS counts" comment and the sccache comment above "Run scripts/check.sh", or move the sccache comment next to the `env:` block.
*   [P3] `.github/workflows/ci.yml` `concurrency`: two merges close together cancel the first `push` run on `main` and stop its cache writes. Note it in the top comment, or set `cancel-in-progress` to `${{ github.event_name != 'push' }}`.

## Diff review round 3 (rebase)

*   [P3] `docs/dagger-pilot.md`, "Recommendation" section: its first line and the paragraph about the smallest next task still give the homelab plan, which the paragraph after them supersedes. Add "(superseded, see below)" after the first line.
