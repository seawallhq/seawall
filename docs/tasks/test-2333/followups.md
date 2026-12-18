# Follow-ups: TEST-2333

## Spec review round 2

*   [P2] When `mozilla-actions/sccache-action` does not check the checksum of the sccache binary it downloads, install sccache like the other tools of `ci.yml` (`curl` plus `sha256sum -c` with an `SCCACHE_SHA256` pin) and use the action only to export `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN`.
*   [P3] `scripts/tests/test_merge_queue.sh`: when the `gh` stub can return two check runs for one commit, add a case with a `push` run of `ci` listed first and a `merge_group` run second (accept), which covers the loop in `queue_check_run` of `scripts/merge.sh`.
