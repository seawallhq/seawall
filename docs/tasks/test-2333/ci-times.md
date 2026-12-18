# CI times of TEST-2333

The job time and the time of the step "Run scripts/check.sh" of the `ci` workflow, in seconds, from `gh run view <id> --json jobs`.

## Before sccache

The last five `pull_request` runs of `ci` before TEST-2333:

| Run | Branch | Job | Step "Run scripts/check.sh" |
| --- | --- | --- | --- |
| 50081563240 | `task/test-2334` | 119 | 85 |
| 50080537148 | `task/test-2334` | 92 | 71 |
| 50075146357 | `task/test-2323` | 126 | 95 |
| 50073919391 | `task/test-2323` | 102 | 69 |
| 50073440665 | `task/test-2330` | 89 | 66 |

## After sccache

The first `ci` run of the pull request of TEST-2333 (cold cache) and one rerun of it (warm cache). The coordinator fills this table after the runner returns, with the output of `sccache --show-stats` at the end of the step "Run scripts/check.sh".

| Run | Attempt | Cache | Job | Step "Run scripts/check.sh" | Hits | Misses |
| --- | --- | --- | --- | --- | --- | --- |
