# The record of an M2 range test run

This folder holds the record of one run of the M2 range test, `range/test-m2.sh`, in CI. [range/README.md](../../../range/README.md), "The M2 range test", describes the test. The run checked the M2 pass condition of the design, [docs/designs/seawall.md](../../designs/seawall.md), "Milestones".

## The run

*   Workflow `integration`, run [50405420961](https://github.com/seawallhq/seawall/actions/runs/50405420961), on 2026-12-18, for pull request #41. It ended with `test-m2: PASS` and `check-integration.sh: PASS range`.
*   The run checked out the merge commit `4bea13b1e67613f7907b96e469c6c9d99963d60d` (`refs/pull/41/merge`). That commit merges the branch head into `main` at `86cfa6cb1caaee50e31832b1962dce039a2f2140`, and it is not on the branch.
*   The head of the branch was `3a585c3fbe1377210809723263940934c385fc1f`.
*   The workflow uploaded the record as the artifact `m2-record`. Before the upload, the test checked the export with `scripts/verify_chain.py`.

## The files

*   `evidence-000001.jsonl`: the record of the run, 112 lines. The gateway of the tree and the gateway `gateway-ssh-health` of the test wrote it, with the installation `test-m2`. The caller of every request is `runner`, the user of the CI runner.

The last fingerprint of the record is `2927866ddf3cc787431442662db8cb0ab6978a7da484a2d687b9d91068c4579b`.

The record has no line of the `guard-reverse` and `refused-input` cases. In those cases, the test calls the helper over SSH itself, with no gateway.

## Check the record

Run the verifier from the repository root:

```sh
scripts/verify_chain.py docs/runs/m2
```

It prints `verify_chain: OK 2927866ddf3cc787431442662db8cb0ab6978a7da484a2d687b9d91068c4579b` and exits 0. [docs/evidence-schema.md](../../evidence-schema.md) gives the format of the record.
