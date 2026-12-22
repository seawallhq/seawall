# The record of a fix range test run

This folder holds the record of one run of the fix range test in CI. That run used the earlier shell form of the test, `range/test-fixes.sh`. Today the fix cases of `seawall-range-test` write this record: [range/README.md](../../../range/README.md), "The range test", and [crates/range-test/README.md](../../../crates/range-test/README.md), "The fix cases", describe them. [docs/designs/seawall.md](../../designs/seawall.md), "Verification Plan", says what the run checked.

## The run

*   Workflow `integration`, run [50493082536](https://github.com/seawallhq/seawall/actions/runs/50493082536), on 2026-12-19, for pull request #62. It ended with `test-fixes: PASS` and `check-integration.sh: PASS range`.
*   The run checked out the merge commit `106d865e33aec12dd615aca4a820b3309b991d29` (`refs/pull/62/merge`). That commit merges the branch head into `main` at `8353897b6ddd80b50bfae526cd1cfe649323a7ce`, and it is not on the branch.
*   The head of the branch was `43b637bb85445fef25e79fb61994f98c7c62b206`.
*   The workflow uploaded the record as the artifact `fixes-record`. Before the upload, the test checked the export with `scripts/verify_chain.py`.

## The files

*   `evidence-000001.jsonl`: the record of the run, 112 lines. The gateway of the tree and the gateway `gateway-ssh-health` of the test wrote it, with the installation `test-fixes`. The caller of every request is `runner`, the user of the CI runner.

The last fingerprint of the record is `d8c22b4437cfd83e651e8da1d1070aa95850fda71ddcedfe934fbdb9d060f420`.

This run came before approvals were signed, so its `approval` lines hold no signature. [docs/runs/signed-plans/](../signed-plans/README.md) holds the record of a run with signed plans.

The record has no line of the `guard-reverse` and `refused-input` cases. In those cases, the test called the helper over SSH itself, with no gateway. Today the case `refused-forced` of `seawall-range-test` sends the refused inputs.

## Check the record

Run the verifier from the repository root:

```sh
scripts/verify_chain.py docs/runs/fixes
```

It prints `verify_chain: OK d8c22b4437cfd83e651e8da1d1070aa95850fda71ddcedfe934fbdb9d060f420` and exits 0. [docs/evidence-schema.md](../../evidence-schema.md) gives the format of the record.

The record is also the test input of the conformance check. [scripts/tests/test_record_conform.sh](../../../scripts/tests/test_record_conform.sh) checks it and altered copies of it against the TLA+ specs of [specs/](../../../specs/README.md).
