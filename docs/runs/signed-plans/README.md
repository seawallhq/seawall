# The record of a range run with signed plans

This folder holds the record of one CI run of the range with approver-signed plans. In that run, the fix range test signed every approval with the range's approver key. The `signed-plans` case of the Rust range test then sent the helper plans that it must refuse, each with its reason. That run used the earlier shell form of the fix range test, `range/test-fixes.sh`. Today the fix cases and the case `signed-plans` are cases of the one program `seawall-range-test`, which [range/README.md](../../../range/README.md), "The range test", describes. [crates/range-test/README.md](../../../crates/range-test/README.md), "The case signed-plans", says what each call of that case must return.

## The run

*   Workflow `integration`, run [50527350565](https://github.com/seawallhq/seawall/actions/runs/50527350565), on 2026-12-19, for the push to `main` of `8fd5f4d55764fedf37c2f739492746e5f4dde41a`. The run checked out that commit.
*   The run printed these result lines, in this order: `test-fixes: PASS`, `range-test: PASS` for `--case refused-forced`, `range-test: PASS` for `--case signed-plans`, and `check-integration.sh: PASS range`.
*   Its step `conform` converted the record into the traces of 12 plans, and `everystate conform` found that each plan conforms to `specs/Record.tla` and `specs/FixFlow.tla`.
*   The workflow uploaded the record as the artifact `fixes-record`. Before the upload, the fix range test checked the export with `scripts/verify_chain.py`.

## The files

*   `evidence-000001.jsonl`: the record of the fix range test, 112 lines, each of version 2. The gateway of the tree and the gateway `gateway-ssh-health` of the test wrote it, with the installation `test-fixes`. The caller of every request is `runner`, the user of the CI runner.

The last fingerprint of the record is `d4c8c0d05768c762ceac63ea1a08803693687a7e82f610dffdf241c6fa519345`.

The record has no line of the `guard-reverse` and `refused-input` cases. In those cases, the test called the helper over SSH itself, with no gateway.

## The signed approvals

The record has 12 `approval` lines: the 6 plans of `fix-closes` and the 6 plans of `health-fails`. The range's approver key signed each of them. These fields of each line show the signature:

*   `inputs.request`: the plan id and the armored signature that `seawall fix approve` sent.
*   `outputs.block` and `outputs.block_sha256`: the signed plan block and its SHA-256.
*   `outputs.key_id`: `range-approver`.
*   `outputs.key_fingerprint`: `SHA256:nRpOr1yrkYJgXoliJdsHoYdYNhPJkIXx2wMkuToyavk`, the fingerprint of the range's approver key.
*   `outputs.signature`: the signature that the gateway checked.

`range/up.sh` creates a new approver key for each run. The record holds the key's fingerprint and its signatures, and no private key.

This command lists the signed fields of each approval:

```sh
jq -c 'select(.kind=="approval") | .outputs | {key_id, key_fingerprint, block_sha256, signed: (.signature != null)}' docs/runs/signed-plans/evidence-000001.jsonl
```

## The refused plans

The `signed-plans` case sends its plans to the helper on `debian-planted` as `seawall-write`, not through the gateway. So it writes no record line, and its results are in the job log of the run. The case printed these lines, in this order:

```text
range-test: signed-plans sends 5 refused plans and one signed plan of account_lock guest to debian-planted
range-test: signed-plans: signature_missing refused
range-test: signed-plans: plan_mismatch refused
range-test: signed-plans: plan_expired refused
range-test: signed-plans: key_unknown refused
range-test: signed-plans: host_key_mismatch refused
range-test: signed-plans: the signed plan applied and reversed
range-test: signed-plans: plan_replayed refused
ok signed-plans
range-test: PASS
```

| Plan | Reason it returned |
| --- | --- |
| No standard input, so no signed block | `signature_missing` |
| A signed block for `guest`, sent with the words of `user` | `plan_mismatch` |
| A signed block whose `not-after` time was one day in the past | `plan_expired` |
| A block signed by a key that no approvers file enrolls | `key_unknown` |
| A signed block with the host key of `debian-clean` | `host_key_mismatch` |
| The signed block, sent again after its reverse | `plan_replayed` |

The case prints a `refused` line only after two checks pass. The call exited 64 with no standard output and the standard error `seawall-helper: refused: <reason>`. Then the SHA-256, mode, owner and inode of `/etc/shadow` matched the case's last reading of them. That reading was the one before the first plan, or the one after the reverse for `plan_replayed`. The signed plan locked `guest`, and its reverse unlocked it again.

## Check the record

Run the verifier from the repository root:

```sh
scripts/verify_chain.py docs/runs/signed-plans
```

It prints `verify_chain: OK d4c8c0d05768c762ceac63ea1a08803693687a7e82f610dffdf241c6fa519345` and exits 0. [docs/evidence-schema.md](../../evidence-schema.md) gives the format of the record.

The record of an earlier run, from before approvals were signed, is in [docs/runs/fixes/](../fixes/README.md). That record is the test input of the conformance check.
