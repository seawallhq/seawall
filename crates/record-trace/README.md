# crates/record-trace

This crate is `seawall-record-trace`, a build-time program that turns the record of a run into traces for `everystate conform`. The integration job uses it to check the record of the fix range test against the TLA+ specs of [specs/](../../specs/README.md). It never ships with Seawall.

## What it converts

The program reads the record files of a record folder, such as an `evidence export` folder, in name order: `evidence-000001.jsonl`, then `evidence-000002.jsonl`. Other files in the folder are left out. It groups the lines by `corr`, the plan id, and writes two JSON Lines traces for each plan:

*   `<out>/<plan id>.record.jsonl`, in the actions of [specs/Record.tla](../../specs/Record.tla).
*   `<out>/<plan id>.fixflow.jsonl`, in the actions of [specs/FixFlow.tla](../../specs/FixFlow.tla).

A trace names the actions of one spec, so each plan gets one trace for each spec. Every plan becomes `p1` in its traces, the one plan of the conform configs. The lines with no `corr`, such as gate lines and plain `check` lines, belong to no plan. The program counts and skips them.

The table of "Trace conformance" in [specs/README.md](../../specs/README.md) maps each record line to its action in each spec. It also gives the state that each trace line carries. Any other kind or action of a plan line stops the program with exit 1. FixFlow does not model a restart of the gateway. So a FixFlow trace ends before the first recovery line of its plan, and the program prints one line for it.

The program does not check the chain of fingerprints, which [scripts/verify_chain.py](../../scripts/verify_chain.py) does, so that an altered record still reaches the conformance check. `everystate conform` judges the order of the lines.

## Run

From the repository root:

```sh
cargo run --locked -p record-trace -- <record folder> <out folder>
```

The program creates the out folder when it is missing and replaces the trace files of the same names. For a FixFlow trace that ends early, it prints `record-trace: <plan id> fixflow trace ends before the recovery line <seq>`. The last line is `record-trace: <n> plans, <m> lines with no plan`.

| Exit | Meaning |
| --- | --- |
| 0 | The traces are written |
| 1 | The program prints `record-trace: <error>` on standard error. Causes: no record file in the folder, a file that cannot be read, or a line that is not a JSON object. Also a `corr` that is not a plan id, a plan line that no spec action writes, or a trace that cannot be written |
| 2 | A usage error. The program prints the usage line on standard error |

`scripts/check-integration.sh` runs the program and the conform commands in its step `conform`, as [AGENTS.md](../../AGENTS.md), "The integration check", says.

## Files

*   [src/main.rs](src/main.rs): the program and its unit tests. It depends on `serde_json` only.

## Test

```sh
cargo test -p record-trace --locked
```

The unit tests convert a plan that applies, a plan whose health check fails, a person's reverse, a refusal and an expired plan. They also convert a recovery line and the record of a CI run in [docs/runs/fixes/](../../docs/runs/fixes/README.md). A record with a line out of order still converts. An unknown kind or action, a `corr` that is not a plan id and a line that is not an object fail. [scripts/tests/test_record_conform.sh](../../scripts/tests/test_record_conform.sh) runs the program and `everystate conform` on that record and on altered copies of it.
