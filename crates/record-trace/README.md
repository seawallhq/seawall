# crates/record-trace

This crate is `seawall-record-trace`, a build-time program that turns the record of a run into traces for `everystate conform`. The integration job uses it to check two things against the TLA+ specs of [specs/](../../specs/README.md): the record of the fix cases, and the helper calls of the `signed-plans` range case. It never ships with Seawall.

## What it converts

The program reads the record files of a record folder, such as an `evidence export` folder, in number order: `evidence-000001.jsonl`, then `evidence-000002.jsonl`. A record file has the canonical name of its number, with at least six digits, as `record_files` of [crates/evidence](../evidence/src/lib.rs) reads it. So `evidence-1000000.jsonl` comes after `evidence-999999.jsonl`, and `evidence-2.jsonl` is not a record file.

Other files in the folder are left out. A gap in the numbers is not an error here. It groups the lines by `corr`, the plan id, and writes two JSON Lines traces for each plan:

*   `<out>/<plan id>.record.jsonl`, in the actions of [specs/Record.tla](../../specs/Record.tla).
*   `<out>/<plan id>.fixflow.jsonl`, in the actions of [specs/FixFlow.tla](../../specs/FixFlow.tla).

A trace names the actions of one spec, so each plan gets one trace for each spec. Every plan becomes `p1` in its traces, the one plan of the conform configs. The lines with no `corr`, such as the lines of `scope_check`, belong to no plan. So do the lines of a run, whose `corr` is the run's id. In a run of checks, the action is `check` or `retest`, and these are the `run`, `read`, gate, `check` and refusal lines. In a run of domains, the action is `run`, `daily`, `before_run`, `domain_daily`, `discover` or `outside_check`, and these are the `intent`, `proof`, `check`, refusal and `outcome` lines. The lines of an import of security data belong to no plan either. Their action is `import`, and their `corr` is the id of a run or of the import. The program counts and skips all of them.

The table of "Trace conformance" in [specs/README.md](../../specs/README.md) maps each record line to its action in each spec. It also gives the state that each trace line carries. Any other kind or action of a plan line stops the program with exit 1. `specs/FixFlow.conform.cfg` allows no restart of the gateway. It allows no `fix_settle` either. So a FixFlow trace ends before the first line of a recovery or of a `fix_settle`. The program prints one line for it.

Each restart of the gateway writes at most one recovery line for a plan, and `specs/Record.conform.cfg` allows 4 restarts. So a plan with more than 4 recovery lines stops the program with exit 1, and the error names the plan. The lines of `fix_settle` do not count, because they need no restart.

## The signed-plans calls

With `--signed-plans`, the program reads `signed-plans.jsonl`, the helper calls that the case `signed-plans` of [crates/range-test](../range-test/README.md) writes. It writes one trace, `<out>/signed-plans.signedplans.jsonl`, in the actions of [specs/SignedPlans.tla](../../specs/SignedPlans.tla). "The signed-plans trace" in [specs/README.md](../../specs/README.md) gives the mapping. It covers the message of each role, the outcome of the observed fields, the block numbers and the clock.

SignedPlans.tla does not model the reverse call. The program checks that it exits 0 with no output and restores the object (`changed` true). The call must come after the `apply` of `signed` and before `replayed`. Then the program skips the call and prints a line for it. These stop the program with exit 1: an unknown role or call, a field of the wrong type, a null `changed`, and more or fewer than seven plans. The `reverse` and `replayed` must name the plan of `signed`, and `cancelled` must name the plan of `cancel`. The file must hold each call of the case exactly once, so a missing, a repeated or a foreign call stops it too. So does an `apply` that is neither a refusal nor an applied step. A refusal must have the reason that belongs to its role. A `cancel` must exit 0 with no output and leave the object unchanged. An expired plan whose block needs a clock past 6, the `MaxClock` of `specs/SignedPlans.conform.cfg`, stops it too.

The program judges each call in the file first, then compares the plans, and reports a missing call last. A call whose fields fit no outcome gives an error of its own. The error for a missing call also names the last call of the file. That call can be a plan that applied although the helper must refuse it.

The program does not check the chain of fingerprints, which [scripts/verify_chain.py](../../scripts/verify_chain.py) does, so that an altered record still reaches the conformance check. `everystate conform` judges the order of the lines. Only the place of the reverse call is checked here.

## Run

From the repository root:

```sh
cargo run --locked -p record-trace -- <record folder> <out folder>
cargo run --locked -p record-trace -- --signed-plans <file> <out folder>
```

The program creates the out folder when it is missing and replaces the trace files of the same names. For a FixFlow trace that ends early, it prints `record-trace: <plan id> fixflow trace ends before the recovered line <seq>`. The last line is `record-trace: <n> plans, <m> lines with no plan`.

With `--signed-plans`, the program prints `record-trace: signed-plans: the reverse of <plan id> is not in SignedPlans.tla: checked and skipped` for each reverse call. The last line is then `record-trace: signed-plans: <n> calls, <b> blocks`.

| Exit | Meaning |
| --- | --- |
| 0 | The traces are written |
| 1 | The program prints `record-trace: <error>` on standard error. Causes: no record file in the folder, a file that cannot be read, or a line that is not a JSON object. Also a `corr` that is not a plan id, or a plan line that no spec action writes. Also a plan with more than 4 recovery lines, or a trace that cannot be written. With `--signed-plans`, also the causes of "The signed-plans calls" |
| 2 | A usage error. The program prints the usage line on standard error |

`scripts/check-integration.sh` runs the program and the conform commands in its step `conform`, as [AGENTS.md](../../AGENTS.md), "The integration check", says.

## Files

*   [src/main.rs](src/main.rs): the program and its unit tests. It depends on `serde_json` only.
*   [tests/fixtures/signed-plans.jsonl](tests/fixtures/signed-plans.jsonl): the ten calls of the case `signed-plans`, in the format that the case writes. The first eight are in the order of the CI run of [docs/runs/signed-plans/](../../docs/runs/signed-plans/README.md). The last two, the `cancel` of a second signed plan and its `apply`, were not in that run. The job log of that run holds no plan ids, exit statuses or standard error lines. So those fields come from what the case checks, not from the run, and the plan ids are made up. A unit test of `crates/range-test` builds the same lines with the case's line writer. It compares them with these bytes, so the two crates cannot drift apart.

## Test

```sh
cargo test -p record-trace --locked
```

The unit tests convert a plan that applies, a plan whose health check fails, a person's reverse, a refusal and an expired plan. They convert a declined plan with refusals of `fix_decline` too. They also convert a recovery line, two recovery lines, five settlements of `fix_settle`, and the record of a CI run in [docs/runs/fixes/](../../docs/runs/fixes/README.md). A record with a line out of order still converts. A record can mix the lines of a check run with the lines of a plan. The plan's traces then hold only the plan's lines, and the run's lines count as lines with no plan. So do the lines of an import. An unknown kind or action, a `corr` that is not a plan id and a line that is not an object fail. So does a plan with more than 4 recovery lines. A test checks that the bound of 4 equals `MaxRestarts` of `specs/Record.conform.cfg`. Another reads record files of any number in number order and skips a name that is not canonical.

For `--signed-plans`, the unit tests convert the fixture and check each line of its trace, the clock, and the message of each role. An applied observation of each refused role maps to a `Start`, a `TakeLock` and an applying `Claim`, not to an error. A call that is neither refused, applied nor cancelled, a refusal for the wrong reason, a malformed call and an eighth plan fail. A missing, a repeated and a foreign call fail as well. So does a reverse in another place, and a refused plan with the id of another one. A `reverse`, a `replayed` or a `cancelled` call with a wrong plan fails, wherever it stands in the file. A reverse that did not restore the object or wrote to standard error fails too. So does an expired plan past the clock bound. For the record of a run that stopped at a wrong refusal, the error names that call. A test checks that the bound of 6 equals `MaxClock` of `specs/SignedPlans.conform.cfg`.

[scripts/tests/test_record_conform.sh](../../scripts/tests/test_record_conform.sh) runs the program and `everystate conform` on that record and on altered copies. [scripts/tests/test_signed_plans_conform.sh](../../scripts/tests/test_signed_plans_conform.sh) does the same with the fixture.
