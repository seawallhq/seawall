# specs

This folder holds TLA+ models of the parts of Seawall whose correctness depends on the order of events. A model checker tries every order and every failure point of a small model. Unit tests and single range runs do not. `scripts/check.sh` checks the models when a file of this folder changed. Before a change gets to `main`, the models must pass on its exact files. When the integration check runs the fix cases, it also checks that run against all three. FixFlow and Record check the record of the fix range test, and SignedPlans checks the helper calls of the `signed-plans` range case.

The models follow the code and the design. When the model checker finds that the code and the design disagree, the finding goes to a follow-up task. The model keeps the behavior of the code and names the finding under "Model findings" below.

## The models

| Spec | Models | Follows |
| --- | --- | --- |
| [FixFlow.tla](FixFlow.tla) | The fix flow on one target: the gateway's run of each plan, with the settlement of an `apply` that failed or whose answer was lost, the helper processes of `apply`, `confirm` and `reverse` with their lock, the saved state, the guard timer, the person's reverse, a lost connection, a crash of a helper process, a reboot and the uninstall commands. Also `fix_settle`, and a restart of the gateway with the steps of its recovery. The requests that the gateway sent before go on during both | [docs/designs/seawall.md](../docs/designs/seawall.md), "The helper", "Processes on the tool's machine", "Record" (Unfinished actions) and "Non-Functional Requirements" (Uninstall). `crates/helper/src/write.rs`, `runner.rs` and `saved.rs`, `crates/protocol/src/recipe.rs`, `crates/gateway/src/fix_flow.rs` and `crates/gateway/src/recover.rs` |
| [SignedPlans.tla](SignedPlans.tla) | Approver-signed plans: the gateway's checks at `fix_approve`, with the revoked keys read at each `fix_approve` and before each `cancel`, at a start of the gateway, after a failed `apply` or for a `fix_settle`, and the helper's checks of a signed block: the signature, the expiry read before the lock and again under it, and the nonce file. Also `apply cancel`, which uses up a block without the lock. The adversary is a compromised gateway or executor | [docs/designs/check_library.md](../docs/designs/check_library.md), "Approver-signed plans". `crates/helper/src/signature.rs`, `write.rs`, `runner.rs` and `saved.rs`, `crates/protocol/src/recipe.rs`, `crates/gateway/src/approvers.rs` and `crates/gateway/src/recover.rs` |
| [Record.tla](Record.tla) | The order of the record lines that the gateway writes for a plan: `fix_plan`, `fix_approve`, `fix_decline`, `fix_reverse`, `fix_settle`, a stop, failed record writes, and the recovery of unfinished actions after a restart | [docs/designs/seawall.md](../docs/designs/seawall.md), "Processes on the tool's machine" and "Record" (Write order, Unfinished actions). `crates/gateway/src/main.rs`, `fix_flow.rs` and `recover.rs` |

## The invariants

Each spec has one constant for each guard of the code that an invariant depends on. The main config of a spec sets every guard to `TRUE` and checks every invariant. A seeded config sets one guard to `FALSE` and checks only the invariant that the guard protects. It must end in a safety violation. So each invariant catches the bug of its seeded config. No invariant holds only because the model never reaches the states it speaks of.

| Spec | Invariant | What it says | Seeded config: the guard set to `FALSE` |
| --- | --- | --- | --- |
| FixFlow | `NoHalfApplied` | While no helper process runs, no step stays applied without its saved state | `FixFlow.SaveBeforeStep.cfg`: `apply` runs the step before the saved state is in place |
| FixFlow | `AppliedConfirmedOrReversed` | Once nothing moves, an applied step belongs to a plan that the gateway holds as `applied`, `reverse_failed` or `unknown`. Nothing moves when no helper process runs, no timer is armed and the gateway runs no plan. It never belongs to a plan that the gateway counts as `failed`, `reversed` or not applied, which frees the target | `FixFlow.MapUnknown.cfg`: the gateway takes `no_result` and exit 2 of `apply` as `failed`. `FixFlow.MarkInUse.cfg`: `apply` exits 1, not 3, when a replayed copy holds the plan id or the lock, and claims no nonce after the lock wait. The gateway then records `failed` while the copy's step is applied. `FixFlow.ClaimFirst.cfg`: `apply` claims the nonce after the checks under the lock. A check that fails then leaves a block that a copy can use. Both seeds also turn off the settlement of a failed `apply`, which covers the two bugs. `FixFlow.SettleFailed.cfg`: the gateway records `failed` for a failed `apply` with no settlement, and a late copy of its block applies. `FixFlow.RecoverUsed.cfg`: recovery settles a plan whose block is neither used nor expired. `FixFlow.RecoverLock.cfg`: recovery settles a used block while a run holds the lock. `FixFlow.RecoverReads.cfg`: recovery takes the executor's answer to `cancel` for the state of the nonce |
| FixFlow | `ReverseRestoresFact` | A reverse that exits 0 leaves the fact as it was before the apply | `FixFlow.RefuseUsed.cfg`: `apply` does not refuse a plan id with a saved state, a loaded timer or a used nonce |
| FixFlow | `OneApplyAtATime` | Two applies of one plan id never both pass the check. The gateway never runs two plans of one target at once | `FixFlow.Exclusive.cfg`: no lock of the write modes and no `target_busy`. `FixFlow.SettleAlone.cfg`: `fix_settle` starts while another plan of the target is pending or runs |
| FixFlow | `NoActAfterUninstall` | Once the uninstall commands removed the saved states, no guard timer is left to fire | `FixFlow.StopTimersFirst.cfg`: uninstall removes the saved states without stopping the guard timers |
| SignedPlans | `OnlyValidPlansApply` | A step changes the target only for an unaltered block that an enrolled key signed. The block is inside its `not-after` at the second clock read, and its nonce never applied before. This holds with two applies at once, with a helper restart between the check and the apply, and with the removal of old nonce files | `SignedPlans.CheckSignature.cfg`: no signature check, so an altered, unsigned or rogue-signed block reaches the lock. `SignedPlans.ClaimNonce.cfg`: no nonce file. `SignedPlans.RecheckExpiry.cfg`: no second clock read under the lock. `SignedPlans.CancelClaims.cfg`: `apply cancel` exits 0 and claims nothing, so a cancelled block still applies |
| SignedPlans | `OnlySignedBlocksClaim` | Only a block that an approver signed gets a nonce file | `SignedPlans.CancelChecks.cfg`: `apply cancel` claims the nonce without the checks |
| SignedPlans | `OnlySignedRecipeApplies` | A step changes the target only when the recipe of the helper process is the one that the approver signed | `SignedPlans.CheckRecipe.cfg`: `apply` does not compare its recipe with the block's |
| SignedPlans | `RevokedKeyStops` | Once a key is revoked, the gateway sends no block that the key signed, neither in `fix_approve` nor in a `cancel` | `SignedPlans.ReadRevokedEachApprove.cfg`: the gateway reads the revoked keys once. `SignedPlans.RecoveryReadsRevoked.cfg`: recovery sends the `cancel` and does not read the revoked keys |
| Record | `ApprovalBeforeApply` | Every `outcome` line, action `apply`, state `applied`, has the plan's `approval` line and its `intent` line, action `apply`, earlier in the record. Every apply that goes to the executor has an approval line of its own | `Record.WriteApprovalFirst.cfg`: `fix_approve` goes on when the approval line fails to write |
| Record | `IntentBeforeAction` | No apply reaches the executor before its intent line. A reverse needs no intent of its own, because the apply intent authorises it | `Record.WriteIntentFirst.cfg`: the apply goes out when its intent line fails to write |
| Record | `SettledOnce` | A plan that a line settled gets no second end. No fix line comes after a `reversed` outcome, and only the lines of a reverse come after a `failed` apply | `Record.SettleClaims.cfg`: `fix_settle` leaves the plan `unknown` during its steps, so a second `fix_settle` or a `fix_reverse` can run beside it |
| Record | `DeclinedNeverRuns` | No apply is sent for a plan with a `decline` line, also after a restart. No intent line stands before that line, and only refusals come after it | `Record.DeclineClaims.cfg`: `fix_decline` writes its line and leaves the plan pending, so a later `fix_approve` runs it |

`TypeOK` of FixFlow checks the ranges of its variables and has no seeded config.

FixFlow has two more main configs, with every guard on. Each checks every invariant. `FixFlow.Recovery.cfg` has one plan, with `fix_settle` and one restart of the gateway at any point. `FixFlow.Settle.cfg` has `fix_settle` with a second plan of the target. `FixFlow.cfg` has neither a restart nor `fix_settle`.

### Where AppliedConfirmedOrReversed is weaker than its name

The invariant does not say that every applied step is confirmed or reversed. It allows the outcomes that the design documents, where a step stays applied and the target stays busy until a person acts:

*   `reverse_failed`: "A reverse that exits 2, and an `apply` that exits 2 because the restore of a failed step failed, leave the marker file `reverse-failed` in the saved state" (seawall.md, "The helper"). The plan ends `reverse_failed`, and `fix_reverse` can try again.
*   `unknown` with the target busy: "`unknown` keeps it busy until `fix_reverse`, `fix_settle` or a later start settles it" (seawall.md, "Processes on the tool's machine"). A failed `confirm`, an `apply` that exits 3 (`plan_in_use`) and one whose effect the executor does not know end here. After a failed `apply` or a lost answer, the plan ends here only when the settlement leaves it open. So does a plan that recovery or `fix_settle` cannot settle. In both, one of these holds: its block is neither used nor expired, a run holds the lock, a read failed, or `pending` lists the plan.
*   A reboot inside the guard delay: "A transient timer does not survive a reboot either: after a reboot inside the guard delay, the saved state stays and `pending` lists the plan id" (seawall.md, "The helper"). The plan then ends `unknown` or, after a `confirm` that finds no timer, `applied`. For the firewall step, the reboot also removed the table, so `confirm` fails and the plan ends `unknown`.
*   Uninstall: "`seawall uninstall` reverses nothing on a target: a step that stays applied stays, except that a firewall step lasts only until the next reboot" (seawall.md, "Non-Functional Requirements"). `NoHalfApplied` and `AppliedConfirmedOrReversed` hold only before the uninstall commands run.

The invariant holds with a replayed apply too. `Replay` requires `toolUp`, because the copy goes through the executor on the tool's machine, and `Drop` loses the target for good.

## The model sizes

The constants stay small, so that the whole suite finishes in about half a minute on a laptop with 10 cores. The numbers count the states after the views and the symmetry that "What the model checker compares" explains:

*   FixFlow: two plans on one target, the first of which can be replayed, one crash or reboot. About 2,002,000 distinct states.
*   FixFlow with a restart (`FixFlow.Recovery.cfg`): one plan that can be replayed, `fix_settle`, one restart of the gateway, one crash or reboot. About 585,000 distinct states. With two plans, a check did not end in 4 minutes.
*   FixFlow with `fix_settle` beside a second plan (`FixFlow.Settle.cfg`): two plans on one target, with no replay, crash, reboot or restart. About 1,102,000 distinct states, and 2,201,000 without the symmetry.
*   SignedPlans: two blocks, two enrolled keys and a rogue key, and two helper processes at once. The clock runs from 0 to 4, with a day of 1. Each helper process has the signed recipe or another one. About 18,700 distinct states, and 511,000 without the view.
*   Record: one plan, one restart of the gateway, and plan logs of at most 7 lines. Every record write can fail. An approver can decline the plan, and three operations can be refused in any state. About 97,000 distinct states, and 1,725,000 without the view.

`everystate test specs/suite.json` checks the 29 configs in about 115 seconds of processor time and 31 seconds in total on a laptop with 10 cores. The two slowest configs are `FixFlow.cfg` and `FixFlow.Settle.cfg`. The suite gives `FixFlow.cfg` 4 workers. `FixFlow.Settle.cfg` alone takes about 21 seconds of processor time. The other configs run beside them.

### What the model checker compares

Each spec has a `View`, and every config but the conform configs uses it. The view makes the compared state smaller and removes no behavior. It leaves out only a value that no later step and no invariant reads. So two states with the same view have the same next steps and the same verdicts:

*   FixFlow: for example, the reason of a reverse that has ended.
*   SignedPlans: the message of an idle helper process. The view also leaves out which applies changed the target. Only `OnlyValidPlansApply` reads them, and the view has the value of that invariant.
*   Record: the lines of `fix_plan` with no plan, and which operation a refusal line names. The refusal line itself stays.

The comment of `View` in each spec names each value. When you add a step or an invariant that reads such a value, add the value to the view first. Otherwise, the check can miss a violation.

`FixFlow.Settle.cfg` also has a symmetry. A state and the same state with the two plans exchanged count once. This is right because no plan is replayed there, no step names or orders the plans, and the config checks invariants only. The other configs of FixFlow with two plans replay `p1` alone or need no symmetry, so they have none.

[scripts/tests/test_specs_reductions.sh](../scripts/tests/test_specs_reductions.sh) tests the views of SignedPlans and Record and the symmetry on smaller models. For the views, it turns each guard of the two specs off in turn. A run with a view must reach every state that differs in the view or in the value of an invariant. For the symmetry, it turns off `SaveBeforeStep`, `MapUnknown`, `RefuseUsed`, `Exclusive`, `StopTimersFirst` and `SettleAlone`. Each run must find the violation of the same invariant with and without the symmetry. FixFlow.tla must have no `CHOOSE`, because a step with `CHOOSE` can treat one plan in another way.

## Run the checks

`scripts/check.sh` runs this from the repository root, in its step `specs`:

```sh
everystate test specs/suite.json
```

[suite.json](suite.json) lists each config with the outcome it expects: `ok` for a main config and `safety` for a seeded config. The directory form, `everystate test specs/`, checks `SPEC.cfg` and every `SPEC.*.cfg` beside a spec. It expects one outcome for all of them, `ok` by default. It cannot expect a violation from the seeded configs only, and it also checks the conform configs. So the step runs the manifest.

The manifest leaves out the conform configs: `Record.conform.cfg`, `FixFlow.conform.cfg` and `SignedPlans.conform.cfg`. The first two have no `CONSTRAINT`, so that a long record is not cut short, and the plan log grows without bound. A full check of them does not end. `SignedPlans.conform.cfg` has seven blocks, one for each plan of the range case. That makes its model too large for the suite. [scripts/tests/test_record_conform.sh](../scripts/tests/test_record_conform.sh) checks the first two against real and altered traces instead, and [scripts/tests/test_signed_plans_conform.sh](../scripts/tests/test_signed_plans_conform.sh) checks the third.

Check one config:

```sh
everystate -deadlock -config specs/FixFlow.MapUnknown.cfg specs/FixFlow.tla
```

`-deadlock` turns off the deadlock check. A model stops when every plan has ended, and that stop is not a fault.

The specs are plain TLA+ with TLC `.cfg` files. When everystate falls short, the Java TLC checker runs them too:

```sh
java -cp tla2tools.jar tlc2.TLC -deadlock -config specs/FixFlow.cfg specs/FixFlow.tla
```

[docs/dependencies.md](../docs/dependencies.md) gives the everystate version and how to install it.

## Trace conformance

The integration job checks the record of the fix cases of the range test against Record.tla and FixFlow.tla. It also checks the helper calls of the `signed-plans` range case against SignedPlans.tla, as "The signed-plans trace" below says. [crates/record-trace](../crates/record-trace/README.md) (`seawall-record-trace`) converts the record into two JSON Lines traces for each plan: `<plan>.record.jsonl` and `<plan>.fixflow.jsonl`. A trace names the actions of one spec. `scripts/check-integration.sh` then runs, for each plan:

```sh
everystate conform -config specs/Record.conform.cfg -hidden 3 -trace <plan>.record.jsonl specs/Record.tla
everystate conform -config specs/FixFlow.conform.cfg -hidden 12 -trace <plan>.fixflow.jsonl specs/FixFlow.tla
```

Exit 0 means that the record is a behavior of the spec. Exit 20 means that it is not, and exit 12 that it breaks an invariant of the config. [scripts/tests/test_record_conform.sh](../scripts/tests/test_record_conform.sh) runs the same commands on [docs/runs/fixes/](../docs/runs/fixes/README.md) in `scripts/check.sh`. It checks that three altered copies of the record do not conform. It also checks an `apply` that the executor refused and one whose answer was lost, each with the outcome `failed` and with `unknown`. These four records must conform. So must two records with a refusal of `fix_approve`. One refusal comes while the plan's apply runs. The other is for a plan id that the gateway does not hold. The gateway writes such a refusal, with the plan id as its `corr`, in any plan state. A last record has two recovery lines after an unknown apply outcome, from two restarts of the gateway, and must conform too. So must the records with `fix_settle` lines after an unknown apply outcome, the last one `failed`. A copy where a second `failed` line follows does not conform to Record.tla. A record with a declined plan must conform to both specs. A copy where the plan is applied after its decline conforms to neither.

The conform configs, [Record.conform.cfg](Record.conform.cfg) and [FixFlow.conform.cfg](FixFlow.conform.cfg), have one plan, `p1`, and no `CONSTRAINT`, so a long record is not cut short. The converter maps the `corr` of every plan to `p1`, for example `pce91868a6b071a52` to `p1`. The lines with no `corr`, such as the lines of `scope_check`, belong to no plan. So do the lines of a run: their `corr` is the run's id, and their action is `check`, `retest`, `run`, `daily`, `before_run`, `domain_daily`, `discover` or `outside_check`. The lines of an import of security data, with the action `import`, belong to no plan either. The converter counts and skips all of them, so conformance covers the plan lines only.

Record.tla still models where a `fix_plan` with no finding writes its one line, in its variable `run`.

Record.conform.cfg allows 4 restarts of the gateway (`MaxRestarts`). Each restart writes at most one recovery line for a plan. So the converter stops with exit 1, and names the plan, when a plan has more than 4 recovery lines. A unit test of the converter checks that its bound equals the config's. A line of `fix_settle` needs no restart, so it does not count.

With this bound, the Record check of a plan of [docs/runs/fixes/](../docs/runs/fixes/README.md) takes at most 0.05 seconds and 10 MiB of memory. The measurement ran on all 12 plans, on a laptop with 10 cores.

### Unlogged steps

A record holds only the lines that the gateway writes. Record.tla sends requests to the executor and stops or restarts the gateway with no line. FixFlow.tla runs the helper on the target with no line. `-hidden <n>` allows up to n unlogged steps before each line. The bounds come from a measurement on [docs/runs/fixes/](../docs/runs/fixes/README.md):

*   Record: every plan conforms from 1 unlogged step. The check uses 3, for a stop and a resume around a send.
*   FixFlow: every plan conforms from 9 unlogged steps. A plan with a guard delay needs 9 between its apply intent and its `applied` outcome. They are 5 steps of `apply` on the target, the ok response, the `confirm` request and 2 steps of `confirm`. The check uses 12.
*   SignedPlans: the trace holds every step of the model, so it conforms from 0 unlogged steps. The check uses 0, the strictest bound: a trace that lacks a step that a later line needs does not conform. The measurement ran on the fixture of [crates/record-trace](../crates/record-trace/README.md), with the state of "The signed-plans trace" below on each line. With 1, a check takes about 25 seconds in place of 0.1, and a missing step can pass. With 2, more than 100,000 states of the spec match the first lines, and everystate stops without a verdict.

With a large bound, the search can run a whole flow of the gateway as unlogged steps. It then accepts a record whose lines are out of order. So each FixFlow observation also gives `lines`, the count of the plan's record lines so far. Each gateway action of FixFlow that writes a line raises `lines`, so no unlogged step can stand in for a line. The model checker leaves `lines` out of the state it compares (`VIEW View` in the configs), because no action depends on it.

### The trace format

Each trace line is one JSON object: `{"action": <name>, "params": ["p1", ...], "state": {...}}`. The first line has only `state`: the initial state. In `state`, a JSON object is a TLA+ function or record. An array is a sequence, and a string is a string or a model value. A null `state` of a record line becomes the string `"none"`.

| Record line: kind, action, state | Record.tla action | FixFlow.tla action, its arguments after the plan, `gw` after it |
| --- | --- | --- |
| `check`, `fix_plan`, `finding` | `PlanLine` | `GwPlan`, `pending`, and `guard` true when the plan's `guard_delay` is not null |
| `refusal`, `fix_plan` (a stop during the check) | `PlanDropped` | `GwDrop`, `dropped` |
| `refusal`, `fix_approve` or `fix_decline`, reason `plan_expired` | `Refuse` | `GwExpire`, `expired` |
| `decline`, `fix_decline` | `WriteDecline` | `GwDrop`, `dropped` |
| any other `refusal` of `fix_approve`, `fix_decline` or `fix_reverse` | `Refuse` | `GwRefuse`, unchanged |
| `approval`, `fix_approve` | `WriteApproval` | `GwApprove`, `approved` |
| `intent`, `apply` | `WriteIntent` | `GwSendApply`, not given |
| `outcome`, `apply`, `applied` | `OutcomeApply` | `GwApplied`, `applied` |
| `outcome`, `apply`, `unknown` | `OutcomeApply` | `GwApplyUnknown`, `unknown` |
| `outcome`, `apply`, `failed`, with `outputs.apply.ok` true (a failed health check) | `OutcomeApply` | `GwHealthFailed`, `rev_wait` |
| `outcome`, `apply`, `failed`, otherwise | `OutcomeApply` | `GwApplyFailed`, `failed` |
| `intent`, `reverse` | `IntentReverse` | `GwSendReverse`, `reversing` |
| `outcome`, `reverse`, `reversed`, `failed` or `unknown` | `OutcomeReverse` | `GwReverseDone` with `reversed`, `reverse_failed` or `unknown`, the same value |
| `outcome` with `inputs.op` `recover` | `Recover` | none: the FixFlow trace ends before it |
| `outcome` with `inputs.request.op` `fix_settle` | `OutcomeSettle` | none: the FixFlow trace ends before it |

The state of a Record observation is `log`, the plan's lines so far: `{"log": {"p1": [{"kind": ..., "action": ..., "state": ...}, ...]}}`. The state of a FixFlow observation is `gw`, where the table gives it, and `lines`: `{"gw": {"p1": "applied"}, "lines": 4}`. Any other kind or action of a plan line stops the converter with exit 1. An example is a `check` line with a `corr` and no finding.

### The signed-plans trace

The `signed-plans` range case sends its plans to the helper directly, so the gateway writes no record line for them. With `--out <folder>`, the case writes `<folder>/signed-plans.jsonl` instead. It holds one JSON object for each helper call, in the order sent ([crates/range-test/README.md](../crates/range-test/README.md), "The call lines").

`seawall-record-trace --signed-plans` converts the file into one trace, `signed-plans.signedplans.jsonl`. `scripts/check-integration.sh` then runs:

```sh
everystate conform -config specs/SignedPlans.conform.cfg -hidden 0 -trace signed-plans.signedplans.jsonl specs/SignedPlans.tla
```

[SignedPlans.conform.cfg](SignedPlans.conform.cfg) has seven blocks, the enrolled key `k1`, the rogue key `k3`, one helper process with the signed recipe, and a clock up to 6. Every guard is `TRUE`, and the config checks `OnlyValidPlansApply`.

The converter gives each plan id a block number, 1 to 7, in the order of its first `apply` or `cancel`. The range's approver key becomes `k1`, and the key that no approvers file enrolls becomes `k3`. The role of a call gives its message: the block, the signer, and whether the block was altered. When the helper must refuse the call, the role also gives the reason.

The file must hold each call of the case exactly once. These are the `cancel`, the `reverse` of `signed`, and an `apply` for every role of the table but `cancel`. When a call is missing or comes a second time, the converter stops with exit 1 and writes no trace. `everystate conform` does not see every missing call: a trace without the `replayed` plan still conforms.

The trace leaves out the `reverse`, so the converter also checks its place. It must come after the `apply` of `signed` and before `replayed`.

The calls must name seven different plans. The `reverse` and `replayed` must name the plan of `signed`, and `cancelled` must name the plan of `cancel`. `everystate conform` does not see every wrong plan. In the model, the refusal of `replayed` or `cancelled` fits any plan whose nonce is used.

The converter judges each call in the file first, then compares the plans, and reports a missing call last. A call whose fields fit no outcome gives an error of its own. A plan that applied although the helper must refuse it does fit an outcome. When calls are missing after it, the error names the first missing call and the last call of the file. After a failed `apply` of `signed`, the case still sends the `reverse`, so the last line is then the `reverse`.

| Role | Message |
| --- | --- |
| `signature_missing` | Signer `none` |
| `plan_mismatch` | Signer `k1`, altered |
| `plan_expired` | Signer `k1` |
| `key_unknown` | Signer `k3` |
| `host_key_mismatch` | Signer `k1`, altered. The signature covers the host key fingerprint, and SignedPlans.tla has no guard of its own for the host key |
| `signed`, `replayed`, `cancel` and `cancelled` | Signer `k1` |

The observed fields give the outcome:

*   Refused: exit 64, no standard output, a standard error of `seawall-helper: refused: <reason>`, and an unchanged object. For `replayed` and `cancelled`, the reason must be `plan_replayed`. For the first five roles of the table, it must be the name of the role. A refusal of `signed` or `cancel` stops the converter with exit 1. The trace has a `Start` that leaves the helper process idle. For `replayed` and `cancelled`, it has a `Start`, a `TakeLock` and a `Claim` that changes nothing. The helper refuses a used nonce under the lock.
*   Applied: exit 0, no output on either stream, and a changed object. The trace has a `Start`, a `TakeLock` and a `Claim` that adds the apply to `applied`. The `ok` of the new entry is what the model computes for the message. So the apply of an invalid message adds an entry that `Claim` never adds with every guard on. The trace then does not conform.
*   Cancelled, for the role `cancel` only: exit 0, no output on either stream, and an unchanged object. The trace has one `Cancel`, which adds the block to `used` and `nonces`.
*   Any other combination, or a null `changed`, stops the converter with exit 1.

everystate cannot name `Start` or `Cancel` in a trace, because the spec applies them under an `\E`. The set of that `\E` depends on the state. So their lines name `Next`. The `pc` and `msg` of a `Start` and the new nonce of a `Cancel` say which step it is.

Each `Start` and `Claim` line gives `pc` and `msg`. Every line gives `applied`, `used`, `nonces` and `clock`. So no unlogged step can stand in for an observed call.

The case signs its blocks itself, outside the gateway. The trace starts with a `Sign` and an `Approve` at clock 0 for each block that the enrolled key signed. They stand for the case's own signing, and only put the message into `seen`. `Approve` needs a clock up to the block's `not-after`, so every `Sign` and `Approve` comes before any `Tick` and any helper call.

`NotAfter(b)` is `2b - 1`. Before the call of the `plan_expired` block, the trace ticks the clock to one past that block's `not-after`. In the range case, that block is block 3, and the clock reaches 6. Every other block is valid at its call.

[scripts/tests/test_signed_plans_conform.sh](../scripts/tests/test_signed_plans_conform.sh) converts the fixture `crates/record-trace/tests/fixtures/signed-plans.jsonl`, which must conform. Four altered copies must not conform: in each, the replayed, the unsigned, the expired or the cancelled plan applied.

## Known gaps

*   Revocation: a compromised executor can still send a block that the approver signed before the revocation. The block works on a target until its `not-after`, unless a person removes the key's line on the target (check_library.md, "Approver-signed plans", "Revocation"). `RevokedKeyStops` covers the gateway's path only. In the model, a key that the gateway does not know and an approvers file that it cannot read are the same as a revoked key. The tests of `crates/gateway` cover each case.
*   The signed-plans trace leaves out the reverse call, which SignedPlans.tla does not model. The converter checks the plan and the place of the reverse, and that it exits 0 with no output and restores the object. Then it skips the call and prints a line for it. The trace also leaves out the real clock. The converter numbers the blocks and ticks a small clock, so that only the expired block is expired at its call.
*   The conform config of FixFlow has no restart of the gateway and no `fix_settle`. So a FixFlow trace ends before the first line of a recovery or of a `fix_settle`. The converter prints a line for it. `FixFlow.Recovery.cfg` and `FixFlow.Settle.cfg` check these steps in the model only. Record.tla models the restart, `fix_settle` and their lines.
*   FixFlow settles one plan in each `fix_settle`. The code claims every `unknown` plan of the target at once. It reads `pending` once, after the `nonce` of each plan. So each plan gets the order of reads that the model has. The tests of `crates/gateway` cover several plans.
*   No model has the wait between two attempts of `fix_settle`, its counted refusals or the comparison of the host key. The tests of `crates/gateway` cover them.
*   FixFlow does not model the lock of the table files, `/etc/seawall-target/.lock`, and SignedPlans does not either. Only an `apply`, `confirm` or `reverse` of the firewall step takes it, always after the write lock, which it keeps. So no other write mode runs during that wait. When an `apply` does not get the lock, it exits 1 with its nonce used and nothing changed. FixFlow has that end as a precondition that fails. `load-tables` takes only this lock and changes no saved state, timer or nonce. The tests of `crates/helper` cover the wait.
*   SignedPlans does not model the clock read after the wait for the lock of the table files. `OnlyValidPlansApply` speaks of the read before the claim. The later read can only refuse more blocks. An `apply` whose block expired during that wait ends with `plan_expired`, its nonce used and nothing changed. No other process takes part in that check, so a unit test of `crates/helper` covers it.
*   FixFlow has no action for a `confirm` or a `reverse` that ends at its limit in the gateway while the executor goes on. For an `apply`, the settlement covers this, because it can start while the `apply` waits or runs. `FixFlow.Recovery.cfg` covers the same overlap after a restart of the gateway, for one plan: the old request goes on, the plan is `unknown`, and a reverse can run beside the request.
*   FixFlow reads `pending` as a saved state or a timer. A run of the helper that is cut off can also leave a name with no saved state. That name only keeps the plan open until `reverse` clears it. FixFlow models neither a missing folder nor a read-only one. So it leaves out an `apply` that exits 1 under the lock with its nonce unused.
*   FixFlow does not model the clocks. A plan expires in one step, for the gateway and the target at once. A target clock that is more than 5 minutes behind the gateway's is a limit of the design.
*   Record.tla models the stop flag, not the `control` lines of `stop` and `resume`, which have no `corr`.
*   FixFlow keeps the fact of a step over a reboot. For the firewall step, this holds only once `confirm` has written its table file. A reboot before that removes the table (seawall.md, "The helper"). The model leaves that out.
*   SignedPlans compares the recipe at `apply` only, as the helper does. It does not model `confirm` and `reverse`, which use the recipe of the helper that is installed then ([docs/threat-model.md](../docs/threat-model.md), "Limits").
*   SignedPlans leaves out the upper bound of the expiry check, 7 days and 5 minutes. Its clock is too small for it.
*   FixFlow takes a step, its take-effect check and the restore of a failed step as one action. So the model never crashes between them. The saved state is in place before the step either way.
*   FixFlow takes a `reverse` as one action too. So the model never crashes between the restore, the stop of the timer and the removal of the saved state. The tests of `crates/helper` end a `reverse` in the restore and right after it.
*   FixFlow does not model a power loss that removes the nonce file of a claim that did not reach the disk. The block can then run again, although the plan ended `failed`. [docs/threat-model.md](../docs/threat-model.md), "Limits", names this case.
*   A trace of a record does not tell a lost answer of `apply` from an `apply` that the executor refused. `FixFlow.cfg` and `FixFlow.Recovery.cfg` check the settlement of both.

## Model findings

The model checker found no place where the code on main and the design disagree. It found two gaps, and both are fixed:

*   Uninstall while a write mode runs. The uninstall commands stopped the guard timers and then removed the saved states, with no lock. An `apply` that ran in between armed its timer after the stop. The timer then fired on a removed saved state. Fixed: the commands first close the sockets, so no new call starts, and wait until the running fixes end. Then they list `pending` and the guard timers, so that a person can reverse each plan that must not stay. After that, they stop the timers and wait for a `reverse` that a timer started. They remove the saved states last. `scripts/tests/test_helper_units.sh` checks this order. FixFlow starts the uninstall only while no helper process runs, which stands for the closed sockets and the first wait. It leaves out the two lists with a person's reverses, and a `reverse` that still runs when the timers stop. It also leaves out a write mode that a person starts as root on the target, because that run uses no socket.
*   A replayed apply against the gateway's own apply. A compromised executor that sends the signed block twice can let its copy take the lock first. The gateway's `apply` then waited 60 seconds, exited 1 and was recorded `failed`, while the step of the copy was applied. Fixed: `apply` now exits 3 when another run holds the plan id. After the lock wait, it claims the nonce of its block. It exits 3 when a copy claimed the nonce first, and 1 otherwise, so a later copy gets `plan_replayed`. The executor answers `plan_in_use`, and the gateway records the apply outcome `unknown` with that reason. `AppliedConfirmedOrReversed` holds with replays allowed, and `FixFlow.MarkInUse.cfg` shows that it catches the old behavior.
