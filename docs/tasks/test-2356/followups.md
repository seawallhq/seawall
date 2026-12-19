# Follow-ups: TEST-2356

*   [pre_existing] From the code review: `crates/protocol/src/facts.rs` line 75, `pending` prints `none` for no pending plan, and `none` is also a valid plan id, so a pending plan named `none` reads as nothing pending. The same rule is in `crates/checks/src/lib.rs` and `crates/gateway/src/recover.rs`. Fix: reserve `none` in the plan id form of seawall.md "The helper", the helper, the executor and `valid_plan_id`, or give `pending` an empty marker that is not a valid plan id.
