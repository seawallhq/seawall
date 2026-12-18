# Spec review: test-2353

## Round 1

[✅ LGTM]

[P2] Decisions, "Where each part goes" (`commands/fix.rs` and `commands/control.rs`): `MAX_RESPONSE` and `REQUEST_HINT` of `src/fix.rs` have no home in the plan. `CONTROL_LIMITS` uses both, and the fix limits use both too (`FIX_PLAN_LIMITS` uses `REQUEST_HINT`). Fix: name where they go, for example keep them in `commands/fix.rs` as `pub(crate)` and have `control.rs` use `super::fix::{MAX_RESPONSE, REQUEST_HINT}`, or put them in `gateway.rs` next to `Limits`. Do not copy them, because a copy of a limit can drift. Record the choice so that the move check can accept the one visibility edit.

[P3] Decisions, "Unit tests move with the code they test": the `FP` test constant is also used by the `status_*` tests (`status.rs`) and by `stop_and_resume` (`control.rs`), not only by the scope and check tests. `stop_and_resume` also needs `FP` from the test module of `src/fix.rs`. Fix: list `FP` as copied into the test modules of `scope.rs`, `check.rs`, `status.rs`, `commands/fix.rs` and `control.rs`.

[P3] Decisions, "Size": the estimate of about 330 lines for `main.rs` looks low. At the baseline, the header and defaults (lines 1 to 41), the clap types (about 75 to 224), `main` (307 to 346) and the parser tests (1176 to 1337) come to about 390 lines. That is still under about 400, but it is close. Fix: none needed before the build. Record the real count after the move, as planned, and give a reason if it goes over 400.

### Triage

*   [1] [P2] PROPOSE FIX: confirmed. `MAX_RESPONSE` (`src/fix.rs` line 24) and `REQUEST_HINT` (line 27) are used by the fix limits and by `CONTROL_LIMITS` (lines 39 to 63), and the plan gave them no home. The fix is trivial and clearly right, so it is in the checklist: both stay in `commands/fix.rs` as `pub(crate)`, and `control.rs` uses `super::fix::{MAX_RESPONSE, REQUEST_HINT}`. No copy. The move check accepts that one visibility edit.
*   [2] [P3] PROPOSE FIX: confirmed. `FP` is defined in the test modules of `main.rs` (line 1179) and `src/fix.rs` (line 466), and the `status_*` tests and `stop_and_resume` use it too. The checklist now lists `FP` as copied into the test modules of `scope.rs`, `check.rs`, `status.rs`, `commands/fix.rs` and `control.rs`.
*   [3] [P3] PROPOSE FIX: the estimate for `main.rs` in the "Size" decision is now about 390 lines. The real count is recorded after the move, with a reason if it goes over about 400.

No finding goes to `followups.md`: all three fixes are trivial and are in the checklist.

Final verdict: LGTM
