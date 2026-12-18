# Diff review: TEST-2347

## Round 1

Reviewed head: e61e66cb0937fffa81d94440cde9495e32358ebe

[✅ LGTM]

Reviewed head: e61e66cb0937fffa81d94440cde9495e32358ebe. `scripts/check.sh` passes at this head (`check.sh: PASS e61e66c...`).

Known risk checked: the interrupted reverse after a failed health check is resolved as a reverse. `Scanner::line` sets `apply_ok` from `outputs.apply.ok == true` on an `outcome` apply, and `Scanner::finish` maps an `outcome` apply `failed` with `apply_ok` to `Open::Unsettled("reverse")` (crates/gateway/src/recover.rs:141-146). The unit test covers it (plan `p9` in `the_scan_finds_the_unsettled_plans`), and so does the settled stop-before-apply case (`p10`). The stop paths in `fix_flow::approve` write `outputs.apply` only after an `ok` apply, so the scan and the flow agree.

Other checks that found no defect: the stop flag is checked under the plan-table lock in `start_approve` and `Reservation::insert`, and `approve` reads it before the apply, before each health check and before `confirm`. `Gateway::control` holds its own mutex from the line write through the flag change. A failed write returns `record_failed` before the flag changes. `start_reverse` returns the plan from before the move, so `reverse` passes `timer_armed` for an `unknown` plan. Recovery runs before `bind`, and a read or write failure exits through `fail` with the documented journal text. The packaged unit is `Type=simple`, so a slow recovery read gets no start timeout. The `control` kind is added to the crate, to `verify_chain.py` and to its shell test. The docs (agents.md, evidence-schema.md, the README and the design) match the code. The writing audit lists all three changed user-facing documents, with each of the three skills.

[P3] docs/designs/seawall.md, the `fix_approve` bullet (around line 279): "The first three are checked under the lock, the next three with no lock held" now follows a list that starts with `stopped`, so "the first three" no longer names `unknown_plan`, `plan_expired` and `plan_not_pending`. Fix: name them, for example "`stopped` is checked first, then `unknown_plan`, `plan_expired` and `plan_not_pending` under the lock, ...".

[P3] crates/gateway/src/recover.rs:214-217 (`resolve`): an open plan with no `target` gets the reason `no_target`. The reason lists in docs/agents.md ("Recovery at start") and docs/evidence-schema.md ("Recovered outcome lines") do not name it. Every fix line that the gateway writes has a target, so this happens only on a hand-edited record. Fix: add `no_target` to the list in agents.md, or leave a code comment that says the case cannot come from the gateway.

### Triage

*   [1] [P3] PROPOSE FIX (deferred to followups.md). Confirmed: in docs/designs/seawall.md, the `fix_approve` bullet lists `stopped` first, so "the first three are checked under the lock" no longer names `unknown_plan`, `plan_expired` and `plan_not_pending`. The round passed, and a change after the reviewed head needs a new round, so the fix goes to followups.md.
*   [2] [P3] PROPOSE FIX (deferred to followups.md). Confirmed: `resolve` in crates/gateway/src/recover.rs returns the reason `no_target` for an open plan with no target, and neither docs/agents.md nor docs/evidence-schema.md names it. Only a hand-edited record can cause it. The fix goes to followups.md for the same reason.

Final verdict: LGTM
