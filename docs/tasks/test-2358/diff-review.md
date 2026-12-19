# Diff review: TEST-2358

## Round 1

Reviewed head: 9993336cb16867b39fdcc8652edab2036784f699

[✅ LGTM]

Reviewed head: 9993336cb16867b39fdcc8652edab2036784f699. Checked: `cargo fmt --all --check`, `cargo clippy -p checks -p gateway -p executor -p protocol --all-targets --locked -- -D warnings` and `cargo test -p checks -p gateway -p executor -p protocol --locked` all pass at the head. The checklist's grep for leftover `fn valid_*` and `const FACTS|STEP_TYPES|...` copies finds only `crates/protocol`. Every case of the deleted `crates/checks` unit tests is in `crates/protocol/tests/args_tests.rs`, `debver_tests.rs` or the unit tests of `facts.rs` and `steps.rs`; `.` was added for plan ids. The range plans (`range/test-m2.sh`, `checks-library/`) use listed accounts and valid address lists, so the stricter executor forms do not break the M2 range tests. The gateway's `new_plan_id` (`p` + hex) fits the stricter plan id form. The seawall.md "Requests:" sentence matches the new executor checks. The writing audit records cover the three changed README files with all three skills.

[P3] crates/gateway/README.md:34 — the `src/read.rs` bullet does not say that `FACTS`, `MAX_OUTPUT` and the argument forms now come from `crates/protocol`, and the README does not name the new `protocol` dependency. `crates/checks/README.md` already says this, so this is polish only. Fix: add one sentence to the bullet, such as "It takes `FACTS`, `MAX_OUTPUT` and the argument forms from [crates/protocol](../protocol/README.md)."

[P3] crates/gateway/src/read.rs:86-91 — the `invalid_fact` detail text changes from "takes no argument", "needs an argument" and "the argument ... is not valid" to "<fact>: <ArgError>". The reason stays `invalid_fact` and no test or document pins the old texts, so the change is harmless. Fix (optional): mention the new detail form in the checklist decision for `read.rs` so that later readers know it was intended.

### Triage

1.  [P3] `crates/gateway/README.md` does not name `crates/protocol` in the `src/read.rs` bullet. PROPOSE FIX, deferred to a follow-up. Evidence: the `src/read.rs` bullet (line 34) and the rest of the README have no word of `protocol`, while `crates/gateway/src/read.rs` now takes `Fact::check_arguments` from `crates/protocol`. The round passed, and a README edit after the reviewed head needs a new round (rule 5). Written to followups.md.
2.  [P3] The `invalid_fact` detail text of `read::command` changes to "<fact>: <ArgError>". PROPOSE FIX, deferred to a follow-up. Evidence: `crates/gateway/src/read.rs` lines 88 to 90 map the error of `check_arguments` to `format!("{fact}: {e}")`, and commit f5ec210 deletes the texts "takes no argument", "needs an argument" and "is not valid". The reason stays `invalid_fact`. Written to followups.md.

Final verdict: findings 2 (2 P3, both in followups.md)
