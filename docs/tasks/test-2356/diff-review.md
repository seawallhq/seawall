# Diff review: TEST-2356

## Round 1

Reviewed head: a705f7af2553cb8c70cd851f9c5d948bb32cd222

[✅ LGTM]

Reviewed head a705f7af2553cb8c70cd851f9c5d948bb32cd222 against baseline 5ab8f82 (merge base with origin/main). Checked: every copied item (`valid_account_name`, `valid_port`, `valid_package_name`, `valid_distribution`, the address helpers, the five Debian version functions, `can_print` logic, `FACTS`, `STEP_TYPES`, `HEALTH_TYPES`, `ACCOUNTS`, `NEVER_LOCKED`, `LISTENING_VALUES`) is byte-for-byte the code on `main` in `crates/checks/src/lib.rs`, with `pub` added. `valid_plan_id` matches `crates/executor/src/main.rs` and seawall.md "The helper". `valid_guard_delay` matches `helper/seawall-helper` `valid_delay`. The exit code doc comments match seawall.md "Exit codes". `sums.rs` follows the CL0 "Interfaces" and the checklist's refused forms, with no panic path on odd input. `cargo fmt --check`, `cargo clippy -p protocol --all-targets -D warnings`, `cargo test -p protocol --locked` (29 tests), `cargo deny check` with the musl targets, and `scripts/check.sh` (PASS at the head) all pass. `sha2` 0.11.3 is the newest stable release (`cargo search`, 2026-12-19), and every row of `docs/dependencies.md` matches `cargo search` that day. The Known risk is settled: the `sha2` row lists `protocol`, and the writing audit has an entry for each of the three changed documents and each of the three skills. HS1 does not apply yet because `helper/SHA256SUMS` does not exist. No commit carries attribution.

[P3] `crates/protocol/src/args.rs` lines 29-31: `ArgError::Count` prints "takes 1 arguments, got 2". Fix: print "argument" when `expected == 1` (or word it as "takes {expected} argument(s)"), and update `errors_name_the_position_only` in `crates/protocol/tests/args_tests.rs` lines 244-251 to match.

[P3] `crates/README.md` line 14 (the paragraph under the table): "The design sections are in docs/designs/seawall.md" no longer holds for every row, because the new `protocol/` row names a section of check_library.md. Fix: "The design sections are in docs/designs/seawall.md, except where a row links another design."

### Triage

1.  [P3] `ArgError::Count` prints "takes 1 arguments" for one expected argument. PROPOSE FIX, deferred to `followups.md`. Evidence: `crates/protocol/src/args.rs` line 30 writes `"takes {expected} arguments, got {got}"` for every count. The round passed, and a change outside the records folder after the reviewed head needs a new round (rule 5).
2.  [P3] `crates/README.md`: "The design sections are in docs/designs/seawall.md" no longer holds for the `protocol/` row. PROPOSE FIX, deferred to `followups.md`. Evidence: the `protocol/` row names "The Rust helper" of check_library.md, and the paragraph under the table names only seawall.md. The round passed, so the fix waits for the same reason as item 1.

Final verdict: LGTM
