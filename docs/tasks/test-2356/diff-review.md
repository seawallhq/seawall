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

## Round 2 (fix-diff)

Reviewed head: b7a8b2d900c2fa50a26f2e802839a7cb3dc13426

[✅ LGTM]

Reviewed only the fixes since a705f7af2553cb8c70cd851f9c5d948bb32cd222, at head b7a8b2d900c2fa50a26f2e802839a7cb3dc13426.

Checked:
- `crates/protocol/src/debver.rs` lines 10-12: the epoch now has to be non-empty, all ASCII digits and fit a `u32`, so `+1:2.0-1` is refused. `compare_debian_versions` only runs on valid versions, so its epoch parse needs no change. `tests/debver_tests.rs` line 23 adds the refused case.
- `crates/protocol/src/args.rs` lines 29-36: `ArgError::Count` prints "argument" when `expected == 1` and "arguments" otherwise. `tests/args_tests.rs` line 250 expects "takes 1 argument, got 2".
- `crates/README.md` line 14: the paragraph now matches the `protocol/` row, which links check_library.md. The writing audit has an entry for this edit that covers all three skills, and the edit changes no fact, path or link.
- `followups.md` keeps only finding 1, which the triage made a follow-up. The two fixed P3s from round 1 are gone from it.
- `cargo test -p protocol --locked` (29 passed), `cargo clippy -p protocol --all-targets -- -D warnings` and `cargo fmt --check -p protocol` all pass at the head.
- No dependency or pin changes in these fixes.

[P3] `docs/tasks/test-2356/egm_lite_checklist.md`, "## Decisions", the bullets "**Sources.**" ("Each item is copied from the code that holds it on `main`") and "**`debver.rs`.**" ("The five functions copied unchanged"): these no longer hold. After code-review fix 2, `valid_debian_version` is stricter than the copy in `crates/checks/src/lib.rs`, which still accepts a signed epoch until task 4 moves `crates/checks` onto this crate. Fix: in the `debver.rs` bullet, say the five functions are copied except that `valid_debian_version` refuses a non-digit epoch (code-review finding 2). In "## Pre-review exclusions", say task 4 also brings this stricter epoch form to `crates/checks`, the same way that bullet already covers `valid_plan_id`.

### Triage

1.  [P3] `egm_lite_checklist.md` "## Decisions" says the `debver.rs` functions are copied unchanged, which no longer holds after code-review fix 2. PROPOSE FIX, fixed in this round inside the records folder. Evidence: `crates/protocol/src/debver.rs` lines 10-12 refuse a non-digit epoch, while `crates/checks/src/lib.rs` still accepts `+1`. The "**`debver.rs`.**" bullet now names the stricter epoch, the "**Sources.**" bullet points to it, and "## Pre-review exclusions" says task 4 brings the stricter form to `crates/checks`. No change outside the records folder.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 1bb5150e95a8f0bbbed7c8229a12f8981a3906a4

[✅ LGTM]

Clean claim checked (rebase round, reviewed head 1bb5150e95a8f0bbbed7c8229a12f8981a3906a4):
- Re-running git range-diff --creation-factor=100 5ab8f82..4b5559a a2327e8..1bb5150 in the worktree gives the same output as the range-diff file (it differs only by a trailing newline).
- All 10 task commits are paired. None is unpaired (no < or > lines). Nine pair as "=".
- Pair 4 (feat: crates/protocol ...) differs only in one hunk header (@@ llms.txt: ...). The header changed because main rewrote llms.txt line "The work is at milestone M0." That is allowed. No added or removed line changed, and no file header line changed.
- The new head equals the reviewed head and the worktree HEAD. The new base a2327e8 equals origin/main.
- The last reviewed head b7a8b2d is an ancestor of the old head 4b5559a. git diff --name-only b7a8b2d 4b5559a lists only docs/tasks/test-2356/{code-review.md,diff-review.md,egm_lite_checklist.md}, all in the records folder. So the old head holds no unreviewed code.

Sanity check against the new base: main between the old and new base touched none of Cargo.toml, Cargo.lock, deny.toml, crates/README.md or docs/dependencies.md. The task's llms.txt line "the Rust workspace and its six crates" still matches the six crate directories at the head (checks, cli, evidence, executor, gateway, protocol).

### Triage

No findings. The rebase onto `a2327e8` changed no added or removed line of the task, so nothing needs a fix or a follow-up.

Final verdict: LGTM
