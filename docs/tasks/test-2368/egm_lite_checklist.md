# Checklist: M3 close: documentation drift

Macro task: 01a28d8d-eed9-77cf-8e42-1b611f33d5d1
Task id: test-2368
Branch: task/test-2368
Review baseline: 1678adaced2126eb8710541ec8b8776680d27b14
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "The Rust helper" ("The gate"), "Testing" ("In `scripts/check.sh`, with no range": the `binary.rs` sentence), "CL0 Rust helper" ("Interfaces": `crates/protocol/src/sums.rs` and "The gate"), and [seawall.md](../../designs/seawall.md) "Closed lists" (the Health types, `ssh_reconnect`), "Processes on the tool's machine" (the fix flow's health checks after an apply), "5. `crates/gateway/`" (`health.rs`)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the change is heavy for "The integration check", as `crates/` is not a light path), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit of `docs/agents.md`, and design documents keep their template headings)

## Goal

Fix the three contradictions that the M3 (CL0) milestone close found on `main` at 1678ada. The health check `ssh_reconnect` that runs after an apply accepts only the helper that ships with the tool, as both designs say. Two sentences of `docs/designs/check_library.md` are corrected to match the code.

## Dependency

None. Every file the task changes is on `main` at the review baseline, and the branch starts there with a clean tree.

## Decisions

*   **Item 1, the code.** In [health.rs](../../../crates/gateway/src/health.rs) (lines 79 to 103), `ssh_reconnect` passes only on `SumMatch::Current(_)`. `SumMatch::Previous(_)` and `SumMatch::Unknown` both fail with `helper_checksum_mismatch`, the only checksum reason that seawall.md "Closed lists" names. The fail detail stays `expected helper checksum <both current lines>, installed <hex>`, and for a previous helper it adds that the installed checksum is the previous release's helper.
*   **The seam for the test.** `helper/SHA256SUMS.previous` is empty until the first release (HS2), so the embedded sums cannot give a previous line. `ssh_reconnect` keeps its signature and calls a private `async fn reconnect_with(target, key, limit, sums: &HelperSums)` with `scope::expected_helper_checksums()`. Only the unit tests call `reconnect_with` with other sums. No public API changes: `health` is a private module of the gateway binary (`mod health;` in `main.rs`), and `fix_approve` in [main.rs](../../../crates/gateway/src/main.rs) (about line 1531) keeps its call unchanged.
*   **The test.** A unit test in `health.rs` builds `HelperSums::parse` with the embedded current file and a previous text of two fixed lines, `<hex>  seawall-helper-x86_64` and `<hex>  seawall-helper-aarch64`, in that order and different from both current lines, as `test_sums()` in [main.rs](../../../crates/gateway/src/main.rs) does (`parse` refuses a file with a missing line). The test SSH server answers `inspect helper_checksum` with the previous x86_64 checksum. `reconnect_with` fails with `helper_checksum_mismatch`, and the detail names the installed checksum and says it is the previous release's helper. The existing test `ssh_reconnect_fails_on_another_helper_checksum` (`SumMatch::Unknown`) asserts that its detail does not carry that text, so the two fail details stay distinct. A second test with the same sums and the current checksum passes, so the test proves the previous line is the cause. Because `fix_approve` runs exactly this function after an apply, the test covers the health check after an apply. The gateway test `failed_health_check_reverses` already covers the reverse after a failed `ssh_reconnect`.
*   **The doc comment** of `ssh_reconnect` says it passes only on a current line of `helper/SHA256SUMS`, and that a previous helper fails, because the executor refuses it and a fix flow needs a target the executor accepts.
*   **Item 2.** check_library.md "The Rust helper", "The gate": `expected_helper_checksums() -> HelperSums` becomes `expected_helper_checksums() -> &'static HelperSums`, as in [scope.rs](../../../crates/gateway/src/scope.rs) (line 180) and "CL0 Rust helper", "Interfaces".
*   **Item 3.** check_library.md "Testing": "As root, it skips the accepted write cases." becomes a sentence that says it refuses to run as root unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then skips the accepted write cases, as [crates/helper/README.md](../../../crates/helper/README.md) (line 40) and [binary.rs](../../../crates/helper/tests/binary.rs) (lines 6 and 30) say.
*   **docs/agents.md (rule 18).** "seawall fix plan", the health check table: the `ssh_reconnect` row says the checksum "must pass the gate of `check`", and that gate accepts the previous helper for reads. The row changes to say the checksum must be the one of the helper that ships with Seawall. It is the only user-facing document that changes, so it gets the writing audit.
*   **seawall.md** already says the right thing ("It passes when the checksum is the one of the helper that ships with the tool"), so it does not change. No other document describes `ssh_reconnect` accepting the previous helper (`grep -rn ssh_reconnect` over the Markdown files).

## Change targets

- [x] [crates/gateway/src/health.rs](../../../crates/gateway/src/health.rs) (Modify, lines 79 to 103 and the tests module): `ssh_reconnect` accepts only `Current`, through the private `reconnect_with`, with the doc comment, and the two unit tests of the decisions.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify, line 252): `-> &'static HelperSums` in "The gate" (item 2).
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify, line 702): the `binary.rs` root sentence in "Testing" (item 3).
- [x] [docs/agents.md](../../agents.md) (Modify, line 260): the `ssh_reconnect` row of the health check table.
- [x] Writing audit (rule 18) of `docs/agents.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes in before the next runs, recorded under "## Writing audit".
- [x] Targeted checks: `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings`, `cargo test -p gateway --locked`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The `integration` run of the pull request: the change is heavy, so the range runs `ssh_reconnect` after real applies with the current helper and must still pass.

## Unverified blind-spot risks

*   None. Every claim above comes from the code and documents at the review baseline.

## Pre-review exclusions

*   The gate of `check`, `scope check` and `fix_plan` (`helper_too_old`) stay as they are: they already follow the designs.
*   No change to `helper/SHA256SUMS.previous`, which only the release task changes (HS2).
*   `crates/helper/README.md` and `binary.rs` already describe the root case correctly and do not change.

Spec review: required

## Writing audit

*   `docs/agents.md`, "seawall fix plan", the `ssh_reconnect` row of the health check table (the only changed text):
    *   better-writing: the row was one 26-word sentence with a "which" clause. Split into two sentences: "A new SSH connection as `seawall-read` with the pinned host key reads the helper checksum. It must be the checksum of the helper that ships with Seawall."
    *   no-ai-slop (detect mode first): no pattern found in the row. No edit.
    *   humanizer: no pattern found in the row. No edit.

## Handoff

*   Step done: code-review tail. code-review.md already ends with "Blocking issues: none". One nit went to followups.md.
*   Head: the code-review tail commit on top of 3fad785.
*   Next: merge readiness, then merge by the coordinator.
*   Read: this checklist, code-review.md, followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
