# Diff review: TEST-2368

## Round 1

Reviewed head: 55ee7da6dd9c06f92ee0075b9ce5aa5d298636c2

[✅ LGTM]

No P0 or P1 is open. Checked:

*   crates/gateway/src/health.rs (lines 79 to 120): `ssh_reconnect` now passes only on `SumMatch::Current(_)`. `Previous` and `Unknown` fail with `helper_checksum_mismatch`, the only checksum reason that seawall.md "Closed lists" names, and the previous case adds `PREVIOUS_HELPER` to the detail. The public signature is unchanged, so `fix_approve` keeps calling the same function after an apply. `reconnect_with` is private and takes `&HelperSums`, which matches `expected_helper_checksums() -> &'static HelperSums` (crates/gateway/src/scope.rs, line 180).
*   Tests: `ssh_reconnect_fails_on_the_previous_helper_after_an_apply` builds sums with two previous lines (both arches, as `HelperSums::parse` requires), asserts that the checksum matches `Previous`, and asserts the reason, the installed checksum, the current lines and the previous-helper text in the detail. `ssh_reconnect_passes_on_the_current_helper_with_a_previous_one` proves that the previous line causes the fail. The existing `Unknown` test asserts that the previous-helper text is absent. `cargo test -p gateway --locked --bin seawall-gatewayd health::` passes (12 tests) at the reviewed head.
*   docs/designs/check_library.md, line 252: `-> &'static HelperSums` now matches scope.rs and "CL0 Rust helper", "Interfaces". Line 702: the `binary.rs` sentence now matches crates/helper/tests/binary.rs (lines 5 to 7 and 25 to 35) and crates/helper/README.md.
*   docs/agents.md, line 260: the `ssh_reconnect` row now says that the checksum must be the one of the shipped helper. This agrees with seawall.md "Closed lists", crates/executor/README.md and docs/threat-model.md. No other Markdown file says that `ssh_reconnect` accepts the previous helper. The checklist's "## Writing audit" has an entry for docs/agents.md for each of better-writing, no-ai-slop and humanizer. The audit's split changes no fact.
*   The change adds or updates no dependency (rule 20 does not apply). It has no [⚠️ UNVERIFIED] or [⏳ ACK] tag, and nothing in it names an AI tool.

### Triage

The reviewer raised no finding. Nothing to resolve and nothing to add to followups.md.

Final verdict: LGTM
