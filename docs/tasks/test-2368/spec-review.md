# Spec review: TEST-2368

## Round 1

[✅ LGTM]

[P2] Decisions, "The test": the previous file must have both lines or none. `HelperSums::parse` refuses a `SHA256SUMS.previous` text with only an x86_64 line (`SumsReason::MissingLine`, crates/protocol/src/sums.rs), so a file with only an x86_64 line makes the test's `unwrap` panic. Fix: say that the test's previous text has two fixed lines, `<hex>  seawall-helper-x86_64` and `<hex>  seawall-helper-aarch64`, in that order and different from both current lines, as `test_sums()` in crates/gateway/src/main.rs does. The test SSH server answers with the x86_64 one.

[P2] Decisions, "The test": the planned assertions check the reason and that the detail names the installed checksum. They do not check the part of the detail that says the installed helper is the previous release's helper, which the "Item 1" decision adds. Fix: assert that text too, and assert that an `Unknown` checksum (the existing test `ssh_reconnect_fails_on_another_helper_checksum`) does not carry it, so the two fail details stay distinct.

### Triage

1.  [P2] The previous file of the test must have both lines. PROPOSE FIX. Verified: `HelperSums::parse` refuses a file without a line for each arch with `SumsReason::MissingLine` (crates/protocol/src/sums.rs, lines 181 and 205), and `test_sums()` in crates/gateway/src/main.rs (line 1842) gives both previous lines. Trivial and clearly right: the decision "The test" now says the previous text has the two lines `<hex>  seawall-helper-x86_64` and `<hex>  seawall-helper-aarch64`, in that order, both different from the current lines, and the test SSH server answers with the x86_64 one. Applied to the checklist.
2.  [P2] The assertions do not check the text that names the previous release's helper. PROPOSE FIX. Verified: the decision "Item 1" adds that text to the detail for `SumMatch::Previous`, and the existing test `ssh_reconnect_fails_on_another_helper_checksum` (crates/gateway/src/health.rs, line 210) covers `SumMatch::Unknown`. Trivial and clearly right: the decision "The test" now asserts that the previous-helper detail carries that text, and the existing `Unknown` test asserts that its detail does not. Applied to the checklist.

Final verdict: LGTM
