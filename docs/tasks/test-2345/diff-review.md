# Diff review: TEST-2345

## Round 1

Reviewed head: 209ee8695d55382d98e34b8b4be7d5f1ff575e3f

[✅ LGTM]

Checked: `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` pass on macOS: 9 health tests, and 30 integration tests, the same count as before the move. In a Linux container on the `rust:1.100.1` image, the clippy run and the 10 health tests pass, `tcp_connect_times_out_on_a_full_accept_queue` included. `scripts/check_docs.py` reports 0 problems. `ssh_reconnect` goes through `read::inspect`, so the pin, the sign-in and the exit-status mapping match `scope_check`. `SSH_RECONNECT_TIMEOUT` (20 s) is below `read::CALL_TIMEOUT` (30 s). The design's Health types bullet and its section 5 bullet match the code. The writing audit has an entry for crates/gateway/README.md for each of the three skills.

[P2] docs/tasks/test-2345/egm_lite_checklist.md line 41: the `[⏳ ACK]` tag is still there, but the empirical test has run and its result is recorded in the "Result (exec)" sub-bullet. The result also differs from the assumption: macOS does not hold the connect, so that test runs on Linux only. Fix: remove the tag, or replace it with a short resolved note that points to the Result (exec) line. Then no assumption tag stays open above the legend.

[P3] docs/tasks/test-2345/egm_lite_checklist.md, "## Test plan": it says "nine cases", but on Linux the module now has 10 tests, because `tcp_connect_times_out_on_a_held_connect` was added to the Linux-only full-queue test. Fix: give the count per platform (9 on macOS, 10 on Linux).

[P3] docs/designs/seawall.md line 192 (and the checklist's `ssh_reconnect` fail bullet): the design lists `read_key_invalid` as a fail reason of `ssh_reconnect`. `read::inspect` takes a key that is already loaded and never returns `ReadKeyInvalid`: only `read::load_key` does, and `ssh_reconnect` does not call it. Fix: drop `read_key_invalid` from the list. Or say that it comes from loading the key in the caller, if the fix flow will report a failed key load as the health outcome.

### Triage

*   [1] [P2] PROPOSE FIX. Trivial and clearly right. Evidence: the "Result (exec)" sub-bullet of the `tcp_connect` timeout bullet in egm_lite_checklist.md records the empirical result. Fixed in the checklist (records folder only): the `[⏳ ACK]` tag is replaced by a resolved note that points to the Result (exec) line.
*   [2] [P3] PROPOSE FIX. Trivial and clearly right. Evidence: `tcp_connect_times_out_on_a_full_accept_queue` in crates/gateway/src/health.rs is `#[cfg(target_os = "linux")]`. Fixed in the checklist: the test plan gives nine cases on macOS and ten on Linux.
*   [3] [P3] PROPOSE FIX, as a follow-up. Evidence: crates/gateway/src/read.rs returns `ReadError::ReadKeyInvalid` only from `load_key` (line 181), and `ssh_reconnect` (crates/gateway/src/health.rs line 80) takes a loaded key and calls `read::inspect`. The checklist's `ssh_reconnect` fail bullet is fixed in this round. The design line 192 is outside the records folder, so it goes to followups.md.

Final verdict: LGTM
