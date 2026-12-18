# Spec review: TEST-2345

## Round 1

[✅ LGTM]

[P2] Pre-review exclusions, "From an allowed address": the exclusion says that the fix flow checks that the tool's address is in the step's allowed addresses before it applies. docs/designs/seawall.md does not say this anywhere. A grep for "allowed address" finds only the check-file table and the `apply firewall_restrict_port` form. The task goal names "(from an allowed address)", so this property must not be lost. Fix: the checklist already edits the Health types bullet in "Closed lists", so add one sentence there that the fix flow owns this check and that `tcp_connect` records the source address it used. Or add the point to the follow-ups for the fix_flow task.

[P2] The health types, the production limits: `SSH_RECONNECT_TIMEOUT` (30 s) and `TCP_CONNECT_TIMEOUT` (10 s) go into the design as the production limits. The guard delay of a reachability-affecting step can be as short as 30 s (design, parameter rules). For `management-port-public.toml`, both health checks together can take up to 40 s, and the plain `ssh_reconnect` alone can take the whole 30 s. The target then reverses the step on its own before the tool can confirm. Fix: in the Health types bullet, add that the fix flow must keep the sum of the health limits under the plan's guard delay, or take the limits from it. Or record this as a follow-up for fix_flow.

[P2] `ssh_reconnect`, timeout: `read::inspect` has its own 30-second `CALL_TIMEOUT` timer. With the production limit also at 30 s, which timer ends first is a race, so the same stall can be recorded as `timeout` or as `unreachable` ("no result within 30 seconds"). Fix: state that an `Unreachable` from the inner call timer is reported as `timeout` too, or set the production limit to a value that cannot tie, such as `CALL_TIMEOUT` plus a margin. Then state the chosen behavior in the design bullet.

[P2] Change target `tests/support/ssh_server.rs`: the move needs `pub` (or `pub(crate)`) on the moved items and on the fields that the tests read or build (`SshServer::port`, `host_key`, `Reply { exit, stdout, stderr }`, `Replies { by_command, default }`). Today they are private items of the test file. "Unchanged in behavior" and "No test changes" are still true, but the checklist should say that visibility changes. Also, `closed_port` stays in `gateway_tests.rs`, so after the move `gateway_tests.rs` must drop the imports it no longer uses, or `clippy -D warnings` fails. Fix: name these two points in the change target.

[P3] `ssh_reconnect` timeout test: the listener must keep the accepted stream alive (bind it to a variable that lives until the call returns). If the stream is dropped, the client sees EOF and gives `unreachable` instead of `timeout`. Fix: say so in the test line.

[P3] Test plan: "the eight health cases above" does not match the list. The list has 7 bullets, or 9 cases if each fail case of `ssh_reconnect` counts on its own. Fix: give the count that matches the list.

### Triage

*   [1] [P2] PROPOSE FIX. Trivial and clearly right. Evidence: docs/designs/seawall.md names "from an allowed address" only in the check-file table (line 212), and the `apply firewall_restrict_port` form (line 163) takes the allowed addresses. Fixed in the checklist: the change target of docs/designs/seawall.md adds one sentence to the Health types bullet, that the fix flow checks the tool's address against the step's allowed addresses before it applies, and that `tcp_connect` records the source address it used.
*   [2] [P2] PROPOSE FIX, as a follow-up. Evidence: docs/designs/seawall.md line 165 allows a guard delay from 30 seconds, and `packaging/config.toml` sets 300 (line 533). The sum of the health limits against the guard delay is a rule of the fix flow, which runs the checks and owns the guard delay, and this task has no caller. Written to followups.md for the fix_flow task. With [3], the two limits sum to 30 seconds.
*   [3] [P2] PROPOSE FIX. Trivial and clearly right. Evidence: crates/gateway/src/read.rs line 22 sets `CALL_TIMEOUT` to 30 seconds, and line 225 runs the call under it with the detail "no result within 30 seconds". Fixed in the checklist: `SSH_RECONNECT_TIMEOUT` is 20 seconds, below `read::CALL_TIMEOUT`, so the limit of `ssh_reconnect` always ends first and a stall gives `timeout`. The design bullet gives 20 seconds.
*   [4] [P2] PROPOSE FIX. Trivial and clearly right. Evidence: the items and fields that the tests use are private items of crates/gateway/tests/gateway_tests.rs today. Fixed in the checklist: the change target of `tests/support/ssh_server.rs` makes the moved items and the named fields `pub`, and the change target of `gateway_tests.rs` drops the `use` lines that only the moved code needed and keeps `closed_port`.
*   [5] [P3] PROPOSE FIX. Trivial and clearly right. Fixed in the checklist: the timeout test of `ssh_reconnect` keeps the accepted stream alive until the call returns.
*   [6] [P3] PROPOSE FIX. Trivial and clearly right. Fixed in the checklist: the test plan names the seven bullets and their nine cases.

Final verdict: LGTM
