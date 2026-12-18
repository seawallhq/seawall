# Spec review: TEST-2344

## Round 1

[P1] Decisions, "Mode exit mapping": a mode result that is not exit 0, 1, 2 or 64 maps to `helper_failed`. That covers another exit status, no exit status, and output over 64 KiB after the mode command started. In each of these cases the step can have run. The helper's contract ("The helper", exit codes) promises "the target is as before" only for exit 1, and "no command runs" only for exit 64. A signal-killed helper (no exit status) or an exit 127 can leave a changed target. The gateway's fix flow will treat `helper_failed` like the gate reason with the same name, which means "did not get a good read", and it can then record `failed` where the design wants `unknown` ("Record", outcome states, and "Unfinished actions"). Fix: once the mode command has started, map every result other than 0, 1, 2 and 64 (another exit, no exit status, output over the limit, a lost channel) to `no_result`, or to a separate reason that the checklist defines as "the target can have changed; read `pending`". Keep `helper_failed` for the gate only. Update the unit test list (3 and no status give that reason), and add one integration case: the test server closes the mode channel with no exit status.

[P1] crates/executor/tests/executor_tests.rs, case "a connection from another user refused": the plan is "`--gateway-user` names another existing user, such as `root`, or the test's own user when it runs as root". When the test runs as root, "the test's own user" is root. The executor then admits the connection, and the case fails or proves nothing. This is the acceptance criterion's own test. Fix: name a user other than the test's uid in both cases. For example, pick `root` when the test's uid is not 0, and otherwise the first of `nobody` or `daemon` that exists. Assert that the uid differs from the test's uid before the test connects.

[P1] Change targets, documentation (rule 18): the new `inspect helper_checksum` entry for `seawall-write`, and the executor's own pin and checksum gate, make these documents wrong, and the checklist does not list them:
- docs/threat-model.md, "The permission rule": "`seawall-write` only `apply`, `confirm` and `reverse`". "The executor socket" and "The host-key pin" / "The helper checksum" bullets name only the gateway as the side that checks.
- helper/README.md, the sudoers.d line: "`seawall-write` runs only the other modes".
- docs/designs/seawall.md, "8. `packaging/`", the `seawall-executord.service` bullet: "Its arguments, `--socket` and `--write-key ...`, wait for the M2 executor". The unit gains `--scope` and `--gateway-user`.
- docs/designs/seawall.md, "Dependencies": the `nix` row names its features per crate ("in the gateway", "in the command line"), and the checklist says nothing changes there. The executor adds `socket` and `user`.
Fix: add these files and sections to "Change targets". Add docs/threat-model.md and helper/README.md to the writing audit list, because both are user-facing documents.

[P2] Decisions, "One connection per request" against "Mode call timeout" and the change to `read.rs`: `read.rs` sets `client::Config.inactivity_timeout` to `CALL_TIMEOUT` (30 s) for the whole session. The helper can wait 60 s for its lock and print nothing while it waits. On a session made with the gate's config, a contended `apply`, `confirm` or `reverse` is cut off at 30 s of silence and gives `no_result`. The planned `read.rs` interface, "the connect-and-run function takes the SSH user, the key and the call timeout", also connects and runs one command at a time, so it cannot serve the gate and the mode on one session. Fix: say that `read.rs` exposes connect (pin, user, key, session config) and run-one-command (with a timeout for each command) as separate public functions. Say that the executor's session has an inactivity timeout of at least the 90 s of the mode. Add a unit test or integration case where the test server delays the mode reply past 30 s, or a constant check if a slow test is unwanted.

[P3] Test plan: no integration case checks that the socket file is 0666 and that `/run/seawall-executor/` stays as systemd makes it. One assertion on the socket mode in executor_tests.rs would pin the decision.

### Triage

*   [1] [P1] PROPOSE FIX. Confirmed: the design ("The helper", exit codes) promises an unchanged target only for exit 1 and no command only for exit 64, and the gateway reads `helper_failed` as a failed read. The checklist now maps every mode result other than 0, 1, 2 and 64 (another exit, no exit status, output over 64 KiB, a lost channel, a timeout) to `no_result` once the mode command has started. `helper_failed` stays for the gate only. The unit list (3 and no status give `no_result`) and an integration case (the test server closes the mode channel with no exit status) are added.
*   [2] [P1] PROPOSE FIX. Confirmed: as root, "the test's own user" is the user that the executor admits. The case now names `root` when the test's uid is not 0, and otherwise the first of `nobody` or `daemon` that exists, and asserts that its uid differs from the test's uid before it connects.
*   [3] [P1] PROPOSE FIX. Confirmed: docs/threat-model.md lines 32 to 37 ("The permission rule", "The host-key pin", "The helper checksum"), helper/README.md line 8, docs/designs/seawall.md "8. `packaging/`" (line 530) and the `nix` row of "Dependencies" (line 425) all become wrong. The four are added to "Change targets", and docs/threat-model.md and helper/README.md to the writing audit list.
*   [4] [P2] PROPOSE FIX, applied as trivial and clearly right. Confirmed: crates/gateway/src/read.rs line 246 sets `inactivity_timeout: Some(CALL_TIMEOUT)` (30 s) for the session, and the helper can wait 60 s for its lock in silence. The checklist now has `read.rs` expose connect (pin, user, key, session config) and run-one-command (with its own timeout) as separate public functions, gives the executor's session an inactivity timeout of at least 90 s, and adds a unit test that checks the executor's session config against the mode timeout instead of a slow integration case.
*   [5] [P3] PROPOSE FIX, applied as trivial and clearly right: executor_tests.rs asserts that the socket file is 0666.

Final verdict: findings 5

## Round 2

[P1] Change targets, documentation (rule 18): two documents that index the crates go out of date when `crates/executor` is added, and the checklist does not list them.
- crates/README.md: the table lists four crates (checks, cli, evidence, gateway), and the "Test" section says "Run every test of the four crates". The workspace gets a fifth crate, and `gateway` gets a library target ("Kind" says only "Program `seawall-gatewayd`").
- llms.txt: line "crates/README.md: the Rust workspace and its four crates", and no line for crates/executor/README.md, the new user-facing document.
Fix: add both files to "Change targets": in crates/README.md, a row for [executor/](executor/README.md) (Program `seawall-executord`, the executor service and its socket, design sections "Processes on the tool's machine" and "6. `crates/executor/`"), the gateway row's kind as program and library, and "five crates" in the text. In llms.txt, "five crates" and one line for crates/executor/README.md. Add crates/README.md to the writing audit list.

[P2] Change targets, README.md: the item is conditional ("when its State of the project lists the services"). That section does not list services as such, so the condition lets the builder skip it, while it says "The tool does not yet fix targets. The fixes are M2 work." and lists only M0 and M1 parts. Fix: make the item unconditional: one line under the project state that M2 has started, the executor service `seawall-executord` is in the code, and the gateway does not call it yet.

[P3] Decisions, "Requests", `guard_delay`: the JSON type is not stated. The unit test list has "a guard delay ... with a leading zero", which only exists if the field is a string, since a JSON number with a leading zero is not valid JSON. Fix: say that `guard_delay` is a JSON integer or null (a float, a string or a negative number is `malformed_request`), and replace the leading-zero case with a case for a float such as 30.0 and a string "30".

[P3] docs/threat-model.md, the status paragraph: "The executor, the fix flow through the gateway and the health checks come in M2. Until M2, nothing on the tool's machine holds the write key." Once this task merges, the executor exists in the code but is not installed. Fix: when the checklist edits this file, say that the executor exists from M2-A and that nothing holds the write key until the operator installs its unit, which waits for the fix flow.

### Triage

*   [1] [P1] PROPOSE FIX. Confirmed: crates/README.md has four rows (checks, cli, evidence, gateway), the gateway's kind is "Program `seawall-gatewayd`", and its "Test" section says "the four crates". llms.txt line 26 says "its four crates" and has no line for an executor README. Both are added to "Change targets" as the finding says, and crates/README.md to the writing audit list. Recorded under "## Known risks" in the checklist, because no spec round checks the fix.
*   [2] [P2] PROPOSE FIX, applied as trivial and clearly right. Confirmed: README.md "State of the project" (lines 35 to 49) lists M0 and M1 parts and says "The fixes are M2 work", with no list of services. The item is now unconditional: one line that M2 has started, `seawall-executord` is in the code, and the gateway does not call it yet. README.md is no longer "when changed" in the writing audit list.
*   [3] [P3] PROPOSE FIX, applied as trivial and clearly right. Confirmed: a JSON number cannot have a leading zero. The checklist says `guard_delay` is a JSON integer or null, and a float, a string or a negative number is `malformed_request`. The unit case with a leading zero is replaced with 30.0 and "30".
*   [4] [P3] PROPOSE FIX, applied as trivial and clearly right. Confirmed: docs/threat-model.md line 42 says "Until M2, nothing on the tool's machine holds the write key". The threat-model item now also updates this paragraph: the executor exists from M2-A, and nothing holds the write key until the operator installs its unit, which waits for the fix flow.

No finding goes to followups.md: each fix is applied to the checklist.

Final verdict: known risks
