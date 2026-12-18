# Checklist: M1-C gateway check flow

Macro task: 01a28990-2ff0-73da-8749-df07603a2b5f
Task id: test-2339
Branch: task/test-2339
Review baseline: cc5cf231b1984440f24c47e57599e648ff27bc04
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (the gateway service, Messages and `scope_check` bullets), "Record" (line format, kinds and states), "Check files", "Closed lists" (the Facts bullet), "Threat model" (the gateway row) and "Detailed Implementation Plan", "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency)

## Goal

Add `crates/gateway/src/check_flow.rs`: the gateway operation `check`. It runs the check files against one target or every target of the scope file, through `read.rs` over SSH as `seawall-read`, and writes one `check` record line for each check file and target.

## Dependency

M1-B (TEST-2338, the check library and `os_release`) merged to `main` as cc5cf23, the review baseline, where the branch starts. M1-A (TEST-2337, `crates/checks`) merged before it. No other dependency.

## The operation `check`

*   Request: `{"op":"check"}` checks every target of the scope file, one after the other in file order. `{"op":"check","target":"<name>"}` checks one. A `target` that is not a string, `null` included, is `malformed_request`, as for `scope_check`. Operators and approvers can run it, as today.
*   Check files: the gateway builds in the four files of `checks-library/` with `include_str!` and parses them with `checks::parse`. They are "the tool's own check files" of the design's Decisions table, like the helper whose checksum is built in, so the gateway takes no new argument and `packaging/` does not change. A unit test asserts that the built-in list names exactly the `*.toml` files of `checks-library/`, that each parses and that its `id` equals its file name. The files run in file-name order.
*   Refusals before any connection, each one `refusal` line and `{"ok":false,"error":<reason>,"fingerprint":<fp>}`: `scope_file_invalid` and `not_in_scope`, as for `scope_check`. The record lines have component `gateway` and action `check`.
*   A scope file with no target writes one `check` line with state `clean` and `outputs` `{"targets":0}`, and gives `"results":[]`, as `scope_check` does.
*   The gate, per target: the gateway reads `helper_checksum` with the pinned host key, as `scope_check` does, and writes no line when both match. The per-target logic of `scope_check` moves into one function that both operations call, so the two never differ:
    *   A host key that differs gives one `refusal` line with `host_key_mismatch` and both fingerprints. A helper checksum that differs gives one `refusal` line with `helper_checksum_mismatch`, the expected and the installed checksum. The target gets no further read and no check line.
    *   A gate read that fails (`read_key_invalid`, `unreachable`, `cannot_read`, `helper_refused`, `helper_failed`) gives one `check` line with state `check_failed`, `outputs` `{"reason":<reason>,"detail":<text>}` and no `check` key. No check file runs on that target.
*   The checks, per target that passed the gate:
    *   When a loaded file has `detect.fact = "package_version"`, the gateway reads `os_release` once for the target and passes the read to `CheckFile::state`. Otherwise it does not read it and passes `None`.
    *   For each file, one read per argument in file order, or one read with no argument for a fact that takes none. Each read gives the state of `CheckFile::state`. A failed read passes `Err(ReadFailed)`, so its reason is `read_failed`.
    *   After a read of the target ends as `unreachable`, the gateway connects to it no more in this request. Each remaining read of that target is `check_failed` with `read_failed`, `read_reason` `unreachable` and the detail "not tried after an unreachable read". This bounds an unreachable target to one timeout.
    *   A read after the gate that ends as `host_key_mismatch` (the host key changed after the gate passed) cuts the target off the same way: no further connection to it in this request, and each remaining read of that target is `check_failed` with `read_failed`, `read_reason` `host_key_mismatch` and the detail "not tried after a host key mismatch". The read that failed carries both fingerprints in its `detail`.
    *   One `check` line per check file and target. Its state: `finding` when any read gives `finding`, else `check_failed` when any read gives `check_failed`, else `clean`. Its `outputs`: `{"check":<id>,"class":<class>,"fact":<fact>,"reason":<reason of the first check_failed read, or null>,"results":[...]}`, and for a `package_version` file also `"os_release"`: the value read, or `null` when the read failed. When the `os_release` read failed, the outputs also hold `"os_release_reason"` (the reason of `read.rs`, such as `cannot_read`) and `"os_release_detail"` (the first stderr line or the error text), so the record says why the distribution is unknown. The design's `check` bullet and "The check operation" of `docs/agents.md` state these two keys. Each result is `{"argument":<argument or null>,"value":<value or null>,"state":<state>,"reason":<reason or null>}`. A failed read adds `"read_reason"` (the reason of `read.rs`, such as `cannot_read`) and `"detail"` (the first stderr line or the error text). The `check_failed` reason of `UnknownDistribution` is `unknown_distribution`, and its text goes in `detail`.
*   Response: `{"ok":true,"lines":[{"target":<name>,"check":<id or null>,"state":<state>,"reason":<reason or null>,"results":[...],"fingerprint":<fp>}...],"fingerprint":<fp of the last line>}`, one entry per line written, in write order. The state of a gate refusal is `refused` with `check` null and `results` `[]`. The state of a failed gate is `check_failed` with `check` null and `results` `[]`. A check line gives its state, reason and `results` as written.
*   A failed record write gives `record_failed`, and the gateway runs no further read or check.
*   Worst-case time: with the four built-in files, a target that passed the gate takes at most 12 calls: the gate, `os_release`, `ssh_password_login`, seven `account_state` reads, `listening 8080` and `package_version`. At 30 seconds a call, one target takes at most 360 seconds, and a request for n targets at most n × 360 seconds. The design's `check` bullet and "The check operation" of `docs/agents.md` state this bound, so that the later `seawall check` command can choose its read timeout from it.
*   One key and one runtime serve the whole request, as in `scope_check`. The SSH calls run with no record lock held.

## Change targets

- [x] [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml) (modify): `checks = { path = "../checks" }`, the order of "Dependencies" in the design (`gateway` uses `evidence` and `checks`). [Cargo.lock](../../../Cargo.lock) gets the path dependency. No new external crate.
- [x] crates/gateway/src/check_flow.rs (create): the built-in check files and their unit test, the per-target run of the checks above (reads, `os_release`, the unreachable cut-off, the per-file state and the `outputs` of a line), and unit tests of the state of a line from its reads (finding over `check_failed` over `clean`, the first `check_failed` reason) with no SSH. The per-target run takes the read as a function argument: a synchronous closure that wraps `runtime.block_on(read::inspect(...))` in production, as `main.rs` does for `scope_check`, so the fake read of the unit tests needs no runtime, and unit tests with a fake read cover the cut-off: an `unreachable` read of `os_release`, and a `host_key_mismatch` read of `account_state` after the gate, each give no call after the failure, and the remaining results carry the cut-off `read_reason` and detail.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): `mod check_flow`, `Verdict::Check` in `decide` with the `target` rule, `check` in `answer`, the scope loading and the refusals shared with `scope_check`, the gate of one target in one function that `check_targets` and the check flow call, and the module comment that names the operations built. The unit test of `decide` that expects `not_available` for `check` uses `retest`, and new cases cover `check` with no `target`, a string, a number and `null`.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify): the test SSH server answers by command (`Reply` per command, with a default), and new tests of `check` against it with the four built-in files:
    *   finding: `ssh_password_login` gives `enabled`, `account_state guest` `unlocked`, `listening 8080` `non-local firewall=allowed`, `package_version libde265-0` `1.0.15-1+deb13u2` with `os_release` `debian 13`: four lines with state `finding`, each with its check id, target, fact and values, and the response entries match the lines.
    *   clean: `disabled`, `absent` for each account, `not-listening`, `1.1.3-0+deb13u1`: four lines with state `clean`.
    *   check_failed: `ssh_password_login` exits 1 with a stderr line: its line is `check_failed` with reason `read_failed`, `read_reason` `cannot_read` and the stderr line as `detail`. The other three lines still run.
    *   refused: a host-key mismatch gives one `refusal` line with `host_key_mismatch`, no command ran and no `check` line. A helper checksum mismatch gives one `refusal` line with `helper_checksum_mismatch`, the server ran only `inspect helper_checksum` and there is no `check` line.
    *   `not_in_scope`, an empty scope file and a non-string `target` give the forms above. `non_approver_approves`, which sends `check` as an operator and expects `not_available`, sends `retest` instead, so it still checks an unbuilt operation.
- [x] [docs/agents.md](../../agents.md) (modify, rule 18 and the acceptance criterion): the first paragraph says the page describes the code on `main` (M0 and the M1 operation `check`) in place of "at milestone M0". Lines 11 and 29 stay, because the approver operations and the `seawall check` command are still not built. "What an agent can do" names `check` as built. The table of operations renames its column "In M0" to "In this version" and marks `check` built. Item 3 of the refusal list extends the non-string `target` rule to `check`. A section "The check operation" with the request, the refusals, the response, the per-result fields, the `os_release` keys of a `package_version` line, the states and reasons, the cut-offs, the worst-case time, and the record line. `not_available` says "this version" in place of "M0".
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify, rule 18): the crate runs `check` too, the scope file and the read key are read at each `scope_check` and `check`, and `src/check_flow.rs` in "Files".
- [x] [docs/threat-model.md](../../threat-model.md) (modify, rule 18): the M0 line names `scope_check` only. Add that M1 adds `check`, which reads facts with the read key and changes nothing on a target. No change to the table.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Processes on the tool's machine": the gateway reads the scope file and the read key at each `scope_check` and `check`, the check files are built into the gateway, the Messages bullet says a `check` writes one line per check file and target, and a new `check` bullet after `scope_check` with the rules above, the worst-case time included. "5.": the `gateway_tests.rs` bullet names the M1 cases of `check`. No other section changes.
- [x] [crates/checks/README.md](../../../crates/checks/README.md) (modify, rule 18): "The gateway does not use this crate yet" becomes false. Say that the gateway uses the crate in `crates/gateway/src/check_flow.rs` to parse its built-in check files and to give the state of each read, while `read.rs` still keeps its own `FACTS`, which the test holds equal to this crate's list.
- [x] Section "Writing audit" of this checklist (fill during exec): `docs/agents.md`, `crates/gateway/README.md`, `docs/threat-model.md` and `crates/checks/README.md` are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings`, `cargo test -p gateway --locked` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Writing audit

*   docs/agents.md:
    *   better-writing: three sentences over the limit in "The check operation" (the cut-off reads, the 12 calls, the fields of a failed read). Each was split or reordered.
    *   no-ai-slop: detect found no banned word, contrast, colon reveal or em dash. No change.
    *   humanizer: two clumsy sentences ("one read each, for each argument", "the gate of `scope_check`: the pinned host key") were reworded.
*   crates/gateway/README.md:
    *   better-writing: the `check_flow.rs` bullet had a long noun chain. It was shortened, and it names the host key cut-off too.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   docs/threat-model.md:
    *   better-writing: no finding.
    *   no-ai-slop: a colon reveal ("M1 adds `check`: the gateway reads ...") became a relative clause.
    *   humanizer: no finding.
*   crates/checks/README.md:
    *   better-writing: "It parses" had an unclear subject. The two sentences became one with the gateway as subject.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.

## Test plan

*   `cargo test -p gateway --locked`: the unit tests of `check_flow.rs` and `main.rs`, and `tests/gateway_tests.rs` with the finding, clean, check_failed and refused cases against the test SSH server.
*   `cargo test --workspace --locked` in `scripts/check.sh`: the code of `crates/checks` is unchanged (only its README changes) and its tests still pass.

## Pre-review exclusions

*   No `seawall check` command in `crates/cli`: this task adds the socket operation. The command is a later task.
*   No `status` operation and no plan: `status` and `fix_plan` are later tasks. The `check` lines hold what they will need.
*   No range run here: the M1 range run of the four check files is a later task.
*   No `corr` value on the lines of one request: the design gives `corr` no use in M1, and `scope_check` writes none either.
*   The four follow-ups of TEST-2338 in [followups.md](../test-2338/followups.md) stay as they are. None touches the gateway's check flow.

Spec review: required

## Handoff

*   Step done: exec of the checklist (all items done, writing audit recorded).
*   Head: the exec commit (`git log -1` on task/test-2339).
*   Next step: diff review round 1.
*   Files to read: docs/tasks/test-2339/egm_lite_checklist.md, the diff against the merge base with origin/main.
*   The empty-scope response of `check` is `"lines":[]`, matching its response form, in place of the checklist's `"results":[]`.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
