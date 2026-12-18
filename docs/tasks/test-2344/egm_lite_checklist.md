# Checklist: M2-A executor service

Macro task: 01a28a4e-1d98-7ce1-b048-75b2f2a69401
Task id: test-2344
Branch: task/test-2344
Review baseline: e1616e6d5eb59314c4d40113ce92d1410be2f7cf
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (the executor bullet, the Messages bullet, and the gate of `scope_check`: pin, helper checksum, timeouts, reasons), "The helper" (the modes `apply`, `confirm` and `reverse`, their command forms, parameter rules, exit codes and the 60-second lock wait), "What the tool places on a target" (the permission rule row), "Threat model", "Dependencies" (crate order) and "Detailed Implementation Plan", "6. `crates/executor/` (M2)", with "5. `crates/gateway/`" for the shared modules
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency, the executor uses the pins of the gateway), "Lessons from earlier repositories" (tests keep to temporary folders and their own test SSH server)

## Goal

Add `crates/executor` with the binary `seawall-executord`: the service that holds the write key and runs `seawall-helper apply`, `confirm` and `reverse` over SSH as `seawall-write` on the target that a request names. No gateway fix flow in this task: the gateway does not call the executor yet (M2 fix flow is a later task).

## Dependency

The M1 milestone: its last task, M1-E (TEST-2341), merged to `main` as e1616e6, the review baseline, where the branch starts. The coordinator starts M2 tasks only after the milestone close (rule 18). No other dependency.

## Decisions

*   Target lookup: the executor takes `--scope <file>` and reads the scope file at each request, as the gateway does. A request names the target by `name` only. So the host, the port and the pinned host key come from the operator's scope file, not from the gateway, and a compromised gateway cannot point the write key at a host outside the scope.
*   Gate: before each mode, the executor runs the gate of the gateway as `seawall-write` with the write key: the host key must equal the pin (comment left out), and `seawall-helper inspect helper_checksum` must equal the SHA-256 of the helper built into the tool. Same timeouts (connect 10 seconds, whole call 30 seconds), same output limit (64 KiB) and same exit-status mapping and reasons: `write_key_invalid` (the analogue of `read_key_invalid`), `unreachable`, `host_key_mismatch`, `helper_checksum_mismatch`, `cannot_read` (exit 1), `helper_refused` (exit 64), `helper_failed` (any other exit, no exit status, output over 64 KiB or of the wrong form). A gate that fails runs no mode.
*   Permission rule: [helper/sudoers.d/seawall](../../../helper/sudoers.d/seawall) lets `seawall-write` run only `apply`, `confirm` and `reverse`, so it cannot run the gate's `inspect helper_checksum` today (sudo exits 1). The rule gets one exact entry for `seawall-write`: `/usr/local/sbin/seawall-helper inspect helper_checksum`, with no wildcard. It gives the write account one read-only fact and nothing else. A target with the old rule fails the gate with `cannot_read` and the message of `sudo`, so the executor fails closed. The range picks up the rule from the same file (`range/up.sh`).
*   Shared code: the gateway crate gets a library target, `crates/gateway/src/lib.rs` with the public modules `scope` and `read`, so the executor uses the same scope parser, pin, fingerprint, expected checksum and SSH client instead of a copy. `read.rs` takes the SSH user and the key as arguments of its connect-and-run function, and keeps `inspect` as the gateway's entry with `seawall-read`. The gateway's binary uses the library modules. The gateway's behavior does not change. This follows the crate order of the design (`gateway` before `executor`).
*   One connection per request: the gate and the mode run as two commands on one SSH session, so both see the pinned key. `read.rs` exposes two public functions for this: connect (pin, SSH user, key, session config) and run one command on a connected session (with a timeout for that command). The gateway's `inspect` uses both with its own config, so its behavior does not change.
*   Mode call timeout: connect 10 seconds, then 90 seconds for the mode command: the helper waits up to 60 seconds for its lock (design, "The helper"), plus the 30 seconds of a call. The gate command keeps 30 seconds. The executor's session has an inactivity timeout of at least the 90 seconds of the mode, because the helper prints nothing while it waits for its lock and the gate's 30-second inactivity timeout cuts a contended mode off.
*   Mode exit mapping, from the helper's exit codes: 0 is success, 1 is `mode_failed` (the target is as before), 2 is `mode_failed_changed` (the target can be changed, the saved state stays), 64 is `helper_refused`. A failure before the mode command starts is `unreachable`. Once the mode command has started, every other result (another exit status, no exit status, output over 64 KiB, a lost channel or connection, a timeout) is `no_result`: the target can have changed, and the gateway's fix flow reads `pending` (later task). `helper_failed` is a reason of the gate only, never of a mode.
*   Caller: the executor takes `--gateway-user <name>` and looks up its uid at start (an unknown user exits 1). It reads the peer uid of each connection (`SO_PEERCRED` on Linux, `getpeereid` on macOS, as the gateway does). Any other uid gets `{"ok":false,"error":"not_allowed","detail":null}` and the connection closes before a request is read. The socket file has mode 0666 because the executor's user cannot give the socket to the gateway's group, and the uid check is the gate, as on the gateway socket. `/run/seawall-executor/` is 0755 (RuntimeDirectoryMode).
*   Framing, as the gateway: one JSON object per line, at most 64 KiB (`line_too_long`, then close), a request line within 60 seconds of the connect or the previous response, a response taken within 60 seconds. One thread per connection, at most 8 at once. A connection over the limit closes before a request is read. A second executor on a socket in use exits 1, and a stale socket is removed, as `bind` in the gateway does.
*   Requests, refused in this order: `line_too_long`, `malformed_request` (not a JSON object, `op` not a string, a missing or non-string field, a field of the wrong form), `unknown_operation` (`op` other than the three), `scope_file_invalid`, `not_in_scope`, then the gate and mode reasons above.
    *   `{"op":"apply","target":<name>,"plan_id":<id>,"step":<step type>,"params":[<word>...],"guard_delay":<seconds or null>}`. `guard_delay` is a JSON integer or null. A float, a string or a negative number is `malformed_request`. `step` is one of the three step types, with 0, 1 or 2 words in `params` (`ssh_disable_password_login`, `account_lock <name>`, `firewall_restrict_port <port> <allowed addresses>`). The command is `apply <step> <params...> <plan id> [<guard delay>]`.
    *   `{"op":"confirm","target":<name>,"plan_id":<id>}` and `{"op":"reverse","target":<name>,"plan_id":<id>}`, the commands `confirm <plan id>` and `reverse <plan id>`.
    *   Before it connects, the executor checks the forms that the helper checks, so no word can split or carry a shell character: the plan id `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, a guard delay an integer from 30 to 3600, a port from 1 to 65535, an account name `^[a-z_][a-z0-9_-]{0,31}$`, allowed addresses `^[0-9a-f.:/,]{1,800}$`. The helper keeps the full rules (closed account list, address forms), and the executor does not copy them.
*   Responses: success `{"ok":true,"error":null,"detail":null,"op":<op>,"target":<name>,"plan_id":<id>,"host_key":<SHA-256 fingerprint>,"helper_checksum":<sum>}`. Failure: `{"ok":false,"error":<reason>,"detail":<text or null>}`, with `host_key` and `helper_checksum` when the gate learned them, and the pinned and offered fingerprints in `detail` for `host_key_mismatch`. The executor writes no record line: the gateway is the only writer of the record. It logs one line per request to standard error (the journal), with no key material.
*   Arguments: `seawall-executord --socket <path> --write-key <file> --scope <file> --gateway-user <name>`, all required. The write key is read at each request, as the gateway reads its read key. Exit 2 for a usage error, 1 when it cannot start.

## Change targets

- [x] [Cargo.toml](../../../Cargo.toml) (modify): `crates/executor` in the workspace members. `Cargo.lock` gains the `executor` package and no new external crate.
- [x] [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml) (modify): a `[lib]` target next to the `seawall-gatewayd` binary.
- [x] crates/gateway/src/lib.rs (create): the public modules `scope` and `read`, with a module comment.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) and [crates/gateway/src/check_flow.rs](../../../crates/gateway/src/check_flow.rs) (modify): use `gateway::scope` and `gateway::read` instead of their own `mod` lines. No behavior change.
- [x] [crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs) (modify): separate public functions to connect (pin, SSH user, key, session config) and to run one command on the session (with a timeout for that command), returning the exit status and output for the caller to map. `inspect` keeps its signature and mapping for the gateway, built on the two. A public helper for the gate's `inspect helper_checksum` on a connected session, used by the executor. Its unit tests keep passing, and a new unit test covers the user argument.
- [x] crates/executor/Cargo.toml (create): package `executor`, binary `seawall-executord`, dependencies `gateway` (path), `nix` (`socket`, `user`), `russh`, `serde_json`, `tokio`, at the gateway's versions and features. Dev-dependencies `rand` and `sha2` for the tests.
- [x] crates/executor/src/main.rs (create): the arguments, the socket and its mode, the peer uid check, the framing and limits, the request checks, the scope lookup, the gate, the mode call and its exit mapping, the responses. Unit tests: argument parsing, the request forms (each op, each step type, wrong word counts, each word form at its edges, a guard delay of 29, 30, 3600, 3601, a float such as 30.0 and a string "30"), the command built for each request, the mode exit mapping (0, 1, 2 and 64 give their reasons, 3, no status and output over 64 KiB give `no_result`), and a check that the executor's session inactivity timeout is at least the mode timeout.
- [x] crates/executor/tests/executor_tests.rs (create): runs `seawall-executord` in a temporary folder with a test SSH server on `127.0.0.1` that accepts only `seawall-write` with the test's write key and gives canned replies by command. Cases: a connection from another user refused (`--gateway-user` names `root` when the test's uid is not 0, and otherwise the first of `nobody` or `daemon` that exists, and the test asserts that this uid differs from its own before it connects), the socket file has mode 0666, an unknown operation refused, a malformed request, a line over 64 KiB, a target not in scope, a missing scope file. `apply` (each step type, with and without a guard delay), `confirm` and `reverse` succeed and the server saw the gate command and then the exact mode command. A host key mismatch and a helper checksum mismatch run no mode command. Mode exits 1, 2 and 64 give `mode_failed`, `mode_failed_changed` and `helper_refused`. A mode channel that the test server closes with no exit status gives `no_result`. A gate exit 1 (old permission rule) gives `cannot_read` and runs no mode. An unknown `--gateway-user` exits 1.
- [x] crates/executor/README.md (create, rule 18): the arguments, the files of the crate, its test command, its design sections and that its socket is for the gateway only.
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify, rule 18): `src/lib.rs` in the files, and that the executor uses `scope` and `read`.
- [x] [crates/README.md](../../../crates/README.md) (modify, rule 18): a row for `executor/` with a link to `executor/README.md` (Program `seawall-executord`, the executor service and its socket, design sections "Processes on the tool's machine" and "6. `crates/executor/`"), the gateway row's kind as program `seawall-gatewayd` and library, and "five crates" in the "Test" section.
- [x] [llms.txt](../../../llms.txt) (modify): "the Rust workspace and its five crates", and one line for `crates/executor/README.md`, the executor service `seawall-executord`.
- [x] [packaging/seawall-executord.service](../../../packaging/seawall-executord.service) (modify): `ExecStart` gains `--scope /etc/seawall/scope.toml --gateway-user seawall-gw`. The comment that says not to install it before M2 stays, since the fix flow is not built. [scripts/tests/test_packaging.sh](../../../scripts/tests/test_packaging.sh) (modify) checks the four arguments of the executor's `ExecStart`, as it does for the gateway.
- [x] [helper/sudoers.d/seawall](../../../helper/sudoers.d/seawall) (modify): the exact `inspect helper_checksum` entry for `seawall-write`, and the comment says why.
- [x] [helper/README.md](../../../helper/README.md) (modify, rule 18): the `sudoers.d/seawall` line says that `seawall-write` runs `apply`, `confirm` and `reverse`, and also `inspect helper_checksum` for the executor's gate.
- [x] [docs/threat-model.md](../../threat-model.md) (modify, rule 18): "The permission rule" names the `inspect helper_checksum` entry for `seawall-write`. "The executor socket" says that the executor checks the caller's uid, and "The host-key pin" and "The helper checksum" say that the executor checks them too before each mode. The status paragraph says that the executor exists in the code from M2-A, and that nothing on the tool's machine holds the write key until the operator installs its unit, which waits for the fix flow.
- [x] [helper/install.md](../../../helper/install.md) (modify, rule 18): step 4 and the section on `seawall-write` say that it can also read `helper_checksum`, the executor's gate, and that a target with the earlier rule needs the new rule before the executor can act on it.
- [x] [docs/agents.md](../../agents.md) (modify, rule 18 and the acceptance criterion): a short section after "The gateway socket": the executor socket `/run/seawall-executor/executor.sock` is not for agents. It admits only the gateway's user, and an agent never connects to it or runs `seawall-executord`.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Processes on the tool's machine", the executor bullet: its arguments, the scope lookup, the gate, the request and response forms and reasons, the caller check, the framing, and that it writes no record. "What the tool places on a target": the permission rule row names the `helper_checksum` entry for `seawall-write`. "6. `crates/executor/`": the files with README.md and the test cases above. "5. `crates/gateway/`": `src/lib.rs`. "8. `packaging/`", the `seawall-executord.service` bullet: its arguments `--socket`, `--write-key`, `--scope` and `--gateway-user`. "Dependencies": the `nix` row names the features `socket` and `user` in the executor. The crate order already lists `executor`.
- [x] [docs/dependencies.md](../../dependencies.md) (modify, rule 18): `executor` in "Used by" of `russh`, `tokio`, `serde_json`, `nix` (with its features) and, for the tests, `rand` and `sha2`.
- [x] [README.md](../../../README.md) (modify, rule 18): one line under "State of the project" that M2 has started, the executor service `seawall-executord` is in the code, and the gateway does not call it yet.
- [x] Section "Writing audit" of this checklist (fill during exec): every changed user-facing document (`crates/executor/README.md`, `crates/gateway/README.md`, `crates/README.md`, `helper/README.md`, `helper/install.md`, `docs/threat-model.md`, `docs/agents.md`, `docs/dependencies.md`, `README.md`) gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p gateway -p executor --all-targets --locked -- -D warnings`, `cargo test -p gateway -p executor --locked`, `shellcheck` and `scripts/tests/test_packaging.sh`, `helper/tests/refused_input.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p executor --locked`: the unit tests of `main.rs` and `tests/executor_tests.rs` against the test SSH server, as listed above.
*   `cargo test -p gateway --locked`: the gateway's tests pass unchanged after the move to a library target and the change of `read.rs`.
*   `scripts/tests/test_packaging.sh`: the executor unit's arguments.
*   The integration run (`range/test-m1.sh`) still passes with the changed permission rule: `seawall-read` keeps its entries, and the M1 range test does not use `seawall-write`.

## Unverified blind spots

*   [⏳ ACK] `sudo` matches the exact entry `/usr/local/sbin/seawall-helper inspect helper_checksum` for `seawall-write` and still refuses `inspect` with any other argument for that account. `visudo -cf` checks only the syntax. Evidence needed: sudoers(5) on the command-line match of an entry with arguments, and a run on the range of `seawall-write` with `inspect helper_checksum` (exit 0) and `inspect pending` (sudo exit 1). The range run with the executor is a later M2 task. This task records the check from the manual page and a local `sudo` where one exists. Build result: `visudo -cf helper/sudoers.d/seawall` on macOS parsed the new rule OK. sudoers(5): a command with arguments in a rule matches only those exact arguments, so `inspect pending` matches no entry of `seawall-write`. No root run was possible here. Deferred test: the M2 range test task runs the range check (diff review round 1, followups.md).
*   [⏳ ACK] `systemd`'s `RuntimeDirectoryMode=0755` with the socket at 0666 lets `seawall-gw` connect and the peer uid check refuses every other user. The unit test covers the uid check, and the unit itself runs only on the range in a later M2 task. Deferred test: the M2 range test task connects as `seawall-gw` and as another user on the range (diff review round 1, followups.md).

## Pre-review exclusions

*   No gateway fix flow, no record lines for fixes and no call from the gateway to the executor: those are the later M2 tasks (`fix_flow.rs`, `recover.rs`, `health.rs`).
*   No range run of the executor: the M2 range test comes with the fix flow.
*   No signed plans: the design rejected them ("Alternatives Considered").
*   The executor does not limit how often a plan id is applied or which target is busy: the helper refuses a plan id with a saved state, and "One plan per target at a time" is the gateway's rule.

Spec review: required

## Code-review fixes

*   Finding 1 of `code-review.md` (nit): docs/install.md section 6 now gives the reason of the comment in `packaging/seawall-executord.service`: never install or enable the unit before M2 ships the fix flow of the gateway, since nothing calls `seawall-executord` until then and its arguments can change. This closes the P3 item on docs/install.md in followups.md.
*   Finding 2 of `code-review.md` (nit): follow-up in followups.md, no change.

## Handoff

*   Step done: triage of diff review round 2 (fix-diff), Final verdict: LGTM, and the P3 fixed in "## Writing audit".
*   Reviewed head of round 2: a1b85d6b1984644cc133626b4ed5124281ee3cbb.
*   Head: this commit (`git log -1` on task/test-2344).
*   Next step: the code-review tail step.
*   Files to read: docs/tasks/test-2344/diff-review.md, "## Round 2 (fix-diff)".

## Writing audit

The audit covers the text that this task added or changed in each document. `scripts/check_docs.py` flagged a banned modal in `crates/executor/README.md` before the audit, and the line now says "The only user whose connections the executor serves".

| Document | better-writing | no-ai-slop | humanizer |
| --- | --- | --- | --- |
| `crates/executor/README.md` | Split the 36-word sentence on the gate into three sentences. Kept the rest. | No finding. | No finding. |
| `crates/gateway/README.md` | No finding: the two new lines keep under 22 words a sentence. | No finding. | No finding. |
| `crates/README.md` | No finding. | No finding. | No finding. |
| `helper/README.md` | No finding. | No finding. | No finding. |
| `helper/install.md` | No finding. | No finding. | No finding. |
| `docs/threat-model.md` | Split two sentences of "The executor socket" over 22 words (the caller check, the target lookup). | Detect: "come from the operator's file, not from the gateway" reads as a contrast. It is a real contrast of the threat model, so it stays. No edit. | Same contrast checked under pattern 1: both halves tell the reader something. No edit. |
| `docs/agents.md` | No finding. | No finding. | No finding. |
| `docs/dependencies.md` | No finding: table cells only. | No finding. | No finding. |
| `README.md` | No finding. | No finding. | No finding. |
| `docs/install.md` | Code-review fix of the executor sentence in section 6: the reason sentence was rewritten to name the fix flow of the gateway, and "Never" (a prohibition) was kept. Both sentences are under 20 words. | No finding. | No finding. |

## Known risks

*   Spec review round 2, finding 1 [P1]: crates/README.md and llms.txt index the crates and go out of date with `crates/executor`. The checklist now lists both in "Change targets", and crates/README.md in the writing audit. Round 2 was the last spec round (rule 14), so no round checked this fix. The diff reviewer checks both files against the change.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
