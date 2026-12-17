# Checklist: M0-I Gateway service skeleton: socket, caller identity and record writer

Macro task: 01a283af-7feb-781c-bd8b-540312284e17
Task id: test-2321
Branch: task/test-2321
Review baseline: bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine", "Threat model", "Record", "Dependencies" and "Target Files to Create/Modify", "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (tests use temporary folders)

## Goal

Create the gateway service `seawall-gatewayd` in the crate `crates/gateway`. It listens on a Unix socket and answers one JSON object per line. It reads the caller's user from the socket and maps it to the role operator or approver by group. It is the only writer of the record, and every request writes one record line through the `evidence` crate.

## Checked on 2026-12-17

*   M0-D (TEST-2316) has merged to `main` (commit bf7a6c7). The `evidence` crate gives `Writer::open`, `Writer::append`, `Event`, `Kind` and `fingerprint`.
*   Rust 1.100.1 still has `UnixStream::peer_cred` behind the unstable feature `peer_credentials_unix_socket` (error E0658 in a scratch build). So the crate uses `nix`.
*   Newest stable releases on crates.io: `nix` 0.32.0 (MIT), `serde_json` 1.0.157, `libc` 0.2.191 (through `nix`).
*   `nix` 0.32.0 has `unistd::getpeereid` only on the BSD family, macOS included, and `sys::socket::sockopt::PeerCredentials` on Linux. `unistd::User::from_uid`, `Group::from_name` and `Group::from_gid` work on macOS in a scratch build.
*   `[⚠️ UNVERIFIED]` The Linux path of the caller identity (`sockopt::PeerCredentials` with the features `socket` and `user`) has not been compiled: the scratch build ran only on macOS. The Linux container run in the change targets checks it before the diff review.
*   In a scratch copy of the workspace with the new crate (`evidence` by path, `nix` 0.32.0 with the features `socket` and `user`, `serde_json` 1.0.157), `cargo generate-lockfile` with toolchain 1.100.1 locked 26 packages, and `cargo deny check` printed "advisories ok, bans ok, licenses ok, sources ok". So `deny.toml` does not change.

## Decisions the design leaves open

*   Binary and arguments: the package is `gateway`, and its binary is `seawall-gatewayd`. Its arguments are `--socket <path>`, `--record <dir>` and `--installation <id>`, all required, plus `--operators-group <name>` and `--approvers-group <name>` with the defaults `seawall-operators` and `seawall-approvers`. The group arguments let the tests use a group that the test user is in. The parser is hand-written, with no `clap`. An unknown or missing argument prints a usage line to standard error and exits with code 2.
*   Start: the gateway opens the record with `Writer::open(<record>, 16 MiB)` before it binds the socket. When the open fails, it prints the error and exits with code 1. When the socket path exists and is a socket, it first connects to it. When the connect succeeds, another gateway is listening, and it prints "socket in use" and exits with code 1. When the connect is refused, it removes the path as stale. When the path exists and is not a socket, it exits with code 1. After the bind, it sets the socket mode to 0666, so the group check in the gateway is the one gate. The folder of the socket belongs to packaging.
*   Caller identity: for each connection, the gateway reads the peer's user id from the socket (`PeerCredentials` on Linux, `getpeereid` on macOS) and looks up the user name. A user is in a group when the group's id is the user's primary group id or the user name is in the group's member list.
*   Roles: a member of the approvers group is an approver, also when it is in the operators group too. Otherwise a member of the operators group is an operator. Any other user has no role. An approver can run every gateway operation. An operator can run every operation except `fix_approve` and `resume`.
*   Concurrency: one thread for each connection, and one `Writer` behind a `Mutex` that all threads share. A lock that a panic poisoned answers `record_failed`. Each connection has a read timeout of 60 seconds, and the thread closes the connection at the timeout. The crate has no async code. `tokio` arrives with `russh` in M1.
*   Framing: a connection carries any number of requests, one line each, and gets one response line for each, in order. A line holds at most 64 KiB without its line feed. A longer line gets the refusal `line_too_long` and the gateway closes the connection. A last line without a line feed before the end of the stream counts as a request. An empty line counts as a malformed request.
*   Requests: a request is a JSON object with a string `op`. In this skeleton no operation is built, so the gateway refuses every request. The refusal reasons, checked in this order: `line_too_long`, `no_role`, `malformed_request` (not UTF-8, not a JSON object, or no string `op`), `unknown_operation` (an `op` not in the design's list of ten), `not_allowed` (the role does not allow the operation) and `not_available` (a known and allowed operation that this version does not build).
*   Record line for each request: kind `refusal`, `installation` from the argument, `time` as RFC 3339 in UTC with whole seconds (`2026-12-17T12:00:00Z`), computed from the system clock without a date dependency, `corr` null, `component` `"gateway"`, `target` null, `action` the `op` string when there is one or else null, `inputs` `{"caller":{"uid":<n>,"user":<name or null>,"role":<"operator", "approver" or null>},"request":<the parsed object, or the line as a lossy UTF-8 string when it does not parse, cut to 64 KiB>}`, `outputs` `{"reason":<reason>}`, `state` null.
*   Responses: after the record line is written, the response is `{"ok":false,"error":<reason>,"fingerprint":<fingerprint of the new line>}`, so the command line can print the latest fingerprint. When the record write fails, the response is `{"ok":false,"error":"record_failed"}` with no fingerprint, and the gateway goes on with the next request.

## Change targets

- [ ] [Cargo.toml](../../../Cargo.toml) (modify): add `crates/gateway` to the workspace members.
- [ ] `crates/gateway/Cargo.toml` (create): package `gateway`, version 0.0.0, `publish = false`, the workspace edition, license and `rust-version`. A `[[bin]]` `seawall-gatewayd` with path `src/main.rs`. Dependencies: `evidence` by path, `nix = { version = "0.32.0", features = ["socket", "user"] }`, `serde_json = "1.0.157"`. No dev-dependencies.
- [ ] `Cargo.lock` (modify): Cargo adds the new packages. The versions that are already locked do not change.
- [ ] `crates/gateway/src/main.rs` (create): argument parsing, start, the accept loop with one thread for each connection, caller identity, the role map, the request check with the refusal reasons in their order, the record line, the response and the UTC time function, as the decisions above say. Unit tests in the file: the role map for each pair of group memberships, the operations each role allows, the order of the refusal reasons, and the time function for 1970-01-01T00:00:00Z, 2000-02-29T23:59:59Z and 2026-12-17T12:00:00Z.
- [ ] `crates/gateway/tests/gateway_tests.rs` (create): each test starts the binary (`CARGO_BIN_EXE_seawall-gatewayd`) with a socket and a record in its own folder under `std::env::temp_dir()`, waits for the socket, kills the process and removes the folder at the end. The folder is named `gw-<pid>-<n>` (process id and a counter) and the socket `s.sock`, so the socket path stays under the 104-byte limit of macOS. Every client socket has a read timeout of 10 seconds. The test user's primary group name comes from `id -gn`. Cases:
    *   One connection sends two requests and gets two response lines, each one JSON object with `ok` false and a `fingerprint`. The record then has two `refusal` lines, `evidence::verify_chain` passes, and the last fingerprint equals the second response's `fingerprint`.
    *   With the test group as the approvers group, a `status` request gets `not_available`, and its record line has `"role":"approver"`, the test user's uid and `action` `"status"`.
    *   Non-approver approves: with the test group as the operators group and an approvers group that does not exist, `fix_approve` gets `not_allowed` and `check` gets `not_available`, and the record line has `"role":"operator"`.
    *   With neither group, a request gets `no_role`, and a record line is still written.
    *   A line that is not JSON, a JSON array and an object with no `op` each get `malformed_request`. An unknown `op` gets `unknown_operation`. Each writes a record line.
    *   A line longer than 64 KiB gets `line_too_long`, a record line is written, and the gateway closes the connection. The test sends the long line from a separate thread and ignores a write error, then reads the one response line and expects end of stream.
    *   The record write fails: the test replaces the record directory with a regular file while the gateway runs. The next request gets `record_failed` with no fingerprint, and the connection stays open for the next request.
    *   Start fails with exit code 1 when the socket path is a regular file.
    *   A second gateway started on the socket of a running gateway exits with code 1, and the first one still answers.
- [ ] [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (modify, rule 18): the Roles bullet says which operations each role allows and that a member of both groups is an approver. The Messages bullet says that every request writes one record line, that every response after a written line carries `fingerprint`, and lists the refusal reasons.
- [ ] [seawall.md](../../designs/seawall.md) "Dependencies" (modify, rule 18): a row for the caller's user and groups, `nix` 0.32.0 with the features `socket` and `user`, checked "Yes".
- [ ] [seawall.md](../../designs/seawall.md) "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)" (modify, rule 18): `Cargo.toml` names the binary `seawall-gatewayd`. The `main.rs` line adds the record writer and the refusals. The `gateway_tests.rs` line says which cases M0 has (non-approver approves, the framing, no role, malformed requests, a failed record write) and that the others come with M1 and M2.
- [ ] Linux check before the diff review: run `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` in a `rust:1.100.1` Linux container (Docker), with the worktree mounted and `CARGO_TARGET_DIR` outside the worktree. Record the result and the date under "Checked on 2026-12-17", and replace the `[⚠️ UNVERIFIED]` tag with the checked fact when both pass.
- [ ] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p gateway --locked` runs the unit tests in `main.rs` and every case in `gateway_tests.rs`, and all pass on macOS. The same clippy and test commands pass in a `rust:1.100.1` Linux container, which compiles and runs the Linux path of the caller identity. The repository has no CI yet.
*   `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0.
*   `cargo deny check` prints "advisories ok, bans ok, licenses ok, sources ok".
*   `scripts/check_docs.py` passes for the changed Markdown.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   `scope.rs`, `read.rs`, `check_flow.rs`, `fix_flow.rs`, `recover.rs` and `health.rs` are not in this Macro task's file list. Other tasks add them, with the operations themselves.
*   The test cases "target not in scope", "second plan for a busy target", "record write fails before apply" and "stop then resume" need those operations. They come with the tasks that add them.
*   The schema version check at start, unfinished actions at start and the packaging (system users, groups, the socket folder, the service unit) belong to other tasks.
*   A user with no role can still add lines to the record, one for each request, as the acceptance criteria ask. A limit on the rate belongs to a later task.
*   `scripts/check.sh` already runs the cargo steps on the whole workspace, so it does not change.

Spec review: required

## Handoff

*   Step done: triage of spec review round 1 (4 findings, all fixed in this checklist).
*   Head: the commit "docs: triage spec review round 1 of TEST-2321".
*   Next step: spec review round 2.
*   Files to read: this checklist, spec-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
