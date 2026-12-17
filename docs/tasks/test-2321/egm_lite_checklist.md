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
*   The Linux path of the caller identity (`sockopt::PeerCredentials` with the features `socket` and `user`) compiles and works: on 2026-12-17, `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` passed in a `rust:1.100.1` Linux container (Docker) with the worktree mounted and `CARGO_TARGET_DIR` outside it: 7 unit tests and 10 integration tests, run as root.
*   In a scratch copy of the workspace with the new crate (`evidence` by path, `nix` 0.32.0 with the features `socket` and `user`, `serde_json` 1.0.157), `cargo generate-lockfile` with toolchain 1.100.1 locked 26 packages, and `cargo deny check` printed "advisories ok, bans ok, licenses ok, sources ok". So `deny.toml` does not change.

## Decisions the design leaves open

*   Binary and arguments: the package is `gateway`, and its binary is `seawall-gatewayd`. Its arguments are `--socket <path>`, `--record <dir>` and `--installation <id>`, all required, plus `--operators-group <name>` and `--approvers-group <name>` with the defaults `seawall-operators` and `seawall-approvers`. The group arguments let the tests use a group that the test user is in. The parser is hand-written, with no `clap`. An unknown or missing argument prints a usage line to standard error and exits with code 2.
*   Start: the gateway first creates the record folder and its missing parents when they are missing, and syncs the parent of each folder it creates, and opens the file `<record>/gateway.lock`, created with mode 0600 when missing. It takes an exclusive lock on it without waiting (`nix::fcntl::Flock::lock` with `FlockArg::LockExclusiveNonblock`) and holds the lock until it exits. When another process holds the lock, it prints "record in use" and exits with code 1. The `evidence` crate reads only the `evidence-NNNNNN.jsonl` files of the folder, so the lock file does not change the record. Only with the lock held does the gateway open the record with `Writer::open(<record>, 16 MiB)`, so a second gateway never truncates a line that the first one is writing. It opens the record before it binds the socket. When the open fails, it prints the error and exits with code 1. When the socket path exists and is a socket, it first connects to it. When the connect succeeds, another gateway is listening, and it prints "socket in use" and exits with code 1. When the connect is refused, it removes the path as stale. When the path exists and is not a socket, it exits with code 1. After the bind, it sets the socket mode to 0666, so the group check in the gateway is the one gate. The folder of the socket belongs to packaging.
*   Caller identity: for each connection, the gateway reads the peer's user id from the socket (`PeerCredentials` on Linux, `getpeereid` on macOS) and looks up the user name. A user is in a group when the group's id is the user's primary group id or the user name is in the group's member list.
*   Roles: a member of the approvers group is an approver, also when it is in the operators group too. Otherwise a member of the operators group is an operator. Any other user has no role. An approver can run every gateway operation. An operator can run `scope_check`, `check`, `status`, `fix_plan`, `retest`, `stop` and `evidence_export`. Only an approver can run `fix_approve`, `fix_reverse` and `resume`. A reverse is a write action on a target that reopens a weakness an approver chose to close, and the design's "Threat model" gives a compromised operator account only "View findings and create plans", so that row stays true.
*   Concurrency: one thread for each connection, and one `Writer` behind a `Mutex` that all threads share. After a failed append or a lock that a panic poisoned, the gateway drops the writer and opens the record again before the next append (code-review fixes). Each request line must arrive whole within 60 seconds of the connect or of the previous response, each response has a write timeout of 60 seconds, and the thread closes the connection at either timeout. The accept loop reads the peer's user first. The gateway serves at most 64 connections at once and at most 4 for each user, and closes a connection over either limit before it reads a request, so that connection writes no record line. It starts each thread with `thread::Builder::spawn`, and when the start fails, it prints the error and closes the connection. After a failed accept, such as EMFILE, it waits 100 ms before the next accept. The record line takes its `time` with the writer lock held, so `time` never goes back as `seq` goes up. The crate has no async code. `tokio` arrives with `russh` in M1.
*   Framing: a connection carries any number of requests, one line each, and gets one response line for each, in order. A line holds at most 64 KiB without its line feed. A longer line gets the refusal `line_too_long` and the gateway closes the connection. A last line without a line feed before the end of the stream counts as a request. An empty line counts as a malformed request.
*   Requests: a request is a JSON object with a string `op`. In this skeleton no operation is built, so the gateway refuses every request. The refusal reasons, checked in this order: `line_too_long`, `no_role`, `malformed_request` (not UTF-8, not a JSON object, or no string `op`), `unknown_operation` (an `op` not in the design's list of ten), `not_allowed` (the role does not allow the operation) and `not_available` (a known and allowed operation that this version does not build).
*   Record line for each request: kind `refusal`, `installation` from the argument, `time` as RFC 3339 in UTC with whole seconds (`2026-12-17T12:00:00Z`), computed from the system clock without a date dependency, `corr` null, `component` `"gateway"`, `target` null, `action` the `op` string when there is one or else null, `inputs` `{"caller":{"uid":<n>,"user":<name or null>,"role":<"operator", "approver" or null>},"request":<the parsed object, or the line as a lossy UTF-8 string when it does not parse, cut to 64 KiB>}`, `outputs` `{"reason":<reason>}`, `state` null.
*   Responses: after the record line is written, the response is `{"ok":false,"error":<reason>,"fingerprint":<fingerprint of the new line>}`, so the command line can print the latest fingerprint. When the record write fails, the response is `{"ok":false,"error":"record_failed"}` with no fingerprint, and the gateway goes on with the next request.

## Change targets

- [x] [Cargo.toml](../../../Cargo.toml) (modify): add `crates/gateway` to the workspace members.
- [x] `crates/gateway/Cargo.toml` (create): package `gateway`, version 0.0.0, `publish = false`, the workspace edition, license and `rust-version`. A `[[bin]]` `seawall-gatewayd` with path `src/main.rs`. Dependencies: `evidence` by path, `nix = { version = "0.32.0", features = ["fs", "socket", "user"] }` (`fs` for `Flock`), `serde_json = { version = "1.0.157", features = ["float_roundtrip"] }`, as the design's "Dependencies" row asks, so the guarantee does not depend on the manifest of `evidence`. No dev-dependencies.
- [x] `Cargo.lock` (modify): Cargo adds the new packages. The versions that are already locked do not change.
- [x] `crates/gateway/src/main.rs` (create): argument parsing, start, the accept loop with one thread for each connection, caller identity, the role map, the request check with the refusal reasons in their order, the record line, the response and the UTC time function, as the decisions above say. Unit tests in the file: the role map for each pair of group memberships, the operations each role allows (`fix_approve`, `fix_reverse` and `resume` for an approver only), the order of the refusal reasons, and the time function for 1970-01-01T00:00:00Z, 2000-02-29T23:59:59Z and 2026-12-17T12:00:00Z.
- [x] `crates/gateway/tests/gateway_tests.rs` (create): each test starts the binary (`CARGO_BIN_EXE_seawall-gatewayd`) with a socket and a record in its own folder under `std::env::temp_dir()`, waits for the socket, kills the process and removes the folder at the end. The folder is named `gw-<pid>-<n>` (process id and a counter) and the socket `s.sock`, so the socket path stays under the 104-byte limit of macOS. Every client socket has a read timeout of 10 seconds. The test user's primary group name comes from `id -gn`. Cases:
    *   One connection sends two requests and gets two response lines, each one JSON object with `ok` false and a `fingerprint`. The record then has two `refusal` lines, `evidence::verify_chain` passes, and the last fingerprint equals the second response's `fingerprint`.
    *   With the test group as the approvers group, a `status` request gets `not_available`, and its record line has `"role":"approver"`, the test user's uid and `action` `"status"`.
    *   Non-approver approves: with the test group as the operators group and an approvers group that does not exist, `fix_approve` and `fix_reverse` each get `not_allowed` and `check` gets `not_available`, and the record line has `"role":"operator"`.
    *   With neither group, a request gets `no_role`, and a record line is still written.
    *   A line that is not JSON, a JSON array and an object with no `op` each get `malformed_request`. An unknown `op` gets `unknown_operation`. Each writes a record line.
    *   A line longer than 64 KiB gets `line_too_long`, a record line is written, and the gateway closes the connection. The test sends the long line from a separate thread and ignores a write error, then reads the one response line and expects end of stream.
    *   The record write fails: the test replaces the record directory with a regular file while the gateway runs. The next request gets `record_failed` with no fingerprint, and the connection stays open for the next request.
    *   A peer that sends many requests and never reads its responses does not stop another connection from getting an answer.
    *   Start fails with exit code 1 when the socket path is a regular file.
    *   A second gateway started on the socket of a running gateway exits with code 1, and the first one still answers.
    *   A second gateway started with another socket and the record folder of a running gateway exits with code 1, its socket path does not exist, and the first one still answers.
- [x] [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (modify, rule 18): the Roles bullet says which operations each role allows (`fix_approve`, `fix_reverse` and `resume` for an approver only) and that a member of both groups is an approver. The gateway bullet says that the gateway holds an exclusive lock on the record folder, so a second gateway on the same record exits. The Messages bullet says that every request writes one record line, that every response after a written line carries `fingerprint`, and lists the refusal reasons.
- [x] [seawall.md](../../designs/seawall.md) "Dependencies" (modify, rule 18): a row for the caller's user and groups and the record lock, `nix` 0.32.0 with the features `fs`, `socket` and `user`, checked "Yes".
- [x] [seawall.md](../../designs/seawall.md) "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)" (modify, rule 18): `Cargo.toml` names the binary `seawall-gatewayd`. The `main.rs` line adds the record writer and the refusals. The `gateway_tests.rs` line says which cases M0 has (non-approver approves, the framing, no role, malformed requests, a failed record write) and that the others come with M1 and M2.
- [x] Linux check before the diff review: run `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` in a `rust:1.100.1` Linux container (Docker), with the worktree mounted and `CARGO_TARGET_DIR` outside the worktree. Record the result and the date under "Checked on 2026-12-17", and replace the `[⚠️ UNVERIFIED]` tag with the checked fact when both pass.
- [x] Diff review round 1 fixes: write timeout, connection cap, `thread::Builder` spawn and accept pause in `crates/gateway/src/main.rs`, the test of a peer that does not read, the durable creation of the record folder, the `time` read with the lock held, and the Messages bullet of [seawall.md](../../designs/seawall.md) "Processes on the tool's machine".
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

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

## Code-review fixes

- [x] Code review, finding 2 (important): a failed or poisoned record writer was never opened again. In `crates/gateway/src/main.rs`, `Gateway::answer` clears a poisoned lock and drops the writer, and `Gateway::append` drops the writer after a failed append and opens the record again with `Writer::open` before the next append. It does not reopen while the record folder is missing, so a removed record never restarts its chain unseen. Unit tests `a_poisoned_writer_lock_opens_the_record_again` and `a_failed_append_drops_the_writer_and_the_next_request_opens_it_again`.
- [x] Code review, finding 1 (important, coordinator decision): the accept loop reads the peer's uid before any limit, and `Slots` caps open connections at 64 in total and at 4 for each uid. `LineReader` gives each request line one deadline of 60 seconds from the connect or the previous response, in place of the timeout for each read. Unit tests `slots_cap_each_user_and_the_total`, `a_slow_line_ends_at_its_deadline` and `a_line_inside_its_deadline_is_read`. Integration test `one_user_has_at_most_four_connections`. The Messages bullet of [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" gives the new limits and the deadline. The P2 item in `followups.md` is closed.

## Handoff

*   Step done: clean rebase onto caa7475, checked and recorded by scripts/rebase-clean.sh as round 4 (rebase) of diff-review.md, committed.
*   Head: the commit "docs: clean rebase of TEST-2321 onto caa7475" on task/test-2321, after the reviewed head e6229108873a7d7b4578e538cbf7771fe92d38b0.
*   Next: merge with scripts/merge.sh.
*   Read: diff-review.md round 4 (rebase).

## Known risks

*   Spec review round 2, finding 1 [P1]: the checklist let an operator run `fix_reverse`, a write action on a target, which the design's "Threat model" does not allow an operator account. The checklist now makes `fix_approve`, `fix_reverse` and `resume` approver-only, with a unit test and an integration case. No spec round checked this fix, so the diff reviewer checks the role map in the code and the Roles bullet of the design.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
