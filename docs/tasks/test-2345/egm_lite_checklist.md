# Checklist: M2-B gateway health checks

Macro task: 01a28a4e-1e82-7310-93eb-5a8883392b9f
Task id: test-2345
Branch: task/test-2345
Review baseline: e1616e6d5eb59314c4d40113ce92d1410be2f7cf
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Closed lists" (the Health types bullet), "Check files" (the `health` key and the Health column), "Processes on the tool's machine" (the gateway service bullet, which runs the health check of a fix, and the `scope_check` bullet, whose gate `ssh_reconnect` repeats) and "Detailed Implementation Plan", "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency), "Lessons from earlier repositories" (tests stay away from real servers and the user's SSH keys)

## Goal

Add `crates/gateway/src/health.rs`: the two health types that check files name, `ssh_reconnect` and `tcp_connect`. Each runs from the tool's machine with a time limit and gives a pass or a fail with a reason, in a form that the record line of the later fix flow holds.

## Dependency

The task depends on the M1 milestone close. The coordinator's ledger has the `m1-close` row in `done`, with its follow-up task TEST-2351, so the M2 tasks can start. The branch starts at e1616e6, the review baseline, the head of `main` after M1-E (TEST-2341). No code of an unmerged task is needed: `read.rs`, `scope.rs` and the test SSH server are on `main`.

## The health types

*   Result: `pub struct Outcome { passed: bool, reason: Option<&'static str>, detail: String }` and `Outcome::outputs(&self, health: &str, argument: Option<&str>) -> serde_json::Value`, which gives `{"health":<type>,"argument":<port or null>,"passed":<bool>,"reason":<reason or null>,"detail":<text>}` for the `outputs` of a record line. A pass has reason `null`. A fail always has a reason and a detail. No key material goes in `detail`, only fingerprints and checksums, as in `scope_check`.
*   `pub async fn ssh_reconnect(target: &Target, key: Arc<PrivateKey>, limit: Duration) -> Outcome`: a new SSH connection as `seawall-read` with the pinned host key, through `read::inspect(target, key, "helper_checksum", None)`, so the pin, the sign-in and the exit-status mapping are the ones of `scope_check`. The value must equal `scope::expected_helper_checksum()`.
    *   Pass: the checksum matches. `detail` holds the host-key fingerprint and the checksum.
    *   Fail: `helper_checksum_mismatch` (detail with the expected and the installed checksum), or the reason of the `ReadError` (`read_key_invalid`, `unreachable`, `host_key_mismatch`, `cannot_read`, `helper_refused`, `helper_failed`) with its `detail()`.
    *   Timeout: the whole call runs under `tokio::time::timeout(limit, ...)`. When the limit ends first, the reason is `timeout` and the detail names the limit in seconds or milliseconds. A connect that fails within the 10-second `read::CONNECT_TIMEOUT` before the limit ends stays `unreachable`, as `read.rs` gives it.
    *   `pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20)` is the production limit. It is below the 30-second `read::CALL_TIMEOUT`, so the limit always ends before the inner call timer of `read::inspect`, and a stalled call gives `timeout`, never `unreachable` with "no result within 30 seconds".
*   `pub async fn tcp_connect(target: &Target, port: u16, limit: Duration) -> Outcome`: one TCP connect from the tool's machine to `target.host` (a DNS name or an IP address, resolved inside the limit) on `port`, with `tokio::net::TcpStream::connect`. The port is the one that the step's parameters name (`firewall_restrict_port <port> <allowed addresses>`): the caller parses it, and `health.rs` takes a `u16`. The connection is closed at once and nothing is sent.
    *   Pass: the connect succeeds. `detail` holds the local and the peer address, so the record shows the source address that the target allowed.
    *   Fail: `connect_failed`, with the error text as `detail` (a refused connection, a failed name lookup, an unreachable network).
    *   Timeout: `timeout`, as for `ssh_reconnect`.
    *   `pub const TCP_CONNECT_TIMEOUT: Duration = read::CONNECT_TIMEOUT` (10 seconds) is the production limit.
*   Both functions take the limit as an argument, so the unit tests use a limit of a few hundred milliseconds and never wait 10 or 30 seconds. Neither function holds a lock or writes the record. The later fix flow runs them with no record lock held, as the check flow runs its reads.

## Change targets

- [x] crates/gateway/src/health.rs (create): the `Outcome` type, `ssh_reconnect`, `tcp_connect` and the two time limits above, with a module comment that names the design sections. Unit tests in the module, each on its own `tokio` current-thread runtime with `enable_io` and `enable_time`:
    *   `ssh_reconnect` pass: the test SSH server answers `inspect helper_checksum` with the checksum of `helper/seawall-helper`. The outcome passes, and the server ran exactly that one command on one new connection.
    *   `ssh_reconnect` fail: a server that answers another checksum gives `helper_checksum_mismatch` with both checksums in `detail`. A target that pins another host key gives `host_key_mismatch` and the server ran no command. A server that exits 1 with a stderr line gives `cannot_read` with that line.
    *   `ssh_reconnect` timeout: a local TCP listener that accepts and never sends the SSH banner, with a limit of 300 ms, gives `timeout` within about the limit (the test asserts it returns in under 5 seconds). The test keeps the accepted stream in a variable that lives until the call returns, because a dropped stream gives the client an EOF and `unreachable`.
    *   `tcp_connect` pass: a local `std::net::TcpListener` on `127.0.0.1:0` gives a pass, and `detail` names `127.0.0.1` and the listener's port.
    *   `tcp_connect` fail: a port that a listener bound and then dropped gives `connect_failed`.
    *   `tcp_connect` timeout: a local listener whose accept queue is full, made with `nix::sys::socket::listen` and a backlog of 0, with one connection that fills the queue and is never accepted, and a limit of 300 ms, gives `timeout`. [⏳ ACK] that a full queue holds a new connect without a refusal on both Linux (CI) and macOS (the owner's laptop): the unit test is that empirical test, and it runs in `cargo test -p gateway` on both. When a platform refuses the connect instead, the builder records the result here and asks the spec reviewer's follow-up round for another local way to hold a connect, never an address outside the machine.
        *   Result (exec): the full queue holds a connect on Linux (checked in a Linux container: the second connect timed out) and does not on macOS, which resets the connection or keeps accepting. So `tcp_connect_times_out_on_a_full_accept_queue` runs on Linux only (`#[cfg(target_os = "linux")]`). It sets the backlog to 0 with a second `nix::sys::socket::listen` on a bound `std::net::TcpListener`, because `SockaddrIn` needs the nix `net` feature. On every platform, `tcp_connect_times_out_on_a_held_connect` passes a connect that never ends (`std::future::pending`) to `connect_outcome`, the private function that `tcp_connect` calls, and gets `timeout`. No address outside the machine is used.
    *   `Outcome::outputs`: the keys and their order for a pass and a fail. serde_json in this workspace sorts the keys of an object, so the order is `argument`, `detail`, `health`, `passed`, `reason`, as the record writes it.
- [x] crates/gateway/tests/support/ssh_server.rs (create): the test SSH server moves here from `tests/gateway_tests.rs`, unchanged in behavior: `Reply`, `Replies`, `TestHandler`, `SshServer`, `random_key`, `helper_checksum` and `target_table`. The moved items become `pub`, and so do the fields that the tests read or build: `SshServer::port` and `host_key`, `Reply { exit, stdout, stderr }` and `Replies { by_command, default }`. The file starts with `#![allow(dead_code)]` and a comment, because each crate that includes it uses only part of it. Cargo does not build a file in a subfolder of `tests/` as a test of its own.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify): `#[path = "support/ssh_server.rs"] mod ssh_server;` and `use` lines in place of the moved code. The `use` lines that only the moved code needed go, so that `clippy -D warnings` finds no unused import. `closed_port` stays here. No test changes, and the count of tests stays the same.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): `mod health;` with `#[allow(dead_code)]` and a comment that the fix flow of M2 calls it, because the binary has no caller yet and `clippy -D warnings` refuses dead code. The health tests reach the test server through `#[cfg(test)] #[path = "../tests/support/ssh_server.rs"] mod ssh_server;` in `health.rs`. The module comment of `main.rs` does not change: it names the operations built, and this task builds none.
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify, rule 18): `src/health.rs` in "Files", and `tests/support/ssh_server.rs` as the test SSH server that the integration tests and the health tests share.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Closed lists", the Health types bullet: each type's time limit (`ssh_reconnect` 20 seconds, below the 30-second call timer of a read, `tcp_connect` 10 seconds), what passes, and the fail reasons (`helper_checksum_mismatch`, the read reasons, `connect_failed`, `timeout`), and the `outputs` form that the record line of the fix flow holds. One sentence says that "from an allowed address" is checked by the fix flow before it applies: the tool's address must be in the step's allowed addresses, and `tcp_connect` records the source address it used. "5.": the `health.rs` bullet names the two types and their unit tests against the test SSH server and a local listener. No other section changes.
- [x] Section "Writing audit" of this checklist (fill during exec): `crates/gateway/README.md` is user-facing, so it gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per skill. `docs/designs/seawall.md` is outside the audit (rule 18).
- [x] Run `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings`, `cargo test -p gateway --locked` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p gateway --locked`: the tests of the seven bullets above in `health.rs` (nine cases, with the three fail cases of `ssh_reconnect`), and every test of `tests/gateway_tests.rs` still passing on the moved test SSH server.
*   `cargo test --workspace --locked` in `scripts/check.sh`: no other crate changes.

## Pre-review exclusions

*   No caller of the health types: the fix flow (`fix_flow.rs`) of M2 runs them after an apply, writes their outcome to the record and reverses on a fail. That is a later task.
*   "From an allowed address" in the design's table is a property of the plan: the fix flow checks that the tool's address is in the step's allowed addresses before it applies. `tcp_connect` only connects and records the source address it used.
*   No new record kind or state: the `outputs` form is the part of the later `outcome` line that this task owns.
*   No range run here: the M2 range run of the fixes and their health checks is a later task.
*   No new external dependency. `tokio` (`net`, `time`), `nix` (`socket`), `russh`, `sha2`, `serde_json` and the dev-dependency `rand` are already in [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml).

Spec review: required

## Writing audit

*   crates/gateway/README.md, better-writing: one finding, an elliptical sentence ("the fix flow of M2 will."). Changed to "No caller uses them yet. The fix flow of M2 will call them." Sentence lengths and terms are within the concept limits.
*   crates/gateway/README.md, no-ai-slop: no finding. No change.
*   crates/gateway/README.md, humanizer: no finding. No change.

## Handoff

*   Step done: exec (build), all change targets done.
*   Head: this commit (`git log -1` on task/test-2345).
*   Next step: code review of round 1.
*   Files to read: docs/tasks/test-2345/egm_lite_checklist.md, crates/gateway/src/health.rs, crates/gateway/tests/support/ssh_server.rs.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
