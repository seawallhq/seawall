# crates/executor

This crate is `seawall-executord`, the executor service of Seawall. It holds the write key and runs `seawall-helper apply`, `apply cancel`, `confirm` and `reverse` over SSH as `seawall-write` on the target that a request names. An `apply` or `cancel` request carries the plan block and the approver's signature over it. A `confirm` or `reverse` request names the kind of the fix, `ssh`, `account` or `firewall`. The executor passes the kind on to the helper and gives it back in its `ok`. It refuses a request without one as `kind_missing`. The executor writes the block and the signature to the helper's standard input, and the helper checks them before any change. `apply cancel` uses up the signed plan and changes nothing else. `confirm` and `reverse` send no input. It implements "Processes on the tool's machine" and "6. `crates/executor/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

Its socket is for the gateway only. The executor admits only the user in `--gateway-user`, and answers any other user with `not_allowed`. An agent never connects to it, as [docs/agents.md](../../docs/agents.md) says. The gateway calls it from `fix_approve` and `fix_reverse`. It sends `cancel` after an `apply` that failed or gave no answer, from its recovery at start, and for `fix_settle`.

## Run

```text
seawall-executord --socket <path> --write-key <file> --scope <file> --gateway-user <name>
```

| Argument | Meaning |
| --- | --- |
| `--socket` | The Unix socket to listen on, mode 0666. The uid check of each connection is the gate. |
| `--write-key` | The private key of `seawall-write`, read at each request |
| `--scope` | The scope file, read at each request. A request names a target of this file. |
| `--gateway-user` | The only user whose connections the executor serves. The executor looks up its uid at start. |

All four arguments are required. The executor exits 2 for a usage error. It exits 1 when it cannot start, for example for an unknown `--gateway-user` or a socket that another executor listens on. On Linux, that includes a process that accepts nothing and has a full backlog. The executor never waits for it.

Before each mode, the executor runs the gateway's gate on the same SSH session. The host key must equal the pin. The output of `seawall-helper inspect helper_checksum` must equal a line of `helper/SHA256SUMS`, the helper that ships with the tool, for either architecture. A line of `helper/SHA256SUMS.previous`, the helper of the previous release, does not pass. The gateway reads such a target, but the executor changes nothing on it. A gate that fails runs no mode, with the reason `helper_checksum_mismatch` and a detail that names the installed checksum and both lines. An `apply` or a `cancel` needs a `block` string and a `signature` string, with at most 8192 bytes of the two together. Any other one is `malformed_request` before any connection. The executor checks no more of them: the helper on the target checks the signature. The executor writes no record line. It logs one line for each request to standard error, with no key material.

sshd takes no connection for a moment while it reloads. So the executor connects again for `confirm` and `reverse`. It does so when the target refuses, resets or closes the connection before it shows its host key. The attempts have the 30 seconds of the gate. After that, the request fails with `unreachable`.

For `apply`, the executor connects once. The gateway checks for a `stop` before it sends `apply`, and the executor cannot see a later one. So a failed connection ends the `apply` with nothing sent to the target. The gateway sends `cancel` after an `apply` that failed or gave no answer, at its start and for `fix_settle`. For `cancel`, the executor connects once too. When that fails, the plan stays open, and the next `fix_settle` or start of the gateway asks again.

The executor tries nothing else again, so it sends each command at most once. With more than one attempt, the detail of a failure ends in their number, such as `, after 3 attempts to connect`.

## Files

*   [Cargo.toml](Cargo.toml): the crate and its binary `seawall-executord`. It uses the `scope` and `read` modules of the [gateway](../gateway/README.md) crate. It takes the forms of the step types and of the plan id, and the guard delay range, from the [protocol](../protocol/README.md) crate.
*   [src/main.rs](src/main.rs): the arguments, the socket, the caller check, the framing, the request checks, the gate, the mode call and its exit mapping, and the responses.
*   [tests/executor_tests.rs](tests/executor_tests.rs): the caller check, the refusals and `apply`, `cancel`, `confirm` and `reverse` against a test SSH server. `confirm` and `reverse` also run after two reset connections, and an `apply` or a `cancel` whose connection is reset connects once. The server keeps the standard input of each command: the exact block and signature for `apply` and `cancel`, and no bytes for the others.

## Test

The build needs `helper/SHA256SUMS`. In a new clone, write it first with `cargo run --locked -p xtask -- helper-build`.

Run the tests of this crate from the repository root:

```sh
cargo test -p executor --locked
```
