# crates/executor

This crate is `seawall-executord`, the executor service of Seawall. It holds the write key and runs `seawall-helper apply`, `confirm` and `reverse` over SSH as `seawall-write` on the target that a request names. It implements "Processes on the tool's machine" and "6. `crates/executor/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

Its socket is for the gateway only. The executor admits only the user in `--gateway-user`, and answers any other user with `not_allowed`. An agent never connects to it, as [docs/agents.md](../../docs/agents.md) says. The gateway calls it from `fix_approve` and `fix_reverse`.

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

All four arguments are required. The executor exits 2 for a usage error. It exits 1 when it cannot start, for example for an unknown `--gateway-user` or a socket that another executor listens on.

Before each mode, the executor runs the gateway's gate on the same SSH session. The host key must equal the pin. The output of `seawall-helper inspect helper_checksum` must equal a line of `helper/SHA256SUMS`, the helper that ships with the tool, for either architecture. A line of `helper/SHA256SUMS.previous`, the helper of the previous release, does not pass. The gateway reads such a target, but the executor changes nothing on it. A gate that fails runs no mode, with the reason `helper_checksum_mismatch` and a detail that names the installed checksum and both lines. The executor writes no record line. It logs one line for each request to standard error, with no key material.

## Files

*   [Cargo.toml](Cargo.toml): the crate and its binary `seawall-executord`. It uses the `scope` and `read` modules of the [gateway](../gateway/README.md) crate. It takes the forms of the step types and of the plan id, and the guard delay range, from the [protocol](../protocol/README.md) crate.
*   [src/main.rs](src/main.rs): the arguments, the socket, the caller check, the framing, the request checks, the gate, the mode call and its exit mapping, and the responses.
*   [tests/executor_tests.rs](tests/executor_tests.rs): the caller check, the refusals and `apply`, `confirm` and `reverse` against a test SSH server.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p executor --locked
```
