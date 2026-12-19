# crates/gateway

This crate is `seawall-gatewayd`, the gateway service of Seawall. It listens on a Unix socket, gives each caller a role by group, writes every request to the record, and runs `scope_check` and `check` over SSH. `check` runs the check files of [checks-library/](../../checks-library/), which are built into the gateway. The fix operation `fix_plan` keeps a plan of a finding. For a finding of a human-only check file, it keeps no plan. It refuses with `not_reversible` and gives the advice, such as the package, its installed version and the version that fixes it. Each plan holds its plan block, which an approver signs. `plan_show` gives the block and the fix card of a pending plan, and writes no record line. `fix_approve` needs the approver's signature over the block. The gateway checks it against the approvers files of the tool's machine before any target call (`src/approvers.rs`). It then sends the plan with the block and the signature to the executor, runs its health checks and reverses the plan when a check fails. `fix_reverse` reverses an applied plan. `stop` makes the gateway refuse new plans and finish no further steps of running ones, and `resume`, by an approver, clears it. `retest` reads the record and runs the checks behind closed findings and open human-only findings again (`src/retest.rs`). The packaged timer runs it once a day. At start, before it binds the socket, the gateway reads the record and takes the stop state from it. Then it settles each fix action that the record leaves unfinished (`src/recover.rs`). It implements "Processes on the tool's machine" and "5. `crates/gateway/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The socket protocol is in [docs/agents.md](../../docs/agents.md).

## Run

```text
seawall-gatewayd --socket <path> --record <dir> --installation <id> --scope <file> --approvers <file> --approvers-revoked <file> --read-key <file> [--operators-group <name>] [--approvers-group <name>] [--config <file>] [--executor-socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--socket` | Required | The Unix socket to listen on, mode 0666 |
| `--record` | Required | The record folder. The gateway locks `gateway.lock` in it. |
| `--installation` | Required | The installation identifier that `seawall init` wrote |
| `--scope` | Required | The scope file, read at each `scope_check`, `check`, `retest`, `fix_plan`, `fix_approve` and `fix_reverse`, and at start when the record leaves plans open |
| `--approvers` | Required | The approvers file of the tool's machine, `/etc/seawall/approvers` when packaged: one `<key id> <user> <key type> <base64 public key>` line for each approver key, at most 64, and `#` comments. It is read whole at each `fix_approve` and `scope_check`, at most 64 KiB, and not through a link. |
| `--approvers-revoked` | Required | The revoked keys, `/etc/seawall/approvers-revoked` when packaged: one `SHA256:<base64>` fingerprint for each line, and `#` comments. It is read as the approvers file is, so a revocation takes effect at the next `fix_approve`. The next `scope_check` lists each target that still holds the revoked key. |
| `--read-key` | Required | The private key of `seawall-read`, read at each `scope_check`, `check`, `retest`, `fix_plan` and `fix_approve`, and at start when the record leaves plans open |
| `--operators-group` | `seawall-operators` | The group of the operator role |
| `--approvers-group` | `seawall-approvers` | The group of the approver role |
| `--config` | `/etc/seawall/config.toml` | The configuration file. The gateway reads the guard delay and the plan expiry from it at each `fix_plan`. The file can also hold `check_deadline_seconds`, which nothing uses yet. |
| `--executor-socket` | `/run/seawall-executor/executor.sock` | The socket of the executor `seawall-executord` |

It exits 2 for a usage error, and 1 when it cannot start. For example, another gateway holds the record lock, the record cannot be read, or a recovery line cannot be written.

## Files

*   [src/lib.rs](src/lib.rs): the library target with the public modules `scope`, `read`, `approvers` and `config`. The gateway's binary uses all four. The executor in [crates/executor](../executor/README.md) uses `scope` and `read`, so both services check a target the same way. The integration tests use `config`. `seawall uninstall` in [crates/cli](../cli/README.md) uses `scope` for the target names.
*   [src/main.rs](src/main.rs): the service, its socket, the caller's role, the refusals and the record writes.
*   [src/scope.rs](src/scope.rs): the scope file and its checks, the host-key pin and the expected helper checksum.
*   [src/approvers.rs](src/approvers.rs): the two approvers files of the tool's machine, and the check of a signature for `fix_approve`. The refusals come in this order: `key_unknown` or `signature_invalid` from `protocol::sshsig::verify`, then `key_revoked`, then `key_not_yours` for a key of another user.
*   [src/config.rs](src/config.rs): the configuration file: its size limit, its keys, their ranges and their defaults.
*   [src/fix_flow.rs](src/fix_flow.rs): the plan table with one plan per target and the stop flag, the plan id, the plan block with its nonce, the executor client, the map from an executor response to an outcome state, and the run of `fix_approve` and `fix_reverse`.
*   [src/recover.rs](src/recover.rs): the recovery at start. It scans the record for the fix actions with no settled outcome and for the stop state. It maps the helper's fact `pending` on each target to an outcome state, and gives the plans to keep in the plan table.
*   [src/check_flow.rs](src/check_flow.rs): the built-in check files and their run on one target that passed the gate: the reads, the cut-off after an unreachable read or a host key mismatch, and one record line for each check file.
*   [src/retest.rs](src/retest.rs): the pairs of target and check id that `retest` runs, from the record lines. A pair is closed by a `clean` line or an applied plan after a finding, and stays closed. An open finding of a human-only check file runs too. A closed pair whose check id names no built-in check file goes to `skipped_checks`.
*   [src/read.rs](src/read.rs): connects over SSH with the pinned host key and runs the helper. `inspect` reads a fact as `seawall-read` and maps its exit status to a reason. The executor uses its connect, its gate read of `helper_checksum` and its command run as `seawall-write`. A command run can write bytes to the helper's standard input before its end: the executor's `apply` writes the signed plan block there.
*   [src/health.rs](src/health.rs): the health checks `ssh_reconnect` and `tcp_connect`. Each runs under a time limit and gives a pass, or a fail with a reason. `fix_approve` runs them after an apply.
*   [tests/gateway_tests.rs](tests/gateway_tests.rs): the framing, the refusals, a failed record write, and `scope_check` and `check` against a test SSH server. The approver key cases of `scope_check` cover every key enrolled, a missing key and a revoked key that a target still holds. They also cover an invalid approvers file on the target, an invalid approvers file of the tool's machine with no read, and a failed read. A refused gate reads no keys, and `check` never reads them. The fix cases use a fake executor on a Unix socket. They cover a signed approval that reaches the executor with the block and the signature, and each refused signature with no executor request. They cover the order of the refusals of `fix_approve`, and `plan_show`. They cover a non-approver who approves, a second plan for a busy target and a record write that fails before the apply. They also cover a failed health check that reverses, passed health checks and a reverse, a plan that expires, the range of `check_deadline_seconds`, and a `fix_plan` with no finding. A human-only `fix_plan` of a package below its fixed version gives `not_reversible` with the advice. At or above that version, it gives `not_a_finding`. An argument that the file does not list gives `argument_not_in_file` with no connection. The stop cases cover a stop then a resume across a restart, and a resume by an operator. They also cover an unfinished action that the gateway finds in the record at start. The `retest` cases cover a weakness that returns after a fix (CUJ 5), with the exact commands that run. They cover no closed finding, and a package finding that stays open until the version changes (CUJ 4). They also cover an unknown check id and a target that has left the scope file, a target that fails the gate, an invalid scope file, a `retest` while stopped and a record that cannot be read.
*   [tests/support/signing.rs](tests/support/signing.rs): approver keys made from fixed seeds, their approvers lines and their signatures over a block.
*   [tests/support/ssh_server.rs](tests/support/ssh_server.rs): the test SSH server on `127.0.0.1`. The integration tests and the unit tests of `src/health.rs` share it. A test can change a reply while the server runs.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p gateway --locked
```
