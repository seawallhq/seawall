# crates/cli

This crate is `seawall`, the command line of Seawall. It implements the commands of the design, "7. `crates/cli/`" in [docs/designs/seawall.md](../../docs/designs/seawall.md): the M0 commands, the M1 commands `check` and `status`, and the M2 commands `fix plan`, `fix approve`, `fix reverse`, `stop` and `resume`. Each command, its output and its exit codes are in [docs/agents.md](../../docs/agents.md).

## Files

*   [src/main.rs](src/main.rs): the program. It parses the arguments with clap, runs the command and maps its result to the exit code. It holds the clap types, the default paths and users, and the parser tests.
*   [src/gateway.rs](src/gateway.rs): the client of the gateway socket. It builds the request line and holds the time and size limits of a request. It writes the request and reads the response. A failed exchange gives `gateway_unreachable`. It also parses the parts of a response that every command of the socket uses.
*   [src/output.rs](src/output.rs): the result of a command and how it is printed: the text lines or the one `--json` line, and the fingerprint line.
*   [src/record.rs](src/record.rs): the direct reads of the record. It verifies the record, with one retry after a failed read, and gives the failure of a read.
*   [src/commands/](src/commands/): one file for each command group, with the unit tests of its code. [mod.rs](src/commands/mod.rs) lists the files.
    *   [init.rs](src/commands/init.rs): `init`, with its folders, its files and the key pairs.
    *   [scope.rs](src/commands/scope.rs): `scope check`.
    *   [evidence.rs](src/commands/evidence.rs): `evidence verify`, `evidence export` and `evidence anchor`.
    *   [check.rs](src/commands/check.rs): `check`.
    *   [status.rs](src/commands/status.rs): `status`.
    *   [fix.rs](src/commands/fix.rs): `fix plan`, `fix approve` and `fix reverse`. It holds their time and size limits, the form checks of their responses and the fix card that `fix plan` prints.
    *   [control.rs](src/commands/control.rs): `stop` and `resume`.
*   [tests/cli_tests.rs](tests/cli_tests.rs): runs `seawall` in a temporary folder against a record from the evidence crate and a fake gateway socket. For the M2 commands, it checks the request that the gateway gets and the output of each case. The cases are a plan with and without a guard delay, `not_a_finding`, the plan states of `fix approve` and `fix reverse`, the refusals, `record_failed`, no gateway and a bad response.
*   [Cargo.toml](Cargo.toml): the package `cli`, with the binary `seawall`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p cli --locked
```
