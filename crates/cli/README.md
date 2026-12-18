# crates/cli

This crate is `seawall`, the command line of Seawall. It implements the commands of the design, "7. `crates/cli/`" in [docs/designs/seawall.md](../../docs/designs/seawall.md): the M0 commands, the M1 commands `check` and `status`, and the M2 commands `fix plan`, `fix approve`, `fix reverse`, `stop` and `resume`. Each command, its output and its exit codes are in [docs/agents.md](../../docs/agents.md).

## Files

*   [src/main.rs](src/main.rs): the program. It parses the arguments with clap and runs `init`, `scope check`, `evidence verify`, `evidence export`, `evidence anchor`, `check` and `status`. It also holds the exchange with the gateway socket that every command of the socket uses.
*   [src/fix.rs](src/fix.rs): the M2 commands `fix plan`, `fix approve`, `fix reverse`, `stop` and `resume`. It holds their time and size limits, the form checks of their responses and the fix card that `fix plan` prints.
*   [tests/cli_tests.rs](tests/cli_tests.rs): runs `seawall` in a temporary folder against a record from the evidence crate and a fake gateway socket. For the M2 commands, it checks the request that the gateway gets and the output of each case. The cases are a plan with and without a guard delay, `not_a_finding`, the plan states of `fix approve` and `fix reverse`, the refusals, `record_failed`, no gateway and a bad response.
*   [Cargo.toml](Cargo.toml): the package `cli`, with the binary `seawall`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p cli --locked
```
