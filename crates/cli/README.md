# crates/cli

This crate is `seawall`, the command line of Seawall. It implements the M0 commands and the M1 commands `check` and `status` of the design, "7. `crates/cli/`" in [docs/designs/seawall.md](../../docs/designs/seawall.md). Each command, its output and its exit codes are in [docs/agents.md](../../docs/agents.md).

## Files

*   [src/main.rs](src/main.rs): the program. It parses the arguments with clap and runs `init`, `scope check`, `evidence verify`, `evidence export`, `evidence anchor`, `check` and `status`.
*   [tests/cli_tests.rs](tests/cli_tests.rs): runs `seawall` in a temporary folder against a record from the evidence crate and a fake gateway socket.
*   [Cargo.toml](Cargo.toml): the package `cli`, with the binary `seawall`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p cli --locked
```
