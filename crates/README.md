# crates

This folder holds the Rust workspace of Seawall: one crate for each part of the tool. The workspace is [Cargo.toml](../Cargo.toml) at the repository root.

| Crate | Kind | Holds | Design section |
| --- | --- | --- | --- |
| [checks/](checks/README.md) | Library | Check files: load, validate, state and plan | "Check files" and "4. `crates/checks/`" |
| [cli/](cli/README.md) | Program `seawall` | The command line | "7. `crates/cli/`" |
| [evidence/](evidence/README.md) | Library | The record: write, read and verify | "Record" and "3. `crates/evidence/`" |
| [gateway/](gateway/README.md) | Program `seawall-gatewayd` | The gateway service and its socket | "Processes on the tool's machine" and "5. `crates/gateway/`" |

The design sections are in [docs/designs/seawall.md](../docs/designs/seawall.md). The commands and the socket protocol, for an agent that runs the tool, are in [docs/agents.md](../docs/agents.md).

## Test

Run every test of the four crates from the repository root:

```sh
cargo test --workspace --locked
```

`scripts/check.sh` runs this command, with `cargo fmt` and `cargo clippy` before it.
