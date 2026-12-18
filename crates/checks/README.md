# crates/checks

This crate is the library of the check files. It loads a check file and refuses one that breaks the format. It turns the value of a fact into a state: `clean`, `finding` or `check_failed`. It builds the plan of a finding: the step type, its parameters and the health checks.

It implements "Check files", "Closed lists" and "4. `crates/checks/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The format is in [Check files](../../docs/designs/seawall.md#check-files).

## Files

*   [src/lib.rs](src/lib.rs): `parse` and `load`, `CheckFile::state` and `CheckFile::plan`, and the closed lists `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS`.*   [tests/format_tests.rs](tests/format_tests.rs): each refused form, one valid file for each row of the table in "Check files", and the states. A test also checks that the lists match `helper/seawall-helper`, "Closed lists" of the design and `FACTS` of the gateway.

The gateway does not use this crate yet. Its `crates/gateway/src/read.rs` keeps its own `FACTS`, and the test holds that list equal to this one.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```
