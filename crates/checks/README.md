# crates/checks

This crate is the library of the check files. It loads a check file and refuses one that breaks the format. It turns the value of a fact into a state: `clean`, `finding` or `check_failed`. It builds the plan of a finding: the step type, its parameters and the health checks.

It implements "Check files", "Closed lists" and "4. `crates/checks/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The format is in [Check files](../../docs/designs/seawall.md#check-files).

## Files

*   [src/lib.rs](src/lib.rs): `parse` and `load`, `CheckFile::state` and `CheckFile::plan`, and the closed lists `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS`.
*   [tests/format_tests.rs](tests/format_tests.rs): each refused form, one valid file for each row of the table in "Check files", and the states. A test also checks that the lists match `helper/seawall-helper`, "Closed lists" of the design and `FACTS` of the gateway.
*   [tests/library_tests.rs](tests/library_tests.rs): loads every file of [checks-library/](../../checks-library/). Each file must match its row of the table in "Check files", and its lists must match what `range/README.md` and `range/machines.toml` plant.

## Package checks

A `package_version` file holds a fixed version for each distribution, because one release's fixed version does not fit another. The key is the value of the fact `os_release`, such as `debian 13` or `ubuntu 24.04`. `CheckFile::state` takes the read of `os_release` on the same target. When that read is missing, failed or of another form, the state is `check_failed` with the reason `no_distribution`. When the file has no fixed version of the package for that distribution, the reason is `unknown_distribution`.

The gateway uses this crate in `crates/gateway/src/check_flow.rs` to parse its built-in check files and to give the state of each read with `CheckFile::state`. Its `crates/gateway/src/read.rs` still keeps its own `FACTS`, and the test holds that list equal to this one.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```
