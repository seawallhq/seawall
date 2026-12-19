# crates/protocol

This crate holds what the helper and the tool must agree on. It holds the closed lists of facts, step types and health types, and the forms of their argument words. It also holds the account and `listening` tables, the exit codes, Debian version order and the form of `helper/SHA256SUMS`. Every list has the first slice's values, in the same order.

It implements CL0 task 2 of [docs/designs/check_library.md](../../docs/designs/check_library.md), with the interfaces of "CL0 Rust helper". The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

No crate uses this one yet. In CL0 task 4, `crates/checks`, the gateway and the executor switch to it and delete their own copies. In CL0 task 5, the Rust helper uses it.

## Files

*   [src/lib.rs](src/lib.rs): the modules, `MILESTONE`, the exit codes 0, 1, 2 and 64, and the plan id and guard delay limits.
*   [src/facts.rs](src/facts.rs): `FACTS` and `Fact`, with the form of each fact's arguments and of its value, and the 64 KiB output limit.
*   [src/steps.rs](src/steps.rs): `STEP_TYPES`, `IMPLEMENTED_STEPS` and `StepType`, with the form of each step's words, its health types and what it changes. Also `HEALTH_TYPES` and `HealthType`.
*   [src/tables.rs](src/tables.rs): `ACCOUNTS`, `NEVER_LOCKED` and `LISTENING_VALUES`.
*   [src/args.rs](src/args.rs): the `valid_*` functions for each word form, and `ArgError`.
*   [src/sums.rs](src/sums.rs): `HelperSums`, which parses `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` and matches a checksum against them, and `sha256_hex`.
*   [src/debver.rs](src/debver.rs): Debian version form and order.
*   [tests/args_tests.rs](tests/args_tests.rs), [tests/sums_tests.rs](tests/sums_tests.rs) and [tests/debver_tests.rs](tests/debver_tests.rs): each form at its edges, each refused sums file and the Debian version order of `deb-version(7)`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
