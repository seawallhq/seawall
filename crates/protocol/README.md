# crates/protocol

This crate holds what the helper and the tool must agree on. It holds the closed lists of facts, step types and health types, and the forms of their argument words. It also holds the account and `listening` tables, the exit codes, Debian version order and the form of `helper/SHA256SUMS`. Every list has the first slice's values, in the same order. The parsers in `parse` turn the raw outputs behind the first slice's facts into their values. They read each output rule for rule as the shell helper does.

It implements CL0 tasks 2 and 3 of [docs/designs/check_library.md](../../docs/designs/check_library.md), with the interfaces of "CL0 Rust helper". The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

`crates/checks`, the gateway and the executor use this crate and keep no copy of their own. The Rust helper in [crates/helper](../helper/README.md), CL0 task 5, uses it too. The helper runs the programs of the program table, reads the files and passes their text to `parse`.

## Files

*   [src/lib.rs](src/lib.rs): the modules, `MILESTONE`, the exit codes 0, 1, 2 and 64, and the plan id and guard delay limits.
*   [src/facts.rs](src/facts.rs): `FACTS` and `Fact`, with the form of each fact's arguments and of its value, and the 64 KiB output limit.
*   [src/steps.rs](src/steps.rs): `STEP_TYPES`, `IMPLEMENTED_STEPS` and `StepType`, with the form of each step's words, its health types and what it changes. Also `HEALTH_TYPES` and `HealthType`.
*   [src/tables.rs](src/tables.rs): `ACCOUNTS`, `NEVER_LOCKED` and `LISTENING_VALUES`, and `Program`, the programs that the helper runs, each with its absolute path.
*   [src/args.rs](src/args.rs): the `valid_*` functions for each word form, and `ArgError`.
*   [src/sums.rs](src/sums.rs): `HelperSums`, which parses `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` and matches a checksum against them, and `sha256_hex`.
*   [src/debver.rs](src/debver.rs): Debian version form and order.
*   [src/parse/mod.rs](src/parse/mod.rs): `ParseError` and the input model of a command's output. Each parser is a pure function over text: it runs no program, reads no file and asks no clock.
*   [src/parse/os_release.rs](src/parse/os_release.rs): `os_release` from `/etc/os-release`.
*   [src/parse/sshd.rs](src/parse/sshd.rs): `ssh_password_login` from `sshd -T` and the `Match` blocks of `sshd_config` and the files that its `Include` lines reach.
*   [src/parse/passwd_shadow.rs](src/parse/passwd_shadow.rs): `account_state` from `passwd -S` and field 8 of `getent shadow`.
*   [src/parse/dpkg_status.rs](src/parse/dpkg_status.rs): `package_version` from `dpkg-query`.
*   [src/parse/ss.rs](src/parse/ss.rs): who can reach a port, from `ss -Hltn`, the first half of `listening`.
*   [src/parse/nft.rs](src/parse/nft.rs): what the firewall does to the port, from `nft list ruleset`, the second half of `listening`.
*   [tests/args_tests.rs](tests/args_tests.rs), [tests/sums_tests.rs](tests/sums_tests.rs) and [tests/debver_tests.rs](tests/debver_tests.rs): each form at its edges, each refused sums file and the Debian version order of `deb-version(7)`.
*   [tests/parse_tests.rs](tests/parse_tests.rs): each parser on the outputs of the four range machines, and each rule of the shell helper that it ports.
*   [tests/fixtures/](tests/fixtures/): the outputs of the four range machines, one folder per parser. Each fake secret `seawall-fixture-secret-<n>` stands in for a password hash or sits in a line that the parser skips. The tests check that no value and no error holds one.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
