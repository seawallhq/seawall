# crates/protocol

This crate holds what the helper and the tool must agree on. It holds the closed lists of facts, step types and health types, and the forms of their argument words. It also holds the account and `listening` tables, the exit codes, Debian version order and the form of `helper/SHA256SUMS`. Every list has the first slice's values, in the same order. The parsers in `parse` turn the raw outputs behind the first slice's facts into their values. They read each output rule for rule as the shell helper does. The crate also writes and parses the plan block that an approver signs. It checks the approver's OpenSSH signature over that block against the keys of a target's approvers file.

It implements CL0 tasks 2 and 3 of [docs/designs/check_library.md](../../docs/designs/check_library.md), with the interfaces of "CL0 Rust helper". It also implements CL1 task 2, with the interfaces of "CL1 Approver-signed plans and record version 2". The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

`crates/checks`, the gateway and the executor use this crate and keep no copy of their own. The Rust helper in [crates/helper](../helper/README.md), CL0 task 5, uses it too. The helper runs the programs of the program table, reads the files and passes their text to `parse`.

## Files

*   [src/lib.rs](src/lib.rs): the modules, `MILESTONE`, the exit codes 0, 1, 2 and 64, and the plan id and guard delay limits.
*   [src/facts.rs](src/facts.rs): `FACTS` and `Fact`, with the form of each fact's arguments and of its value, and the 64 KiB output limit. Also `APPROVER_KEYS` and the form of its value. CL1 task 3 adds the fact to `FACTS` when the helper reads it.
*   [src/plan_block.rs](src/plan_block.rs): `PlanBlock`, which writes and parses the nine lines of the plan block, and `format_utc` and `parse_utc` for its `not-after` time. Like the parsers, it asks no clock.
*   [src/sshsig.rs](src/sshsig.rs): `verify`, which checks an `SSHSIG` signature over a block against the enrolled keys and returns the key id. It also holds `PublicKey` with its fingerprint, `KeyId` and `SigError`. It accepts `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys, and checks with `ed25519-dalek`.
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
*   [src/parse/approvers.rs](src/parse/approvers.rs): the keys of `/etc/seawall-target/approvers`, the reasons of an invalid file and the value of `approver_keys`.
*   [tests/args_tests.rs](tests/args_tests.rs), [tests/sums_tests.rs](tests/sums_tests.rs) and [tests/debver_tests.rs](tests/debver_tests.rs): each form at its edges, each refused sums file and the Debian version order of `deb-version(7)`.
*   [tests/parse_tests.rs](tests/parse_tests.rs): each parser on the outputs of the four range machines, and each rule of the shell helper that it ports. Also the approvers file parser on each line form and each reason.
*   [tests/plan_block_tests.rs](tests/plan_block_tests.rs): the exact bytes of a block, the round trip both ways, each refused form and the UTC times at their edges.
*   [tests/sshsig_tests.rs](tests/sshsig_tests.rs): the `ssh-keygen` signatures, each refused signature with its reason, and hardware-key signatures built from a fixed seed.
*   [tests/fixtures/](tests/fixtures/): the outputs of the four range machines, one folder per parser. Each fake secret `seawall-fixture-secret-<n>` stands in for a password hash or sits in a line that the parser skips. The tests check that no value and no error holds one.
*   [tests/fixtures/approvers/](tests/fixtures/approvers/): approvers files made from the committed public keys.
*   [tests/fixtures/sshsig/](tests/fixtures/sshsig/): the signature vectors, which serve no parser. They hold public keys, their `ssh-keygen -l` fingerprints, a plan block and its signatures, all made with `ssh-keygen`. The repository holds no private key.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
