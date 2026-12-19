# crates/protocol

This crate holds what the helper and the tool must agree on. It holds the closed lists of facts, step types and health types, and the forms of their argument words. It also holds the account and `listening` tables, the exit codes, Debian version order and the form of `helper/SHA256SUMS`. Every list has the values of "Closed lists" in [docs/designs/seawall.md](../../docs/designs/seawall.md), in the same order. The parsers in `parse` turn the raw outputs behind those facts into their values. They read each output rule for rule as the earlier shell helper did. The crate also writes and parses the plan block that an approver signs. It checks the approver's OpenSSH signature over that block against the keys of a target's approvers file. It also holds the input rules and the output framing of the helper's `inspect batch`.

[docs/designs/check_library.md](../../docs/designs/check_library.md) gives its interfaces, in "The Rust helper" and "Approver-signed plans". The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

`crates/checks`, the gateway and the executor use this crate and keep no copy of their own. The Rust helper in [crates/helper](../helper/README.md) uses it too. The helper runs the programs of the program table, reads the files and passes their text to `parse`.

## Files

*   [src/lib.rs](src/lib.rs): the modules, the exit codes 0, 1, 2, 3 and 64, and the plan id and guard delay limits. Also `SIGNED_PLANS_REQUIRED`, which is `true`: the helper's `apply` refuses a plan that comes with no signature.
*   [src/facts.rs](src/facts.rs): `FACTS` and `Fact`, with the form of each fact's arguments and of its value, and each fact's output limit, `Fact::max_output()`, which is 64 KiB for every fact. The fact `approver_keys` (`APPROVER_KEYS`) prints the keys of a target's approvers file.
*   [src/batch.rs](src/batch.rs): the input rules of `inspect batch` and their reasons. A batch holds at most 512 lines and 65,536 bytes of UTF-8, and one space separates the words of a line. Also `header`, which writes the header line `#seawall <index> <status> <length>` of an entry, and `parse_output`, which reads a batch's output back into its entries. `EntryStatus` has one variant for each status: `0`, `1`, `64` and `skipped`.
*   [src/plan_block.rs](src/plan_block.rs): `PlanBlock`, which writes and parses the nine lines of the plan block, and `format_utc` and `parse_utc` for its `not-after` time. Like the parsers, it asks no clock.
*   [src/sshsig.rs](src/sshsig.rs): `verify`, which checks an `SSHSIG` signature over a block against the enrolled keys and returns the key id. It also holds `PublicKey` with its fingerprint, `KeyId`, `SigError` and the armor lines `BEGIN` and `END`. `fingerprint_of_blob` and `fingerprint_of_public_key_line` give the fingerprint of a public key of any type. The helper compares it with a block's `host-key`. It accepts `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys, and checks with `ed25519-dalek`.
*   [src/steps.rs](src/steps.rs): `STEP_TYPES`, `IMPLEMENTED_STEPS` and `StepType`, with the form of each step's words, its health types and what it changes. `StepType::description()` and `StepType::worst_effect()` give the text of the fix card that an approver reads before signing. The gateway's `plan_show` and `seawall fix approve` both print it. Also `HEALTH_TYPES` and `HealthType`.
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
*   [tests/batch_tests.rs](tests/batch_tests.rs): each input refusal at its edge, the round trip of the framing for each status, and each refused output.
*   [tests/plan_block_tests.rs](tests/plan_block_tests.rs): the exact bytes of a block, the round trip both ways, each refused form and the UTC times at their edges.
*   [tests/sshsig_tests.rs](tests/sshsig_tests.rs): the `ssh-keygen` signatures, each refused signature with its reason, hardware-key signatures built from a fixed seed, and the fingerprints of an RSA and an Ed25519 public key file.
*   [tests/fixtures/](tests/fixtures/): the outputs of the four range machines, one folder per parser. Each fake secret `seawall-fixture-secret-<n>` stands in for a password hash or sits in a line that the parser skips. The tests check that no value and no error holds one.
*   [tests/fixtures/approvers/](tests/fixtures/approvers/): approvers files made from the committed public keys.
*   [tests/fixtures/sshsig/](tests/fixtures/sshsig/): the signature vectors, which serve no parser. They hold public keys, their `ssh-keygen -l` fingerprints, a plan block and its signatures, all made with `ssh-keygen`. The repository holds no private key.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
