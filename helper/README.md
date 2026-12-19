# helper

This folder holds the install files of `seawall-helper` and the checksums of its binaries. The helper is the one program that the Seawall accounts run as root on a target. It implements "The helper" and "2. `helper/`" of [docs/designs/seawall.md](../docs/designs/seawall.md).

The helper is a static Rust binary, one for each architecture: `seawall-helper-x86_64` and `seawall-helper-aarch64`. Its source is [crates/helper](../crates/helper/README.md), and "The Rust helper" in [docs/designs/check_library.md](../docs/designs/check_library.md) gives its design. It has the modes `inspect`, `apply`, `confirm` and `reverse`, and [install.md](install.md) lists their arguments and exit codes.

## Files

*   [SHA256SUMS](SHA256SUMS): the SHA-256 of the binary of each architecture, in `sha256sum` form, the `x86_64` line first. The gateway and the executor build this file into the tool. They accept a target whose installed helper matches one of its lines.
*   [SHA256SUMS.previous](SHA256SUMS.previous): the lines of the helper of the previous release, in the same form. It is empty until the first release. The gateway reads a target on that helper, but makes no plan for it, and the executor runs no mode on it.
*   [sudoers.d/seawall](sudoers.d/seawall): the permission rule. `seawall-read` runs only `inspect`. `seawall-write` runs `apply`, `confirm` and `reverse`, and also `inspect helper_checksum` for the executor's gate.
*   [install.md](install.md): the install steps on a target, the facts and the step types.
*   [tests/refused_input.sh](tests/refused_input.sh): the list of inputs that the helper must refuse with exit 64. `bash helper/tests/refused_input.sh --list` prints each case on one line, as the `printf %q` form of its words. The fix range test, [range/test-fixes.sh](../range/test-fixes.sh), sends these cases to the range machines over SSH. The case `refused-forced` of [crates/range-test](../crates/range-test/README.md) sends the same cases through the forced commands of both accounts. It reads them from `crates/helper/tests/common/mod.rs`.

## Build

Build both binaries from the repository root:

```sh
cargo run --locked -p xtask -- helper-build
```

The binaries go to `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64`, and the command prints their lines. With `--check`, it fails when a binary differs from its line of `SHA256SUMS`. A change to the helper's source updates `SHA256SUMS` in the same commit. [crates/xtask](../crates/xtask/README.md) describes the build.

## Test

`scripts/check.sh` runs the tests of `crates/helper` with the other cargo tests, and `helper-build --check` as its step `helper-build`. The tests run every case of the refused-input list on the argument checks, and on Linux also on the built binary. To run them alone:

```sh
cargo test -p helper --locked
```
