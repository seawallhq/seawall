# helper

This folder holds the install files of `seawall-helper` and the checksums of its binaries. The helper is the one program that the Seawall accounts run as root on a target. It implements "The helper" and "2. `helper/`" of [docs/designs/seawall.md](../docs/designs/seawall.md).

The helper is a static Rust binary, one for each architecture: `seawall-helper-x86_64` and `seawall-helper-aarch64`. Its source is [crates/helper](../crates/helper/README.md), and "The Rust helper" in [docs/designs/check_library.md](../docs/designs/check_library.md) gives its design. It has the modes `inspect`, `apply`, `confirm`, `reverse`, `load-tables` and `load-ruleset`, and [install.md](install.md) lists their arguments and exit codes.

## Files

*   `SHA256SUMS`: the SHA-256 of the binary of each architecture, in `sha256sum` form, the `x86_64` line first. `helper-build` writes it, and Git ignores it. The gateway and the executor build this file into the tool. They accept a target whose installed helper matches one of its lines.
*   `SHA256SUMS.inputs`: the digest of the sources that `SHA256SUMS` was built from, also generated and ignored by Git. The build of the gateway compares it with the sources and refuses old checksums.
*   [SHA256SUMS.release](SHA256SUMS.release): the lines of the newest release, in the same form. A release task writes it, and the release workflow compares its own build with it. It is empty until the first release.
*   [SHA256SUMS.previous](SHA256SUMS.previous): the lines of the helper of the previous release, in the same form. It is empty until the first release. The gateway reads a target on that helper, but makes no plan for it, and the executor runs no mode on it.
*   [sudoers.d/seawall](sudoers.d/seawall): the permission rule. `seawall-read` runs only `inspect`. `seawall-write` runs `apply`, `confirm` and `reverse`, and also `inspect helper_checksum` for the executor's gate.
*   [seawall-firewall.service](seawall-firewall.service): the firewall boot unit. It runs `seawall-helper load-tables` before the network services start and waits for no mount. So a confirmed firewall fix is in force again after a reboot.
*   [nftables-seawall.conf](nftables-seawall.conf): a drop-in of `nftables.service`. It runs `load-tables` after each start, reload and stop of that service. If the load fails, it restarts `seawall-firewall.service`, which is then `failed` when its own load fails too.
*   [nftables-seawall-ruleset.conf](nftables-seawall-ruleset.conf): a second drop-in of `nftables.service`. It runs `load-ruleset` in place of the stock commands, which flush every table. A restricted port then stays closed during a start, a reload and a stop. If the helper fails, the stock command runs.
*   [install.md](install.md): the install steps on a target, the facts and the step types.

## Build

Build both binaries from the repository root:

```sh
cargo run --locked -p xtask -- helper-build
```

The binaries go to `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64`, and the command prints their lines. It also writes the lines to `SHA256SUMS`. Run it again after a change to the helper's source. With `--check-release`, it fails when a binary differs from its line of `SHA256SUMS.release`. [crates/xtask](../crates/xtask/README.md) describes the build.

## Test

`scripts/check.sh` runs `helper-build`, and then the tests of `crates/helper` with the other cargo tests. The tests run every case of the refused-input list on the argument checks, and on Linux also on the built binary. To run them alone:

```sh
cargo test -p helper --locked
```

`scripts/tests/test_helper_units.sh` checks the directives of the unit and the drop-ins, and runs the commands of the second drop-in with stubs. It refuses a start order that can make a cycle at boot, and a dependency on the state of `nftables.service`. It also checks that the install steps, the test range and the uninstall commands use the same paths.
