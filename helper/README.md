# helper

This folder holds the install files of `seawall-helper` and the checksums of its binaries. The helper is the one program of Seawall on a target. The accounts of the SSH keys start it with no rights of root.

The service for the account fix runs it as root. The one for the SSH fix also runs it as root, but with fewer rights.

The one for the firewall fix runs it as `seawall-fix-firewall` with only `CAP_NET_ADMIN`. The service for the checks has no right of root. This folder implements "The helper" and "2. `helper/`" of [docs/designs/seawall.md](../docs/designs/seawall.md).

The helper is a static Rust binary, one for each architecture: `seawall-helper-x86_64` and `seawall-helper-aarch64`. Its source is [crates/helper](../crates/helper/README.md), and "The Rust helper" in [docs/designs/check_library.md](../docs/designs/check_library.md) gives its design.

It has the modes `inspect`, `apply`, `confirm`, `reverse`, `load-tables` and `load-ruleset`, and [install.md](install.md) lists their arguments and exit codes. The modes `ask` and `serve` are the two ends of the way in, which "The way in" there describes. The helper starts itself with the mode `look`, to follow the `Include` lines of the SSH server.

The undo timers of the SSH fix and the firewall fix run the mode `undo`.

## Files

*   `SHA256SUMS`: the SHA-256 of the binary of each architecture, in `sha256sum` form, the `x86_64` line first. `helper-build` writes it, and Git ignores it. The gateway and the executor build this file into the tool. They accept a target whose installed helper matches one of its lines.
*   `SHA256SUMS.inputs`: the digest of the sources that `SHA256SUMS` was built from, also generated and ignored by Git. The build of the gateway compares it with the sources and refuses old checksums.
*   [SHA256SUMS.release](SHA256SUMS.release): the lines of the newest release, in the same form. A release task writes it, and the release workflow compares its own build with it. It is empty until the first release.
*   [SHA256SUMS.previous](SHA256SUMS.previous): the lines of the helper of the previous release, in the same form. It is empty until the first release. The gateway reads a target on that helper, but makes no plan for it, and the executor runs no mode on it.
*   [seawall-check.socket](seawall-check.socket) and [seawall-check@.service](seawall-check@.service): the socket that takes the `inspect` calls of `seawall-read`, and the service that systemd starts for each of them. This service has no right of root.
*   [seawall-files.socket](seawall-files.socket) and [seawall-files@.service](seawall-files@.service): the file reader, which gives the check service the files that only root can read.
*   [seawall-read-ssh.socket](seawall-read-ssh.socket) and [seawall-read-ssh@.service](seawall-read-ssh@.service): the SSH reader, which gives the check service the output of `sshd -T` and the configuration files of the SSH server.
*   [seawall-read-firewall.socket](seawall-read-firewall.socket) and [seawall-read-firewall@.service](seawall-read-firewall@.service): the firewall reader, which gives the check service the output of `nft list ruleset`, as text or as JSON. Its one right can also change the firewall, the network addresses, the interfaces and the routes, and read the private keys of WireGuard.
*   [seawall-check-root.socket](seawall-check-root.socket) and [seawall-check-root@.service](seawall-check-root@.service): the facts that still need root, for the check service.
*   [seawall-fix-ssh.socket](seawall-fix-ssh.socket) and [seawall-fix-ssh@.service](seawall-fix-ssh@.service): the same for the calls of `seawall-write` that change the SSH setting. This service runs as root with fewer rights, and it stays as strong as root. [install.md](install.md), "The service of the SSH fix", lists its rights.
*   [seawall-undo-ssh@.service](seawall-undo-ssh@.service): the undo of an SSH fix that nobody confirmed. A timer starts it, and it has the limits of the SSH fix.
*   [seawall-guard-ssh.socket](seawall-guard-ssh.socket) and [seawall-guard-ssh@.service](seawall-guard-ssh@.service): start and stop that timer for the SSH fix, which cannot reach systemd, and reload the SSH server. Only root can connect.
*   [seawall-fix-account.socket](seawall-fix-account.socket) and [seawall-fix-account@.service](seawall-fix-account@.service): the same for the account fixes.
*   [seawall-fix-firewall.socket](seawall-fix-firewall.socket) and [seawall-fix-firewall@.service](seawall-fix-firewall@.service): the same for the firewall fixes. This service has an account of its own with one capability, and sees only the files that it needs. [install.md](install.md), "The service of the firewall fix", lists its rights.
*   [seawall-undo-firewall@.service](seawall-undo-firewall@.service): the undo of a firewall fix that nobody confirmed. A timer starts it, and it has the account and the limits of the firewall fix.
*   [seawall-guard-firewall.socket](seawall-guard-firewall.socket) and [seawall-guard-firewall@.service](seawall-guard-firewall@.service): start and stop that timer for the firewall fix, which cannot reach systemd. Only the account of the firewall fix and root can connect.
*   [seawall-firewall.service](seawall-firewall.service): the firewall boot unit. It runs `seawall-helper load-tables` before the network services start and waits for no mount. So a confirmed firewall fix is in force again after a reboot.
*   [nftables-seawall.conf](nftables-seawall.conf): a drop-in of `nftables.service`. It runs `load-tables` after each start, reload and stop of that service. If the load fails, it restarts `seawall-firewall.service`, which is then `failed` when its own load fails too.
*   [nftables-seawall-ruleset.conf](nftables-seawall-ruleset.conf): a second drop-in of `nftables.service`. It runs `load-ruleset` in place of the stock commands, which flush every table. A restricted port then stays closed during a start, a reload and a stop. If the helper fails, the stock command runs.
*   The program `seawall-setup` of [crates/setup](../crates/setup/README.md) installs the units of the reads from this folder. It holds the same files and refuses to start when one in the folder differs.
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

`scripts/tests/test_helper_units.sh` checks the directives of the sockets, the services, the boot unit and the drop-ins. It runs the commands of both drop-ins with stubs. It refuses a start order that can make a cycle at boot, and a dependency on the state of `nftables.service`. It also checks that the install steps, the test range and the uninstall commands use the same paths.

The uninstall commands must close the sockets and wait for the fixes before they stop a timer. The sockets of the two guards must stay open until the last undo has ended.

`crates/helper/tests/units.rs` compares the units of the SSH fix, of the firewall fix and of their undos with the rights in the recipes. One right more or less in a unit fails the test.
