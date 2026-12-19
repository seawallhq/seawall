# crates/helper

This crate is the helper `seawall-helper`, the static binary that runs on each target, with its read side and its write side. It answers `inspect <fact> [<argument>]` for 7 facts. It also answers `apply`, `confirm` and `reverse` for 3 step types.

It replaced an earlier POSIX shell helper, and it keeps that helper's interface. It takes the same argument words and refuses with the same reasons. It prints the same values and uses the same exit codes: 0, 1, 2 and 64.

[docs/designs/check_library.md](../../docs/designs/check_library.md), "The Rust helper", gives its interfaces and code rules. [crates/xtask](../xtask/README.md) builds the binary for `x86_64` and `aarch64`, [helper/SHA256SUMS](../../helper/SHA256SUMS) holds the SHA-256 of each, and [helper/install.md](../../helper/install.md) installs it on a target.

## How it reads a fact

The facts, the forms of their arguments and values, and the parsers come from [crates/protocol](../protocol/README.md). This crate runs the programs, reads the files and passes their text to `protocol::parse`.

*   Programs run with `std::process::Command`, by the absolute path of the program table `protocol::tables::Program`. The environment is cleared, except `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`. No shell runs.
*   Files are opened and `stat`ed through `rustix`. An open file is read with `std::fs::File`, and folders are listed with `std::fs::read_dir`. `helper_checksum` opens `/usr/local/sbin/seawall-helper` with `openat2` and `RESOLVE_NO_SYMLINKS`, so a link at that path cannot be read. The shell helper's `sha256sum` follows the link.
*   Each value must have the fact's form and fit in 64 KiB, else the fact cannot be read.

A refusal prints `seawall-helper: <reason>` on stderr and exits 64. A fact that cannot be read prints `seawall-helper: cannot read <fact>: <reason>` on stderr and exits 1, with nothing on stdout.

## How it changes a target

`apply`, `confirm` and `reverse` do what the shell helper does, in the same order. They keep the same saved state in `/var/lib/seawall-target/<plan id>/`, with the same files and forms. So the Rust helper can reverse or confirm a plan that the shell helper applied, and the other way round. They also keep the lock `/var/lib/seawall-target/.lock`, the reverse timer `seawall-reverse-<plan id>.timer` and the `reverse-failed` marker.

*   The programs run as for `inspect`. Their standard output goes to `/dev/null`, except where the helper reads it.
*   Every file change goes through `rustix`. Each file and folder is opened with `openat2` and `RESOLVE_NO_SYMLINKS`, so a link on its path is refused. A name changes only relative to its folder (`mkdirat`, `renameat`, `unlinkat`).
*   The drop-in `/etc/ssh/sshd_config.d/00-seawall.conf` is written to `.00-seawall.conf.new` with `O_CREAT | O_EXCL`. It gets owner root:root and mode 0644, and is then renamed. A restore writes the saved copy the same way, with the owner, mode and times of the copy. It compares the bytes before the rename.
*   A run that the reverse timer did not start waits at most 60 seconds for the lock. The timer's own reverse waits with no limit.

A write mode prints nothing on stdout. It exits 0 when it succeeded. Otherwise it prints `seawall-helper: <reason>` on stderr. It exits 1 when the target is as before. It exits 2 when the target can be changed, and then the saved state stays for a later reverse.

## Files

*   [src/lib.rs](src/lib.rs): `parse_args`, which checks the words of a call in the shell helper's order, with `Command` and `Refusal`. `check_step` holds the input rules of a step. It builds on every host.
*   [src/main.rs](src/main.rs): the thin binary. Off Linux, it prints `seawall-helper: Linux only` and exits 64.
*   [src/inspect.rs](src/inspect.rs): the 7 facts, behind the `Host` trait, so that the unit tests can use a fake machine.
*   [src/write.rs](src/write.rs): `apply`, `confirm` and `reverse`, behind the `Target` trait. The unit tests use it with a temporary folder and fake programs.
*   [src/run.rs](src/run.rs): runs a program and captures its standard output, or sends it to `/dev/null`, or writes to its standard input.
*   [src/fsops.rs](src/fsops.rs): all file access of both sides. It reads a configuration file, expands an `Include` pattern of `sshd_config`, opens a file with no link on its path and lists the plan folders. It also creates, renames, copies and removes the files of the write side, and takes the lock.
*   [tests/common/mod.rs](tests/common/mod.rs): every case of the shell helper's refused-input test, with the shell's reason for each refused case. [helper/tests/refused_input.sh](../../helper/tests/refused_input.sh) `--list` prints the same refused cases. Both test files below use it, and so does the range test [crates/range-test](../range-test/README.md). So this module uses only `protocol` and the standard library.
*   [tests/refused_input.rs](tests/refused_input.rs): runs every case on `parse_args`. `the_shell_helpers_refusals` checks the reason of each refused case and asserts the count of 341, so a dropped case fails the test.
*   [tests/binary.rs](tests/binary.rs): runs the built binary on every case. A refused case must exit 64 with no stdout and one stderr line, and an accepted case must not exit 64. It refuses to run as root unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it skips the accepted write cases.
*   [tests/dependencies.rs](tests/dependencies.rs): fails when `helper` has a direct dependency other than `protocol`, `rustix`, `sha2` and `ed25519-dalek`.

`inspect.rs`, `write.rs`, `run.rs` and `fsops.rs` are Linux only (`#[cfg(target_os = "linux")]`), and so are their unit tests, `tests/binary.rs` and `tests/dependencies.rs`. `tests/refused_input.rs` and the tests of `lib.rs` run on every host.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p helper --locked
```

On macOS, this runs only the portable tests. The `ci` job runs the Linux-only tests on Linux. To check that the Linux code compiles on macOS, add the target with `rustup target add x86_64-unknown-linux-musl` and run:

```sh
cargo clippy -p helper --all-targets --locked --target x86_64-unknown-linux-musl -- -D warnings
```
