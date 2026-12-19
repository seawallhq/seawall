# crates/helper

This crate is the Rust port of the helper's read side. The binary `seawall-helper` answers `inspect <fact> [<argument>]` for the first slice's 7 facts. It takes the same argument words as the shell helper [helper/seawall-helper](../../helper/seawall-helper). It refuses with the same reasons, prints the same values and uses the same exit codes: 0, 1 and 64.

It implements CL0 task 5 of [docs/designs/check_library.md](../../docs/designs/check_library.md), with the interfaces of "CL0 Rust helper". "The Rust helper" gives its code rules.

Nothing installs or runs this binary yet. Targets still run the shell helper, until CL0 task 8 switches them. CL0 task 6 adds the write modes. Until then, `apply`, `confirm` and `reverse` are refused with exit 64 and the reason `this build has no write modes`.

## How it reads a fact

The facts, the forms of their arguments and values, and the parsers come from [crates/protocol](../protocol/README.md). This crate runs the programs, reads the files and passes their text to `protocol::parse`.

*   Programs run with `std::process::Command`, by the absolute path of the program table `protocol::tables::Program`. The environment is cleared, except `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`. No shell runs.
*   Files are opened and `stat`ed through `rustix`. An open file is read with `std::fs::File`, and folders are listed with `std::fs::read_dir`. `helper_checksum` opens `/usr/local/sbin/seawall-helper` with `openat2` and `RESOLVE_NO_SYMLINKS`, so a link at that path cannot be read. The shell helper's `sha256sum` follows the link.
*   Each value must have the fact's form and fit in 64 KiB, else the fact cannot be read.

A refusal prints `seawall-helper: <reason>` on stderr and exits 64. A fact that cannot be read prints `seawall-helper: cannot read <fact>: <reason>` on stderr and exits 1, with nothing on stdout.

## Files

*   [src/lib.rs](src/lib.rs): `parse_args`, which checks the words of a call in the shell helper's order, with `Command` and `Refusal`. It builds on every host.
*   [src/main.rs](src/main.rs): the thin binary. Off Linux, it prints `seawall-helper: Linux only` and exits 64.
*   [src/inspect.rs](src/inspect.rs): the 7 facts, behind the `Host` trait, so that the unit tests can use a fake machine.
*   [src/run.rs](src/run.rs): runs a program and captures its standard output.
*   [src/fsops.rs](src/fsops.rs): all file access of the read side. It reads a configuration file, expands an `Include` pattern of `sshd_config`, opens a file with no link on its path and lists the plan folders.
*   [tests/refused_input.rs](tests/refused_input.rs): the refused `inspect` cases of [helper/tests/refused_input.sh](../../helper/tests/refused_input.sh) and its mode cases, with the shell's reasons.
*   [tests/dependencies.rs](tests/dependencies.rs): fails when `helper` has a direct dependency other than `protocol`, `rustix`, `sha2` and `ed25519-dalek`.

`inspect.rs`, `run.rs` and `fsops.rs` are Linux only (`#[cfg(target_os = "linux")]`), and so are their unit tests and `tests/dependencies.rs`. `tests/refused_input.rs` and the tests of `lib.rs` run on every host.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p helper --locked
```

On macOS, this runs only the portable tests. The `ci` job runs the Linux-only tests on Linux. To check that the Linux code compiles on macOS, add the target with `rustup target add x86_64-unknown-linux-musl` and run:

```sh
cargo clippy -p helper --all-targets --locked --target x86_64-unknown-linux-musl -- -D warnings
```
