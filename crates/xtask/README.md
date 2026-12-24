# crates/xtask

This crate is the build tool of the workspace. The program `xtask` builds the static helper `seawall-helper` for the two musl targets and runs its tests. It writes `helper/SHA256SUMS`, the SHA-256 sums of the two binaries, or compares the binaries with [helper/SHA256SUMS.release](../../helper/SHA256SUMS.release). The library of the crate tells the build script of [crates/gateway](../gateway/README.md) whether the sums belong to the sources.

The command `web-build` builds the page of [web/](../../web/README.md).

Two more commands serve the tests of the workspace. `test-run` finds a test that runs twice, and `test-lines` counts the lines of tests and of the product.

"Reproducible builds" in "The Rust helper" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives the flags.

`scripts/check.sh`, `range/up.sh`, `range/domain/up.sh` and `ci.yml` run `helper-build`, and `release.yml` runs `helper-build --check-release`. `scripts/check.sh` also starts its test binaries through `test-run`, and `ci.yml` runs `test-lines` on a pull request. `scripts/check-integration.sh` runs `helper-test` for aarch64 before the range starts. [helper/install.md](../../helper/install.md) tells a person to build and check the binaries with `helper-build`.

## Commands

Run each command from the repository root:

```sh
cargo run --locked -p xtask -- helper-build [--target <triple>] [--check-release]
cargo run --locked -p xtask -- helper-test --target <triple>
cargo run --locked -p xtask -- web-build [--check]
cargo run --locked -p xtask -- test-lines <base>
```

Only `scripts/check.sh` calls `test-run`, as the runner of cargo:

```text
xtask test-run <ledger> <refuse|skip> <test binary> [<argument of the test binary>...]
```

`<triple>` is `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`. `rust-toolchain.toml` lists both targets, so rustup installs them with the toolchain. When rustup has not added them yet, add them by hand:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
```

### helper-build

`helper-build` builds `seawall-helper` for each target: x86_64 first, then aarch64. With `--target`, it builds only that target. For each target, it runs this command from the repository root:

```sh
cargo build --locked -p helper --bin seawall-helper --profile helper --target <triple> --target-dir <workspace>/target
```

`cargo` is the `cargo` on `PATH`, normally the rustup proxy, and not the `CARGO` variable that `cargo run` sets. "The toolchain" below says why. The explicit `--target-dir` keeps the outputs under `<workspace>/target`, whatever a `build.target-dir` setting says.

The profile `helper` of the root `Cargo.toml` inherits `release` and sets `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`.

`helper-build` copies each output to `target/helper/seawall-helper-x86_64` or `target/helper/seawall-helper-aarch64`. Cargo also uses `target/helper/` for the helper profile's build scripts, so that folder holds other files too. For each built target, `helper-build` prints its line on standard output, in `sha256sum` form:

```text example
<64 lower-case hex>  seawall-helper-x86_64
```

What happens next depends on the options:

*   With no option, `helper-build` writes `helper/SHA256SUMS` and `helper/SHA256SUMS.inputs`, as "The generated files" says.
*   With `--target` alone, it writes neither file, because it knows the line of one target only.
*   With `--check-release`, it compares the build with `helper/SHA256SUMS.release`, which it never writes. Without `--target`, the file must be exactly the two lines of the build. With `--target`, the line of that target must be one of the file's lines, word for word. When a line differs, it writes nothing. When everything matches and `--target` is absent, it then writes the two generated files, because the build of the tool needs them.

For each target whose line differs, `--check-release` prints this line on standard error:

```text example
xtask: the SHA-256 of seawall-helper-<arch> is <hex>, helper/SHA256SUMS.release says <hex or "no line">
```

When both lines match but the file holds more, `--check-release` prints `xtask: helper/SHA256SUMS.release is not exactly the 2 lines of the build`.

#### The generated files

Git ignores both files:

*   `helper/SHA256SUMS` has exactly two lines, x86_64 first, each ending in a newline. The gateway, the executor and the tests embed it.
*   `helper/SHA256SUMS.inputs` has one line: the digest of the sources that the sums were built from.

The digest covers `Cargo.lock`, `Cargo.toml`, `rust-toolchain.toml` and every file below `crates/helper`, `crates/protocol` and `crates/xtask`. Markdown files and names that start with a dot stay out. A symbolic link among the inputs is an error. The digest holds the relative path, the length and the bytes of each file, and no time or mode. So a copy of the tree gives the same value. `ci.yml` has the same list of inputs, and a test compares the two.

`helper-build` computes the digest before and after the build. When a source changed in between, it writes neither file and exits 1.

The build settings are part of the program `xtask`, so the program embeds the files of `crates/xtask` that it was compiled from. Before the build, `helper-build` compares them with the tree. A file can differ because it changed while the run waited for another one. `helper-build` then prints `xtask: the running xtask was built from another <file>: run helper-build again` and exits 1. The next `cargo run` compiles the changed program first. If the same line comes back, the file has an old modification time, and cargo did not see the change. In that case, run `touch <file>` and then `helper-build`.

`helper-build` writes each file to a `.new` file first and then renames it. When the sums change, it removes the old digest before it replaces them and writes the new digest last. So after a run that was cut short, the build of the gateway takes the sums as old. A file that already has the right text stays untouched, so cargo does not rebuild the crates that embed it.

One `helper-build` runs at a time in a folder. It holds a lock on `target/xtask/helper-build.lock`, and a second run prints `xtask: another helper-build is running, waiting for it`.

### helper-test

`helper-test` runs the tests of the helper for one target. It uses the profile `helper`, so the tests run on the binary as it ships:

```sh
cargo test --locked -p helper --profile helper --target <triple> --target-dir <workspace>/target
```

For `aarch64-unknown-linux-musl`, `helper-test` also sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`, so the host needs `qemu-aarch64`. For `x86_64-unknown-linux-musl`, it sets no runner.

On an `x86_64` Linux host, the packages `qemu-user` and `qemu-user-binfmt` give `qemu-aarch64` and the binfmt entry `/proc/sys/fs/binfmt_misc/qemu-aarch64`. Cargo starts the test binaries through the runner variable. `tests/binary.rs` of the helper starts the built aarch64 binary as a child process, and only the binfmt entry runs that one through `qemu-aarch64`.

`helper-test` runs on Linux only. On another host, it prints `xtask: helper-test runs on Linux only` and exits 1 before it starts `cargo`.

### test-run

Cargo starts each test binary through `test-run`, which lists the tests of the binary and compares them with the ledger, a file that one run of `scripts/check.sh` creates and deletes. It adds the new tests to the ledger. Then it replaces itself with the test binary, so cargo gets the exit code of the tests.

The ledger has one line for each test: the package, the test binary and the test name, with a tab between them. The name of the binary has no hash, so the builds with and without a feature give the same line. The same test name in another binary or package is another test.

The mode says what happens to a test that the ledger already has:

*   `refuse`: the binary does not start. `test-run` prints `xtask: <package> <binary> <test> runs twice` for each of the first 10 tests, then the number of the others.
*   `skip`: the binary starts without these tests. It runs every test that the ledger does not have. In this mode, an argument for the test binary is a usage error.

`test-run` refuses a doc test, because cargo gives its program no name to count by. Write a `#[test]` instead.

### test-lines

`test-lines` counts lines at the commit `<base>` and at `HEAD`, and prints a Markdown table with the rows "Tests" and "Product". Blank lines and comments count. Changes that are not committed do not.

*   Tests: the `.rs` files in the folder `tests` of a crate, the files `tests.rs` and `testing.rs` in `src`, each item under `#[cfg(test)]` or `#[cfg(all(test, ...))]`, the crates `range-test` and `range-stubs`, and the `.sh` files of `scripts/tests/` and `range/`.
*   Product: every other `.rs` line of `crates/`.
*   Neither: this crate, fixtures, documents and the other scripts.

### web-build

`web-build` builds the page into `web/dist/`. It needs `node` and `npm` on `PATH`, and no other command of `xtask` does. [web/README.md](../../web/README.md) describes the page, its checks and the form of its `SHA256SUMS`. `scripts/check.sh` runs `web-build --check`.

It does these steps in order:

1.  Take the lock `target/xtask/web.lock`. When another `web-build` of the same worktree holds it, print `xtask: waiting for another web-build` and wait.
2.  Remove `web/dist.new/` and `web/dist.old/`, which a run that was stopped can leave behind.
3.  Install the packages in `web/` with `npm ci --ignore-scripts`.
4.  With `--check`, run the tests of `web/test/build.test.mjs` and `web/test/session.test.mjs`.
5.  Build the page into `web/dist.new/` with `node build.mjs`.
6.  With `--check`, copy the sources to `target/xtask/web-second/`, install the packages there too, and build again. Compare every file of the two builds.
7.  Rename `web/dist/` to `web/dist.old/` and `web/dist.new/` to `web/dist/`. Then remove `web/dist.old/`.
8.  Print `web/dist/SHA256SUMS` on standard output.

When a step before the rename fails, `web/dist/` stays as it was. When the second rename fails, `web-build` puts the old page back. When the two builds differ, the error names the files, and `target/xtask/web-second/` stays, so that you can compare them.

The second build installs its own packages. A link to the first `node_modules/` gives both builds the same package folder. The comparison then misses a folder name that got into the page.

When you stop only `xtask` with `kill`, its `npm` or `node` can still run and disturb the next `web-build`. If that one fails, wait until the old program ends. Then run `web-build` again.

### Exit codes

| Code | When |
| --- | --- |
| 0 | The command succeeded. |
| 1 | A `cargo` run failed, an output is missing, a source changed during the build, the running `xtask` was built from other sources, a file cannot be read, written or locked, a `--check-release` line differs, or `helper-test` runs off Linux. In `web-build`: `npm` or `node` is missing or failed, the two builds differ, or a file cannot be read, written or renamed. In `test-run`: a test runs twice, the program is a doc test, or the test list, the ledger or the binary cannot be used. In `test-lines`: `git` failed. |
| 2 | A usage error: no subcommand, an unknown subcommand or option, a repeated option, a missing or unknown triple, or `helper-test` without `--target`. In `test-run`: a missing argument, an unknown mode, or an argument for the test binary in the mode `skip`. In `test-lines`: no base, or more than one. |

After `test-run` starts the test binary, the exit code is that of the binary.

Each failure prints one `xtask: <reason>` line on standard error, after the output of the program that it ran. A usage error also prints the usage. The standard output and standard error of a child `cargo`, `npm` or `node` go through to the caller.

## Why the bytes match on every host

`rust-lld` and the self-contained musl of the pinned toolchain link a static binary for both targets, on macOS as on Linux. On `x86_64`, the binary is a static PIE: `file` says `static-pie linked`. A static PIE loads no shared library, the same as a plain static binary. So `helper-build` runs the same on both systems, and the check `helper-sums` of `ci.yml` compares the two results.

With only the static flags, each build host gave other bytes, whatever the folder of the clone. Two causes made the difference, and the next sections remove both:

*   The `.comment` section, where `rust-lld` writes its version and the source of its build. The text and its length differ between macOS and Linux, so every byte after the section moves. "The flags" drops the section.
*   The `-C metadata` value that cargo gives each crate, which mixes in the host triple through the build scripts. "The fixed metadata" replaces it.

The paths of the cargo home and the toolchain are no cause. The paths in the binary start with `/rustc/<commit>/`, `/cargo/registry/` or `/checkout/`, and they come from the prebuilt standard library, the same on every host.

## The flags

The child `cargo` gets `CARGO_ENCODED_RUSTFLAGS` with the flags of "Reproducible builds":

*   `-C target-feature=+crt-static`: a static binary with no shared library.
*   `-C linker=rust-lld`: the linker of the toolchain, so the build needs no C toolchain.
*   `-C link-arg=-T<workspace>/target/xtask/no-comment-<hash>.ld`: a copy of the linker script [no-comment.ld](no-comment.ld), which drops the `.comment` section. `rust-lld` writes its version and source into that section, and the text differs between the `rust-lld` of macOS and of Linux. "Rebuilds after a change" below says why the flag names a copy.
*   `--remap-path-prefix=<workspace>=/seawall`: the folder of the clone does not reach the binary.
*   `--remap-path-prefix=<cargo home>=/cargo`: the cargo home does not reach the binary.

`<cargo home>` is `CARGO_HOME` when it is set, else `$HOME/.cargo`. `xtask` joins a relative `CARGO_HOME`, such as `.cargo`, onto the current folder, as cargo does. The remap then matches the paths that rustc sees. The child `cargo` gets that absolute path as its `CARGO_HOME`, because it runs from the repository root. `<workspace>` is the repository root. `xtask` takes it from the `CARGO_MANIFEST_DIR` that `cargo run` sets when `xtask` starts, so a moved clone gives its new folder. Without that variable, `xtask` exits 1. It removes the `..` parts of the path by hand. It resolves no symbolic link, so the path is the one that cargo passes to rustc. On macOS, `/tmp` and `/var` are links, and a resolved path does not match the one that cargo passes.

The encoded form separates the flags with the 0x1f byte. A folder whose name holds a space stays one flag, where `RUSTFLAGS` splits it. `helper-build` and `helper-test` build this environment with one function, so the flags live in one place.

### The fixed metadata

Cargo passes each crate a `-C metadata` hash, and rustc derives the symbol names from it. The symbol names decide the order of the code and the strings in the helper. `libc` and `rustix` have build scripts. Their hash, and the hash of every crate that depends on them, mixes in the hash of the build script. Cargo builds the build script for the host and hashes the host triple, so each build host gives other bytes. Cargo issue 8140 tracks this.

So `xtask` sets itself as `RUSTC_WRAPPER` of the child `cargo`. For each crate built with `--target`, the wrapper replaces the value of `-C metadata` with the first 16 hex digits of a SHA-256. The hash covers these values:

*   the version of the scheme, `SCHEME` in [src/main.rs](src/main.rs)
*   the package name and version, the target, the crate name and the crate types
*   `--test` and the `--emit` values
*   the enabled features, sorted
*   every `-C` value, sorted, such as `opt-level`, `panic`, `debuginfo`, `lto` and `codegen-units`

So two builds of one crate that differ in their features or codegen settings never share a value, as with cargo's own value. `cargo test --profile helper` builds some crates twice, with `panic=abort` for the binary and `panic=unwind` for the tests. Each build gets its own value. Five `-C` values stay out of the hash: `metadata` and `extra-filename`, and `incremental`, `link-arg` and `link-args`, which hold paths of the build host. The wrapper keeps `-C extra-filename`, which names the outputs of cargo. Build scripts and every other rustc run keep their arguments.

### Rebuilds after a change

Cargo rebuilds a crate when its flags change, but it does not read the linker script or the code of the wrapper. So `xtask` copies the linker script to `target/xtask/no-comment-<hash>.ld` and passes the copy in the `-T` flag. `<hash>` is the first 16 hex digits of a SHA-256 of `SCHEME` and of the script. A change to the script, or a new `SCHEME`, gives a new flag, and cargo rebuilds every crate of the helper. A change to the metadata scheme of the wrapper raises `SCHEME` in the same commit.

### The toolchain

`cargo +<toolchain> run` sets `RUSTUP_TOOLCHAIN` and `CARGO` to that toolchain. `xtask` removes both from the child `cargo` and runs the `cargo` on `PATH` from the repository root. The rustup proxy then takes the toolchain from [rust-toolchain.toml](../../rust-toolchain.toml). `xtask` also passes the `channel` of that file to its wrapper in `XTASK_TOOLCHAIN`. Cargo runs `rustc -vV` through the wrapper before it builds. When the `release` line differs from the channel, the wrapper prints `xtask: rustc is <release>, rust-toolchain.toml pins <channel>` and cargo fails. A `rustup override` of the folder, which rustup puts before the file, then stops the build too.

### Variables removed and kept

`xtask` removes these variables from the environment of the child `cargo`, so that no outside variable changes the bytes:

*   `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` and every `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`. Cargo already ignores them once `CARGO_ENCODED_RUSTFLAGS` is set, so their removal only keeps the environment plain.
*   Every `CARGO_PROFILE_HELPER_*` and `CARGO_PROFILE_RELEASE_*` variable. The profile `helper` inherits `release`, so a variable such as `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS` reaches the helper build when it is set.
*   `CARGO_INCREMENTAL` and every `CARGO_TARGET_<TRIPLE>_LINKER`.
*   `RUSTC`, `CARGO_BUILD_RUSTC`, `RUSTC_WORKSPACE_WRAPPER` and `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`.
*   `RUSTC_WRAPPER` and `CARGO_BUILD_RUSTC_WRAPPER`. The child gets `xtask` as its `RUSTC_WRAPPER` instead.
*   `CARGO_TARGET_DIR` and `CARGO_BUILD_TARGET_DIR`. The explicit `--target-dir` wins anyway, so their removal only keeps the environment plain.
*   `RUSTUP_TOOLCHAIN` and `CARGO`, so that `rust-toolchain.toml` picks the toolchain.

The caller's wrapper still runs. `xtask` passes the value of `RUSTC_WRAPPER`, else of `CARGO_BUILD_RUSTC_WRAPPER`, to its wrapper in `XTASK_INNER_RUSTC_WRAPPER`, and its wrapper runs rustc through it. `ci.yml` sets `RUSTC_WRAPPER` to `sccache`. It caches by the full rustc arguments, after the metadata change, and gives the same bytes. The job `helper-build` of `ci.yml` builds without it.

### Settings that still change the bytes

A `.cargo/config.toml` in a parent folder of the clone, or in the cargo home, can still change the bytes through these settings:

*   `[profile.helper]` or `[profile.release]`
*   `target.<triple>.linker`
*   `build.rustc-wrapper` and `build.rustc`

Its `rustflags` settings cannot, because Cargo uses `CARGO_ENCODED_RUSTFLAGS` before any of them. Its `build.target-dir` cannot move the outputs, because of the explicit `--target-dir`. The comparison of two builds assumes that no such file sets these settings.

## Files

*   [Cargo.toml](Cargo.toml): the package `xtask`, not published, with `sha2` as its only dependency.
*   [no-comment.ld](no-comment.ld): the linker script that drops the `.comment` section. `xtask` passes a copy of it under `target/xtask/`.
*   [src/lib.rs](src/lib.rs): the library, with the SHA-256 in hex form.
*   [src/inputs.rs](src/inputs.rs): the inputs of the helper, their digest, and the verdict on `helper/SHA256SUMS`: fresh, missing or old.
*   [src/main.rs](src/main.rs): the program, and the rustc wrapper of the child `cargo`. The pure parts have unit tests in the same file, and the parts that run `cargo` and rustc stay thin.
*   [src/test_run.rs](src/test_run.rs): `test-run`.
*   [src/test_lines.rs](src/test_lines.rs): `test-lines`.
*   [src/web.rs](src/web.rs): the command `web-build`, with unit tests for the comparison, the copy and the rename.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p xtask --locked
```

`scripts/tests/test_check_twice.sh` checks that `scripts/check.sh` uses `test-run`.
