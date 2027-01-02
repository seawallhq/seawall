# crates/xtask

This crate is the build tool of the workspace. The program `xtask` builds the static helper `seawall-helper` for the two musl targets and runs its tests. It writes `helper/SHA256SUMS`, the SHA-256 sums of the two binaries, or compares the binaries with [helper/SHA256SUMS.release](../../helper/SHA256SUMS.release). The library of the crate tells the build script of [crates/gateway](../gateway/README.md) whether the sums belong to the sources.

The command `web-build` builds the page of [web/](../../web/README.md).

Six more commands serve the tests. `check-plan` says which steps and tests a change can affect, and `range-plan` says which parts of the test range. `range-digest` makes the digest of what a leg of the range uses, and `range-programs` builds the programs of the legs and checks them. `test-run` finds a test that runs twice, and `test-lines` counts the lines of tests and of the product.

For a release, `xtask` builds the command line `seawall` for Linux and macOS. It also writes the checksum file of a folder and compares two files.

"Reproducible builds" in "The Rust helper" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives the flags of the helper. [docs/reproducible-builds.md](../../docs/reproducible-builds.md) tells a person how to rebuild the command line and compare it.

`scripts/check.sh`, `range/up.sh`, `range/domain/up.sh`, `scripts/check-integration.sh` and `ci.yml` run `helper-build`, and `release.yml` runs `helper-build --check-release`. `scripts/check.sh` also runs `check-plan`, runs `cli-check` for Linux amd64 and starts its test binaries through `test-run`, and `ci.yml` runs `test-lines` on a pull request. `scripts/check-integration.sh` also runs `helper-test` for aarch64. [helper/install.md](../../helper/install.md) tells a person to build and check the binaries with `helper-build`.

## Commands

Run each command from the repository root:

```sh
cargo run --locked -p xtask -- helper-build [--target <triple>] [--check-release]
cargo run --locked -p xtask -- helper-test --target <triple>
cargo run --locked -p xtask -- web-build [--check]
cargo run --locked -p xtask -- cli-build --target <triple> [--release <name>]
cargo run --locked -p xtask -- cli-check --target <triple> [--release <name>]
cargo run --locked -p xtask -- sums <folder>
cargo run --locked -p xtask -- compare <file> <file>
cargo run --locked -p xtask -- test-lines <base>
```

Only `scripts/check.sh` calls `check-plan`, and `test-run` as the runner of cargo. Only `scripts/check-integration.sh` calls `range-plan`, and only `scripts/range-record.sh` calls `range-digest`. The job `programs` of `integration.yml` calls `range-programs make`, and `scripts/check-integration.sh` calls `range-programs take`:

```text
xtask check-plan <file of the crates> <file of the changed files>
xtask range-plan <file of the crates> <file of the changed files>
xtask range-digest <part> <cases> <file of the crates> <file of the tree> <file of the facts>
xtask range-programs make <set> <folder> <commit> <run>
xtask range-programs take <from> <folder> <commit> <run> <set>...
xtask test-run <ledger> <refuse|skip> [--only <file>] [--part <part>] <test binary> [<argument of the test binary>...]
```

`<triple>` is `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`. `cli-build` and `cli-check` also take `aarch64-apple-darwin` and `x86_64-apple-darwin`, on macOS only. `rust-toolchain.toml` lists both Linux targets, so rustup installs them with the toolchain. When rustup has not added them yet, add them by hand:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
```

### helper-build

`helper-build` builds `seawall-helper` for both targets in one run of cargo, which builds them side by side. With `--target`, it builds only that target. It runs this command from the repository root:

```sh
cargo build --locked -p helper --bin seawall-helper --profile helper --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl --target-dir <workspace>/target
```

`cargo` is the `cargo` on `PATH`, normally the rustup proxy, and not the `CARGO` variable that `cargo run` sets. "The toolchain" below says why. The explicit `--target-dir` keeps the outputs under `<workspace>/target`, whatever a `build.target-dir` setting says.

The profile `helper` of the root `Cargo.toml` inherits `release` and sets `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`.

`helper-build` first removes the program that an older build left in the output folder of each target. So a target that cargo did not build is an error. Then it copies each output to `target/helper/seawall-helper-x86_64` or `target/helper/seawall-helper-aarch64`. Cargo also uses `target/helper/` for the helper profile's build scripts, so that folder holds other files too. For each built target, `helper-build` prints its line on standard output, in `sha256sum` form:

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

For `aarch64-unknown-linux-musl`, `helper-test` also sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`, so the host needs `qemu-aarch64`. It leaves out the test `filter::tests::a_program_inherits_the_filter`, which sets a filter with the system call `seccomp`, because QEMU does not know that call. It also leaves out the tests of `crates/helper/tests/runner_only.rs`. They only read source text, so their result is the same on each target, and `scripts/check.sh` runs them. For `x86_64-unknown-linux-musl`, it sets no runner and leaves out no test.

On an `x86_64` Linux host, the packages `qemu-user` and `qemu-user-binfmt` give `qemu-aarch64` and the binfmt entry `/proc/sys/fs/binfmt_misc/qemu-aarch64`. Cargo starts the test binaries through the runner variable. `tests/binary.rs` of the helper starts the built aarch64 binary as a child process, and only the binfmt entry runs that one through `qemu-aarch64`.

`helper-test` runs on Linux only. On another host, it prints `xtask: helper-test runs on Linux only` and exits 1 before it starts `cargo`.

### check-plan

`check-plan` reads two files and prints which steps of `scripts/check.sh` a change can affect, and which test programs.

*   The file of the crates has one line of four fields for each crate: its name, its folder, its dependencies in the workspace, and its dependencies without the dev dependencies. Tabs separate the fields, and spaces separate the dependencies. `crate_graph` in [scripts/lib/crates.sh](../../scripts/lib/crates.sh) prints it.
*   The file of the changed files has one path on each line.

The output has these lines:

| Line | Meaning |
| --- | --- |
| `run <step>: <reason>` | The change can affect the step. |
| `skip <step>: <reason>` | The change cannot affect the step. |
| `program <crate>` | Run every test program of the crate. |
| `program <crate>/<program>` | Run this test program. |
| `everything: <reason>` | Run every step and every test. This line replaces the lines above. |
| `plan complete` | The last line. Without it, `scripts/check.sh` runs everything. |

A changed crate selects its own tests and those of each crate that depends on it. Build and dev dependencies count too. The table `READS` in [src/check_plan.rs](src/check_plan.rs) adds the files that a crate reads outside its folder. A `Shipped` row selects the dependent crates too, and a `Tests` row selects only the named test programs. A changed file that no rule names runs everything. A Markdown file in the folder of a crate counts only when a row names it.

The step `test-ranges` runs when a selected test program can use the feature `test-ranges`. The list `NO_RANGE_TESTS` names the programs that cannot use it. A test fails when the source of a listed program names the feature.

[CONTRIBUTING.md](../../CONTRIBUTING.md#a-file-that-a-crate-reads) says how to add a row. The test `each_file_that_a_crate_reads_has_a_rule` fails when a row is missing.

### range-plan

`range-plan` reads the same two files as `check-plan` and prints which parts of the test range a change can affect. A part is a set of range cases that run together or not at all. [AGENTS.md](../../AGENTS.md), "The integration check", lists the parts.

| Line | Meaning |
| --- | --- |
| `run <part>: <reason>` | The change can affect the part. |
| `leave <part>: <reason>` | The change cannot affect the part. |
| `everything: <reason>` | Run every part. This line replaces the lines above. |
| `range plan complete` | The last line. Without it, `scripts/check-integration.sh` runs every part. |

The rules are tables in [src/range_plan.rs](src/range_plan.rs). A part runs for a change of its programs and of each crate that they ship. Dev dependencies do not count, because the range runs no test of those crates. They count for the helper, because the part `aarch64` runs its tests. The table `READS` of `check-plan` gives the files that a crate reads outside its folder. A changed file that no rule names runs every part.

The output has no line for the part `domain`, and none for the cases. `scripts/check-integration.sh` has the rule for `domain` and the table of the cases. The test `each_input_of_the_range_has_a_rule` fails when a file that the range reads has no rule.

### range-digest

`range-digest` prints the inputs of one leg of the workflow `integration`, one on each line, and last `digest <SHA-256 of the lines before>`. It serves the record of a leg. Nothing uses it to decide whether a leg runs ([AGENTS.md](../../AGENTS.md), "The record of a leg").

| Argument | Meaning |
| --- | --- |
| `<part>` | `machines`, `aarch64` or `domain` |
| `<cases>` | The cases of a leg with machines, with a comma between them. Empty for every case, and for the other two parts |
| `<file of the crates>` | The same file as for `range-plan` |
| `<file of the tree>` | The output of `git ls-tree -r HEAD`. For `domain`, `scripts/range-record.sh` first removes the files that the domain range cannot read. A manifest stays, and so does a file that the build context of its containers names, such as `docs/install.md` |
| `<file of the facts>` | What is not in the commit, such as the version of the runner image. The lines go into the output as they are |

Each file of the tree counts, unless a rule leaves it out:

*   The rules of `range-plan` leave out the files that none of the parts of the leg reads. A file that no rule names counts for every leg.
*   The table `NEVER` in [src/range_digest.rs](src/range_digest.rs) names the scripts and the workflows that no leg starts. A new script or workflow counts until you add it there.
*   Each leg with machines builds the whole range test. So every file of its crates counts there, except their tests. A file outside them that the build reads (`READS`) counts too, also when `range-plan` gives it to one part.
*   In a leg with machines, the bytes of the two built helpers stand for `crates/helper/src/`. `range-digest` fails when `helper/SHA256SUMS` is missing or old.
*   The leg `aarch64` leaves out `range/`, `checks-library/` and the crates that the helper and `xtask` do not depend on. The manifest of every crate counts.

The test `no_leg_uses_what_the_rules_leave_out` fails when a script of the range or an action of the legs names a file of `NEVER`. The test `every_file_of_the_range_test_counts` takes the compiled files from the sources, and fails when one does not count for a leg with machines.

### range-programs

`make` builds a set of programs of the test range into `bin/` of a new folder. Next to them, it writes a list with the set, the commit, the run, the digest of `helper/SHA256SUMS`, and the SHA-256 of each program. The sets are `runner`, `host` and `machines` ([AGENTS.md](../../AGENTS.md), "The integration check"). `host` and `machines` need the output of `helper-build`, because the gateway holds the checksums of the helper.

`take` copies sets from the folder `<from>` into `bin/` of a new folder. It first makes each list again, from the bytes of the programs and from its own arguments and helper. When a list is not exactly the same, or a program is missing or is a symbolic link, it copies nothing and exits 1. It gives each copy the mode 0755, because an artifact keeps no mode.

### test-run

Cargo starts each test binary through `test-run`, which lists the tests of the binary and compares them with the ledger, a file that one run of `scripts/check.sh` creates and deletes. It adds the new tests to the ledger. Then it replaces itself with the test binary, so cargo gets the exit code of the tests.

The ledger has one line for each test: the package, the test binary and the test name, with a tab between them. The name of the binary has no hash, so the builds with and without a feature give the same line. The same test name in another binary or package is another test.

The mode says what happens to a test that the ledger already has:

*   `refuse`: the binary does not start. `test-run` prints `xtask: <package> <binary> <test> runs twice` for each of the first 10 tests, then the number of the others.
*   `skip`: the binary starts without these tests. It runs every test that the ledger does not have. In this mode, an argument for the test binary is a usage error.

With `--only <file>`, `test-run` starts only the test programs that the file lists. Each line is a `<crate>` or a `<crate>/<program>`. For another program, it prints `left out: <package> <binary>, the change cannot affect it` and exits 0. It then adds no test to the ledger, but it creates a missing ledger.

With `--part <part>`, `test-run` starts only the test programs of one part of a divided run: `tests-1`, `tests-2` or `tests-3`. The table `PARTS` in [src/test_run.rs](src/test_run.rs) names the crates of a part, and every other crate is in `tests-2`. `test-run` also lists the tests of a program that it does not start. It writes each one into the ledger with a fourth field, which is the part that runs the test, or `left-out` when `--only` leaves the program out. A test with a fourth field counts as known in both modes. So the steps `test-faults` and `test-ranges` leave out a test that another part runs. `scripts/check-parts.sh` compares the ledgers of the three parts.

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
4.  With `--check`, run the tests of `web/test/` that need no browser.
5.  Build the page into `web/dist.new/` with `node build.mjs`.
6.  With `--check`, run `web/test/browser.test.mjs`, which opens this build in the installed Chrome. Without a Chrome, the test says that it did not run, and with `CI` set it fails.
7.  With `--check`, copy the sources to `target/xtask/web-second/`, install the packages there too, and build again. Compare every file of the two builds.
8.  Rename `web/dist/` to `web/dist.old/` and `web/dist.new/` to `web/dist/`. Then remove `web/dist.old/`.
9.  Print `web/dist/SHA256SUMS` on standard output.

When a step before the rename fails, `web/dist/` stays as it was. When the second rename fails, `web-build` puts the old page back. When the two builds differ, the error names the files, and `target/xtask/web-second/` stays, so that you can compare them.

The second build installs its own packages. A link to the first `node_modules/` gives both builds the same package folder. The comparison then misses a folder name that got into the page.

When you stop only `xtask` with `kill`, its `npm` or `node` can still run and disturb the next `web-build`. If that one fails, wait until the old program ends. Then run `web-build` again.

### cli-build

`cli-build` builds `seawall` for one target and copies it to `target/seawall/seawall-<triple>`. It prints the checksum line of the program on standard output:

```text example
<64 lower-case hex>  seawall-<triple>
```

It runs this command from the repository root:

```sh
cargo build --locked -p cli --bin seawall --profile cli --target <triple> --target-dir <workspace>/target/xtask/cli-<hash>
```

Run `helper-build` first. The gateway embeds `helper/SHA256SUMS`. Without that file, or with the sums of other sources, the build fails and names the command. For a program with the page of `seawall web`, also run `web-build`. Without `web/dist/`, the build passes and the program has no page.

`--release <name>` compiles a release name into the program, and `seawall --version` prints it. The name has the form of a release tag, `v1.2.3`. `cli-build` does not check that the tag exists or that the source is the one of the tag.

After a build for Linux, `cli-build` reads the ELF headers. It fails when the program names a program interpreter or a shared library.

### cli-check

`cli-check` builds the program in this folder and in a copy of the source in `target/xtask/cli copy/other folder/`. The copy has the files that git tracks and the new files that git does not ignore. It also has the files that git ignores and the program embeds: the two generated files of `helper-build` and the page in `web/dist/`. git lists them all, so `cli-check` needs a git clone. It then makes these checks:

*   The two programs are equal byte for byte.
*   The program holds no path of this machine: the two source folders, the cargo home, the rustup home, the library folder of zig and the home folder. A folder behind a symbolic link counts under both names. A home folder with one part, such as `/root`, does not count, because Seawall names that folder itself. `/seawall` and `/cargo` do not count, because every program holds these names ("The flags").
*   When the program runs on this host, its `--version` prints the given release name. Without one, it prints `not a release build`.

After a pass, it prints the same line as `cli-build`. It never writes `target/seawall/`.

### sums and compare

`sums` writes `<folder>/SHA256SUMS` with one line for each file of the folder, sorted by name. `sha256sum -c` and `shasum -a 256 -c` read the file. `sums` refuses an empty folder, a subfolder and a symbolic link. It also refuses a name that is not UTF-8 or holds a backslash or a control character. A refusal leaves an existing `SHA256SUMS` as it is.

`compare` prints `equal: <SHA-256>` for two equal files. For different files, it prints both sizes, both checksums and the first different byte on standard error, and exits 1.

### Exit codes

| Code | When |
| --- | --- |
| 0 | The command succeeded. |
| 1 | A `cargo` run failed, an output is missing, a source changed during the build, the running `xtask` was built from other sources, a file cannot be read, written or locked, a `--check-release` line differs, or `helper-test` runs off Linux. In `cli-build` and `cli-check`: zig is missing or has another version, a macOS target is built off macOS or without an SDK, a Linux program is not static, or a check of `cli-check` fails. `sums` refused the folder, or the files of `compare` differ. In `web-build`: `npm` or `node` is missing or failed, the two builds differ, or a file cannot be read, written or renamed. In `test-run`: a test runs twice, the program is a doc test, or the test list, the ledger or the binary cannot be used. In `check-plan`: a file cannot be read, or a line of the crates has another form. In `range-digest`: the same, or a case is unknown, the facts are empty, or the helper is missing or old. In `test-lines`: `git` failed. |
| 2 | A usage error: no subcommand, an unknown subcommand or option, a repeated option, a missing or unknown triple, a missing `--target`, a release name of another form, or a missing or extra path. In `test-run`: a missing argument, an unknown mode, an unknown part, `--only` without a file, or an argument for the test binary in the mode `skip`. In `test-lines`: no base, or more than one. |

After `test-run` starts the test binary, the exit code is that of the binary.

Each failure prints one `xtask: <reason>` line on standard error, after the output of the program that it ran. A usage error also prints the usage. The standard output and standard error of a child `cargo`, `npm` or `node` go through to the caller.

## Why the bytes match on every host

`rust-lld` and the self-contained musl of the pinned toolchain link a static binary for both targets, on macOS as on Linux. On `x86_64`, the binary is a static PIE: `file` says `static-pie linked`. A static PIE loads no shared library, the same as a plain static binary. So `helper-build` runs the same on both systems, and the check `helper-compare` of `ci.yml` compares the two results.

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
*   `CARGO_INCREMENTAL` and `CARGO_BUILD_INCREMENTAL`. The child gets `CARGO_INCREMENTAL=0` instead, because an incremental build gives other bytes. That value also wins over `build.incremental` in a `.cargo/config.toml`.
*   Every `CARGO_TARGET_<TRIPLE>_LINKER`.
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

## The build of the command line

`cli-build` and `cli-check` use the rustc wrapper, the fixed metadata and the toolchain check of the helper, and remove the same variables. A Linux target also has the flags of the helper. This section gives what differs.

### The flags of a macOS target

*   `-C linker=rust-lld` and `-C linker-flavor=ld64.lld`: the linker of the Rust toolchain. Apple's linker writes the version of the SDK into the program.
*   `-C link-arg=-S`: no debug entries. Without it, `rust-lld` mixes the path of the toolchain folder into the `LC_UUID` of the program. `cli-check` cannot show that, because its two builds use one toolchain folder.
*   The two `--remap-path-prefix` flags of the helper.

`MACOSX_DEPLOYMENT_TARGET` is `11.0`. The program still names the version of libSystem that the SDK gives, so two macOS builds need the same SDK.

### The C compiler

The crate `ring` compiles C and assembly code. `zig cc` of zig 0.17.1 compiles it for all four targets, so the same clang runs on every host. `xtask` takes zig from `SEAWALL_ZIG`, else the first `zig` on `PATH`. It refuses another version before it builds. `zig version` and `zig env` have 60 seconds.

The `zig` that `xtask` finds can be the shim of a version manager, which chooses a zig for each folder. So `xtask` runs `zig env` once in the current folder and reads the path of the real program from `zig_exe`. The version check and every compile use that path.

`CC_<triple>` names the link `target/xtask/xtask-cc`, which leads to `xtask` itself. Started under that name, `xtask` is the C compiler of the build scripts. It runs `zig cc -target <zig target>` with the arguments that it got. It leaves out the `--target=` of the crate `cc`, which zig cannot read, and refuses the value of another target. `xtask` passes it the path of zig in `XTASK_ZIG` and the triple in `XTASK_CC_TARGET`.

### Folders and the lock

Cargo's outputs and the cache of zig are in `target/xtask/cli-<hash>/` of each source folder. `<hash>` covers what cargo cannot see, so a change to any of these starts an empty folder:

*   `SCHEME` in [src/main.rs](src/main.rs), the version of the metadata scheme. For macOS, no flag names the linker script, so only the folder shows a new `SCHEME`.
*   `CLI_SCHEME` in [src/cli.rs](src/cli.rs). A change to the arguments that the C compiler wrapper adds raises it in the same commit.
*   The zig version and the deployment target.
*   For a macOS target, the build number of the SDK, which `xcrun --sdk macosx --show-sdk-build-version` prints. `xcrun` has 60 seconds.

One run at a time builds the command line in a clone. A second run prints `xtask: waiting for another build of the command line` and waits for the lock `target/xtask/cli.lock`.

### More variables removed

These variables go too, because they can change the program:

*   `SEAWALL_RELEASE_TAG`. Only `--release` sets a release name.
*   Every `CARGO_*` except `CARGO_BUILD_JOBS`, `CARGO_HTTP_*`, `CARGO_NET_*` and `CARGO_TERM_*`. Cargo reads each of its settings from such a variable. The ones that stay choose the number of jobs, the network and the messages.
*   `CC`, `CFLAGS`, `CPPFLAGS`, `AR`, `ARFLAGS`, `RANLIB` and `RANLIBFLAGS`: alone, with `TARGET_` or `HOST_` before the name, and with each triple after it, written with `-` or `_`.
*   Other names that the crate `cc` reads: `CC_FORCE_DISABLE`, `CC_KNOWN_WRAPPER_CUSTOM`, `CC_SHELL_ESCAPED_FLAGS`, `CRATE_CC_NO_DEFAULTS` and `CROSS_COMPILE`.
*   Names that clang, zig or `xcrun` read: `CCC_OVERRIDE_OPTIONS`, `CLANG_NO_DEFAULT_CONFIG`, `COMPILER_PATH`, `CPATH`, `C_INCLUDE_PATH`, `GCC_EXEC_PREFIX`, `MACOSX_DEPLOYMENT_TARGET`, `RC_DEBUG_OPTIONS`, `RC_DEBUG_PREFIX_MAP`, `SDKROOT`, `SOURCE_DATE_EPOCH`, `TOOLCHAINS`, `ZIG_LIBC` and `ZIG_LIB_DIR`.
*   Names that the build scripts of the libraries read: `ICU4X_DATA_DIR`, `LIBC_CI`, every `RUST_LIBC_UNSTABLE_*`, `RING_PREGENERATE_ASM`, `RUSTC_BOOTSTRAP` and `RUSTC_STAGE`.

`cli-check` cannot find a name that is missing here, because both of its builds have the same environment. `DEVELOPER_DIR` stays, so a person can choose the Xcode.

The caller's rustc wrapper does not run in these builds. A shared cache such as sccache can give the second build the output of the first. The comparison then proves nothing.

## Files

*   [Cargo.toml](Cargo.toml): the package `xtask`, not published, with `sha2` as its only dependency.
*   [no-comment.ld](no-comment.ld): the linker script that drops the `.comment` section. `xtask` passes a copy of it under `target/xtask/`.
*   [src/lib.rs](src/lib.rs): the library, with the SHA-256 in hex form.
*   [src/inputs.rs](src/inputs.rs): the inputs of the helper, their digest, and the verdict on `helper/SHA256SUMS`: fresh, missing or old.
*   [src/main.rs](src/main.rs): the arguments, the build of the helper, what both builds share, and the rustc wrapper of the child `cargo`. The pure parts have unit tests in the same file, and the parts that run `cargo` and rustc stay thin.
*   [src/check_plan.rs](src/check_plan.rs): `check-plan`, with the rules in tables. It is part of the library, so its test can use the reader of [src/inputs.rs](src/inputs.rs).
*   [src/range_plan.rs](src/range_plan.rs): `range-plan`, with its rules in tables. It takes the crates and `READS` from `check_plan.rs`.
*   [src/programs.rs](src/programs.rs): `range-programs`, and the builds of `seawall-range-test --build`.
*   [src/range_digest.rs](src/range_digest.rs): `range-digest`, with the rules for the files that no leg reads.
*   [src/test_run.rs](src/test_run.rs): `test-run`.
*   [src/test_lines.rs](src/test_lines.rs): `test-lines`.
*   [src/web.rs](src/web.rs): the command `web-build`, with unit tests for the comparison, the copy and the rename.
*   [src/cli.rs](src/cli.rs): `cli-build` and `cli-check`, the search for zig, the C compiler wrapper and the lock. Its tests use stand-ins for zig and cargo.
*   [src/files.rs](src/files.rs): `sums`, `compare` and the copy of the source for `cli-check`.
*   [tests/cc_wrapper.rs](tests/cc_wrapper.rs): starts `xtask` through a link, as a build script starts its C compiler.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p xtask --locked
```

`scripts/tests/test_check_twice.sh` checks that `scripts/check.sh` uses `test-run`, and `scripts/tests/test_check_select.sh` checks that it follows `check-plan`. `scripts/tests/test_check_parts.sh` checks a divided run. `scripts/tests/test_check_integration.sh` checks what `scripts/check-integration.sh` does with a `range-plan`.
