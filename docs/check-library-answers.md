# Check library answers

This page records the answers of the check library's assumptions, from the design [docs/designs/check_library.md](designs/check_library.md), section [Assumptions](designs/check_library.md#assumptions). Each answer says whether the assumption holds and gives the commands and output behind it. CL0 task 1 (TEST-2355) wrote the first answers on 2026-12-18 (UTC), from these runs:

*   The start check: `git log` on `main` at `572dee0b02255b64f5799dab60a32ae0f26428dc`.
*   A trial build on the build machine, an Apple silicon Mac (`Darwin arm64`, macOS 27.2.1).
*   A trial run on the GitHub-hosted runner `ubuntu-26.04`, image version `20261214.36.1`: [run 50412638081](https://github.com/seawallhq/seawall/actions/runs/50412638081) of a temporary workflow on the task branch. The task deleted the workflow before its review, so it never reached `main`.

The helper crate does not exist yet, so both trials build a throwaway crate in place of the helper. Its `main` prints `trial <arch>`. Its one integration test starts the built binary as a child process and checks that line, as `tests/binary.rs` of the helper will. The crate uses the pinned toolchain, Rust 1.100.1, and the settings of "Reproducible builds" in the design:

*   The release profile has `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`.
*   `RUSTFLAGS` is `-C target-feature=+crt-static -C linker=rust-lld`.

Each later milestone adds the answers it settles to this page (rule AN1 of the design).

## Start check

CL0 relies on these M2 deliverables. Each one is on `main`. For a file, the commit is the one that added it (`git log --diff-filter=A`). For a command, the commit is the merge commit of the task that added it.

| Deliverable | Path | Commit | Task |
| --- | --- | --- | --- |
| Gateway recovery at start | `crates/gateway/src/recover.rs` | `5653113078c5cde562f3dbc355f1861df80781bc` | TEST-2347 |
| `stop` and `resume` in the gateway | `crates/gateway/src/main.rs` | `5653113078c5cde562f3dbc355f1861df80781bc` | TEST-2347 |
| `seawall stop` and `seawall resume` | `crates/cli/src/fix.rs`, moved to `crates/cli/src/commands/control.rs` | `52712fab4eaf93bc550238860ac9f2707b08fad4` | TEST-2348 |
| The retest service | `packaging/seawall-retest.service` | `86cfa6cb1caaee50e31832b1962dce039a2f2140` | TEST-2349 |
| The retest timer | `packaging/seawall-retest.timer` | `86cfa6cb1caaee50e31832b1962dce039a2f2140` | TEST-2349 |
| `seawall uninstall` | `crates/cli/src/commands/uninstall.rs` | `86cfa6cb1caaee50e31832b1962dce039a2f2140` | TEST-2349 |
| M2's range test | `range/test-m2.sh` | `572dee0b02255b64f5799dab60a32ae0f26428dc` | TEST-2350 |
| M1's range test | `range/test-m1.sh` | `e1616e6d5eb59314c4d40113ce92d1410be2f7cf` | TEST-2341 |

`git merge-base --is-ancestor <commit> origin/main` exits 0 for each commit, and `git show --stat <commit>` lists the path of its row. No deliverable is missing, so CL0 can start.

## A14

A14 holds. M2's range test is `range/test-m2.sh`, and it comes after M1's `range/test-m1.sh`:

```text
$ git log origin/main --diff-filter=A --format='%H %s' -- range/test-m2.sh
572dee0b02255b64f5799dab60a32ae0f26428dc M2-G: M2 range test and pass condition (TEST-2350) (#41)
$ git log origin/main --diff-filter=A --format='%H %s' -- range/test-m1.sh
e1616e6d5eb59314c4d40113ce92d1410be2f7cf M1-E: M1 range test and the integration workflow (TEST-2341) (#31)
```

The three designs use that name, so no document needs a change. M2's range test passed unchanged with the Rust helper in CL0's range runs, see "The range" under "CL0 pass condition".

## A6

A6 holds on macOS and on Linux. `rust-lld` and the self-contained musl of Rust 1.100.1 link a static binary for both musl targets. On `x86_64`, the binary is a static PIE: `file` says `static-pie linked`. A static PIE loads no shared library, the same as a plain static binary.

So the `helper-build` step of `scripts/check.sh` can run the same on both systems. It does not need the `cargo check` branch of "macOS and A6" in the design.

On macOS, `rustup target add --toolchain 1.100.1 x86_64-unknown-linux-musl aarch64-unknown-linux-musl` added the targets. Then `cargo build --release --target <triple>` ran for each target and exited 0:

```text
$ RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" cargo build --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 1.34s
$ RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 1.23s
$ file target/x86_64-unknown-linux-musl/release/trial
target/x86_64-unknown-linux-musl/release/trial: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped
$ file target/aarch64-unknown-linux-musl/release/trial
target/aarch64-unknown-linux-musl/release/trial: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
```

On the runner, the workflow installed rustup 1.29.4 at the checksum that `.github/workflows/integration.yml` pins, and the toolchain with both targets. It ran the same two builds with the same `RUSTFLAGS`. Both exited 0:

```text
== x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 1.71s
target/x86_64-unknown-linux-musl/release/trial: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped
4911216237aebeef8d3350a4c2df14cbde1d668381c800977919b1648d896bb7  target/x86_64-unknown-linux-musl/release/trial
== aarch64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 1.73s
target/aarch64-unknown-linux-musl/release/trial: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
e50998a2bb5797779135d44c572249f0bc574a4a604487f3d7be137e452bafb4  target/aarch64-unknown-linux-musl/release/trial
```

The `x86_64` binary ran on the runner and printed `trial x86_64`.

The trial builds have different SHA-256 sums on macOS and on the runner. The trial does not set the `--remap-path-prefix` flags of "Reproducible builds", so its bytes hold the build folders.

CL0 task 11 ran the byte comparison of `helper-build --check` in two folders with the real helper. Both folders gave the sums of `helper/SHA256SUMS`, so A6 holds for the helper as it held for the trial. The runs are in "Two folders" under "CL0 pass condition".

### The helper's bytes on each host

CL0 task 7 built the real helper with `cargo run --locked -p xtask -- helper-build`, with the flags of "Reproducible builds". The first build gave other bytes on each host. The folder of the clone did not change them:

| Host | Folder | `seawall-helper-x86_64` | `seawall-helper-aarch64` |
| --- | --- | --- | --- |
| macOS, aarch64 | the task's worktree | `f839b99f…8377` | `00df777d…0398` |
| macOS, aarch64 | a copy at another path | `f839b99f…8377` | `00df777d…0398` |
| Linux, aarch64, the `rust:1.100.1` container | a copy at another path | `33cdcfda…576c` | `331b8b45…1d54` |

A comparison of the binaries of macOS and Linux found two causes:

*   The `.comment` section. `rust-lld` writes `Linker: LLD 23.1.5` into it, with the source of its build. The `rust-lld` of macOS writes `(https://github.com/rust-lang/llvm-project.git 0a5579eb…)`, and the one of Linux writes `(/checkout/src/llvm-project/llvm 0a5579eb…)`. The length differs too, so every byte after the section moves.
*   The `-C metadata` value of cargo. We repeated the build with `-C save-temps` on both hosts and compared the object files. Eight crates have no build script in their dependencies. They gave the same object file and the same cargo hash on both hosts: `bitflags`, `block-buffer`, `cfg-if`, `const-oid`, `crypto-common`, `digest`, `hybrid-array` and `typenum`. `libc` and `rustix` have build scripts. They and the crates that depend on them, `cpufeatures`, `sha2`, `protocol` and `helper`, gave another hash and another object file. Cargo builds a build script for the host, and the hash of a host unit holds the `host:` line of `rustc -vV`. The hash of a crate mixes in the hashes of its build script and its dependencies (cargo issue 8140, still open in Rust 1.100.1). rustc derives the symbol names from that hash, and the names decide the order of the code and the strings in the helper. The stripped binary has no symbol names, but the order of its code and strings differed.

The paths of the cargo home and the toolchain were not a cause. `strings` shows no path of the build host. The paths in the binary start with `/rustc/<commit>/`, `/cargo/registry/` or `/checkout/`, and they come from the prebuilt standard library, the same on both hosts.

The fix is in the fixed build settings of `xtask`, see [crates/xtask/README.md](../crates/xtask/README.md):

*   The flag `-C link-arg=-T<workspace>/target/xtask/no-comment-<hash>.ld` adds a linker script that drops the `.comment` section. The flag names a copy of `crates/xtask/no-comment.ld`. `<hash>` covers the script and the version of the metadata scheme, so cargo rebuilds after a change to either.
*   `xtask` is the `RUSTC_WRAPPER` of the child `cargo`. For each crate built with `--target`, it replaces the `-C metadata` value with a fixed hash. The hash covers the scheme version, the package name and version, the crate name, the crate types and the target. It also covers `--test`, the `--emit` values, the enabled features and the `-C` values that hold no host path, such as `opt-level` and `panic`. The caller's own wrapper, such as `sccache`, still runs inside it.

The first version of the fixed hash left out the features and the `-C` values. The code review of the task added them, so the bytes changed. With the fix, each host gives the same bytes. Each run started from an empty `target` folder:

| Host | Folder | `seawall-helper-x86_64` | `seawall-helper-aarch64` |
| --- | --- | --- | --- |
| macOS, aarch64 | the task's worktree | `37d8f30b…f0e2` | `ddffacba…9b57` |
| Linux, aarch64, the `rust:1.100.1` container | a copy at another path, cargo home `/usr/local/cargo` | `37d8f30b…f0e2` | `ddffacba…9b57` |
| Linux, aarch64, the `rust:1.100.1` container | a copy at another path, a normal user, another cargo home | `37d8f30b…f0e2` | `ddffacba…9b57` |
| Linux, x86_64, the GitHub-hosted runner `ubuntu-26.04`, image version 20261214.36.1 | the runner's checkout, cargo home `~/.cargo` | `37d8f30b…f0e2` | `ddffacba…9b57` |

The full sums are in [helper/SHA256SUMS](../helper/SHA256SUMS):

```text
37d8f30b6f0492831f2d1cd602538aad3eb4fdb052fb50e0c5d6ee407b3bf0e2  seawall-helper-x86_64
ddffacba9c9ef401e71351c099314cf8812701c28d16e21e2c5e9d54db129b57  seawall-helper-aarch64
```

x86_64 Linux is the host of `ci.yml` and the `integration` job. Docker on the task's Mac has no amd64 emulation, so a temporary workflow ran the check there, on `ubuntu-26.04`. It installed rustup 1.29.4 at the checksum that `.github/workflows/integration.yml` pins, then ran `cargo run --locked -p xtask -- helper-build --check`. The run is 50446440022, on 2026-12-19, and it exited 0. `sha256sum` printed the two sums of the file above. The task deleted the workflow in its next commit. From CL0 task 8 on, `scripts/check.sh` runs `helper-build --check` in every `ci` run.

## A7

A7 holds. `qemu-aarch64` from the runner's packages ran the aarch64 test. The binfmt entry let the test start the aarch64 binary as a child process.

The workflow installed `qemu-user` and `qemu-user-binfmt` with `apt-get install`. It printed their versions and the binfmt entries after the install:

```text
$ dpkg-query -W qemu-user qemu-user-binfmt
qemu-user	1:10.2.1+ds-1ubuntu3.4
qemu-user-binfmt	1:10.2.1+ds-1ubuntu3.4
$ qemu-aarch64 --version
qemu-aarch64 version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)
$ ls /proc/sys/fs/binfmt_misc/
llvm-20-runtime.binfmt
llvm-21-runtime.binfmt
llvm-22-runtime.binfmt
python3.14
qemu-aarch64
qemu-aarch64_be
...
```

The list goes on with the entries of the other QEMU architectures.

Then it ran the test with `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64` and the same `RUSTFLAGS` as the builds:

```text
$ cargo test --release --target aarch64-unknown-linux-musl
     Running tests/binary.rs (...)
test the_binary_runs ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
$ target/aarch64-unknown-linux-musl/release/trial
trial aarch64
```

The last command ran the binary directly, not through cargo. Only cargo reads the runner variable, so binfmt started the binary through `qemu-aarch64`.

The real helper passed the same way in the `integration` job. Its `aarch64` step runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` before the range starts. These are its lines in [run 50464237765](https://github.com/seawallhq/seawall/actions/runs/50464237765), on `main` at `27e598a5c92854121af7f6e8845409c1f1172fd2`:

```text
     Running `target/debug/xtask helper-test --target aarch64-unknown-linux-musl`
     Running unittests src/lib.rs (target/aarch64-unknown-linux-musl/helper/build/helper/...)
test result: ok. 58 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.77s
     Running tests/binary.rs (target/aarch64-unknown-linux-musl/helper/build/helper/...)
test the_binary_accepts_every_accepted_case ... ok
test the_binary_refuses_every_refused_case ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.96s
     Running tests/dependencies.rs (target/aarch64-unknown-linux-musl/helper/build/helper/...)
test only_the_allowed_direct_dependencies ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
     Running tests/refused_input.rs (target/aarch64-unknown-linux-musl/helper/build/helper/...)
test an_accepted_call_keeps_its_fact_and_argument ... ok
test check_step_gives_the_step_line ... ok
test an_accepted_write_call_keeps_its_words ... ok
test the_shell_helpers_refusals ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
```

`tests/binary.rs` started the aarch64 binary as a child process, so binfmt ran it through `qemu-aarch64`.

## CL0 pass condition

CL0 met its pass condition. CL0 task 11 (TEST-2365) recorded the evidence on 2026-12-19 (UTC), one part for each sentence of "Pass when" in the design. `protocol::MILESTONE` stays 0, because CL0 adds no row of a fact, step type or health type to the design (rule MS1).

The runs on `main` are at `27e598a5c92854121af7f6e8845409c1f1172fd2`, the merge of CL0 task 10:

*   The `ci` run [50464237816](https://github.com/seawallhq/seawall/actions/runs/50464237816), on the GitHub-hosted runner `ubuntu-26.04`, image version 20261214.36.1. It passed.
*   The `integration` run [50464237765](https://github.com/seawallhq/seawall/actions/runs/50464237765), on the same runner image. It passed and ended with `check-integration.sh: PASS range`. The job took 8 minutes 43 seconds, from 08:16:14 to 08:24:57.

### The helper

`crates/helper` builds `seawall-helper` with the first slice's 7 facts and 3 step types, its modes, arguments and exit codes. `scripts/check.sh` in the `ci` run ran the helper's tests on Linux and built both binaries:

```text
     Running tests/binary.rs (...)
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.27s
     Running tests/refused_input.rs (...)
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
==> helper-build
     Running `target/debug/xtask helper-build --check`
37d8f30b6f0492831f2d1cd602538aad3eb4fdb052fb50e0c5d6ee407b3bf0e2  seawall-helper-x86_64
ddffacba9c9ef401e71351c099314cf8812701c28d16e21e2c5e9d54db129b57  seawall-helper-aarch64
```

### The cases of the shell helper

`refused_input.rs` and `binary.rs` pass every case of the old `helper/tests/refused_input.sh`. Both take their cases from `crates/helper/tests/common/mod.rs`.

`helper/tests/refused_input.sh --list` prints 341 refused cases. CL0 task 11 compared them word by word with the 341 refused cases of `common::refused()`. A temporary test that the task did not commit wrote the Rust list. The two lists hold the same cases in the same order.

`the_shell_helpers_refusals` in `refused_input.rs` checks the reason of each case and asserts the count of 341, so a dropped case fails the test. `the_binary_refuses_every_refused_case` in `binary.rs` sends the same cases to the built binary. Both tests passed on `x86_64` in the `ci` run and on `aarch64` in the `integration` run, see A7.

### Two folders

`cargo run --locked -p xtask -- helper-build --check` ran twice on the build machine, an Apple silicon Mac (`Darwin arm64`, macOS 27.2.1, Rust 1.100.1). The tree was commit `7c673eed5aaf8aba90eb31e4da9bd36b133c2a7f` of the task's branch, which changes only a comment in `crates/protocol/src/lib.rs`.

One run was in the task's worktree, the other in a copy of the tracked files at another path. Each started with no `target` folder. Both exited 0 and printed the sums of `helper/SHA256SUMS`:

```text
37d8f30b6f0492831f2d1cd602538aad3eb4fdb052fb50e0c5d6ee407b3bf0e2  seawall-helper-x86_64
ddffacba9c9ef401e71351c099314cf8812701c28d16e21e2c5e9d54db129b57  seawall-helper-aarch64
```

The `helper-build` step of the `ci` run gave the same sums on Linux `x86_64`. On the owner's range host, `range/up.sh` built the amd64 helper with the same sum, see "The range". `helper/SHA256SUMS` did not change.

### The aarch64 tests

The aarch64 tests passed under `qemu-aarch64` in the `integration` run. The lines of its `aarch64` step are in A7.

### The range

`range/test-m1.sh` has one change since M1, O1's change in `cfe74a9` (CL0 task 8). `range/test-m2.sh` has not changed since `572dee0`, the commit that added it:

```text
$ git log --format='%h %s' -- range/test-m1.sh range/test-m2.sh
cfe74a9 feat: switch to the Rust helper (TEST-2362) (#50)
572dee0 M2-G: M2 range test and pass condition (TEST-2350) (#41)
e1616e6 M1-E: M1 range test and the integration workflow (TEST-2341) (#31)
```

`git show --stat cfe74a9` lists `range/test-m1.sh` and not `range/test-m2.sh`.

The range has four machines: `debian-planted` and `debian-clean` on Debian 13, `ubuntu-planted` and `ubuntu-clean` on Ubuntu 24.04. `range/up.sh` built the amd64 helper and installed it on each. The `integration` run printed these lines, among others:

```text
test-m1: PASS
test-m2: PASS
range-test: refused-forced sends 288 cases as each account to each of 4 machines; 53 cases cannot pass the forced command and are not sent
ok refused-forced
range-test: PASS
check-integration.sh: PASS range
```

The same runs passed on the owner's range on 2026-12-19, from 08:28 to 08:36 UTC. The tree was commit `7c673eed5aaf8aba90eb31e4da9bd36b133c2a7f`, in a new folder on the range host. A rustup 1.29.4 toolchain (Rust 1.100.1) was in the same folder.

`range/up.sh` built the amd64 helper with the sum of `helper/SHA256SUMS` and started the four machines in 64 seconds. `range/test-m1.sh` printed `test-m1: PASS` in 59 seconds. `range/test-m2.sh` printed `test-m2: PASS` in 197 seconds.

`seawall-range-test --case refused-forced` printed `ok refused-forced` and `range-test: PASS` in 127 seconds. That time includes the build of the case. `range/down.sh` exited 0, and the folder was deleted. The records of that run are not published, because their lines name the range user.
