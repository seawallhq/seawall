# Dependencies

This page lists every library that the Rust workspace uses directly, and the older versions that those libraries pull. It also lists the tools outside Cargo that the tool uses on a target and on the range host. It lists the npm packages and the fonts of the page in [web/](../web/README.md). It also lists the build-time tools that check the repository. The design's section [Dependencies](designs/seawall.md#dependencies) gives the reason for each library of the tool. The section [Dependencies](designs/domain_assessment.md#dependencies) of the domain assessment design gives the reason for the libraries of `domain`, `https`, `data-tool` and `range-stubs`. The section [What is copied](designs/copies.md#what-is-copied) of the design of copies gives the reason for `md-5`. The section [Dependencies](designs/models_local_operation.md#dependencies) of the models design gives the reason for the libraries of `model` and `modeld`. The crates `gateway`, `lookup`, `cli`, `https`, `data-tool`, `range-stubs` and `range-test` use `domain`. Two sections of [check_library.md](designs/check_library.md) give the reason for the libraries of the Rust helper. They are "Helper dependencies" in [Decisions](designs/check_library.md#decisions) and "Code rules" in [The Rust helper](designs/check_library.md#the-rust-helper). The section [The index and the evaluators](designs/check_library_advisories.md#the-index-and-the-evaluators) of the advisories design gives the reason for `tar` and `lzma-rust2`. The section [Fetch and conversion](designs/check_library_advisories.md#fetch-and-conversion) of the same design gives the reason for `ureq`, `rustls-native-certs` and `rcgen`. "From XCCDF" in [Mapping files](designs/check_library_profiles.md#mapping-files) of the profiles design gives the reason for `quick-xml`.

## Libraries

Checked on 2026-12-23, `quick-xml` on 2026-12-24, `libc`, `regex` and `ring` on 2026-12-28, and `seccompiler` on 2026-12-29. The version is the one in `Cargo.lock`. The newest release is the newest stable release on crates.io on that day. The license is the one in the crate's metadata, which `cargo deny check licenses` accepts under [deny.toml](../deny.toml).

| Need | Crate | Version in `Cargo.lock` | Features | Used by | License | Newest release |
| --- | --- | --- | --- | --- | --- | --- |
| SSH client | `russh` | 0.66.2 | `default-features = false`, `ring`, `cipher-aes-gcm`, `kex-ecdh` | `gateway`, `executor`, `range-test` | Apache-2.0 | 0.67.1 |
| Key exchange, host key signature and cipher of the one SSH question of the range case `validation` | `ring` | 0.17.14 | Default | `range-test` | Apache-2.0 AND ISC | 0.17.14 |
| Async runtime | `tokio` | 1.55.1, checked on 2026-12-28 | `rt`, `net`, `time`, and in `gateway` also `sync`, `macros` and `io-util` for the client of the lookup service and the SSH client. The tests of `gateway`, `range-test` and `range-stubs` add `test-util`. In `range-test` also `io-util` for the socket of the range's admin channel and the QMP socket, and `macros`, `process`, `signal` and `sync` for the domain suite and the copies suite. In `domain` `net`, `time`, `sync` and `io-util`, and `rt`, `macros` and `test-util` for its tests. In `lookup` those six, and `test-util` for its tests. In `range-stubs` those six. In `data-tool` `rt`. In `copy-fetch` `rt`, `net` and `time` | `gateway`, `executor`, `range-test`, `range-stubs`, `domain`, `lookup`, `data-tool`, `copy-fetch`, `russh` | MIT | 1.55.1 |
| DNS message format | `hickory-proto` | 0.26.4 | `default-features = false`, `std` | `domain` | MIT OR Apache-2.0 | 0.26.4 |
| TLS of the stub servers of the domain range, of the downloads and of the requests of the lookup service | `rustls` | 0.23.49 | `default-features = false`, `ring`, `std`, `tls12` | `range-stubs`, `fetch`, `https`, and `lookup` for its tests | Apache-2.0 OR ISC OR MIT | 0.23.49 |
| TLS over a socket, for the stub servers | `tokio-rustls` | 0.26.6 | `default-features = false`, `ring`, `tls12` | `range-stubs` | MIT OR Apache-2.0 | 0.26.6 |
| Certificate and key files, for the stub servers | `rustls-pki-types` | 1.16.0 | `std` | `range-stubs` | MIT OR Apache-2.0 | 1.16.0 |
| HTTPS client of the downloads and of the lookup service, and plain HTTP client of the model service | `ureq` | 3.6.0 | `default-features = false`, and `rustls-no-provider` in `fetch` and `https`. No feature in `modeld` | `fetch`, `https`, `modeld` | MIT OR Apache-2.0 | 3.6.0 |
| Certificate store of the system, for the same client | `rustls-native-certs` | 0.8.5 | Default | `fetch`, `https` | Apache-2.0 OR ISC OR MIT | 0.8.5 |
| Certificates of the local HTTPS server of the tests | `rcgen` | 0.14.12 | `default-features = false`, `ring` | `fetch`, `https` and `lookup` for their tests | MIT OR Apache-2.0 | 0.14.12 |
| Address ranges | `ipnet` | 2.12.3 | Default | `domain` | MIT OR Apache-2.0 | 2.12.3 |
| Check of plan and domain state signatures | `ed25519-dalek` | 3.0.0 | `default-features = false` | `protocol`, and through it `helper`, `gateway`, `cli` and `domain`, and `gateway` for its tests | BSD-3-Clause | 3.0.0 |
| Fingerprint, helper checksum, plan block hash, hash of data files | `sha2` | 0.11.3 | Default | `evidence`, `domain`, `gateway`, `helper`, `protocol`, `xtask`, `cli`, `fetch`, `library-tool`, `lock-lab`, `model`, `modeld`, `data-tool`, `web`, and `executor` for its tests | MIT OR Apache-2.0 | 0.11.3 |
| Comparison of a file with the MD5 that its Debian or Ubuntu package recorded | `md-5` | 0.11.0 | Default | `copy-rules` | MIT OR Apache-2.0 | 0.11.0, checked on 2026-12-28 |
| Signatures and checksums of the archives of Debian and Ubuntu | `ring` | 0.17.14 | Default | `copy-fetch` | Apache-2.0 AND ISC | 0.17.14, checked on 2026-12-28 |
| Base64 text of a DKIM key, and of the built-in keys and the signatures of the archives | `base64ct` | 1.8.3 | `alloc` | `domain`, `copy-fetch` | Apache-2.0 OR MIT | 1.8.3, checked on 2026-12-24 |
| Size of a DKIM key | `spki` | 0.8.1 | `std` | `domain` | Apache-2.0 OR MIT | 0.8.1, checked on 2026-12-24 |
| JSON | `serde` | 1.0.230 | `derive` | `advisories`, `checks`, `copy-rules` for TOML, `data-tool`, `domain`, `gateway`, `lock-lab`, `model`, `range-test` | MIT OR Apache-2.0 | 1.0.230 |
| JSON | `serde_json` | 1.0.157 | `float_roundtrip`, `raw_value` in `advisories` and `model`, and Default in `checks`, `copy-fetch`, `data-tool`, `domain`, `fetch`, `library-tool`, `lock-lab`, `lookup`, `modeld` and `range-stubs` | `advisories`, `checks`, `copy-fetch`, `evidence`, `data-tool`, `domain`, `fetch`, `gateway`, `executor`, `cli`, `library-tool`, `lock-lab`, `model`, `modeld`, `record-trace`, `range-stubs`, `web`, `range-test` for the range's admin channel, and `lookup` for its tests | MIT OR Apache-2.0 | 1.0.157 |
| TOML | `toml` | 1.2.3+spec-1.1.0 | `default-features = false`, `std`, `parse`, `serde` | `advisories`, `checks`, `copy-rules`, `domain`, `fetch`, `gateway`, `library-tool`, `lock-lab`, `model`, `range-test` | MIT OR Apache-2.0 | 1.2.3+spec-1.1.0 |
| XML of the DISA STIG files | `quick-xml` | 0.43.0 | Default, which is none | `library-tool` | MIT | 0.43.0 |
| Archive of the Ubuntu security data | `tar` | 0.4.47 | `default-features = false` | `advisories`, and `fetch` for its tests | MIT OR Apache-2.0 | 0.4.47 |
| xz decoder for the same archive and for the package lists | `lzma-rust2` | 0.27.0 | `default-features = false`, `std`, `xz`, and `encoder` for the tests | `advisories`, `copy-fetch`, and `fetch` for its tests | Apache-2.0 | 0.27.0 |
| Command line | `clap` | 4.6.10 | `derive` | `cli`, `copy-fetch`, `data-tool`, `lookup`, `modeld`, `range-stubs` | MIT OR Apache-2.0 | 4.6.10 |
| SSH keys of `init`, the approver's key, plan signatures | `ssh-key` | 0.7.0 | `default-features = false`, `std`, `ed25519`, and in `cli` `encryption` for the passphrase of `key create` and `fix approve` (`bcrypt-pbkdf` and AES). The CLI passes `rand::rng()`, whose `rand_core` 0.10 is the one of `ssh-key` 0.7.0 | `cli`, `russh`, and `range-test` through `russh::keys` for the signatures of its signed plans | Apache-2.0 OR MIT | 0.7.1 |
| Generated input for the tests of the readers | `proptest` | 1.12.0 | `default-features = false`, `std` | `generated-input`, which only tests use | MIT OR Apache-2.0 | 1.12.0 |
| Passphrase prompt without echo | `rpassword` | 7.5.5 | Default | `cli` | Apache-2.0 | 7.5.5 |
| Random keys, the installation identifier, run ids, the ids and source ports of DNS queries, and the port, the code and the key of the page | `rand` | 0.10.5 | Default | `cli`, `domain`, `web`, `range-test` for the nonces and plan ids of its signed plans and for the packets of its copies suite, and `gateway` and `executor` for their tests | MIT OR Apache-2.0 | 0.10.5 |
| System calls of the helper: `open`, `openat`, `openat2`, `fstat`, `lstat`, `stat` and `statat` on the read side, and `flock`, `mkdirat`, `renameat`, `unlinkat`, `fchown`, `fchmod`, `futimens`, `umask`, and `fcntl` for a sign on the lock file on the write side. `flock`, `fcntl` and `prlimit` also show that the filter of the SSH fix works | `rustix` | 1.1.6 | `default-features = false`, `fs`, `process`, `system`, `std`, on Linux only | `helper` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.1.7 |
| Filter on the arguments of system calls in the services of the SSH fix and its undo | `seccompiler` | 0.5.0 | `default-features = false`, on Linux only | `helper` | Apache-2.0 OR BSD-3-Clause | 0.5.0 |
| Caller's user and groups, record lock, record files in the open folder, stop signals of the gateway, owners and modes of `init`, the terminal of the question of `fix approve`, the clock and the user check of the page, the files of a server, opened without following a link, the processor time of a reader in the tests | `nix` | 0.32.0 | `fs` in `evidence` and `copy-rules`, `fs`, `net`, `signal`, `socket`, `uio` and `user` in `gateway`, `socket` and `user` in `executor` and `model`, `fs`, `term` and `user` in `cli`, `poll`, `socket`, `time` and `user` in `web`, `user` in `modeld` and `socket` for its tests, `time` in `generated-input` | `evidence`, `copy-rules`, `gateway`, `executor`, `cli`, `model`, `modeld`, `web`, and `generated-input`, which only tests use | MIT | 0.32.0 |
| Patterns of the reviewed list of the lock lab | `regex` | 1.13.2 | `default-features = false`, `std`, `unicode-perl` | `lock-lab`, which never ships | MIT OR Apache-2.0 | 1.13.2 |
| System calls of the lock lab: `kcmp`, `setns`, `capset`, `prctl`, `faccessat` and the others that `nix` lacks or wraps in part | `libc` | 0.2.192 | Default, on Linux only | `lock-lab`, which never ships, and other libraries | MIT OR Apache-2.0 | 0.2.192 |
| Head of an HTTP request to the page | `httparse` | 1.10.1 | Default | `web` | MIT OR Apache-2.0 | 1.10.1 |

Cargo joins the features of a library over all crates of one build. So `raw_value` is on for every crate of a build that includes `advisories` or `model`. That holds for the whole workspace, for `model` alone (`-p model`), for `modeld` alone (`-p modeld`), which uses `model`, and for `gateway` alone (`-p gateway`). `gateway` uses `advisories` directly and through `checks`. With the feature, `serde_json::Value` reads an object whose first key is `$serde_json::private::RawValue` as the JSON text in that key's value.

Three updates are open: `russh` 0.67.1, `ssh-key` 0.7.1 and `rustix` 1.1.7. Every other locked version is the newest stable release on the check date.

## Older versions that a library pulls

`deny.toml` skips these three in its check for duplicate versions, because the workspace cannot remove them. They are not direct dependencies.

| Crate | Version in `Cargo.lock` | Pulled by | Beside | License |
| --- | --- | --- | --- | --- |
| `getrandom` | 0.2.17 | `ring` 0.17.14 | 0.4.4, from `rand` and `russh` | MIT OR Apache-2.0 |
| `nix` | 0.31.4 | `russh-cryptovec` 0.66.2 | 0.32.0, from the workspace | MIT |
| `syn` | 2.0.119 | The proc macros of `curve25519-dalek`, `delegate` and `enum_dispatch` | 3.0.10 | MIT OR Apache-2.0 |

## Packages of the page

The page in [web/](../web/README.md) uses these npm packages. No Rust crate needs them. `seawall` holds the built page, which `seawall web` serves. `web/package.json` pins the exact version of each direct package. `web/package-lock.json` pins the SHA-512 of every package. `npm ci --ignore-scripts` installs them, so no package runs code at the install. The `ci` workflow also runs `npm audit signatures`, which checks the signature of the registry on each package.

Checked on 2026-12-24 in the npm registry. Each version is the newest stable release on that day. `playwright-core` was checked on 2026-12-26. The license is the one in the package's metadata.

| Need | Package | Version | In the browser | License |
| --- | --- | --- | --- | --- |
| The page | `solid-js` | 2.0.6 | Yes | MIT |
| The page: elements of the browser | `@solidjs/web` | 2.0.6 | Yes | MIT |
| The page: values that change | `@solidjs/signals` | 2.0.6 | Yes | MIT |
| Compiler from TSX to JavaScript | `@solidjs/compiler` | 2.0.5 | No | MIT |
| Bundler | `esbuild` | 0.28.2 | No | MIT |
| Type check | `typescript` | 7.1.2 | No | Apache-2.0 |
| Steers the installed Chrome in the test of the page | `playwright-core` | 1.66.1 | No | Apache-2.0 |

These packages bring the following ones. None of them has a byte in the built page.

| Package | Version | Pulled by | License |
| --- | --- | --- | --- |
| `seroval` | 1.9.5 | `solid-js` and `@solidjs/web` | MIT |
| `seroval-plugins` | 1.9.1 | `solid-js` and `@solidjs/web` | MIT |
| `csstype` | 3.2.4 | `@solidjs/web` | MIT |
| `@solidjs/compiler-<system>` | 2.0.5 | `@solidjs/compiler`, one program for each system | MIT |
| `@solidjs/compiler-wasm32-wasi` | 2.0.5 | `@solidjs/compiler`, for a system without such a program | MIT |
| `@napi-rs/wasm-runtime` | 1.3.1 | `@solidjs/compiler-wasm32-wasi` | MIT |
| `@emnapi/core`, `@emnapi/runtime` | 1.11.3 | `@solidjs/compiler-wasm32-wasi` | MIT |
| `@emnapi/wasi-threads` | 1.2.3 | `@emnapi/core` | MIT |
| `@tybys/wasm-util` | 0.11.3 | `@napi-rs/wasm-runtime` | MIT |
| `tslib` | 2.9.1 | `@emnapi/core`, `@emnapi/runtime` and `@emnapi/wasi-threads` | 0BSD |
| `@esbuild/<system>` | 0.28.2 | `esbuild`, one program for each system | MIT |
| `@typescript/typescript-<system>` | 7.1.2 | `typescript`, one program for each system | Apache-2.0 |

A package that a change adds or updates is at least 7 days old, unless its release closes a weakness ([AGENTS.md](../AGENTS.md), rule 20). The first pins are outside that rule: they were the newest releases on 2026-12-24. They are the direct packages in the table except `playwright-core`. [web/README.md](../web/README.md), "Update a package", gives the steps of an update.

## Fonts of the page

The two fonts come from release v1.10.0 of [Geist](https://github.com/vercel/geist-font), the newest release on 2026-12-24. Their license is OFL-1.1, and [web/fonts/OFL.txt](../web/fonts/OFL.txt) holds its text. The archive `geist-font-v1.10.0.zip` has the SHA-256 `d1d0044f445342e257e83689207d38c0ebb027906b37f353d31ffb773af13232`, the digest that GitHub publishes for it.

| File in `web/fonts/` | File in the archive | SHA-256 |
| --- | --- | --- |
| `Geist.woff2` | `Geist[wght].woff2` | `67bf41ef6cef0fc7d3e1e5abe1e04e1e1d4ba0792ae2da13658b72c1b6b7c2ef` |
| `GeistMono.woff2` | `GeistMono[wght].woff2` | `a3046bc79f8898944237f1a313717eb814d269de934e00f8ab9501d473f84c6e` |
| `OFL.txt` | `OFL.txt` | `021caa749f89fecd7c2e40a50499de29e84d2bc19251659b47d499c2fbfffc17` |

## Build-time tools outside Cargo

everystate checks the repository. Node.js builds the page of `seawall web`. Google Chrome opens that page in a test. zig compiles the C code of `ring` for the release builds of `seawall`. None of these tools ships with Seawall: no crate of the workspace depends on them, and nothing in `packaging/` installs them.

| Tool | Version | Used by | License | Newest release |
| --- | --- | --- | --- | --- |
| [everystate](https://github.com/mattzcarey/everystate), a TLA+ model checker with the command line of TLC | 0.4.14 | The step `specs` of `scripts/check.sh` (`everystate test specs/suite.json`), `scripts/tests/test_record_conform.sh`, `scripts/tests/test_signed_plans_conform.sh`, and the step `conform` of `scripts/check-integration.sh` (`everystate conform`). [specs/README.md](../specs/README.md) says what they check | MIT | 0.4.14, released on 2026-12-22, checked on 2026-12-23 |
| [Node.js](https://nodejs.org/) with its `npm` | 26.15.1 in CI. On a laptop, 22.12.0 or later | The step `web` of `scripts/check.sh` (`xtask web-build --check`), which builds the page of [web/](../web/README.md), and the step of the `ci` workflow that runs `npm audit signatures` | MIT | 26.15.1, the newest long-term support release, released on 2026-12-17, checked on 2026-12-24 |
| [Google Chrome](https://www.google.com/chrome/) | The installed version. In CI, the one of the runner image | The test of the page in a browser, a part of the step `web` of `scripts/check.sh`. `playwright-core` downloads no browser | Proprietary | Not pinned, because Chrome updates itself |
| [zig](https://ziglang.org/), whose `zig cc` is the C compiler of the reproducible builds | 0.17.1 | `cli-build` and `cli-check` of [crates/xtask](../crates/xtask/README.md), and through them the step `cli-check` of `scripts/check.sh`. [docs/reproducible-builds.md](reproducible-builds.md) says why the build pins a C compiler | MIT | 0.17.1, released on 2026-11-02, checked on 2026-12-24 |

Install everystate on a laptop with `cargo install --locked everystate --version 0.4.14`, as [AGENTS.md](../AGENTS.md), "Before you begin", says. The workflows `ci` and `integration` download the release asset `everystate-linux-x64.tar.gz` of the GitHub release `v0.4.14`. They check its SHA-256 against `ea859928a337615de7eb28498c0788bdbe705238134728af9c25c62d435dcb6e`, the digest that GitHub publishes for the asset.

`scripts/check.sh` and `scripts/check-integration.sh` refuse another version of everystate: `everystate --version` must print `everystate 0.4.14`. A version update changes the two workflows, the two scripts, the stub everystate in `scripts/tests/test_check_integration.sh`, AGENTS.md and this table.

The `ci` workflow downloads `node-v26.15.1-linux-x64.tar.gz` from nodejs.org. It checks its SHA-256 against `1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd`, the line of the file in `SHASUMS256.txt` of the release. A version update changes the workflow, AGENTS.md and this table. The lowest version stands in `engines` of `web/package.json`, and `npm ci` refuses an older Node.js.

Install zig from its [download page](https://ziglang.org/download/) or a package manager that has version 0.17.1. When the first `zig` on `PATH` is another version, set `SEAWALL_ZIG` to the path of zig 0.17.1.

The workflow `ci` downloads `zig-x86_64-linux-0.17.1.tar.xz` with [scripts/fetch-pinned.sh](../scripts/fetch-pinned.sh). The script tries four [community mirrors](https://ziglang.org/download/community-mirrors/) of zig in random order, then ziglang.org. For every source, the SHA-256 of the file must be `3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a`, the value in the download index of zig. When a source is slow, fails or delivers another file, the script tries the next one.

`xtask` refuses another version of zig. A version update changes `ZIG_VERSION` in `crates/xtask/src/cli.rs` with its tests, the workflow `ci`, AGENTS.md, `crates/xtask/README.md`, `docs/reproducible-builds.md`, the design [models_local_operation.md](designs/models_local_operation.md) and this page. It also changes the bytes of the next release builds.

Before you change the checksum in the workflow, check the minisign signature of the new archive with the public key on the download page. The trusted comment of the signature must name the same file. Then read the list of community mirrors again. Replace each mirror in the workflow that is gone or lacks the new version.

## Pinned files of nuclei

[checks-library/nuclei/templates.toml](../checks-library/nuclei/templates.toml) pins the scanner nuclei and its templates for domain assessment. Seawall does not ship either of them, and no program of Seawall runs them yet. [checks-library/README.md](../checks-library/README.md), "Nuclei template set", describes the file.

| File | Version | Pin | License | Newest release |
| --- | --- | --- | --- | --- |
| [nuclei](https://github.com/projectdiscovery/nuclei) | 3.11.1 | The release and the SHA-256 of the binary for `x86_64` and `aarch64` | MIT | 3.11.1, checked on 2026-12-23 |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | v10.5.4 | The release, the SHA-256 of its `templates-checksum.txt` and the SHA-256 of each allowed template. The set has no template yet | MIT | v10.5.4, checked on 2026-12-23 |

## Tools on a target

The helper uses these tools on a target. [helper/install.md](../helper/install.md) installs the packages. The versions are the ones that the range run of 2026-12-18 read with `package_version` on the clean range machines.

| Tool | Package | Debian 13 | Ubuntu 24.04 |
| --- | --- | --- | --- |
| `sudo` | `sudo` | 1.9.16p2-3+deb13u5 | 1.9.15p5-3ubuntu5.24.04.5 |
| `sshd` | `openssh-server` | 1:10.0p1-7+deb13u4 | 1:9.6p1-3ubuntu13.20 |
| `nft` | `nftables` | 1.1.3-1 | 1.0.9-1ubuntu0.2 |
| `ss` | `iproute2` | 6.15.0-1 | 6.1.0-1ubuntu6.4 |
| `systemd-run`, `systemctl`, `timedatectl` | `systemd` | 257.13-1~deb13u1 | 255.4-1ubuntu8.19 |
| `dpkg-query` | `dpkg` | 1.22.22 | 1.22.6ubuntu6.6 |
| `passwd`, `usermod`, `chage` | `passwd` | 1:4.17.4-2+deb13u1 | 1:4.13+dfsg1-4ubuntu3.2 |
| `flock`, `findmnt` | `util-linux` | 2.41.5-0+deb13u1 | 2.39.3-9ubuntu6.7 |
| `sha256sum`, `date`, `timeout` | `coreutils` | 9.7-3 | 9.4-3ubuntu6.3 |
| `getent` | `libc-bin` | 2.41-12+deb13u6 | 2.39-0ubuntu8.13 |
| `auditctl` | `auditd` | Not installed | Not installed |

`auditd` is optional. Without it, `audit_status` prints `not-installed`.

## Tools on the range host

[range/README.md](../range/README.md) lists what the range host needs. The range run of 2026-12-18 used QEMU 10.1.0, the UEFI firmware OVMF from edk2 20260221, dosfstools 4.2 and mtools 4.0.43.

Each range machine installs `qemu-guest-agent` from its pinned apt snapshot, for the range's admin channel ([range/README.md](../range/README.md), "The admin channel"). A machine of `range/up.sh --drift` installs it from the current archive of its distribution.

The `integration` workflow runs the range on the GitHub-hosted runner `ubuntu-26.04`. It installs the Ubuntu packages `qemu-system-x86`, `qemu-utils`, `ovmf`, `dosfstools` and `mtools` from the runner's distribution. Its `ovmf` 2025.11 can hang when a machine restarts. `range/up.sh` prevents that, as [range/README.md](../range/README.md), "The range host", says.

The `drift` and `range-disks` workflows run on the same runner and install the same five packages. The temporary workflow `ci-experiments` runs there too and installs four of them, without `ovmf`.

The `range-disks` workflow saves the prepared disks of the range with `actions/cache/save`, and the `integration` workflow gets them with `actions/cache/restore`. `scripts/range-disks.sh keep` relies on the pinned version of `actions/cache/restore`: that version unpacks with the first `tar` on `PATH`. When another version unpacks in another way, a leg unpacks an archive before the check of its checksum. So read the code of the new version before you move this pin. Both are pinned to the commit of [actions/cache](https://github.com/actions/cache) v6.1.0, the newest release on 2026-12-30, with the MIT license.

The `copies` workflow runs on the GitHub-hosted runner `ubuntu-24.04`, the first system that the copy machine supports (not built yet). It installs the same five packages and `tcpdump`. The suite also uses `ip` and `systemd-run` of the runner image. On 2026-12-27 the image had QEMU 8.2.2 and systemd 255.

The domain range needs Docker with Compose v2 and `openssl` ([range/domain/README.md](../range/domain/README.md)). On 2026-12-22 the runner image had Docker 29.4.2 and Compose 5.1.3. The range passed with Compose 2.40.3, 5.1.3 and 5.8.1. When Compose is missing, the workflow installs the Ubuntu packages `docker.io` and `docker-compose-v2`. The two base images and the date of the Debian packages are pins in [range/domain/pins.env](../range/domain/pins.env).

The two cloud images and the apt snapshot of the range are pins in [range/machines.toml](../range/machines.toml), which says how to move them. The daily images of `range/up.sh --drift` are not pinned. The drift tables of the same file name them, and `up.sh` checks each one against the checksum that its distribution publishes.
