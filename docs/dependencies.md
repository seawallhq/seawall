# Dependencies

This page lists every library that the Rust workspace uses directly, and the older versions that those libraries pull. It also lists the tools outside Cargo that the tool uses on a target and on the range host. Last, it lists the build-time tools that check the repository. The design's section [Dependencies](designs/seawall.md#dependencies) gives the reason for each library of the tool. The section [Dependencies](designs/domain_assessment.md#dependencies) of the domain assessment design gives the reason for the libraries of `domain`, `https`, `data-tool` and `range-stubs`. The section [Dependencies](designs/models_local_operation.md#dependencies) of the models design gives the reason for the libraries of `model` and `modeld`. The crates `gateway`, `lookup`, `cli`, `https`, `data-tool`, `range-stubs` and `range-test` use `domain`. Two sections of [check_library.md](designs/check_library.md) give the reason for the libraries of the Rust helper. They are "Helper dependencies" in [Decisions](designs/check_library.md#decisions) and "Code rules" in [The Rust helper](designs/check_library.md#the-rust-helper). The section [The index and the evaluators](designs/check_library_advisories.md#the-index-and-the-evaluators) of the advisories design gives the reason for `tar` and `lzma-rust2`. The section [Fetch and conversion](designs/check_library_advisories.md#fetch-and-conversion) of the same design gives the reason for `ureq`, `rustls-native-certs` and `rcgen`.

## Libraries

Checked on 2026-12-23. The version is the one in `Cargo.lock`. The newest release is the newest stable release on crates.io on that day. The license is the one in the crate's metadata, which `cargo deny check licenses` accepts under [deny.toml](../deny.toml).

| Need | Crate | Version in `Cargo.lock` | Features | Used by | License | Newest release |
| --- | --- | --- | --- | --- | --- | --- |
| SSH client | `russh` | 0.66.2 | `default-features = false`, `ring`, `cipher-aes-gcm`, `kex-ecdh` | `gateway`, `executor`, `range-test` | Apache-2.0 | 0.67.1 |
| Async runtime | `tokio` | 1.55.0 | `rt`, `net`, `time`, and in `gateway` also `sync`, `macros` and `io-util` for the client of the lookup service and the SSH client. The tests of `gateway`, `range-test` and `range-stubs` add `test-util`. In `range-test` also `io-util` for the socket of the range's admin channel, and `macros`, `process`, `signal` and `sync` for the domain suite. In `domain` `net`, `time`, `sync` and `io-util`, and `rt`, `macros` and `test-util` for its tests. In `lookup` those six, and `test-util` for its tests. In `range-stubs` those six. In `data-tool` `rt` | `gateway`, `executor`, `range-test`, `range-stubs`, `domain`, `lookup`, `data-tool`, `russh` | MIT | 1.55.0 |
| DNS message format | `hickory-proto` | 0.26.4 | `default-features = false`, `std` | `domain` | MIT OR Apache-2.0 | 0.26.4 |
| TLS of the stub servers of the domain range and of the downloads | `rustls` | 0.23.49 | `default-features = false`, `ring`, `std`, `tls12` | `range-stubs`, `fetch`, `https` | Apache-2.0 OR ISC OR MIT | 0.23.49 |
| TLS over a socket, for the stub servers | `tokio-rustls` | 0.26.6 | `default-features = false`, `ring`, `tls12` | `range-stubs` | MIT OR Apache-2.0 | 0.26.6 |
| Certificate and key files, for the stub servers | `rustls-pki-types` | 1.16.0 | `std` | `range-stubs` | MIT OR Apache-2.0 | 1.16.0 |
| HTTPS client of the downloads, and plain HTTP client of the model service | `ureq` | 3.6.0 | `default-features = false`, and `rustls-no-provider` in `fetch` and `https`. No feature in `modeld` | `fetch`, `https`, `modeld` | MIT OR Apache-2.0 | 3.6.0 |
| Certificate store of the system, for the same client | `rustls-native-certs` | 0.8.5 | Default | `fetch`, `https` | Apache-2.0 OR ISC OR MIT | 0.8.5 |
| Certificates of the test server of the downloads | `rcgen` | 0.14.12 | `default-features = false`, `ring` | `fetch` and `https` for their tests | MIT OR Apache-2.0 | 0.14.12 |
| Address ranges | `ipnet` | 2.12.3 | Default | `domain` | MIT OR Apache-2.0 | 2.12.3 |
| Check of plan and domain state signatures | `ed25519-dalek` | 3.0.0 | `default-features = false` | `protocol`, and through it `helper`, `gateway`, `cli` and `domain`, and `gateway` for its tests | BSD-3-Clause | 3.0.0 |
| Fingerprint, helper checksum, plan block hash, hash of data files | `sha2` | 0.11.3 | Default | `evidence`, `domain`, `gateway`, `helper`, `protocol`, `xtask`, `cli`, `fetch`, `library-tool`, `model`, `modeld`, `data-tool`, and `executor` for its tests | MIT OR Apache-2.0 | 0.11.3 |
| JSON | `serde` | 1.0.230 | `derive` | `advisories`, `checks`, `data-tool`, `domain`, `gateway`, `model`, `range-test` | MIT OR Apache-2.0 | 1.0.230 |
| JSON | `serde_json` | 1.0.157 | `float_roundtrip`, `raw_value` in `advisories` and `model`, and Default in `checks`, `data-tool`, `domain`, `fetch`, `library-tool`, `modeld` and `range-stubs` | `advisories`, `checks`, `evidence`, `data-tool`, `domain`, `fetch`, `gateway`, `executor`, `cli`, `library-tool`, `model`, `modeld`, `record-trace`, `range-stubs`, `web`, and `range-test` for the range's admin channel | MIT OR Apache-2.0 | 1.0.157 |
| TOML | `toml` | 1.2.3+spec-1.1.0 | `default-features = false`, `std`, `parse`, `serde` | `advisories`, `checks`, `domain`, `fetch`, `gateway`, `library-tool`, `model`, `range-test` | MIT OR Apache-2.0 | 1.2.3+spec-1.1.0 |
| Archive of the Ubuntu security data | `tar` | 0.4.47 | `default-features = false` | `advisories`, and `fetch` for its tests | MIT OR Apache-2.0 | 0.4.47 |
| xz decoder for the same archive | `lzma-rust2` | 0.27.0 | `default-features = false`, `std`, `xz`, and `encoder` for the tests | `advisories`, and `fetch` for its tests | Apache-2.0 | 0.27.0 |
| Command line | `clap` | 4.6.10 | `derive` | `cli`, `data-tool`, `lookup`, `modeld`, `range-stubs` | MIT OR Apache-2.0 | 4.6.10 |
| SSH keys of `init`, the approver's key, plan signatures | `ssh-key` | 0.7.0 | `default-features = false`, `std`, `ed25519`, and in `cli` `encryption` for the passphrase of `key create` and `fix approve` (`bcrypt-pbkdf` and AES). The CLI passes `rand::rng()`, whose `rand_core` 0.10 is the one of `ssh-key` 0.7.0 | `cli`, `russh`, and `range-test` through `russh::keys` for the signatures of its signed plans | Apache-2.0 OR MIT | 0.7.1 |
| Passphrase prompt without echo | `rpassword` | 7.5.5 | Default | `cli` | Apache-2.0 | 7.5.5 |
| Random keys, the installation identifier, run ids, and the ids and source ports of DNS queries | `rand` | 0.10.5 | Default | `cli`, `domain`, `range-test` for the nonces and plan ids of its signed plans, and `gateway` and `executor` for their tests | MIT OR Apache-2.0 | 0.10.5 |
| System calls of the helper: `open`, `openat`, `openat2`, `fstat`, `lstat`, `stat` and `statat` on the read side, and `flock`, `mkdirat`, `renameat`, `unlinkat`, `fchown`, `fchmod`, `futimens` and `umask` on the write side | `rustix` | 1.1.6 | `default-features = false`, `fs`, `process`, `system`, `std`, on Linux only | `helper` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.1.7 |
| Caller's user and groups, record lock, record files in the open folder, stop signals of the gateway, owners and modes of `init` | `nix` | 0.32.0 | `fs` in `evidence`, `fs`, `signal`, `socket` and `user` in `gateway`, `socket` and `user` in `executor` and `model`, `fs` and `user` in `cli`, `user` in `modeld` and `socket` for its tests | `evidence`, `gateway`, `executor`, `cli`, `model`, `modeld` | MIT | 0.32.0 |

Cargo joins the features of a library over all crates of one build. So `raw_value` is on for every crate of a build that includes `advisories` or `model`. That holds for the whole workspace, for `model` alone (`-p model`), for `modeld` alone (`-p modeld`), which uses `model`, and for `gateway` alone (`-p gateway`). `gateway` uses `advisories` directly and through `checks`. With the feature, `serde_json::Value` reads an object whose first key is `$serde_json::private::RawValue` as the JSON text in that key's value.

Three updates are open: `russh` 0.67.1, `ssh-key` 0.7.1 and `rustix` 1.1.7. Every other locked version is the newest stable release on the check date.

## Older versions that a library pulls

`deny.toml` skips these three in its check for duplicate versions, because the workspace cannot remove them. They are not direct dependencies.

| Crate | Version in `Cargo.lock` | Pulled by | Beside | License |
| --- | --- | --- | --- | --- |
| `getrandom` | 0.2.17 | `ring` 0.17.14 | 0.4.4, from `rand` and `russh` | MIT OR Apache-2.0 |
| `nix` | 0.31.4 | `russh-cryptovec` 0.66.2 | 0.32.0, from the workspace | MIT |
| `syn` | 2.0.119 | The proc macros of `curve25519-dalek`, `delegate` and `enum_dispatch` | 3.0.10 | MIT OR Apache-2.0 |

## Build-time tools outside Cargo

These tools check the repository. They never ship with Seawall: no crate of the workspace depends on them, and nothing in `packaging/` installs them.

| Tool | Version | Used by | License | Newest release |
| --- | --- | --- | --- | --- |
| [everystate](https://github.com/mattzcarey/everystate), a TLA+ model checker with the command line of TLC | 0.4.14 | The step `specs` of `scripts/check.sh` (`everystate test specs/suite.json`), `scripts/tests/test_record_conform.sh`, and the step `conform` of `scripts/check-integration.sh` (`everystate conform`). [specs/README.md](../specs/README.md) says what they check | MIT | 0.4.14, released on 2026-12-22, checked on 2026-12-23 |

Install it on a laptop with `cargo install --locked everystate --version 0.4.14`, as [AGENTS.md](../AGENTS.md), "Before you begin", says. The workflows `ci` and `integration` download the release asset `everystate-linux-x64.tar.gz` of the GitHub release `v0.4.14`. They check its SHA-256 against `ea859928a337615de7eb28498c0788bdbe705238134728af9c25c62d435dcb6e`, the digest that GitHub publishes for the asset.

`scripts/check.sh` and `scripts/check-integration.sh` refuse another version of everystate: `everystate --version` must print `everystate 0.4.14`. A version update changes the two workflows, the two scripts, the stub everystate in `scripts/tests/test_check_integration.sh`, AGENTS.md and this table.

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
| `systemd-run`, `systemctl` | `systemd` | 257.13-1~deb13u1 | 255.4-1ubuntu8.19 |
| `dpkg-query` | `dpkg` | 1.22.22 | 1.22.6ubuntu6.6 |
| `passwd`, `usermod`, `chage` | `passwd` | 1:4.17.4-2+deb13u1 | 1:4.13+dfsg1-4ubuntu3.2 |
| `flock` | `util-linux` | 2.41.5-0+deb13u1 | 2.39.3-9ubuntu6.7 |
| `sha256sum`, `date`, `timeout` | `coreutils` | 9.7-3 | 9.4-3ubuntu6.3 |
| `getent` | `libc-bin` | 2.41-12+deb13u6 | 2.39-0ubuntu8.13 |

## Tools on the range host

[range/README.md](../range/README.md) lists what the range host needs. The range run of 2026-12-18 used QEMU 10.1.0, the UEFI firmware OVMF from edk2 20260221, dosfstools 4.2 and mtools 4.0.43.

Each range machine installs `qemu-guest-agent` from its pinned apt snapshot, for the range's admin channel ([range/README.md](../range/README.md), "The admin channel").

The `integration` workflow runs the range on the GitHub-hosted runner `ubuntu-26.04`. It installs the Ubuntu packages `qemu-system-x86`, `qemu-utils`, `ovmf`, `dosfstools` and `mtools` from the runner's distribution.

The domain range needs Docker with Compose v2 and `openssl` ([range/domain/README.md](../range/domain/README.md)). On 2026-12-22 the runner image had Docker 29.4.2 and Compose 5.1.3. The range passed with Compose 2.40.3, 5.1.3 and 5.8.1. When Compose is missing, the workflow installs the Ubuntu packages `docker.io` and `docker-compose-v2`. The two base images and the date of the Debian packages are pins in [range/domain/pins.env](../range/domain/pins.env).

The two cloud images and the apt snapshot of the range are pins in [range/machines.toml](../range/machines.toml), which says how to move them.
