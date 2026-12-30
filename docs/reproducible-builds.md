# Rebuild the command line and compare

This page shows how to build the command line `seawall` so that a second build gives the same bytes. With it, you can rebuild a release from its source and compare the result with the published checksum.

The release of the command line is not built yet. Until a release has the program, you can compare two builds of your own. For the helper that runs on a target, follow [helper/install.md](../helper/install.md), "Rebuild and compare".

## Targets

| Target | Program for | Build host |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | Linux amd64 | Linux or macOS |
| `aarch64-unknown-linux-musl` | Linux arm64 | Linux or macOS |
| `aarch64-apple-darwin` | macOS arm64 | macOS |
| `x86_64-apple-darwin` | macOS amd64 | macOS |

The Linux programs need no shared library, so they run on any Linux of their architecture. A Linux program has the same bytes on a Linux host and on a macOS host. The macOS programs run on macOS 11 or later.

## Before you begin

Install these tools:

*   rustup. It reads [rust-toolchain.toml](../rust-toolchain.toml) and installs the pinned Rust toolchain with the two Linux targets.
*   zig 0.17.1, from the [zig download page](https://ziglang.org/download/). `zig cc` compiles the C and assembly code of the cryptography library `ring`. The build refuses another version.
*   A C compiler and linker of your system, such as the package `build-essential` on Debian. Cargo links its build scripts with them. No byte of `seawall` comes from them.
*   Node.js 22.12.0 or later, with its `npm`. It builds the page of `seawall web`, which is part of the program.
*   git, to get the source. `cli-check` also lists the source files with it.
*   On macOS, Xcode or the Command Line Tools. `xcode-select --install` installs the Command Line Tools.

The build takes the first `zig` on `PATH`. When that is another version, set `SEAWALL_ZIG` to the path of zig 0.17.1:

```sh
export SEAWALL_ZIG=ZIG_PATH
```

## Rebuild a release

`TAG` is the release tag, such as `v1.2.3`. `TARGET` is a target of the table in "Targets".

1.  Clone the repository into a new folder and check out the tag:

    ```sh
    git clone --branch TAG https://github.com/seawallhq/seawall.git
    cd seawall
    ```

2.  For a macOS target, add both macOS targets to the toolchain:

    ```sh
    rustup target add aarch64-apple-darwin x86_64-apple-darwin
    ```

3.  Run the two builds whose output the program embeds. `helper-build` writes the checksums of the helper, and `web-build` writes the page of `seawall web`:

    ```sh
    cargo run --locked -p xtask -- helper-build
    cargo run --locked -p xtask -- web-build
    ```

    Without the checksums of the helper, the next step fails and names the command. Without the page, the next step passes. The program then has no page, and its bytes differ from those of the release.
4.  Build the program with the release name:

    ```sh
    cargo run --locked -p xtask -- cli-build --target TARGET --release TAG
    ```

    The command writes `target/seawall/seawall-TARGET` and prints its SHA-256 and its name on one line.
5.  Compare that line with the line of the same name in the `SHA256SUMS` of the release. Equal lines mean that the published program was built from this source.
6.  When you also downloaded the program, compare the two files. `DOWNLOADED_FILE` is its path:

    ```sh
    cargo run --locked -p xtask -- compare target/seawall/seawall-TARGET DOWNLOADED_FILE
    ```

    Equal files print `equal:` and the SHA-256. For different files, the command prints both sizes, both checksums and the first different byte, and exits 1.

`seawall --version` prints the release name. Without `--release`, the program says that it is `not a release build`, and its bytes differ from those of the release.

## Check the build itself

`cli-check` builds the program twice, in the source folder and in a copy of the source in another folder. The build needs the checksums of the helper, so run `helper-build` first:

```sh
cargo run --locked -p xtask -- helper-build
cargo run --locked -p xtask -- cli-check --target TARGET --release v0.0.0
```

`cli-check` fails when the two programs differ, or when one holds a path of your machine. When the program runs on your machine, `cli-check` also starts it and checks the release name. After a pass, it prints the same line as `cli-build` with that name. `scripts/check.sh` runs this command for Linux amd64 when your change can affect the program.

The page of `seawall web` is in both programs when `web/dist/` holds it. Without `web/dist/`, it is in neither.

Use a clone and a cargo home whose paths have at least two parts. In a clone at `/src`, `cli-check` reports a path of your machine. The cause is the text `/src/` in the paths of the libraries, which every program holds. `/seawall` and `/cargo` also work: `cli-check` does not search for these two names, because every program holds them in place of your folders.

## Write the checksums of a folder

`target/seawall/` keeps the programs of earlier builds. Start from a new clone, or delete that folder first. Build each target, then write `target/seawall/SHA256SUMS`:

```sh
cargo run --locked -p xtask -- sums target/seawall
```

The file has one line for each program. `sha256sum -c SHA256SUMS` on Linux and `shasum -a 256 -c SHA256SUMS` on macOS check it.

## The settings

`cli-build` applies these settings on every host:

| Setting | Why |
| --- | --- |
| The Rust toolchain of `rust-toolchain.toml` | Another compiler gives other code |
| `--locked` | The libraries are those of `Cargo.lock` |
| The outputs of `helper-build` and `web-build` | The program embeds the checksums of the helper and the page of `seawall web` |
| The profile `cli` of [Cargo.toml](../Cargo.toml) | One code unit for each library, no debug information and no symbol table |
| `zig cc` of zig 0.17.1 | The C code gets the same compiler on every host |
| The linker `rust-lld` of the Rust toolchain | The linker of the system differs between hosts |
| `/seawall` and `/cargo` in place of the source folder and the cargo home | No path of your machine is in the program |
| One fixed value of `-C metadata` for each library | Cargo's own value depends on the build host |
| `MACOSX_DEPLOYMENT_TARGET=11.0`, for macOS | The oldest macOS is the same for every build |
| No wrapper such as sccache, and one zig cache for each source folder | No output comes from another build |
| The removal of variables such as `RUSTFLAGS`, `CFLAGS` and `SDKROOT` | Your environment does not change the program |

No step writes the time of the build into the program. [crates/xtask/README.md](../crates/xtask/README.md) gives the exact flags and the whole list of variables.

## What a different result means

Check these causes in this order:

1.  The source is not the one of the tag. `git status` must show no change, and `git describe --tags --exact-match` must print the tag.
2.  The build had no `--release TAG`, or another tag. `seawall --version` prints the name.
3.  The page is missing or is not the one of the tag. `web/dist/` can hold the page of an earlier build. Run `web-build` again, and then `cli-build`.
4.  A `.cargo/config.toml` changes the build. Cargo reads that file from every parent folder of the source and from the cargo home. Move it away and build again.
5.  For a macOS target, the SDK is another build. The program names the version of Apple's libSystem that the SDK gives, so the two builds need the same SDK. Two builds of the SDK can have the same version. Compare the build numbers, which this command prints:

    ```sh
    xcrun --sdk macosx --show-sdk-build-version
    ```

6.  When none of these is the cause, the published program was not built from this source with these settings. Never run it. Report it as [SECURITY.md](../SECURITY.md) says.
