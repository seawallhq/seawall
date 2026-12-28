# crates/setup

This crate is `seawall-setup`, the setup program for the checks of a server. A person runs it on the server, as root and at a terminal. It shows each part with its rights and asks for each one. Then it installs the accepted parts, or prints their commands. "What the tool places on a target" in [docs/designs/seawall.md](../../docs/designs/seawall.md) lists what it installs. "The setup program" in [helper/install.md](../../helper/install.md) says how to use it.

The program and the printed commands leave the same server, because both come from the steps in one table. The program needs only [crates/protocol](../protocol/README.md).

No release holds the program yet. It installs only the reads. The fixes and a command that removes a part are not built yet.

## Files

*   [src/parts.rs](src/parts.rs): the table `PARTS`. A part has its texts, its accounts, its units and the reads that test it. `Part::steps` gives the steps of its install. A new account or a new service is one more entry here.
*   [src/look.rs](src/look.rs): the look before the first change. It gives the steps that are still to do and refuses what this version did not leave there. It also reads the setup file and the `helper/` folder, and compares them with the unit files in the program and with `SHA256SUMS`.
*   [src/install.rs](src/install.rs): the installer. It holds a lock, looks once more, and carries out the steps. It writes each file under a temporary name first.
*   [src/by_hand.rs](src/by_hand.rs): the same steps as commands for `/bin/sh`, with a check and an UNDO.
*   [src/screen.rs](src/screen.rs): the questions.
*   [src/system.rs](src/system.rs): the server as the other modules see it, and the run of a program with a time limit.
*   [src/main.rs](src/main.rs): the program. It refuses to start without a terminal.
*   [tests/setup.rs](tests/setup.rs): the tests on a server in a folder, with stand-ins for `useradd` and `systemctl`. [tests/common/mod.rs](tests/common/mod.rs) holds that server.

## Exit codes

| Code | When |
| --- | --- |
| 0 | The parts are installed, or the person changed nothing |
| 1 | The program stopped. It prints one word for the reason, then what to do |
| 2 | The words of the call are wrong |

## Build

Build the program for the architecture of the server, as one static file:

```sh
RUSTFLAGS="-C linker=rust-lld" cargo build --release --locked -p setup --target <x86_64|aarch64>-unknown-linux-musl
```

## Test

```sh
cargo test -p setup --locked
```

The tests of the server run on Linux only and need no root. The case `setup` of [crates/range-test](../range-test/README.md) compares the program with its printed commands, with the real `useradd` and systemd, on each distribution of the range.
