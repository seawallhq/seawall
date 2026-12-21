# The test range

The range is six virtual machines that the range tests check and fix like any target. Each machine has the helper and both Seawall accounts installed, as [helper/install.md](../helper/install.md) says. Three machines run Debian 13 and three run Ubuntu 24.04 LTS. Each machine has a role, the key `role` in `machines.toml`:

*   `planted`: the machine has every planted weakness of "What is planted where".
*   `clean`: the machine has none of them.
*   `default`: the machine stays as its cloud image boots, with only the steps of [helper/install.md](../helper/install.md) and the guest agent added. "The default role" lists what differs from the stock image.

Each distribution has one machine of each role. The design is in [docs/designs/seawall.md](../docs/designs/seawall.md), "Test range".

| Machine | Distribution | Role | Forwards |
| --- | --- | --- | --- |
| `debian-planted` | Debian 13 | `planted` | `127.0.0.1:2201`, and `127.0.0.2:2201` and `127.0.0.2:8080` |
| `debian-clean` | Debian 13 | `clean` | `127.0.0.1:2202` |
| `ubuntu-planted` | Ubuntu 24.04 | `planted` | `127.0.0.1:2203`, and `127.0.0.3:2203` and `127.0.0.3:8080` |
| `ubuntu-clean` | Ubuntu 24.04 | `clean` | `127.0.0.1:2204` |
| `debian-default` | Debian 13 | `default` | `127.0.0.1:2205` |
| `ubuntu-default` | Ubuntu 24.04 | `default` | `127.0.0.1:2206` |

Each forward on `127.0.0.1` goes to port 22 of its machine. Each planted machine also has a loopback address of its own on the range host, the key `address` in `machines.toml`. That address has two more forwards: the SSH port to port 22, and port 8080 to the planted listener on port 8080. The health check `tcp_connect` of the fix range test connects to port 8080 of the target's host, so it needs those forwards. The two machines need two addresses, because both forward port 8080.

The files:

*   `machines.toml`: the cloud images, the planted package and the six machines. Each machine has a distribution and a role, and each planted machine has an address. The header comment lists the keys of a machine. "How a machine is provisioned" describes the optional keys `second_disk` and `boot_kernel`.
*   `plants.toml`: the plants of "What is planted where" in the check library's format, for each check and distribution, and the variant `dpkg-unreadable`. `seawall-library plants` ([crates/library-tool](../crates/library-tool/README.md)) writes them as the plant script of a machine, and `provision.sh` runs that script.
*   `up.sh` and `down.sh`: start and stop the range, a part of it, or one machine.
*   `test-inspect.sh`: the check range test, which "The check range test" describes.
*   `test-fixes.sh`: the fix range test, which "The fix range test" describes.
*   The Rust range test `seawall-range-test` is not in this folder. It is the crate [crates/range-test](../crates/range-test/README.md), and "The Rust range test" describes it.
*   `provision.sh`: the script that provisions a machine from inside, at its first boot.
*   `scope.toml`: the test scope file, one target for each machine.

## The range host

The range runs on a Linux host with hardware virtualization. The account that runs the range needs no root and no sudo.

*   `/dev/kvm` readable and writable for that account, for example through the `kvm` group.
*   QEMU: `/usr/libexec/qemu-kvm` (RHEL and its rebuilds) or `qemu-system-x86_64` on `PATH`, with `qemu-img`.
*   The UEFI firmware `/usr/share/edk2/ovmf/OVMF_CODE.fd` and `OVMF_VARS.fd`, the paths on RHEL and its rebuilds. On another distribution, set `SEAWALL_RANGE_OVMF_CODE` and `SEAWALL_RANGE_OVMF_VARS` to its paths, for example `/usr/share/OVMF/OVMF_CODE_4M.fd` and `/usr/share/OVMF/OVMF_VARS_4M.fd` from Ubuntu's `ovmf` package.
*   `mkfs.vfat` and `mcopy` (dosfstools and mtools), `ssh`, `ssh-keygen`, `curl`, `sha256sum`, `ss`, `setsid`, `timeout` and `base64`.
*   `cargo` from rustup, which installs the toolchain and the musl targets of `rust-toolchain.toml`, so that `up.sh` can build the helper and write the plant scripts. With both `SEAWALL_RANGE_HELPER` and `SEAWALL_RANGE_PLANTS`, `up.sh` builds nothing and needs no `cargo`. A variant start installs the run's copy of the helper, so it needs `cargo` only without `SEAWALL_RANGE_PLANTS`. `--variant-end` reuses the run's plant scripts and never needs `cargo`.
*   6 vCPUs and about 6.5 GiB of free memory for the whole range: each machine has 1 vCPU and 1 GiB. Four QEMU processes used about 2.9 GB resident.
*   About 4 GB of disk in the range folder: 1 GB for the two images and about 0.5 GB for each machine of a run. Each machine's disk is a qcow2 overlay of at most 8 GiB on its image.

The owner's range host is the owner's homelab node, reached over SSH. Its address, host name, SSH user and range folder are in no tracked file of this repository. The owner keeps them in the environment or in `range/local.env`, as "Local settings" says. The range folder there is outside the home folder, which has little free space. The node also runs production services, so every test ends with `down.sh`.

## Local settings

The range folder, the range host and its SSH user come from the environment, never from a tracked file. Set them in the shell, or put them in `range/local.env`, one `NAME=value` line each, with no quotes. `.gitignore` lists `range/local.env`, so it stays out of the repository:

```sh
SEAWALL_RANGE_DIR=<range dir>
SEAWALL_RANGE_HOST=<range host>
SEAWALL_RANGE_USER=<range user>
```

*   `up.sh` and `down.sh` read only `SEAWALL_RANGE_DIR`: from the environment, or else from its line in the `range/local.env` next to them on the range host. Without it, both refuse to start.
*   The scripts run on the range host, so they need no host and no user. `SEAWALL_RANGE_HOST` and `SEAWALL_RANGE_USER` are for the commands that run on the tool's machine, such as the tunnel of "Reach the machines". Load them there with `. range/local.env`.

## Run the range

The scripts run on the range host, from a clone of this repository, because `up.sh` builds the helper and writes the plant scripts from its source. With `SEAWALL_RANGE_HELPER` and `SEAWALL_RANGE_PLANTS`, a copy of the `range/` and `helper/` folders in one folder is enough, for example made with `tar` over SSH. `SEAWALL_RANGE_PLANTS` then names a copy of [crates/library-tool/tests/expected/](../crates/library-tool/tests/expected/), which holds the plant script of each machine and each variant of the committed `machines.toml`. Run the scripts from there:

```sh
range/up.sh
# ... the tests ...
range/down.sh
```

`up.sh` takes one of these forms:

| Form | What it does |
| --- | --- |
| `up.sh` | Starts every machine of `machines.toml`. |
| `up.sh --distribution <d>` | Starts the machines of one distribution: `debian-13` or `ubuntu-24.04`, the value of `distribution` with a `-` for its blank. The run's `scope.toml` lists only those machines, so the shell tests need a run of the whole range. |
| `up.sh --variant <name> <dir>/run` | Restarts each planted machine of the running range whose distribution has a plant of the variant in `plants.toml`, with the variant's plant script. |
| `up.sh --variant-end <dir>/run` | Restarts each machine that runs a variant with its base plant script. With no variant running, it prints a line and exits 0. |

Any other form prints the usage and exits 2. A run that uses the variant `dpkg-unreadable`:

```sh
range/up.sh
range/up.sh --variant dpkg-unreadable <dir>/run
# ... package-below-fixed on debian-planted and ubuntu-planted is check_failed with read_failed ...
range/up.sh --variant-end <dir>/run
range/down.sh
```

`up.sh` refuses to start, with a one-line reason and exit 1, in these cases. It checks the arguments and `machines.toml` before it looks at the host, so these refusals come first:

*   A machine of `machines.toml` lacks one of `name`, `image`, `distribution`, `role` and `ssh_port`. Or it has a value of the wrong form, or a key that is not one of these or `address`, `second_disk` and `boot_kernel`. `role` is `default`, `clean` or `planted`. `second_disk` is `true` or `false`. `boot_kernel` is a kernel release in the form of `uname -r`.
*   `--distribution` names a distribution that no machine has.
*   `--variant` or `--variant-end` names a folder that is not `<dir>/run` of a running range.
*   `--variant` while a variant runs, or with a variant that no planted machine of the run can take.
*   `SEAWALL_RANGE_DIR` is not set.
*   `SEAWALL_RANGE_PLANTS` is set but is not an absolute path to a folder.
*   An address in `machines.toml` is not `127.0.0.<n>` with n from 2 to 254, or two machines have the same address.
*   The socket path of a machine's admin channel, `<dir>/run/<name>.qga`, is longer than the 107 bytes of a Unix socket path. Use a shorter `SEAWALL_RANGE_DIR`.

These refusals follow:

*   A tool or `/dev/kvm` is missing.
*   `SEAWALL_RANGE_HELPER` is not an absolute path to a readable regular file, or the helper build fails.
*   A plant script is missing, empty or does not start with `#!/bin/sh`: `SEAWALL_RANGE_PLANTS` has no `<name>.sh` or `<name>.<variant>.sh` for a machine, or `seawall-library plants` fails.
*   The SHA-256 of the helper binary is not the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. The line names both: `up.sh: the helper <path> has SHA-256 <hex>, helper/SHA256SUMS says <hex>`.
*   A forward port is in use. For the forwards of a planted machine's address, that means a listener on that address or on a wildcard address.
*   `<dir>/run/` exists from an earlier run.

Otherwise it downloads each image once to `<dir>/images/` and checks its SHA-256. It writes the keys, the plant scripts and the cloud-init data of the run to `<dir>/run/`. Then it starts the machines and waits until each answers `helper_checksum` with the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. It exits 0 when all of them are ready. On any failure after it created `<dir>/run/`, and on `HUP`, `INT` or `TERM`, it runs `down.sh` and exits 1.

A variant start gets every plant script it needs before it stops a machine. Then, for each machine, it runs `down.sh --machine <name>` and starts the machine again. The machine gets a fresh disk, a fresh copy of the UEFI variables and a new seed with a new instance id. So cloud-init and `provision.sh` run again. The host key, the keys and the helper stay those of the run: `up.sh` checks the run's copy of the helper against `helper/SHA256SUMS` again. On any failure after the first machine stopped, `down.sh` stops the whole range.

`down.sh` stops every machine of the run, copies the console and QEMU logs to `<dir>/logs/` and deletes `<dir>/run/`. The images and the logs stay. It exits 0 when nothing of the range runs any more, also when there was nothing to stop, so it can run twice. `down.sh --machine <name>` stops only that machine, removes its pid files and keeps `<dir>/run/` with every log.

The variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SEAWALL_RANGE_DIR` | None: required | The range folder `<dir>` for the images, the run and the logs. Both scripts read it, from the environment or from `range/local.env`. |
| `SEAWALL_RANGE_TIMEOUT` | `600` | The seconds that `up.sh` waits for all the machines it started. |
| `SEAWALL_RANGE_LIFETIME` | `4h` | A fallback limit, in the form of `timeout(1)`: each machine stops after it, even without `down.sh`. |
| `SEAWALL_RANGE_MACHINES` | `range/machines.toml` | The machines file, for a test with a changed copy. |
| `SEAWALL_RANGE_OVMF_CODE` | `/usr/share/edk2/ovmf/OVMF_CODE.fd` | The UEFI firmware code. |
| `SEAWALL_RANGE_OVMF_VARS` | `/usr/share/edk2/ovmf/OVMF_VARS.fd` | The UEFI variable store, which each machine copies. |
| `SEAWALL_RANGE_HELPER` | None: `up.sh` builds the helper | The absolute path of an amd64 helper binary to install on the machines. Without it, `up.sh` runs `cargo run --locked -p xtask -- helper-build --target x86_64-unknown-linux-musl` from the repository root and installs `target/helper/seawall-helper-x86_64`. Either binary must match the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. |
| `SEAWALL_RANGE_PLANTS` | None: `up.sh` runs `seawall-library plants` | The absolute path of a folder of plant scripts, `<name>.sh` and `<name>.<variant>.sh`, as `seawall-library plants` writes them. Without it, `up.sh` runs `cargo run --locked -p library-tool -- plants <name> [<variant>]` from the repository root, with `SEAWALL_RANGE_MACHINES` passed on. |

A run of four machines on the owner's range host took 47 to 78 seconds for `up.sh` with the images already downloaded, and less than a second for `down.sh`.

### What a run leaves in the range folder

*   `<dir>/run/scope.toml`: the scope file of this run, with the targets of the started machines only and the host key of each filled in.
*   `<dir>/run/machines`: the names of the started machines, one per line, which a variant start reads.
*   `<dir>/run/seawall-helper`: a copy of the helper binary that `up.sh` checked, which a variant start installs again.
*   `<dir>/run/<name>.plants.sh` and `<dir>/run/<name>.<variant>.plants.sh`: the plant scripts of a machine. Each goes on the machine's seed as `plants.sh`.
*   `<dir>/run/read_key` and `<dir>/run/write_key`: the run's private keys for `seawall-read` and `seawall-write`, mode 0600. They exist only for the run, and never go into the repository.
*   `<dir>/run/approver_ed25519` and `<dir>/run/approver_ed25519.pub`: the range's test approver key, with no passphrase, mode 0600. Its key id is `range-approver`.
*   `<dir>/run/approvers`: the approvers file of the tool's side, one line `range-approver <user> ssh-ed25519 <base64 public key>`, where `<user>` is the account that ran `up.sh`.
*   `<dir>/run/approvers.target`: the approvers file of the targets, one line `range-approver ssh-ed25519 <base64 public key> range-approver`. Each machine gets it as `/etc/seawall-target/approvers`.
*   `<dir>/run/known_hosts`: the host keys of the run, one line for each forward on `127.0.0.1`.
*   `<dir>/run/<name>.qga`: the Unix socket of a machine's admin channel, which "The admin channel" describes.
*   `<dir>/run/<name>.console`: the serial console of a machine. Read it during a run to follow cloud-init and the provision script. The script ends with the line `seawall-range: provision done` or `seawall-range: provision failed`. A machine restarted with a variant writes `<name>.<variant>.console` and `<name>.<variant>.qemu.log`, and one restarted by `--variant-end` writes `<name>.base.console` and `<name>.base.qemu.log`. `<name>.console-file` names the console file of the last start.
*   `<dir>/run/<name>.variant`: the name of the variant that a machine runs, while it runs one.
*   `<dir>/logs/<name>.console` and `<dir>/logs/<name>.qemu.log`: the same logs, the variant ones among them, after a failed `up.sh` or after `down.sh`.

`<dir>/run/` holds secrets while the range runs. These files hold them:

*   `read_key`, `write_key` and `approver_ed25519`: the private keys of the run.
*   `<name>.host_key`: the private host key of a machine.
*   `<name>.user-data`: copies of the private host key and of `<name>.provision.env`.
*   `<name>.seed.img`: a copy of `<name>.user-data`, of the helper binary and of the plant script.

`down.sh` deletes the folder. Never commit it. The range folder is outside the repository.

The `integration` job sets `SEAWALL_RANGE_DIR` to `$RUNNER_TEMP/seawall-range`. On the range host, the folder comes from the environment or `range/local.env`. So `.gitignore` has no entry for it. Keep the range folder outside every clone of this repository.

## Reach the machines

Each machine listens on the loopback of the range host only, because a planted machine takes password logins. The tunnel below carries the forwards on `127.0.0.1`, which the check range test uses. The forwards on the addresses of the planted machines are for the fix range test, which runs on the range host itself. The tool's machine reaches the forwards on the range host itself, or through an SSH tunnel. The tunnel uses the same port numbers and goes to `<range user>@<range host>` from the local settings:

```sh
ssh -N -L 2201:127.0.0.1:2201 -L 2202:127.0.0.1:2202 -L 2203:127.0.0.1:2203 -L 2204:127.0.0.1:2204 -L 2205:127.0.0.1:2205 -L 2206:127.0.0.1:2206 "$SEAWALL_RANGE_USER@$SEAWALL_RANGE_HOST"
```

A test of the tool's own connection uses the keys and the host keys of the run, and nothing of the SSH setup of the account that runs the range:

```sh
ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o UserKnownHostsFile=<dir>/run/known_hosts -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -i <dir>/run/read_key -p 2201 seawall-read@127.0.0.1 inspect helper_checksum
```

## The admin channel

The QEMU guest agent gives each machine a second way in, which SSH and sudo do not control. `up.sh` gives each machine a `virtio-serial` port named `org.qemu.guest_agent.0`, on the Unix socket `<dir>/run/<name>.qga` of the range host. `provision.sh` installs `qemu-guest-agent` from the machine's apt snapshot and starts it. The agent runs as root and answers JSON commands on the port, such as `guest-exec` and `guest-file-read`.

`seawall-range-test` reads machine state through this channel, so a fix to SSH or sudo cannot cut it off. The channel adds no account, sudo rule or SSH setting to the machine. Only the range host reaches the socket, as with the forwards on `127.0.0.1`.

## The check range test

`test-inspect.sh` runs the checks of the tool against the planted and clean machines of a running range and changes nothing on a machine. It needs Linux, `cargo` and `python3`, and no root. It takes the run folder of `up.sh` as its one argument, or a copy of the run's `scope.toml` and `read_key`:

```sh
range/up.sh
range/test-inspect.sh <dir>/run
range/down.sh
```

The test runs on the range host, or on a Linux machine that reaches the forwards through the tunnel of "Reach the machines". A gateway in a container reaches the tunnel of its host as `host.docker.internal`. In that case, set `SEAWALL_RANGE_TARGET_HOST=host.docker.internal`. The test puts that host in a scratch copy of the scope file, which holds only the four targets `debian-planted`, `debian-clean`, `ubuntu-planted` and `ubuntu-clean`. It builds with `CARGO_TARGET_DIR`, or else with `target/` of the tree.

The test runs from a scratch folder and never changes a machine or the shipped code. It builds the gateway and the command line of the tree. Then it builds two more gateways from changed scratch copies of the tree, for the failure cases. Each gateway gives both roles to the primary group of the user that runs the test.

The three gateways take no `--config`, so `check` reads the default `/etc/seawall/config.toml`. When that file is missing, `check` uses the default check deadline of 900 seconds. All three gateways write to one record. The cases, in order:

| Case | What it does | What passes |
| --- | --- | --- |
| `build` | The three builds | Each build works, and the two changed gateways differ from the first |
| `full-check` | `seawall check` on the four targets | Exit 1 and 16 entries in `lines`. Each check is `finding` on `debian-planted` and `ubuntu-planted`, and `clean` on `debian-clean` and `ubuntu-clean`. Each line has a fingerprint |
| `clean-target` | `seawall check --target debian-clean` | Exit 0, and each check is `clean` |
| `host-key` | The scope file pins the host key of `debian-clean` for `debian-planted`, with no restart of the gateway | Exit 1, and the one line is `refused` with `host_key_mismatch` |
| `helper-checksum` | A gateway built from a copy of the tree whose `helper/SHA256SUMS` has 64 zeros as its `x86_64` line checks `debian-clean` | Exit 1, and the one line is `refused` with `helper_checksum_mismatch` |
| `helper-fails` | A gateway whose `packages.toml` names `seawall-range-broken` checks `debian-planted` | Exit 1. `package-below-fixed` is `check_failed` with `read_failed`, and its result has `read_reason` `cannot_read`. The other three checks are `finding` |
| `verify-chain` | `seawall evidence export` copies the record, and `scripts/verify_chain.py` checks the copy | Both exit 0 |

The fixture of `helper-fails` is on `debian-planted`: `provision.sh` adds a `dpkg` status entry for the package `seawall-range-broken` in the state `half-installed`, after the plant script. `inspect package_version` exits 1 for that state, as [helper/install.md](../helper/install.md) says. No shipped check names the package, so the full check of `debian-planted` still gives its four findings. A clean machine has no such entry, so it stays clean for every check that reads packages.

Each case prints `ok <case>`. The first failure prints `FAIL <case>: <what differed>` and stops the run. The last line is `test-inspect: PASS` (exit 0) or `test-inspect: FAIL <case>` (exit 1). A usage error exits 2.

The `integration` workflow runs the test on a GitHub-hosted runner through `scripts/check-integration.sh`, as [AGENTS.md](../AGENTS.md) "The integration check" says.

## The fix range test

`test-fixes.sh` runs the fixes of the tool on a running range. Each fix closes its finding, and its reverse restores the fact. A failed health check reverses the fix, and the helper refuses every bad input that SSH carries. It needs Linux, `cargo`, `python3`, `ssh` and `ssh-keygen`, and no root. It runs on the range host or on the CI runner, because it reaches the planted machines on their own addresses. The default machines are not part of it. Its first argument is the run folder of `up.sh`, which must hold `scope.toml`, `read_key`, `write_key`, `known_hosts`, `approvers` and `approver_ed25519`. The gateway reads `approvers` and an empty revoked file, and every `fix approve` signs with `--key approver_ed25519`, the range's test approver key. So the test must run as the user that ran `up.sh`, whom `approvers` names. Its optional second argument is an export folder that must not exist yet:

```sh
range/up.sh
range/test-inspect.sh <dir>/run
range/test-fixes.sh <dir>/run [<export folder>]
range/down.sh
```

The test never writes to the run folder. It reads the role of each machine and the address of each planted machine from `machines.toml`, or from the file that `SEAWALL_RANGE_MACHINES` names, the one that `up.sh` read. It stops with `FAIL setup` when a planted machine has no address. In a scratch copy of the scope file, each planted machine gets its address as its host. The test's own SSH calls go to the forwards on `127.0.0.1`, with the run's keys and `known_hosts`.

The test changes the planted machines and reverses each change. It builds the gateway, the executor and the command line of the tree. Then it builds a second gateway, `gateway-ssh-health`, from a scratch copy of the tree. In that copy, the time limit of `ssh_reconnect` is 1 millisecond, so the health check fails with `timeout`. It starts one executor and one gateway at a time. Each gateway gives both roles to the primary group of the user that runs the test, and has a guard delay of 120 seconds. Both gateways write to one record. The cases, in order:

| Case | What it does | What passes |
| --- | --- | --- |
| `build` | The four builds | Each build works, and `gateway-ssh-health` differs from the gateway of the tree |
| `check` | `seawall check` on every target of the run | `ssh-password-login`, `default-account-unlocked` and `management-port-public` are `finding` on each planted machine |
| `fix-closes` | For each of those three checks on each planted machine: `fix plan`, `fix approve` signed with the range's approver key, then `seawall check --target` | The plan state is `applied`, and the check is `clean` |
| `reverse` | `fix reverse` of each of those six plans | The plan state is `reversed`. The fact equals its value before the plan, and `pending` does not list the plan id |
| `health-fails` | With `gateway-ssh-health`, `fix plan` and `fix approve` for each of those checks on each planted machine | The plan state is `reversed`, and `ssh_reconnect` failed with `timeout`. The fact equals its value before the plan, and `pending` does not list the plan id |
| `guard-reverse` | The two reachability-affecting steps, `ssh_disable_password_login` and `firewall_restrict_port 8080 10.0.0.0/8`, applied over SSH as `seawall-write` with a signed plan block and a guard delay of 30 seconds and no `confirm`, on each planted machine | Each fact changes after the apply. Within 120 seconds, `pending` lists neither plan id, and each fact equals its value before the apply |
| `refused-input` | Each case of `helper/tests/refused_input.sh --list` that the forced command can carry, sent over SSH to `debian-clean` and `ubuntu-clean` | A case whose first word is `inspect`, `apply`, `confirm` or `reverse` exits 64 with no output and one line on standard error. Any other case gets the refusal of `sudo`: exit 1 and no output. Afterwards, `pending` is `none` on both machines |
| `verify-chain` | `seawall evidence export` copies the record, and `scripts/verify_chain.py` checks the copy | Both exit 0. With an export folder, the test copies the checked export there |

The `guard-reverse` case stands for a tool that is gone. The test sends the steps itself and never confirms them, so the target's own timer reverses them. The record holds no line of it. The helper refuses an `apply` without a signature. So the test builds each plan block in the shell, as the gateway does. The block gets the target's host-key fingerprint from its line in `known_hosts`, a `not-after` time one hour ahead and a random nonce. It signs the block with `ssh-keygen -Y sign -n seawall-plan` and the range's approver key, and sends the block and the signature on the standard input of `apply`.

The forced command of the key files splits the command on blanks. A case with an empty word or a blank inside a word arrives at the helper as a different input. Some of those inputs are valid commands. The test does not send such a case, nor the case with no words. It prints how many cases it sent and how many it did not, and fails when it sent none. The tests of `crates/helper`, which `scripts/check.sh` runs, run every case with its exact words.

Each case prints `ok <case>`. The first failure prints `FAIL <case>: <what differed>` and stops the run. The last line is `test-fixes: PASS` (exit 0) or `test-fixes: FAIL <case>` (exit 1). A usage error exits 2.

The `integration` workflow runs the test after the check range test, with the export folder `<dir>/fixes-record`. After the cases of the Rust range test, `scripts/check-integration.sh` converts that export with `seawall-record-trace`. Then `everystate conform` checks each plan's lines against `specs/Record.tla` and `specs/FixFlow.tla` (step label `conform`, [specs/README.md](../specs/README.md), "Trace conformance"). The same step checks the helper calls of the `signed-plans` case against `specs/SignedPlans.tla` ("The Rust range test" below). The proof that a record with a line out of order fails is `scripts/tests/test_record_conform.sh` in `scripts/check.sh`. The stub test of `check-integration.sh` covers only how the step is wired. The workflow uploads the export folder as the artifact `fixes-record`. The record of one such run is in [docs/runs/fixes/](../docs/runs/fixes/README.md). The record of a run with signed approvals is in [docs/runs/signed-plans/](../docs/runs/signed-plans/README.md). The record of a run on the owner's range host is not published, because its lines name the user that ran the test.

## The Rust range test

`seawall-range-test` runs range cases written in Rust. It has two cases:

*   `refused-forced` sends every refused case of the helper's tests to each machine of the run's `scope.toml`. It sends them through the forced commands of `seawall-read` and `seawall-write`. Each call must be refused, by the helper with exit 64 or by `sudo` with exit 1.
*   `signed-plans` sends plans of `account_lock guest` to `debian-planted` as `seawall-write`, each with its plan block on standard input. A plan signed with the range's approver key must apply and reverse. After each call, the case reads `/etc/shadow` through the admin channel. Each of these plans must be refused with its reason:
    *   an unsigned plan
    *   a plan with changed words
    *   an expired plan
    *   a plan signed by a key that is not enrolled
    *   a plan for the host key of `debian-clean`
    *   the signed plan, sent a second time

It needs Linux and the run folder of `up.sh`, with `scope.toml`, `read_key`, `write_key`, `approver_ed25519` and the socket `debian-planted.qga`. Run it after the shell tests. The fix range test leaves `guest` unlocked, as `signed-plans` needs it:

```sh
cargo run --locked --release -p range-test -- --run <dir>/run --case refused-forced
cargo run --locked --release -p range-test -- --run <dir>/run --case signed-plans
```

The last line is `range-test: PASS` or `range-test: FAIL <case>`. The `integration` workflow runs both cases after the fix range test, in this order.

The `signed-plans` case sends its plans to the helper directly, so it writes no record line. With `--out <folder>`, it writes one line per helper call to `<folder>/signed-plans.jsonl`. The workflow runs it with `--out <dir>/signed-plans-record`.

Its step `conform` checks those lines against `specs/SignedPlans.tla` ([specs/README.md](../specs/README.md), "The signed-plans trace"), and the workflow uploads them as the artifact `signed-plans-record`. The reason that each refused plan returned in a CI run is in [docs/runs/signed-plans/](../docs/runs/signed-plans/README.md). [crates/range-test/README.md](../crates/range-test/README.md) gives the exit codes and what each call must return.

## How a machine is provisioned

Each machine boots the official cloud image of its distribution with cloud-init and the NoCloud data source. `up.sh` writes a `user-data` and a `meta-data` file for each machine. It puts them on the seed, a vfat disk of 16 MiB labelled `CIDATA`. The helper binary goes on the seed as the file `seawall-helper`, and the machine's plant script as `plants.sh`, not in the user data. It uses `mkfs.vfat` and `mcopy`, which need no root.

*   The machine gets one ed25519 host key from the run and no other.
*   On a `clean` or `planted` machine, `users: []` turns off the image's default account, `debian` or `ubuntu`. That account is on the account list of `default-account-unlocked`, and a clean machine must have no account of that list. `ssh_pwauth` is `true` on a planted machine and `false` on a clean one.
*   On a `clean` or `planted` machine, `bootcmd` stops and masks the automatic apt jobs, so that the package versions stay as planted.
*   `write_files` puts `provision.sh`, its settings and staging copies of the permission rule and of the approvers file under `/var/lib/seawall-range/`, and `runcmd` runs the script.
*   On a `clean` or `planted` machine, the script replaces the apt sources with the dated snapshot of `machines.toml`. On a `default` machine, it leaves `/etc/apt` as it is. Each of its apt calls reads the snapshot list from `/var/lib/seawall-range/snapshot.list`. Each keeps its package lists and cache under `/var/lib/seawall-range/apt/`. So the packages come from the same snapshot. The image's running apt jobs share only the `dpkg` lock with the script, and the script waits up to 300 seconds for it.
*   The script then follows `helper/install.md`: the packages `openssh-server`, `iproute2`, `nftables` and `sudo`, both accounts, the permission rule and the two public keys. It also installs `qemu-guest-agent` with the packages and starts it, for the admin channel. A `clean` or `planted` machine also gets `python3`, for the planted listener.
*   It mounts the seed read-only from `/dev/disk/by-label/CIDATA` and runs `plants.sh`, the output of `seawall-library plants` for the machine. The script runs the planted or the clean actions of "What is planted where", or none on a `default` machine. On `debian-planted` it then adds the fixture of "The check range test". It then installs the approvers file `/etc/seawall-target/approvers` with the range's test approver key, owner root and mode 0644. As its last step, it installs the helper binary from the seed. So a `helper_checksum` answer means that every step before it is done. It stops at the first error.

Two keys of a machine in `machines.toml` are optional, and no machine sets them today:

*   `second_disk = true` gives the machine an empty raw disk of 1 GiB, `<dir>/run/<name>.disk2.img`, after the seed.
*   `boot_kernel = "<release>"` makes the machine run that kernel. After the packages, `provision.sh` installs `linux-image-<release>` from the snapshot. It makes that kernel GRUB's default entry in `/etc/default/grub.d/99-seawall-range.cfg`, with the ids that `/boot/grub/grub.cfg` gives its submenu and entry. It enables the unit `seawall-range-provision.service`, which runs the script again after `network-online.target`, and reboots. cloud-init does not run `runcmd` a second time. On the second boot, the script fails unless `uname -r` is the release. It then disables the unit and goes on with the accounts. `up.sh` waits for `helper_checksum` as for any machine.

Each machine is one `qemu-kvm` process of the account that runs the range, with user-mode networking, so the range needs no bridge, no tap device and no root.

## What is planted where

Each planted machine has one weakness for each check of `checks-library/`. A clean machine has none of them. `plants.toml` holds these actions, and `seawall-library plants` writes them into the plant script of each machine.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `ssh-password-login` | `PasswordAuthentication yes` in `/etc/ssh/sshd_config.d/10-seawall-range.conf`, which sorts after the helper's `00-seawall.conf` | `ssh_password_login`: `enabled` | `disabled` (the same file with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`) |
| `default-account-unlocked` | Account `guest` with an empty password (`passwd -d`), which `passwd -S` shows as `NP` | `account_state guest`: `unlocked` | `absent` |
| `management-port-public` | A listener on port 8080 of every address: `python3 -m http.server` on an empty folder, as a systemd service with `DynamicUser=yes`, with no firewall rules | `listening 8080`: `non-local firewall=allowed` | `not-listening` |
| `package-below-fixed` | `libde265-0` at the version of the release suite, held with `apt-mark hold` | `package_version libde265-0`: `1.0.15-1+deb13u2` (Debian), `1.0.15-1build3` (Ubuntu) | `1.1.3-0+deb13u1` (Debian), `1.0.15-1ubuntu0.2` (Ubuntu), from the security suite, not held |

The planted package is `libde265-0`, the HEVC decoder library. It is not in either cloud image. It has a security update after the release on both distributions. It depends only on libraries that the images have. Only a planted machine holds it. A held package is state that a later package check can read. A clean machine needs no hold, because its apt jobs are masked.

The variant `dpkg-unreadable` replaces the plant of `package-below-fixed` on `debian-planted` and `ubuntu-planted`. It installs the planted version and then appends a line that is not a `dpkg` field to `/var/lib/dpkg/status`. `dpkg-query` then fails, so the check is `check_failed` with `read_failed`. No apt or `dpkg` command runs on the machine after it.

## The default role

A `default` machine lets the checks read the state of a stock cloud image. It differs from the stock image in these ways only:

*   The steps of `helper/install.md`. These are the packages `openssh-server`, `iproute2`, `nftables` and `sudo` from the snapshot, the accounts `seawall-read` and `seawall-write`, and the permission rule. They also add the two public keys, the approvers file and the helper.
*   `qemu-guest-agent` from the snapshot, for the admin channel.
*   The run's host key in place of the image's own host keys.
*   The package lists and cache of the snapshot under `/var/lib/seawall-range/apt/`, which no apt command of the image reads.

It keeps the image's apt sources, its apt timers, its default account (`debian` or `ubuntu`) and its `PasswordAuthentication` setting. It gets no `10-seawall-range.conf` and no plant. Its apt timers keep running after `up.sh` returns. So an upgrade from the image's own sources can restart a service during a test. The machine's console log shows such an upgrade.

## Move a pin

The images and the package versions are pins in `machines.toml`.

*   An image pin is a dated release build, never a daily build. A dated build can leave the mirror. If a download in `up.sh` fails, move the pin to the newest release build. Take its SHA-256 from the build's `SHA256SUMS` (Ubuntu), or compute it after the file matches the build's `SHA512SUMS` (Debian).
*   On a clean or planted machine, the provision script replaces the apt sources with the snapshot at `apt_snapshot`. A default machine's apt calls read the same snapshot. The snapshot comes from `snapshot.debian.org` for Debian and `snapshot.ubuntu.com` for Ubuntu. It enables the `main` component, and on Ubuntu also `universe`, which holds `qemu-guest-agent`. The live indexes list only the newest version of a package, so a pin to them breaks at the next update. At the snapshot's time, the release suite holds `planted_version` and the security suite holds `fixed_version`.
*   `apt_snapshot`, `planted_version` and `fixed_version` move together with a new image pin. Pick a snapshot time after the image build, and read both versions from the snapshot's `Packages` indexes. When the release suite of a Debian point release takes the fixed version, the package needs a new choice.
*   A machine installs the package versions of `plants.toml`, not those of `machines.toml`. So the versions in `plants.toml` move with `planted_version` and `fixed_version`. These are the versions of the `install_package` actions and the `values` of `package-below-fixed`, in the base plants and in the variant `dpkg-unreadable`. Then `SEAWALL_BLESS=1 cargo test --locked -p library-tool` rewrites the plant scripts in `crates/library-tool/tests/expected/`, which `SEAWALL_RANGE_PLANTS` copies.
