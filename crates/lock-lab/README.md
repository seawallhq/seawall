# crates/lock-lab

This crate is `seawall-lock-lab`, the lab for the locks of services. A lock is a small file with systemd settings beside the unit. It takes away what a service never needs. The lab never ships with Seawall, and no other crate uses it.

It answers two questions about a lock:

*   What can the service still write, start, connect to and signal? The **inventory** lists it from inside the locked service. Then it compares the result with a reviewed list.
*   Does the service still do its work? The lab runs it twice without the lock and once with it, and compares the three runs.

The services are nginx, haproxy, PHP-FPM, PostgreSQL and MariaDB. The releases are `debian-13`, `debian-12`, `ubuntu-24.04` and `ubuntu-22.04`.

## Where it runs

Run it on a test machine only, never on a server that somebody uses. It needs Docker and the Rust toolchain of this repository. Each run starts one privileged container with systemd in it. The image of a release needs about 2 GB of disk.

The inventory asks for names and states only. It opens no file of the service, changes nothing, connects to nothing and sends no signal. The cases plant harmless things, such as a named pipe that nobody uses. A plant refuses to run outside the container of the lab.

## Commands

Run each command from the repository root:

```sh
cargo run --locked -p lock-lab -- clean debian-13
```

| Command | What it does |
| --- | --- |
| `clean <release> [<service>]` | Puts the locks on and takes the inventory of each service in four states: idle, with work open, after a reload during that work, and 20 times while short requests run. Each must be clean |
| `cases <release> [<case>]` | Runs the cases of [tests/cases.toml](tests/cases.toml). Each one adds a thing or makes a lock looser. The inventory must name it, and must be clean again without it |
| `faults <release>` | Runs three locks with a known fault. Each fault must show as a difference, and the whole lock must show none |
| `compare <release> <service> <transcript> [<drop-in file>]` | Runs the service without a lock and with the drop-in file, prints the differences and writes the transcript as JSON. Without a file, it takes the lock of `tests/locks/` |
| `remove <release>` | Removes the images of the lab for this release |

The last line of `clean`, `cases` and `faults` counts the good and the failed results. The exit code is 0 when nothing failed and 1 otherwise. A wrong command line gives 64.

The first run of a release builds its image, which takes some minutes. The image stays until `remove`. Docker keeps the layers in its build cache, which the lab does not empty, because other projects share it.

The lab removes its container at the end. If something kills a run, the container stays. The container can also stay if Docker does not answer in time at its start. The next run of that release then refuses to start, and prints the command that removes the container.

Two more commands work in the container only. `inventory <service> <release> [--list <file>]` prints the whole inventory. `calls <service> <release>` prints the complete list of kernel calls of the lock.

## The result of an inventory

| Exit | Last lines | Meaning |
| --- | --- | --- |
| 0 | `ALL ON THE LIST` | Clean |
| 1 | `NOT ON THE LIST: <n>` | Not clean. A line with `!` names each entry |
| 2 | `NO PROCESS` | The service does not run |
| 3 | `NOT COMPLETE` | A line with `?` names each missing part |

Only exit 0 is clean. An inventory is not complete in these cases:

*   A source gives an error, or root cannot list a folder.
*   A role of the list did not run.
*   A new kind of process came up during the look.
*   The first thread of a process has ended, and another thread still runs. The inventory then cannot see the open files of that process.
*   During the look, a file that gives more than the account has was opened in another way or got another name.
*   60 seconds are over.

It then tries again while there is time, at most seven times.

It looks once at each kind of process: the main process, the workers, and the start commands of root. Processes of one kind have the same accounts, groups, rights, filter mark, root folder and name spaces. A thread that differs from its process is a kind of its own.

## What it compares

The reviewed list is [tests/allowed.json](tests/allowed.json). Each entry has a pattern, which must match the whole text, and a reason. The program refuses a list when an entry has no reason, or is about something that it does not compare. It also refuses an entry for a socket that does not name the right to connect.

*   **Mounts:** the ones that are open to writing, and the ones where a program can start.
*   **Names:** the folders and files that the account can write, the programs that it can start, and the places where it can do both. The socket files with the right to connect, named pipes, device files and unknown file types count too.
*   **Network:** the names of sockets without a path, and the open ports.
*   **Processes:** the other processes in view, and those that can get a signal from it.
*   **Kernel folders:** each mount of `proc` or `sysfs` in view, at any path. No entry of the list can allow one.
*   **Rights:** accounts, groups, rights now and at most, and whether the process can gain rights.
*   **Open files:** each open file that gives more than the account has by itself. A shared, writable mapping of a file counts in the same way. If the main process does not have the mount of an open file, that file always counts.
*   **Unit:** the complete list of kernel calls, 20 settings, and the commands that run outside the lock.

The report also prints these things, which it does not compare:

*   The type of each mount, and its marks "no change of account" and "no devices".
*   The names in `/srv`, `/opt`, `/boot` and three folders below `/var`.
*   Shared memory without a file.
*   All counts.

## Limits

*   The reviewed list allows every port, because a lock does not limit the network. So a new port is not named with it. The case `udp-port` uses a copy of the list that allows only the ports from before the case.
*   The lab stops Exim and iscsid before each run. The results hold only while both are stopped.
*   A reload of PHP-FPM ends its open pages, so the look after it finds no page open. MariaDB has no reload, so the lab restarts it. That ends its open query.
*   The inventory does not see where an open connection or pipe goes. It counts them by type.
*   It does not look at private mappings of files.
*   The container runs are not in CI. `scripts/check.sh` runs the comparison and the readers on made-up input.

## MariaDB on Ubuntu

The lab has a lock for MariaDB on Debian 13 and 12 only. On Ubuntu 24.04 and 22.04, MariaDB does not start with the same lock. Its unit runs `systemctl` as root three times, for the start position of a Galera cluster. The lock hides the files that `systemctl` needs.

Two changes to the lock make it start. Both gave the same answers as the runs without a lock:

| Change | What it costs |
| --- | --- |
| The lock replaces the lists `ExecStartPre=` and `ExecStartPost=` of the unit. Only `install` and `debian-start` stay | A Galera cluster loses the start position. The lock must then follow each change of these lists in the package |
| The lock shows `/run/systemd/system` and `/run/systemd/private` to the service | The commands of root can then control systemd, so they can go around the lock |

A lock for Ubuntu needs the first change, and a server with a Galera cluster needs another way. The lab did not take the inventory of either change.

## Compare a service with and without its lock

The three runs do the same: start, one answer, reload, one more answer and stop. The transcript holds:

*   The exit code of each step, and the state of the unit after it.
*   The status, length and SHA-256 of each answer.
*   The result of each command of the unit.
*   Each program of the unit that cannot start inside the lock.
*   The new journal lines.

These rules decide what is a difference:

*   A part that differs between the two runs without the lock is not compared, and the transcript names it.
*   Each command of the unit counts by its own result, because `systemctl` can return 0 when a command failed.
*   A program that cannot start inside the lock counts too. For a command with `-`, systemd 255 gives the result 0 and writes no line.
*   A journal line that only the lock brings counts if it has one of these in it: "denied", "not permitted", "read-only", "ignoring" or a signal. In a container, every lock brings one such line, about `ProtectHostname`. The transcript names it as expected.

## Files

*   [src/main.rs](src/main.rs): the command line.
*   [src/lab.rs](src/lab.rs): the commands `clean`, `cases`, `faults` and `compare`.
*   [src/machine.rs](src/machine.rs): the image and the container.
*   [src/transcript.rs](src/transcript.rs): the runs of a service and their comparison.
*   [src/plant.rs](src/plant.rs): the plants of the cases.
*   [src/services.rs](src/services.rs): the services, the releases and the versions of their packages.
*   [src/run.rs](src/run.rs): starts a program with a time limit.
*   [src/inventory/mod.rs](src/inventory/mod.rs): the inventory. The other files of its folder are its parts.
*   [src/inventory/proc.rs](src/inventory/proc.rs): the readers of `/proc`.
*   [src/inventory/handles.rs](src/inventory/handles.rs): the open files and the mappings.
*   [src/inventory/look.rs](src/inventory/look.rs): the questions from inside the view of the service.
*   [src/inventory/judge.rs](src/inventory/judge.rs): the comparison with the list.
*   [src/inventory/list.rs](src/inventory/list.rs): the reader of the list.
*   [src/inventory/calls.rs](src/inventory/calls.rs): the complete list of kernel calls.
*   [src/inventory/sys.rs](src/inventory/sys.rs): the kernel calls of the inventory itself, and all unsafe code.
*   [images/Dockerfile](images/Dockerfile): the packages of a plain server and the five services.
*   [tests/locks/](tests/locks/nginx.conf): the text of each lock, with placeholders for the versions.

## Test

```sh
cargo test -p lock-lab --locked
```

The tests need no container. Three files build on Linux only: `look.rs`, `sys.rs` and `plant.rs`. On macOS, check them with clippy for the target that the lab uses:

```sh
CARGO_ENCODED_RUSTFLAGS="$(printf -- '-C\037target-feature=+crt-static\037-C\037linker=rust-lld')" \
    cargo clippy --locked --all-targets -p lock-lab --target aarch64-unknown-linux-musl -- -D warnings
```
