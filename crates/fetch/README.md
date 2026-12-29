# crates/fetch

This crate is `seawall-fetch`. The program downloads the security feeds of Debian and Ubuntu, converts them with [crates/advisories](../advisories/README.md), and writes one checked generation of the data. It is the only part of Seawall that talks to the feeds. It implements the fetcher of "Fetch and conversion" in [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md).

`packaging/seawall-fetch.timer` starts the program once a day, through `packaging/seawall-fetch.service`. [docs/install.md](../../docs/install.md#10-start-the-daily-download-of-security-data) installs both. [crates/gateway](../gateway/README.md) reads the data at its start, at each run of checks and on request. A weekly workflow on GitHub runs the program on the live feeds. It opens an issue when a release fails ([CONTRIBUTING.md](../../CONTRIBUTING.md#scheduled-jobs), "Scheduled jobs").

## Run

From the repository root:

```sh
cargo run --locked -p fetch -- [--config <file>] [--from-file <release id>=<file>]...
```

The program reads the table `[advisories]` of the configuration, by default `/etc/seawall/config.toml`. It ignores the other keys. Without the table, it uses the default sources and the folder `/var/lib/seawall-feed`. "The `[advisories]` table" of the design lists the keys.

The gateway reads the same table from its own configuration file. When `--config` names another file here, give both files the same table, so that the gateway finds the folder and the releases.

The folder `feed_dir` must exist, and it must be a real folder and not a link. This program follows a link there, but the gateway refuses to read the data. Always run the program as the owner of `feed_dir`. In the packaged installation, that is the user `seawall-feed`. A run as another user, such as root, leaves files that the owner cannot write. The program needs no root.

**Without internet access.** [docs/install.md](../../docs/install.md#on-a-machine-without-internet-access) gives the commands for an installed Seawall. Download the feeds on another machine and copy them with their modification times. Then pass one `--from-file` for each release, such as `--from-file debian-13=<file>`. The modification time of a file becomes the fetch time of its data. The program then opens no connection, and every release that you do not name keeps its data.

**RHEL, Rocky Linux and AlmaLinux.** The table accepts a source with the format `rpm-advisories` for these releases, but the program has no converter for it yet. Each such release gives a failure line, so the run exits with 1. The program sends no request for it and does not open its file of `--from-file`. The other releases get new data, and a release that already has data keeps it.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every asked source gave its data, or the data did not change |
| 1 | At least one source failed, or the run stopped |
| 2 | The configuration cannot be read or is invalid, or `SSL_CERT_FILE` or `SSL_CERT_DIR` is set on a download |
| 64 | The arguments are wrong |

Each failure is one line on standard error, such as `seawall-fetch: debian-13: the download failed: http status: 404`. A new generation is one line on standard output, with the number of entries of each release.

When a run has at least one failure line and only a part of the system's certificate store can be read, one more line comes first. It names the first error of the store, which can be the reason for a failed download.

## Failures

A failure belongs to one release. The other releases get new data. The failed release keeps its file and its old data time, so its data goes stale when the failure lasts. When no release has new data, the program writes nothing.

These errors stop the run, and the current generation stays:

*   Another run holds the lock.
*   `feed_dir` cannot be written.
*   A download cannot be read back from the disk.
*   The program needs the old data of a release and cannot read it.

The program first prints the other failures of the run, then the error. When a step fails after the new generation has its name and before the link moves, the program removes that generation. When that removal fails, its line is one of the other failures.

Old data with a wrong checksum or another form is not kept, because no reader accepts it. The program prints a line for it.

## Files in `feed_dir`

| Path | Holds |
| --- | --- |
| `current` | A link to the current generation, `generations/<name>` |
| `generations/<name>/` | `meta.json` and one `<release id>.json` for each release. The name is the time of the run, such as `20261223T040000Z` |
| `lock` | Nothing. A run holds a lock on it |
| `generations/.new`, `current.new`, `download.new` | What a killed run can leave. The next run removes them right after it takes the lock |

The program keeps the three newest generations, the current one and the one before it.

## Connections

The program uses HTTPS only, also after a redirect. It trusts the authorities of the system's certificate store. It refuses a download when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, because each one replaces that store. It takes no proxy from the environment.

| What | Limit |
| --- | --- |
| Size of a download | 512 MiB |
| Time of a download | 30 minutes |
| Time of a conversion | 30 minutes |

The converters have limits of their own, which [crates/advisories](../advisories/README.md) lists.

## Source files

*   [src/main.rs](src/main.rs): the arguments, the configuration, the certificate store, the messages and the exit codes.
*   [src/lib.rs](src/lib.rs): `run`, the whole run without the command line.
*   [src/download.rs](src/download.rs): the HTTPS client, and the reader that takes the checksum and stops a slow conversion.
*   [src/store.rs](src/store.rs): the lock, the current generation, the switch to a new one and the removal of old ones.
*   [tests/fetch_tests.rs](tests/fetch_tests.rs): whole runs against a local HTTPS server, and the program with its exit codes.
*   [tests/support/mod.rs](tests/support/mod.rs): the feeds that the local server serves. The unit tests use it too.
*   [tests/support/server.rs](tests/support/server.rs): the local server, with a test authority. The tests of [crates/https](../https/README.md) and [crates/lookup](../lookup/README.md) use it too.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p fetch --locked
```

The tests use the excerpts in [crates/advisories/tests/fixtures](../advisories/tests/fixtures/README.md). No test connects to a real feed.
