# crates/library-tool

This crate builds `seawall-library`, a build-time tool of the check library. It does not ship with Seawall. The tool has these commands:

*   `plants` writes the plant script of a range machine, a POSIX `sh` file. The script plants what [range/plants.toml](../../range/plants.toml) gives for the role and distribution of the machine.
*   `advisories-fixture` writes a small, fixed set of advisory data for the images of the range.
*   `import-stig` writes a mapping that lists every rule of a DISA STIG as `unreviewed`. A person then compares the rules with the check library.
*   `record-sample` writes a synthetic record of a chosen size, to measure how long `seawall status` takes.

"Range formats" in [docs/designs/check_library.md](../../docs/designs/check_library.md) describes both range files. "Testing" in [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md) describes the advisory data of the range. "Mapping files" in [docs/designs/check_library_profiles.md](../../docs/designs/check_library_profiles.md) describes the mappings. "Record", item "Size", in [docs/designs/check_library.md](../../docs/designs/check_library.md) says what the record of `record-sample` is for.

`range/up.sh` runs `plants` for each machine it starts and puts the script on the machine's seed. `range/provision.sh` runs the script inside the machine, as [range/README.md](../../range/README.md) says.

## The command `plants`

Run it from the repository root:

```sh
cargo run --locked -p library-tool -- plants <machine> [<variant>]
```

The command reads two files of the repository:

*   The machines file `range/machines.toml`, or the file that `SEAWALL_RANGE_MACHINES` names, as for `range/up.sh`. The tool reads the `[[machine]]` table whose `name` is `<machine>`. The key `distribution` gives the distribution. The key `role` gives the role: `default`, `clean` or `planted`. The tool refuses a machine without `role`.
*   `range/plants.toml`, which `crates/checks` loads and checks against the built-in check library.

The script runs these actions:

*   `default`: none on any distribution.
*   `clean`: the `clean` actions of every plant without a variant that lists the distribution, in the order of `range/plants.toml`.
*   `planted`: their `planted` actions. With `<variant>`, the variant's plant replaces the plant of its check. Its actions run before the first plant that writes an entry of `/etc/passwd`, `/etc/shadow` or `/etc/group`, or last when there is none.

A variant needs a `planted` machine, and a plant of the machine's distribution must have it.

## The script

The script starts with `#!/bin/sh` and a comment that names the machine, its role, its distribution and the variant. Then come the line `# shellcheck disable=SC2016` and `set -eu`. When it has actions, `umask 022` follows, so a missing folder gets mode 0755. A plant with no action on the role adds nothing to the script. Each other plant has a comment with its check id and the commands of its actions:

| Action | Commands |
| --- | --- |
| `write_file` | `mkdir -p` of the folder, then `install` of `/dev/null` as the empty file with its owner, group and mode, then `printf '%s'` of the content into it. A file whose owner is not root fails in a sticky folder that is group-writable or world-writable, such as `/tmp` |
| `append_line` | When the last line of the file has no line feed, `printf '\n'` appended to the file. Then `printf '%s\n'` of the line, appended to the file |
| `chmod` | `chmod` of the mode on the path. A path that does not exist fails |
| `remove` | `rm -f -- <path>`, which also passes when the file does not exist |
| `sysctl` | `sysctl -q -w <key>=<value>`, then `sysctl -n <key>`, with each run of blanks as one space. The script ends with a message when the value that it reads back differs, because `sysctl` of Ubuntu 22.04 exits 0 on a value that the kernel refuses |
| `modprobe` | `modprobe -- <module>`. A module that the kernel does not have fails |
| `set_field` | `awk` writes the entries to a temporary file with the new field in each entry of the name. Then `cat` writes that file over the first one, which keeps its owner and mode. A name with no entry fails before the file changes |
| `groupadd` | `groupadd -- <name>` |
| `systemctl` | `systemctl daemon-reload`, then `systemctl enable --now -- <unit>`, `systemctl disable -- <unit>`, `systemctl disable --now -- <unit>`, `systemctl try-reload-or-restart -- <unit>`, `systemctl mask --now -- <unit>` or `systemctl unmask -- <unit>`, by the verb. With `--`, `systemctl` never reads a unit name that starts with `-` as an option |
| `second_disk` | One call `second_disk <folder> bind[,<option>...]` of a shell function that the script holds once, before the first plant. The function finds the second disk by its serial `seawall-disk2`. It formats the disk only when the disk is empty. Then it copies the folder there, adds a bind line to `/etc/fstab`, and mounts the copy over the folder. For `/var` and `/var/log`, it stops the running units of syslog and snapd before the copy and starts them after the mount. A repeat with the same options changes nothing. A missing disk, or another line for the folder in `/etc/fstab`, ends the script with a message. So does a copy that fails three times |
| `useradd` | `useradd --create-home` with the uid and the shell, then `passwd -d` for the password `empty` |
| `install_package` | `apt-get install <name>=<version>` with the options of `range/provision.sh` and `--no-install-recommends`, then `apt-mark hold` on a `planted` machine only. With the recommended packages, a planted machine installs up to 3.6 times as many, and one of them changes how the machine looks up names |
| `remove_package` | `apt-get purge <name>` with the same options. A name that no apt list has fails, and a package that is not installed does not |

Each value from `range/plants.toml` is one single-quoted word, with each quote in it written as `'\''`. The shell never expands it, and `printf '%s'` never reads it as a format. shellcheck reports a `$` in single quotes as SC2016, so the script turns that check off. The script holds no time and no path of the host, so the same input gives the same script.

## The command `advisories-fixture`

Run it from the repository root:

```sh
cargo run --locked -p library-tool -- advisories-fixture --machines range/machines.toml --out <folder> [--data-time <time>] [--empty]
```

The data comes from pins, so a result that uses it does not change with the advisories of the day. No case of the range test reads the data (not built yet).

| Option | Meaning |
| --- | --- |
| `--machines <file>` | Required. The machines file. The command does not read `SEAWALL_RANGE_MACHINES` |
| `--out <folder>` | Required. The new folder, which can be the `feed_dir` of an `[advisories]` table. The command refuses a path that exists, and a folder whose parent does not exist |
| `--data-time <time>` | The time of the data, as `YYYY-MM-DDTHH:MM:SSZ`. The default is the time of the run. A time in the past gives old data. The command refuses a time after the run |
| `--empty` | Lists each release with no entry, which a reader takes as no data for that release |

The options can come in any order, each at most once. The folder has the form that [crates/fetch](../fetch/README.md) writes:

*   `generations/<name>/<release id>.json`: the fixes of one release, such as `debian-13.json`. `<name>` is the time of the run.
*   `generations/<name>/meta.json`: the time, the checksum and the number of entries of each release. Its `url` is on the reserved domain `fixture.invalid`, and its `download_sha256` is the checksum of the machines file.
*   `current`: a link to `generations/<name>`. The command makes it last, so a folder without it is not complete.

Each `[image.<name>]` table gives one release, that of the machines that name the image. Its file has two fixes in the free archive: `planted_source` at `fixed_version` with `advisory_ids`, and the source `linux` at `kernel_fixed_version` with `kernel_advisory_ids`. "Move a pin" in [range/README.md](../../range/README.md) describes these keys. An id can stand only once in a key. The key `boot_kernel_old` is required too, but the data does not hold it. Its value has the form of a kernel release, such as `6.8.0-137-generic`.

The checks of [crates/advisories](../advisories/README.md) run on the data before the command makes the folder. They also run on the pins with `--empty`. After a write error, the command removes the folder again. If a run was killed, delete its folder before you use the same path again.

## The command `import-stig`

DISA publishes a STIG as a zip archive with one XCCDF file, whose name ends in `xccdf.xml`. Download the archive, compute its SHA-256, and unpack it outside the repository. Then run the command from the repository root:

```sh
cargo run --locked -p library-tool -- import-stig <xccdf file> --version <V1R6> --source-url <url> --source-sha256 <hex> > <new file> &&
    mkdir -p checks-library/mapping &&
    test ! -e checks-library/mapping/<short>.toml &&
    mv <new file> checks-library/mapping/<short>.toml
```

`<new file>` is a path outside `checks-library/mapping/`, on the same file system as the repository. The `mv` is then one rename, and a stopped `mv` leaves no part of the mapping. `<short>` is the value of `short` in the output, such as `stig-ubuntu-24.04-v1r6`.

Keep the file only when the command exits 0. A stopped run can leave a part of the mapping that is still valid TOML. Never write the output over a reviewed mapping, because that deletes its judgments.

When the mapping exists already, `test` stops the command line without a message. The output then stays in `<new file>`.

| Argument | Meaning |
| --- | --- |
| `<xccdf file>` | The XML file from the archive. It comes before the options |
| `--version <V1R6>` | The version and release of the STIG. The command refuses a file of another release |
| `--source-url <url>` | The `https://` address of the archive |
| `--source-sha256 <hex>` | The SHA-256 of the archive, not of the XML file, as 64 lower-case hexadecimal digits. The command checks only the form, because it does not have the archive |

All three options are required, in any order, each once.

The output has the keys of the benchmark, then one `[[item]]` for each rule in the order of the file: `id`, `vuln_id`, `rule_id`, `severity`, `cci` and `status = "unreviewed"`. It holds no title, description, check or fix text of DISA. An `ident` of the system `http://cyber.mil/legacy` holds an id of the rule in an older STIG. The command skips it.

So that no rule is left out, the command refuses the file in these cases:

*   The file is not complete, is not UTF-8 text, or has a document type declaration.
*   The command finds an XML error, such as a wrong end tag. It does not find every error in the parts that it does not read, such as a malformed attribute.
*   The title is not that of a STIG for an LTS release of Ubuntu.
*   A group has no rule or more than one, or a group or a rule stands at another place.
*   The groups differ from those that a profile of the file selects, or a `select` is not `selected`.
*   A rule has no id, no CCI, an `ident` of an unknown system, or a severity other than `high`, `medium` and `low`.
*   A value does not have the form that a mapping needs, or an id occurs twice.

## The command `record-sample`

Run it from the repository root:

```sh
cargo run --release --locked -p library-tool -- record-sample --bytes <n> --out <folder>
```

| Option | Meaning |
| --- | --- |
| `--bytes <n>` | Required. The smallest size of the record, as a whole number from 1 on. There is no upper limit |
| `--out <folder>` | Required. The new folder. The command refuses a path that exists, and a folder whose parent does not exist |

The options can come in any order, each once. The command writes whole runs until the record has at least `<n>` bytes. So the smallest record is one run of 20 targets, about 12 MB. When the next line does not fit in 16 MiB, a new file starts, as in the gateway. The same options and the same check library give the same bytes.

The record is synthetic, and no server was read for it. Every line has the installation `synthetic-sample`, the targets are `sample-01` to `sample-20`, and their hosts are on the reserved domain `sample.invalid`. Never keep such a record as evidence of a check.

The record holds one run of `check` a day from 2026-01-01, with the profile `strict` on targets with `debian 13`. The checks and their reads come from the built-in check library. The lines have the fields that the gateway writes:

*   A `run` line at the start and at the end of each run.
*   For each target, one `read` line for each read of the profile, then one `check` line for each check that runs on `debian 13`.

One check in 40 is a `finding`, so `seawall status` exits 1.

The gate line is left out, because the gateway writes one only for a target that it stops. A check of `strict` can require a check outside the profile, and the gateway then writes a line for that check too. No check does so today. When one does, the command stops with an error that names it.

We chose the length of the values, and no server gave it. The value of `os_release` is `debian 13`. Four reads have a value of 16 KiB, the largest that a line holds whole: `active_units`, `listening_ports`, `glob_meta bin_dirs` and `glob_meta lib_dirs`. On a server, these values can be long, and the number of accounts does not change them. A `check` line repeats the values that it used, so a long value of a read that many checks share makes the record much larger. Few checks use these four. Every other value has 32 characters.

When the profile no longer has one of the four reads, the command stops with an error.

The command prints one line when the record is complete:

```text
synthetic record: <bytes> bytes, <lines> lines, <files> files, <runs> runs, last fingerprint <hex>
```

Use the folder only after exit 0. After an error, such as a full disk, the command removes the folder again. If a run was killed, delete its folder before you use the same path again. The command does not sync the files. If the machine loses power soon after the command, make the record again.

To measure `status` on a record of 1 GiB, build both programs first, so that no build time counts:

```sh
cargo build --release --locked -p library-tool -p cli
target/release/seawall-library record-sample --bytes 1073741824 --out <folder>
time target/release/seawall status --record <folder>
```

A line with `no_complete_run`, or an error of the record, means that the sample is wrong. Delete the folder after the measurement.

## Exit codes

*   0: the script of `plants` or the mapping of `import-stig` is on standard output, or the folder of `advisories-fixture` or `record-sample` is complete. `advisories-fixture` prints nothing.
*   1: the tool refused the input, for example an unknown machine, a refused variant, a bad pin, an `--out` that exists, a refused `--bytes`, a refused STIG file, or a file that does not load. One line `seawall-library: <reason>` goes to standard error, and nothing to standard output. When the tool cannot write the script or the mapping, for example to a closed pipe, it also prints one line, `seawall-library: standard output: <error>`.
*   2: the arguments are wrong. The usage line goes to standard error.

## Files

*   [src/main.rs](src/main.rs): the arguments, and the command `plants` with the shell commands of each action. Its unit tests run the commands that change files with `sh` in a temporary folder. They run those of `sysctl`, `modprobe` and `second_disk` with stand-in programs, and only compare the text of the unit and package commands.
*   [src/fixture.rs](src/fixture.rs): the command `advisories-fixture`.
*   [src/import_stig.rs](src/import_stig.rs): the command `import-stig`.
*   [src/record_sample.rs](src/record_sample.rs): the command `record-sample`. Its unit test writes a record of more than one run and more than one file, and checks its chain.
*   [tests/advisories_fixture_tests.rs](tests/advisories_fixture_tests.rs): reads the data of `advisories-fixture` with the checks of `crates/advisories`, and checks the refusals. Its table of kernel versions moves with the pins of the images.
*   [tests/import_stig_tests.rs](tests/import_stig_tests.rs): runs `import-stig` on `tests/fixtures/xccdf-small.xml`, a made-up file, and compares the output with `tests/fixtures/xccdf-small.toml`. It also checks the refusals.
*   [tests/record_sample_tests.rs](tests/record_sample_tests.rs): reads the smallest record of `record-sample` with `crates/evidence`, and checks the refusals.
*   [tests/plants_tests.rs](tests/plants_tests.rs): runs `plants` for each machine of `range/machines.toml` and each variant. It compares the output with the files of `tests/expected/`, and a file there that no run writes fails the test. It also checks the refusals.
*   `tests/expected/`: the committed scripts, one per machine, `<machine>.sh`, and one per variant, `<machine>.<variant>.sh`. `scripts/check.sh` runs shellcheck on them. A copy of the folder is what `SEAWALL_RANGE_PLANTS` of `range/up.sh` names on a range host without `cargo`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p library-tool --locked
```

After a change to `range/plants.toml` or to the commands, write the expected scripts again and review their diff:

```sh
SEAWALL_BLESS=1 cargo test -p library-tool --locked
```
