# crates/library-tool

This crate builds `seawall-library`, a build-time tool of the check library. It does not ship with Seawall. The tool has two commands for the test range:

*   `plants` writes the plant script of a range machine, a POSIX `sh` file. The script plants what [range/plants.toml](../../range/plants.toml) gives for the role and distribution of the machine.
*   `advisories-fixture` writes a small, fixed set of advisory data for the images of the range.

"Range formats" in [docs/designs/check_library.md](../../docs/designs/check_library.md) describes both range files. "Testing" in [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md) describes the advisory data of the range.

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
| `set_field` | `awk` writes the entries to a temporary file with the new field in each entry of the name. Then `cat` writes that file over the first one, which keeps its owner and mode. A name with no entry fails before the file changes |
| `groupadd` | `groupadd -- <name>` |
| `systemctl` | `systemctl daemon-reload`, then `systemctl enable --now -- <unit>`, `systemctl disable -- <unit>`, `systemctl disable --now -- <unit>`, `systemctl try-reload-or-restart -- <unit>`, `systemctl mask --now -- <unit>` or `systemctl unmask -- <unit>`, by the verb. With `--`, `systemctl` never reads a unit name that starts with `-` as an option |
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
| `--data-time <time>` | The time of the data, as `YYYY-MM-DDTHH:MM:SSZ`. The default is the time of the run. A time in the past gives old data |
| `--empty` | Lists each release with no entry, which a reader takes as no data for that release |

The options can come in any order, each at most once. The folder has the form that [crates/fetch](../fetch/README.md) writes:

*   `generations/<name>/<release id>.json`: the fixes of one release, such as `debian-13.json`. `<name>` is the time of the run.
*   `generations/<name>/meta.json`: the time, the checksum and the number of entries of each release. Its `url` is on the reserved domain `fixture.invalid`, and its `download_sha256` is the checksum of the machines file.
*   `current`: a link to `generations/<name>`. The command makes it last, so a folder without it is not complete.

Each `[image.<name>]` table gives one release, that of the machines that name the image. Its file has two fixes in the free archive: `planted_source` at `fixed_version` with `advisory_ids`, and the source `linux` at `kernel_fixed_version` with `kernel_advisory_ids`. "Move a pin" in [range/README.md](../../range/README.md) describes these keys. The key `boot_kernel_old` is required too, but the data does not hold it.

The checks of [crates/advisories](../advisories/README.md) run on the data before the command makes the folder. They also run on the pins with `--empty`. After a write error, the command removes the folder again. If a run was killed, delete its folder before you use the same path again.

## Exit codes

*   0: the script of `plants` is on standard output, or the folder of `advisories-fixture` is complete. `advisories-fixture` prints nothing.
*   1: the tool refused the input, for example an unknown machine, a refused variant, a bad pin, an `--out` that exists, or a file that does not load. One line `seawall-library: <reason>` goes to standard error, and nothing to standard output. When the tool cannot write the script, for example to a closed pipe, it also prints one line, `seawall-library: standard output: <error>`.
*   2: the arguments are wrong. The usage line goes to standard error.

## Files

*   [src/main.rs](src/main.rs): the arguments, and the command `plants` with the shell commands of each action. Its unit tests run the commands that change files with `sh` in a temporary folder, and only compare the text of the unit and package commands.
*   [src/fixture.rs](src/fixture.rs): the command `advisories-fixture`.
*   [tests/advisories_fixture_tests.rs](tests/advisories_fixture_tests.rs): reads the data of `advisories-fixture` with the checks of `crates/advisories`, and checks the refusals. Its table of kernel versions moves with the pins of the images.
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
