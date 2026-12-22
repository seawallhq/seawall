# crates/library-tool

This crate builds `seawall-library`, a build-time tool of the check library. It does not ship with Seawall. Its one command writes the plant script of a range machine, a POSIX `sh` file. The script plants what [range/plants.toml](../../range/plants.toml) gives for the role and distribution of the machine. "Range formats" in [docs/designs/check_library.md](../../docs/designs/check_library.md) describes both range files.

`range/up.sh` runs the tool for each machine it starts and puts the script on the machine's seed. `range/provision.sh` runs the script inside the machine, as [range/README.md](../../range/README.md) says.

## The command

Run it from the repository root:

```sh
cargo run --locked -p library-tool -- plants <machine> [<variant>]
```

The tool reads two files of the repository:

*   The machines file `range/machines.toml`, or the file that `SEAWALL_RANGE_MACHINES` names, as for `range/up.sh`. The tool reads the `[[machine]]` table whose `name` is `<machine>`. The key `distribution` gives the distribution. The key `role` gives the role: `default`, `clean` or `planted`. The tool refuses a machine without `role`.
*   `range/plants.toml`, which `crates/checks` loads and checks against the built-in check library.

The script runs these actions:

*   `default`: none on any distribution.
*   `clean`: the `clean` actions of every plant without a variant that lists the distribution, in the order of `range/plants.toml`.
*   `planted`: their `planted` actions. With `<variant>`, the variant's plant replaces the plant of its check. Its actions run before the first plant that writes an entry of `/etc/passwd`, `/etc/shadow` or `/etc/group`, or last when there is none.

A variant needs a `planted` machine, and a plant of the machine's distribution must have it.

## The script

The script starts with `#!/bin/sh`, a comment that names the machine, its role, its distribution and the variant, and `set -eu`. When it has actions, `umask 022` follows, so a missing folder gets mode 0755. A plant with no action on the role adds nothing to the script. Each other plant has a comment with its check id and the commands of its actions:

| Action | Commands |
| --- | --- |
| `write_file` | `mkdir -p` of the folder, then `install` of `/dev/null` as the empty file with its owner, group and mode, then `printf '%s'` of the content into it. A file whose owner is not root fails in a sticky folder that is group-writable or world-writable, such as `/tmp` |
| `append_line` | When the last line of the file has no line feed, `printf '\n'` appended to the file. Then `printf '%s\n'` of the line, appended to the file |
| `chmod` | `chmod` of the mode on the path. A path that does not exist fails |
| `set_field` | `awk` writes the entries to a temporary file with the new field in each entry of the name. Then `cat` writes that file over the first one, which keeps its owner and mode. A name with no entry fails before the file changes |
| `systemctl` | `systemctl daemon-reload`, then `systemctl enable --now -- <unit>`, `systemctl try-reload-or-restart -- <unit>`, `systemctl mask --now -- <unit>` or `systemctl unmask -- <unit>`, by the verb. With `--`, `systemctl` never reads a unit name that starts with `-` as an option |
| `useradd` | `useradd --create-home` with the uid and the shell, then `passwd -d` for the password `empty` |
| `install_package` | `apt-get install <name>=<version>` with the options of `range/provision.sh` and `--no-install-recommends`, then `apt-mark hold` on a `planted` machine only. With the recommended packages, a planted machine installs up to 3.6 times as many, and one of them changes how the machine looks up names |
| `remove_package` | `apt-get purge <name>` with the same options. A name that no apt list has fails, and a package that is not installed does not |

Each value from `range/plants.toml` is one single-quoted word, with each quote in it written as `'\''`. The shell never expands it, and `printf '%s'` never reads it as a format. The script holds no time and no path of the host, so the same input gives the same script.

## Exit codes

*   0: the script is on standard output.
*   1: the tool refused the input, for example an unknown machine, a refused variant, or a file that does not load. One line `seawall-library: <reason>` goes to standard error, and nothing to standard output. When the tool cannot write the script, for example to a closed pipe, it also prints one line, `seawall-library: standard output: <error>`.
*   2: the arguments are wrong. The usage line goes to standard error.

## Files

*   [src/main.rs](src/main.rs): the command and the commands of each action. Its unit tests run the commands of `write_file`, `append_line`, `chmod` and `set_field` with `sh` in a temporary folder, and compare the text of the unit and package commands.
*   [tests/plants_tests.rs](tests/plants_tests.rs): runs the tool for each machine of `range/machines.toml`, and for each variant on each planted machine. It compares the output with the files of `tests/expected/`. A file there that no run writes fails the test. It also checks the refusals, among them a machine without `role`, and two machines with the role `default`, from a machines file in a temporary folder. One of them is on a distribution that no plant lists. Another test closes the standard output of the tool. A last test checks that only a `planted` machine holds its packages.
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
