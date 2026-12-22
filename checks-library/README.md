# checks-library

This folder holds the area files of the check library that ship with Seawall, and the provider files of domain assessment. Each area file holds the checks of one area as `[[check]]` entries, with the keys they share in `[defaults]`. A check says which facts to read on a target and which values are a finding. It names the distributions it runs on and, for a reversible check, the fix to apply. The format is in [Check format](../docs/designs/check_library.md#check-format) of the check library design and in [crates/checks/README.md](../crates/checks/README.md). The gateway builds the area files into itself.

## Area files

*   [ssh.toml](ssh.toml): `ssh-password-login` finds password login over SSH. Reversible: the fix turns password login off. The range plants `PasswordAuthentication yes`.
*   [accounts.toml](accounts.toml): `default-account-unlocked` finds an unlocked account from the helper's account list. Reversible: the fix locks the account. The range plants the account `guest`.
*   [firewall.toml](firewall.toml): `management-port-public` finds port 8080 listening on a non-local address while the firewall allows it. Reversible: the fix lets only the private address ranges reach the port. The range plants a web server on port 8080.
*   [packages.toml](packages.toml): `package-below-fixed` finds `libde265-0` below its fixed version, with one fixed version for Debian 13 and one for Ubuntu 24.04. Human-only: the tool gives advice and changes nothing. It has `retest = "always"`, so each re-test runs it on every target. The range plants the release version of `libde265-0`.

Each check runs on Debian 13 and Ubuntu 24.04 and is in the profiles `baseline` and `strict`. On a target of another distribution, a check writes no line.

## Expected files

[expected/](expected/) holds one file for each distribution, `debian-13.toml` and `ubuntu-24.04.toml`. Each file gives the expected state of each check on the `default` machine of the range. [range/README.md](../range/README.md), "The default role", lists what such a machine has besides its stock cloud image. The case `default-expected` of the range test, [crates/range-test](../crates/range-test/README.md), compares every check of a range run with it. `seawall-range-test --bless-expected` writes the files from a range run. A pull request can change a state through an image pin, a snapshot or a check. That pull request changes the file too, so its diff shows the changed default.

## Provider files

[providers/](providers/) holds data that domain assessment builds into its library, [crates/domain](../crates/domain/README.md). It has one file, [root-hints.txt](providers/root-hints.txt): the names and addresses of the 13 DNS root servers, where the resolver starts. The file comes from [named.root](https://www.internic.net/domain/named.root) of IANA, last updated on 2026-11-12. "Host classes and the provider list" in [domain_assessment.md](../docs/designs/domain_assessment.md) gives its format. The gateway does not read this folder.

## The range

What the range plants on each machine is in [range/README.md](../range/README.md). [range/plants.toml](../range/plants.toml) gives the same plants in the library's format, for each check and distribution, with the value of each read on a planted and on a clean machine.

## Test

`crates/checks/tests/library_tests.rs` loads the area files of this folder and checks each check against the range. `crates/checks/tests/plant_tests.rs` evaluates each check on the values of its plant. Run them from the repository root:

```sh
cargo test -p checks --locked
```
