# checks-library

This folder holds the check files that ship with Seawall. Each file says which fact to read on a target, which value is a finding and, for a reversible file, which fix to apply. The format is in [Check files](../docs/designs/seawall.md#check-files) of the design and in [crates/checks/README.md](../crates/checks/README.md).

## Files

*   [ssh-password-login.toml](ssh-password-login.toml): finds password login over SSH. Reversible: the fix turns password login off. The range plants `PasswordAuthentication yes`.
*   [default-account-unlocked.toml](default-account-unlocked.toml): finds an unlocked account from the helper's account list. Reversible: the fix locks the account. The range plants the account `guest`.
*   [management-port-public.toml](management-port-public.toml): finds port 8080 listening on a non-local address while the firewall allows it. Reversible: the fix lets only the private address ranges reach the port. The range plants a web server on port 8080.
*   [package-below-fixed.toml](package-below-fixed.toml): finds `libde265-0` below its fixed version, with one fixed version for Debian 13 and one for Ubuntu 24.04. Human-only: the tool gives advice and changes nothing. The range plants the release version of `libde265-0`.

What the range plants on each machine is in [range/README.md](../range/README.md).

## Test

`crates/checks/tests/library_tests.rs` loads every file of this folder and checks it against the design and the range. Run it from the repository root:

```sh
cargo test -p checks --locked
```
