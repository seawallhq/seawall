# checks-library

This folder holds the area files of the check library that ship with Seawall, and the provider files of domain assessment. Each area file holds the checks of one area as `[[check]]` entries, with the keys they share in `[defaults]`. A check says which facts to read on a target and which values are a finding. It names the distributions it runs on and, for a reversible check, the fix to apply. The format is in [Check format](../docs/designs/check_library.md#check-format) of the check library design and in [crates/checks/README.md](../crates/checks/README.md). The gateway builds the area files into itself.

## Area files

*   [ssh.toml](ssh.toml): 28 checks of the SSH server.
    *   `ssh-password-login` finds password login over SSH. Reversible: the fix turns password login off. The range plants `PasswordAuthentication yes`.
    *   25 checks each read one option of the server, such as `permitrootlogin` or `ciphers`. They are reversible with the step `sshd_set`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan.
    *   `ssh-access-limited` finds a server that names no users or groups who can sign in. `ssh-match-overrides` finds a `Match` block that sets a checked keyword again. Both are human-only.
    *   The range plants each of them except `ssh-pubkey-auth`, because the tool signs in with a key.
*   [accounts.toml](accounts.toml): `default-account-unlocked` finds an unlocked account from the helper's account list. Reversible: the fix locks the account. The range plants the account `guest`.
*   [firewall.toml](firewall.toml): the eight checks of "The firewall checks" below.
*   [packages.toml](packages.toml): `package-below-fixed` finds `libde265-0` below its fixed version, with one fixed version for Debian 13 and one for Ubuntu 24.04. Human-only: the tool gives advice and changes nothing. It has `retest = "always"`, so each re-test runs it on every target. The range plants the release version of `libde265-0`.
*   [services.toml](services.toml): 36 checks of services that run on the target and of packages that a server rarely needs.
    *   25 checks each read the state of one service, such as Avahi or CUPS, from its one to four units. A service is a finding when it is active or its unit file state is `enabled`. A unit in the state `generated` or `indirect` can also start at boot. It is a finding only while it is active. `service-ctrl-alt-del-off` is a finding until its unit is masked. The 25 checks are reversible with the step `service_disable`, which the helper does not perform yet. Until then, `fix plan` gives their advice, with the command to run, and no plan.
    *   Seven checks find a package: an FTP, NIS, rsh, telnet, talk or LDAP client, or `prelink`. They are human-only, because Seawall does not remove packages.
    *   `service-mta-local-only` finds a mail server that listens on port 25, 465 or 587 of a non-local address. `service-failed-units` finds a service in the state `failed`, and `service-restart-loop` one that restarted more than 5 times. The login prompts of the usual consoles, which the check names, do not count, because they restart at each logout. `service-ssh-active` finds a target whose `ssh.service` does not run. All four are human-only.
    *   The range plants each of them except `service-ssh-active`, because the tool signs in through that service.
*   [boot.toml](boot.toml): the check of "The release check" below.

Each check runs on Debian 13 and Ubuntu 24.04, and `boot-os-supported` on every Debian and Ubuntu release. All 75 checks are in the profile `strict`, and 60 are also in `baseline`. These 15 are in `strict` only: `firewall-open-ports-ruled`, `firewall-ufw-rate-limit`, `package-ldap-client-absent`, `service-autofs-off`, `service-kdump-off`, `service-restart-loop`, `service-web-server-off`, `ssh-ciphers-fips`, `ssh-client-alive-count`, `ssh-gssapi-off`, `ssh-kex-fips`, `ssh-macs-fips`, `ssh-match-overrides`, `ssh-tcp-forwarding-off` and `ssh-x11-localhost`. On a target of another distribution, a check writes no line.

### The firewall checks

| Check | A finding when | Class |
| --- | --- | --- |
| `firewall-default-drop` | The input firewall lets in traffic that no rule allows | Reversible, the fix is not built yet |
| `firewall-loopback-only-local` | The firewall does not drop a packet from outside that claims a loopback address | Reversible, the fix is not built yet |
| `firewall-open-ports-ruled` | A port listens on a non-local address and no firewall rule names it | Human-only |
| `firewall-seawall-tables-loaded` | A firewall table of Seawall has a file on the target but is not loaded | Human-only, `retest = "always"` |
| `firewall-ufw-rate-limit` | The firewall manager is `ufw` or `mixed`, and ufw does not limit new SSH connections | Human-only |
| `firewall-unexpected-listener` | A service outside the list of expected services listens on a non-local address | Human-only |
| `management-port-public` | Port 8080 listens on a non-local address and the firewall lets every network reach it | Reversible: the fix lets only the private address ranges reach the port |
| `firewall-one-manager` | Two or more firewall managers have rules for incoming traffic | Human-only |

*   The step of the first two checks is `firewall_default_drop`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   `firewall-unexpected-listener` leaves out the UDP ports 68 and 546 of DHCP clients, whatever the service. It does not see another program that listens on one of them.
*   `firewall-seawall-tables-loaded` covers each table with a file in `/etc/seawall-target/nftables/`. The fix of `management-port-public` gets its file when it is confirmed, after its health checks pass. An unconfirmed fix has no file, so the check does not see its table. A reboot removes that table, and the check stays clean.
*   `firewall-ufw-rate-limit` is also a finding for the manager `mixed`, which means two or more managers. The value does not name them. When ufw is not one of them, the finding does not apply.
*   `firewall-default-drop` stays a finding on a target with firewalld. The base chain of firewalld accepts, and a rule at its end rejects.
*   A stock cloud image of either distribution has no firewall rules. So `firewall-default-drop`, `firewall-loopback-only-local` and `firewall-open-ports-ruled` are findings on it.
*   The range plants `firewall-ufw-rate-limit` and `firewall-one-manager` with variants, and the others on each planted machine.

### The release check

`boot-os-supported` finds a Debian or Ubuntu release that no longer gets free security updates. It is human-only, and it has `retest = "always"`.

*   The finding names the date on which the free support ended, and each extended support programme with its end. Debian ELTS is paid and comes from a third party. Ubuntu has Ubuntu Pro and its Legacy add-on. The check cannot see whether the server has any of them.
*   The dates are in `SUPPORTED_RELEASES` of [crates/checks/src/tables.rs](../crates/checks/src/tables.rs), from the pages of Debian and Ubuntu. A release that is not in the table is `check_failed` with `release_unknown`.
*   The day comes from the clock of the tool's machine. A day earlier than the one on which the dates were read is `check_failed` with `clock_too_early`. A wrong clock that shows a later day gives a wrong state, and the check cannot detect it.
*   For Debian, the free support includes LTS, which covers fewer architectures and packages than the full support.
*   The range plants the check with the variant `os-release-old`.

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