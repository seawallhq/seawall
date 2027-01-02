# checks-library

This folder holds the area files of the check library that ship with Seawall. It also holds the outside check files, the provider files and the nuclei template set of domain assessment. Each area file holds the checks of one area as `[[check]]` entries, with the keys they share in `[defaults]`. A check says which facts to read on a target and which values are a finding. It names the distributions it runs on and, for a reversible check, the fix to apply. The format is in [Check format](../docs/designs/check_library.md#check-format) of the check library design and in [crates/checks/README.md](../crates/checks/README.md). The gateway builds the area files into itself.

A check file that a person approves is separate from the files of this folder. It is always human-only, and the approval holds for its exact bytes. The approval is built, but an approved file does not run yet.

## Area files

*   [ssh.toml](ssh.toml): 34 checks of the SSH server, its files and the SSH client.
    *   `ssh-password-login` finds password login over SSH. Reversible: the fix turns password login off. The range plants `PasswordAuthentication yes`.
    *   25 checks read options of the server, such as `permitrootlogin` or `ciphers`. 23 of them read one option each. `ssh-tcp-forwarding-off` and `ssh-x11-forwarding-off` also read `DisableForwarding`, which can stop forwarding while the option of the check stays `yes`. `ssh-x11-forwarding-off` reads the version of `openssh-server` too, because `DisableForwarding` does not stop X11 before the fix of CVE-2025-32728. It also reads the keywords of the `Match` blocks, because a block can turn forwarding on again for some logins. The 25 checks are reversible with the step `sshd_set`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan.
    *   `ssh-access-limited` finds a server that names no users or groups who can sign in. `ssh-match-overrides` finds a `Match` block that sets a checked keyword again. Both are human-only.
    *   Four checks read the owner and the mode of files. `ssh-config-perms` reads those of `sshd_config`, and `ssh-dropin-perms` those of the drop-in files whose name ends in `.conf`, which are the ones that `sshd` reads. `ssh-host-private-keys` and `ssh-host-public-keys` read those of the host keys. A link is a finding, because its own mode is always `0777`. `ssh-host-private-keys` also reads each key that a `HostKey` line names at another path. It is a finding too when no file matches `/etc/ssh/ssh_host_*_key`, or when none of the `HostKey` files exists. With `HostKeyAgent`, a `HostKey` line can name a public key that everyone can read. The check cannot tell that key from a private key, so it is a finding. All four are reversible with the steps `file_restrict` and `glob_restrict`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan. `glob_restrict` covers only the standard paths, so fix a key at another path by hand.
    *   `ssh-client-ciphers-fips` and `ssh-client-macs-fips` find an SSH client whose list for all hosts is not the FIPS list. They do not find a list that a `Host <name>` or `Match` block sets for some hosts, or a list in the `~/.ssh/config` of a user. Both are human-only.
    *   The helper writes its own `00-seawall.conf` with mode 0600, which `ssh-dropin-perms` accepts. An older helper wrote it with mode 0644, which is a finding.
    *   The range plants each of them except `ssh-pubkey-auth`, because the tool signs in with a key.
*   [accounts.toml](accounts.toml): the 32 checks of "The accounts checks" below.
*   [pam.toml](pam.toml): the 21 checks of "The login stack checks" below.
*   [cron.toml](cron.toml): the checks of "The cron checks" below.
*   [firewall.toml](firewall.toml): the eight checks of "The firewall checks" below.
*   [files.toml](files.toml): the 25 checks of "The files checks" below.
*   [packages.toml](packages.toml): `package-below-fixed` finds `libde265-0` below its fixed version, with one fixed version for each distribution. Human-only: the tool gives advice and changes nothing. It has `retest = "always"`, so each re-test runs it on every target. The range plants the release version of `libde265-0`.
*   [services.toml](services.toml): 36 checks of services that run on the target and of packages that a server rarely needs.
    *   25 checks each read the state of one service, such as Avahi or CUPS, from its one to four units. A service is a finding when it is active or its unit file state is `enabled`. A unit in the state `generated` or `indirect` can also start at boot. It is a finding only while it is active. `service-ctrl-alt-del-off` is a finding until its unit is masked. The 25 checks are reversible with the step `service_disable`, which the helper does not perform yet. Until then, `fix plan` gives their advice, with the command to run, and no plan.
    *   Seven checks find a package: an FTP, NIS, rsh, telnet, talk or LDAP client, or `prelink`. They are human-only, because Seawall does not remove packages.
    *   `service-mta-local-only` finds a mail server that listens on port 25, 465 or 587 of a non-local address. `service-failed-units` finds a service in the state `failed`, and `service-restart-loop` one that restarted more than 5 times. The login prompts of the usual consoles, which the check names, do not count, because they restart at each logout. `service-ssh-active` finds a target whose `ssh.service` does not run. All four are human-only.
    *   The range plants each of them except `service-ssh-active`, because the tool signs in through that service.
*   [sudo.toml](sudo.toml): the ten checks of "The sudo checks" below.
*   [logging.toml](logging.toml): the ten checks of "The logging checks" below.
*   [time.toml](time.toml): the seven checks of "The time checks" below.
*   [mounts.toml](mounts.toml): the 26 checks of "The mounts checks" below.
*   [audit.toml](audit.toml): the 35 checks of "The audit checks" below.
*   [boot.toml](boot.toml): the checks of "The release check" and "The boot checks" below.
*   [sysctl.toml](sysctl.toml): the checks of "The kernel settings checks" below.
*   [kmod.toml](kmod.toml): the checks of "The kernel module checks" below.

Each check but one runs on Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04. `audit-aide-scheduled` does not run on Ubuntu 22.04. `boot-os-supported` also runs on the other releases that "The release check" names. All 325 checks are in the profile `strict`, and 217 are also in `baseline`. The other 108 are in `strict` only. All 35 checks of the audit system are among them. Thirteen are checks of accounts, which "The accounts checks" marks. Another 11 are checks of the login stack, which "The login stack checks" marks. The kernel settings have eight, the kernel modules five, the boot checks seven and the mounts five, and their sections name them. The other 24 are `at-allow-exists`, `cron-allow-exists`, `firewall-open-ports-ruled`, `firewall-ufw-rate-limit`, `logging-remote-host`, `package-ldap-client-absent`, `service-autofs-off`, `service-kdump-off`, `service-restart-loop`, `service-web-server-off`, `ssh-ciphers-fips`, `ssh-client-alive-count`, `ssh-client-ciphers-fips`, `ssh-client-macs-fips`, `ssh-gssapi-off`, `ssh-kex-fips`, `ssh-macs-fips`, `ssh-match-overrides`, `ssh-tcp-forwarding-off`, `ssh-x11-localhost`, `su-restricted`, `sudo-all-rules-listed`, `time-chrony-maxpoll` and `time-servers-set`. On a target of another distribution, a check writes no line. The other lines of the target then hold the number of checks with no rule for its release. `seawall check`, `status` and `report` print it.

The `[defaults]` table of each area file but `boot.toml` lists the four releases. A check that cannot hold on one of them leaves it out with a `distributions` list of its own. Today only `audit-aide-scheduled` does so, for Ubuntu 22.04, where the package `aide-common` has a cron job and no timer. The reason for such a gap goes into this section, and the check and the release go into the list `LEFT_OUT` of [crates/checks/src/tables.rs](../crates/checks/src/tables.rs). A test there fails on a gap that the list does not have.

### The accounts checks

| Check | A finding when | Profiles |
| --- | --- | --- |
| `default-account-unlocked` | An account of the helper's account list is unlocked | Both |
| `accounts-empty-password` | An account has an empty password | Both |
| `accounts-password-shadowed` | An account has its password hash in `/etc/passwd` | Both |
| `accounts-root-locked` | `root` has a password | `strict` |
| `accounts-root-locked-or-set` | `root` has an empty password | Both |
| `accounts-duplicate-name` | Two accounts have the same name | Both |
| `accounts-duplicate-uid` | Two accounts have the same user id | Both |
| `accounts-encrypt-method` | `ENCRYPT_METHOD` is not `YESCRYPT` or `SHA512` | Both |
| `accounts-home-owner-mode` | The home folder of a login account has another owner, is open to more users than mode 0750 allows, or cannot be read. For `seawall-read` and `seawall-write`, the owner must be root and not the account | Both |
| `accounts-invalid-shell-locked` | An account with no login shell has a password | `strict` |
| `accounts-root-gid0` | The primary group of `root` is not group 0 | Both |
| `accounts-root-path` | A folder of root's `PATH` is relative, writable by others or not owned by `root`, or another user can make or replace it | Both |
| `accounts-shadow-group-empty` | The group `shadow` has a member, or is the primary group of an account | Both |
| `accounts-system-no-shell` | A system account has a login shell | `strict` |
| `accounts-uid0-only-root` | An account other than `root` has user id 0 | Both |
| `groups-gid0-only-root` | A group other than `root` has group id 0 | Both |
| `accounts-existing-inactive` | An account with a password stays open for more than 45 days after the password expires | `strict` |
| `accounts-existing-max-age` | The password of an account lasts more than 365 days | `strict` |
| `accounts-existing-min-age` | An account can change its password again on the same day | `strict` |
| `accounts-gid-exists` | The primary group of an account does not exist | Both |
| `accounts-home-exists` | The home folder of a login account does not exist or cannot be read | Both |
| `accounts-inactive` | `INACTIVE` for new accounts is unset, -1 or above 45 | `strict` |
| `accounts-last-change-past` | The last password change of an account lies in the future | Both |
| `accounts-nologin-not-in-shells` | `/etc/shells` lists `nologin` | `strict` |
| `accounts-pass-max-days` | `PASS_MAX_DAYS` is unset, -1 or above 365 | `strict` |
| `accounts-pass-min-days` | `PASS_MIN_DAYS` is unset or below 1 | `strict` |
| `accounts-pass-warn-age` | `PASS_WARN_AGE` is unset or below 7 | Both |
| `accounts-root-umask` | No shell file sets the umask 027 or 077 for `root` | `strict` |
| `accounts-shell-timeout` | `TMOUT` is unset, 0, no plain number, above 900 or not readonly | `strict` |
| `accounts-umask-login-defs` | `UMASK` in `/etc/login.defs` is not 027 or 077 | `strict` |
| `groups-duplicate-gid` | Two groups have the same group id | Both |
| `groups-duplicate-name` | Two groups have the same name | Both |

*   The fix of `default-account-unlocked` locks the account. The helper performs it.
*   Eight more checks are reversible, but the helper does not perform their steps yet. `seawall fix plan` gives the advice of the check and makes no plan. `accounts-empty-password` has the step `account_lock_empty`, and `accounts-system-no-shell` has `account_nologin`. `config_set` is the step of `accounts-encrypt-method`, `accounts-inactive`, `accounts-pass-max-days`, `accounts-pass-min-days`, `accounts-pass-warn-age` and `accounts-umask-login-defs`.
*   The other 23 are human-only.
*   `accounts-system-no-shell` leaves out `seawall-read` and `seawall-write`, because their forced command needs their shell. It also leaves out `root`, `sync`, `shutdown` and `halt`.
*   The checks named `accounts-existing-*` cover every account with a password, `root` and system accounts included. The checks of `INACTIVE` and the `PASS_` keys cover the accounts that you make later. A maximum age on an old password can expire it at once.
*   `accounts-root-umask` and `accounts-shell-timeout` can end as `check_failed` with the reason `cannot_tell`. "When a check cannot tell" below says what to do.
*   `accounts-home-exists` and `accounts-home-owner-mode` end the same way for a home folder that is not mounted.
*   `accounts-root-umask` reads shell files only. It does not see a umask that only PAM sets, so it is a finding on such a server too.
*   A login shell is any shell but `nologin` and `false` in `/usr/sbin`, `/sbin`, `/usr/bin` or `/bin`.
*   `accounts-shadow-group-empty` finds a primary group by the group id 42, which Debian and Ubuntu reserve for `shadow`. When `shadow` has another id on your server, the check sees its members only.
*   In a finding of `accounts-root-path`, a folder of type `absent` does not exist, and an entry of type `file` is a file. The mode and owner are those of the first folder on the way that another user owns or can write to. Without one, they are those of the entry, or of the nearest folder above an entry that is absent or a file.
*   In a finding of `accounts-root-path`, `.` is the current folder. An `ENV_SUPATH` with no value in `/etc/login.defs` gives that line. A `PATH` in `/etc/environment` replaces the empty `PATH` for a login through `su`. The line is then about `/etc/login.defs` alone.
*   A stock cloud image has these findings: `accounts-inactive`, `accounts-pass-max-days`, `accounts-pass-min-days`, `accounts-root-umask`, `accounts-shell-timeout`, `accounts-umask-login-defs` and `default-account-unlocked`. The last one is about the default account of the image, `debian` or `ubuntu`. The Debian 12 image also has `accounts-home-owner-mode`, because the home folder of its default account has mode 0755.
*   The range plants each check except `accounts-root-gid0` and `accounts-root-locked-or-set`. [range/README.md](../range/README.md), "What is planted where", gives the reasons.

#### When a check cannot tell

The reason `cannot_tell` has two causes: a line in the login files of `root`, or a home folder that is not mounted.

For a home folder, `accounts-home-exists` and `accounts-home-owner-mode` name no account. Run `seawall-helper inspect accounts` as `root` on the server, and look for the lines with `not-mounted`. The first word of such a line is the account, and `getent passwd <account>` shows its home folder. Open that folder, so that the server mounts it, and run the check again. The rest of this section is about the login files of `root`.

`accounts-root-umask` and `accounts-shell-timeout` read the login files of `root` and do not run them. The helper knows a list of lines. At any other line it stops, because that line can change the umask or `TMOUT` in a way that the helper cannot see. Both checks then have the state `check_failed` and the reason `cannot_tell`. One line is enough for both, also when it can change only one of the two values. The helper also stops at some lines that Debian or Ubuntu ships. An earlier line or another file can change what these lines do.

The check then has no answer: the server does not count as clean, and there is no finding.

Look at the file and the line that the check names, such as `/etc/profile line 12`. Then do one of these:

*   Change the line to one that the helper knows. [helper/install.md](../helper/install.md), "The account and login files", has the list.
*   Move the line out of the login files.
*   Keep the line, and read the values yourself. Log in as `root` and run `umask` and `echo $TMOUT`. The umask must be `0027` or `0077`, and `TMOUT` must be from 1 to 900. `readonly -p` must list `TMOUT`.

If the check names a line that Debian or Ubuntu ships in that file, leave the line as it is. The cause is an earlier line, or a file that the shipped line looks for. [helper/install.md](../helper/install.md), "The account and login files", lists these cases after "The fact also ends this way in these cases".

If the check names a line in `/etc/bash_completion.d` or `/usr/etc/bash_completion.d`, the helper does not know that file. It compares the whole file there, and names the first line that is neither empty nor a comment. A change of that line does not help.

Move the file as [helper/install.md](../helper/install.md), "The account and login files", says. Or keep the file and read the values yourself.

The check names only the first such line. After you change it, run the check again, because a later line can stop it too.

Four causes are common:

*   A version manager, such as one for Node.js or Python, added lines to the `.bashrc` of `root`.
*   A line exports a variable that is not on the list, such as `export APP_ENV=production`.
*   A line puts a folder first in `PATH`, such as `export PATH=/usr/local/go/bin:$PATH`. The check then names a later shipped line, such as the one with `lesspipe` in the `.bashrc` of `root`. If the order of the folders does not matter to you, write `export PATH=$PATH:/usr/local/go/bin`.
*   A person put a completion file that a program generated into `/etc/bash_completion.d`.

### The login stack checks

| Check | A finding when | Class | Profiles |
| --- | --- | --- | --- |
| `pam-faillock-present` | Nothing counts failed logins, or nothing locks an account after them | Human-only | Both |
| `pam-faillock-deny` | An account locks after more than 5 failed logins, or never | Reversible, the fix is not built yet | Both |
| `pam-faillock-interval` | Failed logins count together for less than 15 minutes | Reversible, the fix is not built yet | `strict` |
| `pam-faillock-unlock-time` | A locked account opens again in less than 15 minutes | Reversible, the fix is not built yet | Both |
| `pam-faillock-root` | Failed logins never lock root | Reversible, the fix is not built yet | `strict` |
| `pam-faillock-audit` | The log does not name an unknown user whose login fails | Reversible, the fix is not built yet | `strict` |
| `pam-pwquality-present` | Nothing tests the quality of a new password | Human-only | Both |
| `pam-pwquality-minlen` | A new password can be shorter than 14 characters | Reversible, the fix is not built yet | Both |
| `pam-pwquality-classes` | A new password does not need all four character classes | Reversible, the fix is not built yet | `strict` |
| `pam-pwquality-difok` | A new password can differ from the old one in fewer than 8 characters | Reversible, the fix is not built yet | `strict` |
| `pam-pwquality-maxrepeat` | A new password can repeat a character more than 3 times in a row | Reversible, the fix is not built yet | `strict` |
| `pam-pwquality-maxsequence` | A new password can hold a sequence of more than 3 characters, such as `1234` | Reversible, the fix is not built yet | `strict` |
| `pam-pwquality-dictcheck` | New passwords are not compared with a dictionary | Reversible, the fix is not built yet | Both |
| `pam-pwquality-enforcing` | The quality test warns about a weak password and accepts it | Reversible, the fix is not built yet | Both |
| `pam-pwquality-root` | The quality test does not stop root | Reversible, the fix is not built yet | `strict` |
| `pam-nullok-off` | PAM accepts an empty password | Human-only | Both |
| `pam-unix-present` | The login stack does not use `pam_unix.so` | Human-only | Both |
| `pam-unix-strong-hash` | The `pam_unix.so` line has neither `yescrypt` nor `sha512`, has another hash word, or keeps old passwords with `remember` | Human-only | Both |
| `pam-pwhistory-present` | A user can set one of the last 24 passwords again | Human-only | `strict` |
| `pam-faildelay` | A failed console login waits less than 4 seconds before the next try | Human-only | `strict` |
| `pam-lastlog` | A console login does not show the last login | Human-only | `strict` |

*   The step of the reversible checks is `config_set`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   A setting has no effect without its module. So the checks of `faillock` settings require `pam-faillock-present`, and those of `pwquality` settings require `pam-pwquality-present`. When the required check is a finding, they are `not_checked` with `requirement_not_met`.
*   The settings come from `/etc/security/faillock.conf` and from `pwquality.conf` with its drop-in files. An argument on the module's own line in `/etc/pam.d`, such as `pam_faillock.so deny=10`, beats the file, so the checks compare it too. When a module has several lines, one weak line is a finding.
*   The checks of `dictcheck`, `enforcing`, `maxrepeat` and `maxsequence` read only the files, because the helper does not print these arguments. No check sees the argument `conf=` of `pam_faillock.so`, which names another file.
*   For an argument with a number, the helper prints only a plain number, except for `pam_faillock.so` and `pam_unix.so`. There it prints the number that the module reads: 60 for `fail_interval=60s`, 0 for `unlock_time=never`, and 5 for `remember=5x`. The checks do not see a value that the helper does not print, such as `minlen=15x` of `pam_pwquality.so` or `deny=abc`. They then use an earlier argument of the same key on that line. Without one, they use the value of the file.
*   `pam_faillock.so` ignores an `unlock_time` or `fail_interval` above 604800 seconds, which is 7 days, and so do the checks. Another number that the module cannot hold, such as `deny=-1`, gives `check_failed` with `unexpected_value`.
*   When `deny` is not set, `pam_faillock.so` locks an account after 3 failed logins, so `pam-faillock-deny` is clean.
*   `pam-faillock-present` needs two lines of `pam_faillock.so`. The line with `authfail` counts a failure. Another line, such as `preauth` or `authsucc`, refuses the login of a locked account. It reads only `common-auth`. When the other line is in the account stack, the check is a finding.
*   `pam-unix-strong-hash` and `pam-faildelay` read only the line of the module. Without a hash word, `pam_unix.so` takes `ENCRYPT_METHOD` of `/etc/login.defs`. Without `delay=`, `pam_faildelay.so` takes `FAIL_DELAY` of the same file. Both checks are then findings, whatever that file says. The module takes the last hash word. The check does not compare the order of the words, so `yescrypt des` and `des yescrypt` are both findings.
*   `pam-unix-strong-hash` finds each `remember=` of `pam_unix.so` that is not negative. For `remember=5x`, the module of Debian 12, Ubuntu 24.04 and Ubuntu 22.04 keeps 5 old passwords. For `remember=x`, it keeps 1, as for `remember=0`. The module of Debian 13 refuses both values and keeps none. The check is a finding on all four releases.
*   `pam-pwhistory-present` reads the arguments of the `pam_pwhistory.so` line and not `/etc/security/pwhistory.conf`. When the values are only in that file, the check is a finding. Debian 12 and Ubuntu 22.04 have no such file.
*   `pam-lastlog` reads the line and does not test that the module is installed. Debian 12 and Ubuntu 22.04 have `pam_lastlog.so`. No package of Ubuntu 24.04 has it, so the check can be clean there while a login shows nothing.
*   On a stock cloud image of each release, `pam-unix-present` and `pam-unix-strong-hash` are clean. The other human-only checks are findings, and the reversible checks are `not_checked`.
*   The range plants `pam-faillock-present` and `pam-pwquality-present` with the variant `pam-modules-off`. Each planted machine has the others, except `pam-unix-present`, which the range does not plant.

### The firewall checks

| Check | A finding when | Class |
| --- | --- | --- |
| `firewall-default-drop` | The input firewall lets in traffic that no rule allows, or the ruleset is unclear or over the work limit of the helper | Reversible, the fix is not built yet |
| `firewall-loopback-only-local` | The firewall does not drop a packet from outside that claims a loopback address, or the ruleset is unclear or over the work limit | Reversible, the fix is not built yet |
| `firewall-open-ports-ruled` | A port listens on a non-local address and no firewall rule names it, or the ruleset is unclear or over the work limit | Human-only |
| `firewall-seawall-tables-loaded` | A firewall table of Seawall has a file on the target but is not loaded, or the ruleset is unclear or over the work limit of the helper | Human-only, `retest = "always"` |
| `firewall-ufw-rate-limit` | The firewall manager is `ufw` or `mixed`, and ufw does not limit new SSH connections | Human-only |
| `firewall-unexpected-listener` | A service outside the list of expected services listens on a non-local address | Human-only |
| `management-port-public` | Port 8080 listens on a non-local address and the firewall lets every network reach it, or the ruleset is unclear or over the work limit | Reversible: the fix lets only the private address ranges reach the port |
| `firewall-one-manager` | Two or more firewall managers have rules for incoming traffic, or the ruleset is unclear or over the work limit of the helper | Human-only |

*   The step of the first two checks is `firewall_default_drop`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   `firewall-unexpected-listener` leaves out the UDP ports 68 and 546 of DHCP clients, whatever the service. It does not see another program that listens on one of them. It expects the SSH port from `ssh.service` or `ssh.socket`. The unit `-` means "service unknown", because the helper cannot tell which service opened the port. In some containers, the port of a socket unit such as `ssh.socket` has the unit `init.scope`, and the finding is then false. The check expects `systemd-networkd.service` and `networking.service`, so it does not find a WireGuard port that one of them opened.
*   On a target with ufw, `firewall-default-drop`, `firewall-loopback-only-local` and `firewall-ufw-rate-limit` give the same set of commands. The three findings need one order of rules. "Close the ufw findings" in [helper/install.md](../helper/install.md) explains the set. A target keeps the finding of `firewall-ufw-rate-limit` when its ufw rules open SSH to chosen networks only, or when SSH listens on another port than 22.
*   `firewall-seawall-tables-loaded` covers each table with a file in `/etc/seawall-target/nftables/`. The fix of `management-port-public` gets its file when it is confirmed, after its health checks pass. A fix that no `confirm` reached has no file, so the check does not see its table. A reboot removes that table, and the check stays clean. The check is also a finding after a reverse that failed to remove the file. If its mark is left too, a restart of `seawall-firewall.service` loads the reversed rule again. A power loss can also cut off a `confirm` before it wrote the mark. The check is then a finding, and a restart does not load the table. When the ruleset is unclear or over the work limit of the helper, the check is a finding for a loaded table too. "A table with a file that is not loaded" in [helper/install.md](../helper/install.md) shows how to tell the cases apart. When a load failed, `seawall-firewall.service` is `failed` too. "A load that failed" in the same file gives the repair for each message.
*   `firewall-ufw-rate-limit` is also a finding for the manager `mixed`, which means two or more managers, or a ruleset that is unclear or over the work limit of the helper. The value does not name them. When ufw is not one of them, the finding does not apply.
*   A ruleset is unclear when a name or a text in it can be read as a part of a rule, for example because it holds a quote. "A table with a file that is not loaded" in [helper/install.md](../helper/install.md) lists the causes and what helps. Look there before you run the commands of an advice on a target whose firewall is right.
*   When the ruleset is unclear or over the work limit, the finding of `firewall-ufw-rate-limit` can also be wrong on a target with ufw. `ufw status` shows whether ufw limits SSH.
*   `firewall-default-drop` stays a finding on a target with firewalld. The base chain of firewalld accepts, and a rule at its end rejects.
*   No stock cloud image of the four releases has firewall rules. So `firewall-default-drop`, `firewall-loopback-only-local` and `firewall-open-ports-ruled` are findings on each of them.
*   The range plants `firewall-ufw-rate-limit` and `firewall-one-manager` with variants, and the others on each planted machine.

### The sudo checks

| Check | A finding when | Class |
| --- | --- | --- |
| `su-restricted` | `su` is not limited to the members of the empty group `sugroup` | Human-only |
| `sudo-all-rules-listed` | A rule grants every command to anyone but root and the groups `sudo` and `admin` | Human-only |
| `sudo-installed` | The package `sudo` is not installed | Human-only |
| `sudo-logfile` | sudo writes no log file of its own, or a line turns it off for a narrower scope, such as one user | Reversible, the fix is not built yet |
| `sudo-no-authenticate` | A `Defaults` setting turns the password off, with `!authenticate` for its scope or `exempt_group` for a group | Human-only |
| `sudo-nopasswd-rules` | A rule has `NOPASSWD` | Human-only |
| `sudo-timestamp-timeout` | sudo remembers a password for more than 15 minutes, or without a limit | Reversible, the fix is not built yet |
| `sudo-use-pty` | `use_pty` is not set for everyone, or a line turns it off for a narrower scope, such as one user | Reversible, the fix is not built yet |
| `sudoers-dropin-perms` | A file in `/etc/sudoers.d` has a mode above 0440 or an owner other than root, or is a link | Reversible, the fix is not built yet |
| `sudoers-perms` | `/etc/sudoers` has a mode above 0440 or an owner other than root, or is a link | Reversible, the fix is not built yet |

*   The steps of the five reversible checks are `sudo_default_set`, `file_restrict` and `glob_restrict`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   Seawall installs no sudo rule. A target that still has `/etc/sudoers.d/seawall` of an earlier version gets the finding `sudo-nopasswd-rules`. "Replace an earlier helper" in [helper/install.md](../helper/install.md) removes the file.
*   `su-restricted` knows only the group name `sugroup`. A target that limits `su` to another empty group stays a finding. The `sudo` section of [check_library_catalogue.md](../docs/designs/check_library_catalogue.md) lists what the check does not see.
*   `sudo-all-rules-listed` compares the whole user list of a rule, so a rule for several allowed names, such as `root,%sudo`, is a finding too.
*   `sudo-installed` knows only the package `sudo`. A target with `sudo-ldap` has the command `sudo` and stays a finding. The two packages conflict, so apt removes `sudo-ldap` when you install `sudo`.
*   `sudo-logfile` and `sudo-use-pty` also find a line that turns the setting off for one user, such as `Defaults:guest !use_pty`. When a later line turns it on again for the same list of users, or for everyone, the first line is no finding. A line for commands, such as `Defaults!/usr/bin/top !use_pty`, stays a finding after a later line for everyone, because sudo applies it last. When the lists of the two lines differ, for example in one user, the check stays a finding.
*   sudo skips a `Defaults` line whose form it does not take, such as `use_pty=1`, `authenticate=foo` or `logfile=sudo.log`, and the earlier line stays in force. So `sudo-logfile`, `sudo-no-authenticate`, `sudo-timestamp-timeout` and `sudo-use-pty` stay findings when only such a line follows the weak one. When `timestamp_timeout` has no number that Seawall can read and no other line is a finding, `sudo-timestamp-timeout` is `check_failed`.
*   `sudo-logfile` does not compare the path of the log file. When a log file for everyone is set, a line such as `Defaults:guest logfile=/dev/null` gives no finding.
*   `sudoers-perms` and `sudoers-dropin-perms` compare the mode and the owner of a file, and not its group. A file with mode 0440 and a group other than root gives no finding. The members of that group can read it.
*   `sudoers-perms` and `sudoers-dropin-perms` do not follow a link, so a link is always a finding, whatever its target is. A folder in `/etc/sudoers.d` gives no finding, because sudo skips it.
*   A stock cloud image of each of the four releases sets no sudo log file and does not limit `su`. Its default user has a `NOPASSWD` rule for every command. So `su-restricted`, `sudo-all-rules-listed`, `sudo-logfile` and `sudo-nopasswd-rules` are findings on it.
*   The range plants each of them except `sudo-installed`. The facts `sudo_defaults` and `sudo_rules` need the program `cvtsudoers` of that package, so the other checks cannot run without it.

### The logging checks

| Check | A finding when | Class |
| --- | --- | --- |
| `logging-journal-remote-off` | The socket that takes journal entries from other machines is active or starts at boot | Reversible, the fix is not built yet |
| `logging-rsyslog-no-listen` | rsyslog has a network input of `imtcp`, `imudp`, `imptcp`, `imrelp`, `imgssapi`, `imdtls` or `imczmq` | Human-only |
| `logging-forward-to-syslog` | rsyslog runs, and the journal does not forward its entries to it | Reversible, the fix is not built yet |
| `logging-journald-active` | The journal service is not active | Human-only |
| `logging-journald-persistent` | `Storage` of the journal is set to a value other than `persistent` and `auto` | Reversible, the fix is not built yet |
| `logging-remote-host` | Neither an `omfwd` or `omrelp` action of rsyslog nor the `URL` of the journal upload names another host | Human-only |
| `logging-rsyslog-active` | rsyslog is installed, and it does not run or does not start at boot. A mask that stays after the package is removed is a finding too | Reversible, the fix is not built yet |
| `logging-rsyslog-file-mode` | rsyslog can create a log file with a mode wider than `0640`, also when no line sets a mode and the default `0644` applies | Reversible, the fix is not built yet |
| `logging-journald-compress` | `Compress` of the journal is `no` | Reversible, the fix is not built yet |
| `logging-logrotate-present` | `logrotate.timer` is missing or not active | Reversible, the fix is not built yet |

*   The steps of these checks are `config_set`, `service_disable` and `service_enable`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   When `ForwardToSyslog` is not set, journald uses the default that it was built with. That default is no on Debian 13 and Ubuntu 24.04, and yes on Debian 12 and Ubuntu 22.04. So `logging-forward-to-syslog` finds a missing value only on the first two. Their images set `yes` in a drop-in file.
*   `logging-journald-persistent` reads the setting only. With `auto` or no value, the journal is on disk only when the folder `/var/log/journal` exists. The check does not read that folder, so it is clean without it.
*   `logging-rsyslog-no-listen` reads each module that the four releases package and that listens on the network. It does not read a module from elsewhere, such as `imhttp`. An `imptcp` input with a `path` is clean, because it listens on a Unix socket only. An input that `config.enabled` turns off is still a finding.
*   `logging-remote-host` does not read the actions of other modules, such as `omkafka`. It stays a finding on a server that sends its logs through one of them.
*   `logging-remote-host` does not read whether a line loads the module `omrelp`. Without `module(load="omrelp")`, rsyslog drops the action, and the check can be clean on a server that sends no logs.
*   `logging-remote-host` reads the settings only. It does not read whether `rsyslog.service` or `systemd-journal-upload.service` runs, and it does not test whether the other host answers. So it can be clean on a server that sends no logs.
*   `logging-rsyslog-file-mode` reads the configuration, so it does not see the mode of existing files. It does not read `$Umask`: with a closed umask, the check can be a finding although new files are closed. An action that writes to a device, such as `/dev/console`, counts too.
*   For `logging-rsyslog-file-mode`, a file that rsyslog rotates by size also needs a `$FileCreateMode` line, because the next file does not take the mode of its action. The check counts such an action whatever its size limit is.
*   `logging-rsyslog-file-mode` does not read the `fileCreateMode` of an `omprog` action. The default of that mode is `0600`, and the check does not see a wider one.
*   When `logging-rsyslog-file-mode` cannot read the mode of an `omfile` action, such as a value in backticks, its state is `check_failed`, also when another line sets a wide mode.
*   After `apt remove rsyslog`, the configuration files stay, and the checks still read them. After `apt purge rsyslog`, `/etc/rsyslog.conf` is gone, and the checks find nothing in rsyslog.
*   `logging-remote-host` is a finding on a stock cloud image of each of the four releases. `logging-logrotate-present` is a finding on the two Debian images, which have no logrotate.
*   The range plants each of them except `logging-journald-active`, because a stopped journal hides the logs of the range.

### The time checks

| Check | A finding when | Class | Profiles |
| --- | --- | --- | --- |
| `time-chrony-user` | A line of the chrony configuration sets the user `root` | Human-only | Both |
| `time-daemon-active` | Neither `chrony.service` nor `systemd-timesyncd.service` is active | Reversible, the fix is not built yet | Both |
| `time-servers-set` | `NTP=` of systemd-timesyncd names no time server, and chrony does not run or has no `server`, `pool` or `peer` line | Human-only | `strict` |
| `time-synchronised` | systemd knows no active time service, or the kernel does not count the clock as synchronised | Human-only | Both |
| `time-chrony-maxpoll` | chrony runs, and a line of a time server has a `maxpoll` or `minpoll` above 10, which is 1024 seconds | Human-only | `strict` |
| `time-one-daemon` | `chrony.service` and `systemd-timesyncd.service` are both active | Reversible, the fix is not built yet | Both |
| `time-rtc-utc` | The hardware clock keeps local time | Human-only | Both |

*   The steps of the two reversible checks are `service_enable` and `service_disable`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   The checks read chrony and systemd-timesyncd only. On a server with `ntpsec` or `openntpd`, `time-daemon-active` and `time-servers-set` are findings that you can accept.
*   `time-one-daemon` reads only the active state. A daemon that is enabled and stopped is no finding, although it starts at the next boot.
*   After `apt remove chrony`, its configuration stays, and `time-chrony-user` still reads it. Run `apt purge chrony` to remove it.
*   `time-servers-set` counts the servers of chrony only while chrony runs. It always counts `NTP=` of systemd-timesyncd. So it misses a chrony that runs with no server while `NTP=` is set.
*   `time-chrony-user` does not read the options of the `chronyd` command. An option `-u` there beats the file.
*   `time-servers-set` does not read `FallbackNTP`, servers from DHCP or the `NTP=` of a network file. So it is a finding on a stock cloud image of each of the four releases.
*   `time-synchronised` reads the kernel's own estimate, which can stay good for hours after the daemon stops. The read of the time service finds that case. After a boot, the check is a finding until the first answer of a time server.
*   When a line sets no `maxpoll`, chrony uses 10. It raises a `maxpoll` below `minpoll` to `minpoll`, so `minpoll 12` alone is a finding of `time-chrony-maxpoll`.
*   The range plants `time-chrony-maxpoll` and `time-one-daemon` with the variant `two-time-daemons`, and the others on each planted machine.

### The mounts checks

These checks read the mounts of seven folders. Each check of an option finds a folder that is mounted without the option, now or at the next boot:

| Folder | Options that must be there | Checks |
| --- | --- | --- |
| `/dev/shm` | `nodev`, `nosuid`, `noexec` | `mount-dev-shm-nodev`, `mount-dev-shm-nosuid`, `mount-dev-shm-noexec` |
| `/tmp` | `nodev`, `nosuid`, `noexec` | `mount-tmp-nodev`, `mount-tmp-nosuid`, `mount-tmp-noexec` |
| `/var/tmp` | `nodev`, `nosuid`, `noexec` | `mount-var-tmp-nodev`, `mount-var-tmp-nosuid`, `mount-var-tmp-noexec` |
| `/var/log` | `nodev`, `nosuid`, `noexec` | `mount-var-log-nodev`, `mount-var-log-nosuid`, `mount-var-log-noexec` |
| `/var/log/audit` | `nodev`, `nosuid`, `noexec` | `mount-var-log-audit-nodev`, `mount-var-log-audit-nosuid`, `mount-var-log-audit-noexec` |
| `/var` | `nodev`, `nosuid` | `mount-var-nodev`, `mount-var-nosuid` |
| `/home` | `nodev`, `nosuid` | `mount-home-nodev`, `mount-home-nosuid` |

Seven more checks find a folder that is not a mount of its own: `mount-dev-shm-separate`, `mount-tmp-separate`, `mount-var-tmp-separate`, `mount-var-log-separate`, `mount-var-log-audit-separate`, `mount-var-separate` and `mount-home-separate`. The first two are in both profiles, and the other five are in `strict` only. The 19 checks of the options are in both profiles.

*   All 26 checks are human-only. The helper has no step that changes a mount, so `seawall fix plan` gives the advice of the check and makes no plan.
*   Each check of an option requires the `-separate` check of its folder. On a folder that is not a mount, it is `not_checked` with `requirement_not_met`.
*   A run of `baseline` also runs the five `-separate` checks that are in `strict` only, because other checks require them. Their lines have the profile `requirement`. `seawall check` prints them. `seawall report` and the page leave them out of their counts and findings. A finding of such a check does not change the exit code of `seawall check` or `seawall report`.
*   Each of the four releases ships `/dev/shm` without `noexec`, so `mount-dev-shm-noexec` is a finding on a stock cloud image.
*   Debian 13 mounts `/tmp` in memory with `nodev` and `nosuid`, so only `mount-tmp-noexec` is a finding there. On the stock images of the other three releases, `/tmp` is no mount.
*   `noexec` stops only a program that is started directly. A script still runs when its interpreter gets it as an argument.
*   In `/etc/fstab`, `user` and `users` imply all three options, and `owner` and `group` imply `nodev` and `nosuid`. The checks read only the options that are written. So a line with one of these words can give a false finding.
*   A line of `/etc/fstab` with `x-systemd.automount` gives a false finding too, because the folder is mounted at its first use and not at the boot.
*   A ZFS dataset that ZFS mounts itself, such as through `zfs-mount.service`, has no unit file and no line in `/etc/fstab`. The checks then see no options for the next boot, so each check of an option is a false finding. Set the option with `zfs set`, as the advice says, and write no line in `/etc/fstab`.
*   Without auditd, `/var/log/audit` can be missing. `mount-var-log-audit-separate` is then a finding too, because a missing folder is no mount.
*   A bind mount from the same file system counts as a mount of its own, although it shares the free space.
*   In a container, the host makes the mount of `/dev/shm`. The checks do not see which options the next start gives it.
*   The range plants each check of an option on each planted machine, and the `-separate` checks with the variant `one-file-system`. It plants `mount-dev-shm-separate` on no machine, because systemd mounts `/dev/shm` at each boot. No machine of Debian 13 has a plant of `mount-tmp-separate`.

### The audit checks

The 35 checks of `audit` read the audit system, the part of Linux that records who did what. All of them are in `strict` only. No cloud image of the four releases has the package `auditd`.

| Check | A finding when | Class |
| --- | --- | --- |
| `audit-installed` | The package `auditd` is not installed | Human-only |
| `audit-active` | `auditd.service` is not both enabled and active, `auditctl -s` shows `enabled 0`, or `auditd.conf` keeps the records nowhere | Reversible, the fix is not built yet |
| `audit-rules-immutable` | The loaded rules can change without a reboot: `auditctl -s` does not show `enabled 2` | Human-only |
| `audit-space-left-action` | Nobody gets a warning when the audit disk runs low: the action is `ignore`, `syslog`, `rotate` or `suspend`, or it is `email` without a mail program | Human-only |
| `audit-admin-space-left-action` | The same four values when the disk is almost full, or `admin_space_left` or `space_left` is 0 | Human-only |
| `audit-disk-full-action` | The same four values when the disk is full | Human-only |
| `audit-disk-error-action` | `ignore`, `syslog` or `suspend` on a disk error | Human-only |
| `audit-max-log-file` | auditd starts a new log file before the old one has 8 MB | Reversible, the fix is not built yet |
| `audit-max-log-file-action` | A full log file is neither kept nor rotated. `rotate` needs `num_logs` of 2 or more | Reversible, the fix is not built yet |
| `audit-boot-enabled` | The kernel started without `audit=1` | Human-only |
| `audit-backlog-limit` | The kernel started without `audit_backlog_limit=8192` or more | Human-only |
| `audit-conf-perms` | `/etc/audit`, or something in it, in `rules.d` or in `plugins.d`, is open to more than root | Reversible, the fix is not built yet |
| `audit-log-dir-perms` | `/var/log/audit` is open to more than root and its group, or `log_file` names another path | Reversible, the fix is not built yet |
| `audit-log-files-perms` | A file or folder in `/var/log/audit` is open to more than root, or `log_file` names another path | Reversible, the fix is not built yet |
| `audit-tools-perms` | An account other than root can change an audit program, such as `/sbin/auditctl` | Reversible, the fix is not built yet |
| `audit-aide-installed` | The package `aide`, which looks for changed files, is not installed | Human-only |
| `audit-aide-scheduled` | `dailyaidecheck.timer` is not both enabled and active, or AIDE has no database, so each run fails | Reversible, the fix is not built yet |
| `audit-aide-audit-tools` | The configuration of AIDE has no line for `/usr/sbin/auditctl` | Human-only |

Another 17 checks each look for one set of audit rules. A check is a finding when a rule of its set is not loaded, or is not in `/etc/audit/rules.d`. All 17 are reversible, and the fix is not built yet:

| Check | What the rules record |
| --- | --- |
| `audit-rules-access` | Refused attempts to open a file |
| `audit-rules-cron` | Changes to the scheduled jobs |
| `audit-rules-delete` | Files that a user deletes or renames |
| `audit-rules-identity` | Changes to the lists of accounts, groups and passwords, and to the login rules |
| `audit-rules-journal` | Changes to the journal files |
| `audit-rules-logins` | Changes to the records of the last and the failed logins |
| `audit-rules-mac-policy` | Changes to the settings of AppArmor |
| `audit-rules-modules` | Kernel modules that a user loads or unloads |
| `audit-rules-mounts` | File systems that a user mounts |
| `audit-rules-perm-mod` | Changes to the mode, the owner or the attributes of a file |
| `audit-rules-perm-tools` | Use of the tools for ACLs, labels and groups |
| `audit-rules-priv-standard` | Use of the usual commands that run with more rights than the user has |
| `audit-rules-session` | Changes to the session records |
| `audit-rules-sudo-log` | Changes to the log file of sudo |
| `audit-rules-sudoers` | Changes to the sudo rules |
| `audit-rules-system-locale` | Changes to the host name, the network settings and the login texts |
| `audit-rules-time-change` | Changes to the clock |

What to know about them:

*   The steps of the reversible checks are `audit_rules_add`, `config_set`, `file_restrict`, `glob_restrict` and `service_enable`. The helper does not perform them for these checks yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   Start with `audit-installed` and `audit-active`. The checks of the rules need a running auditd, and the six checks of `auditd.conf` need the package. Without them, these checks are `not_checked` with `requirement_not_met`. The two other checks of AIDE need `audit-aide-installed` in the same way.
*   A new auditd has no rules, so all 17 checks of rules are findings after `apt install auditd`. The advice of each check has its rules, or names "The audit rules" below.
*   When an action, a size or a number is missing from `auditd.conf`, auditd uses a weak value of its own. So the missing key is a finding.
*   `rotate` deletes the oldest records to make room. Somebody who fills the disk can use that to remove the records of an attack, so only `audit-max-log-file-action` accepts it.
*   With `email`, auditd starts `/usr/lib/sendmail`. `audit-space-left-action` looks for this program, and does not see whether the mail arrives. `audit-admin-space-left-action` does not look for the program.
*   With `exec`, auditd closes its log file and then starts a program. This holds for each of the four disk actions. From then on, auditd writes no record to the file until it gets the signal `SIGUSR2` or starts again. So the program must first remove the cause, such as a full disk, and then send the signal. When the cause is still there, auditd starts the program again. The four checks are clean with `exec` and do not see what the program does. A script that only sends a message stops the log, and the checks stay clean.
*   With `write_logs = no`, auditd writes no file. A server that sends its records to another host can use that. `audit-active` is then clean when an active plugin in `/etc/audit/plugins.d` has settings that auditd accepts, and a finding when there is no such plugin. It does not see whether the plugin runs, or whether the records arrive. The checks of the disk and of `log_file` find nothing there, because auditd does not use these settings.
*   `halt` and `single` stop the services of the server when the audit disk is full. Where the server must go on, accept the finding instead.
*   `audit-log-files-perms` is a finding after `apt install auditd`, because the package lets the group `adm` read the log. auditd sets that mode again at each start, so write `log_group = root` in `auditd.conf` first.
*   `audit-conf-perms` wants mode 0750 for the folders, which is the mode of the package. A tool that writes `/etc/audit/rules.d` before auditd is installed often makes the folder with 0755, and the package keeps that mode. This is a finding. Other accounts then see the names of the files, and can open each new file that a tool writes with mode 0644.
*   The four checks of permissions are clean when a file is absent. They need no auditd, because the logs stay after its removal. The two checks of the logs look only at `/var/log/audit`, so another `log_file` is a finding. A folder in it, such as the `lost+found` of an ext4 file system, must have mode 0700. Seawall does not read the files in such a folder, and with this mode only root can open them. A link is a finding, because Seawall does not read the file behind it.
*   `audit-aide-installed` looks for AIDE only. On a server with another tool of this kind, accept the finding.
*   `audit-aide-scheduled` does not run on Ubuntu 22.04. The package `aide-common` has a cron job there and no timer, so the check cannot tell whether AIDE runs. On the other releases, the check looks for the database that `database_in` in the configuration of AIDE names. It does not see whether the database is complete. No service of Seawall can look into a closed folder other than `/var/lib/aide`. When the database is in such a folder, the check fails.
*   On a stock cloud image of each of the four releases, five checks are findings: `audit-installed`, `audit-active`, `audit-aide-installed`, `audit-boot-enabled` and `audit-backlog-limit`.
*   The range plants `audit-installed`, `audit-active` and `audit-aide-installed` with the variant `no-audit`. It does not plant `audit-boot-enabled` and `audit-backlog-limit`, which are findings on every range machine. It plants the others on each planted machine.

### The audit rules

The rules of three checks do not fit in their advice, so they are here. Write the rules that are missing to a file in `/etc/audit/rules.d`, one on each line. The advice names the file. Then load them:

```sh
sudo augenrules --load
```

If another file there already has a rule, leave it out of yours. The load stops at a rule that is there twice. When `auditctl -s` shows `enabled 2`, the rules are locked, and the new ones load at the next reboot.

The rules of `audit-rules-access`:

```text
-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset
```

The rules of `audit-rules-perm-mod`:

```text
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0
```

The rules of `audit-rules-priv-standard`:

```text
-w /usr/sbin/fdisk -p x
-a always,exit -F path=/usr/sbin/apparmor_parser -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chage -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chfn -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chsh -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/crontab -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/gpasswd -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/mount -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/newgrp -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/sbin/pam_timestamp_check -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/ssh-agent -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/lib/openssh/ssh-keysign -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/sudoedit -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/umount -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/sbin/unix_update -F perm=x -F auid>=1000 -F auid!=unset
```

### The release check

`boot-os-supported` finds a release whose security support has ended. It runs on every Debian and Ubuntu release, and on RHEL, Rocky Linux and AlmaLinux 9 and 10. It is human-only, and it has `retest = "always"`.

*   The finding names the date on which the support ended, and each extended support programme with its end. Debian ELTS is paid and comes from a third party. Ubuntu has Ubuntu Pro and its Legacy add-on. RHEL has an extended life cycle support, and Rocky Linux and AlmaLinux have none. The check cannot see whether the server has any of them.
*   The dates are in `SUPPORTED_RELEASES` of [crates/checks/src/tables.rs](../crates/checks/src/tables.rs), from the pages or packages of each publisher. A Debian or Ubuntu release that is not in the table is `check_failed` with `release_unknown`. Another release of RHEL, Rocky Linux or AlmaLinux, such as Rocky Linux 8, gets no line of this check.
*   The day comes from the clock of the tool's machine. A day earlier than the one on which the dates were read is `check_failed` with `clock_too_early`. A wrong clock that shows a later day gives a wrong state, and the check cannot detect it.
*   For Debian, the free support includes LTS, which covers fewer architectures and packages than the full support.
*   For RHEL, the date is the end of the maintenance support. Its updates need a subscription, and the check cannot see whether the server has one.
*   On RHEL, Rocky Linux and AlmaLinux, the check looks only at the major release. A server on Rocky Linux 9.2 is `clean` until the support of release 9 ends. That holds also when only a later minor release still gets updates. The record keeps the full version.
*   The range plants the check with the variant `os-release-old` on Debian and Ubuntu.

The test range does not run every release of RHEL, Rocky Linux and AlmaLinux. This table names the release whose tests count for each one:

| Release | Tested on |
| --- | --- |
| `rhel 10` | `almalinux 10` |
| `rhel 9` | `rocky 9` |
| `rocky 10` | `almalinux 10` |
| `rocky 9` | `rocky 9` |
| `almalinux 10` | `almalinux 10` |
| `almalinux 9` | `rocky 9` |

The range has no machine for `rocky 9` and `almalinux 10` yet, so `boot-os-supported` has not run on RHEL, Rocky Linux or AlmaLinux. Its unit tests cover all six releases.

### The kernel settings checks

Each of the 36 checks of `sysctl` reads one kernel setting twice: the running value, and the value that the files of `sysctl.d` set for the next start.

| Check | Kernel setting | Clean value | Profiles |
| --- | --- | --- | --- |
| `sysctl-tcp-syncookies` | `net.ipv4.tcp_syncookies` | `1` | Both |
| `sysctl-aslr-full` | `kernel.randomize_va_space` | `2` | Both |
| `sysctl-bpf-jit-harden` | `net.core.bpf_jit_harden` | `2` | `strict` |
| `sysctl-dmesg-restrict` | `kernel.dmesg_restrict` | `1` | Both |
| `sysctl-kexec-off` | `kernel.kexec_load_disabled` | `1` | `strict` |
| `sysctl-kptr-restrict` | `kernel.kptr_restrict` | `1` or more | Both |
| `sysctl-protected-fifos` | `fs.protected_fifos` | `1` or more | `strict` |
| `sysctl-protected-hardlinks` | `fs.protected_hardlinks` | `1` | Both |
| `sysctl-protected-regular` | `fs.protected_regular` | `1` or more | `strict` |
| `sysctl-protected-symlinks` | `fs.protected_symlinks` | `1` | Both |
| `sysctl-ptrace-scope` | `kernel.yama.ptrace_scope` | `1` or more | Both |
| `sysctl-suid-dumpable-off` | `fs.suid_dumpable` | `0` | Both |
| `sysctl-unprivileged-bpf-off` | `kernel.unprivileged_bpf_disabled` | `1` or more | Both |
| `sysctl-ipv4-all-log-martians` | `net.ipv4.conf.all.log_martians` | `1` | Both |
| `sysctl-ipv4-default-log-martians` | `net.ipv4.conf.default.log_martians` | `1` | Both |
| `sysctl-icmp-bogus-ignored` | `net.ipv4.icmp_ignore_bogus_error_responses` | `1` | Both |
| `sysctl-icmp-broadcasts-ignored` | `net.ipv4.icmp_echo_ignore_broadcasts` | `1` | Both |
| `sysctl-ipv4-all-accept-redirects-off` | `net.ipv4.conf.all.accept_redirects` | `0` | Both |
| `sysctl-ipv4-all-rp-filter` | `net.ipv4.conf.all.rp_filter` | `1` or `2` | Both |
| `sysctl-ipv4-all-secure-redirects-off` | `net.ipv4.conf.all.secure_redirects` | `0` | Both |
| `sysctl-ipv4-all-send-redirects-off` | `net.ipv4.conf.all.send_redirects` | `0` | Both |
| `sysctl-ipv4-all-source-route-off` | `net.ipv4.conf.all.accept_source_route` | `0` | Both |
| `sysctl-ipv4-default-accept-redirects-off` | `net.ipv4.conf.default.accept_redirects` | `0` | Both |
| `sysctl-ipv4-default-rp-filter` | `net.ipv4.conf.default.rp_filter` | `1` or `2` | Both |
| `sysctl-ipv4-default-secure-redirects-off` | `net.ipv4.conf.default.secure_redirects` | `0` | Both |
| `sysctl-ipv4-default-send-redirects-off` | `net.ipv4.conf.default.send_redirects` | `0` | Both |
| `sysctl-ipv4-default-source-route-off` | `net.ipv4.conf.default.accept_source_route` | `0` | Both |
| `sysctl-ipv4-forwarding-off` | `net.ipv4.ip_forward` | `0` | `strict` |
| `sysctl-ipv6-all-accept-ra-off` | `net.ipv6.conf.all.accept_ra` | `0` | `strict` |
| `sysctl-ipv6-all-accept-redirects-off` | `net.ipv6.conf.all.accept_redirects` | `0` | Both |
| `sysctl-ipv6-all-source-route-off` | `net.ipv6.conf.all.accept_source_route` | `0` | Both |
| `sysctl-ipv6-default-accept-ra-off` | `net.ipv6.conf.default.accept_ra` | `0` | `strict` |
| `sysctl-ipv6-default-accept-redirects-off` | `net.ipv6.conf.default.accept_redirects` | `0` | Both |
| `sysctl-ipv6-default-source-route-off` | `net.ipv6.conf.default.accept_source_route` | `0` | Both |
| `sysctl-ipv6-forwarding-off` | `net.ipv6.conf.all.forwarding` | `0` | `strict` |
| `sysctl-sysrq-off` | `kernel.sysrq` | `0`, `16`, `32`, `48`, `128`, `144`, `160` or `176` | Both |

*   A check is a finding when one of the two values is wrong. It is a finding too when no file sets the value, also when the kernel uses the right one by default. So a stock cloud image has many of these findings.
*   When IPv6 is off in the kernel, the `sysctl-ipv6-*` checks have no running value to read, and that is no finding. They still need the value in a file.
*   The advice loads the new file with `sysctl -p`. `sysctl --system` applies `/etc/sysctl.conf` last, so an old line there wins until the next start.
*   ufw sets `log_martians` to `0` at each start. On a server with ufw, change `/etc/ufw/sysctl.conf` too, or the two `log-martians` checks are findings again after a restart.
*   `sysctl-kexec-off` is human-only, because only a reboot clears that setting once it is set. The other 35 are reversible with the step `sysctl_set`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan.
*   `sysctl-ipv4-forwarding-off` and `sysctl-ipv6-forwarding-off` are findings on a router and on a server that runs containers or a VPN. Such a server needs forwarding, so read the advice first.
*   The checks with `all` or `default` in their name read only that entry. They do not read the setting of a single network interface.
*   The range plants all 36.

### The kernel module checks

Each of the 15 checks of `kmod` finds a kernel module that a server rarely needs. A module is a finding when it is loaded or when `modprobe` can load it.

*   Network protocols: `kmod-dccp-off`, `kmod-rds-off`, `kmod-sctp-off` and `kmod-tipc-off`.
*   Devices: `kmod-bluetooth-off`, `kmod-firewire-core-off` and `kmod-usb-storage-off`.
*   File systems: `kmod-cramfs-off`, `kmod-freevxfs-off`, `kmod-hfs-off`, `kmod-hfsplus-off`, `kmod-jffs2-off`, `kmod-overlay-off`, `kmod-squashfs-off` and `kmod-udf-off`.

What to know about them:

*   Five are in `strict` only: `kmod-bluetooth-off`, `kmod-firewire-core-off`, `kmod-overlay-off`, `kmod-squashfs-off` and `kmod-udf-off`. Containers need `overlay`, and snap packages need `squashfs`.
*   A module that the kernel does not have is clean. A module that is built into the kernel is clean too, because no rule can turn it off. The Ubuntu kernels have `squashfs` built in.
*   A loaded module stays a finding after a rule turns it off, until it is unloaded or the server restarts.
*   All 15 are reversible with the step `kmod_disable`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan.
*   On a stock cloud image, `kmod-dccp-off`, `kmod-overlay-off`, `kmod-sctp-off`, `kmod-tipc-off` and `kmod-udf-off` are findings on each of the four releases. `kmod-rds-off` and `kmod-squashfs-off` are findings on Debian, and `kmod-usb-storage-off` on Ubuntu.
*   The range plants all 15.

### The boot checks

The area `boot` has `boot-os-supported`, which "The release check" describes, and these 17 checks:

| Check | A finding when | Class | Profiles |
| --- | --- | --- | --- |
| `boot-apt-authenticated` | A global setting of APT, or the option `trusted` or `allow-insecure` of a package source, accepts unsigned packages or package lists | Human-only | Both |
| `boot-auto-security-updates` | `APT::Periodic::Unattended-Upgrade` is not `1`, `1d` or `always`, `APT::Periodic::Enable` is `0`, or the package `unattended-upgrades` is not installed | Human-only | Both |
| `boot-grub-password` | GRUB has no superuser with a password | Human-only | `strict` |
| `boot-apparmor-at-boot` | The kernel started with `apparmor=0`, or with `security=` and another module | Human-only | Both |
| `boot-apparmor-enforce` | An AppArmor profile is in complain mode | Human-only | `strict` |
| `boot-apparmor-installed` | AppArmor is off in the running kernel | Human-only | Both |
| `boot-apparmor-no-unconfined` | A process runs unconfined although a profile names its program | Human-only | Both |
| `boot-core-dumps-limited` | The hard limit on core dumps for `*` in `limits.conf` and `limits.d` is not 0 | Reversible, the fix is not built yet | Both |
| `boot-coredump-storage-off` | `systemd-coredump` is installed and `Storage` is not `none` | Reversible, the fix is not built yet | `strict` |
| `boot-fips-mode` | The kernel does not run in FIPS mode | Human-only | `strict` |
| `boot-grub-cfg-perms` | `/boot/grub/grub.cfg` has a mode over `0600`, or root does not own it | Reversible, the fix is not built yet | Both |
| `boot-apt-remove-unused` | `Unattended-Upgrade::Remove-Unused-Dependencies` is not `true` | Human-only | `strict` |
| `boot-banner-issue`, `boot-banner-issue-net`, `boot-banner-motd` | `/etc/issue`, `/etc/issue.net` or `/etc/motd` names the system and its version | Human-only | Both |
| `boot-console-lock-tool` | The package `vlock` is not installed | Human-only | `strict` |
| `boot-max-logins` | The limit on sessions for `*` in `limits.conf` and `limits.d` is unset or above 10 | Reversible, the fix is not built yet | `strict` |

*   The steps of the four reversible checks are `config_set` and `file_restrict`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   `boot-apt-authenticated` has one item for each line of `apt_sources_unsigned`, and an exception covers one such line. The helper hides the path of most hosts, so two sources of one host can print the same line. The exception then also covers a source that somebody adds later. Before you accept one, read the source files of the target.
*   `boot-apt-authenticated` does not read the options `allow-weak` and `allow-downgrade-to-insecure`, or the settings of APT with the same meaning.
*   When the helper cannot read one entry of the package sources, `boot-apt-authenticated` is `check_failed`, unless a global setting of APT is a finding. The result then does not name an unsigned source, also when another file has one. [The package facts](../helper/install.md#the-package-facts) lists the entries that the helper refuses, some of which apt accepts. Correct the entry, then run the check again.
*   `boot-auto-security-updates` gives a finding for another interval of a day or less, such as `12h`, although it works.
*   `boot-apparmor-enforce` and `boot-apparmor-no-unconfined` need AppArmor. While `boot-apparmor-installed` is a finding, they are `not_checked` with `requirement_not_met`.
*   `boot-apparmor-enforce` does not count profiles in unconfined mode, which limit almost nothing. `aa-status` lists them, and Debian 13 and Ubuntu 24.04 ship many.
*   `boot-core-dumps-limited` and `boot-max-logins` read only the lines for `*`. A line for a user or a group wins over such a line. That user or group can then have another limit while the check is clean.
*   `boot-max-logins` does not read `maxsyslogins`. `pam_limits` keeps one limit for both items, so a later line with `maxsyslogins` replaces the limit of `maxlogins`. The check stays clean then.
*   `boot-coredump-storage-off` does not read `ProcessSizeMax`. With `ProcessSizeMax=0` alone, systemd still stores the dumps.
*   `boot-apt-remove-unused` is about packages that nothing needed before the update. By default, `unattended-upgrades` removes only old kernel packages and the packages that its own run leaves behind.
*   `boot-grub-cfg-perms` is a finding on the stock cloud images of Debian 13, Debian 12 and Ubuntu 22.04, which ship the file with mode `0644`. Ubuntu 24.04 ships it with `0600`.
*   `boot-fips-mode` is a finding on each stock cloud image. Only a site that must follow the FIPS standard needs that mode.
*   `boot-banner-motd` reads the file only. A script in `/etc/update-motd.d` can still print the version.
*   The range plants 14 of the 17. `boot-apparmor-at-boot` and `boot-apparmor-installed` need a boot with other kernel parameters. The kernels of the images have no FIPS mode that a machine can turn on, so `boot-fips-mode` is a finding on every range machine.

### The files checks

The checks of this table read the metadata of one file, or of each file that matches a pattern. A mode is a finding when it has a bit that the widest mode lacks. An owner or a group is a finding when neither the table nor the notes below it list it. A file that does not exist is clean.

| Check | Files | Widest mode | Owner | Groups |
| --- | --- | --- | --- | --- |
| `files-bin-dirs` | `/bin`, `/sbin` and the program folders below `/usr` | `0755` | `root` | Not read |
| `files-lib-dirs` | `/lib`, `/lib64` and the library folders below `/usr` | `0755` | `root` | Not read |
| `files-passwd`, `files-passwd-backup` | `/etc/passwd`, `/etc/passwd-` | `0644` | `root` | `root` |
| `files-group`, `files-group-backup` | `/etc/group`, `/etc/group-` | `0644` | `root` | `root` |
| `files-shadow`, `files-shadow-backup` | `/etc/shadow`, `/etc/shadow-` | `0640` | `root` | `root`, `shadow` |
| `files-gshadow`, `files-gshadow-backup` | `/etc/gshadow`, `/etc/gshadow-` | `0640` | `root` | `root`, `shadow` |
| `files-opasswd` | `/etc/security/opasswd` | `0600` | `root` | `root` |
| `files-tls-private-keys` | `/etc/ssl/private` and the files in it | `0710` for the folder, `0640` for a file | `root` | Not read |
| `files-auth-log` | `/var/log/auth.log` | `0640` | `root` on Debian, `root` or `syslog` on Ubuntu | `adm`, `root` |
| `files-syslog` | `/var/log/syslog` | `0640` | `root` on Debian, `root` or `syslog` on Ubuntu | `adm`, `root` |
| `files-cloud-init-log` | `/var/log/cloud-init.log` | `0640` | `root` or `syslog` | Not read |
| `files-var-log-dir` | `/var/log` | `0775` | `root` | `root`, `syslog` |
| `files-journal-dirs` | The journal folders | `2755` | `root` | `root`, `systemd-journal` |
| `files-journal-files` | The files in the journal folders | `0640` | `root` | `root`, `systemd-journal` |
| `files-journalctl` | `/usr/bin/journalctl` | `0755` | `root` | Not read |
| `files-wtmp-btmp` | The login records, such as `/var/log/wtmp` | `0660` for `/var/log/btmp`, `0664` for the others | `root` | `root`, `utmp` |
| `files-issue`, `files-issue-net`, `files-motd` | `/etc/issue`, `/etc/issue.net`, `/etc/motd` | `0644` | `root` | `root` |
| `files-shells` | `/etc/shells` | `0644` | `root` | `root` |

*   `files-hosts-equiv` finds `/etc/hosts.equiv` and `/etc/ssh/shosts.equiv`, whatever their modes. SSH reads both for host-based logins, so either file alone is a finding. The check is human-only.
*   The other 24 are reversible with the step `file_restrict` or `glob_restrict`, which the helper does not perform yet. Until then, `fix plan` gives their advice and no plan.
*   A link always has the mode `0777`, and the helper does not read what is behind it. `/bin`, `/sbin`, `/lib` and `/lib64` are links on each of the four releases, so their mode is not a finding while they are links. A link in place of any other file or folder of the table is a finding, except a linked key in `/etc/ssl/private`. The check reads only the owner of such a key.
*   The service `systemd-journal-remote` keeps the journals of other servers in `/var/log/journal/remote`. So `files-journal-dirs` also accepts the user and the group of the service on that folder. `files-journal-files` accepts that user as the owner of any journal file, because no comparison reads the folder of a path. It accepts that group only on a file that the user owns.
*   A stock Debian 12 image has the finding `files-cloud-init-log`, because its cloud-init leaves the log at `0644`. The other three images have no finding of these checks.
*   The range plants all 25 checks on each planted machine.

### The cron checks

| Check | A finding when | Class |
| --- | --- | --- |
| `at-allow-exists` | The package `at` and one of its lists exist, but `/etc/at.allow` is not a file that root owns and the group `daemon` can read, within mode 0640 | Human-only |
| `at-files-perms` | `/etc/at.allow` or `/etc/at.deny` has a mode over 0640, or root does not own it | Reversible, the fix is not built yet |
| `cron-active` | `cron.service` is not both enabled and active | Reversible, the fix is not built yet |
| `cron-allow-exists` | `/etc/cron.allow` does not exist | Human-only |
| `cron-allow-perms` | `/etc/cron.allow` has a mode over 0640, or root does not own it | Reversible, the fix is not built yet |
| `cron-crontab-perms` | `/etc/crontab` has a mode over 0600, or its owner or group is not root | Reversible, the fix is not built yet |
| `cron-d-perms`, `cron-hourly-perms`, `cron-daily-perms`, `cron-weekly-perms`, `cron-monthly-perms` | The folder `/etc/cron.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly` or `/etc/cron.monthly` has a mode over 0700, or its owner or group is not root | Reversible, the fix is not built yet |

*   A mode is over a limit when it sets a bit that the limit does not have. A file or folder that does not exist is clean, except for the two lists of the `-allow-exists` checks.
*   The steps of these fixes are `file_restrict`, `glob_restrict` and `service_enable`, which the helper does not perform yet. `seawall fix plan` gives the advice of the check and makes no plan.
*   `cron-active` is clean on a target where systemd finds no `cron.service`, such as a stock Debian image. So it does not find a `cron` that was removed by mistake. On Ubuntu 22.04, a removal of the package without a purge leaves the unit masked, which is a finding.
*   `cron-allow-exists` is a finding also on a target without `cron`. The group `crontab` comes with the package, so the advice gives the file the group `root` until then.
*   A link always has the mode `0777`, and Seawall does not read what is behind it. So a link in place of a file or folder of this table is a finding, also when the target of the link is closed. To clear the finding, put a real file or folder in place of the link.
*   `at` ignores an `at.allow` that the group `daemon` cannot read, and follows `at.deny`. It then lets in every user that `at.deny` does not name. So `at-allow-exists` is a finding for an `at.allow` with mode 0640 and the group `root`. It is also a finding for a list with mode 0644 and the group `root`, which `at` can read.
*   `at-allow-exists` is a finding when another user than root owns `at.allow`. An owner gets only the owner bits of a mode. So `at`, which runs as the user `daemon`, cannot read a list with mode 0040 that `daemon` owns.
*   `at-files-perms` and `cron-allow-perms` do not judge the group of the lists.
*   When `at` can read neither file, only root can schedule an `at` job. So `at-allow-exists` is clean when neither file exists. It is still a finding when one of them exists and the group `daemon` can read neither.
*   A stock cloud image has job folders with mode 0755 and no `/etc/cron.allow`. So `cron-allow-exists`, `cron-d-perms`, `cron-daily-perms` and `cron-weekly-perms` are findings on each of the four releases. The Debian images have no `cron`. On the Ubuntu images, `cron-crontab-perms`, `cron-hourly-perms` and `cron-monthly-perms` are findings too.
*   The range plants `cron-allow-exists` with the variant `no-cron-allow`, and the others on each planted machine.

## Explanations

An explanation says what a finding means to a person without security knowledge. It is in the area file, beside the check:

*   `problem`: the problem in a few words.
*   `problem_one`: the problem of a single item, with `{item}` in the place of its name. Only some checks have it.
*   `means`: what is true on the server.
*   `why`: what somebody can do because of it.

A check has its explanation in its area file, unless [explanation-missing.txt](explanation-missing.txt) lists the check. That file has one check id per line. A new check brings its explanation and never gets a line there, so the list only gets shorter. The page of `seawall web` shows the explanations.

[CONTRIBUTING.md](../CONTRIBUTING.md), "Explain a check", gives the rules and the review of a text.

## Mapping files

A mapping file lists every rule of one version of a benchmark, a DISA STIG or a CIS Benchmark, by its identifier. For each rule it gives a status, the checks that cover it and a note in Seawall's own words. It holds no text of the benchmark. The files are in the folder `checks-library/mapping/`. The library has one, [stig-ubuntu-24.04-v1r7.toml](mapping/stig-ubuntu-24.04-v1r7.toml), for the DISA STIG of Ubuntu 24.04. Each of its rules is still `unreviewed`.

A check that no mapping lists can say why in its area file:

*   `refs = "none"`: no benchmark has the check. The key `refs_reason` gives the reason in 1 to 200 characters.
*   `refs = "cis-pending"`: a CIS benchmark has the check, no mapping item lists it and the library holds no CIS mapping for a release that the check runs on. A check that also has a STIG item gets no mark.

[cis-pending.txt](cis-pending.txt) lists the checks whose CIS mapping waits for the answer of CIS, one check id per line. It can also name a check that no area file has yet, and a check that has a STIG item. The tests compare the list with the marks.

"Mapping files" in [check_library_profiles.md](../docs/designs/check_library_profiles.md) gives the format. [CONTRIBUTING.md](../CONTRIBUTING.md), "Map a check to a benchmark", says how to add a check to a mapping.

## Expected files

[expected/](expected/) holds one file for each distribution: `debian-13.toml`, `debian-12.toml`, `ubuntu-24.04.toml` and `ubuntu-22.04.toml`. Each file gives the expected state of each check on the `default` machine of the range. [range/README.md](../range/README.md), "The default role", lists what such a machine has besides its stock cloud image. The case `default-expected` of the range test, [crates/range-test](../crates/range-test/README.md), compares every check of a range run with it. `seawall-range-test --bless-expected` writes the files from a range run. A pull request can change a state through an image pin, a snapshot or a check. That pull request changes the file too, so its diff shows the changed default.

## Outside check files

[outside/](outside/) holds the second kind of check file. Each file describes a weakness of a domain that is seen from outside a server. It names one observation and the values that are a finding, and gives the guidance text for a person. "Outside checks" in [domain_assessment.md](../docs/designs/domain_assessment.md#outside-checks) gives the format, and [crates/checks](../crates/checks/README.md) builds the files in and loads them. `seawall discover` runs the nine checks about the domain itself, and `cname-dangling` on each host of the domain that is an alias, also on a wildcard record.

The checks read the mail and DNS settings of a domain from DNS answers:

*   [spf-missing.toml](outside/spf-missing.toml): the domain has no SPF record, or more than one.
*   [spf-permissive.toml](outside/spf-permissive.toml): the SPF record does not refuse mail from other servers.
*   [spf-lookup-limit.toml](outside/spf-lookup-limit.toml): the SPF record needs too many DNS lookups, or leads back to itself.
*   [dmarc-missing.toml](outside/dmarc-missing.toml): the domain has no DMARC record, or more than one.
*   [dmarc-weak.toml](outside/dmarc-weak.toml): the DMARC policy does not cover all spoofed mail.
*   [dkim-weak.toml](outside/dkim-weak.toml): a DKIM key is too short.
*   [mta-sts-missing.toml](outside/mta-sts-missing.toml): the domain has no MTA-STS record.
*   [caa-missing.toml](outside/caa-missing.toml): the domain has no CAA record.
*   [spoofing-risk.toml](outside/spoofing-risk.toml): the SPF and DMARC settings together let others send mail as the domain.
*   [cname-dangling.toml](outside/cname-dangling.toml): a host name points to a name that does not exist.

Two lists hold names for a run to look up:

*   [labels.txt](outside/labels.txt): the host labels to try under a domain.
*   [dkim-selectors.txt](outside/dkim-selectors.txt): the DKIM selectors to read.

The files of the active checks, which a probe runs, and `ports.toml` are not built yet.

## Provider files

[providers/](providers/) holds the data that domain assessment builds into its library, [crates/domain](../crates/domain/README.md). With it, the library says whether an address belongs to a third party. "Host classes and the provider list" in [domain_assessment.md](../docs/designs/domain_assessment.md) gives the formats. The gateway uses the provider list in a run of `seawall discover`. The lookup service uses the root servers and the two registry tables. The gateway writes a checksum over `root-hints.txt` into the `intent` line of each run about domains. For `seawall discover`, it also covers `ranges.txt`, `cname-suffixes.txt` and the files of [outside/](outside/).

| File | Holds | Written by |
| --- | --- | --- |
| [ranges.txt](providers/ranges.txt) | The address ranges of AWS, Azure, Cloudflare, DigitalOcean, Fastly, GitHub, Google Cloud and Oracle Cloud | `seawall-data providers` |
| [cname-suffixes.txt](providers/cname-suffixes.txt) | The DNS suffixes under which providers host the names of their customers | A person |
| [root-hints.txt](providers/root-hints.txt) | The names and addresses of the 13 DNS root servers, from [named.root](https://www.internic.net/domain/named.root) of IANA | `seawall-data providers` |
| [rdap-ipv4.json](providers/rdap-ipv4.json), [rdap-ipv6.json](providers/rdap-ipv6.json) | The registry that knows the owner of each address block, as IANA publishes it | `seawall-data providers` |
| [date](providers/date) | The day on which the files were downloaded | `seawall-data providers` |

Run the tool before each release, from the repository root, and commit the result:

```sh
cargo run --locked -p data-tool -- providers
```

[crates/data-tool/README.md](../crates/data-tool/README.md) lists the source of each file and says how to work from saved copies.

*   Most ranges that GitHub lists for its actions belong to Azure. So the list can name `github` for such an address. It is a third party either way.
*   A provider that publishes no ranges is not in the list. Its addresses get the class `unconfirmed`, and a person decides about them.

### Azure

Azure is in the list, although its file has no fixed address. A download page names the current file. The tool reads that page and accepts only a file on `download.microsoft.com` with the known form of name.

Azure is a large cloud with over 2,000 ranges in the list. Without them, the address of an Azure customer gets the class `unconfirmed`.

A change of the page stops the tool, and the page sometimes refuses a request. In both cases, a person downloads the files by hand and runs the tool on the saved copies.

## Nuclei template set

[nuclei/templates.toml](nuclei/templates.toml) lists the templates of the scanner nuclei that Seawall can use for domain assessment. A person reads each template before it enters the set. The set has no template yet, and only the maintainer command `seawall-data nuclei-templates` reads it. "The set's format" in [domain_assessment.md](../docs/designs/domain_assessment.md) gives its keys.

The head of the file pins the nuclei release, the SHA-256 of its binary for `x86_64` and `aarch64`, and the release of the templates. It also pins the SHA-256 of the file `templates-checksum.txt` of that release, which differs in each release. Each `[[template]]` entry holds the path and the SHA-256 of one template file. It also holds what the reviewer read in the file, the outside check that it feeds, and the date and the name of the reviewer.

The loader in [crates/checks](../crates/checks/README.md) refuses an unknown key, a missing key and a value of the wrong form. It also refuses an entry that breaks one of these rules:

| Reason | The entry is refused when |
| --- | --- |
| `excluded_protocol` | Its protocol is `code`, `file`, `headless`, `javascript` or `workflow` |
| `excluded_tag` | It has the tag `intrusive`, `dos`, `fuzz`, `fuzzing`, `bruteforce`, `creds-stuffing`, `default-login`, `default-logins`, `default-credentials` or `oast`. Each part of a tag between dots counts too, such as `intrusive.vkev` |
| `too_many_requests` | It sends more than 5 requests |
| `unknown_check` | Its check is not `admin-panel-exposed`, `default-page` or `known-version` |
| `flaw_trigger_review` | `flaw_trigger_review` is empty, and `flaw_trigger` is true or the template is one of a known flaw. A template of a known flaw passes without a reason when `version_only` is true |

A template is one of a known flaw when one of these is true:

*   It has the tag `cve` or `cnvd`, alone or with a number, such as `cve2026`.
*   It is in a folder `cves`, `cnvd` or `vulnerabilities`.
*   Its file name starts with `CVE-` or `CNVD-`.

A test holds the committed set to these rules. `scripts/check.sh` runs it when your change can affect it. It downloads no template.

### Review a template

The loader does not see the template file, so these points depend on the reviewer:

*   Refuse a template that sends an exploit payload.
*   Record as `protocol` what the protocol blocks of the template say, and not its folder. The allowed values are `dns`, `http`, `network`, `ssl` and `websocket`. The block `tcp:` is the older name of `network:`, and `requests:` the older name of `http:`.
*   When a template has several protocol blocks and one of them is excluded, record the excluded protocol. The loader then refuses the entry. A template with blocks of two or more allowed protocols does not enter the set.
*   Copy the tags as the template has them. The loader ignores upper and lower case when it compares them.
*   If a request of the template triggers a flaw, set `flaw_trigger` to true, also when the flaw has no CVE number. Make a separate review of the template and write its reason in `flaw_trigger_review`.
*   If every request of the template only reads a version, set `version_only` to true. The loader refuses an entry with both keys true.
*   For any other template of a known flaw, make the separate review too. Look also at `cve-id` in the template, because some templates have a CVE number but no CVE tag or folder.
*   Refuse a template that loads a second file. The set has no SHA-256 of that file.

Then leave `sha256` empty and run `seawall-data nuclei-templates` ([crates/data-tool](../crates/data-tool/README.md)) on the unpacked templates release. It fills in the SHA-256, checks those of the other entries and sorts the set. It refuses a folder of another release. It also refuses a file that is missing, that changed, that names a callback server or that names a path in `helpers/`.

A template that names a callback server holds the word `interactsh` or a public host of that server, such as `oast.fun`. Many of these templates have the tag `oast`, but not all. So the search of the file decides, and the tag rule is an extra net. The command keeps no comment in the file but the two lines at its start.

## The range

What the range plants on each machine is in [range/README.md](../range/README.md). [range/plants.toml](../range/plants.toml) gives the same plants in the library's format, for each check and distribution, with the value of each read on a planted and on a clean machine.

## Test

`crates/checks/tests/library_tests.rs` loads the area files of this folder and holds the checks of each profile. The files `crates/checks/tests/facts_*.rs` hold each check to its expected states. `crates/checks/tests/plant_tests.rs` evaluates each check on the values of its plant. `crates/checks/tests/mapping_tests.rs` compares the mapping files and `cis-pending.txt` with the checks. It also compares the STIG rule numbers of the catalogue with the STIG mapping. `crates/checks/tests/explanation_tests.rs` checks the wording of the explanations and the list of the missing ones. `crates/checks/tests/outside_library_tests.rs` checks the files of `outside/` against the design. `crates/checks/tests/nuclei_templates.rs` checks the nuclei template set. Run them from the repository root:

```sh
cargo test -p checks --locked
```