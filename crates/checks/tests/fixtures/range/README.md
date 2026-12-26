# Range captures

Most of these files are raw command outputs from the clean machines of the test range: `debian-clean` (Debian 13) and `ubuntu-clean` (Ubuntu 24.04 LTS). Both machines were freshly provisioned and had no plant. We read the outputs through the admin channel of [range/README.md](../../../../../range/README.md), the QEMU guest agent, with `guest-exec`. They are the commands that the facts and step types of [docs/designs/check_library.md](../../../../../docs/designs/check_library.md) run. Each parser copies its fixtures from these files, except the parser of `ss -Hlntu --cgroup`, whose fixtures come from containers.

[crates/protocol/tests/tables_tests.rs](../../../../protocol/tests/tables_tests.rs) reads the `stat-paths` and `stat-globs` files. It compares their paths and patterns with the tables of `file_meta` and `glob_meta`. The captures do not name two patterns of the `glob_meta` table, `/run/log/journal/*` and `/run/log/journal/*/*`. The test lists them. [crates/checks/tests/facts_accounts.rs](../../facts_accounts.rs) gives the account checks the `clean` files of `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/login.defs`, `/etc/default/useradd`, `/etc/environment`, `/etc/shells` and the login shell. No test reads the other files.

## The files of Debian 12 and Ubuntu 22.04

The 24 files with `debian-12` or `ubuntu-22.04` in the name did not come from a range machine. They are account and login files of the pinned images of [range/machines.toml](../../../../../range/machines.toml). The builds are Debian 12 release build 20261217-2695 and Ubuntu 22.04 LTS release build 20261213. We read the files from the root file system of each image on 2026-12-23. Before that, `useradd --root` made the accounts `seawall-read` and `seawall-write`, with the options of `range/provision.sh`. It ran in a container of the same release. No image was started, so these files do not show what cloud-init or the installed packages change. No image has a password hash in `/etc/shadow`. The other sections of this document are about the files of Debian 13 and Ubuntu 24.04.

## Source

*   The run of 2026-12-19, right after `range/up.sh`.
*   The images and the apt snapshot of [range/machines.toml](../../../../../range/machines.toml) on that day: Debian 13 release build 20261209-2687 and Ubuntu 24.04 LTS release build 20261213, both with the apt snapshot `20261216T000000Z`.
*   Debian 13 ran kernel `6.12.121+deb13-cloud-amd64` and OpenSSH 10.0p2. Ubuntu 24.04 ran kernel `6.8.0-155-generic` and OpenSSH 9.6p1.

## Environment

Each command ran as root with only the two variables that the helper's `run.rs` sets:

```text
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
```

A plain command ran as `sh -c 'exec "$@"' sh <command> <arguments>`, so that `PATH` finds the program and a missing program gives exit code 127. A command that needs a glob, a pipe or several steps ran as one `sh -c` script. The table names each script, and "Scripts" gives its text.

## File names

A file is named `<command>.<state>.<distribution>`:

*   `<command>`: a short kebab-case name of the command.
*   `<state>`: `clean` for a read of the freshly provisioned machine. Any other state names the change that came before the read, as the table says.
*   `<distribution>`: `debian-13`, `ubuntu-24.04`, `debian-12` or `ubuntu-22.04`.

The file holds the command's standard output, byte for byte. When the command also wrote to standard error, that text is in a second file with the suffix `.stderr`. An empty file means that the command printed nothing.

## Redactions

*   `/etc/shadow`: the script `cat-shadow.clean` replaces each password hash with the text `<hash>` before the output leaves the machine. The lock markers before the hash stay, so `!$6$...` becomes `!<hash>`, and `*`, `!*` and an empty field stay as they are. The `accounts` fact reads those markers.
*   `sysctl -a`: the script `sysctl-a.clean` replaces the value of `net.ipv4.tcp_fastopen_key` with `<key>`.
*   `auditd-sighup.max-log-file-changed`: the script drops the fields `auid`, `ses`, `subj` and `pid` from the audit log line. The pattern matches lowercase names only. So auditd's enriched field `AUID="root"` stays, after the `0x1d` separator byte that auditd writes before enriched fields.

Parser fixtures under `crates/protocol/tests/fixtures/` put a fake secret `seawall-fixture-secret-<n>` where these files have `<hash>` or `<key>`. Before the commit, we searched the files for the range host, its user, its folders and local paths, and ran `gitleaks dir` on them. Nothing matched, so no other text changed.

## Values that depend on the `default` role

The range machines `debian-default` and `ubuntu-default` have the `default` role ([range/README.md](../../../../../range/README.md), "The default role"). Both roles install the packages of [helper/install.md](../../../../../helper/install.md) step 1 (`openssh-server`, `iproute2`, `nftables`, `sudo` and `dbus`) and `qemu-guest-agent` from the dated snapshot. A `default` machine reads the snapshot through apt folders of its own under `/var/lib/seawall-range/apt/`. A clean machine differs from it in these ways:

*   `users: []` turns off the image's own account, `debian` or `ubuntu`. A `default` machine keeps it.
*   The automatic apt timers and jobs are masked. They run on a `default` machine.
*   The apt sources point at the dated snapshot. A `default` machine keeps the image's sources.
*   `/etc/ssh/sshd_config.d/10-seawall-range.conf` sets `PasswordAuthentication no` and `KbdInteractiveAuthentication no`. A `default` machine has no such file and keeps the image's `PasswordAuthentication` setting.
*   A clean machine also has `python3` installed by `provision.sh`, and the clean version of `libde265-0` from its plant script.
*   On the day of these captures, `debian-clean` also had the half-installed package entry `seawall-range-broken`. That entry is now on `debian-planted`.

So these outputs can differ on a `default` machine. A capture of the `default` machines confirms them.

*   The accounts: `cat-passwd`, `cat-group`, `cat-shadow`.
*   SSH: `sshd-T`, `cat-sshd-config-d`, `ls-l-sshd-config-d`, and the SSH drop-ins in `stat-globs`.
*   apt: `cat-apt-sources`, `apt-config-dump`.
*   The units: `systemctl-show-units`, `systemctl-list-units-services`, `systemctl-show-active-services`.
*   AppArmor: `aa-status` and `aa-status-json`, which count the profiles of the installed packages.
*   The packages: `dpkg-info-list-count` and `dpkg-verify`.

## The changes

The files whose state is not `clean` come from changes made on the same machines after every `clean` read:

*   `minus-ciphers`, `minus-macs`, `minus-kex`: `sshd -T` with one algorithm removed by a `-` prefix on the command line. `minus-prefix-dropin` puts the three settings in a drop-in, and `removed-cipher` lists `3des-cbc` in a drop-in. Both remove the drop-in again.
*   `glob-first` and `exact-first`: a `sysctl.d` file with `net.ipv4.conf.*.rp_filter = 1` and one with `net.ipv4.conf.all.rp_filter = 0`, in both file orders, then a restart of `systemd-sysctl.service`.
*   `auditd-install`: `auditd` installed from the machine's snapshot. When this fixture was recorded, the snapshot sources of the Ubuntu machines had no `noble-updates` pocket. The image's `libaudit1` comes from it, so the install failed (`snapshot-without-updates`). The script `apt-add-updates-pocket.auditd-install` added that pocket of the same snapshot first. `range/provision.sh` adds it on a `clean` or `planted` machine. To repeat the capture, run `apt-get update` on the machine first. The package lists that `range/provision.sh` leaves do not fit the sources in `/etc/apt`.
*   `installed`: `auditd` installed, with its own rules only.
*   `audit-rulesets-written` and `audit-rulesets-loaded`: the rules of the 13 `audit_rulesets` entries written to `/etc/audit/rules.d/zz-seawall-<ruleset>.rules`, then `augenrules --load`.
*   `max-log-file-changed`: `max_log_file` changed from 8 to 32 in `/etc/audit/auditd.conf`, then `SIGHUP` to `auditd`, then `systemctl reload auditd.service`.
*   `boot-efi-dropin` and `boot-efi`: a drop-in for `boot-efi.mount` with `Options=umask=0077,nodev,nosuid,noexec`, `systemctl daemon-reload`, and three ways to apply it at runtime. They ran in this order: `mount-o-remount` (a plain `mount -o remount`), `systemctl-reload` (`systemctl reload boot-efi.mount`), then `mount-o-remount-options` (`mount -o remount,nodev,nosuid,noexec`). The plain remount left the fstab options in place, so the options that `systemctl-reload` shows come from the reload.
*   `dropin-before-remount`: the read of `/boot/efi` after the drop-in and `daemon-reload`, before the first remount. The `boot-efi-dropin` read of `systemctl show` ran right before it.
*   `after-reboot`: the same machines after one reboot through the agent, with the drop-in and the audit rules still in place. `dropin-after-reboot` and `boot-efi-after-reboot` are the reads of `/boot/efi` and `boot-efi.mount` in this state. `systemctl-cat.boot-efi-dropin` also ran after the reboot.

## Files

The exit codes are those of Debian 13 and Ubuntu 24.04. A dash means that the distribution has no such file.

| Command | State | Command line | Debian 13 | Ubuntu 24.04 | Feeds |
| --- | --- | --- | --- | --- | --- |
| `aa-status-json` | `clean` | `aa-status --json` | 0 | 0 | `apparmor` |
| `aa-status` | `clean` | `aa-status` | 0 | 0 | `apparmor` |
| `apt-config-dump` | `clean` | `apt-config dump` | 0 | 0 | `apt_setting` |
| `auditctl-l` | `clean` | `auditctl -l` | 127 | 127 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `auditctl-s` | `clean` | `auditctl -s` | 127 | 127 | `audit_status` |
| `cat-aide` | `clean` | `cat /etc/aide/aide.conf` | 1 | 1 | `config_value` |
| `cat-apt-sources` | `clean` | script `cat-apt-sources.clean` below | 1 | 1 | `apt_sources` |
| `cat-auditd` | `clean` | `cat /etc/audit/auditd.conf` | 1 | 1 | `config_value`, `config_set` (the `auditd` reload) |
| `cat-chrony` | `clean` | `cat /etc/chrony/chrony.conf` | 1 | 1 | `config_value` |
| `cat-etc-bash-bashrc` | `clean` | `cat /etc/bash.bashrc` | 0 | 0 | `shell_settings` |
| `cat-etc-environment` | `clean` | `cat /etc/environment` | 0 | 0 | `root_path` |
| `cat-etc-profile` | `clean` | `cat /etc/profile` | 0 | 0 | `shell_settings` |
| `cat-etc-shells` | `clean` | `cat /etc/shells` | 0 | 0 | `shells` |
| `cat-faillock` | `clean` | `cat /etc/security/faillock.conf` | 0 | 0 | `config_value` |
| `cat-fstab` | `clean` | `cat /etc/fstab` | 0 | 0 | `mount_persisted` |
| `cat-group` | `clean` | `cat /etc/group` | 0 | 0 | `groups` |
| `cat-grub-d` | `clean` | script `cat-grub-d.clean` below | 0 | 0 | `config_value` |
| `cat-grub-defaults` | `clean` | `cat /etc/default/grub` | 0 | 0 | `config_value` |
| `cat-issue-net` | `clean` | `cat /etc/issue.net` | 0 | 0 | `banner` |
| `cat-issue` | `clean` | `cat /etc/issue` | 0 | 0 | `banner` |
| `cat-journal-upload` | `clean` | `cat /etc/systemd/journal-upload.conf` | 1 | 1 | `config_value` |
| `cat-limits` | `clean` | `cat /etc/security/limits.conf` | 0 | 0 | `limits` |
| `cat-login-defs` | `clean` | `cat /etc/login.defs` | 0 | 0 | `config_value` |
| `cat-modprobe-d` | `clean` | script `cat-modprobe-d.clean` below | 0 | 0 | `kmod` |
| `cat-motd` | `clean` | `cat /etc/motd` | 0 | 1 | `banner` |
| `cat-os-release` | `clean` | `cat /etc/os-release` | 0 | 0 | `os_release` |
| `cat-pam-d-common-account` | `clean` | `cat /etc/pam.d/common-account` | 0 | 0 | `pam_stack` |
| `cat-pam-d-common-auth` | `clean` | `cat /etc/pam.d/common-auth` | 0 | 0 | `pam_stack` |
| `cat-pam-d-common-password` | `clean` | `cat /etc/pam.d/common-password` | 0 | 0 | `pam_stack` |
| `cat-pam-d-common-session-noninteractive` | `clean` | `cat /etc/pam.d/common-session-noninteractive` | 0 | 0 | `pam_stack` |
| `cat-pam-d-common-session` | `clean` | `cat /etc/pam.d/common-session` | 0 | 0 | `pam_stack` |
| `cat-pam-d-login` | `clean` | `cat /etc/pam.d/login` | 0 | 0 | `pam_stack` |
| `cat-pam-d-other` | `clean` | `cat /etc/pam.d/other` | 0 | 0 | `pam_stack` |
| `cat-pam-d-passwd` | `clean` | `cat /etc/pam.d/passwd` | 0 | 0 | `pam_stack` |
| `cat-pam-d-sshd` | `clean` | `cat /etc/pam.d/sshd` | 0 | 0 | `pam_stack` |
| `cat-pam-d-su` | `clean` | `cat /etc/pam.d/su` | 0 | 0 | `pam_stack` |
| `cat-pam-d-sudo` | `clean` | `cat /etc/pam.d/sudo` | 0 | 0 | `pam_stack` |
| `cat-passwd` | `clean` | `cat /etc/passwd` | 0 | 0 | `accounts` |
| `cat-proc-cmdline` | `clean` | `cat /proc/cmdline` | 0 | 0 | `kernel_cmdline` |
| `cat-proc-modules` | `clean` | `cat /proc/modules` | 0 | 0 | `kmod` |
| `cat-profile-d` | `clean` | script `cat-profile-d.clean` below | 0 | 0 | `shell_settings` |
| `cat-pwquality` | `clean` | `cat /etc/security/pwquality.conf` | 1 | 1 | `config_value` |
| `cat-root-bashrc` | `clean` | script `cat-root-bashrc.clean` below | 0 | 0 | `shell_settings` |
| `cat-root-profile` | `clean` | script `cat-root-profile.clean` below | 0 | 0 | `shell_settings` |
| `cat-rsyslog-d` | `clean` | script `cat-rsyslog-d.clean` below | 1 | 0 | `config_value` |
| `cat-rsyslog` | `clean` | `cat /etc/rsyslog.conf` | 1 | 0 | `config_value` |
| `cat-shadow` | `clean` | script `cat-shadow.clean` below | 0 | 0 | `accounts` |
| `cat-ssh-client` | `clean` | `cat /etc/ssh/ssh_config` | 0 | 0 | `config_value` |
| `cat-ssh-config-d` | `clean` | script `cat-ssh-config-d.clean` below | 0 | 1 | `config_value` |
| `cat-sshd-config-d` | `clean` | script `cat-sshd-config-d.clean` below | 0 | 0 | `sshd_match_keywords` |
| `cat-sshd-config` | `clean` | `cat /etc/ssh/sshd_config` | 0 | 0 | `sshd_match_keywords` |
| `cat-sudoers-d` | `clean` | script `cat-sudoers-d.clean` below | 0 | 0 | `sudo_defaults`, `sudo_rules` (A8) |
| `cat-sudoers` | `clean` | `cat /etc/sudoers` | 0 | 0 | `sudo_defaults`, `sudo_rules` (A8) |
| `cat-tcp-fastopen-key-check` | `clean` | script `cat-tcp-fastopen-key-check.clean` below | 0 | 0 | `sysctl` (the redaction) |
| `cat-useradd-defaults` | `clean` | `cat /etc/default/useradd` | 0 | 0 | `config_value` |
| `command-v-audit` | `clean` | script `command-v-audit.clean` below | 127 | 127 | `audit_status` |
| `command-v-getent` | `clean` | script `command-v-getent.clean` below | 0 | 0 | `scan` |
| `cvtsudoers` | `clean` | `cvtsudoers -f sudoers /etc/sudoers` | 0 | 0 | `sudo_defaults`, `sudo_rules` (A8) |
| `dpkg-info-list-count` | `clean` | script `dpkg-info-list-count.clean` below | 0 | 0 | `scan` |
| `dpkg-query-linux-image` | `clean` | `dpkg-query -W -f '${Package} ${Version} ${db:Status-Abbrev}\n' 'linux-image-*'` | 0 | 0 | `package_versions` (AA3) |
| `dpkg-verify` | `clean` | `dpkg --verify` | 0 | 0 | `scan` |
| `findmnt-fstab` | `clean` | `findmnt --fstab` | 0 | 0 | `mount_persisted` |
| `findmnt` | `clean` | `findmnt -rn -o TARGET,FSTYPE,OPTIONS` | 0 | 0 | `mount` |
| `firewall-cmd-state` | `clean` | `firewall-cmd --state` | 127 | 127 | `firewall_input` |
| `grub-password-count` | `clean` | script `grub-password-count.clean` below | 1 | 1 | `grub_password` |
| `ls-l-audit-rules-d` | `clean` | `ls -l /etc/audit/rules.d` | 2 | 2 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `ls-l-modprobe-d` | `clean` | `ls -l /etc/modprobe.d` | 0 | 0 | `kmod` |
| `ls-l-pam-d` | `clean` | `ls -l /etc/pam.d` | 0 | 0 | `pam_stack` |
| `ls-l-profile-d` | `clean` | `ls -l /etc/profile.d` | 0 | 0 | `shell_settings` |
| `ls-l-seawall-nftables` | `clean` | `ls -l /etc/seawall-target/nftables` | 2 | 2 | `seawall_tables` |
| `ls-l-sshd-config-d` | `clean` | `ls -l /etc/ssh/sshd_config.d` | 0 | 0 | `sshd_match_keywords` |
| `ls-l-sudoers-d` | `clean` | `ls -l /etc/sudoers.d` | 0 | 0 | `sudo_defaults`, `sudo_rules` (A8) |
| `ls-l-sysctl-dirs` | `clean` | `ls -l /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d /etc/sysctl.conf` | 2 | 2 | `sysctl_persisted` |
| `ls-limits-d` | `clean` | `ls -l /etc/security/limits.d` | 0 | 0 | `limits` |
| `modprobe-n-v-bluetooth` | `clean` | `modprobe -n -v bluetooth` | 1 | 1 | `kmod` |
| `modprobe-n-v-cramfs` | `clean` | `modprobe -n -v cramfs` | 1 | 1 | `kmod` |
| `modprobe-n-v-dccp` | `clean` | `modprobe -n -v dccp` | 0 | 0 | `kmod` |
| `modprobe-n-v-firewire-core` | `clean` | `modprobe -n -v firewire-core` | 1 | 1 | `kmod` |
| `modprobe-n-v-freevxfs` | `clean` | `modprobe -n -v freevxfs` | 1 | 1 | `kmod` |
| `modprobe-n-v-hfs` | `clean` | `modprobe -n -v hfs` | 1 | 1 | `kmod` |
| `modprobe-n-v-hfsplus` | `clean` | `modprobe -n -v hfsplus` | 1 | 1 | `kmod` |
| `modprobe-n-v-jffs2` | `clean` | `modprobe -n -v jffs2` | 1 | 1 | `kmod` |
| `modprobe-n-v-overlay` | `clean` | `modprobe -n -v overlay` | 0 | 0 | `kmod` |
| `modprobe-n-v-rds` | `clean` | `modprobe -n -v rds` | 0 | 1 | `kmod` |
| `modprobe-n-v-sctp` | `clean` | `modprobe -n -v sctp` | 0 | 0 | `kmod` |
| `modprobe-n-v-squashfs` | `clean` | `modprobe -n -v squashfs` | 0 | 0 | `kmod` |
| `modprobe-n-v-tipc` | `clean` | `modprobe -n -v tipc` | 0 | 0 | `kmod` |
| `modprobe-n-v-udf` | `clean` | `modprobe -n -v udf` | 0 | 0 | `kmod` |
| `modprobe-n-v-usb-storage` | `clean` | `modprobe -n -v usb-storage` | 1 | 0 | `kmod` |
| `nft-j-list-ruleset` | `clean` | `nft -j list ruleset` | 0 | 0 | `listening`, `listening_ports`, `firewall_input`, `seawall_tables` |
| `ss-Hlntup` | `clean` | `ss -Hlntup` | 0 | 0 | none: the fact reads `ss -Hlntu --cgroup` |
| `ssh-Q-cipher` | `clean` | `ssh -Q cipher` | 0 | 0 | `sshd_set` (A5) |
| `ssh-Q-kex` | `clean` | `ssh -Q kex` | 0 | 0 | `sshd_set` (A5) |
| `ssh-Q-key` | `clean` | `ssh -Q key` | 0 | 0 | `sshd_set` (A5) |
| `ssh-Q-mac` | `clean` | `ssh -Q mac` | 0 | 0 | `sshd_set` (A5) |
| `ssh-V` | `clean` | `ssh -V` | 0 | 0 | `sshd_set` (A5) |
| `sshd-T` | `clean` | `sshd -T` | 0 | 0 | `sshd_option`, `ssh_password_login` |
| `stat-globs` | `clean` | script `stat-globs.clean` below | 1 | 1 | `glob_meta` |
| `stat-paths` | `clean` | script `stat-paths.clean` below | 1 | 1 | `file_meta` |
| `step-tools` | `clean` | script `step-tools.clean` below | 0 | 0 | the step types |
| `sudo-V` | `clean` | `sudo -V` | 0 | 0 | `sudo_default_set` |
| `sysctl-a` | `clean` | script `sysctl-a.clean` below | 0 | 0 | `sysctl` |
| `systemctl-list-units-services` | `clean` | `systemctl list-units --type=service --state=active,activating,failed --no-legend --plain --full` | 0 | 0 | `active_units` |
| `systemctl-show-active-services` | `clean` | script `systemctl-show-active-services.clean` below | 0 | 0 | `active_units` |
| `systemctl-show-mount-units` | `clean` | script `systemctl-show-mount-units.clean` below | 0 | 0 | `mount` (A3: the running options of each mount unit) |
| `systemctl-show-units` | `clean` | script `systemctl-show-units.clean` below | 0 | 0 | `unit` |
| `systemd-analyze-cat-config-coredump` | `clean` | `systemd-analyze cat-config systemd/coredump.conf` | 0 | 0 | `config_value` |
| `systemd-analyze-cat-config-journald` | `clean` | `systemd-analyze cat-config systemd/journald.conf` | 0 | 0 | `config_value` |
| `systemd-analyze-cat-config-sysctl-d` | `clean` | `systemd-analyze cat-config sysctl.d` | 0 | 0 | `sysctl_persisted` |
| `systemd-analyze-cat-config-timesyncd` | `clean` | `systemd-analyze cat-config systemd/timesyncd.conf` | 0 | 0 | `config_value` |
| `timedatectl-show` | `clean` | `timedatectl show` | 0 | 0 | `time_sync` |
| `tool-versions` | `clean` | script `tool-versions.clean` below | 0 | 0 | the step types |
| `ufw-status` | `clean` | `ufw status` | 127 | 0 | `firewall_input` |
| `uname-r` | `clean` | `uname -r` | 0 | 0 | `kernel_release` |
| `apt-add-updates-pocket` | `auditd-install` | script `apt-add-updates-pocket.auditd-install` below | - | 0 | `audit_status`, `unit`, `glob_meta` (after install) |
| `apt-get-install-auditd` | `auditd-install` | script `apt-get-install-auditd.auditd-install` below | 0 | 0 | `audit_status`, `unit`, `glob_meta` (after install) |
| `apt-get-install-auditd` | `snapshot-without-updates` | script `apt-get-install-auditd.snapshot-without-updates` below | - | 1 | `audit_status`, `unit`, `glob_meta` (after install) |
| `auditctl-l` | `audit-rulesets-after-reboot` | `auditctl -l` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `auditctl-l` | `audit-rulesets-loaded` | `auditctl -l` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `auditctl-l` | `installed` | `auditctl -l` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `auditctl-s` | `audit-rulesets-loaded` | `auditctl -s` | 0 | 0 | `audit_status` |
| `auditctl-s` | `installed` | `auditctl -s` | 0 | 0 | `audit_status` |
| `auditd-sighup` | `max-log-file-changed` | script `auditd-sighup.max-log-file-changed` below | 0 | 0 | `config_value`, `config_set` (the `auditd` reload) |
| `augenrules-check` | `audit-rulesets-written` | `augenrules --check` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `augenrules-load` | `audit-rulesets-written` | `augenrules --load` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `cat-audit-rules-d` | `installed` | script `cat-audit-rules-d.installed` below | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `cat-audit-rules` | `audit-rulesets-loaded` | `cat /etc/audit/audit.rules` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `cat-auditd` | `installed` | `cat /etc/audit/auditd.conf` | 0 | 0 | `config_value`, `config_set` (the `auditd` reload) |
| `findmnt-boot-efi` | `dropin-after-reboot` | `findmnt -rn -o TARGET,FSTYPE,OPTIONS /boot/efi` | 0 | 0 | `mount_option_add` (A2) |
| `findmnt-boot-efi` | `dropin-before-remount` | `findmnt -rn -o TARGET,FSTYPE,OPTIONS /boot/efi` | 0 | 0 | `mount_option_add` (A2) |
| `findmnt-fstab` | `boot-efi-dropin` | `findmnt --fstab` | 0 | 0 | `mount_option_add` (A2) |
| `ls-l-audit-rules-d` | `installed` | `ls -l /etc/audit/rules.d` | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `mount-o-remount-options` | `boot-efi` | script `mount-o-remount-options.boot-efi` below | 0 | 0 | `mount_option_add` (A2) |
| `mount-o-remount` | `boot-efi` | script `mount-o-remount.boot-efi` below | 0 | 0 | `mount_option_add` (A2) |
| `sshd-T` | `minus-ciphers` | `sshd -T -o Ciphers=-aes128-ctr` | 0 | 0 | `sshd_set` (A5) |
| `sshd-T` | `minus-kex` | `sshd -T -o KexAlgorithms=-ecdh-sha2-nistp256` | 0 | 0 | `sshd_set` (A5) |
| `sshd-T` | `minus-macs` | `sshd -T -o MACs=-hmac-sha1` | 0 | 0 | `sshd_set` (A5) |
| `sshd-T` | `minus-prefix-dropin` | script `sshd-T.minus-prefix-dropin` below | 0 | 0 | `sshd_set` (A5) |
| `sshd-t` | `removed-cipher` | script `sshd-t.removed-cipher` below | 0 | 0 | `sshd_set` (A5) |
| `stat-audit` | `installed` | script `stat-audit.installed` below | 1 | 0 | `audit_status`, `unit`, `glob_meta` (after install) |
| `sysctl-glob-order` | `exact-first` | script `sysctl-glob-order.exact-first` below | 0 | 0 | `sysctl_persisted` |
| `sysctl-glob-order` | `glob-first` | script `sysctl-glob-order.glob-first` below | 0 | 0 | `sysctl_persisted` |
| `systemctl-cat` | `boot-efi-dropin` | `systemctl cat boot-efi.mount` | 0 | 0 | `mount_option_add` (A2) |
| `systemctl-reload-auditd` | `max-log-file-changed` | script `systemctl-reload-auditd.max-log-file-changed` below | 0 | 0 | `config_value`, `config_set` (the `auditd` reload) |
| `systemctl-reload` | `boot-efi` | script `systemctl-reload.boot-efi` below | 0 | 0 | `mount_option_add` (A2) |
| `systemctl-show-auditd` | `installed` | `systemctl show -p Id,LoadState,UnitFileState,ActiveState,SubState,ExecReload,RefuseManualStop auditd.service` | 0 | 0 | `audit_status`, `unit`, `glob_meta` (after install) |
| `systemctl-show-p-Options` | `boot-efi-after-reboot` | `systemctl show -p Options,DropInPaths,FragmentPath boot-efi.mount` | 0 | 0 | `mount_option_add` (A2) |
| `systemctl-show-p-Options` | `boot-efi-dropin` | `systemctl show -p Options,DropInPaths,FragmentPath boot-efi.mount` | 0 | 0 | `mount_option_add` (A2) |
| `uptime-s` | `after-reboot` | script `uptime-s.after-reboot` below | 0 | 0 | `mount_option_add` (A2) |
| `write-audit-rulesets` | `audit-rulesets-written` | script `write-audit-rulesets.audit-rulesets-written` below | 0 | 0 | `audit_ruleset`, `audit_ruleset_persisted`, `audit_rules_add` |
| `write-mount-dropin` | `boot-efi-dropin` | script `write-mount-dropin.boot-efi-dropin` below | 0 | 0 | `mount_option_add` (A2) |

## Scripts

`cat-apt-sources.clean`:

```text example
sh -c 'tail -n +1 /etc/apt/sources.list /etc/apt/sources.list.d/*'
```

`cat-grub-d.clean`:

```text example
sh -c 'tail -n +1 /etc/default/grub.d/*'
```

`cat-modprobe-d.clean`:

```text example
sh -c 'tail -n +1 /etc/modprobe.d/*'
```

`cat-profile-d.clean`:

```text example
sh -c 'tail -n +1 /etc/profile.d/*'
```

`cat-root-bashrc.clean`:

```text example
cat /root/.bashrc
```

`cat-root-profile.clean`:

```text example
cat /root/.profile
```

`cat-rsyslog-d.clean`:

```text example
sh -c 'tail -n +1 /etc/rsyslog.d/*'
```

`cat-shadow.clean`:

```text example
sh -c 'awk -F: '\''BEGIN{OFS=":"} {p=$2; m=""; while (substr(p,1,1)=="!") {m=m "!"; p=substr(p,2)} if (p!="" && p!="*") p="<hash>"; $2=m p; print}'\'' /etc/shadow'
```

`cat-ssh-config-d.clean`:

```text example
sh -c 'tail -n +1 /etc/ssh/ssh_config.d/*'
```

`cat-sshd-config-d.clean`:

```text example
sh -c 'tail -n +1 /etc/ssh/sshd_config.d/*'
```

`cat-sudoers-d.clean`:

```text example
sh -c 'tail -n +1 /etc/sudoers.d/*'
```

`cat-tcp-fastopen-key-check.clean`:

```text example
sh -c 'sysctl -n net.ipv4.tcp_fastopen_key >/dev/null && echo readable'
```

`command-v-audit.clean`:

```text example
sh -c 'command -v auditctl augenrules auditd'
```

`command-v-getent.clean`:

```text example
sh -c 'command -v getent'
```

`dpkg-info-list-count.clean`:

```text example
sh -c 'ls /var/lib/dpkg/info/*.list | wc -l'
```

`grub-password-count.clean`:

```text example
sh -c 'grep -cE '\''^[[:space:]]*(password|password_pbkdf2|set[[:space:]]+superusers)'\'' /boot/grub/grub.cfg'
```

`stat-globs.clean`:

```text example
sh -c 'echo "# sshd_dropins: /etc/ssh/sshd_config.d/*"; stat -c '\''%F %a %U %G %n'\'' /etc/ssh/sshd_config.d/*; echo "# ssh_host_private_keys: /etc/ssh/ssh_host_*_key"; stat -c '\''%F %a %U %G %n'\'' /etc/ssh/ssh_host_*_key; echo "# ssh_host_public_keys: /etc/ssh/ssh_host_*_key.pub"; stat -c '\''%F %a %U %G %n'\'' /etc/ssh/ssh_host_*_key.pub; echo "# sudoers_d: /etc/sudoers.d/*"; stat -c '\''%F %a %U %G %n'\'' /etc/sudoers.d/*; echo "# bin_dirs: /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin"; stat -c '\''%F %a %U %G %n'\'' /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin; echo "# lib_dirs: /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib"; stat -c '\''%F %a %U %G %n'\'' /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib; echo "# ssl_private: /etc/ssl/private /etc/ssl/private/*"; stat -c '\''%F %a %U %G %n'\'' /etc/ssl/private /etc/ssl/private/*; echo "# journal_dirs: /var/log/journal /var/log/journal/* /run/log/journal"; stat -c '\''%F %a %U %G %n'\'' /var/log/journal /var/log/journal/* /run/log/journal; echo "# journal_files: /var/log/journal/*/*"; stat -c '\''%F %a %U %G %n'\'' /var/log/journal/*/*; echo "# login_records: /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/lastlog2.db /run/utmp"; stat -c '\''%F %a %U %G %n'\'' /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/lastlog2.db /run/utmp; echo "# audit_conf: /etc/audit/*.conf /etc/audit/rules.d/*"; stat -c '\''%F %a %U %G %n'\'' /etc/audit/*.conf /etc/audit/rules.d/*; echo "# audit_logs: /var/log/audit/*"; stat -c '\''%F %a %U %G %n'\'' /var/log/audit/*; echo "# audit_tools: /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"; stat -c '\''%F %a %U %G %n'\'' /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules; echo "# at_files: /etc/at.allow /etc/at.deny"; stat -c '\''%F %a %U %G %n'\'' /etc/at.allow /etc/at.deny'
```

`stat-paths.clean`:

```text example
stat -c '%F %a %U %G %n' /etc/ssh/sshd_config /etc/sudoers /etc/hosts.equiv /etc/group /etc/group- /etc/gshadow /etc/gshadow- /etc/security/opasswd /etc/passwd /etc/passwd- /etc/shadow /etc/shadow- /var/log/auth.log /var/log/cloud-init.log /usr/bin/journalctl /var/log/syslog /var/log /etc/issue /etc/issue.net /etc/motd /etc/shells /boot/grub/grub.cfg /var/log/audit /etc/at.allow /etc/cron.allow /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.monthly /etc/cron.weekly
```

`step-tools.clean`:

```text example
sh -c 'for t in visudo augenrules modprobe passwd usermod systemctl nft mount sysctl systemd-analyze findmnt cvtsudoers; do printf "%s " "$t"; command -v "$t" || echo missing; done'
```

`sysctl-a.clean`:

```text example
sh -c 'sysctl -a | sed -E '\''s/^(net\.ipv4\.tcp_fastopen_key = ).*/\1<key>/'\'''
```

`systemctl-show-active-services.clean`:

```text example
sh -c 'systemctl show -p Id,Type,ActiveState,SubState,NRestarts $(systemctl list-units --type=service --state=active,activating,failed --no-legend --plain --full | awk '\''{print $1}'\'')'
```

`systemctl-show-mount-units.clean`:

```text example
sh -c 'systemctl show -p Id,LoadState,ActiveState,What,Where,Type,Options,FragmentPath,SourcePath,DropInPaths -- tmp.mount $(for t in $(findmnt --fstab -rn -o TARGET); do systemd-escape --path --suffix=mount "$t"; done)'
```

`systemctl-show-units.clean`:

```text example
systemctl show -p Id,LoadState,UnitFileState,ActiveState,SubState avahi-daemon.service avahi-daemon.socket bluetooth.service cups.service cups.socket isc-dhcp-server.service isc-dhcp-server6.service kea-dhcp4-server.service named.service dnsmasq.service vsftpd.service inetutils-inetd.service xinetd.service slapd.service dovecot.service dovecot.socket nfs-server.service ypserv.service rpcbind.service rpcbind.socket rsync.service smbd.service nmbd.service snmpd.service ssh.service inetutils-telnetd.socket tftpd-hpa.service squid.service apache2.service nginx.service gdm.service gdm3.service lightdm.service apport.service autofs.service ctrl-alt-del.target kdump-tools.service chrony.service systemd-timesyncd.service systemd-journal-remote.socket rsyslog.service systemd-journald.service logrotate.timer auditd.service dailyaidecheck.timer cron.service tmp.mount apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service nftables.service ufw.service apparmor.service qemu-guest-agent.service snapd.service
```

`tool-versions.clean`:

```text example
sh -c 'visudo -V | head -1; systemctl --version | head -1; nft --version; mount --version; modprobe --version | head -1; dpkg-query -W -f "\${Package} \${Version}\n" passwd login sudo openssh-server procps util-linux kmod nftables systemd apparmor'
```

`apt-add-updates-pocket.auditd-install`:

```text example
sh -c 'echo '\''deb http://snapshot.ubuntu.com/ubuntu/20261216T000000Z/ noble-updates main universe'\'' > /etc/apt/sources.list.d/seawall-answers-updates.list && DEBIAN_FRONTEND=noninteractive apt-get update 2>&1 | tail -3'
```

`apt-get-install-auditd.auditd-install`:

```text example
sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends auditd 2>&1 | tail -5; dpkg-query -W -f "\${Package} \${Version}\n" auditd'
```

`apt-get-install-auditd.snapshot-without-updates`:

```text example
sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends auditd 2>&1 | tail -5; dpkg-query -W -f "\${Package} \${Version}\n" auditd'
```

`auditd-sighup.max-log-file-changed`:

```text example
sh -c 'grep -n '\''^max_log_file '\'' /etc/audit/auditd.conf; sed -i '\''s/^max_log_file = .*/max_log_file = 32/'\'' /etc/audit/auditd.conf; grep -n '\''^max_log_file '\'' /etc/audit/auditd.conf; systemctl kill --signal=SIGHUP auditd.service; echo "systemctl kill: exit $?"; sleep 3; grep DAEMON_CONFIG /var/log/audit/audit.log | sed -E '\''s/ (auid|ses|subj|pid)=[^ ]*//g'\'''
```

`cat-audit-rules-d.installed`:

```text example
sh -c 'tail -n +1 /etc/audit/rules.d/*'
```

`mount-o-remount-options.boot-efi`:

```text example
sh -c 'mount -o remount,nodev,nosuid,noexec /boot/efi; echo "mount -o remount,nodev,nosuid,noexec: exit $?"; findmnt -rn -o TARGET,FSTYPE,OPTIONS /boot/efi'
```

`mount-o-remount.boot-efi`:

```text example
sh -c 'mount -o remount /boot/efi; echo "mount -o remount: exit $?"; findmnt -rn -o TARGET,FSTYPE,OPTIONS /boot/efi'
```

`sshd-T.minus-prefix-dropin`:

```text example
sh -c 'printf '\''Ciphers -aes128-ctr\nMACs -hmac-sha1\nKexAlgorithms -ecdh-sha2-nistp256\n'\'' > /etc/ssh/sshd_config.d/99-minus-prefix.conf && sshd -t && echo "sshd -t: exit $?" && sshd -T; rc=$?; rm -f /etc/ssh/sshd_config.d/99-minus-prefix.conf; exit $rc'
```

`sshd-t.removed-cipher`:

```text example
sh -c 'printf '\''Ciphers 3des-cbc,aes128-ctr\n'\'' > /etc/ssh/sshd_config.d/99-removed.conf; sshd -t; rc=$?; echo "sshd -t: exit $rc"; rm -f /etc/ssh/sshd_config.d/99-removed.conf; exit $rc'
```

`stat-audit.installed`:

```text example
sh -c 'stat -c '\''%F %a %U %G %n'\'' /etc/audit /etc/audit/*.conf /etc/audit/rules.d/* /var/log/audit /var/log/audit/* /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules'
```

`sysctl-glob-order.exact-first`:

```text example
sh -c 'printf '\''net.ipv4.conf.all.rp_filter = 0\n'\'' > /etc/sysctl.d/50-seawall-exact.conf; printf '\''net.ipv4.conf.*.rp_filter = 1\n'\'' > /etc/sysctl.d/60-seawall-glob.conf; tail -n +1 /etc/sysctl.d/50-seawall-exact.conf /etc/sysctl.d/60-seawall-glob.conf; systemctl restart systemd-sysctl.service; echo "systemd-sysctl: exit $?"; for k in all default lo; do sysctl net.ipv4.conf.$k.rp_filter; done; rm -f /etc/sysctl.d/50-seawall-exact.conf /etc/sysctl.d/60-seawall-glob.conf'
```

`sysctl-glob-order.glob-first`:

```text example
sh -c 'printf '\''net.ipv4.conf.*.rp_filter = 1\n'\'' > /etc/sysctl.d/50-seawall-glob.conf; printf '\''net.ipv4.conf.all.rp_filter = 0\n'\'' > /etc/sysctl.d/60-seawall-exact.conf; tail -n +1 /etc/sysctl.d/50-seawall-glob.conf /etc/sysctl.d/60-seawall-exact.conf; systemctl restart systemd-sysctl.service; echo "systemd-sysctl: exit $?"; for k in all default lo; do sysctl net.ipv4.conf.$k.rp_filter; done; rm -f /etc/sysctl.d/50-seawall-glob.conf /etc/sysctl.d/60-seawall-exact.conf'
```

`systemctl-reload-auditd.max-log-file-changed`:

```text example
sh -c 'systemctl reload auditd.service; echo "systemctl reload: exit $?"; sleep 2; grep -c DAEMON_CONFIG /var/log/audit/audit.log'
```

`systemctl-reload.boot-efi`:

```text example
sh -c 'systemctl reload boot-efi.mount; echo "systemctl reload: exit $?"; findmnt -rn -o TARGET,FSTYPE,OPTIONS /boot/efi'
```

`uptime-s.after-reboot`:

```text example
sh -c 'cat /proc/sys/kernel/random/boot_id >/dev/null && uptime -s'
```

`write-audit-rulesets.audit-rulesets-written`:

```text example
sh -c 'cat > /etc/audit/rules.d/zz-seawall-time-change.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -k time-change
-w /etc/localtime -p wa -k time-change
EOF
cat > /etc/audit/rules.d/zz-seawall-identity.rules <<'\''EOF'\''
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/nsswitch.conf -p wa -k identity
-w /etc/pam.conf -p wa -k identity
-w /etc/pam.d -p wa -k identity
EOF
cat > /etc/audit/rules.d/zz-seawall-system-locale.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/networks -p wa -k system-locale
-w /etc/network/ -p wa -k system-locale
-w /etc/netplan/ -p wa -k system-locale
EOF
cat > /etc/audit/rules.d/zz-seawall-mac-policy.rules <<'\''EOF'\''
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
EOF
cat > /etc/audit/rules.d/zz-seawall-logins.rules <<'\''EOF'\''
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
EOF
cat > /etc/audit/rules.d/zz-seawall-session.rules <<'\''EOF'\''
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
EOF
cat > /etc/audit/rules.d/zz-seawall-perm-mod.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=perm_mod
-a always,exit -F arch=b32 -S lchown,fchown,chown,fchownat -F auid>=1000 -F auid!=unset -F key=perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=perm_mod
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=perm_mod
EOF
cat > /etc/audit/rules.d/zz-seawall-access.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
EOF
cat > /etc/audit/rules.d/zz-seawall-mounts.rules <<'\''EOF'\''
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
EOF
cat > /etc/audit/rules.d/zz-seawall-delete.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=1000 -F auid!=unset -F key=delete
-a always,exit -F arch=b32 -S rename,unlink,unlinkat,renameat -F auid>=1000 -F auid!=unset -F key=delete
EOF
cat > /etc/audit/rules.d/zz-seawall-sudoers.rules <<'\''EOF'\''
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
EOF
cat > /etc/audit/rules.d/zz-seawall-sudo-log.rules <<'\''EOF'\''
-w /var/log/sudo.log -p wa -k sudo_log_file
EOF
cat > /etc/audit/rules.d/zz-seawall-modules.rules <<'\''EOF'\''
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k kernel_modules
-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -k kernel_modules
EOF
ls -l /etc/audit/rules.d'
```

`write-mount-dropin.boot-efi-dropin`:

```text example
sh -c 'mkdir -p /etc/systemd/system/boot-efi.mount.d && printf '\''[Mount]\nOptions=umask=0077,nodev,nosuid,noexec\n'\'' > /etc/systemd/system/boot-efi.mount.d/50-seawall.conf && cat /etc/systemd/system/boot-efi.mount.d/50-seawall.conf && systemctl daemon-reload && echo "daemon-reload: exit $?"'
```
