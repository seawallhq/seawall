# Install Seawall on the tool's machine

These steps install Seawall on the tool's machine: the `seawall` command line, the gateway service, the executor service, the daily re-test timer, the lookup service and the daily download of security data. They hold for Debian 13 and Ubuntu 24.04 LTS. Each target server also needs the helper, which [helper/install.md](../helper/install.md) installs. The design is in [docs/designs/seawall.md](designs/seawall.md), "Processes on the tool's machine" and "8. `packaging/`".

Run the steps from the root of a copy of this repository. The steps that write under `/etc`, `/usr/local/bin` and `/var/lib` run with `sudo`. `seawall init` and `seawall probe key` run with `sudo` too, because they set the owners of the keys.

## What you need

*   A Debian 13 or Ubuntu 24.04 machine with systemd. It needs SSH access to each target.
*   For the lookup service, outbound DNS to the internet: UDP and TCP port 53 to any public address. A local resolver is not enough, because the service asks the authoritative servers itself. Without this access every lookup fails, while the unit still shows as active.
*   For the same service, outbound HTTPS to the internet: TCP port 443. The service also needs the certificate store of the system, which the package `ca-certificates` installs. The service uses both to search certificates and to look up who owns an address, for `seawall discover`. Without the store, the service still starts and answers DNS lookups, and prints one line to its journal.
*   For the daily download of security data, outbound HTTPS to `security-tracker.debian.org` and `security-metadata.canonical.com`. It needs the same certificate store. A machine without internet access can [use copied files](#on-a-machine-without-internet-access) instead.
*   The Rust toolchain that `rust-toolchain.toml` pins, to build the programs and the helper. rustup installs it.

The gateway and the command line are small. A test run measured these figures, with an `aarch64` Linux build of `cargo build --release --locked`. An `x86_64` build can differ, and the executor was not part of the run.

*   Peak resident memory of `seawall-gatewayd` (`VmHWM`) after a `scope_check` of four targets and four more checks: 4156 kB.
*   Release binaries: `seawall-gatewayd` 3432856 bytes, `seawall` 1627600 bytes.
*   Record: about 530 bytes for each line.

## 1. Build and install the programs

Build the helper first, as your own user:

```sh
cargo run --locked -p xtask -- helper-build
```

It writes the helper binaries to `target/helper/` and their checksums to `helper/SHA256SUMS`. The gateway and the executor embed these checksums. Without this step, the next build fails and names the command. In the source tree of a release, add `--check-release`. The command then also fails when a binary is not the one of the release.

`seawall web` serves a page for your browser. No other command needs the page, so you can skip this step. The step needs Node.js 22.12.0 or later, with its `npm`. Build the page before the programs, because `seawall` takes it in when it is built:

```sh
cargo run --locked -p xtask -- web-build
```

If you skip it, `seawall web` ends with `page_missing`. [page.md](page.md) describes the page.

Then build the programs, and install them as root:

```sh
cargo build --release --locked
sudo install -o root -g root -m 0755 target/release/seawall target/release/seawall-gatewayd target/release/seawall-executord target/release/seawall-lookupd target/release/seawall-fetch /usr/local/bin/
```

## 2. Create the users and groups

```sh
sudo install -D -o root -g root -m 0644 packaging/sysusers.conf /etc/sysusers.d/seawall.conf
sudo systemd-sysusers
```

This creates five service users with no password and no login shell. `seawall-gw` runs the gateway, and `seawall-exec` runs the executor. `seawall-retest` runs the daily re-test, and `seawall-lookup` runs the lookup service. `seawall-feed` downloads the security data. Each user gets a group of its own name. It also creates the two role groups, `seawall-operators` and `seawall-approvers`, and adds `seawall-retest` to `seawall-operators`, so the gateway gives the re-test the operator role. It adds `seawall-gw` to the group `seawall-lookup`, whose members can connect to the lookup service. It also adds `seawall-gw` to the group `seawall-feed`, whose members can read the security data.

## 3. Install the configuration file

```sh
sudo install -D -o root -g root -m 0644 packaging/config.toml /etc/seawall/config.toml
```

The file must have mode 0644, because the user `seawall-feed` reads it too. It holds four settings with these defaults:

*   The guard delay: 300 seconds.
*   The plan expiry: 86400 seconds, 24 hours.
*   The record folder: `/var/lib/seawall/record`.
*   The record file size: 16777216 bytes, 16 MiB.

The gateway reads the guard delay and the plan expiry at each `fix_plan`. A missing or invalid file makes `fix_plan` refuse with `config_invalid`. The table `[advisories]` at the end of the file names the sources of the security data and its folder. The gateway and `seawall-fetch` both read the table, and without it they use the same defaults. A line that you add below the table belongs to it, so put the settings of the gateway above it. [agents.md](agents.md), "The advisories_import operation", lists its keys. The gateway takes its record folder from the unit and its record file size from a constant. Both match the file.

Install the two approvers files too. They hold no key yet: step 11 adds the keys.

```sh
sudo install -o root -g root -m 0644 packaging/approvers packaging/approvers-revoked /etc/seawall/
```

The gateway reads both at each `fix_approve` and each `scope_check`, and after a fix that failed. It also reads them at a `seawall fix settle`, and at its start when a fix is unfinished. `/etc/seawall/approvers` holds one line `<key id> <user> <key type> <base64 public key>` for each approver key, at most 64. `/etc/seawall/approvers-revoked` holds one `SHA256:<base64>` fingerprint for each revoked key. Lines that start with `#` are comments, and no line is empty. A file that is missing or breaks a rule makes `fix_approve` refuse with `approvers_file_invalid`, and makes `seawall scope check` print `approver_keys_unread approvers_file_invalid` for each target that passes.

## 4. Create the installation and the keys

```sh
sudo seawall init
```

`seawall init` writes the installation identifier to `/etc/seawall/installation`. It also creates two SSH key pairs: the read key for the gateway and the write key for the executor. It prints the identifier and both public key lines. Keep the public lines for the targets. They are also in `/var/lib/seawall/keys/read.pub` and `/var/lib/seawall/keys/write.pub`.

The probe key is a third SSH key pair, for the gateway's connection to the probe of domain assessment. The probe is not built yet and no program uses the key, so this command can wait. It works on a new installation and on one that exists already. It stops with `not_initialised` until `seawall init` has finished. After `seawall init` has ended without an error, run this command:

```sh
sudo seawall probe key
```

It writes the private key to `/var/lib/seawall/keys/gw/probe`, owned by `seawall-gw`, and the public key to `/var/lib/seawall/keys/probe.pub`. Then it prints both paths. It never replaces a key: a second run stops with `already_exists` and changes nothing.

If you gave `seawall init` the option `--etc`, `--keys` or `--gateway-user`, give `seawall probe key` the same option. With a user that does not own the folder `gw`, it stops with `wrong_user` and writes nothing.

A run that fails removes the files that it made. Two cases need a repair by hand:

*   A run was interrupted, for example by a power loss, and printed no `public_key` line. It can leave one or both files, and the next run stops with `already_exists`. Remove both files with this command, then run `sudo seawall probe key` again:

    ```sh
    sudo rm -f /var/lib/seawall/keys/gw/probe /var/lib/seawall/keys/probe.pub
    ```

*   `seawall init` did not finish, for example because of a power loss. `seawall probe key` then stops with `not_initialised`, and the next `seawall init` can stop with `already_initialised`. If `seawall init` finished and you leave out an option that you gave it, both commands can stop with the same reasons.

    Before you remove anything, look for the file `installation`. It is in the folder that you gave `seawall init` with `--etc`, or in `/etc/seawall` without that option. The key folder is the one that you gave with `--keys`, or `/var/lib/seawall/keys` without that option.

    If the file `installation` exists, remove nothing, because the key folder holds the keys of the installation. Run `sudo seawall probe key` again with the same `--etc`, `--keys` and `--gateway-user` as `seawall init`.

    If the file does not exist, remove the key files and the folders `gw` and `exec` with these commands. If you gave `--keys`, put your folder between the quotes in the first line:

    ```sh
    keys="/var/lib/seawall/keys"
    sudo rm -f "$keys/gw/read" "$keys/gw/probe" "$keys/exec/write" "$keys/read.pub" "$keys/write.pub" "$keys/probe.pub"
    sudo rmdir "$keys/gw" "$keys/exec"
    ```

    The commands keep every other file in the key folder. If `rmdir` prints that a folder does not exist, go on. If it prints that a folder is not empty, look at the files in it before you remove them.

    Then run `sudo seawall init` and `sudo seawall probe key` again, with your options.

## 5. Write the scope file

The scope file lists the targets. Write it to `/etc/seawall/scope.toml`, owner root and mode 0644. It holds addresses and host keys, and no secret. Each target has a `name`, a `host`, a `port` (default 22) and the target's `ssh-ed25519` host key line. A target can also have a `profile`, `baseline` (the default) or `strict`: the checks that `seawall check` runs on it. For example:

```toml
[[target]]
name = "web1"
host = "192.0.2.10"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."
```

On the target, `cat /etc/ssh/ssh_host_ed25519_key.pub` prints its host key line. The design gives the rules of the file in "Processes on the tool's machine", under "Scope file".

A target can also have `scan_exclude`, a list of at most 16 paths. The scan of its file systems leaves them out. No check of this version reads the scan yet. For example, add this line to a target:

```toml
scan_exclude = ["/srv/data", "/mnt/backup"]
```

Each path starts with `/` and does not end with it. After the first `/`, it has at most 200 characters: ASCII letters, digits, `.`, `_`, `/` and `-`. It has no `..` and no empty or `.` part, such as in `/srv//data` or `/srv/./data`. One bad path makes the whole file invalid, and the error names the target and the path. The record of each run shows the paths that the scan left out. Seawall reports nothing about the files in them. A clean result names these paths, such as `clean, without /srv/data`.

Use the real path of the folder, and not a link to it. With a link, the scan still reads the files at the real path. A clean result names the link all the same. If the link leads to a home folder in another place, the checks of home files miss that folder. The same is true for a link to the folder above it, such as `/home`. To find the real path, run this command on the target:

```sh
readlink -f /srv/data
```

A scan can take 240 seconds, and the whole read of a target with a scan 420 seconds. The key `check_deadline_seconds` in `/etc/seawall/config.toml` limits the time of a target, 900 seconds by default. With a value below 420, the read can end before the scan does. The checks of the scan then fail with `deadline`. Raise the value, or leave out a large folder with `scan_exclude`.

A program from before `scan_exclude` refuses a scope file that has it. Add it only after you have replaced [all five programs](#9-start-the-lookup-service). Before you install an older version, remove it from the file.

The file can also hold up to five `[[domain]]` tables for domain assessment. The gateway operations `domain_add`, `domain_prove`, `discover` and `domain_daily` read them. `seawall discover <domain>` checks the mail and DNS settings of a domain in these tables and searches for its hosts. It needs a proof record in the DNS zone of the domain. The operation `domain_add` gives that record, and no command of `seawall` sends it yet ([agents.md](agents.md), "The domain_add operation"). When you check no domain, leave the tables out. The gateway checks them, and one bad table makes the whole file invalid. A gateway or an executor from before these tables refuses a file that has one, so replace all programs first. [docs/designs/domain_assessment.md](designs/domain_assessment.md), "Scope file", gives the rules.

## 6. Start the gateway

```sh
sudo install -o root -g root -m 0644 packaging/seawall-gatewayd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now seawall-gatewayd.service
systemctl status seawall-gatewayd.service
```

The unit reads the installation identifier from `/etc/seawall/installation`. Before `seawall init` has run, the start fails, and `systemctl status` names the missing file. The unit passes the scope file, the two approvers files of step 3 and the read key to the gateway.

## 7. Start the executor

The executor applies and reverses the approved fixes. It holds the write key.

```sh
sudo install -o root -g root -m 0644 packaging/seawall-executord.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now seawall-executord.service
systemctl status seawall-executord.service
```

## 8. Start the re-test timer

The timer runs `seawall retest` once a day. It re-runs the checks behind each closed finding. It also runs the checks of each open finding that only a person can fix. Examples are a package below its fixed version and a finding whose fix Seawall does not apply yet. An open finding with a declined plan runs too. It runs the checks with `retest = "always"`, the package check and the check of the Seawall firewall tables, on every target of the scope file. Those checks need no earlier finding.

```sh
sudo install -o root -g root -m 0644 packaging/seawall-retest.service packaging/seawall-retest.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now seawall-retest.timer
systemctl list-timers seawall-retest.timer
```

A failed run of `seawall-retest.service` shows in the system journal. The failure has one or more of these causes:

*   A finding that only a person can fix is open, a finding has returned, or a check gave no result. Run `seawall status` to see which. An open finding that only a person can fix fails the unit at every run until that person fixes it. So does an open finding with a declined plan.
*   A target failed its gate, for example because the gateway cannot reach it. `seawall status` does not count gate lines or refusals. It shows `no_complete_run` for a target that had no full check, until `seawall check` gives it one. Run `journalctl -u seawall-retest.service` to read the output of `seawall retest`, which names the target.
*   The re-test did not complete, for example because of `seawall stop` or a restart of the gateway. The journal names its run, and `seawall status --run <corr>` shows it.

## 9. Start the lookup service

The lookup service asks DNS servers on the internet for domain assessment. It also searches crt.sh for certificates, and asks the address registries who owns an address. A second certificate search service, Cert Spotter, is off until you turn it on ("Turn on Cert Spotter", at the end of this step). The lookup service holds no key. The gateway asks it only for the operations `domain_prove`, `discover` and `domain_daily`. Only `discover` needs more than DNS. `seawall discover` sends `discover`. No command of `seawall` and no timer sends the other two yet.

```sh
sudo install -o root -g root -m 0644 packaging/seawall-lookupd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now seawall-lookupd.service
systemctl status seawall-lookupd.service
```

The unit hides `/etc/seawall` and `/var/lib/seawall` from the service, so both folders must exist. Steps 3 and 4 create them. Without one of them, the start fails with `status=226/NAMESPACE`. The unit also hides `/run`, except the folder of the service's own socket. So the service cannot use the sockets that other daemons have there.

Each start or restart of the gateway also starts the lookup service, even when you have stopped or disabled it. The gateway runs without the lookup service too.

The service reads the certificate store only at its start. Its journal can have a line with `no certificate search and no address registry can be asked`. In that case, install `ca-certificates` and restart the service.

Follow these steps on a machine that already runs Seawall, with or without the lookup service. Replace all five programs. Never mix programs of different versions. An older `seawall` cannot remove the lookup service.

After the update, a certificate search no longer asks Cert Spotter, unless you [turn it on](#turn-on-cert-spotter).

1.  While the installed version still runs, settle each open plan, as "Uninstall" says. A plan that ended `reverse_failed` or `unknown` is open too. [agents.md](agents.md), "Recovery at start", says how to settle it. Then make and approve no plan until the services have restarted in step 6. A restart of the gateway drops each pending plan.

    This version does not read the signed text of a plan from an earlier version. If you leave such a plan open, the gateway can refuse every new fix for its target with `target_busy`. If the plan is in state `unknown`, its `outcome` line usually shows one of these cases:

    *   While the target has a helper that this version does not know, the line has the reason `helper_checksum_mismatch`, and `cancel` is null.
    *   With a helper that this version knows, the line has the reason `block_not_used` and the `cancel` error `plan_malformed`. This lasts until 5 minutes after the plan expires.
    *   After that time, if the target still lists the plan, `pending` has the plan id. The reason and `cancel` are then null. Usually the fix is still applied on the target.

    For any other reason, the table of reasons in [agents.md](agents.md), "Recovery at start", says what to repair.

    If `seawall scope check` prints `helper_checksum_mismatch` for the target, do "Replace an earlier helper" in [helper/install.md](../helper/install.md) before you settle the plan. Finish the plan on the target with the old helper first, as that section says. Only then install the new helper, because it cannot undo a fix that one of the first versions applied. Until the new helper is installed, neither `seawall fix settle <target>` nor a restart of the gateway settles the plan.

    Wait until 5 minutes after the plan expires, which is at most 7 days after somebody made it. Then run `seawall fix settle <target>`. The command is for plans in state `unknown`. For a plan in state `reverse_failed`, its output says what to do. If the fix is still applied on the target, an approver must also run `seawall fix reverse <plan>`.

2.  Build and install the five programs as in step 1 of this guide.
3.  Do step 2 of this guide again. It creates the users `seawall-lookup` and `seawall-feed` when the machine does not have them. The units of the next step name these users.
4.  Install the units of the gateway, the lookup service, the re-test and the download. The unit of the re-test has no time limit, because `seawall retest` ends by itself. With an older unit, systemd can stop `seawall retest` early.

    ```sh
    sudo install -o root -g root -m 0644 packaging/seawall-gatewayd.service packaging/seawall-lookupd.service packaging/seawall-retest.service packaging/seawall-fetch.service packaging/seawall-fetch.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    ```

    At the restart in step 6, the new unit of the gateway also creates two folders: the content folder, and one for the gateway's own copy of the security data. With an older unit, the gateway cannot store a draft check file or that copy.

5.  Enable the lookup service and restart it. The restart also starts it when it is not running:

    ```sh
    sudo systemctl enable seawall-lookupd.service
    sudo systemctl restart seawall-lookupd.service
    ```

6.  Restart the gateway and the executor:

    ```sh
    sudo systemctl restart seawall-gatewayd.service seawall-executord.service
    ```

7.  Run `seawall scope check`. If it prints `helper_checksum_mismatch` for a target, install the new helper there as [helper/install.md](../helper/install.md) says.
8.  Run `systemctl is-enabled seawall-fetch.timer`. If it does not print `enabled`, do [step 10](#10-start-the-daily-download-of-security-data) of this guide. An older `/etc/seawall/config.toml` without the table `[advisories]` works, with the default sources.

The restarts start the new programs. systemd starts the executor before the gateway. At its start, the gateway asks the executor to use up the signed plans of unfinished fixes. Until its restart, a running lookup service keeps the program and the view of `/run` that it started with. The gateway gets the groups `seawall-lookup` and `seawall-feed` at its restart. It needs the first one to connect to the lookup service, and the second one to read the security data.

### Turn on Cert Spotter

A certificate search asks crt.sh only. The vendor of Cert Spotter limits the use without an account, and Seawall has no setting for an account. The [vendor's page](https://sslmate.com/ct_search_api/), read on 2026-12-25, says:

> You can make a limited number of "List Issuances for a Domain" queries per hour without an account, for personal or evaluation purposes.

Decide whether your use fits these words before you turn Cert Spotter on.

Without Cert Spotter, a search depends on crt.sh alone. crt.sh is often not available, and a search then gives no name from the certificate logs. `seawall discover` then still finds the hosts that DNS shows for a list of common names, and the hosts of earlier runs.

1.  Install the programs of this version first. An older `seawall-lookupd` does not know the argument `--certspotter` and stops with a usage error.
2.  Open a drop-in file for the unit:

    ```sh
    sudo systemctl edit seawall-lookupd.service
    ```

3.  Add these lines between the two comments at the top of the file, then save it. `systemctl edit` discards text that you add below the second comment. The empty `ExecStart=` removes the command of the unit. Without it, systemd refuses the unit.

    ```ini
    [Service]
    ExecStart=
    ExecStart=/usr/local/bin/seawall-lookupd --socket /run/seawall-lookup/lookup.sock --certspotter
    ```

4.  Restart the service:

    ```sh
    sudo systemctl restart seawall-lookupd.service
    ```

5.  Check that the output of this command holds the lines of step 3. If it does not, go back to step 2.

    ```sh
    systemctl cat seawall-lookupd.service
    ```

The drop-in is `/etc/systemd/system/seawall-lookupd.service.d/override.conf`. It stays when you install a new version of the unit, and its command replaces the one of the unit. At each update, compare its last `ExecStart=` line with the `ExecStart=` line of the new unit.

To turn Cert Spotter off again, remove the file, then reload systemd and restart the service. If the file holds other settings, remove only its two `ExecStart=` lines in place of the first command:

```sh
sudo rm /etc/systemd/system/seawall-lookupd.service.d/override.conf
sudo systemctl daemon-reload
sudo systemctl restart seawall-lookupd.service
```

## 10. Start the daily download of security data

`seawall-fetch` downloads what Debian and Ubuntu say they fixed, and in which version. A timer runs it once a day as the user `seawall-feed`. It writes the data to `/var/lib/seawall-feed`, and the gateway reads it from there. The service holds no key. It cannot read the keys, the record or the scope file, and it cannot connect to the gateway. No check uses the data yet.

1.  Install the units and enable the timer:

    ```sh
    sudo install -o root -g root -m 0644 packaging/seawall-fetch.service packaging/seawall-fetch.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now seawall-fetch.timer
    systemctl list-timers seawall-fetch.timer
    ```

2.  Enabling the timer starts no download, so start the first one by hand. The command returns when the download has ended:

    ```sh
    sudo systemctl start seawall-fetch.service
    ```

3.  Check that the gateway's user can read the data. The command prints the source and the time of the data of each release:

    ```sh
    sudo -u seawall-gw cat /var/lib/seawall-feed/current/meta.json
    ```

The gateway takes the data into use at its next start or before its next run of checks. To use the data at once, an operator runs `seawall advisories import`.

When a download fails, the data from before stays in use. A failure shows in three places:

*   `systemctl status seawall-fetch.service` shows `failed` until the next good run.
*   `sudo journalctl -u seawall-fetch.service` has a line for each release that failed, with the reason.
*   When the data of a release is older than `max_age_days`, `seawall advisories status` shows the release as `stale` and exits 1. The default is 7 days. A release that never had data is `missing`.

Never run `seawall-fetch` as root. Such a run leaves files that the user `seawall-feed` cannot replace, and the daily run then fails.

The service can write only to `/var/lib/seawall-feed`. If you want another folder, choose one that is not below `/home`, `/root`, `/run/user`, `/tmp`, `/var/tmp`, `/etc/seawall` or `/var/lib/seawall`. The units hide these places from the download or from the gateway, and `ReadWritePaths=` does not open them.

Set the folder as `feed_dir` in `/etc/seawall/config.toml`, and create it with the owner `seawall-feed`, the group `seawall-feed` and mode 0750. Then run `sudo systemctl edit seawall-fetch.service` and add these lines between the two comments at the top of the file:

```ini
[Service]
ReadWritePaths=<folder>
```

### On a machine without internet access

On such a machine, skip the three steps that install the units and start a download, because every download fails there. Each time you want newer data, bring it by hand:

1.  On a machine with internet access, download the two files that `sources` in `/etc/seawall/config.toml` names:

    ```sh
    curl -fLO https://security-tracker.debian.org/tracker/data/json
    curl -fLO https://security-metadata.canonical.com/osv/osv-all.tar.xz
    ```

2.  Copy both files to the tool's machine with their times, for example with `scp -p`. The time of a file becomes the fetch time of its data.
3.  On the tool's machine, run these commands in the folder with the two files. Name only the releases that `sources` has. One Debian file serves each Debian release, and one Ubuntu file serves each Ubuntu release:

    ```sh
    sudo install -d -o seawall-feed -g seawall-feed -m 0750 /var/lib/seawall-feed
    sudo install -d -o root -g seawall-feed -m 0750 /srv/seawall-feeds
    sudo install -p -o root -g seawall-feed -m 0640 json osv-all.tar.xz /srv/seawall-feeds/
    sudo -u seawall-feed sh -c 'umask 027
      exec /usr/local/bin/seawall-fetch \
        --from-file debian-12=/srv/seawall-feeds/json \
        --from-file debian-13=/srv/seawall-feeds/json \
        --from-file ubuntu-20.04=/srv/seawall-feeds/osv-all.tar.xz \
        --from-file ubuntu-22.04=/srv/seawall-feeds/osv-all.tar.xz \
        --from-file ubuntu-24.04=/srv/seawall-feeds/osv-all.tar.xz \
        --from-file ubuntu-26.04=/srv/seawall-feeds/osv-all.tar.xz'
    ```

    The `umask` lets the gateway read the new files. This run does not have the limits of `seawall-fetch.service`. If an attacker takes over the program through a copied file, the program can read the scope file and connect to the gateway, which refuses its requests. The program cannot read a key or the record.

4.  As an operator, run `seawall advisories import`, then `seawall advisories status`.

## 11. Give people their roles

The gateway decides the role of each caller from the caller's groups. A member of `seawall-operators` can view and plan. A member of `seawall-approvers` can also approve. Any other user has no role, and the gateway refuses that user.

```sh
sudo usermod -aG seawall-operators <user>
```

The record folder and the content folder belong to the group `seawall-operators`. So add an approver to `seawall-operators` too when they run the `seawall evidence` commands or `seawall discover --wait`, or approve draft check files. They must read a draft before they approve it. No command approves a draft yet. A new group takes effect at the user's next login.

After that login, the new member runs one command that asks the gateway, such as `seawall scope check`. If it prints `gateway_unreachable`, run it again. After its first answer, the gateway knows the role of the member, whatever the state of the targets is. Until then, a flood of connections from other local users can keep the member out, also from `seawall stop`. "Limits" in [threat-model.md](threat-model.md) says when.

Each approver signs every plan that they approve with a key of their own. Take a hardware key when you can: it signs only when a person touches it, so a program cannot approve a fix on its own. With a FIDO hardware key connected, the approver makes the key and prints its line:

```sh
mkdir -p ~/.config/seawall
ssh-keygen -t ed25519-sk -C <key id> -f ~/.config/seawall/approver_ed25519
seawall key show
```

The approver then signs with `seawall fix approve <plan> --signer ssh-keygen`.

Without a hardware key, the approver makes a key file with a passphrase:

```sh
seawall key create --id <key id>
seawall key show
```

The key id is 1 to 32 of `a-z`, `0-9` and `-`, and does not start with `-`. `seawall key create` writes `~/.config/seawall/approver_ed25519` and its `.pub` file, encrypted with a passphrase that it asks for twice. `seawall key show` prints `<key id> <key type> <base64 public key> <user>`. Add the key to `/etc/seawall/approvers` with the user name in the second field:

```sh
seawall key show | sed -n 's/^approver: //p' | awk '{ print $1, $4, $2, $3 }' | sudo tee -a /etc/seawall/approvers
```

Run `seawall key show` as the approver. The gateway accepts a signature only from a key of this file whose user is the caller. The same key goes on each target, in step 12.

`seawall fix approve` shows the plan on the terminal and asks for a decision. Enter does nothing. Only after `a` does it ask for the passphrase or the touch.

It signs only when a person is at a terminal. It refuses a passphrase from a pipe and a key file without a passphrase. It uses no ssh-agent and no askpass program.

These rules stop an accident, and an agent that runs as a user of its own. They do not stop software that runs as the approver. Such software can open a terminal, catch the passphrase or sign with other tools. The target cannot see how a key file was used. Choose who signs, and where:

*   Run an agent as a user of its own, never as an approver.
*   If an agent works in the approver's account, use a hardware key, because it needs a finger.
*   If the machine can be taken over, sign on a clean machine with `seawall fix export` and `--signatures`. A hardware key does not show what it signs, so a machine that is taken over can give it another plan.

To revoke a key, add its fingerprint to `/etc/seawall/approvers-revoked`. `ssh-keygen -lf <key>.pub` prints it as the second field. The gateway refuses the key at the next `fix_approve` with `key_revoked`. Remove the key from each target too, as [helper/install.md](../helper/install.md) says. `seawall scope check` then prints `key_revoked` for each target that still holds the key.

If a fix that this key signed fails, or the gateway restarts while the fix is unfinished, the gateway does not cancel it on the target. The target can then stay busy, and the gateway refuses new fixes for it with `target_busy`. In that case, wait until 5 minutes after the fix expires, then run `seawall fix settle <target>`. [agents.md](agents.md), "seawall fix settle", describes the command.

## 12. Prepare each target

Follow [helper/install.md](../helper/install.md) on each target. It installs the accounts, the helper, the sockets of the way in and the two public keys from step 4. It also installs the approvers file with the keys of your approvers, the lines that `seawall key show` printed in step 11.

Each target can take hardware keys only. The line `hardware-keys-only` in its approvers file refuses every key of the file type. It cannot prove that a key lives in a device. So the person with root on the target enrolls only a key that they know was made on one. The SSH fix and the account fix are as strong as root on the target. "Take hardware keys only" in [helper/install.md](../helper/install.md) gives the steps.

For a server that Seawall only checks, the setup program installs the read side. It asks you for each part and its rights. Make its file on the tool's machine:

```sh
seawall target setup <name>
```

"The setup program" in [helper/install.md](../helper/install.md) has the other steps. Such a server has no approvers file yet, so `seawall scope check` prints `target_approvers_invalid missing` or `approver_keys_unread` for it and exits 1. `seawall check` still runs.

## 13. Check the targets

```sh
seawall scope check
```

It prints each target with its state. A target is `clean` when its host key matches the scope file. Its helper must also match the helper that ships with the tool.

For each target that passes, it also compares the target's approvers file with the files of step 3. It adds a line for each finding:

*   `key_missing <key id>`: the target lacks the key of an approver in `/etc/seawall/approvers`. When a target takes hardware keys only and has one, it gets no such line for a key file.
*   `key_revoked <fingerprint>`: the target still holds a key in `/etc/seawall/approvers-revoked`.
*   `target_approvers_invalid <reason>`: the target's approvers file is invalid.
*   `approver_keys_unread <reason>`: the gateway did not compare the keys, and the reason says why.

The command exits 1 when it prints any of these lines, also when every target is `clean`.

Then run the checks:

```sh
seawall check
```

It prints the run's `corr` at once, then one line for each target as the gateway finishes it. When the run ends, it prints one line for each check on each target, with its state, such as `clean` or `finding`. A target runs the checks of the profile `baseline`, unless its entry in the scope file sets `profile = "strict"`.

## Layout

| Path | Owner and mode | What it holds |
| --- | --- | --- |
| `/usr/local/bin/seawall` | root, 0755 | The command line |
| `/usr/local/bin/seawall-gatewayd` | root, 0755 | The gateway |
| `/usr/local/bin/seawall-executord` | root, 0755 | The executor |
| `/usr/local/bin/seawall-lookupd` | root, 0755 | The lookup service |
| `/usr/local/bin/seawall-fetch` | root, 0755 | The download of the security data |
| `/etc/sysusers.d/seawall.conf` | root, 0644 | The service users and the role groups |
| `/etc/systemd/system/seawall-gatewayd.service` | root, 0644 | The gateway unit |
| `/etc/systemd/system/seawall-executord.service` | root, 0644 | The executor unit |
| `/etc/systemd/system/seawall-retest.service` | root, 0644 | The re-test unit. It runs `seawall retest` as `seawall-retest` |
| `/etc/systemd/system/seawall-retest.timer` | root, 0644 | The re-test timer, once a day |
| `/etc/systemd/system/seawall-lookupd.service` | root, 0644 | The lookup unit |
| `/etc/systemd/system/seawall-fetch.service` | root, 0644 | The unit of the download. It runs `seawall-fetch` as `seawall-feed` |
| `/etc/systemd/system/seawall-fetch.timer` | root, 0644 | The timer of the download, once a day |
| `/etc/seawall/` | root, 0755 | The configuration and the scope file |
| `/etc/seawall/config.toml` | root, 0644 | The configuration file |
| `/etc/seawall/installation` | root, 0644 | The installation identifier, from `seawall init` |
| `/etc/seawall/scope.toml` | root, 0644 | The scope file |
| `/etc/seawall/approvers` | root, 0644 | The approvers' keys, each with its user |
| `/etc/seawall/approvers-revoked` | root, 0644 | The fingerprints of the revoked approver keys |
| `~/.config/seawall/approver_ed25519`, `.pub` | the approver, 0600 and 0644 | An approver's key pair, from `seawall key create`, in the approver's home folder |
| `/var/lib/seawall/` | root, 0755 | The home folder of the service users, except `seawall-lookup` and `seawall-feed` |
| `/var/lib/seawall/keys/` | root, 0755 | The keys, from `seawall init` and `seawall probe key` |
| `/var/lib/seawall/keys/gw/` | `seawall-gw`, 0700 | The read key `read` and, after `seawall probe key`, the probe key `probe`, each mode 0600 |
| `/var/lib/seawall/keys/exec/` | `seawall-exec`, 0700 | The write key `write`, mode 0600 |
| `/var/lib/seawall/keys/read.pub`, `write.pub` | root, 0644 | The public key lines for the targets |
| `/var/lib/seawall/keys/probe.pub` | root, 0644 | The public key line of the probe key, after `seawall probe key` |
| `/var/lib/seawall/record/` | `seawall-gw`, group `seawall-operators`, 0750 | The record. Its files are 0640. systemd creates the folder when the gateway starts |
| `/var/lib/seawall/content/` | `seawall-gw`, group `seawall-operators`, 0750 | The draft check files, each named by its SHA-256. Its files are 0640. systemd creates the folder when the gateway starts |
| `/var/lib/seawall/advisories/` | `seawall-gw`, group `seawall-operators`, 0750 | The gateway's own copy of the security data. systemd creates the folder when the gateway starts |
| `/var/lib/seawall-feed/` | `seawall-feed`, 0750 | The security data, from `seawall-fetch`. systemd creates the folder at the first download |
| `/run/seawall/` | `seawall-gw`, 0755 | The gateway socket `gateway.sock`, mode 0666. systemd creates the folder when the gateway starts |
| `/run/seawall-executor/` | `seawall-exec`, 0755 | The executor socket `executor.sock` |
| `/run/seawall-lookup/` | `seawall-lookup`, 0750 | The lookup socket `lookup.sock`, mode 0660. systemd creates the folder when the lookup service starts |

## Uninstall

Settle each plan that is not settled first. An approver approves a pending plan with `seawall fix approve <plan>`, declines it with `seawall fix decline <plan>`, or lets it expire. Each applied step that you do not want to keep needs `seawall fix reverse <plan>` by an approver. For a plan whose state is `unknown`, run `seawall fix settle <target>`. The uninstall reverses nothing: a step that stays applied stays on the target.

Keep the record checkable without the tool. Anchor it and export a copy before you uninstall:

```sh
seawall evidence anchor <file>
seawall evidence export <dir>
```

Keep the anchor file and the copy off this machine. The uninstall stops the service of the download, but not a `seawall-fetch` that you started by hand. Let such a run end first. Then run:

```sh
sudo seawall uninstall
```

It stops and disables the download timer, the re-test timer, the gateway, the lookup service and the executor, and stops a download or a re-test that is running. Then it removes these items, when they exist, and prints `removed` and the item for each:

*   The seven unit files in `/etc/systemd/system/`, then it runs `systemctl daemon-reload`.
*   `/etc/seawall/`, with the configuration, the installation identifier, the scope file and the approvers files.
*   `/var/lib/seawall/keys/gw/probe` and `/var/lib/seawall/keys/probe.pub`, the two files of the probe key.
*   `/var/lib/seawall/keys/`, with the read key and the write key.
*   `/var/lib/seawall-feed/` and `/var/lib/seawall/advisories/`, the security data. It is public, and a new install downloads it again.
*   `/etc/sysusers.d/seawall.conf`.
*   The users `seawall-retest`, `seawall-exec`, `seawall-gw`, `seawall-lookup` and `seawall-feed`, their groups and the groups `seawall-operators` and `seawall-approvers`.
*   The five programs in `/usr/local/bin/`, `seawall` last.

It keeps the record folder `/var/lib/seawall/record/`, because the record must stay checkable without the tool. Before it removes the users and groups, it gives the folder to root. So a user or a group that later gets a freed id cannot read it. It prints `kept /var/lib/seawall/record owner root`.

It keeps the content folder `/var/lib/seawall/content/` in the same way, because the record names its files. `seawall evidence export` does not copy this folder, so copy it by hand when you want to keep the draft check files. Remove both folders by hand once you no longer need them:

```sh
sudo rm -rf /var/lib/seawall/record /var/lib/seawall/content
```

It also keeps a `feed_dir` that you put elsewhere, the folder `/srv/seawall-feeds` and a drop-in of `seawall-fetch.service`. Remove them by hand.

If you turned on Cert Spotter, `seawall uninstall` does not remove its drop-in, because you made that file. If you leave it, a later install of Seawall turns Cert Spotter on again. If the file holds other settings, remove only its two `ExecStart=` lines. Otherwise, remove the file by hand:

```sh
sudo rm /etc/systemd/system/seawall-lookupd.service.d/override.conf
```

A second run removes nothing and prints `nothing to remove`. When a step fails, the run stops with `uninstall_failed` and names the step. It still prints the target names, the warnings and the target commands below. Note them. If the run removed the scope file before the failed step, the next run cannot name the targets. Fix the cause and run it again: it goes on from there.

`seawall uninstall` also prints the target names of the scope file. For each plan that the record leaves open, it prints a line such as this one:

```text
warning: plan <plan id> on <target> is not settled. Its step can still be in force, and the commands below remove its undo
```

Settle each of these plans on its target, in the pause after `inspect pending`. The uninstall reads the record again after it stopped the gateway. So a plan that started during the uninstall has its line too.

When the record cannot be read to its end, the output has a `record unreadable` line. The `warning: plan` lines then name only the open plans that the uninstall found before the error. This line follows them:

```text
warning: the record cannot be read to its end, so it can hide an open plan. Look for open plans on each target
```

Then it prints the commands that remove what the tool placed on each target. Run them as root on each target:

```sh
for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall; do systemctl disable --now seawall-$name.socket; done
while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-fix-*@*.service' | grep -q .; do sleep 1; done
/usr/local/sbin/seawall-helper inspect pending
systemctl --no-pager --full list-timers 'seawall-reverse-*' 'seawall-undo-ssh@*' 'seawall-undo-firewall@*'
# Undo each listed plan that must not stay: /usr/local/sbin/seawall-helper reverse <plan id>
# WARNING: a plan with a timer still waits for its confirm. The next command stops its automatic undo, so its step then stays
systemctl stop 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'
while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-reverse-*.service' 'seawall-undo-ssh@*.service' 'seawall-undo-firewall@*.service' | grep -q .; do sleep 1; done
for name in guard-ssh guard-firewall; do systemctl disable --now seawall-$name.socket; done
systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service' 'seawall-guard-ssh@*.service' 'seawall-guard-firewall@*.service'
systemctl disable seawall-firewall.service
userdel seawall-read
userdel seawall-write
userdel seawall-check
userdel seawall-files
userdel seawall-read-ssh
userdel seawall-read-firewall
userdel seawall-fix-firewall
rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall /etc/systemd/system/seawall-check.socket /etc/systemd/system/seawall-check@.service /etc/systemd/system/seawall-files.socket /etc/systemd/system/seawall-files@.service /etc/systemd/system/seawall-check-root.socket /etc/systemd/system/seawall-check-root@.service /etc/systemd/system/seawall-read-ssh.socket /etc/systemd/system/seawall-read-ssh@.service /etc/systemd/system/seawall-read-firewall.socket /etc/systemd/system/seawall-read-firewall@.service /etc/systemd/system/seawall-fix-ssh.socket /etc/systemd/system/seawall-fix-ssh@.service /etc/systemd/system/seawall-fix-account.socket /etc/systemd/system/seawall-fix-account@.service /etc/systemd/system/seawall-fix-firewall.socket /etc/systemd/system/seawall-fix-firewall@.service /etc/systemd/system/seawall-guard-ssh.socket /etc/systemd/system/seawall-guard-ssh@.service /etc/systemd/system/seawall-undo-ssh@.service /etc/systemd/system/seawall-guard-firewall.socket /etc/systemd/system/seawall-guard-firewall@.service /etc/systemd/system/seawall-undo-firewall@.service /etc/systemd/system/seawall-firewall.service /etc/systemd/system/nftables.service.d/00-seawall.conf /etc/systemd/system/nftables.service.d/seawall.conf /etc/systemd/system/nftables.service.d/seawall-path.conf /etc/seawall-target/.lock
systemctl daemon-reload
rm -rf /run/seawall-target /etc/seawall-target/login /var/lib/seawall-read /var/lib/seawall-write
rm -rf /etc/seawall-target/nftables /etc/seawall-target/root
rm -rf /var/lib/seawall-target
rm -rf /var/lib/seawall-pending
```

Run them in this order, because a fix that runs when you start must not lose its undo:

*   The first command closes the sockets of the way in one by one, so no new call starts. A target of an earlier version lacks some of them. `systemctl` prints an error for each missing one, and the others still close. The loop after it waits for the fixes that run. systemd ends each of them after 5 minutes at most.
*   `inspect pending` lists each plan that is still on the target, and `list-timers` lists the guard timers. A plan with a timer has no confirmation yet. A plan without a timer can be unconfirmed too. A restart of the target ends the timers, and a plan of `account_lock` can have none. Stop there. Run `/usr/local/sbin/seawall-helper reverse <plan id>` for each plan that must not stay. The step of a plan with a timer has no automatic undo once you go on.
*   The next command stops the guard timers, so none fires later and runs a helper that is gone. The loop after it waits for a reverse that has started. Only then the sockets `seawall-guard-ssh.socket` and `seawall-guard-firewall.socket` close. The undo of an SSH fix or a firewall fix needs its guard until then.
*   `systemctl disable seawall-firewall.service` turns off the unit that loads the firewall tables when the target boots.
*   The `userdel` commands remove the accounts. They have no `-r`, because `userdel` does not remove a home folder that root owns. An `rm -rf` command below removes the login folders of `seawall-read` and `seawall-write` with their key files.
*   The `rm -f` command also removes `seawall-path.conf`, which you wrote yourself if `nftables.service` loads another file than `/etc/nftables.conf`. After `daemon-reload`, that service runs its own commands again.
*   `/etc/sudoers.d/seawall`, `/var/lib/seawall-read` and `/var/lib/seawall-write` are from an earlier version. On most targets they do not exist.
*   The last three commands remove the table files of the firewall steps, the saved states and the names of the waiting plans. The first of them also removes the empty root folder of the firewall service.

On a target that lacks one of the units, the command for it prints an error. The other commands still work there. If you stop halfway, the timers still work until the command that stops them.

Only your own `reverse` calls undo a step. A step that is still applied stays, with one exception. A `firewall_restrict_port` step stays only until the next reboot of the target, because its unit and its table file are gone. To keep the port closed after that reboot, add a firewall rule of your own.

`--root <dir>` puts a folder before every path. It is for tests only, because `systemctl` and `chown` still act on the live machine.
