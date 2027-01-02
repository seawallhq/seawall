# Install the helper on a target

The operator installs the Seawall helper on each target server with their own administrator access. The tool never installs or updates the helper. This guide puts these parts on the target:

*   Two accounts for the SSH keys, with login folders that root owns.
*   Five accounts for services, with no login.
*   The helper binary.
*   The firewall boot unit and the two drop-ins of `nftables.service`.
*   The way in: sockets, each with a service.
*   The tool's two public keys.
*   The approvers file.

The design is in [docs/designs/seawall.md](../docs/designs/seawall.md), "What the tool places on a target" and "The helper".

The steps hold for Debian 13, Debian 12, Ubuntu 24.04 LTS and Ubuntu 22.04 LTS, on `x86_64` and `aarch64`. Run them as root, from a copy of this repository's `helper/` folder. "Older releases" gives the limits on Debian 11 and Ubuntu 20.04 LTS.

## What you need

*   The tool's two public keys: the read key `/var/lib/seawall/keys/read.pub` for `seawall-read` and the write key `/var/lib/seawall/keys/write.pub` for `seawall-write`. `seawall init` writes both files on the tool's machine and prints both lines.
*   The helper binary of the target's architecture, `seawall-helper-x86_64` or `seawall-helper-aarch64`, from the Seawall version of the tool. `uname -m` on the target names the architecture. Build the binaries with `cargo run --locked -p xtask -- helper-build` in the tool's source tree, which writes them to `target/helper/`, or take them from a release. "Rebuild and compare" below checks a release's binaries. Copy the binary into the `helper/` folder on the target.
*   The file `SHA256SUMS` with the checksums of these binaries, in the same folder. `helper-build` writes it to `helper/SHA256SUMS`. A release has it next to its binaries. It is not in the repository.
*   These packages: `openssh-server`, `iproute2`, `nftables`, `passwd`, `dpkg`, `sudo` (for `cvtsudoers`, which the sudo facts run), `systemd`, `dbus` (for the facts about units and for `time_sync`), `util-linux` (for `flock` and `findmnt`), `coreutils` and `libc-bin`. Step 1 installs the ones that a minimal install leaves out.

A Debian 13 install with a root password has no `sudo` until you install it. Run step 1 as root, with `su -`.

## The setup program

`seawall-setup` installs the read side of Seawall. It explains each part and its rights, asks you for each one, and installs only the parts that you accept. It can also print the commands of a part, so that you run them yourself. Both ways leave the same server. The fixes are not in it yet. Steps 2 to 6 below install them. Those steps also install parts 2 and 4, even if you declined them in the program.

No release holds the program yet. Build it in the source tree of the tool's version, for the architecture that `uname -m` prints on the server:

```sh
RUSTFLAGS="-C linker=rust-lld" cargo build --release --locked -p setup --target <x86_64|aarch64>-unknown-linux-musl
```

The program is then `target/<x86_64|aarch64>-unknown-linux-musl/release/seawall-setup`.

1.  On the tool's machine, make the setup file. It holds the name of the server and the public read key, and no secret:

    ```sh
    seawall target setup <name>
    ```

    The name must be in the scope file. The command writes `<name>.setup` into the current folder and prints the fingerprint of the key. Any account can run it.
2.  Copy the `helper/` folder of the version to the server. Put the helper binary, `SHA256SUMS`, `seawall-setup` and the setup file in it.
3.  On the server, do step 1 below, which installs the packages. The program installs none.
4.  In that folder on the server, start the program as root:

    ```sh
    ./seawall-setup <name>.setup
    ```

    Compare the fingerprint on the screen with the one from the tool's machine. If they differ, press Ctrl-C.
5.  Answer each question with `yes`, `no` or `commands`. Enter means no. At the end, the program lists every file, account and service. Nothing changes until you type `install`.

| Part | What it adds | Its rights |
| --- | --- | --- |
| 1. Checks | The login account of the read key, the helper and the check service | None beyond those of a plain account |
| 2. Read protected files | The file reader and the SSH reader | Read every file on the server |
| 3. Read the firewall | The firewall reader | Read and change the firewall and the network settings, and read WireGuard keys |
| 4. Read as root | The service for the facts that only root can read | Every right of root |

Parts 2 to 4 need part 1. Without one of them, each check that needs its facts fails and never shows as clean.

You can accept part 1 and run the commands of part 2, 3 or 4 yourself. Save the text of the commands, and run them after the program has ended. They do not work before part 1 is installed.

After the install, the program reads one fact through each service. If a step fails, repair the cause and start the program again. The new run does only the steps that are missing, and starts a socket again when it does not run or its file is gone. When the program finds a file or an account that it does not know, it names it and changes nothing. For the helper of another version, do "Replace the helper of the setup program" below.

The program also stops when one of its accounts is in a group besides its own. On a server with `AllowGroups` in the SSH settings, do not add `seawall-read` to an allowed group. Add the group `seawall-read` to `AllowGroups` instead, and reload the SSH server.

A person must answer the questions, so the program needs a terminal. This does not stop software that already has root on the server, because such software can open a terminal of its own.

To take a part back, answer `commands` before you install it and save the text. Its last block is `UNDO`. The program does not show this text for a part that is installed. Undo part 1 last. The UNDO of part 1 keeps the helper while a fix or the firewall boot unit still needs it. The program cannot remove a part yet.

To see which parts a server has, run as root:

```sh
/usr/local/sbin/seawall-helper inspect parts
```

The test range runs the program on Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04, on `x86_64` only.

### Replace the helper of the setup program

Use this section for a server that has only parts of the setup program. It replaces the helper and the units of these parts, and adds no other part. If the server has the account `seawall-write`, it also has the fixes. Then do "Replace an earlier helper" below instead.

1.  Copy the `helper/` folder of the new version to the server, with the helper binary, `SHA256SUMS`, `seawall-setup` and the setup file in it, as for the first install.
2.  In that folder on the server, replace the helper as root. The install runs only when the check passes:

    ```sh
    arch=$(uname -m)
    grep "  seawall-helper-$arch\$" SHA256SUMS | sha256sum -c - &&
      install -o root -g root -m 0755 "seawall-helper-$arch" /usr/local/sbin/seawall-helper
    ```

    If it does not print `seawall-helper-<arch>: OK`, stop there. The binary is then not the one of this version.
3.  Replace the units of the parts that the server has, and start their sockets again:

    ```sh
    for name in check files read-ssh read-firewall check-root; do
      if [ -e /etc/systemd/system/seawall-$name.socket ]; then
        rm -f /etc/systemd/system/sockets.target.wants/seawall-$name.socket
        install -o root -g root -m 0644 seawall-$name.socket seawall-$name@.service /etc/systemd/system/ &&
          systemctl daemon-reload &&
          systemctl restart seawall-$name.socket &&
          systemctl enable seawall-$name.socket
      fi
    done
    ```

    The loop first removes the start link of each socket, and `systemctl enable` makes it again at the end. If a command fails, the link is missing. Repair the cause and do this step again. Until then, the setup program asks about the part again, or names a unit file of the earlier version.

4.  Start the setup program again with `./seawall-setup <name>.setup`. For each part that is whole, it prints `Installed already` and the commands that test it. Run them. If a part needs something new, the program asks about that part again. Answer `no` to each part that you do not want.

A check that runs between steps 2 and 3 can fail. If a step fails, repair the cause and do the step again.

## 1. Install the packages

Update the package lists first. On a fresh install, the lists can be empty or out of date. Then `apt-get install` fails.

```sh
apt-get update
apt-get install openssh-server iproute2 nftables sudo dbus
```

The other packages are part of every install of Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04.

## 2. Create the accounts

`seawall-read` and `seawall-write` are the accounts of the two SSH keys. Each one is a system account with `/bin/sh` as its login shell. The login shell runs the forced command of step 5. Root owns the login folder of the account, so the account can read its key file and cannot change it.

```sh
install -d -o root -g root -m 0755 /etc/seawall-target /etc/seawall-target/login
for account in seawall-read seawall-write; do
  useradd --system --user-group --no-create-home --home-dir "/etc/seawall-target/login/$account" --shell /bin/sh --password '*' "$account"
  install -d -o root -g "$account" -m 0750 "/etc/seawall-target/login/$account" "/etc/seawall-target/login/$account/.ssh"
done
```

The accounts get no password. `--password '*'` puts `*` in the password field, and no password matches `*`. A key still logs in to such an account, also on a server with `UsePAM no` in its SSH configuration. Without the option, `useradd` writes `!`, and a server with `UsePAM no` then refuses the key login too.

If the accounts come from an earlier version of these steps, leave them as they are. "Replace an earlier helper" below moves their login folders. Such an account can also have `!`. It works as before on a server with `UsePAM yes`, which Debian and Ubuntu set in `/etc/ssh/sshd_config`. Only on a server with `UsePAM no`, change it once for each account:

```sh
usermod -p '*' seawall-read
usermod -p '*' seawall-write
```

Four more accounts are only for services on the target:

```sh
for account in seawall-check seawall-files seawall-read-ssh seawall-fix-firewall; do
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
done
```

The service that reads the facts runs as `seawall-check`, the file reader as `seawall-files` and the SSH reader as `seawall-read-ssh`. The firewall fix and its undo run as `seawall-fix-firewall`. The SSH fix and the account fix run as root, so they need no account here. "The way in" below describes the services.

Step 4 makes one more account, for the firewall reader. The accounts have no password, no login shell and no key, so nobody can log in to them.

Never add one of them to a group, and never run anything else as one of them. The services check their own rights and groups at each start, but they cannot see another process.

## 3. Install the helper

If the target has the helper of an earlier version, do "Replace an earlier helper" below first.

Check the binary against its line of `SHA256SUMS`. The install runs only when the check passes:

```sh
arch=$(uname -m)
grep "  seawall-helper-$arch\$" SHA256SUMS | sha256sum -c - &&
  install -o root -g root -m 0755 "seawall-helper-$arch" /usr/local/sbin/seawall-helper
```

`sha256sum -c` prints `seawall-helper-<arch>: OK`. If it prints `FAILED`, or if `grep` finds no line, the install does not run. Stop there. Then the binary is not the one of this version, or the architecture has no helper.

### Replace an earlier helper

If the server has only parts of the setup program and no account `seawall-write`, do "Replace the helper of the setup program" above instead. The steps of this section also install parts that you declined.

Otherwise, do the whole of this section. It replaces the helper, the state of an earlier version and the way in of an earlier version. That way in used `sudo`, and the accounts owned their own key files.

If you replace only the helper, it refuses each call of the old way in with exit 64. The reason is `this way in is from an earlier version: do "Replace an earlier helper" in helper/install.md`. The old helper no longer matches the tool, so Seawall does not act on that target either.

This version keeps the state of each kind of fix in a folder of its own: `ssh`, `account` and `firewall`. The first versions kept all of it in one folder. The new helper does not read the saved states or the nonces of such a version, and it does not move them.

Before you replace a helper, finish every plan for its target with the old gateway and the old helper. Do this also when the target has the three folders already. In [docs/install.md](../docs/install.md), step 1 of the upgrade in "9. Start the lookup service" says how.

The new helper refuses the signed text of an earlier version with `plan_malformed`. If you leave a plan open, its target can stay busy until 5 minutes after the plan expires.

Finish this section first, because the gateway reaches the target only through the new way in. After the plan has expired and the 5 minutes are over, run `seawall fix settle <target>` on the tool's machine. The command is for plans in state `unknown`. For a plan in state `reverse_failed`, its output says what to do.

To look for old state on the target, run as root:

```sh
ls -A /var/lib/seawall-target
```

If the folder does not exist, or if it holds only `.lock`, `ssh`, `account` and `firewall`, there is no old state. When every plan is finished, start at step 6. In every other case, finish each plan with the old helper first. Run these steps as root:

1.  On the tool's machine, approve no fix for this target until the new helper is installed.
2.  List the plans:

    ```sh
    /usr/local/sbin/seawall-helper inspect pending
    ```

3.  Reverse each plan with `/usr/local/sbin/seawall-helper reverse <plan id>`. If you still want the fix, make a new plan after the install.

    To keep an SSH or account change for good, run `/usr/local/sbin/seawall-helper confirm <plan id>` instead. After step 5, no helper can undo that change. Always reverse a firewall plan, because the rules of some earlier versions do not last over a reboot.
4.  Make sure that no timer is left. This command must list no timer:

    ```sh
    systemctl list-timers --all 'seawall-reverse-*' 'seawall-undo-ssh@*' 'seawall-undo-firewall@*'
    ```

5.  If you do not trust the executor or the write key, wait before this step until the `not-after` time of every used plan. That is at most 7 days and 5 minutes after the last approval. If you trust both, do not wait. The end of this section gives the reason.

    Remove the old permission rule, then the old state. Without the rule, no new call through `sudo` reaches the old helper:

    ```sh
    rm -f /etc/sudoers.d/seawall && rm -rf /var/lib/seawall-target
    ```

6.  Install the binary as above, then do "Install the firewall boot unit" again.
7.  If one of the accounts `seawall-check`, `seawall-files`, `seawall-read-ssh` and `seawall-fix-firewall` does not exist yet, run the last command block of step 2. It does not change an account that exists. Then do step 4 of this guide.

    Step 4 makes the folders of the SSH fix and of the firewall fix, and gives the second ones to `seawall-fix-firewall`. It also installs the sockets and the services. If `dbus` is not installed, install it with `apt-get install dbus`.

    Between step 6 and the end of this step, each check, each SSH fix and each firewall fix fails. The reason is `sandbox_missing` when the new helper still has the old unit. An undo stops for the same reason, and then the fix stays. When only the sockets of the two new readers are missing, the reason is `cannot reach` with the name of the socket.

    A start or a reload of `nftables.service` in this time can leave the confirmed tables out, with the reason `has another owner`. After step 4, `systemctl restart seawall-firewall.service` loads them.
8.  Give the two accounts login folders that root owns:

    ```sh
    install -d -o root -g root -m 0755 /etc/seawall-target /etc/seawall-target/login
    for account in seawall-read seawall-write; do
      install -d -o root -g "$account" -m 0750 "/etc/seawall-target/login/$account" "/etc/seawall-target/login/$account/.ssh"
      usermod -d "/etc/seawall-target/login/$account" "$account"
    done
    ```

    `usermod` refuses an account that has a running process, and names the process. Wait until the process ends, then run the commands again.
9.  Do step 5, which writes the new key files.
10. Remove the old permission rule and the old home folders:

    ```sh
    rm -f /etc/sudoers.d/seawall
    rm -rf /var/lib/seawall-read /var/lib/seawall-write
    ```

11. Do step 7, "Check the install".

You can run each of steps 6 to 11 again after a failure. Until `usermod -d` has run, `sshd` still reads the old key file, which the account can change. A key that somebody added there gets a shell of the account, without root.

If you install the new helper first, each old plan stays as it is on the target. The old version decides what happens then:

*   A version that kept all state in one folder: the new helper does not find the saved state. An old timer reverses nothing. `confirm` and `reverse` exit 1 with `no applied step for <plan id>`. To repair this, do "Go back to an earlier helper" below, then start again at step 2.
*   A version with the three folders: the new helper reads the saved state there. The timer and `reverse` still work, and so does `confirm` of an account plan.

    A later `confirm` can fail for the other two kinds. For an SSH plan, `confirm` does not know the timer that the old helper started. It exits 0 and does not stop the timer, which later undoes the confirmed fix. For a firewall plan, `confirm` exits 1, because the old helper did not save the signed block of the plan. The timer then undoes the fix, if an earlier `confirm` did not stop it. So reverse such a plan and make a new one.

    A firewall plan that nobody confirmed can also lack the folder `/etc/seawall-target/nftables/`. An earlier `apply` with a guard delay did not make it.

    A `reverse` of that plan, by the timer or by hand, deletes the table, keeps the saved state and exits 2. To finish the plan, make the empty folder and run `reverse` again. The commands are in "The saved states, the lock and the timers".

The wait before step 5 is for copies of used signed plans. The old state holds the used nonces, which refuse a copy, and step 5 removes them. After step 5, a copy can run once more until its `not-after` time. Only somebody who holds the executor or the write key can send it.

The first line of a signed plan names its form. The new helper refuses the form `seawall-plan 1` with `plan_malformed`, and takes the form `seawall-plan 2`. The old helper can still run a copy of its own form, in a call that started before step 5 and is still open. So the wait is for both forms.

### Go back to an earlier helper

An earlier helper cannot read the state of this one. Finish each plan of this helper while it is still installed. Run these steps as root:

1.  On the tool's machine, approve no fix for this target until the earlier helper is installed.
2.  List the plans with `/usr/local/sbin/seawall-helper inspect pending`.
3.  Reverse each plan with `/usr/local/sbin/seawall-helper reverse <plan id>`. If you still want the fix, make a new plan after the install.

    A plan that only the earlier helper applied gives `no applied step for <plan id>` and nothing else. Leave it for the earlier helper. For every other failure, repair the cause and run the `reverse` again.
4.  Remove the folders of this helper, all in one command:

    ```sh
    rm -rf /var/lib/seawall-target/ssh /var/lib/seawall-target/account /var/lib/seawall-target/firewall /var/lib/seawall-pending
    ```

5.  Close the way in and remove it. An earlier helper does not know it and refuses each of its calls:

    ```sh
    for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall guard-ssh guard-firewall; do systemctl disable --now seawall-$name.socket; done
    systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service'
    rm -f /etc/systemd/system/seawall-check.socket /etc/systemd/system/seawall-check@.service
    rm -f /etc/systemd/system/seawall-files.socket /etc/systemd/system/seawall-files@.service
    rm -f /etc/systemd/system/seawall-check-root.socket /etc/systemd/system/seawall-check-root@.service
    rm -f /etc/systemd/system/seawall-read-ssh.socket /etc/systemd/system/seawall-read-ssh@.service
    rm -f /etc/systemd/system/seawall-read-firewall.socket /etc/systemd/system/seawall-read-firewall@.service
    rm -f /etc/systemd/system/seawall-fix-*.socket /etc/systemd/system/seawall-fix-*@.service
    rm -f /etc/systemd/system/seawall-guard-*.socket /etc/systemd/system/seawall-guard-*@.service
    rm -f /etc/systemd/system/seawall-undo-*@.service
    systemctl daemon-reload
    rm -rf /etc/seawall-target/root
    userdel seawall-check
    userdel seawall-files
    userdel seawall-read-ssh
    chown -hR root:root /etc/seawall-target/nftables /etc/seawall-target/.lock /var/lib/seawall-target/.lock
    userdel seawall-read-firewall
    userdel seawall-fix-firewall
    ```

6.  Give the accounts home folders again, as the earlier version needs them:

    ```sh
    for account in seawall-read seawall-write; do
      install -d -o "$account" -g "$account" -m 0700 "/var/lib/$account"
      usermod -d "/var/lib/$account" "$account"
    done
    rm -rf /etc/seawall-target/login
    ```

7.  Do the whole install guide of the earlier version, without the step that creates the accounts. It installs the binary with the `SHA256SUMS` of its version, the permission rule and the key files.

After step 7, the accounts own their key files again. Somebody who gets into one of the accounts can then add a key of their own and come back later. Do "Replace an earlier helper" as soon as you can.

Step 4 also removes the nonces of this helper. A copy of a signed plan that this helper used can run once more until its `not-after` time. If you do not trust the executor or the write key, wait until that time before step 4.

### Install the firewall boot unit

The unit `seawall-firewall.service` loads the tables of the confirmed firewall steps again when the target boots, before the network starts. `nftables.service` flushes every table at each start, reload and stop. Two drop-ins of that service keep the tables of Seawall:

*   `nftables-seawall-ruleset.conf` replaces the commands of the service. Your own rules and the tables of Seawall then load as one transaction. So a restricted port is not open between the two.
*   `nftables-seawall.conf` loads the tables again after each of these actions.

The first drop-in loads `/etc/nftables.conf`, as the stock service does. So look at the commands of your service first, before each install and each upgrade:

```sh
systemctl cat nftables.service
```

The output names each file in a line that starts with `# /`. Leave out the parts of `00-seawall.conf` and `seawall.conf`, which are the drop-ins of Seawall. In the other parts, list every command of `ExecStart=`, `ExecReload=` and `ExecStop=`.

systemd runs all of them, and a drop-in can add one. An empty line, such as `ExecStart=`, removes the commands of that name above it. So count only the commands after the last empty line of the same name.

The first two rows are only for a service with exactly one command of each name:

| The commands | What to do |
| --- | --- |
| `/usr/sbin/nft -f /etc/nftables.conf` for the start and the reload, and `/usr/sbin/nft flush ruleset` for the stop | These are the stock commands. If `seawall-path.conf` is there, remove it |
| `nft -f` with one other file for the start and the reload, and the stock command for the stop. The file fits the rules below | Write the path of that file into `seawall-path.conf`, as below |
| Any other command, a file that does not fit the rules below, or more than one command for the start, the reload or the stop | Do not install `nftables-seawall-ruleset.conf`. If `/etc/systemd/system/nftables.service.d/00-seawall.conf` is there, remove it. A restricted port is then open for a moment at each start, reload and stop |

For another file, such as `/etc/mine.nft`, write `/etc/systemd/system/nftables.service.d/seawall-path.conf` with these lines. No install or upgrade step replaces it:

```ini
[Service]
Environment=SEAWALL_RULESET=/etc/mine.nft
```

The path is absolute and has at most 255 characters. It holds only the letters `A-Z` and `a-z`, digits and the characters `.`, `_`, `/`, `+`, `@`, `:` and `-`.

For any other path, such as one with a space or a `%`, use the last row of the table. systemd splits the value of `Environment=` at a space and replaces codes that start with `%`. With one of these in the path, the service gets the wrong path, fails and does not load your rules.

If your file is not directly in `/etc`, it must have no `include` line. If it has one, use the last row of the table.

The `nft` of Debian 13 also looks for an `include` with a relative path in the folder of your file. With this drop-in, it does not look there, and rules can be missing with no error.

So the helper refuses such a file. The stock command then loads it, and a restricted port is open for a moment.

Then install the files and enable the unit:

```sh
install -o root -g root -m 0644 seawall-firewall.service /etc/systemd/system/seawall-firewall.service
install -d -o root -g root -m 0755 /etc/systemd/system/nftables.service.d
install -o root -g root -m 0644 nftables-seawall.conf /etc/systemd/system/nftables.service.d/seawall.conf
install -o root -g root -m 0644 nftables-seawall-ruleset.conf /etc/systemd/system/nftables.service.d/00-seawall.conf
systemctl daemon-reload
systemctl enable seawall-firewall.service
systemctl is-enabled seawall-firewall.service
systemctl show -p DropInPaths --value nftables.service
systemctl show -p ExecStart -p ExecReload -p ExecStop nftables.service | grep -c load-ruleset
```

The last three commands show whether the install worked. Run them before you restart `nftables.service`:

*   `is-enabled` prints `enabled`. Without the unit, the rule does not last over a reboot.
*   The first `show` prints a list that holds `/etc/systemd/system/nftables.service.d/seawall.conf`. Without this drop-in, a start of `nftables.service` can remove the rule.
*   The last command prints `3`: the start, the reload and the stop each run `load-ruleset`. If it prints another number, install `nftables-seawall-ruleset.conf` again and run `systemctl daemon-reload`. When you left this drop-in out, the number is `0`. The number is also lower when a drop-in of your own replaces one of these commands. Your drop-in then comes after `00-seawall.conf` and wins. The number `3` does not show whether the service runs more commands, or whether it loads the right file. Only the comparison with the table shows that.

When you change the commands of `nftables.service` later, also with `systemctl edit --full`, compare them with the table again. Do the same when you add an `include` line to a file that is not directly in `/etc`. Change `seawall-path.conf` or remove `00-seawall.conf`, as the table says. Then run `systemctl daemon-reload`.

Seawall does not see such a change. Without this step, the service can still load the old file, or not run a command that you added.

`apply firewall_restrict_port` needs the unit and `seawall.conf`, but not `00-seawall.conf`. Without one of them, it refuses each plan on this target with exit 1. `confirm` of such a plan exits 2. The helper asks systemd for the drop-in and does not look for the file, so this check has two limits:

*   On Debian 13, systemd lists no drop-in for a masked `nftables.service`. The helper then refuses the plan. Run `systemctl unmask nftables.service` first.
*   After somebody deletes the drop-in file, systemd still lists it until the next `systemctl daemon-reload` or reboot. The helper does not see the loss before that.

The unit starts before any mount that needs the network. So `apply firewall_restrict_port` also refuses a target on which `/usr/local`, `/usr/local/sbin`, `/etc/seawall-target` or its folder `nftables` is a mount of its own. On such a target, the helper or the table files are not there when the unit starts. This holds for a local disk too. The reason names the mount. To see the mounts, run:

```sh
findmnt -T /usr/local/sbin/seawall-helper
findmnt -T /etc/seawall-target
```

The column `TARGET` must show `/`, `/usr` or `/etc`. If it shows another folder, move that folder to the root file system. If you cannot move it, restrict the port by hand, with your own firewall rules. Every other step type works on such a target.

On a target that has the boot unit of an earlier version, do the same steps again. Look at the commands of `nftables.service` first, because you or a package can have changed them since. The install commands replace the unit file and both drop-ins, and leave `seawall-path.conf` as it is. A target without `00-seawall.conf` works as before: a restricted port is open for a moment at each start, reload and stop. With the earlier drop-in `seawall.conf`, only the journal shows a table that did not load after an action of `nftables.service`. No unit is `failed` then. The earlier unit file can upset the start order of a target with a mount on the network. Install the new helper too: an earlier one loads a table that nobody confirmed.

"The firewall boot unit" below describes what the unit does.

## 4. Install the way in

```sh
# The folders and lock files of the firewall fix, which its service cannot make. A second run changes
# nothing. The names of the plans come before the saved states. A folder of saved states with no folder of
# the names is a fault, so no command makes the names there. No command replaces a lock file. The
# commands with -hR give the account the files of an earlier version, or of an account with another user id.
install -d -o root -g root -m 0755 /etc/seawall-target/root
install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0755 /etc/seawall-target/nftables
if [ -d /var/lib/seawall-pending/firewall ] || [ ! -d /var/lib/seawall-target/firewall ]; then
  install -d -o root -g root -m 0755 /var/lib/seawall-pending
  install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0755 /var/lib/seawall-pending/firewall
  chown -hR seawall-fix-firewall:seawall-fix-firewall /var/lib/seawall-pending/firewall
fi
install -d -o root -g root -m 0700 /var/lib/seawall-target
install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0700 /var/lib/seawall-target/firewall
for lock in /etc/seawall-target/.lock /var/lib/seawall-target/.lock; do
  (umask 077 && : >>"$lock")
  chown root:seawall-fix-firewall "$lock"
  chmod 0640 "$lock"
done
chown -hR seawall-fix-firewall:seawall-fix-firewall /etc/seawall-target/nftables /var/lib/seawall-target/firewall
# The folders of the SSH fix, which its service cannot make either. The names follow the rule above.
if [ -d /var/lib/seawall-pending/ssh ] || [ ! -d /var/lib/seawall-target/ssh ]; then
  install -d -o root -g root -m 0755 /var/lib/seawall-pending /var/lib/seawall-pending/ssh
fi
install -d -o root -g root -m 0700 /var/lib/seawall-target/ssh
for unit in seawall-check seawall-files seawall-check-root seawall-read-ssh seawall-fix-ssh seawall-fix-account seawall-fix-firewall seawall-guard-ssh seawall-guard-firewall; do
  install -o root -g root -m 0644 "$unit.socket" "$unit@.service" /etc/systemd/system/
done
install -o root -g root -m 0644 seawall-undo-ssh@.service seawall-undo-firewall@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket
```

The mode and the group of each socket file decide which account can connect. "The way in" below says what each socket takes. The accounts need no rule of `sudo`.

The first commands make the folders and lock files of the firewall fix, because its service cannot make them. Three folders belong to `seawall-fix-firewall`, and every folder above them belongs to root. If you make this account again, it can get another user id. Then run these commands again, because they also set the owners. `/etc/seawall-target/root` stays empty. systemd uses it as the root folder of that service and of the service of its undo. Without this folder, systemd starts neither of them. Then no firewall fix runs, and a fix that waits for its `confirm` is not undone by its timer.

The next commands make the two folders of the SSH fix. Without them, `apply` of an SSH fix exits 1 and changes nothing, and no undo of an SSH fix works.

The firewall reader has a command block of its own, because of its right. The kernel shows the firewall rules only to a process with the capability `CAP_NET_ADMIN`. With this right, a process can also change the network of the server:

*   It can change or delete every firewall rule.
*   It can change the network addresses, the interfaces and the routes, and so cut the server off.
*   It can read and change the settings of WireGuard, also the private keys.

The unit cannot take these away, because `nft` needs the same kind of socket. The service runs only `nft list ruleset`, as text or as JSON, and does not parse the output. Its unit removes every other right. If you accept this, run:

```sh
useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin seawall-read-firewall
install -o root -g root -m 0644 seawall-read-firewall.socket seawall-read-firewall@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now seawall-read-firewall.socket
```

If the account exists already, `useradd` says so and changes nothing. Go on with the next command.

If you leave this block out, `firewall_input`, `listening`, `listening_ports` and `seawall_tables` exit 1 when they need the rules. They never say that the server has no rules. Each check that reads one of them is then `check_failed`, and Seawall makes no plan for the fix of `management-port-public`.

## 5. Install the public keys

Put the read key in the `authorized_keys` file of `seawall-read`, and the write key in that of `seawall-write`. Replace `<read key>` and `<write key>` with the key lines, such as `ssh-ed25519 AAAA... seawall-read`:

```sh
install_key() {
  file=/etc/seawall-target/login/$1/.ssh/authorized_keys
  install -o root -g "$1" -m 0640 /dev/null "$file"
  printf '%s\n' "restrict,command=\"set -f; exec /usr/local/sbin/seawall-helper ask \$SSH_ORIGINAL_COMMAND\" $2" >"$file"
}
install_key seawall-read '<read key>'
install_key seawall-write '<write key>'
```

Each line in `authorized_keys` then reads:

```text
restrict,command="set -f; exec /usr/local/sbin/seawall-helper ask $SSH_ORIGINAL_COMMAND" ssh-ed25519 AAAA... seawall-read
```

*   `restrict` turns off forwarding, the terminal and the other extras of the key.
*   `command=` runs the helper whatever command the client sends. The words of the client's command become the helper's arguments. They are split on blanks, with globbing off. The shell never reads them as commands. As a result, `inspect pending; id` reaches the helper as three words, and the helper refuses it.
*   `ask` runs as the plain account. It sends the words to a socket and has no right of its own.

`sshd` reads the file only when its owners and modes pass `StrictModes`. Root or the account must own the login folder, `.ssh` and `authorized_keys`, and nobody else can write to them. The steps above set root as the owner, with mode 0750 for the folders and 0640 for the file. So the account cannot add a key.

## 6. Enroll the approvers

An approver is a person who approves fixes. `apply` runs a plan only with an approver's signature, and checks it against the keys in `/etc/seawall-target/approvers`. Seawall never writes this file, so a compromised tool cannot enroll a key of its own.

Each approver picks a key id that matches `^[a-z0-9][a-z0-9-]{0,31}$`, such as `alice`, and makes a key. Take a hardware key when you can: it signs only when a person touches it, so a program cannot approve a fix on its own.

With a FIDO hardware key connected, the approver runs:

```sh
mkdir -p ~/.config/seawall
ssh-keygen -t ed25519-sk -C alice -f ~/.config/seawall/approver_ed25519
seawall key show
```

Without a hardware key, the approver makes a key file with a passphrase:

```sh
seawall key create --id alice
seawall key show
```

`seawall key create` writes `~/.config/seawall/approver_ed25519` and its `.pub` file, and asks twice for the passphrase. `seawall key show` prints the approver's line `<key id> <key type> <base64 public key> <user>`. The approver sends you that line. It is a valid line of the target's file, with the user name as its comment.

An approver who signs on another machine makes the key there with `ssh-keygen`. The `ssh-keygen` command above makes a hardware key. The one below makes a key file. The line is then the key id, then the first two fields of the `.pub` file, the key type and the base64 public key:

```sh
mkdir -p ~/.config/seawall
ssh-keygen -t ed25519 -C alice -f ~/.config/seawall/approver_ed25519
printf '%s %s\n' alice "$(cut -d' ' -f1,2 ~/.config/seawall/approver_ed25519.pub)"
```

Write the lines of all approvers to a file `approvers`, one line each, and install it:

```sh
install -d -o root -g root -m 0755 /etc/seawall-target
install -o root -g root -m 0644 approvers /etc/seawall-target/approvers
```

The file must follow these rules:

*   Each line is `<key id> <key type> <base64 public key>` with an optional ` <comment>`, the fields separated by one space, or a comment that starts with `#`. One line can be `hardware-keys-only`, described below. Each line ends in a line feed, and no line is empty.
*   The key type is `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`.
*   At most 64 key lines. No key id and no key appears twice.
*   The file is a regular file, not a link, owned by root and writable by root only.

A file that is missing or breaks a rule is invalid. `apply` then refuses every plan with `approvers_file_invalid`, and `confirm` refuses each firewall fix. `reverse` and every other `confirm` still work.

### Take hardware keys only

A target can refuse every key of the file type. Install the helper of this version first (step 3), because an older helper refuses a file with the new line. Confirm or reverse each firewall fix that waits for its `confirm`. After this change, the target refuses the signature of a key file, also for such a fix. Then put the line `hardware-keys-only` first in your file `approvers`, and keep only the lines of hardware keys:

```text
hardware-keys-only
alice sk-ssh-ed25519@openssh.com <base64 public key>
```

Install the file with the two commands above. They replace the whole file. An edit in place that stops halfway can lose the line, and the target then takes key files again.

With the line in the file:

*   An `ssh-ed25519` line makes the file invalid, with the reason `file_key`. `apply` then refuses every plan.
*   A signature of a key file that is not listed is refused with `key_unknown`, wherever it was made.
*   A signature of a hardware key needs the touch, as on every target.

The helper sees the type of a key and the touch flag of a signature. It cannot see whether the key lives in a device, because software can make a key of the same type. Enroll only a key that you know was made on a hardware key.

The SSH fix and the account fix are as strong as root on the target. Enroll a key only for a person whom you trust with root.

### Enroll the keys on the tool's machine

Enroll each key on the tool's machine too, in `/etc/seawall/approvers`, as [docs/install.md](../docs/install.md) describes. The gateway checks each signature there before it calls a target.

To see the keys that a target has enrolled:

```sh
sudo -u seawall-read /usr/local/sbin/seawall-helper ask inspect approver_keys
```

It prints `<key id> <SHA256 fingerprint>` for each key, `none` when the file has no key line, or `invalid <reason>`. On a target that takes hardware keys only, the first line is `hardware-keys-only`. When such a target has no key yet, the value is `none`.

To change an approver's key, add the line of the new key on every target, sign with the new key, then remove the line of the old key. Both keys work in between. Before you remove the old line, confirm or reverse each firewall fix that the old key signed and that waits for its `confirm`.

When an approver's key is lost or stolen, remove its line on every target first. A plan that the key signed stays valid until its `not-after` time, at most 7 days and 5 minutes ahead. Until then, anyone who also holds the tool's write key can apply it. `inspect approver_keys` shows whether a target still has the key. Then add the fingerprint to `/etc/seawall/approvers-revoked` on the tool's machine. `seawall scope check` then prints `key_revoked` for each target that still holds the key.

## 7. Check the install

```sh
/usr/local/sbin/seawall-helper inspect helper_checksum
```

It prints the SHA-256 checksum of the installed helper. It equals the line of the target's architecture in `SHA256SUMS`. `seawall scope check` compares it with the lines that the tool ships and refuses a target whose checksum matches none.

The checksum says nothing about the sockets, because the helper gives it without them. So make one call through a socket too:

```sh
sudo -u seawall-read /usr/local/sbin/seawall-helper ask inspect approver_keys
```

It prints the keys of step 6. Then look at the sockets:

```sh
systemctl is-enabled seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-read-firewall.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket
systemctl is-active seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-read-firewall.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket
stat -c '%n %U %G %a' /run/seawall-target/*.sock
```

The first command prints `enabled` once for each socket, and the second `active`. The last one prints these lines:

```text
/run/seawall-target/check-root.sock root seawall-check 660
/run/seawall-target/check.sock root seawall-read 660
/run/seawall-target/files.sock root seawall-check 660
/run/seawall-target/fix-account.sock root seawall-write 660
/run/seawall-target/fix-firewall.sock root seawall-write 660
/run/seawall-target/fix-ssh.sock root seawall-write 660
/run/seawall-target/guard-firewall.sock seawall-fix-firewall root 600
/run/seawall-target/guard-ssh.sock root root 600
/run/seawall-target/read-firewall.sock root seawall-check 660
/run/seawall-target/read-ssh.sock root seawall-check 660
```

If one of them differs, do step 4 again. If a line of `stat` still differs, run `systemctl restart` for that socket.

## Rebuild and compare

You can check the binaries of a release without trusting them. The build is reproducible, so the same source gives the same bytes on any machine.

1.  Install rustup. It reads `rust-toolchain.toml` and installs the pinned Rust toolchain with its two targets, `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
2.  In the release's source tree, run:

    ```sh
    cargo run --locked -p xtask -- helper-build --check-release
    ```

    It builds both binaries into `target/helper/` and fails when either differs from `helper/SHA256SUMS.release`. That file holds the reviewed value of the release. When both match, the command also writes `helper/SHA256SUMS`, which the build of the tool needs.
3.  Compare the release's binaries with the files in `target/helper/`, and its `SHA256SUMS` with `helper/SHA256SUMS.release`, for example with `cmp`.

On `main` between releases, `helper/SHA256SUMS.release` holds the lines of the last release, or none before the first one. A build from there has no reviewed value, so you trust your own build. You can compare its lines with the job summary of the check `helper-sums` on the same commit. The summary shows the lines that the Linux build gave. The summary of the check `helper-compare` says whether a macOS build gave the same lines. It says `NOT COMPARED` when no macOS build passed.

After the install, step 7 prints the installed checksum, and `seawall scope check` shows that the tool accepts it.

## The way in

An SSH key of Seawall reaches the sockets of its account and nothing else. The forced command starts `seawall-helper ask` as the plain account. `ask` checks the words, connects to one socket and prints the answer. systemd starts a service for each connection. The service checks the words and the input again, and runs the call.

| Socket in `/run/seawall-target/` | Who can connect | Service | Calls |
| --- | --- | --- | --- |
| `check.sock` | `seawall-read` | `seawall-check@.service` | Every `inspect` |
| `files.sock` | `seawall-check` | `seawall-files@.service` | A read of one file or one folder of a closed list |
| `read-ssh.sock` | `seawall-check` | `seawall-read-ssh@.service` | `sshd -T`, or a read of `sshd_config`, one of its drop-ins or their folder |
| `read-firewall.sock` | `seawall-check` | `seawall-read-firewall@.service` | `nft list ruleset`, as text or as JSON |
| `check-root.sock` | `seawall-check` | `seawall-check-root@.service` | One `inspect` of a fact that needs root |
| `fix-ssh.sock` | `seawall-write` | `seawall-fix-ssh@.service` | `apply` and `apply cancel` of `ssh_disable_password_login` |
| `fix-account.sock` | `seawall-write` | `seawall-fix-account@.service` | `apply` and `apply cancel` of `account_lock` |
| `fix-firewall.sock` | `seawall-write` | `seawall-fix-firewall@.service` | `apply` and `apply cancel` of `firewall_restrict_port` |
| `guard-ssh.sock` | Root | `seawall-guard-ssh@.service` | The calls of systemd for the undo timer of an SSH fix, and a reload of the SSH server |
| `guard-firewall.sock` | `seawall-fix-firewall` and root | `seawall-guard-firewall@.service` | The calls of systemd that a firewall fix and its undo need |

Each of the three fix sockets also takes `confirm` and `reverse`. `ask` picks the socket of the kind that has the name of the plan in `/var/lib/seawall-pending`. For a plan with no name, it picks `fix-account.sock`. Only that service sees the saved states of every kind.

`ask inspect helper_checksum` uses no socket, because every account can read the helper file. So `seawall-write` gets this fact too, which the executor reads before each mode.

A stolen write key still needs a signed plan for each `apply`. The service of the account fix, the two guards and `seawall-check-root@.service` run as root with every right of root. The sockets do not limit a fault in the helper there.

The service of the SSH fix runs as root with fewer rights. Both the SSH fix and the account fix stay as strong as root.

### The service of the SSH fix

This fix stays as strong as root. A person who writes the configuration of the SSH server can let anyone log in as root. The limits of `seawall-fix-ssh@.service` hold a fault in the helper to the SSH fix. They do not make a service harmless that somebody took over.

The service runs as root with one capability, `CAP_BLOCK_SUSPEND`. The fix does not use it. It is a mark that keeps other services of root from looking into this one. The service can write only in these places:

*   `/etc/ssh/sshd_config.d`
*   The folder `ssh` in `/var/lib/seawall-target` and in `/var/lib/seawall-pending`
*   A `/tmp` and a `/var/tmp` of its own, which systemd removes at the end

The service sees the mounts that the server has when the service starts. A mount that comes later does not reach it.

The service cannot see a folder behind an automount that is not mounted at the start. Before Linux 6.19, a lookup there can still make the server mount the folder. The lookup then waits for that mount.

It sees no other process, no socket of root in `/run` and no saved state of another kind. It cannot reach systemd, so it asks `seawall-guard-ssh@.service`. That service starts and stops the undo timer of one plan, reads its state, and reloads the SSH server. It makes the names of the units itself and takes no other call.

The timer of an SSH fix starts `seawall-undo-ssh@<plan id>.service`. This service has the limits of the fix. It has no limit of time, because no timer starts it again.

These rights stay:

*   Somebody who takes over the service can let anyone log in as root.
*   They can read most files that only root can read, also the private host keys, and they can use the network.
*   They can connect to a socket of root outside `/run`, and to an abstract socket, which has no file.
*   They can hold the lock of the helper while the service runs, at most 5 minutes for a fix. No other fix can then be confirmed or undone. A fix that waits for its `confirm` is undone when the lock is free.
*   They can put names into `/var/lib/seawall-pending/ssh`. With the name of an account or firewall plan, they get the `confirm` or `reverse` of that plan and can answer it.
*   They can stop the undo timer of each SSH fix, and reload the SSH server.

The service cannot signal, slow or look into another process, and it cannot lock a file that others need. The unit refuses the system calls that do only that. It also refuses each call that the systemd of the server does not know.

`fcntl`, `ioctl`, `prlimit` and `prctl` reach another process with one of their arguments, and `flock` locks files. For these calls, the helper sets a filter of its own, and the programs that it starts keep it. The filter refuses `flock`. It allows only the arguments of the other four that `sshd` and the helper need.

A process with this filter can take no lock. So the service takes the lock of the helper first, then sets the filter, and only then reads the request. This has two effects:

*   While another run holds the lock, a cancel of a signed SSH plan waits too. So does a request that the service refuses. Each waits at most 60 seconds. When the wait ends without the lock, the cancel still works.
*   A client that connects and sends nothing holds the lock for at most 10 seconds. A run that has its whole request puts a sign on the lock file while it waits. A service of the SSH fix that finds the sign gives the lock back and tries again later. So such clients delay an undo by at most one of these waits.

The service cannot see every file of the server. These places are out of its sight:

*   `/dev`, `/proc`, `/run`, `/tmp`, `/var/tmp` and `/var/lib/seawall-target`, where it sees none of the files of the server, or only a few
*   Each folder behind an automount that is not mounted when the service starts

`sshd` skips an `Include` file that it does not find, and says nothing. So `apply` follows each `Include` line before it changes anything. It exits 1 in two cases:

*   A line goes to a place that is out of sight, also when no file is there. A link to `/dev/null` is an empty file for `sshd`, so it stops nothing. For an automount, that includes a `HostKey` or `HostCertificate` line. With no `HostKey` line, it includes the default host keys. The reason starts with `sshd reads "<path>"`. Mount the folder, or move the file to `/etc/ssh`. Then make a new plan.
*   `apply` cannot follow a line. Examples are a folder that only another account can open, and a network folder that gives no answer for 15 seconds. The reason starts with `the Include lines of sshd cannot be followed`, or with `the configuration of sshd cannot be followed`. Repair or unmount the folder, or take the line out. Then make a new plan.

An `apply` by hand as root does the same for an automount that is not mounted. Every other place is in its sight.

These limits stay:

*   `apply` does not see a mount that somebody makes over a folder of the SSH configuration while the service runs.
*   `confirm`, `reverse` and the undo do not follow the `Include` lines, so that they can always put the earlier file back.
*   `sshd` in the service does not find a `HostKey` file in a folder that the unit replaces, such as `/run`. When it finds no other host key, `sshd -t` fails and `apply` puts the earlier file back.
*   `sshd` can wait for a server on the network. The configuration can name a folder of that server or a host name.

    In the service of the fix, `sshd -t` gets at most 25 seconds. The read of the setting with `sshd -T` and the files gets 25 seconds too. The undo waits at most 120 seconds for `sshd -t`. After that, the step counts as failed.

    An `apply` that fails after the change puts the earlier file back. When `sshd -t` waits for the same server again, `apply` exits 2 and the saved state stays. The undo timer of the plan then tries again.

    The undo puts the earlier file back first. When `sshd -t` then fails, the undo exits 2 and does not reload the SSH server. The saved state stays, and the SSH server keeps the setting of the fix. `journalctl -u 'seawall-undo-ssh@*'` shows `sshd -t refused the restored configuration`.

    Repair the network folder or the host name first. Then run `/usr/local/sbin/seawall-helper reverse <plan id>` as root. This call also waits at most 120 seconds.

    The process that waits for the folder can stay after the call has ended, also after `SIGKILL`. It holds no lock, so other calls and the undo go on. `systemctl list-units 'seawall-fix-ssh@*' 'seawall-undo-ssh@*'` shows its service as `deactivating` or `failed`. The process ends when the folder answers or is unmounted.

    Each service of the SSH fix that is still `deactivating` counts as one of the 8 calls of the socket. When all 8 are used, a call exits 1, and its message ends with `it closed the connection, so it can be busy`. Unmount the folder, or run `confirm` or `reverse` as root.

A host name in `ListenAddress` needs `/etc/resolv.conf`. When that is a link to another file in `/run` than the two of `systemd-resolved`, the service resolves no name.

When `/etc/ssh/sshd_config.d/00-seawall.conf` exists and does not belong to `root:root`, `apply` exits 1 and changes nothing. The undo cannot give the file back to its owner.

While a fix waits for its `confirm`, somebody can add a closed drop-in that belongs to another account. `sshd -t` in the undo cannot read that file. The undo then puts the earlier file back, but it exits 2 and does not reload the SSH server. Run `/usr/local/sbin/seawall-helper reverse <plan id>` as root.

An update can bring an `sshd` that needs a system call that the filter refuses. `sshd -t` then fails in the service. `apply` puts the earlier file back and exits 2 before the reload.

The undo and a `reverse` over SSH also put the file back and exit 2. They do not reload the SSH server. The server then still runs with the setting of the fix, and the saved state stays. Run `/usr/local/sbin/seawall-helper reverse <plan id>` as root, which has no such filter.

Before it reads a request, the service checks its own limits. The undo does the same before it changes anything. When a limit is missing, the reason is `sandbox_missing: <what>`. The service checks these points:

*   Its user, its groups, its capabilities and its filter are those of its unit.
*   `/proc`, `/run` and `/var/lib/seawall-target` hold no other name than the unit gives them.
*   Each mount is read-only, except the places that the service can write. A folder that the kernel closes to root does not count.
*   No later mount of the server can arrive, and each line of the list of mounts can be read.
*   Three of the calls that the filter of the helper must refuse fail.

systemd starts a service also when it cannot make a mount of the server read-only. A network folder that gives an error is an example. `apply` stops there with `sandbox_missing: <folder> is not read-only`, and so do `confirm` and `reverse` over SSH.

Such a mount can come while a fix waits for its `confirm`. The `confirm` then fails, and the timer undoes the fix. To keep the fix, first find the cause as below. Then send the `confirm` again before the timer fires.

You can also run `/usr/local/sbin/seawall-helper confirm <plan id>` or `reverse <plan id>` as root. A call by hand has no such check.

The undo by the timer goes on, because it only puts the earlier file back. Its journal then has the line `<folder> is not read-only. The undo goes on`.

A changed unit gives the same reasons. So after each `sandbox_missing`, find the cause in this order:

1.  Look for a drop-in with `systemctl cat seawall-fix-ssh@.service seawall-undo-ssh@.service`. Remove a drop-in that changes a limit.
2.  Do step 4 again, so that the units are those of this guide.
3.  When the reason is still `<folder> is not read-only`, look for the mount with `findmnt --target <folder>`. Unmount or repair a network or FUSE folder. Do not unmount a folder of the system, such as `/etc`.

An undo that stopped this way does not run again, so run `/usr/local/sbin/seawall-helper reverse <plan id>` as root.

The undo can also stop this way on a server with the right units:

*   A new version of systemd puts another name into `/run` or `/proc` of a service. The versions 247 to 259 do not.
*   Process 1 runs with a group that is not `root`, as some containers do.
*   A drop-in for all services, in `/etc/systemd/system/service.d`, changes a limit.
*   Somebody changes one of these while the fix waits for its `confirm`. In the other cases, `apply` stops too, and there is nothing to undo.

### The service of the firewall fix

`seawall-fix-firewall@.service` runs as `seawall-fix-firewall`, an account of its own, with one capability, `CAP_NET_ADMIN`. It sees only the files that the fix needs, and it can write only in these places:

*   `/etc/seawall-target/nftables`
*   The folder `firewall` in `/var/lib/seawall-target` and in `/var/lib/seawall-pending`
*   A `/tmp` and a `/var/tmp` of its own, which systemd removes at the end

A file system that the server mounts while the service runs does not reach it. One that the server unmounts stays in use there until the service ends.

The fix and its undo do not wait for an automount that is not mounted, with one exception. When one of the folders that the unit binds is itself an automount, systemd mounts it first and waits for that. So do not put an automount at `/etc/seawall-target/nftables`, or at the folder `firewall` in `/var/lib/seawall-target` or `/var/lib/seawall-pending`.

It cannot reach systemd, so it asks `seawall-guard-firewall@.service`. That service starts and stops the undo timer of one plan, and reads the state of the timer and of its service. It also reads whether `seawall-firewall.service` is enabled, and which drop-ins `nftables.service` has. It makes the names of the units itself and takes no other call.

The timer of a firewall fix starts `seawall-undo-firewall@<plan id>.service`. This service has the limits of the fix. It has no limit of time, because no timer starts it again.

Both units refuse the system calls that the units of the SSH fix refuse. The helper also sets the filter of its own that the SSH fix has. So the service cannot signal, slow or look into another process, and it cannot lock a file that others need. `nft` and `ss` keep the filter.

A process with this filter can take no lock. So the service takes both locks of the helper first, then sets the filter, and only then reads the request. "The saved states, the lock and the timers" describes the two locks. This has three effects:

*   While another run holds one of the locks, a cancel of a signed firewall plan waits too. So does a request that the service refuses. Each waits at most 60 seconds. When the wait ends without the locks, the cancel still works.
*   While the second lock is busy, the service gives the first one back between its tries. So the undo of another fix does not wait behind it.
*   A client that connects and sends nothing holds both locks for at most 5 seconds. An undo, `load-tables` and `load-ruleset` put a sign on the lock file while they wait. A service that finds the sign gives its locks back and tries again later. So such clients delay each of them by at most one of these waits.

An update can bring an `nft` that needs a system call that the filter refuses. The fix or its undo then fails. Run `/usr/local/sbin/seawall-helper reverse <plan id>` as root, which has no such filter.

These rights stay:

*   `CAP_NET_ADMIN` covers more than the rules of the firewall. The service can also change the network addresses and the routes, and read the private keys of WireGuard.
*   The service shares the network of the server. A program of root that listens on an abstract socket, which has no file, can still be reached.
*   Somebody who takes over the service can leave a table of the form that the fix writes, for any port and any addresses. The next boot loads it. Root loads no table file with another text.
*   They can hold the two locks of the helper while the service runs, at most 5 minutes for a fix. No other fix can then be confirmed or undone, and no table is loaded. A fix that waits for its `confirm` is undone when the lock is free.
*   They can put names into `/var/lib/seawall-pending/firewall`, so `pending` can list a plan that is not there. With a false saved state, they can make a firewall `apply` with that plan id fail.
*   They can make the facts `pending` and `nonce` fail for every kind of fix. A plan whose `apply` got no answer then stays open until you repair the folder.
*   They can make a late `confirm` look right in one case. This needs an SSH or account fix that its timer has already undone, and the name of its plan in `/var/lib/seawall-pending/firewall`. The `confirm` then goes to the service of the firewall fix. When they control the process that answers it, it can exit 0, and Seawall shows the fix as applied. The server itself is not changed, and the next check shows the finding again. A false saved state alone gives exit 1.
*   They can fill the file system that holds the three folders.
*   It can read `/usr`, except `/usr/local`. Do not put a secret there.

The service sees only the host keys `ssh_host_rsa_key.pub`, `ssh_host_ecdsa_key.pub` and `ssh_host_ed25519_key.pub` in `/etc/ssh`. `ssh-keygen -A` makes these names. The scope file of the tool can pin a host key from another file. The service then refuses each firewall fix with `host_key_mismatch` and changes nothing.

Before it reads a request, the service compares its rights with those of its unit. It also compares the names in `/`, `/proc` and `/run`, and checks that no later mount of the server can arrive. The undo does the same before it changes anything. If they differ, the reason is `sandbox_missing: <what>`. Then do step 4 again and look for a drop-in with `systemctl cat seawall-fix-firewall@.service seawall-undo-firewall@.service`. An undo that stopped this way does not run again, so run `/usr/local/sbin/seawall-helper reverse <plan id>` as root.

### The services of the reads

The check service, `seawall-check@.service`, reads and parses the files of the target. It runs as `seawall-check` with no right of root. It asks four other services for what it cannot read:

*   The file reader, `seawall-files@.service`, runs as `seawall-files`. Its one right is to read every file that it sees. It copies one file or lists one folder, and starts no program. It gives `/etc/shadow` without the password hashes.
*   The SSH reader, `seawall-read-ssh@.service`, runs as `seawall-read-ssh`. It runs `sshd -T`, or copies `/etc/ssh/sshd_config` or a `.conf` file directly in `/etc/ssh/sshd_config.d`. It can read every file that it sees, also the private host keys, and it has the network. Its unit hides only what `sshd` never needs, such as `/etc/shadow` and the sudo files.
*   The firewall reader, `seawall-read-firewall@.service`, runs only `nft list ruleset`, as text or as JSON, with the account `seawall-read-firewall`. Its one right can also change the firewall, the network addresses, the interfaces and the routes, and read the private keys of WireGuard.
*   `seawall-check-root@.service` runs as root. It gives `nonce`, `pending`, `approver_keys`, `sysctl`, `kmod`, `apparmor`, `apt_setting`, `grub_password`, `mount`, `audit_status`, `audit_ruleset` and `scan`. It also gives `glob_meta journal_files`, because systemd closes the folder of a journal in `/run`.

Five of these facts are about the kernel, the boot and apt. They need root for these reasons:

*   The kernel gives some settings of `sysctl` and the profiles of AppArmor only to root.
*   `modprobe` and `apt-config` leave out a file that they cannot read, and still exit 0. The value is then wrong.
*   `/boot/grub/grub.cfg` can hold a password. `grub_password` gives only `set` or `unset` to the check service.

Three more facts need root:

*   `auditctl` answers only root, so `audit_status` and `audit_ruleset` need it.
*   systemd mounts most folders read-only for the check service. `mount` shows the options that every other program sees.

`audit_ruleset_persisted`, `mount_persisted` and `time_sync` do not need root. The check service reads them, and it gets the closed rule files of `audit_ruleset_persisted` from the file reader.

`ask` never connects to these four sockets, to `guard-ssh.sock` or to `guard-firewall.sock`, and no key reaches them.

The check service parses the output of the SSH reader and the firewall reader. It names the unit of each listening port itself, with `ss --cgroup`, which needs no right.

The file reader gives only these files:

*   `/etc/shadow`, `/etc/sudoers` and the files directly in `/etc/sudoers.d`. A name with a dot can have only ASCII letters, digits, `_`, `.` and `-`, and cannot start with a dot
*   The files of `config_value` and `limits` in `/etc` and `/usr`, with the `.conf` files in their drop-in folders
*   The files directly in `/etc/rsyslog.d`, `/etc/chrony/conf.d`, `/etc/chrony/sources.d` and `/etc/aide/aide.conf.d`, when they have the ending that the packages use
*   The files directly in `/etc/pam.d`, `/usr/lib/pam.d` and `/etc/bash_completion.d`
*   `/etc/environment`, `/etc/shells` and the package sources of apt
*   `/etc/sysctl.conf`, and the `.conf` files directly in the folder `sysctl.d` of `/etc`, `/usr/local/lib`, `/usr/lib` and `/lib`
*   `/etc/issue`, `/etc/issue.net` and `/etc/motd`
*   The `.rules` files directly in `/etc/audit/rules.d`
*   The files directly in `/etc/audit/plugins.d` whose names have at most one dot
*   The login files of `shell_settings` in `/etc` and `/root`

It also lists the names, types, modes and owners in a fixed set of folders, such as `/etc/ssl/private` and `/var/log/audit`. It refuses every other path, a path through a link, and everything that is no regular file. So it refuses `/etc/security/opasswd`, `/etc/gshadow`, `/etc/chrony/chrony.keys`, the SSH host keys and the `.ssh` folder of root. The full list is `reader_gives` in [crates/protocol/src/tables.rs](../crates/protocol/src/tables.rs).

A fact exits 1 when the check service cannot read a file and no reader gives it. In these cases, `seawall-helper inspect` as root still gives a value:

*   A link or an include leads to a file outside the list above, which only root can read. For a link to a file in the list, the check service asks for that file.
*   A link is in a folder that only root can open.
*   A file or folder that only root can read is below `/run`, such as in `/run/systemd` or `/run/sysctl.d`, or is `/etc/ssh/ssh_config` or a file that it includes.
*   Only root can open a folder, and the file reader does not list it. An example is a folder below `/root` in the `PATH` of root. One such folder of `PATH` ends the whole fact `root_path`.
*   Only root can read a file that packages install for every account, such as `/etc/group`, `/etc/os-release` or `/var/lib/dpkg/status`. When only root can read `/etc/passwd`, every fact ends with `sandbox_missing`.
*   A path is in `/run/credentials` or `/run/systemd/incoming`, such as the home folder of an account. systemd changes both folders inside a service.
*   An include line of sudo has a form that the helper does not read. "The facts" below gives the form.
*   For `account_state`, `/etc/shadow` has a line of another account with an unexpected form, or two lines of the same account.
*   For `account_state`, the account comes from a directory on the network, such as LDAP, and has no line in `/etc/shadow`.
*   The name of a closed file in `/etc/sudoers.d` is not valid UTF-8.
*   A file or folder that only root can read has the mode 0000. The file reader takes it as hidden.
*   For `sshd_host_keys`, a `HostKey` line names a file in a folder that only root can open. An example is `/etc/ssh` with the mode 0700.
*   For `sshd_match_keywords` and `ssh_password_login`, an `Include` line names a closed file outside `/etc/ssh/sshd_config.d`.
*   For `mount_persisted`, only root can read `/etc/fstab`, a mount unit or one of its drop-ins.
*   For `unit`, `active_units` and `mount_persisted`, the system bus does not run. `systemctl` reaches systemd through the bus when it does not run as root. The package `dbus` of step 1 has the bus.

The check service and the three readers see the mounts that the server has when the service starts. A mount that comes later does not reach them, and neither does an unmount. A new check starts new services, so it sees the new mounts.

A fact also exits 1 when a path that it needs is behind an automount that is not mounted. An example is `/boot` with `x-systemd.automount` in `/etc/fstab`. The reason ends with `behind an automount that is not mounted`. The helper does not start the mount, because a server that is gone can hold the look for ever. `seawall-helper inspect` as root gives the same answer. To get the value, open the folder on the server, for example with `ls <folder>`. Then run the check again, before the automount unmounts the folder.

These parts behave in another way:

*   For a home folder, `accounts` does not exit 1. The line of that account has `not-mounted` in place of the mode.
*   The facts that `sshd -T` gives exit 1 when an `Include`, `HostKey` or `HostCertificate` line goes there. They also exit 1 when the server has such an automount and the helper cannot follow every line. An automount below `/proc` or `/sys` does not count.
*   `seawall-read-ssh@.service` hides `/boot`, `/etc/ssl/private`, the `.ssh` folder of root and the other places of its `InaccessiblePaths=` lines. So these facts also exit 1 when an `Include` line goes to one of them, with or without an automount. They exit 1 too when the helper cannot follow every line, for example a path in quotes with a blank in it. The reason then says that a line can go to a place that the service hides. As root, `seawall-helper inspect` reads the file there.
*   A `HostKey` in such a place does not stop these facts while `sshd` can load another host key. When it can load none, `sshd -T` fails and they exit 1. The reason then names the hidden key. A `HostCertificate` there never stops them. For a `HostKey` in the `.ssh` folder of root, `sshd_host_keys` exits 1, because the check service cannot look into that folder.
*   systemd can start an automount at `/root` or `/run/user` itself, and wait for the mount, before the helper runs. When the mount takes longer than 10 seconds, the call fails with `no answer in 10 seconds`. An automount at `/home` has no such effect.
*   `modprobe`, `apt-config` and the other programs of `seawall-check-root@.service` can start an automount and wait for it.

The value of `accounts` has one more difference. For a home folder inside a folder that the check service cannot open, it has `closed` in place of the mode. The checks `accounts-home-owner-mode` and `accounts-home-exists` do not report such an account, also when its home folder is absent.

Before it reads a request, the check service and the readers compare their own rights with those of their units. When one differs, the service answers `sandbox_missing: <what>` and exits 1. Examples are another user, another group, one right too many or too few, and no filter of system calls. With the unit of an older version, the reason is `a new mount of the server can arrive in <folder>`. The file reader and the firewall reader also stop when `/run` holds a file that systemd did not put there. When a service answers `sandbox_missing`, do step 4 again and look for a drop-in of the unit with `systemctl cat seawall-check@.service seawall-files@.service seawall-read-ssh@.service seawall-read-firewall@.service`. To see a group too many, run `id` with the name of the account, such as `id seawall-files`.

The limits are:

*   `check.sock` takes 16 calls at the same time, `files.sock`, `read-ssh.sock`, `read-firewall.sock`, `check-root.sock`, `guard-ssh.sock` and `guard-firewall.sock` 64 each, and each fix socket 8. systemd closes a connection over the limit.
*   systemd ends a call after 5 minutes, and a call of the check service after 440 seconds. A timer that guards a fix is not part of the call, so it still reverses the fix. A call of `seawall-guard-ssh@.service` or `seawall-guard-firewall@.service` ends after 25 seconds.
*   The SSH fix and the firewall fix wait at most 30 seconds for each answer of their guard. With no answer about the timer, `apply` exits 1 and changes neither the SSH server nor the firewall.
*   `ask` waits at most 10 seconds for a service to answer the connection, and 450 seconds for the result.
*   The check service waits at most 10 seconds for each file or folder from the file reader and the SSH reader. It waits for `sshd -T`, for `nft` and for `seawall-check-root@.service` until 120 seconds after the start of the call. For a `scan`, and for the facts after it in a batch, it waits until 400 seconds after the start.
*   An answer of the firewall reader has at most 64 MiB, and one of the other services 4 MiB. With a larger answer, the fact exits 1. When only the JSON of the ruleset is larger, the ruleset counts as unclear, and the fact gives the values for an unclear ruleset.
*   Each service waits at most 10 seconds for the whole request. The service of the firewall fix waits at most 5 seconds. Each service takes at most 64 words, 8,192 bytes of words and 65,537 bytes of input.

Two failures belong to the way in:

| Exit code | Reason | Meaning |
| --- | --- | --- |
| 1 | `cannot reach <socket>` and the cause | The request was not sent, so nothing ran. The socket is closed, belongs to the other account or has too many calls |
| 4 | `the answer of <socket> is cut, so the result is unknown` and the cause | The request was sent, and no whole answer came back. The call can have run. Seawall never counts it as done or as clean |

After exit 4 of a check, run the check again. After exit 4 of a fix, "The saved states, the lock and the timers" says what the target holds and how to repair it.

### The journal of the way in

Each call leaves two lines in the journal, one before the run and one after it. To read them, run as root:

```sh
journalctl -u 'seawall-check@*' -u 'seawall-files@*' -u 'seawall-check-root@*' -u 'seawall-read-*@*' -u 'seawall-fix-*@*' -u 'seawall-guard-*@*'
```

```text
call fix-ssh uid=997 confirm p1
exit fix-ssh uid=997 0
```

The words are the ones of the call, and the last number is the exit code. The uid is the one of the account that connected, or `-` when the helper cannot tell. A control character or a byte that is not ASCII prints as an escape. A `call` line with no `exit` line belongs to a call that is still running or was ended.

The service leaves a single line `refused <service> uid=<uid> <reason>` for a request that it cannot read whole or that is over a limit. It runs nothing then. The reason is `sandbox_missing: <what>` for a service with other rights than its unit gives.

A `call` line of `files`, `read-ssh`, `read-firewall` or `check-root` comes from the check service, so its uid is the one of `seawall-check`. A check leaves many of them. A `call` line of `guard-firewall` comes from a firewall fix or its undo, and its uid is the one of `seawall-fix-firewall`. A `call` line of `guard-ssh` comes from an SSH fix or its undo, with the uid 0.

### Refused calls

We made these calls over SSH with the key of each account, on Debian 13 in a container:

| Call | Result |
| --- | --- |
| `inspect pending` as `seawall-write` | `seawall-helper: cannot reach /run/seawall-target/check.sock: Permission denied (os error 13)`, exit 1 |
| `confirm` or `reverse` and `id` as `seawall-read` | The same for `fix-account.sock`, exit 1 |
| `apply id` as `seawall-read` | `seawall-helper: unknown step type`, exit 64 |
| `inspect pending; id` as `seawall-read` | `seawall-helper: unknown fact`, exit 64: the forced command splits it into the words `pending;` and `id` |
| `$(id)` and `*` as `seawall-read` | `seawall-helper: unknown mode`, exit 64: they arrive as literal words, because of `set -f` |
| `load-tables` or `serve check` as `seawall-read`, and `ask reverse id` as `seawall-write` | `seawall-helper: unknown mode`, exit 64 |
| No command at all, as `seawall-read` | `seawall-helper: no mode`, exit 64 |
| `inspect listening 022` and `inspect account_state $(id)` as `seawall-read` | `seawall-helper:` and the reason, exit 64 |
| `apply account_lock guest p1` with no input, as `seawall-write` | `seawall-helper: refused: signature_missing`, exit 64 |

A shell of each account cannot write to the key file, rename `.ssh` or make a file in the login folder. Each try gave `Permission denied`.

## The facts

`seawall-helper inspect <fact> [<argument>...]` prints one fact and changes nothing on the target. Each fact is one line, except `parts`, `pending`, `approver_keys`, `sshd_option`, `sshd_host_keys`, `sshd_match_keywords`, `listening_ports`, `seawall_tables`, `active_units`, `glob_meta`, `pam_stack`, `accounts`, `groups`, `shells`, `root_path`, `shell_settings`, `sudo_defaults`, `sudo_rules`, `package_versions`, `apt_sources`, `apt_sources_unsigned` and `scan`. These print one part, plan id, key, value, keyword, socket, table, service, file, rule, account, group, shell, folder, setting, command of a rule, package, package source or file per line. `config_value` takes two arguments, and `scan` takes up to 16. Every other fact takes at most one.

| Fact | Argument | Values |
| --- | --- | --- |
| `ssh_password_login` | None | `enabled` or `disabled` |
| `account_state` | An account name that matches `^[a-z_][a-z0-9_-]{0,31}$` | `absent`, `locked` or `unlocked` |
| `listening` | A TCP port from 1 to 65535, with no leading zero | `not-listening`, `local-only`, `non-local firewall=allowed`, `non-local firewall=restricted` or `non-local firewall=blocked` |
| `package_version` | A package name that matches `^[a-z0-9][a-z0-9+.-]+$` | The installed version, such as `1:10.0p1-7+deb13u4`, or `not-installed`. The `dpkg` states `installed`, `triggers-pending`, `triggers-awaited`, `half-configured` and `unpacked` count as installed. `not-installed` and `config-files` give `not-installed`. Any other state, such as `half-installed`, exits 1 |
| `helper_checksum` | None | The 64 hex digits of the SHA-256 checksum of `/usr/local/sbin/seawall-helper` |
| `parts` | None | One line for each part of Seawall, as `<part> <installed or partly or absent>`: `checks`, `read-files`, `read-firewall`, `read-as-root`, `fix-ssh`, `fix-account` and `fix-firewall`. A part is `partly` there when a unit file or a start link of its sockets is missing |
| `pending` | None | The plan ids with a saved state or a scheduled reverse, one per line and sorted, or `none`. A run that was cut off can leave the name of a plan with no saved state, and `reverse` clears it. When a folder of the names cannot be read, the helper exits 1 and never prints `none`. The same holds when that folder is missing and the state folder of its kind is there |
| `approver_keys` | None | `<key id> <SHA256 fingerprint>` for each key of `/etc/seawall-target/approvers`, one per line in file order. The line `hardware-keys-only` comes first when the file has it and at least one key. The value is `none` when the file has no key line, and `invalid <reason>` when the file is invalid. The reasons are `missing`, `not_regular`, `bad_owner`, `bad_mode`, `bad_line`, `too_many`, `duplicate_id`, `duplicate_key`, `too_big` (more than 64 KiB) and `file_key` (an `ssh-ed25519` key next to the line `hardware-keys-only`). Each value exits 0 |
| `nonce` | The nonce of a signed plan: 32 lower-case hex digits | `unused` when no `apply` and no `apply cancel` claimed the nonce. `held` when it is claimed and a run of the helper holds the lock `/var/lib/seawall-target/.lock`, also a run of another plan. `used` when it is claimed and that lock is free, so the plan can change nothing any more |
| `os_release` | None | The distribution as `<id> <version>`: the values of `ID` and `VERSION_ID` in `/etc/os-release`, such as `debian 13` or `ubuntu 24.04`. The helper reads only `/etc/os-release` and never falls back to `/usr/lib/os-release`. On Debian and Ubuntu the first is a link to the second. A missing file, a missing or repeated `ID` or `VERSION_ID`, or a value outside `^[a-z0-9._-]+$` exits 1. Debian testing and unstable have no `VERSION_ID`, so they exit 1 |
| `sshd_option` | A keyword of the SSH server in lower case that matches `^[a-z][a-z0-9]{1,40}$`, such as `permitrootlogin` | The keyword's value in `sshd -T`. A keyword that `sshd -T` prints on several lines, such as `port` or `allowgroups`, gives one value per line in the same order. `unset` when `sshd -T` prints no line of the keyword. `setenv`, `forcecommand`, `authorizedkeyscommand`, `authorizedprincipalscommand` and `subsystem` give `set`, `none` or `unset`, never the value |
| `sshd_host_keys` | None | `<path> <type> <mode> <owner> <group>` for each file that a `hostkey` line of `sshd -T` names, one per line and sorted by the path, or `absent` when none of the files exists |
| `sshd_match_keywords` | None | The keywords that the `Match` blocks of `/etc/ssh/sshd_config` and its `Include` files set, in lower case, one per line and sorted, or `none` |
| `listening_ports` | None | `<tcp or udp> <port> <local or non-local> <unit> <yes or no>` for each listening socket, or `none`. The lines are sorted, and none appears twice. The unit is the systemd unit that opened the socket, such as `ssh.service`, or `ssh.socket` on Ubuntu 24.04. It is `-`, "service unknown", when the helper cannot tell. In some containers, the port of a socket unit has `init.scope`. A socket of the kernel, such as the one of WireGuard, has the unit that made it. After that unit has ended, it has `-`. The last word is `yes` when accept rules name the port for every address family of the socket. An accept rule in an input chain of the type `nat` does not count |
| `firewall_input` | None | `<manager> <policy> <loopback guard> <SSH limit>`, such as `ufw drop no yes`. The manager is `none`, `ufw`, `firewalld`, `nftables` or `mixed`. The policy is `drop` or `accept`. The last two are `yes` or `no` |
| `seawall_tables` | None | `<table> <loaded or missing>` for each file `<table>.nft` in `/etc/seawall-target/nftables/`, sorted, or `none`. The table name is `seawall-<plan id>`. The helper leaves out every other file name |
| `unit` | A unit name that matches `^[A-Za-z0-9@._:-]{1,128}\.(service\|socket\|timer\|mount\|path\|target)$`, with no `@` right before the suffix. A template such as `getty@.service` needs its instance, as in `getty@tty1.service` | `<unit file state> <active state>`, such as `enabled active` or `masked inactive`, or `not-found` for an inactive unit that systemd does not find. The unit file state is `-` for a unit with no unit file. An alias gives the state of its target |
| `active_units` | None | One line `<name> <type> <active state> <sub-state> <restarts>` for each service that is `active`, `reloading`, `refreshing`, `activating` or `failed`, sorted by name, such as `ssh.service notify active running 0`. The type is `-` for a unit that has none. The services of the way in are left out while they run, because each call starts one. A failed one shows. A list with no service exits 1. The value has at most 256 KiB |
| `file_meta` | A path id, such as `passwd` or `sshd_config`: a key of `PATH_FILES` in [crates/protocol/src/tables.rs](../crates/protocol/src/tables.rs) | `<type> <mode> <owner> <group>` of the path behind the id, such as `file 0640 root shadow`, or `absent` |
| `glob_meta` | A glob id, such as `sudoers_d` or `bin_dirs`: a key of `GLOB_PATTERNS` in the same file | `<path> <type> <mode> <owner> <group>` for each file that matches the patterns behind the id, one per line and sorted by the path, or `absent` when none matches |
| `config_value` | A file id and one of its keys, from the table in "Configuration files" | The value that the program of the file uses, `present` for a key that has no value of its own, or `unset` |
| `pam_stack` | `common-auth`, `common-password`, `login` or `su` | The rules of the PAM service, one per line as `<type> <control> <module> <arguments>`, `absent` when the service has no file, or `none` when it has no rule |
| `limits` | A limit item that matches `^[a-z]{2,16}$`, such as `core` | The hard limit for every user: a whole number, `unlimited` or `unset`. A negative `maxlogins` or `maxsyslogins` is `unlimited`, because `pam_limits` then sets no limit |
| `accounts` | None | One line for each account of `/etc/passwd`, with 15 fields. "The account and login files" lists them. A file with no account exits 1 |
| `groups` | None | `<name> <GID> <members>` for each group of `/etc/group`. The members are separated by commas, and `-` stands for none. A file with no group exits 1 |
| `shells` | None | The path of each line of `/etc/shells`, or `none` |
| `root_path` | None | `<folder> <type> <mode> <owner> <group>` for each folder of root's `PATH`. The type is `directory`, or another file type such as `file`. It is `relative` for a folder that does not start with `/`, and the last three fields are then `-`. It is `absent` for a folder that does not exist. The last three fields are those of the first folder on the way that another user can change, or else of the entry or the nearest folder above it |
| `shell_settings` | None | Three lines: `umask_system <value> -`, `umask_root <value> -` and `tmout <value> <readonly or not-readonly>`. The value is a number, or `unset` when no file sets it. When the helper cannot tell a value, the fact exits 1 and names the file and the line. A helper of the previous release prints `other` for such a value |
| `sudo_defaults` | None | `<name> <value> <scope>` for each `Defaults` setting of sudo, one per line and sorted, or `none` |
| `sudo_rules` | None | `<file> <users> <run-as> <tags> <command>` for each command of each sudo rule, one per line in the order that sudo reads them, or `none` |
| `package_versions` | None | `<name> <architecture> <version> <source> <source version> <state>` for each installed or partly installed package, one per line, sorted by name and then architecture. "The package facts" gives the fields |
| `apt_sources` | None | `<type> <URI> <suite> <components>` for each enabled package source, one per line in the order in which apt reads them, or `none` |
| `apt_sources_unsigned` | None | `<option> <type> <URI> <suite> <components>` for each enabled package source with the option `trusted` or `allow-insecure` set to yes, one per line in the same order, or `none` |
| `scan` | 0 to 16 paths to leave out, each matching `^/[A-Za-z0-9._/-]{1,200}$`, without `..` and without a `/` at the end | One line for each file or folder that belongs to a class, such as `setuid`, then a count and a checksum for each class, then the left-out mounts with their count, then `complete` or `incomplete <reason>`. "The scan of the file systems" gives the lines |
| `sysctl` | A kernel setting that matches `^[a-z0-9_]+(\.[a-z0-9_-]+){1,6}$`, such as `net.ipv4.ip_forward`. A key that ends in `.tcp_fastopen_key` or `.stable_secret` is refused, because its value is a secret | The running value on one line, `empty` for a value with no text, or `absent` when the kernel has no such setting |
| `sysctl_persisted` | The same | The value that `systemd-sysctl` sets at boot, `empty` for a value with no text, or `unset` when no file sets the key |
| `kernel_release` | None | The release of the running kernel, such as `6.8.0-155-generic` |
| `kernel_cmdline` | `apparmor`, `audit`, `audit_backlog_limit` or `security` | The value of the boot parameter, `present` for one without a value, or `absent` |
| `kmod` | The name of a kernel module that matches `^[a-z0-9_-]{1,56}$`, such as `usb-storage` | `<loaded or not-loaded> <loadable, disabled or absent>`, such as `not-loaded disabled` |
| `grub_password` | None | `set` when GRUB asks for a password, else `unset` |
| `banner` | `issue`, `issue_net` or `motd` | `os-info` when the text tells the version of the system, `no-os-info` when it does not, or `absent` when there is no such file |
| `apparmor` | None | `disabled`, or `enabled <enforce> <complain> <unconfined>`, such as `enabled 23 4 0`: the profiles in enforce mode, the profiles in complain mode, and the processes that have a profile and run without it |
| `apt_setting` | `APT::Get::AllowUnauthenticated`, `APT::Periodic::Enable`, `APT::Periodic::Unattended-Upgrade`, `Acquire::AllowInsecureRepositories` or `Unattended-Upgrade::Remove-Unused-Dependencies` | `true` or `false`, for `APT::Periodic::Enable` a whole number or a word of letters, for `APT::Periodic::Unattended-Upgrade` the number of days or `always`, or `unset` |
| `mount` | A mount id: `dev_shm`, `home`, `tmp`, `var`, `var_log`, `var_log_audit` or `var_tmp` | `<file system type> <options>` of the mount at the folder, such as `tmpfs rw,nosuid,nodev` for `/dev/shm`, or `not-separate` when the folder is no mount point |
| `mount_persisted` | A mount id, as for `mount` | The options that the next boot mounts the folder with, such as `defaults,nodev`, or `none` when the boot mounts nothing there |
| `audit_status` | None | `<enabled flag> <failure flag> <backlog limit>` of `auditctl -s`, such as `1 1 8192`, or `not-installed` when `/sbin/auditctl` does not exist. The enabled flag `2` means that the rules are locked until a reboot |
| `audit_ruleset` | An audit ruleset, such as `time-change` or `sudoers`: a name of `AUDIT_RULES` in [crates/protocol/src/tables.rs](../crates/protocol/src/tables.rs) | `complete` when the kernel has every rule of the ruleset, or `missing <n>` with the number of rules that it lacks |
| `audit_ruleset_persisted` | An audit ruleset, as for `audit_ruleset` | The same for the rule files that the next boot loads |
| `time_sync` | None | `ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>`: a time service is on, the clock is synchronised, and the hardware clock keeps local time |

`file_meta`, `glob_meta` and `sshd_host_keys` print the metadata of files, never their content:

*   The type is `file`, `directory`, `link`, `fifo`, `socket`, `char-device`, `block-device` or `unknown`. The helper does not follow a link at the end of a path. It prints the link itself, as for `/bin`.
*   The mode has four octal digits, such as `0640` or `4755`.
*   The owner and the group are names. An id with no name prints as its number.
*   Some bytes of a path or a name print as a backslash and three octal digits. These are the space (`\040`), the backslash (`\134`) and each byte that is not printable ASCII.
*   In the name of an owner or a group, bytes that are not valid UTF-8 print as `\357\277\275`. Two names that differ only in such bytes print alike. Two paths never do.
*   A path that does not exist is `absent`. `sshd_host_keys` leaves out a missing key, because `sshd -T` also lists default keys that do not exist. When the helper cannot read a path or a folder, the fact exits 1.
*   The output of `glob_meta` is at most 256 KiB, which is about 1,600 journal files. A longer value exits 1.

The path of a journal file holds the machine id of the target, as in `/var/log/journal/<machine id>/system.journal`. So the output of `glob_meta journal_dirs` and `glob_meta journal_files` holds it too. The machine id is no credential.

`account_state` is `locked` only when the account is password-locked and expired. Password-locked means that field 2 of the account's line in `/etc/shadow` starts with `!` or `*`, which `passwd -S` shows as `L`. Expired means that field 8 of that line is 1 or more and that today's day number has reached it. Any other state of an existing account is `unlocked`, so a half-locked account is still a finding.

An empty field 8 means never, and the helper reads `0` as never too. `pam_unix` refuses a login for `0`, but shadow(5) says that `0` can mean never. The helper thus errs toward a finding. When the helper cannot read field 8, `account_state` exits 1.

A service whose unit file was deleted while it runs gives `- active` for `unit`, and never `not-found`. So a deleted file does not hide a running service.

`ssh_password_login` is `enabled` when SSH takes the account password: `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` with `UsePAM yes`, where PAM asks for the password. Each counts globally or in a `Match` block. The old names `ChallengeResponseAuthentication` and `SKeyAuthentication` count as `KbdInteractiveAuthentication` in a `Match` block. The fact exits 1 when the files include each other too often or too deeply, and so does `sshd_match_keywords`.

The value of an environment variable or a command can hold a credential, so `sshd_option` prints `set` in place of the value of the five keywords that its table row names. It exits 1 when `sshd -T` prints no `port` line, or a line of the keyword with no value. `sshd -T` does not apply a `Match` block, except `Match all`.

A check reads the words `unset`, `absent` and `not-found` as not set. When a value is one of these words, such as in `AllowGroups absent`, `sshd_option` exits 1. The five keywords give `set` for these words. For `allowusers`, `allowgroups`, `denyusers` and `denygroups`, it exits 1 for the word `none` too. There, `none` is the name of a user or a group.

`sshd_match_keywords` prints no value and no condition of a `Match` line. For an old name, it prints the name of newer OpenSSH releases, on every release. `ChallengeResponseAuthentication` and `SKeyAuthentication` give `kbdinteractiveauthentication`, `PubkeyAcceptedKeyTypes` gives `pubkeyacceptedalgorithms`, and `HostbasedAcceptedKeyTypes` gives `hostbasedacceptedalgorithms`. On Ubuntu 20.04 and Debian 11, `sshd -T` still prints the old names of the last two. When an `Include` line stands inside a `Match` block, the fact exits 1, although `sshd` accepts the line.

`ssh_password_login` and `sshd_match_keywords` exit 1 when the helper cannot read a folder that an `Include` pattern goes through. They also exit 1 for a pattern that `sshd` can read in another way than the helper. Examples are a backslash, a set such as `[^a]` and the class `[[:alnum:]]`. A path in single quotes has the same result.

The firewall part of `listening` reads `nft list ruleset` for the address families that the listener serves. A table with `flags dormant` filters nothing and does not count. An input chain of the type `nat` does not count either. The kernel does not send every new connection through it. The value says which source addresses the rules let in to the port:

*   `blocked`: an input chain with `policy drop` has no accept rule for the port.
*   `restricted`: the accept rules for the port together let in some source addresses and not all.
*   `allowed`: every other case. Two accept rules that each let in half of all addresses give this value. So does an accept rule for a set with the element `*`.

A rule that hands the packet to a program, such as `queue`, counts as an accept rule, because the program can let the packet in. A `ct state` verdict map that accepts only `established` and `related` does not count as one. A rule limited to one address family by an `ip` or `ip6` header match, such as `ip6 saddr`, counts only for that family. When the helper is unsure, it reports `allowed`.

While another program replaces the ruleset, `nft list ruleset` can show an input chain for a moment without its `policy drop`. So the helper reads the ruleset a second time when the first read gives `allowed`, and prints the result of the second. For the other facts, it does this only when the ruleset is unclear or the first read gives one of the values in the list below. During a load, `firewall_input` can give the policy `accept` by mistake.

`firewall_input` describes all the rules for incoming traffic, except those in an input chain of the type `nat`:

*   The policy is `drop` when IPv4 and IPv6 each have an input chain with `policy drop` that no accept rule opens to all traffic. Accept rules count together, so two rules that each accept a different half of the ports open the chain. An accept rule for all traffic of one interface other than `lo`, such as a VPN interface, opens the chain. firewalld gives `accept`, because its chain ends in a reject.
*   The loopback guard is `yes` when the firewall drops packets with a loopback source address that come from another interface than `lo`.
*   The SSH limit is `yes` when ufw limits every new connection to TCP port 22, as `ufw limit 22/tcp` does. A limit for one source or one interface gives `no`.

When the helper is unsure, it reports `accept` or `no`. Rules that ufw loads through `iptables-legacy` are not in `nft list ruleset`, so the helper does not see them. On Debian 12 and Ubuntu 22.04, the extension files of iptables can be missing. `nft` then prints a rule with the iptables target `NFQUEUE` without that target. The helper reads it as a rule that only counts packets. "Firewall values" in [docs/designs/check_library.md](../docs/designs/check_library.md) defines each value.

The work of reading one ruleset has a limit, so that no ruleset keeps the helper busy for long. A ruleset of more than 8 MB is always over the limit.

`nft list ruleset` prints names, comments and log prefixes as they are. A quote or a line end in one of them, or a comma, a blank or a brace in a name, can make a rule look like another rule. The helper compares the listing with `nft -j list ruleset`, which marks a quote and a line end and puts each name in quotes. If it cannot be sure where a name or a text ends, the ruleset is unclear. It is also unclear when `nft -j list ruleset` does not agree with the text, although the rules did not change. Before nftables 1.1.3, a table with `flags dormant` can also make it unclear.

For a ruleset that is over the limit or unclear, the helper reports these values:

*   `listening`: `allowed`
*   `firewall_input`: `mixed accept no no`
*   `seawall_tables`: `missing` for every table
*   `listening_ports`: `no` as the last word of each line

So a loaded table is `missing` there too. The manager is `mixed` also on a target with one manager. Before you restart the unit or reverse a plan, read "A table with a file that is not loaded". It also says how to find the cause.

The fix of the check `management-port-public` does not work on such a target. `apply` loads its table and reads `listening`, which is still `allowed`. So it removes the table again and exits 1 with `firewall=allowed after the step`. Find the cause first, then make a new plan.

systemd opens the port of a socket unit in the control group of that unit. For this, it loads a BPF program into the kernel, and some containers refuse that. systemd then opens the port in its own control group, and the unit in `listening_ports` is `init.scope`. `firewall-unexpected-listener` then gives a false finding for such a port, also for port 22 of Ubuntu 24.04.

The kernel owns the socket of WireGuard, and its unit in `listening_ports` is the one that made it. The check `firewall-unexpected-listener` does not find the port when that unit is `systemd-networkd.service`, or `networking.service` while it has a control group. The check expects both units.

The two sudo facts read `/etc/sudoers` and every file that it includes. The helper reads the files itself, puts their text in the place of each include line, and gives the whole text to `cvtsudoers`.

It reads an include line only when the line has one of the words `@include`, `@includedir`, `#include` and `#includedir`, blanks, and an absolute path. The path has only letters, digits and the characters `_`, `.`, `/` and `-`, and it is `/etc/sudoers.d` or a file directly in it. Every other include line makes both facts exit 1. Examples are a relative path, `%h`, a path in quotes and a comment after the path. A file that cannot be read makes both facts exit 1 too, and so does a file that includes itself.

Some bytes of a name or a path print as a backslash and three octal digits. These are the space (`\040`), the backslash (`\134`) and each byte that is not printable ASCII. A byte that is not valid UTF-8 prints as its own escape, such as `\377`. In `<users>` and `<run-as>`, a comma inside a name prints as `\054`. In `<run-as>`, a parenthesis or a colon inside a name prints as `\050`, `\051` or `\072`.

The fields of `sudo_defaults`:

*   `<name>`: the setting, with `!` in front when it is negated, such as `!use_pty`.
*   `<value>`: `-` for a flag or a negated setting, and `set` for a setting with a value, because a value can hold a secret. The helper prints the value of two settings only. `logfile` gives its path, or `set` when it is no absolute path. `timestamp_timeout` gives a whole number of minutes, rounded away from zero.
*   `<scope>`: `all`, or `user`, `host`, `runas` or `command` for a setting that holds only for some of them. An entry of `authenticate`, `exempt_group`, `logfile`, `timestamp_timeout` or `use_pty` does not show when a later one replaces it. That is a later entry with the same scope and list, or a later entry for `all` after one for `user`, `host` or `runas`. When sudo does not take the form of the later entry, such as `use_pty=1`, both show.

The fields of `sudo_rules`:

*   `<file>`: `/etc/sudoers.d/<name>` for a rule of a drop-in or of a file that the drop-in includes, and `/etc/sudoers` for every other rule. Seawall installs no rule. A rule in `/etc/sudoers.d/seawall` is from an earlier version, and "Replace an earlier helper" removes it.
*   `<users>`: the user list with its aliases expanded. `%!sudo` means everyone outside the group `sudo`.
*   `<run-as>`: `<users>`, `<users>:<groups>` or `:<groups>`. It is `-` when the rule names none, which means the default run-as user. That user is root, unless the setting `runas_default` names another one. It is `()` when the rule allows only the users themselves.
*   `<tags>`: words such as `NOPASSWD` with commas between them, or `-`.
*   `<command>`: the command without its arguments, because they can hold a secret. `!` in front refuses the command.

The sudo facts have these limits:

*   Rules that sudo reads from LDAP or SSSD do not show.
*   A rule for another host and an expired rule show like every other rule.
*   sudo ignores a sudoers file with a wrong owner or mode, but its rules and settings show.
*   A syntax error in any sudoers file makes both facts exit 1.
*   Both facts can exit 1 for a name or a command argument that ends in a backslash or a comma, and for a `^...$` pattern with `\\$`. `cvtsudoers` prints these in a form that has two readings.

The exit code tells the result:

*   0: the helper printed the fact.
*   1: the helper cannot read the fact, for example because a command failed or printed an unexpected form. It prints one line with the reason on stderr and never guesses a value.
*   64: the helper refused the input: no mode, an unknown mode, an unknown fact, a wrong number of arguments or an argument that breaks its rule. It prints one line with the reason on stderr and runs no command.
*   4: only over SSH, when the answer was cut. The fact is unknown ("The way in").

The helper reads each fact with these commands. The names of units, programs and files are those of Debian and Ubuntu. "The names in the Red Hat family" below gives the other ones.

| Fact | Command |
| --- | --- |
| `ssh_password_login` | `sshd -T` and its `passwordauthentication` line, then `/etc/ssh/sshd_config` and its `Include` files, read for `Match` blocks |
| `account_state <name>` | `getent passwd <name>` (exit 2 is `absent`), then the line of the account in `/etc/shadow`: field 2, the password, and field 8, the expiry date |
| `listening <port>` | `ss -Hltn`, field 4, then `nft list ruleset`. For `blocked` and `restricted`, also `nft -j list ruleset`. When the firewall part is `allowed` or the ruleset is unclear, the same a second time |
| `package_version <name>` | `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>` |
| `helper_checksum` | The SHA-256 of `/usr/local/sbin/seawall-helper` |
| `parts` | For each socket of a part, whether `seawall-<name>.socket` and `seawall-<name>@.service` in `/etc/systemd/system/` are files, and whether the link in `/etc/systemd/system/sockets.target.wants/` is there |
| `pending` | The names in the folders `ssh`, `account` and `firewall` of `/var/lib/seawall-pending/`. For a folder that is missing, whether the folder of the same name in `/var/lib/seawall-target/` exists. Then `systemctl list-units --all --plain --no-legend --no-pager --type=timer 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'` |
| `os_release` | `/etc/os-release` |
| `approver_keys` | `/etc/seawall-target/approvers`, opened with no link on its path |
| `nonce <nonce>` | The entry of that name in `ssh/signed/`, `account/signed/` and `firewall/signed/` of `/var/lib/seawall-target/`, then the lock on `/var/lib/seawall-target/.lock`. It tries the lock once and never waits. It runs no command |
| `sshd_option <keyword>` | `sshd -T` |
| `sshd_host_keys` | `sshd -T`, then the same as for `file_meta` for each path of its `hostkey` lines |
| `sshd_match_keywords` | `/etc/ssh/sshd_config` and its `Include` files. It runs no command |
| `listening_ports` | `ss -Hlntu --cgroup`, again when a name is missing, at most 3 times in all, then `nft list ruleset` and `nft -j list ruleset`. When `ss` does not know `--cgroup`, `ss -Hlntu` |
| `firewall_input` | `nft list ruleset` and `nft -j list ruleset` |
| `seawall_tables` | The names in `/etc/seawall-target/nftables/`, opened with no link on its path, then `nft list ruleset` and `nft -j list ruleset` when the folder holds a table file |
| `unit <unit>` | `systemctl show --no-pager -p LoadState,UnitFileState,ActiveState -- <unit>` |
| `active_units` | `systemctl show --no-pager -p Id,Type,ActiveState,SubState,NRestarts --type=service --state=active,reloading,refreshing,activating,failed '*'` |
| `file_meta <path id>` | For `aide_db`, first `/etc/default/aide` and the configuration of AIDE, because they name the database. The system call `lstat` on the path, then `getent passwd <uid>` and `getent group <gid>` for the names (exit 2 gives the number) |
| `glob_meta <glob id>` | The folders of the patterns, then the same for each match. The helper looks up each id once |
| `config_value <file id> <key>` | The files of the file id, in the table in "Configuration files", with their drop-ins and the files that they include. For `auditd write_logs`, also the files of `plugin_dir` when auditd writes no file. For `aide`, when its main file exists, also `dpkg-query -W -f='${db:Status-Status} ${Version}\n' aide` |
| `pam_stack <service>` | `/etc/pam.d/<service>`, else `/usr/lib/pam.d/<service>`, and the files that it includes |
| `limits <item>` | `/etc/security/limits.conf`, then `/etc/security/limits.d/*.conf` |
| `accounts` | `/etc/passwd`, `/etc/shadow` and `/etc/group`, `UID_MIN` in `/etc/login.defs`, and the owner and mode of each home folder |
| `groups` | `/etc/group` |
| `shells` | `/etc/shells` |
| `root_path` | `ENV_SUPATH` in `/etc/login.defs`, `PATH` in `/etc/environment`, the names in `/etc/passwd` and `/etc/group`, and the owner and mode of each folder from `/` to each entry. Also the links on the way |
| `shell_settings` | `/etc/profile` and the first of `.bash_profile`, `.bash_login` and `.profile` in `/root`. Also `/etc/bash.bashrc`, `/etc/profile.d/*.sh`, and `.bash_profile`, `.bash_login`, `.profile`, `.bashrc` and `.bash_aliases` in `/root`, each only when a command of the login sources it. For `/etc/byobu/autolaunch`, only whether it exists. For root's own `.bash_completion` and `.config/bash_completion`, only whether they are empty. When a command of the login sources the package `bash-completion` and the package is installed, also the files of `/etc/bash_completion.d` and `/usr/etc/bash_completion.d` |
| `sudo_defaults` | `/etc/sudoers` and the files that it includes, then `cvtsudoers -c '' -f sudoers` with their text as its input |
| `sudo_rules` | The same, the same command with `-e`, which expands the aliases, and the first one again for the text of each file of `/etc/sudoers.d/` that sudo reads |
| `package_versions` | The numbered files of `/var/lib/dpkg/updates/`, then `/var/lib/dpkg/status`. It runs no command |
| `apt_sources` | `/etc/apt/sources.list`, then the `*.list` and `*.sources` files of `/etc/apt/sources.list.d/`. It runs no command |
| `apt_sources_unsigned` | The same files. It runs no command |
| `scan` | The names, types, modes and owners in the local file systems. It opens folders, and never the files that it finds. Also `/proc/self/mountinfo`, `/proc/1/mountinfo`, `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, and the `.list` and `.md5sums` files of `/var/lib/dpkg/info/` with `/var/lib/dpkg/diversions`. It runs `ionice -c 3 -p <its own process id>`, `getent passwd <uid>` and `getent group <gid>` for an id with no name in the two files, and `dpkg --verify <package>` for each package with a setuid file |
| `sysctl <key>` | The file of the key in `/proc/sys/`, such as `/proc/sys/net/ipv4/ip_forward` |
| `sysctl_persisted <key>` | The `*.conf` files of `/etc/sysctl.d/`, `/run/sysctl.d/`, `/usr/local/lib/sysctl.d/`, `/usr/lib/sysctl.d/` and `/lib/sysctl.d/`. It runs no command |
| `kernel_release` | The system call `uname` |
| `kernel_cmdline <parameter>` | `/proc/cmdline` |
| `kmod <module>` | `/proc/modules`, then `modprobe -n -v --show-depends -- <module>`, which loads nothing. When `modprobe` finds no such module, whether `/lib/modules/<kernel release>/modules.dep.bin` exists |
| `grub_password` | `/boot/grub/grub.cfg` |
| `banner <banner id>` | `/etc/issue`, `/etc/issue.net` or `/etc/motd` |
| `apparmor` | `/sys/module/apparmor/parameters/enabled`, then `aa-status` when it holds `Y` |
| `apt_setting <key>` | `apt-config dump <key>` |
| `mount <mount id>` | `findmnt -rn -o ID,PARENT,TARGET,FSTYPE,OPTIONS` |
| `mount_persisted <mount id>` | `systemctl show --no-pager -p LoadState,FragmentPath,UnitFileState,NeedDaemonReload,WantedBy,RequiredBy -- <mount unit>`, then `systemctl cat --no-pager -- <mount unit>` when the boot starts the unit. It also reads `/etc/fstab` and looks for a unit file that systemd has not read. For `dev_shm`, only `/etc/fstab` |
| `audit_status` | Whether `/sbin/auditctl` exists, then `auditctl -s` |
| `audit_ruleset <ruleset>` | `auditctl -l` |
| `audit_ruleset_persisted <ruleset>` | The `*.rules` files of `/etc/audit/rules.d/`. It runs no command |
| `time_sync` | `timedatectl show` |

Debian and Ubuntu use nftables as the firewall tool. On Ubuntu 22.04 and 24.04, and on Debian with `ufw` installed, an enabled `ufw` writes its rules through `iptables-nft`. `nft list ruleset` shows them as the tables `ip filter` and `ip6 filter`, and the helper reads them there.

When another program changes the rules while `nft` lists them, the listing can fail or miss rules. The helper then lists the rules again, at most 10 times for each read. The new tries of one call take about 5 seconds together at most, so a slow listing gets fewer tries. When the last try fails too, the fact exits 1. The line names the command that failed, `nft list ruleset` or `nft -j list ruleset`:

```text
seawall-helper: cannot read listening: nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)
```

After the exit code comes the error text of `nft`, when it printed one. The line then ends with the number of tries only. With an error text, solve that error first. Without one, look for a program that changes the rules all the time, and read the fact again.

Three other texts can stand in place of the exit code:

*   `a table is listed twice`: the last listing was wrong. Look for a program that changes the rules all the time.
*   `the rules changed during each of 10 tries`: `nft list ruleset` and `nft -j list ruleset` never showed the same rules. Look for a program that changes the rules all the time.
*   `ended by a signal`: something stopped `nft`. Look in the system journal for the reason, such as a lack of memory.

When `nft` is missing, the helper tries only once, and the line ends with the system's error.

`ssh_password_login`, `sshd_option` and `sshd_host_keys` run `sshd -T`, which as root needs the folder `/run/sshd` that the `ssh` service creates. When `ssh` is not running, the three facts exit 1 for `seawall-helper inspect` as root. Through the socket they give the value, because `sshd -T` needs the folder only as root. The same holds when every host key has a mode that `sshd` refuses. `sshd_match_keywords` does not run `sshd`.

### The names in the Red Hat family

RHEL, Rocky Linux and AlmaLinux have other names for some units, programs and files. The helper knows these names, but the steps of this guide do not hold there. It takes the family from the `ID` line of `/etc/os-release`. Another distribution gets the names of Debian.

| Fact | Debian and Ubuntu | Red Hat family |
| --- | --- | --- |
| `grub_password` | `/boot/grub/grub.cfg` | `/boot/grub2/grub.cfg`, then `/boot/grub2/user.cfg` when the first file uses its password |
| `shell_settings` | `/etc/bash.bashrc` | `/etc/bashrc` |
| `config_value chrony <key>` | `/etc/chrony/chrony.conf` | `/etc/chrony.conf` |
| `config_value aide <key>` | `/etc/aide/aide.conf` | `/etc/aide.conf` |
| `unit <unit>` | Any unit | Only a unit in the list `UNITS` of [crates/protocol/src/names.rs](../crates/protocol/src/names.rs), by its name there, such as `sshd.service` |

That file has every name that differs, also the paths that `file_meta` and `glob_meta` read.

When the system has no name for what a fact reads, the fact exits 1 and never says `absent`:

```text
seawall-helper: cannot read unit: this system has no known name for cron.service
```

This happens in three cases:

*   The Red Hat family does not have what the fact reads. An example is the package sources of apt. `package_version` and `apt_setting` give another reason there, such as `dpkg-query failed`, because that family does not have their program.
*   In the Red Hat family, `unit` gets a name that is not in its list, such as `cron.service`.
*   `/etc/os-release` cannot be read, or its `ID` line is missing, repeated or malformed. The helper then knows only the names that both families share. `apply` also exits 1, and the signed plan stays unused. The service of the firewall fix reads `/usr/lib/os-release`, the file that the link `/etc/os-release` points to. Repair the file, then run the command again.

### Configuration files

`config_value` reads only the keys of this table. The helper refuses any other file id or key with exit 64.

| File id | Main file | Keys |
| --- | --- | --- |
| `login_defs` | `/etc/login.defs` | `ENCRYPT_METHOD`, `PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`, `UMASK` |
| `useradd_defaults` | `/etc/default/useradd` | `INACTIVE` |
| `pwquality` | `/etc/security/pwquality.conf` | `minlen`, `minclass`, `dcredit`, `ucredit`, `lcredit`, `ocredit`, `dictcheck`, `difok`, `enforcing`, `maxrepeat`, `maxsequence`, `enforce_for_root` |
| `faillock` | `/etc/security/faillock.conf` | `deny`, `audit`, `fail_interval`, `even_deny_root`, `unlock_time` |
| `journald` | `/etc/systemd/journald.conf` | `Storage`, `Compress`, `ForwardToSyslog` |
| `coredump` | `/etc/systemd/coredump.conf` | `Storage` |
| `timesyncd` | `/etc/systemd/timesyncd.conf` | `NTP` |
| `chrony` | `/etc/chrony/chrony.conf` | `server`, `user`, `maxpoll` |
| `auditd` | `/etc/audit/auditd.conf` | `admin_space_left`, `admin_space_left_action`, `disk_error_action`, `disk_full_action`, `local_events`, `log_file`, `max_log_file`, `max_log_file_action`, `num_logs`, `space_left`, `space_left_action`, `write_logs` |
| `rsyslog` | `/etc/rsyslog.conf` | `$FileCreateMode`, `input_imtcp`, `input_imudp`, `input_imptcp`, `input_imrelp`, `input_imgssapi`, `input_imdtls`, `input_imczmq`, `action_forward` |
| `ssh_client` | `/etc/ssh/ssh_config` | `Ciphers`, `MACs` |
| `aide` | `/etc/aide/aide.conf` | `/usr/sbin/auditctl` |
| `journal_upload` | `/etc/systemd/journal-upload.conf` | `URL` |

When the main file does not exist, the helper reads it as empty. A key is then `unset`, unless a drop-in sets it. When the helper cannot read a file that exists, the fact exits 1. It also exits 1 when the program refuses the value.

The four systemd files can also be in `/run/systemd`, `/usr/local/lib/systemd` or `/usr/lib/systemd`. The helper reads them and their drop-ins in the order of `systemd-analyze cat-config`.

Rules for single keys:

*   A value in `/etc/security/pwquality.conf` beats the same key in `/etc/security/pwquality.conf.d/`. The PAM module reads the main file last.
*   `$FileCreateMode` is the mode of the log files that `rsyslog` creates. The fact reads the `$FileCreateMode` lines and the `fileCreateMode` of each `action(type="omfile")` and of `module(load="builtin:omfile")`. A file that no line covers has the default mode, `0644`. When the files have several modes, the fact combines them, and each permission that one of them gives is in the result. The fact prints `unset` when `rsyslog` creates no log file, also when there is a `$FileCreateMode` line.
*   A `$FileCreateMode` line counts only when a file action of the old syntax, such as `*.* /var/log/all.log`, uses it. Each such action uses the last line before it. When an action rotates its file by size, the mode at the end of the configuration counts too.
*   The `input_` keys say whether `rsyslog` has a network input of the module that the key names. `action_forward` says whether it forwards through the module `omfwd` or `omrelp`. These keys print `present` or `unset`, never a host name.
*   `write_logs` of `auditd` is `yes`, `sent`, `no` or `unset`. With `sent`, auditd writes no file, and at least one active plugin has settings that auditd accepts. With `no`, auditd writes no file, and there is no such plugin. `log_format = nolog` counts as `write_logs = no`.
*   When auditd writes no file, it does not use its settings for the disk. `log_file`, `max_log_file_action`, `space_left`, `space_left_action`, `admin_space_left`, `admin_space_left_action`, `disk_full_action` and `disk_error_action` then print `unused`.
*   `Ciphers` and `MACs` can start with `+`, `^` or `-`, which changes the default list of `ssh`. The word `default` stands for that list. `+a` prints as `default,a`, `^a` as `a,default` and `-a` as `default,-a`.

A configuration file can hold a password or a token, and the helper never prints one. Of `URL`, only the scheme, the host and the port print. The user, the password, the path and the query print as `<blanked>`. With a `/`, `?` or `#` between the scheme and the last `@`, the helper cannot tell where the host is. It then prints only the scheme and `<blanked>`.

In `pam_stack`, only known arguments print, such as `nullok` or `remember=5`. Any other argument prints as `<blanked>`. A hash word of `pam_unix.so` prints as the module reads it, and so does a number of `pam_unix.so` or `pam_faillock.so`. So `desX` prints as `des`, `remember=5x` as `remember=5`, `fail_interval=60s` as `fail_interval=60`, and `unlock_time=never` as `unlock_time=0`. The arguments are one field, with commas between them. A `-` stands for no argument:

```text
auth [success=1,default=ignore] pam_unix.so nullok
auth requisite pam_deny.so -
```

When an included PAM file is missing, or a file has a rule that PAM cannot use, `pam_stack` exits 1.

### The account and login files

`accounts`, `groups`, `shells`, `root_path` and `shell_settings` read files and run no program. They see the local files only, so an account from LDAP or another name service is not in them.

Each line of `accounts` has these fields:

| Field | Value |
| --- | --- |
| 1 to 3 | The name, the UID and the GID |
| 4 | The login shell. `/bin/sh` for an empty field, as the login programs read it |
| 5 | The password: `empty`, `locked`, `set`, or `in-passwd` when `/etc/passwd` itself holds a hash. The helper never prints the hash |
| 6 to 10 | The minimum age, the maximum age, the warning, the inactive days and the expiry date of `/etc/shadow`. `-1` for an empty field |
| 11 | `yes` when the date of the last password change is after today, else `no` |
| 12 | `yes` when `/etc/group` has the GID, else `no` |
| 13 | The mode of the home folder in four octal digits, `absent`, `closed` when it is in a folder that the check service cannot open, `not-mounted` when it is behind an automount that is not mounted, or `unreadable` when the helper cannot read it for another reason |
| 14 | `yes` when the UID is below `UID_MIN`, 1000 when no file sets it, else `no` |
| 15 | `yes` when the account owns its home folder, else `root` when root owns it. `no` for any other owner, and `-` when field 13 has no mode |

An account with `x` in `/etc/passwd` and no line in `/etc/shadow` is `locked`, because no password matches it, although `passwd -S` shows `P`. A home field that does not start with `/` counts as `absent`.

A name, a path or a shell can hold a space, a backslash or a byte that is not printable ASCII. Each prints as a backslash and three octal digits, such as `\040` for a space. So every line has the same number of fields.

These facts exit 1 when:

*   `/etc/passwd`, `/etc/shadow` or `/etc/group` is missing, for a fact that reads it.
*   A line of one of these files has an unexpected form. Examples are a missing field and an NIS entry that starts with `+`. Empty lines and lines that start with `#` are skipped.
*   One of the other files exists, but the helper cannot read it. A missing one counts as empty.
*   `UID_MIN` is not a decimal number, or starts with a zero, for `accounts`.
*   A line of `/etc/environment` ends in a backslash, for `root_path`. Debian and Ubuntu join such a line to the next one in different ways.
*   The helper cannot read the owner and mode of a folder of `PATH`, or of a folder on the way to it, for `root_path`.
*   An entry of `PATH` leads through more than 40 links, for `root_path`.
*   The value is over 256 KiB for `accounts` or `groups`, or over 64 KiB for another fact.

An account can make its own home folder unreadable, with a FUSE mount that root cannot enter or a loop of links. `accounts` then prints `unreadable` for that account. The other lines do not change.

A home folder on a network mount that hangs blocks the helper until the mount answers. The caller's timeout ends the read, and a batch loses this fact and every later one. A home folder in `/etc/fstab` that is not mounted yet can print `absent`. With an automount, it prints `not-mounted`, and the helper does not start the mount.

When `/etc/login.defs` has no `ENV_SUPATH`, `root_path` lists the built-in folders of `su` and `login` instead: `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`. The programs of the two distributions differ, so the list holds the folders of all of them.

When the last `ENV_SUPATH` line has the name and no value, `root_path` prints `.` first. The folders that it lists without that line follow. `su` reads such a line as an empty `PATH`, which is the current folder. A `PATH` in `/etc/environment` replaces the empty one for a login through `su`. The line `.` is then about `/etc/login.defs` alone. To remove the line `.`, give `ENV_SUPATH` a value or delete its line.

Another user can own or write to a folder on the way to an entry of `PATH`. That user can replace what comes after it, and so the programs that root runs. So `root_path` looks at each folder from `/` to the entry. When it meets a link, it looks at the folder that holds the link, and goes on to the place that the link names. The last three fields are the mode, owner and group of the first folder that does not belong to `root`, or that its group or others can write to.

A folder with the sticky bit, such as `/tmp`, counts too. Another user cannot replace what belongs to `root` there, but can make an entry that is missing.

When every folder on the way belongs to `root`, and only `root` can write to it, the three fields are those of the entry itself. For an entry that does not exist, or that is a file, they are those of the nearest folder above it. The type stays the one of the entry after links: `directory`, `absent`, or another file type such as `file`.

An empty element of `PATH` prints `.`. The owner and the group of id 0 print as `root`, also when another name has id 0. An id with no name prints as a number, and so does another id that is named `root`. The fact does not read the `PATH` that `/etc/profile` or root's own files set.

`shell_settings` gives what an interactive login bash of root ends with, and runs nothing. It follows the commands of the login files in the order of bash, and goes into each file at the line that sources it:

*   `umask_system` and `tmout` come from `/etc/profile` and the files that it sources. A file that it does not source does not count. On Debian 13, `/etc/profile` skips some files of `/etc/profile.d`, and so does the helper. Both take only names of letters, digits, `_`, `-` and `.`.
*   `umask_root` is the umask after those files and root's profile. The profile is the first of `.bash_profile`, `.bash_login` and `.profile`.
*   A umask prints as three octal digits.
*   `TMOUT` prints as a decimal number, and `0` means no timeout.

The helper does not evaluate shell code. It knows a closed list of lines:

*   `umask` with an octal number of one to four digits, at most `0777`.
*   `TMOUT=<seconds>`, alone or after `export`, `readonly`, `declare` or `typeset`. The last two take the options `-r` and `-x`. `readonly TMOUT`, `export TMOUT` and `unset TMOUT` count too.
*   A source command, `.` or `source`, for one of the files that the table of commands above names for `shell_settings`. `~`, `$HOME` and `${HOME}` can stand for `/root`. A test of the same file can stand before it, as in `[ -f ~/.bashrc ] && . ~/.bashrc`, or around it with `if`. Only spaces and tabs can separate the words, so a line with a Windows line end is not on the list. These files do not count here: `/etc/byobu/autolaunch`, root's own `.bash_completion` and `.config/bash_completion`, and the files of `/etc/bash_completion.d` and `/usr/etc/bash_completion.d`. A line that sources one of them is on the list only when a package ships that line.
*   An assignment to one of the variables that the next list names, with plain text or values such as `$HOME`. It can stand alone or after `export`, `declare` or `typeset`. `unset` of such a variable counts too.
*   An assignment to `PATH`. A value that does not start with `$PATH:` can end the fact at a later shipped line, as the cases after these lists say.
*   `alias` with plain text. The name cannot be a command that the helper knows, and no part of it can be a word of a shipped command. So `alias run-parts=...` is not on the list.
*   Comments, and `echo`, `true`, `:`, `mesg`, `stty`, `clear`, `date`, `uptime`, `uname` and `hostname` with plain words.
*   The commands of the login files that Debian 11 to 13 and Ubuntu 20.04 to 26.04 ship, word for word. [login_forms.txt](../crates/protocol/src/parse/login_forms.txt) holds them.
*   The files that packages of these releases ship in `/etc/bash_completion.d`. The helper compares the SHA-256 of the whole file with the list in [completion_files.txt](../crates/protocol/src/parse/completion_files.txt). The name of the file does not count.

A line can set these variables:

*   `EDITOR`, `VISUAL`, `PAGER`, `MANPAGER`, `LESS`, `LESSCHARSET`, `LS_OPTIONS`, `LS_COLORS`, `GREP_COLORS`, `GCC_COLORS`, `CLICOLOR`, `COLORTERM`, `TERM` and `TZ`
*   `LANG`, `LANGUAGE`, `LC_ALL`, `LC_COLLATE`, `LC_CTYPE`, `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC` and `LC_TIME`
*   `HISTCONTROL`, `HISTFILESIZE`, `HISTIGNORE`, `HISTSIZE` and `HISTTIMEFORMAT`. `HISTFILE` is not on the list, because `HISTFILESIZE=0` empties the file that it names.
*   `http_proxy`, `https_proxy`, `ftp_proxy`, `all_proxy` and `no_proxy`, and the same names in capitals
*   `GOPATH`, `GOROOT`, `JAVA_HOME`, `KUBECONFIG`, `DEBIAN_FRONTEND`, `SYSTEMD_EDITOR`, `SYSTEMD_PAGER` and `NEEDRESTART_MODE`

Any other line can change every line after it. At the first one, the fact exits 1 with a line such as `seawall-helper: cannot read shell_settings: cannot tell: /etc/profile line 12`. The check then has the state `check_failed` and the reason `cannot_tell`. One such line ends all three values, so a line in root's `.bashrc` ends the check of `TMOUT` too.

The fact also ends this way in these cases:

*   A line changes `TMOUT` after `readonly TMOUT`, because bash then skips the rest of the login files.
*   Two files of `/etc/profile.d` set the same value in different ways. The language of the login decides which one comes last.
*   A line sets an alias, and a shipped file then reads a file of the package `bash-completion` or `byobu`. The alias can change what that file does. In `/etc/profile.d`, the two can stand in any order, because the language of the login decides the order of the files. The aliases `ll`, `la` and `l` of the shipped `.bashrc` do not count.
*   One of root's own files for `bash-completion` is not empty, and a shipped file reads it.
*   `bash-completion` reads a file of `/etc/bash_completion.d` or `/usr/etc/bash_completion.d` that is not on the list, and the file has a command. The place is the first line of the file that is neither empty nor a comment. When a package ships a new version of its file, the fact ends here until the list has that version.
*   `/etc/bash_completion.d` or `/usr/etc/bash_completion.d` has a file whose name has other characters than letters, digits, `_`, `-` and `.`. An entry whose name is not valid UTF-8 counts too, also a folder, because the helper cannot look it up. The place is then the shipped line that sources `bash-completion`. This case and the one before it leave out a file when every supported version of `bash-completion` skips its name. Examples of such names are `.a`, `Makefile`, `a.bak`, `a.dpkg-old` and `#a#`.
*   `/etc/byobu/autolaunch` exists, and a shipped file tests for it. `byobu` then starts another program at the login.
*   `/etc/profile` reads a file of `/etc/profile.d` whose name has other characters than letters, digits, `_`, `-` and `.`. The place is then the line of `/etc/profile`.
*   A value of `PATH` does not start with `$PATH:`, and a shipped line with `run-parts`, `dircolors` or `lesspipe` comes later. Another folder can then hold another program of that name. The place is then the shipped line. `PATH=$PATH:/opt/bin` keeps the value, and `PATH=/opt/bin:$PATH` does not.
*   A file of `/etc/profile.d` has a shipped command with `eval "$(`, such as `eval "$(dircolors)"`. Another file of the folder can change `PATH` before it. In the `.bashrc` of root, the same command keeps the value.
*   A shipped line looks for `/etc/profile.d/vte*.sh`, and a file with such a name exists. `/etc/bash.bashrc` of Ubuntu 26.04 has that line.
*   A file has a NUL character in a line. bash does not read a file with many of them.
*   The login files have more than 20,000 lines together, or source more than 256 files. The files of `/etc/bash_completion.d` and `/usr/etc/bash_completion.d` count toward the 256.

On Debian 13 and Ubuntu 26.04, `/etc/profile` calls the program `run-parts` to list `/etc/profile.d`. A program does not start when the variables of the shell are too large, and the login then skips the folder. So the fact also ends at that line in these cases:

*   The helper read more than 16 KiB of login files before it.
*   An earlier line gives a variable the value of another one, such as `export LESS=$PAGER`. `$HOME` does not count, and neither does one `$PATH` in a value of `PATH`.
*   An earlier line gives a variable a value with `~` and a name, such as `export LESS=~deploy`. The home folder of that account can have a path of any length. `~` alone, `~/` and `~:` do not count.
*   An earlier line is a shipped command with `dircolors`. Its output comes from `~/.dircolors`, which can have any size.

To get a value, change the line to one of the list, or move it out of the login files. If the place is a line that the distribution ships in that file, leave the line as it is. Change what the case names instead, such as the earlier line or the file.

For a place in `/etc/bash_completion.d` or `/usr/etc/bash_completion.d`, a change of that line does not help, because the helper compares the whole file. Move the file to `/usr/local/share/bash-completion/completions/<command>`, where `<command>` is the command that it completes. The login then does not read the file. `bash-completion` loads it when a person first completes that command.

A real login can still differ from `shell_settings` in these cases:

*   The shipped files source files of the packages `bash-completion` and `byobu`. The helper does not evaluate these files, and assumes that they change neither value.
*   Some known files of `/etc/bash_completion.d` source another file of their package below `/usr`, such as `/usr/lib/git-core/git-sh-prompt`. The helper does not read that file, and assumes that it changes neither value.
*   The shipped files run `dircolors`, `lesspipe` and `locale-check` with `eval`. The helper assumes that their output changes neither value.
*   The environment before the login, such as a `TMOUT` in `/etc/environment`, is not in these files.
*   A umask that PAM or the program of the login sets is not in these files.

A file that cannot be read ends the fact only when the login reads it. A folder, or a link to `/dev/null`, counts as an empty file, because bash continues after it. A named pipe, a socket or a link that loops ends the fact, unless the source command tests the file with `-f` first. bash then skips it. `bash-completion` makes this test for each file of its two folders. So the helper skips everything there that is not a regular file, unless its name is not valid UTF-8.

### The scan of the file systems

`scan` walks the local file systems once and lists the files that can weaken the server. A check can read one class of it, but no check of this version does. The classes print in this order:

| Line | A line for |
| --- | --- |
| `setuid <mode> <owner> <group> <package> <state> <path>` | A regular file with the setuid or setgid bit. The package is `none` for a file that no package has |
| `world_writable <mode> <owner> <group> <path>` | A regular file that everyone can write |
| `sticky_missing <mode> <owner> <group> <path>` | A folder that everyone can write, without the sticky bit |
| `unowned <uid> <gid> <path>` | A file, a folder or anything else whose owner or group has no name |
| `unresolved <uid> <gid> <path>` | The same, when a source of names gave no answer, so nobody knows whether the name exists |
| `log_file <mode> <owner> <group> <path>` | A regular file below `/var/log` with a wider mode than 0640, except `/var/log/wtmp`, `/var/log/btmp` and `/var/log/lastlog` |
| `system_program <mode> <owner> <group> <path>` | A regular file below `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin` that the group or others can write, or that root does not own |
| `system_library <mode> <owner> <group> <path>` | The same below `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64` and `/usr/local/lib` |
| `home_file <kind> <mode> <owner> <path>` | A file directly in a home folder. The kinds `netrc`, `rhosts`, `shosts` and `forward` have the names of their files. `dotfile_writable` is a start file of a shell, such as `.bashrc`, that everyone can write |
| `unread <path>` | A folder, a mount or a file that the scan did not read |

After its lines, each class has `count <class> <number>` and `sha256 <class> <checksum>`. Both cover every line of the class, also the ones that do not print. A path never has a space in it. The space prints as `\040`, the backslash as `\134`, and each byte that is not printable ASCII as a backslash and three octal digits.

The state of a setuid file is one of these:

*   `verified`: the file has the checksum of its package.
*   `modified`: the content of the file differs from its package.
*   `unknown`: the scan did not compare the file.

A file is `unknown` in these cases:

*   Its package is `none`.
*   Its package has no checksum for it, or dpkg diverts it.
*   `dpkg --verify` failed or took longer than 60 seconds.
*   The scan did not start `dpkg --verify`, because a file of the package is below a network mount and the call can hang.
*   The scan already compared the files of 64 packages.

The package is `none` for a file that no package has. Another mount can cover the path that a package lists, so that the file is only at a second path. The package is then `none` too, and the state is never `verified`. Before you take such a file for a foreign one, look for a mount over its first path.

A check for changed files that finds none is `not_checked` while a setuid file has the state `unknown`. One setuid file of your own, such as a program in `/usr/local/bin`, is enough for that.

The checksums come from the server itself. A person who is root there can change a file and its checksum, so `verified` does not prove that nobody broke in.

After the classes, `left_out <path>` names each mount that the scan did not look into, and `count left_out <number>` counts all of them. At most 64 of these lines print, with at most 8 KiB together. A check that finds nothing is still `clean`, and Seawall names these folders beside the result.

The last line is `complete`, or `incomplete` with a reason:

*   `deadline`: the scan did not end within 240 seconds. Leave out a large folder, such as `scan /srv/data`. For the checks, add it to `scan_exclude` of the target in the scope file, as [docs/install.md](../docs/install.md) says in "5. Write the scope file".
*   `unreadable`: there is an `unread` line.
*   `output_limit`: a class had too many bytes, so some of its lines did not print. A check of another class is not affected.

A class prints at most 2,000 lines. When it has more, the last line can still be `complete`, so compare the count with the lines. A check is never `clean` when a line of its class is missing.

A path is `unread` in cases such as these:

*   A local disk has a file system that the scan does not know.
*   Another mount covers a disk.
*   An automount has nothing mounted on it.
*   A FUSE mount is at the path.
*   A mount changed or ended during the scan.
*   The other programs of the server see another mount at the path than the scan does.
*   `/proc/1/mountinfo` cannot be read.
*   The path has more than 4,095 bytes, or a folder has too many names for the memory of the scan.

The scan reads mounts of the types `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `f2fs`, `zfs`, `tmpfs` and `vfat`, and the root file system whatever its type is. It leaves out network file systems, such as NFS, and images, such as those of snap. They have no `unread` line, and the section `left_out` names them. It does not name a mount in a path that you leave out, or one below a mount that it names. The scan does not look into kernel file systems either, such as `/proc`, `/sys` and `/dev`. It does not name them at these places, at `/run/rpc_pipefs`, or in the folders `/run/netns`, `/run/docker/netns` and `/run/snapd/ns`. At any other place it names them, because they can hide a folder. This includes a folder that the scan reads below `/dev`, `/proc` or `/sys`, such as one in `/dev/shm`. LXC, LXD, Incus and `systemd-nspawn` mount kernel file systems in a container, such as `/dev/pts` and `/dev/.lxc/proc`. The scan does not name these. It can name those of another container manager. The scan does not report an ordinary file in `/dev`. A FUSE mount outside `/proc` and `/sys`, such as a folder that `sshfs` mounts, has an `unread` line, because a user can hide local files below it.

Each line is about a path. A file can have two paths, for example when `/tmp` is a bind mount of a folder on another disk. A file with two hard links has two paths too. The scan prints a line for each path, and the count of the class counts both. When you leave out one path, the scan still prints the other. A program of a package shows that package under each path that a mount gives it. A second hard link shows `none`, unless a package lists it too.

A mount can show other owners than the disk has. The option `idmapped` in `/proc/self/mountinfo` marks such a mount. Compare the owners in both lines before you change a file.

Debian 13 has a `tmpfs` at `/tmp`. When you mount a disk over it, you cannot reach the files in the `tmpfs` by a path of the server. The scan does not name these files, also when it is `complete`. A container or a service with its own mounts can still use them. So can a program that had one of them open. The files come back when you unmount the disk. A restart removes them.

The scan opens nothing in a path that you leave out. But `dpkg --verify` opens the files of each package with a setuid file, also in such a path. Use the real path of a folder, and not a link to it. With a link, the scan still reads the files at the real path. A clean result names the link all the same. If the link leads to a home folder in another place, the files of that folder get no `home_file` line. The same is true for a link to the folder above it, such as `/home`. `readlink -f <path>` prints the real path.

The scan runs with the lowest priority for the processor and the disk. It does not look at a path below a network mount or an automount, because a server that is gone can hold it for ever. In two cases it can still hang: such a mount appears during the scan, or holds the programs or `/etc`. systemd then ends the call after 5 minutes, and the fact exits 1.

The fact also exits 1 in these cases:

*   `/etc/passwd`, `/etc/group` or the file lists of dpkg cannot be read, or one of them has an unexpected form.
*   The file lists of dpkg have more than 256 MiB together.
*   The system is not Debian or Ubuntu.
*   The service of the scan gave no whole answer within its time.

In a batch, the facts before a scan have 120 seconds together, so the scan keeps its 240 seconds. When a program that the check service runs itself hangs, such as `ss`, the scan is still lost. systemd then ends the check service after 440 seconds, and the tool stops waiting after 420. The facts that were finished before keep their values.

With the unit file of an earlier version, systemd ends the check service after 5 minutes. A slow scan is then lost, and its checks fail with `read_failed`. Install the new `seawall-check@.service` with step 4. "Replace an earlier helper" has that step too.

### The package facts

No check reads `package_versions` or `apt_sources` yet. `boot-apt-authenticated` reads `apt_sources_unsigned`. All three read files and run no program. In all three, some bytes of a field print as a backslash and three octal digits: the space (`\040`), the backslash (`\134`) and each byte that is not printable ASCII.

A line of `package_versions` is, for example, `bash arm64 5.2.15-2+b10 bash 5.2.15-2 installed`. Its fields are:

*   `<name>`, `<architecture>` and `<version>`: those of the package. The version is `-` when a half-installed package has none, and the architecture is `-` when the entry has none.
*   `<source>` and `<source version>`: the source package that the package was built from, and its version. They equal the name and the version of the package when dpkg records no other.
*   `<state>`: `installed`, `half-installed`, `unpacked`, `half-configured`, `triggers-awaited` or `triggers-pending`. Every state except `installed` means that an install, an upgrade or a removal did not finish. A package that is on hold is `installed`. A removed package has no line, also when its configuration files are still there.

dpkg writes each change to numbered files in `/var/lib/dpkg/updates/` first and merges them into `/var/lib/dpkg/status` later. The fact reads both, as `dpkg-query` does, so it shows the packages of a dpkg that was killed. While dpkg runs, a package can show a state that is a moment old. The fact exits 1 in these cases:

*   The status file is missing or names no installed package.
*   One of the files has a malformed entry. `dpkg-query` accepts two of these forms: an entry with no status, and a line of blanks inside a field.
*   An entry has a package name that dpkg refuses, or repeats a field that the fact reads.
*   The status of an entry does not have three words, or the third word is not a state of dpkg.
*   A version is empty or has a blank in it, or a listed package has none and is not `half-installed`.
*   The status file repeats a package. Only a `Multi-Arch: same` package can have an entry for each architecture. dpkg accepts some other repeats.
*   The files have more than 32 MiB together, or the folder has more than 1,024 numbered files.
*   The value has more than 4 MiB.

The fact does not check every rule of dpkg. It can print a line for an entry that `dpkg-query` refuses. Examples are an unknown value of `Multi-Arch` and the version `1-`.

A line of `apt_sources` is, for example, `deb http://***@deb.example.org/*** trixie main,contrib`. Its fields are:

*   `<type>`: `deb` or `deb-src`.
*   `<URI>`: the scheme, the host, the port and the path, with `***` for each part that can hold a secret.
*   `<suite>`: such as `trixie-security`, or a path that ends in `/`.
*   `<components>`: with commas between them, or `-` for a suite that is a path. A comma inside a component prints as `\054`.

The fact hides these parts of a URI:

*   A user and password print as `***@`.
*   A path prints as `/***`, because it can hold a token. It prints in full only for a public archive of Debian or Ubuntu.
*   A query and a fragment do not print, for any host.
*   apt puts the suite and the components into the path, so they can hold a token too. A suite or a component with a `/` or another unusual character prints as `***`. When it ends in `/`, it prints as `***/`.
*   A suite or a component prints in full when it has only letters, digits, `.`, `-`, `_`, `+` and `~`. The suites `/` and `./` also print. For a public archive, each one prints in full unless it has a `?` or `#`.
*   Everything after `//` prints as `***` when an `@` or `%40` comes after the first `/`, `?` or `#`. The same holds for a host with any character other than letters, digits, `.`, `-` and `_`. An address in brackets prints.

For example, `deb https://h.example/TOKEN/debian/ ./` prints as `deb https://h.example/*** ./ -`. The same source with the path in the suite, `deb https://h.example TOKEN/debian/`, prints as `deb https://h.example ***/ -`.

The public archives are these hosts:

*   `deb.debian.org`, `security.debian.org` and `archive.debian.org`
*   `archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com`, `old-releases.ubuntu.com` and `esm.ubuntu.com`
*   the country mirrors, such as `ftp.pt.debian.org` and `pt.archive.ubuntu.com`
*   `ppa.launchpadcontent.net`

The schemes `file`, `copy`, `cdrom`, `store`, `mirror+file` and `mirror+copy` name a path or a disc of the target. Their URIs, suites and components print in full, except that `***@` replaces the text up to the last `@` of the URI.

Two sources of one host can print the same line. In a finding they are one item, and an exception for that item covers both.

A line of a `.list` file gives one line. An entry of a `.sources` file gives one line for each type, URI and suite, and none with `Enabled: no`. The options of a source, such as `signed-by`, do not print.

A line of `apt_sources_unsigned` is, for example, `trusted deb http://***@deb.example.org/*** trixie main,contrib`. The first field is the option, `trusted` or `allow-insecure`. The other fields are those of `apt_sources`, with the same hidden parts. A source with both options gives two lines.

The fact reads the options in this way:

*   In a `.list` file, the name of the option is in lower case, as for apt. In a `.sources` file, the fields `Trusted` and `Allow-Insecure` can have any case.
*   When an option is repeated, the last one counts.
*   `yes`, `true`, `with`, `on`, `enable` and `1` are a yes. `no`, `false`, `without`, `off`, `disable` and `0` are a no. The fact accepts each word in any case. An empty field of a `.sources` file is a no.
*   For any other value, such as `01`, the fact exits 1. `apt_sources` still prints the source.
*   apt ignores `Allow-Insecure` in a `.sources` file, although its manual names the field. The fact prints such a source, because a later version of apt can obey the field.

A missing file or folder counts as empty, as for apt. Both facts exit 1 in these cases:

*   A file cannot be read, or has a malformed entry, such as one with no suite or with an unknown type.
*   A URI starts with a colon. apt accepts this.
*   A URI has no `//` after its scheme, as in `http:deb.example.org/debian`. apt accepts this for some schemes. The fact accepts it only for `file`, `copy`, `cdrom`, `store`, `mirror+file` and `mirror+copy`.
*   The scheme of a URI has a character other than letters, digits, `+`, `-` and `.`. apt accepts this.
*   A line of a `.list` file has an `@` or `%40` in a comment with no blank before the `#`, as in `main#ask`. The text can be the rest of a password with a `#` in it. Put such a comment on a line of its own.
*   The comment of a line has an `@` or `%40`, and its URI has a port or a password, and no path. Such a URI, as in `https://deb.example.org:8080`, can be the start of a password. Add a `/` at the end of the URI. This case and the one before do not apply to a public archive or to a scheme such as `file`.
*   An entry of a `.sources` file has several URIs, and one after the first has an `@` or `%40`. apt accepts this. The text can be the rest of a password with a blank in it. Give each such URI its own entry.
*   A suite or a component is empty, or a quote or a bracket stays open after the last component. apt accepts some of these.
*   A line in an entry of a `.sources` file has no colon and does not continue a field. apt accepts some of these.
*   A line of a `.sources` file starts with a carriage return and holds anything else. apt accepts some of these.
*   `Enabled` in a `.sources` file is a single word that starts with a digit, such as `2`. The fact accepts only `1` and a zero in decimal, octal or hexadecimal form. A sign in front of the digit changes nothing. apt accepts all these words, but reads some of them as no.
*   A user or password seems to continue in another field, because it has a blank in it. The reason on stderr does not quote it.
*   The files have more than 1 MiB together, or the folder has more than 1,024 source files.
*   The value has more than 64 KiB.

`apt_sources` and `apt_sources_unsigned` have these limits:

*   `apt_sources` does not check the names or values of options. When apt refuses the value of an option, such as `signed-by`, the source still prints.
*   Both read the default paths. A setting of apt that moves the source files, such as `Dir::Etc::sourcelist`, has no effect on them.
*   Neither reads `/etc/apt/auth.conf` or `/etc/apt/auth.conf.d/`, where apt also looks for passwords.

### The kernel and boot facts

`sysctl_persisted` reads the files as `systemd-sysctl` does:

*   Of two files with one name, only the one in the first folder counts. The table above lists the folders in order. A link to `/dev/null` counts as such a file, so it hides the others.
*   It reads the files in the order of their names, and a later line replaces an earlier one.
*   A key that is written out wins over a pattern such as `net.ipv4.conf.*.rp_filter`, in either order.

The fact has these limits:

*   `systemd-sysctl` does not read `/etc/sysctl.conf`, and nor does the helper. Debian 12 and Ubuntu link to that file from `/etc/sysctl.d/99-sysctl.conf`, so its lines count there. Debian 13 has no such link.
*   The helper does not read the credential `sysctl.extra`. A host can hand it to a virtual machine or a container, and its lines win over all files.
*   The fact does not check that the kernel has the key. `sysctl` prints `absent` for a key that the kernel does not have.
*   Another program, such as `ufw` or a network manager, can change the setting after `systemd-sysctl`. Compare the value with that of `sysctl`.
*   When no line names the key itself and a pattern has `{`, a backslash or a class such as `[[:alpha:]]`, the fact exits 1.

The second word of `kmod` says whether `modprobe <module>` can load the module:

*   `disabled`: an `install` line, such as one in `/etc/modprobe.d/`, runs `/bin/false` or `/bin/true` in place of the module. The same programs in `/usr/bin/` count too. Any other command gives `loadable`, because it can load the module.
*   `absent`: the running kernel has no such module, or has it built in.
*   `loadable`: everything else. A module with only a `blacklist` line is `loadable`, because `modprobe` still loads it by its name. A module with a line `alias <module> off` is `loadable` too. The line stops only a request for that name, and the kernel can ask for the module by another alias.

Ask for a module by its own name and not by an alias. An alias can stand for several modules. When only one of them is disabled, `kmod` can print `disabled` for the alias.

`kmod` can print `loadable` for a module that cannot load. When an `install` line disables another module that this one needs, `modprobe` stops at that module. For a module that only a `softdep` line names, `modprobe` goes on. Its output does not show the difference, so `kmod` prints `loadable` in both cases.

An upgrade can remove the files of the running kernel. `kmod` then exits 1 for a module that it does not find. Restart the target and read the fact again.

`grub_password` is `set` when `grub.cfg` has a password and names a superuser. The helper reads the lines of this file and does not run the script.

In the Red Hat family, `grub.cfg` always has a block for the password that `grub2-setpassword` writes to `/boot/grub2/user.cfg`. The helper counts the lines of this block only when `user.cfg` sets `GRUB2_PASSWORD`. When `user.cfg` exists and the helper cannot read it, the fact exits 1.

The fact can be wrong in two cases:

*   A password in a file other than `user.cfg` that `grub.cfg` reads with `source` does not count. The fact prints `unset`, although GRUB asks for the password.
*   Outside the block for `user.cfg`, a password in a block that GRUB does not run counts, such as in an `if` that is false. The fact prints `set`, although GRUB asks for no password. Check this at the console of the target.

`banner` prints `os-info` in these two cases:

*   The text has `Debian` or `Ubuntu` before a version number, such as `Debian GNU/Linux 13`, in upper or lower case. The name alone gives `no-os-info`.
*   `/etc/issue` has one of the escapes `\S`, `\s`, `\r`, `\m` and `\v`. The login program puts the system, its version or its machine type in their place. The other two files print as they are, so a backslash there is plain text.

The helper reads neither `/etc/issue.d/` nor the message that the scripts of `/etc/update-motd.d/` print.

`apparmor` prints `enabled 0 0 0` when AppArmor is on and no profile is loaded. When AppArmor is on and `aa-status` is missing, the fact exits 1.

`apt_setting` prints `unset` for an empty value. Three of its keys are a yes or a no, and it reads their words in upper or lower case:

*   `true`: `yes`, `true`, `with`, `on`, `enable` and `1`.
*   `false`: `no`, `false`, `without`, `off`, `disable` and `0`.

For any other value of these three keys, the fact exits 1. APT reads some of these values, such as `01`, as a yes. Write `true` or `false` in the file of APT, then read the fact again.

`APT::Periodic::Enable` is a number, because the daily script of APT compares it with 0. It prints without leading zeros. A value of ASCII letters only, such as `true` or `false`, prints as it is. The script cannot compare a word with 0, so the periodic runs stay on, also for `false`.

The fact exits 1 for any other value of this key, such as `+0`, `-0` or `1d`. It also exits 1 for a number that is too large for the script.

### The mounts and the audit rules

`mount` and `mount_persisted` print an option only when it is a known flag with no value, such as `nodev`. Any other option prints as `<blanked>`, because it can hold a password. So `size=10%` prints as `<blanked>` too. When a flag and its opposite are both there, as in `nodev,dev`, only the later one prints.

`mount_persisted` reads the mount unit of systemd, which systemd makes from `/etc/fstab` or takes from a unit file. It exits 1 in these cases:

*   The unit files changed and systemd did not read them again. Run `systemctl daemon-reload`.
*   systemd has not read a new source of the mount, which the next boot uses. The source is a line of `/etc/fstab`, or a unit file in `/etc/systemd/system` or `/usr/local/lib/systemd/system`. Run `systemctl daemon-reload`.
*   It cannot read `/etc/fstab`.
*   The unit is masked with `--runtime`, or a unit file or drop-in for it is below `/run`. The next boot does not have these.
*   The unit has a state that says nothing about the boot, such as `transient`.
*   `/etc/fstab` has two lines for `/dev/shm`, or one without options.

systemd mounts `/dev/shm` itself at each boot. So `mount_persisted dev_shm` gives `nosuid,nodev` when `/etc/fstab` has no line for it. With a line, only the options of the line count: `defaults,noexec` drops `nosuid` and `nodev`.

The two mount facts have these limits:

*   On Debian 12, Ubuntu 22.04 and Ubuntu 24.04, systemd does not report a new drop-in as a change. `mount_persisted` misses it until you run `systemctl daemon-reload`.
*   A line of `/etc/fstab` with `x-systemd.automount` gives `none` for `mount_persisted`. Until the first use of the folder, `mount` gives the type `autofs` without the options of the line.
*   Some options imply others: `user` and `users` imply `nosuid`, `nodev` and `noexec`, and `owner` and `group` imply `nosuid` and `nodev`. `mount_persisted` prints only the options that are written, so a check for an implied one gives a false finding.
*   A mount that only another unit asks for gives its options, also when that unit does not start at boot. When the mount unit is disabled, `mount_persisted` exits 1 in this case.
*   In a system container, the container manager mounts `/dev/shm`. `mount_persisted dev_shm` does not see its options.
*   In a container with a read-only `/sys`, systemd skips each line of `/etc/fstab` that mounts a device, such as `/dev/sda1`. `mount_persisted` exits 1 for the folder of that line, also after `systemctl daemon-reload`.

`audit_ruleset` and `audit_ruleset_persisted` compare the rules of the server with the ones that Seawall knows. The keys and the order do not matter, and a rule that records more also counts. When the helper is not sure that a rule is covered, the rule counts as missing. So `missing` can be a false finding.

The two facts have these limits:

*   Some rules hide events, such as `-a never,task`. Each rule of the ruleset that such a rule can hide counts as missing.
*   `auditctl -l` prints some `never` rules on a path in the same form as a watch. An example is `-a never,exit -F path=/etc/passwd -F perm=wa`. `audit_ruleset` can then be `complete` although the rule hides events. `audit_ruleset_persisted` sees the rule when it is in a rule file.
*   `auditctl -l` does not mark a space in a path. A rule for a file with a space in its name can then look like a rule for another file. `audit_ruleset` can be `complete` although that file has no rule. `audit_ruleset_persisted` refuses such a rule.
*   `auditctl -l` does not mark a line feed in a path or a key. The text after it can then look like a rule. `audit_ruleset` can be `complete` although the kernel does not have that rule. Only root can load such a rule, and only by hand. A rule file cannot hold it.
*   A watch counts in the form `-w /etc/passwd -p wa`. The form `-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa` counts as missing. The sample rules of `auditd` on Debian 13 use that form.
*   On Debian 13, a rule with the system call `fchmodat2` gives no value, and both facts exit 1. Keep the rule, because the audit log misses events without it. Compare the rules by hand with the output of `auditctl -l`. On the other three systems, `auditctl` does not know this call and stops there at boot, so remove it from the rule.
*   `auid>=500` does not count for `auid>=1000`, because the helper compares the text of a field.
*   `auditctl` stops at a rule that the server refuses at boot, such as a watch in a folder that is missing. `audit_ruleset_persisted` does not see this. `audit_ruleset` shows the missing rules after the load.
*   When the folder `/etc/audit/rules.d` is missing, the boot loads `/etc/audit/audit.rules` if it is there. `audit_ruleset_persisted` does not read that file, so the rules in it count as missing.

Both facts read only the usual forms of a rule. "Audit rules" in [docs/designs/check_library.md](../docs/designs/check_library.md) lists them. For any other line, the fact exits 1 with one of these reasons:

| Reason | What to do |
| --- | --- |
| `an audit rule has a form that is not known` | Write the rule in a form of the list. Put `path` or `dir` before `perm`. Use no `-S` with the name of a system call in a rule with `perm`. Add `perm` to a rule that has only a path and a key. Put each setting, such as `-b 8192`, on its own line. Remove spaces at the start and the end of the line |
| `an audit rule has a quote, a backslash or a control character` | Remove the character. Tabs and Windows line ends also give this reason |
| `a line of the audit rules is too long` | Split the rule. A line can have 6,142 bytes |
| `an audit rule has a system call that is not known for this server` | Remove the system call from the rule, but keep `fchmodat2` on Debian 13, as the limits above say. A 64-bit ARM server can also give this reason for a rule with a path and `perm`. `auditctl` 4 can stop at such a rule with `arch=b64` or `-S all`. Write it as a watch with `-w` |
| `an audit rule has dir for a file or path for a folder` | Use `path` for a file and `dir` for a folder |
| `an audit rule is there twice` | Remove one of the two rules, also when the files have `-i` or `-c`. Only `audit_ruleset_persisted` has this reason |

`audit_ruleset` also exits 1 when `auditd` is not installed. `audit_ruleset_persisted` still reads the files then. It exits 1 in these cases:

*   The name of a `.rules` file is not plain. It must start with a letter or a digit, and can then have only letters, digits, `.`, `_` and `-`. Rename the file.
*   The name of any file in the folder has a line feed. Rename the file.
*   It cannot read a file.
*   There are more than 1,024 files, or more than 1 MiB of them together.
*   There is more than one file, and one of them does not end in a line feed. At boot, `augenrules` joins the files with nothing between them. The last line of that file and the first line of the next one then become one line. Add a line feed at the end of the file.

### A batch of facts

`seawall-helper inspect batch` reads many facts in one call. It takes no further word. It reads the facts from standard input, one per line. Each line holds the words of a single `inspect` after `inspect`:

```text
helper_checksum
os_release
account_state admin
listening 22
```

The input holds at most 512 lines and 65,536 bytes. A line ends with a line feed, which the last line can leave out. One space separates the words of a line.

The helper checks the whole input before it reads any fact. At the first check that fails, it refuses the batch with exit 64. It prints one line `seawall-helper: <reason>` on stderr and nothing on stdout. The checks run in this order:

| Check | Reason |
| --- | --- |
| Standard input can be read | `the batch cannot be read` |
| At most 65,536 bytes | `the batch is over 65536 bytes` |
| UTF-8 | `the batch is not UTF-8` |
| At least one line | `the batch is empty` |
| At most 512 lines | `the batch is over 512 lines` |
| Each line, in order: words separated by one space, with no empty line, no leading, trailing or doubled space, no tab and no carriage return | `batch line <n>: the line is not words separated by one space` |
| The same line: its fact is not `batch` | `batch line <n>: batch cannot nest` |
| The same line: the argument words of a known fact pass the checks of a single `inspect`, or are an unknown id | `batch line <n>:` and the reason of the single `inspect`, such as `batch line 2: the port is not valid` |

`<n>` is the line number, from 1. A line whose fact the helper does not know is not refused. It gets status `64` in the output, and the helper reads the other lines. The same holds for an unknown id, which has the form of an id and is not in the helper's table:

*   For `file_meta`, `glob_meta`, `kernel_cmdline`, `banner`, `mount` and `mount_persisted`, it is one word that matches `^[a-z][a-z0-9_]{0,63}$`.
*   For `pam_stack`, it is one word that matches `^[a-z][a-z0-9_-]{0,63}$`.
*   For `apt_setting`, it is one word that matches `^[A-Za-z][A-Za-z0-9:_-]{0,63}$`.
*   For `audit_ruleset` and `audit_ruleset_persisted`, it is one word that matches `^[a-z][a-z0-9-]{0,63}$`.
*   For `config_value`, it is a file id that matches `^[a-z][a-z0-9_]{0,63}$` and a key that matches `^[A-Za-z/$][A-Za-z0-9_./$-]{0,63}$`. The table lacks the file id, or the key for that file.

So a helper that has `inspect batch` reads every fact and id it knows in a batch from a later tool. A helper from before `inspect batch` refuses the whole call with `seawall-helper: unknown fact`, exit 64, and prints no entry. The caller then reads each fact with its own `inspect` call.

Then the helper reads the facts in the order of the lines. For each fact, it prints a header line, the bytes of the entry and a line feed:

```text
#seawall <index> <status> <length>
```

*   `<index>` is the line number of the fact, from 1.
*   `<status>` is `0`, `1` or `64`, the exit code of a single `inspect` of the fact, or `skipped`.
*   `<length>` is the number of bytes of the entry, before its closing line feed.
*   For status `0`, the bytes are the value of the fact. For status `1` and `64`, they are the stderr line of a single `inspect`. Neither keeps its own line feed. For an unknown fact, they are `seawall-helper: unknown fact`. For an unknown id, they are `seawall-helper: <reason>`. The reason is `the path id is not valid`, `the glob id is not valid`, `the PAM service is not valid`, `the file id with its key is not valid`, `the boot parameter is not valid`, `the banner id is not valid`, `the APT key is not valid`, `the audit ruleset is not valid` or `the mount id is not valid`. A `skipped` entry has no bytes.

A batch has 120 seconds, from the end of the input checks. With a `scan`, the `scan` and the entries after it have 400 seconds, so slow entries before the scan do not take its time. An entry that has not started by then is `skipped`. An entry that has started runs to its end. The helper sends each entry before it starts the next one.

The batch exits 0 when it printed every header. When stdout cannot be written, it stops, prints `seawall-helper: cannot write batch` on stderr and exits 1. Like `inspect`, it changes nothing on the target.

## The step types

`seawall-write` runs the three modes that change the target. Before each mode, the executor also reads `helper_checksum` as `seawall-write` and compares it with the current lines of `SHA256SUMS`. Each command has a fixed number of words:

```text
seawall-helper apply ssh_disable_password_login <plan id> [<guard delay>]
seawall-helper apply account_lock <name> <plan id> [<guard delay>]
seawall-helper apply firewall_restrict_port <port> <allowed addresses> <plan id> [<guard delay>]
seawall-helper apply cancel <step type> <the words of its apply> <plan id> [<guard delay>]
seawall-helper confirm <plan id>
seawall-helper reverse <plan id>
```

The helper checks every word before it runs any command:

*   A plan id matches `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`. It starts with a letter or `_`, so a guard delay never passes as a plan id.
*   A guard delay is a number of seconds from 30 to 3600, with no leading zero.
*   A port is a decimal from 1 to 65535, with no leading zero.
*   An account name is one of `admin`, `debian`, `guest`, `pi`, `test`, `ubuntu` and `user`. The helper never locks `root`, `seawall-read` or `seawall-write`.
*   The allowed addresses are one word: 1 to 16 entries separated by commas. Each entry is an IPv4 or IPv6 address with an optional prefix length, in standard form: decimal octets with no leading zero, lower-case IPv6 groups with no leading zero and at most one `::`, and no IPv4 tail on an IPv6 address. The helper refuses a prefix length of 0, and an entry with host bits set past its prefix, such as `10.0.0.1/8`.

What each step type does:

| Step type | The step | The saved prior state | The reverse |
| --- | --- | --- | --- |
| `ssh_disable_password_login` | Writes `/etc/ssh/sshd_config.d/00-seawall.conf` with the lines `PasswordAuthentication no`, `KbdInteractiveAuthentication no` and `ChallengeResponseAuthentication no`, checks it with `sshd -t` and `ssh_password_login`, then runs `systemctl try-reload-or-restart ssh.service`. Open sessions stay | A copy of the file, when it existed | Puts the copy back or removes the file, runs `sshd -t` and reloads `ssh` the same way |
| `account_lock <name>` | Runs `usermod -L -e 1 <name>`, which locks the password and expires the account. sshd then refuses a password login and a key login to the account. Open sessions stay | The status letter of `passwd -S` (`L`, `P` or `NP`) and the prior expiry date, field 8 of `getent shadow <name>`, which is empty for never | `L` changes nothing, `P` runs `usermod -U`, `NP` runs `passwd -d`. Then `chage -E -1 <name>` puts back an empty expiry date, and `chage -E <days> <name>` any other |
| `firewall_restrict_port <port> <allowed addresses>` | Adds the nftables table `inet seawall-<plan id>`, which drops new TCP connections to the port from addresses outside the list and accepts every other packet. Then checks that `listening <port>` gives `non-local firewall=restricted` or `non-local firewall=blocked`. It gives `blocked` when the list holds no entry of any family that the listener serves. If the list holds every address, such as `0.0.0.0/1,128.0.0.0/1`, `listening` gives `allowed`. `apply` then restores the prior state and exits 1. The confirmed step also has the table file `/etc/seawall-target/nftables/seawall-<plan id>.nft` and beside it the mark `seawall-<plan id>.mark`. A reboot loads the table | The table name | Removes the mark and the table file, then deletes the table |

With a guard delay, `apply` changes only the running ruleset. `confirm` writes the table file and its mark. So a reboot before `confirm` removes the rule, and a reboot after it loads the rule again. Without a guard delay, `apply` writes both files itself, after its checks passed.

`apply firewall_restrict_port` exits 1 before it changes anything in these cases. The signed plan is used then, so make a new plan after the repair:

*   `seawall-firewall.service` is not enabled.
*   systemd has not loaded the drop-in `/etc/systemd/system/nftables.service.d/seawall.conf`. When systemd does not answer, the call ends after at most 30 seconds and counts as not loaded.
*   `/etc/seawall-target/nftables/` is a link or not a folder, or another account than `seawall-fix-firewall` owns it. The same holds when its group or others can write to it.
*   `/etc/seawall-target/nftables/` is missing. The reason says that `/etc/seawall-target` is on a read-only file system, because the service of the fix cannot make the folder. Run the commands for the folders in step 4 again.
*   The table, the table file or the mark of the plan id exists already.
*   `/usr/local/sbin` or `/etc/seawall-target/nftables` is on a mount of its own ("Install the firewall boot unit").

When a step does not take effect, `apply` restores the prior state and exits 1. A `Match` block that sets `PasswordAuthentication yes` is such a case for `ssh_disable_password_login`.

`apply`, `confirm` and `reverse` of a firewall step list the tables of `nft`. When another program changes the rules at that moment, the helper lists them again, as for the facts ("The facts").

The reason `nft list tables failed` means that no try worked. If `nft` gave an error in the last try, the reason has its text. Run `nft list tables` as root on the target to see the error, and solve it first. If the command works, look for a program that changes the rules all the time.

`apply` can also fail with `nft list table found no table <table> after the step`. This reason means that the table was not loaded, or that no try to list it worked. In this case too, look for a program that changes the rules.

Then continue with the mode that failed:

*   `apply` with exit 1: the target is as before. Make a new plan.
*   `apply` with exit 2: the step failed, and its restore failed too. The saved state stays, so run `reverse`.
*   `confirm`: it exits 2 and does not stop the timer. Send `confirm` again before the guard delay ends, or the timer reverses the step.
*   `reverse`: it exits 2, and the saved state stays. Run `reverse` again.

### A signed plan

`apply` reads its standard input after it checked the words. It needs a signed plan there, at most 8192 bytes: empty input is refused with `signature_missing`, so no plan runs without a signature. It holds the eleven lines of the plan block, then the approver's armored signature and a line feed. The signature runs from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----`. The approver signs the block with `ssh-keygen -Y sign -n seawall-plan`. The block is:

```text
seawall-plan 2
target <target name>
host-key <SHA256 fingerprint of a host key of the target>
plan <plan id>
finding <check id>[ <account or port>]
step <step type>
args <the parameter words, separated by one space, or ->
guard <guard delay in seconds, or ->
recipe <SHA-256 of the recipe of the step, 64 lower-case hex digits>
not-after <UTC time, such as 2026-12-26T09:30:00Z>
nonce <32 lower-case hex digits>
```

Before it changes anything, `apply` checks the signed plan in this order. It refuses with exit 64 and the line `seawall-helper: refused: <reason>`:

| Reason | When |
| --- | --- |
| `signature_missing` | Empty input, or a block with nothing after it |
| `plan_malformed` | More than 8192 bytes, a block that is not of the form above, or bytes after the block that are not one armored signature |
| `plan_mismatch` | The block's plan id, step type, parameter words or guard delay differ from the words of the call |
| `host_key_mismatch` | The block's `host-key` is the fingerprint of none of the files `/etc/ssh/ssh_host_*_key.pub`. A firewall fix reads only three of these names ("The service of the firewall fix") |
| `approvers_file_invalid` | The approvers file of step 6 is invalid |
| `key_unknown` | The signature's key is not in the approvers file |
| `signature_invalid` | The namespace, the hash or the Ed25519 signature is wrong, or a hardware-key signature lacks the user-presence flag |
| `plan_expired` | The target's clock is past `not-after`, or `not-after` is more than 7 days and 5 minutes ahead |
| `recipe_mismatch` | The recipe of this helper for the step is not the one that the approver signed. Install the helper of the release that the tool uses, then make a new plan |
| `plan_replayed` | The block's nonce was used before |

`plan_replayed` comes last, under the first lock. The wait for the lock can last up to 60 seconds, so `apply` reads the clock again there. A plan whose `not-after` passed during the wait gets `plan_expired`. An `apply firewall_restrict_port` by hand reads the clock once more when it has the second lock. The plan is used by then. The service of the firewall fix has both locks before it reads the plan. A plan id that has a saved state or a timer exits 3 instead of both. The list of exit codes in "The saved states, the lock and the timers" says why.

Under the first lock, `apply` starts with two checks. The state folder of the kind must not be on a read-only file system, and no folder of the names can be lost. When one of these checks fails, `apply` exits 1 and the plan is not used. Then `apply` creates the nonce file `/var/lib/seawall-target/<kind>/signed/<nonce>` and writes it to the disk. After that, it checks the plan id and the precondition of the step type, and only then changes anything else. So a signed plan runs at most once. This holds also when one of these later checks or the step fails, or the target loses power. After such an `apply`, repair the cause and make a new plan, because this one is used.

When the file cannot reach the disk, such as on a full disk, `apply` exits 1 and changes nothing. The reason is `cannot write` or `cannot sync` with the path, and the plan is used too. When the helper cannot create the file, the reason is `cannot create` with the path, and the plan is not used. A refusal before the lock leaves no nonce file, and the same signed plan can come again. An `apply` that does not get its locks creates the nonce file too, so a later copy gets `plan_replayed`.

`apply cancel` uses up a signed plan and changes nothing else on the target. It takes the words and the standard input of the `apply` of that plan, makes the same checks except the comparison of the recipe, and creates the nonce file. So it never gives `recipe_mismatch`. It needs neither lock. But the services of the SSH fix and of the firewall fix wait for their locks before they read it. The gateway asks for it through the executor after an `apply` that failed or gave no answer. It also asks at its start, for the plans that the record leaves open, and for `seawall fix settle`. It does not ask for a plan whose key is revoked. Exit 0 means that the plan was not used before. A used plan exits 64 with `plan_replayed`, and a plan that fails another check exits 64 with the reason of the table. A nonce file that the helper cannot create or write gives exit 1. It uses the same socket as the `apply`.

## The firewall boot unit

Two units run `seawall-helper load-tables` at boot:

*   `nftables.service` runs it through the drop-in `seawall.conf`, when that service is enabled.
*   `seawall-firewall.service` runs it after `nftables.service` and before the network services start. It waits for no mount.

`load-tables` takes no argument. It reads the files `seawall-<plan id>.nft` in `/etc/seawall-target/nftables/`, in the order of the names. It loads the file of each confirmed plan. Each file replaces the rules of its own table in one transaction, so a second load never doubles a rule. A table that is loaded stays in place, and its port stays restricted during the load. With no folder or no table file, it loads nothing and exits 0.

The mark `seawall-<plan id>.mark` in the same folder shows whether a plan is confirmed. It holds one word with no line feed:

| The mark | The table |
| --- | --- |
| `confirmed` | Loads |
| `stopping-timer` | Loads. A `confirm` had passed every check, and no timer guards the step after a reboot |
| Is missing | Does not load, because no `confirm` passed its checks |
| Holds another text, cannot be read, is a link, or can be changed by another account than root | Does not load, because it proves nothing |

`load-tables` needs nothing in `/var`. The tables also load when `/var` is not mounted yet or when `/var/lib/seawall-target` is gone.

`load-tables` reads only files that `seawall-fix-firewall` owns and that nobody else but root can write. It gives `nft` only a text that the fix writes, and looks at 256 table files at most. The folder must pass the same checks, and it must not be a link. If the folder fails a check, `load-tables` loads nothing and exits 1.

### A load that failed

A table that does not load does not stop the others. Another program can change the rules during the load. So when `nft` does not load a table, `load-tables` loads all tables again, at most 5 times in all. After 5 seconds, it ends the new tries. The first try always goes through all tables.

If a table is still not loaded, `load-tables` exits 1. The drop-in `seawall.conf` then restarts `seawall-firewall.service`, which runs one more load. What systemd shows depends on that load:

| What happened | What systemd shows |
| --- | --- |
| The load of the unit succeeds | The unit is `active`. The journal has the line of the first load |
| The load of the unit fails, also at a boot | The unit is `failed`, and `systemctl --failed` lists it |
| After a reload of `nftables.service`, the load of the drop-in succeeds and the load of the unit fails | Only the reload job of the unit fails. The unit stays `active`, so read the journal |

`nftables.service` does not fail because of such a load. The drop-in ignores the exit code of the helper.

A port whose table is not loaded stays as your other rules leave it, as before the fix. Seawall does not close it. A file that another account can change can name any port, also the one of SSH. Each table drops the new traffic that it does not accept. So a wrong table can lock you out of the server. A table that is loaded already stays loaded when a new load of it fails, until something flushes the rules.

To see the failed unit, the state of each table and the reason, run as root:

```sh
systemctl --failed
/usr/local/sbin/seawall-helper inspect seawall_tables
journalctl -u seawall-firewall.service -u nftables.service
```

The line in the journal names each table, its port and the reason:

```text
seawall-helper: cannot load the tables seawall-a (port 8080, the file is writable by its group or by others), seawall-b (port 22, nft did not load it)
```

The port comes from the table file, and `port unknown` means that the file gives none. If another account can change the file or its folder, the line can hold a wrong port or a wrong name.

A restart of the unit can load a rule that somebody reversed. [A table with a file that is not loaded](#a-table-with-a-file-that-is-not-loaded) gives two signs that a restart is safe. Look for both signs for the plan of each table that is not loaded, before each restart. Then find the message in this table:

| Message | Repair |
| --- | --- |
| `the file is writable by its group or by others` or `the file has another owner` | Another account can have changed the file. Read the file and its mark first. If both are right, give them back to `seawall-fix-firewall` as shown below the table, and restart the unit. If not, reverse the plan and make a new one |
| `the file is not a regular file, or has a link on its path` or `the file has more than 65536 bytes` | The helper never writes such a file. Find out what changed it. Then reverse the plan and make a new one |
| `the file is not one that the fix writes` | The text differs from the table that the fix makes, so root does not load it. Find out what changed it. Do not give the file to `nft`, because an `include` line in it opens other files as root. Reverse the plan and make a new one |
| `the folder has <number> table files, and only the first 256 were looked at` | A server has far fewer. Find out what made the files, and remove those that belong to no plan. Then restart the unit |
| `the file cannot be read` | The line has the error of the system. `Permission denied` can mean that the file has another owner, because the boot unit cannot read every file. If the owner is not `seawall-fix-firewall`, do the repair for `the file has another owner`. If it is, repair the cause of the error and restart the unit |
| `nft did not load it` | The journal does not have the error text of `nft`. Get it with the command below the table |
| `did not load the unconfirmed tables` | No restart loads such a table. Reverse the plan, as [A table with a file that is not loaded](#a-table-with-a-file-that-is-not-loaded) says. Then restart the unit to clear its state |
| `/etc/seawall-target/nftables` with a reason, then `so no table is loaded` | Give the folder back to `seawall-fix-firewall` with mode 0755, or put the folder back in place of a link. Read each file and mark in it, as for a file with wrong rights. Then restart the unit |
| `another run of the helper held` | When the other run has ended, restart the unit |
| `cannot open /etc/seawall-target/.lock` | The lock is no regular file, or has a link on its path. Find out what changed it, and remove it. Run the commands for the folders in step 4 again, which make a new one. Then restart the unit |
| No line of the helper, but one of `timeout` or systemd | The helper is missing or was killed. If it is missing, install it again. Then restart the unit |

To give a table file and its mark back to the account:

```sh
cd /etc/seawall-target/nftables
chown -h seawall-fix-firewall:seawall-fix-firewall seawall-<plan id>.nft seawall-<plan id>.mark
chmod 0644 seawall-<plan id>.nft seawall-<plan id>.mark
```

For `nft did not load it`, make a copy that only root can change, and read it. Then have `nft` check the copy. This changes no rule:

```sh
cd /root
install -m 0600 /etc/seawall-target/nftables/seawall-<plan id>.nft seawall-check.nft
cat seawall-check.nft
nft -c -f ./seawall-check.nft
```

*   When it prints an error with a line of the file, reverse the plan and make a new one.
*   When it prints another error, repair the cause and restart the unit.
*   When it exits 0, the rules changed during the load. Restart the unit.

After the repair, restart the unit. This loads the tables and clears the state, and the server needs no reboot:

```sh
systemctl restart seawall-firewall.service
```

The unit can be `failed` while each table is loaded and the check `firewall-seawall-tables-loaded` is clean. This has two causes:

*   A later action of `nftables.service` loaded the tables. That does not clear the state.
*   On a slow server, the limit of 5 seconds ended a new try that had loaded the table. Only a try through all tables counts, so the line still names the table with `nft did not load it`.

In both cases, the same restart clears the state.

### One transaction with your own rules

The drop-in `00-seawall.conf` runs `seawall-helper load-ruleset <file>` in place of `nft -f <file>`, and `seawall-helper load-ruleset none` in place of `nft flush ruleset`. The helper gives `nft` one text. It names your file in an `include` line, then holds the confirmed tables. With `none`, it holds `flush ruleset` in place of your file.

The helper does not change your file. The `include` lines in a file directly in `/etc` work as before. `nft` loads the whole text or nothing.

One file loads this way and not with `nft -f`: a file that ends with an `include` line and no line feed. The stock command refuses such a file. Add the line feed, so that the file also loads when the stock command runs.

When `load-ruleset` does not exit 0, the drop-in runs the stock command. This happens in these cases:

*   Your file has an error. A reload then fails and the loaded ruleset stays. A start fails, as with the stock service, and the confirmed tables load. The journal has the error text of `nft`.
*   Your file is not directly in `/etc`, and it has an `include` line. The journal has the number of the line. A quote without an end in such a file counts the same.
*   The path of your file is a folder, or the helper cannot read the file.
*   Another run of the helper holds the lock of the table files for longer than 10 seconds. The loaded ruleset stays as it is during the wait. During the wait of a start or a restart, your own rules are not loaded yet.
*   The helper takes longer than 2 minutes, or longer than 30 seconds for a stop.
*   The helper is an earlier one without this mode, or it was killed.
*   The helper is missing. Your rules load, but nothing loads the confirmed tables, and `seawall-firewall.service` is `failed`. Install the helper again, then restart the unit.

After the stock command, `load-tables` loads the confirmed tables again. The port is open between the two.

`load-ruleset` leaves out a table that is not confirmed or that does not load. It exits 0 all the same and prints nothing, because `load-tables` runs right after it and names the table.

### The waits of a load

`load-tables` waits up to 5 minutes for another run of the helper that changes the table files. A start, reload or stop of `nftables.service` waits with it. When the stock command ran before, the confirmed tables are not loaded during that time. A restart loads the tables after its stop and again after its start.

The drop-in ends a load that takes longer than these limits, and then restarts `seawall-firewall.service`:

| Action of `nftables.service` | Limit of the load |
| --- | --- |
| Start or reload | 5 minutes and 30 seconds |
| Stop | 40 seconds, because systemd ends a stop after 90 seconds by default |

If you set a stop timeout under 65 seconds for `nftables.service`, the service can end `failed` during such a wait.

If the other run takes longer than 5 minutes, `load-tables` loads nothing. The unit then runs its own load, which also waits up to 5 minutes. systemd ends a load of the unit after 7 minutes. If the load of the unit gives up too, the unit is `failed`. For each load that waited the full 5 minutes, the journal has a line that starts with `seawall-helper: another run of the helper held`. When the other run has ended, restart the unit with `systemctl restart seawall-firewall.service`.

The unit works beside `ufw` and `firewalld`. A reload, a restart or a stop of either one leaves the tables alone. The confirmed tables also come back after each of these actions of `nftables.service`:

| Action | The tables of the operator | The confirmed tables |
| --- | --- | --- |
| Start, restart or reload | Load from `/etc/nftables.conf`, or from the file in `seawall-path.conf` | Load in the same transaction |
| Stop | Are gone | Stay loaded: the flush and their load are one transaction |

This holds with the drop-in `00-seawall.conf`. Without it, or when its stock command ran, the confirmed tables load right after the action. A restricted port is then open for a moment.

A connection that was open before the port was restricted goes on, because each table accepts the packets of established connections. The same holds for a connection that somebody opened during such a moment. To end it, restart the service behind the port.

A `flush ruleset` by hand, such as `nft -f /etc/nftables.conf`, removes the confirmed tables until the next load. Each action in the table, a restart of the unit and a reboot run a load. To remove a confirmed table for good, reverse its plan with `seawall fix reverse <plan id>`. A stop of `nftables.service` does not remove it.

A server can have `firewalld.service` and `nftables.service` both enabled. On Debian 12, Ubuntu 22.04 and Ubuntu 24.04, `firewalld.service` conflicts with `nftables.service`. At boot, systemd then starts `firewalld.service` and not `nftables.service`, so the rules in `/etc/nftables.conf` do not load. Later, a start of one stops the other. The confirmed tables stay loaded in each case.

### The start order and its limits

The unit starts before the network, and a mount can need the network. A unit that waits for such a mount and comes before the network makes a cycle. systemd drops a start job to break it. So the unit waits for no mount. This order has these limits:

*   The helper and the table files must be on a file system that is there before any unit starts. The helper refuses a firewall step on another target, as "Install the firewall boot unit" says. If you move `/usr/local` to a mount of its own after a fix, the unit can fail at the next boot. The confirmed tables then do not load.
*   The unit comes before `systemd-networkd`, `NetworkManager`, `networking`, `connman`, `dhcpcd` and `wicked`. Another network service can start before the tables load. To add one, run `systemctl edit seawall-firewall.service` and write its name:

    ```ini
    [Unit]
    Before=<name>.service
    ```

*   A target can have a cycle without Seawall. `ufw.service` and `firewalld.service` wait for the local mounts and come before the network. A bind mount of a folder on a network mount is a local mount for systemd. With both, systemd drops a start job at each boot, and it can be the one of `ufw` or `firewalld`. The target then boots without the rules of that firewall. To prevent this, add the option `_netdev` to the bind mount in `/etc/fstab`. On Ubuntu 22.04, a `/var` or a bind mount on the network makes a cycle also without `ufw` and `firewalld`.

To look for a cycle after a boot, run `journalctl -b | grep 'ordering cycle'`.

### A table with a file that is not loaded

The check `firewall-seawall-tables-loaded` finds a table that has a file and is not loaded, `missing` in `inspect seawall_tables`. The helper also reports `missing` for a loaded table when the ruleset is over its work limit or unclear. So look at the table first, as root:

```sh
nft list table inet seawall-<plan id>
```

If the command prints the table with its rules and without `flags dormant`, the table is loaded. Do not restart the unit, and do not reverse the plan. A reverse removes a rule that protects the port.

Then run the check again. If the finding stays, the ruleset is over the work limit or unclear. For a ruleset over the limit, the finding goes away when the ruleset is smaller, for example with a shorter blocklist.

For an unclear one, look in `nft list ruleset` for one of these causes:

*   **A name.** The name of a table, a chain or a set can have only letters, digits and `_`, `.`, `/`, `-`, `:` and `@`. It starts with a letter, a digit or `_`. So a chain `web+api` makes the ruleset unclear. For the name of an interface, use only the letters a to z, digits and `_`, `.`, `-`, `:`, `@` and `+`. A word of a rule, such as `log` or `accept`, is no name for an interface either. Choose another name.
*   **A text.** A comment, a log prefix or a name of iptables holds a quote or a line end. A line end breaks the line in two. Remove the character. With such a line end, the fact can also exit 1 with `nft printed a ruleset of an unexpected form`.
*   **A chain with no name** (`jump { ... }`), when the ruleset also has a comment, a log prefix or a rule of iptables. Give that chain a name.
*   **A rule of iptables with two or more matches.** If `-m helper` or `-m string` stands before another match, put it last.
*   **A log prefix or a text of `-m string` on Ubuntu 22.04.** Never put `#`, `meter` or `counter packets` between blanks in it.
*   **A rule with `-m connlabel`.** Only a rule without the label helps.
*   **A rule with `-m devgroup` or `-m realm`**, when the group or the `realm` has a name on the system, such as `--src-group wan`. Write its number with a mask, such as `--src-group 5/0x7fffffff`. The number alone does not help, because `nft` prints the name for it.
*   **An interface of `-j TEE`** with a verdict such as `accept` in its name. Choose another name.
*   **A table with `flags dormant`**, before nftables 1.1.3. Delete the table when you do not need it.

If the table is not loaded, look at the mark of the plan, as root:

```sh
cat /etc/seawall-target/nftables/seawall-<plan id>.mark
```

If the file does not exist, no restart loads the table. There are two causes. A power loss cut off a `confirm`, and the reboot removed the rule. Or a `reverse` removed the mark and was not able to remove the table file. In both cases, run `/usr/local/sbin/seawall-helper reverse <plan id>`, which removes the table file. If you still want the fix, make a new plan.

If `cat` prints another word than `confirmed` or `stopping-timer`, prints nothing or fails, no restart loads the table either. The helper never writes such a file, so find out what changed it. Then run the same `reverse` and make a new plan.

If the answer to the `reverse` is `no applied step for <plan id>`, read "A plan with no saved state" below.

If the mark is `confirmed` or `stopping-timer`, there are two causes, and they need opposite steps:

*   Something removed the table of a confirmed fix, such as a `flush ruleset` by hand, or the table did not load. If a load failed, repair its cause first, as [A load that failed](#a-load-that-failed) says. A restart of the unit then loads the table again.
*   A reverse removed the table, but its file and its mark are both left. A restart of the unit then loads the reversed rule again, so do not restart it. Repair the cause, then run `seawall fix reverse <plan id>` again.

To tell them apart, look at the target first:

```sh
ls /var/lib/seawall-target/firewall/<plan id>/reverse-failed
```

If the file exists, a reverse failed. If it does not exist, that proves nothing: a reverse that cannot write to the folder leaves no such file.

Then read the `intent` and `outcome` lines of the plan in the record. This command prints them in their order. Run it on the tool's machine, as root or as a member of the group `seawall-operators`. If your record is in another folder, put that folder in place of `/var/lib/seawall/record`:

```sh
sed -nE 's/^.*"corr":"<plan id>","kind":"(intent|outcome)","component":[^,]*,"target":[^,]*,"action":"([a-z_]+)",.*"state":("[a-z_]+"|null),"prev":"[0-9a-f]{64}"\}$/\1 \2 \3/p' /var/lib/seawall/record/evidence-*.jsonl
```

Restart the unit only when both of these hold:

*   The target has no file `reverse-failed` for the plan.
*   The last line of the output is `outcome apply "applied"`. The gateway writes it after `confirm` succeeded, and a later reverse through Seawall adds lines after it. No output means that this record does not know the plan.

```sh
systemctl restart seawall-firewall.service
```

If the restart does not load the table, `journalctl -u seawall-firewall.service` names the reason.

When one of the two conditions does not hold, reverse the plan again with `seawall fix reverse <plan id>`. A restart of the gateway loses most plans, and the command then answers `unknown_plan`. If it does, run the reverse as root on the target:

```sh
/usr/local/sbin/seawall-helper reverse <plan id>
```

The record does not show two kinds of reverse. One is a `seawall-helper reverse` that somebody ran by hand on the target. The other is a reverse that ended with `record_failed`. After either one, reverse the plan again too. The journal of `seawall-undo-firewall@<plan id>.service` holds only the reverse of the timer, not one that a person sent.

On a read-only file system, the result of `reverse` depends on what is read-only:

*   The state folder: `reverse` exits 1 with `/var/lib/seawall-target/firewall is on a read-only file system or cannot be opened` and changes nothing. The table stays loaded, and the check does not find it.
*   Only `/etc`: `reverse` deletes the table. It then exits 2, because it cannot remove the table file and the mark. The saved state stays.

In both cases, make the file system writable and run the `reverse` again.

### A plan with no saved state

If somebody removed `/var/lib/seawall-target` or the folder of a plan, the confirmed tables of those plans still load at each boot. `confirm` and `reverse` need the saved state, and both exit 1 with `no applied step for <plan id>`. When the folder of the kind is missing too, the reason of `reverse` also names that folder and the name that stays.

The folder can also be hidden, because a mount is missing. Check this before you run `reverse`:

```sh
for dir in /var /var/lib /var/lib/seawall-target; do
  if findmnt --fstab -n -o TARGET "$dir" >/dev/null && ! mountpoint -q "$dir"; then
    echo "missing mount: $dir"
  fi
done
```

The loop prints each folder that has an entry in `/etc/fstab` and is not mounted now. If it prints a line, repair that mount first. No output means that no mount from `/etc/fstab` is missing for these folders. If you mount one of these folders without `/etc/fstab`, check that mount by hand.

If you have a backup, restore `/var/lib/seawall-target` and `/var/lib/seawall-pending` together. Then `reverse` works again.

If no mount is missing and you have no backup, run `/usr/local/sbin/seawall-helper reverse <plan id>` as root. It exits 1 with `no applied step for <plan id>`, and the change itself stays on the target. The rest of the reason tells you what to do:

*   Nothing more: `reverse` cleared the name of the plan in `/var/lib/seawall-pending`, so `pending` no longer lists the plan.
*   A folder is missing, `so the name <path> stays`: the helper cannot know whether the saved state is gone or only hidden. You know now that it is gone, so remove the name with `rm <path>`.
*   `cannot remove` with a path: repair that path and run the `reverse` again.

When you remove saved states by hand, remove their names in the same step. For all plans of the target, that is one command. It also removes the used nonces, so a copy of a used signed plan can run once more until its `not-after` time:

```sh
rm -rf /var/lib/seawall-target /var/lib/seawall-pending
```

Then run the commands for the folders in step 4 again. Without these folders, each SSH fix and each firewall fix exits 1.

To undo a firewall rule, remove its files and its table by hand. Run as root, in this order:

```sh
rm -f /etc/seawall-target/nftables/seawall-<plan id>.mark
rm -f /etc/seawall-target/nftables/seawall-<plan id>.nft
sync /etc/seawall-target/nftables
nft delete table inet seawall-<plan id>
```

If the last command fails with `No such file or directory`, the table is not loaded and there is nothing to delete. If it fails with another error, the table can still be loaded. Then run the command again.

### A lost folder of the names

If a folder in `/var/lib/seawall-pending` is missing while the state folder of its kind is there, `inspect pending` exits 1. When that kind has a saved state, an `apply` of any kind exits 1 too. The reason names both folders. `reverse` and `confirm` still work.

The signed plan of such an `apply` is not used. The gateway then asks for `apply cancel`, which uses it up. If the `cancel` fails too, a copy of the plan can still run until its `not-after` time.

Look for a missing mount first. Use the loop of "A plan with no saved state", and add `/var/lib/seawall-pending` to its list. If a mount is missing, repair it. If no mount is missing, make the names again from the saved states. Run as root:

```sh
for kind in ssh account firewall; do
  [ -d "/var/lib/seawall-target/$kind" ] || continue
  owner=root
  [ "$kind" != firewall ] || owner=seawall-fix-firewall
  install -d -o root -g root -m 0755 /var/lib/seawall-pending
  install -d -o "$owner" -g "$owner" -m 0755 "/var/lib/seawall-pending/$kind"
  for state in "/var/lib/seawall-target/$kind"/*/; do
    id=$(basename "$state")
    if [ -d "$state" ] && [ "$id" != signed ]; then
      install -o "$owner" -g "$owner" -m 0600 /dev/null "/var/lib/seawall-pending/$kind/$id"
    fi
  done
done
sync
```

Then `inspect pending` lists each plan again.

## Close the ufw findings

On a target with `ufw`, one set of commands closes the findings of `firewall-default-drop`, `firewall-loopback-only-local` and `firewall-ufw-rate-limit`. Run it as root in this order. Keep a second SSH session open until you have checked a new login:

```sh
ufw prepend allow from <address of the Seawall machine> to any port <SSH port> proto tcp
ufw limit <SSH port>/tcp
ufw allow <port>/<tcp or udp>
ufw prepend deny from 127.0.0.0/8
ufw prepend deny from ::1
ufw default deny incoming
ufw enable
```

`<SSH port>` is the port that SSH listens on, 22 by default. If you give another port, `ufw enable` can lock you out. To find the port, run `ss -lntp` as root and read the process names:

*   A line with `sshd` shows a port of SSH. Leave out a line whose address is `127.0.0.1` or `[::1]`: it is a port that an SSH session forwards.
*   If no other line has `sshd`, `ssh.socket` starts SSH, as on Ubuntu 24.04. Its lines then name `systemd`. The lines of other socket units do too, so run `systemctl show -p Listen --value ssh.socket`. It prints the ports of `ssh.socket`.

Use each port that you find for SSH.

The order keeps SSH open after each command:

*   The first two commands allow SSH before anything closes a port. The Seawall machine opens many connections in a short time, so its own rule must stand above the limit.
*   `ufw limit` refuses an address at its 6th connection in 30 seconds. If another tool connects often, give it an allow rule of its own above the limit.
*   The two `deny` rules drop packets from outside that claim a loopback address. They must stand above every rule that allows a port from all addresses.
*   `ufw default deny incoming` closes each port without a rule, and `ufw enable` starts the firewall. Over SSH, `ufw enable` warns that it can disrupt existing connections and asks for `y` or `n`. Answer `y` when you have run the earlier commands.

Before you run the set, look at the ports and the rules of the target:

*   `ss -lntu` lists the ports in use, TCP and UDP. Look at UDP too, such as DNS or a VPN. When your SSH session runs through a VPN, the port of the VPN needs its rule before `ufw enable`.
*   `ufw show added` lists the rules, also while `ufw` is off.
*   Run `ufw allow <port>/<tcp or udp>` once for each port that clients need and that no rule names. Give no second rule to a port that a rule names already. `ufw allow 5432/tcp` beside a rule for one network opens the port to every address.
*   For a port that only some clients need, run `ufw allow from <network> to any port <port> proto <tcp or udp>` in its place.

Change the set in these cases:

*   SSH listens on another port than 22: `firewall-ufw-rate-limit` stays a finding, because the helper looks for the limit on port 22. If SSH listens on several ports, run the first two commands once for each port.
*   `ufw` rules open SSH to chosen networks only: leave out the `ufw limit` command, because it opens SSH to every address. Before `ufw default deny incoming`, check that one of these rules covers the address that you connect from. `firewall-ufw-rate-limit` then stays a finding, because the helper does not count a limit for one source.
*   The Seawall machine connects from an IPv6 address: use that address in the first command. If it can use either family, add one rule for each address.
*   `/etc/default/ufw` has `IPV6=no`: `ufw prepend deny from ::1` prints an error and changes nothing. Go on with the next command.
*   A rule of the set exists already, below another rule: `ufw prepend` skips it and leaves it where it is. The repair depends on who can reach SSH:
    *   SSH is open to every address: run the `ufw limit` command of the set first, which keeps SSH open. Then, for the allow rule of the Seawall machine and for each `deny` rule, run `ufw delete <rule>` and `ufw prepend <rule>`.
    *   `ufw` rules open SSH to chosen networks only: run `ufw delete <rule>` and `ufw prepend <rule>` for the two `deny` rules only. Never run `ufw limit` here, because it opens SSH to every address. Never delete the allow rule of the Seawall machine, because new connections from it can then fail. With no limit rule above it, its place does not matter.

At the end, delete the other rules that open the SSH port to every address, such as `ufw delete allow OpenSSH`. They let connections past the limit. Then `seawall-helper inspect firewall_input` prints `ufw drop yes yes` when SSH listens on port 22.

## Older releases

The helper also runs on Debian 11 and Ubuntu 20.04 LTS. Only the check `boot-os-supported` runs on them today. So `seawall check` gives `not_checked` with `no_checks_for_distribution` for such a target, and then the line of that check.

The test range has virtual machines of Debian 12 and Ubuntu 22.04. On Debian 11 and Ubuntu 20.04, the facts, the account fix with its reverse and the firewall boot unit ran only in containers. A container uses the kernel of its host, so these runs do not show how the helper behaves on the kernel of the release.

The limits on Debian 11 and Ubuntu 20.04 are:

*   The service of the firewall fix does not work there, and it leaves the firewall as it was. On Debian 11, it answers `sandbox_missing`. On Ubuntu 20.04, it cannot start for the reason of the next item. The undo timer of a firewall fix starts a service with the same limits, so it cannot undo anything on either release.

    So never apply a firewall fix by hand on Debian 11 or Ubuntu 20.04. An `apply` by hand as root does not use the service, so it can close a port that nothing opens again. If such a fix is there, run `/usr/local/sbin/seawall-helper reverse <plan id>` as root, which does not use the service either. Seawall plans no firewall fix for these releases, because no check for it runs on them.
*   The service of the SSH fix has not run on either release. On Ubuntu 20.04 it cannot work, because systemd 245 does not know `@known`, the first group of its filter. The service then ends before it reads a request and changes nothing. The undo timer of an SSH fix cannot undo anything there either.

    So never apply an SSH fix by hand on Ubuntu 20.04. If one is there, run `/usr/local/sbin/seawall-helper reverse <plan id>` as root, which does not use the service. Seawall plans no SSH fix for these releases, because no check for it runs on them.
*   The way in ran there only in containers. Those runs show the owner and mode of the sockets, and a login with the folder that root owns. They also show that 300 connections do not close the socket. In the same containers, the facts through the sockets had the values of the helper as root, and each service of the reads had only the rights in [docs/threat-model.md](../docs/threat-model.md).
*   On Ubuntu 20.04, `cvtsudoers` refuses `@include`, `@includedir` and an included file with no line feed at its end. The helper puts the text of the files in the place of these lines, so the two sudo facts give a value there.
*   Ubuntu 20.04 has Linux 5.4, which has no `openat2` system call. The helper then opens a path one part at a time, and still refuses a link on it. The runs of this second way used a newer kernel with `openat2` turned off. No run on Linux 5.4 is done yet.
*   On Ubuntu 20.04, `ufw` loads its rules through `iptables-legacy` by default, and the helper does not see them. `listening` can then give `firewall=allowed` for a port that `ufw` blocks, and `firewall_input` gives `none accept no no`. With these values, two checks can be `clean` by mistake. `firewall-ufw-rate-limit` can miss a `ufw` that does not limit SSH. `firewall-one-manager` can miss a `ufw` beside another firewall manager.
*   On Ubuntu 20.04 and Debian 11, `sshd_option` gives `unset` for `pubkeyacceptedalgorithms` and `hostbasedacceptedalgorithms`. `sshd -T` prints them there as `pubkeyacceptedkeytypes` and `hostbasedacceptedkeytypes`.
*   On Ubuntu 20.04, `ss` has no option `--cgroup`. `listening_ports` then prints `-` for every unit, which means "service unknown". That can cause a false finding, never a false `clean`.
*   The SSH reader and the firewall reader ran there only in containers. No run on the kernels 5.4 and 5.10 of the two releases is done yet.
*   `kmod` has not run on Debian 11 yet. `apparmor` has not run on Debian 11 or Ubuntu 20.04 with AppArmor on.

## The saved states, the lock and the timers

*   Each kind of fix has folders of its own. `<kind>` is `ssh` for `ssh_disable_password_login`, `account` for `account_lock` and `firewall` for `firewall_restrict_port`. No step changes the folders of another kind.

    A saved state of the kind `firewall` never counts beside one of another kind with the same plan id. This limits a fault in the code of one kind. The units of the SSH fix and of the firewall fix also limit a helper that somebody took over. "The service of the SSH fix" and "The service of the firewall fix" list the limits.

    The service of the account fix has no such limit. The SSH fix and the account fix stay as strong as root.
*   `apply` saves the prior state in `/var/lib/seawall-target/<kind>/<plan id>/` before it changes anything. The directory has mode 0700. It belongs to root, and for the kind `firewall` to `seawall-fix-firewall`. The whole saved state is on the disk before the first change, so `reverse` still works after a power loss. `reverse` removes it when the restored state is on the disk, and `confirm` keeps it. When a power loss cuts `reverse` off and `pending` still lists the plan id, run `reverse` again. If the saved state is gone already, that `reverse` exits 1 and clears the name. It clears no name while the folder of the kind is missing, because a missing mount can hide the saved state. After a signed plan, it also holds the file `signature`, with the lines `nonce <nonce>`, `key <key id>` and `block-sha256 <SHA-256 of the block>`. For the kind `firewall`, it also holds the file `block`, with the signed plan as `apply` got it.
*   The folder `/var/lib/seawall-pending/<kind>/` holds an empty file for each saved state, with the plan id as its name. `pending` reads these names and not the saved states. The folders have mode 0755, so every account on the target can read the plan ids. The timers show the same ids.

    `apply` makes this folder before the state folder of the kind. For the SSH fix and the firewall fix, step 4 makes both.

    `apply` writes the name before the saved state is in place, and `reverse` removes it last. When `apply` cannot write the name, it exits 1 and changes nothing. When `reverse` cannot remove it, it keeps the saved state and exits 2.

    Never remove `/var/lib/seawall-pending` or `/var/lib/seawall-target` without the other one. With only one of them, `pending` fails, or lists plans that no `reverse` can undo. `apply` and `apply cancel` of every kind exit 1 while a kind has names and no state folder.

    Never remove a single name of a plan that has a saved state. `pending` then hides that plan, and no run finds it.
*   The folder `/var/lib/seawall-target/<kind>/signed/` holds one file for each nonce of a signed plan that `apply` or `apply cancel` used, with the line `not-after <time>`. `apply` removes the files of its kind whose `not-after` passed more than a day ago. The plan id `signed` is reserved for this folder: `apply`, `confirm` and `reverse` refuse it with exit 1, and `pending` does not list it.
*   `apply`, `confirm` and `reverse` take a lock on `/var/lib/seawall-target/.lock`, which is common to every kind. For `firewall_restrict_port`, they then take a second lock on `/etc/seawall-target/.lock`. Both files belong to root, and only `seawall-fix-firewall` can also open them, to read. `load-tables` and `load-ruleset` take only the second one, so they need nothing in `/var`.

    A reverse that the timer starts waits for each lock with no time limit. The service of an SSH fix takes the first lock before it reads its request. The service of a firewall fix takes both ("The service of the SSH fix", "The service of the firewall fix"). `load-tables` waits at most 5 minutes, `load-ruleset` at most 10 seconds, and every other run at most 60 seconds for both locks together.

    An `apply` whose wait for the first lock ends, or that cannot open that lock file, claims the nonce of its plan without the lock. It exits 1 then, or 3 when another run claimed the nonce first. In the service of the firewall fix, the same holds when the wait for the second lock ends.

    An `apply` by hand that waits for the second lock claimed the nonce before that wait, so it exits 1 when the wait ends. `confirm` and `reverse` exit 1. `load-tables` and `load-ruleset` load nothing and exit 1.

    `load-ruleset` holds the lock while `nft` reads your ruleset file, for at most about 2 minutes. If the wait of a `confirm` or a `reverse` ends during that time, send it again.
*   `/var/lib/seawall-target` must not be on NFS. The helper opens the lock files for reading only, and NFS gives no exclusive lock on such a file. Each write mode then exits 1 with `cannot take the lock` and the path.
*   When `/var/lib/seawall-target` is on a read-only file system, `apply`, `confirm` and `reverse` exit 1 and change nothing. The reason names the folder. A timer that fires then reverses nothing either, and it fires only once. Make the file system writable and run `reverse`.
*   When the second lock file cannot be opened, or its folder is on a read-only file system, `apply` exits 1 with the nonce used and `confirm` exits 2. `load-tables` and `load-ruleset` exit 1 when they cannot open the file. None of them changes anything else. `reverse` goes on without the lock. When the file is missing, `load-tables` and `load-ruleset` load the tables without the lock. The service of the firewall fix cannot make the file, so run the commands for the folders in step 4 again.
*   With a guard delay, `apply` starts a transient timer with `systemd-run` before it does the step. This is the call for an account fix:

    ```text
    systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect /usr/local/sbin/seawall-helper reverse <plan id>
    ```

    When the delay ends, the timer runs `seawall-helper reverse <plan id>`, and the journal of `seawall-reverse-<plan id>.service` keeps its output. `confirm` stops the timer and the service. Both units unload once they ran or stopped.

    For an SSH fix, `seawall-guard-ssh@.service` starts the timer `seawall-undo-ssh@<plan id>.timer`. For a firewall fix, `seawall-guard-firewall@.service` starts `seawall-undo-firewall@<plan id>.timer`:

    ```text
    systemd-run --unit=seawall-undo-firewall@<plan id>.service --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect
    ```

    The service of that name comes from step 4 and runs `seawall-helper undo firewall <plan id>`, or `undo ssh` for an SSH plan. This mode does what `reverse` does, for a plan of that kind only and with the limits of the unit. The way in refuses it to both accounts.
*   `confirm` of a firewall fix checks the file `block` before the rest of the saved state. The block must name this plan and this step, and a key of the approvers file must have signed it. The `not-after` time does not count here. When the check fails, `confirm` exits 1 with `no applied step for <plan id>` and the reason, and changes nothing. `reverse` and the undo need no block.

    Three changes on the target make the check fail for a fix that is there. So confirm or reverse each waiting firewall fix before you make one of them:

    *   You remove the key of the approver from `/etc/seawall-target/approvers`, or the file becomes invalid.
    *   You add the line `hardware-keys-only` to that file, and a key file signed the plan.
    *   You make new SSH host keys.

    After a failed check, a timer that is loaded undoes the fix. An earlier `confirm` that was cut off can have stopped the timer. The reason then says that systemd shows no loaded timer. Only `reverse` is sure to undo the step then. The reason also says when a `reverse` of the plan failed. The target can then be changed, although `confirm` exits 1. To undo the step in both cases, run `/usr/local/sbin/seawall-helper reverse <plan id>` as root.

    A fix that was confirmed before has no timer either, so a second `confirm` gives the same reason. The fix stays, also after a reboot, and needs no second `confirm`. Its file `/etc/seawall-target/nftables/seawall-<plan id>.mark` holds `confirmed`. The account `seawall-fix-firewall` can write this file, so trust the mark only when you know of an earlier `confirm` of the plan. With the mark `stopping-timer`, the table loads at a reboot too, as the items below say.
*   `confirm` takes its locks first. A `confirm` that gets the lock after a waiting reverse of the timer exits 1, because the reverse ran. A manual `reverse` also stops the timer and the service of its plan id, after it restored the state. That ends a waiting reverse of the timer. When `reverse` cannot stop one of them, it exits 2, and its reason says that the state is restored. Run `reverse` again then.
*   A limit of time, a kill or a power loss can cut off a `reverse`. The change is then still there or half undone, and the saved state and the name in `pending` stay. When the plan still had its timer, the timer is still armed, and it restores the state after a cut without a restart. A plan of `account_lock` without a guard delay, a confirmed plan and a plan whose timer ran before have no timer. Then run `seawall fix reverse <plan id>` again, or `/usr/local/sbin/seawall-helper reverse <plan id>` as root on the target. A second `reverse` is safe, because it sets the same saved state.
*   The same can cut off a `confirm`. Before it stopped the timer, the timer reverses the step. After that, the step stays and nothing guards it. The saved state and the name in `pending` stay. To keep the step, run `/usr/local/sbin/seawall-helper confirm <plan id>` as root on the target. For a firewall fix whose signed block the target no longer accepts, this exits 1. If you know of an earlier `confirm` of the plan and its mark holds `confirmed`, the fix is confirmed and stays. Otherwise the target accepts no new `confirm`, and you can only undo the step. With the mark `stopping-timer`, the table loads at each reboot until you undo the step. To undo it, run `seawall fix reverse <plan id>`, or `seawall-helper reverse <plan id>` as root on the target.
*   A broken SSH connection does not stop a run on the target. An `apply` then ends with no `confirm`, and its timer reverses the step. `account_lock` from Seawall has no timer, so the account can stay locked. Look at the account, and run `reverse` when it must not stay locked.
*   For `firewall_restrict_port`, `confirm` writes the table file, then the mark `stopping-timer`, and only then it stops the timer. After the stop, it writes the mark `confirmed`. When it cannot write the table file or the first mark, it exits 2 and leaves the timer running. It does the same when the unit or the drop-in `seawall.conf` is missing, or when a mount is in the way, as "Install the firewall boot unit" says. The target then reverses the step by itself. When the timer still runs after the stop, `confirm` removes the mark and the table file and exits 2. If a removal fails too, the reason names the file that is left. The reverse of the timer or a manual `reverse` then removes it. You can send `confirm` again after each of these failures.
*   When `confirm` stopped the timer and cannot write `confirmed`, it still stops the service and then exits 2. The mark holds `stopping-timer`, so the table loads at a reboot. Send `confirm` again.
*   When `confirm` of a firewall step stopped the timer but cannot stop the service, it exits 2 and keeps the file. No timer is left to reverse the step, so the step lasts, also after a reboot. If a reverse of the timer already waits for the lock, it still removes the file and the table. To finish the `confirm`, send it again. To undo the step, run `reverse`.
*   The mark tells `confirm` what to do with a table file when it fails before the timer is stopped. The mark `confirmed` belongs to a confirmed plan, and no failed `confirm` removes its files. So a failed second `confirm` cannot undo a fix that already lasts. A table file with no mark comes from a `confirm` that failed or was cut off. The next `confirm` that fails removes it.
*   A power loss can cut off a `confirm` after it wrote the table file and before it wrote the mark. The table then does not load at the next boot, so the reboot removes the rule. The next `confirm` fails and removes the table file. `reverse` clears the plan.
*   When the mark holds `stopping-timer` at a reboot, the table loads, and no timer guards it. The `confirm` had passed every check by then. To finish the `confirm`, send it again. To undo the step, run `reverse`.
*   Every `confirm` of a firewall step writes `/etc/seawall-target/nftables/` and its parent folder to the disk before it stops the timer. If that fails, it exits 2 with `cannot be synced` in the reason, and the timer keeps running. Repair the disk, then send `confirm` again.
*   When the mark holds `stopping-timer` or cannot be read, an earlier `confirm` can have stopped the timer. A `confirm` that fails then asks systemd for the timer. If the timer is loaded, `confirm` removes the mark and the table file, and the timer reverses the step. If the timer is gone or systemd does not answer, `confirm` keeps both files. Its reason says that no table file is removed. A timer that still runs then reverses the step. If the target restarts before that, a table with the mark `stopping-timer` loads and no timer guards it. Repair the cause, then send `confirm` again. To undo the step, run `reverse`.
*   When `confirm` must remove the two files, `/etc/seawall-target/nftables/` can be missing, a link or not a folder. `confirm` then exits 2, and its reason says that each file `can be left`. Put the folder back, then send `confirm` again or run `reverse`.
*   `reverse` of a `firewall_restrict_port` step removes the mark, then the table file, then the table. A file or a table that is already gone counts as removed. When `reverse` cannot remove one of the files, it still deletes the table, so the port is open again. It then exits 2, and the reason names the file. If only one of the two files is left, no reboot loads the table. If both are left, the next load brings the table back, and the reason says so. Repair the cause, then run `reverse` again.
*   Another program that changes the rules can make `nft delete table` fail. `reverse` and the restore of a failed `apply` then try again for a few seconds, at most 10 times. If the table still stays, the mode exits 2, and the reason says `nft delete table failed, so Seawall's rules are still loaded`. If `nft` cannot list the tables, the reason says that the rules `can still be loaded`. Then reverse the plan again, also after a reverse of the timer, because the timer does not run again. Run `seawall fix reverse <plan id>` first, so that the record shows the reverse. If it answers `unknown_plan`, run the command that both reasons give as root on the target: `/usr/local/sbin/seawall-helper reverse <plan id>`. If the reverse fails again, run `nft delete table inet seawall-<plan id>` as root to see the error of `nft`. Solve that error first, then run `reverse` again.
*   When `/etc/seawall-target/nftables/` is missing, is a link or is not a folder, `reverse` cannot see the two files. They can load again when the folder is back. So `reverse` deletes the table, keeps the saved state and exits 2. The reason says that each file `can be left` and names the folder. If somebody moved the folder or put a link in its place, put the real folder back. If the folder is gone for good, remove what is in its place and make an empty one. Then run `reverse` again:

    ```sh
    install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0755 /etc/seawall-target/nftables
    /usr/local/sbin/seawall-helper reverse <plan id>
    ```

*   A transient timer does not survive a reboot. After a reboot inside the guard delay, the saved state stays and `pending` lists the plan id. The step stays too, except the table of `firewall_restrict_port`. That table is gone, unless a `confirm` had passed all its checks before the reboot. When the table is gone, `confirm` fails for that plan, and `reverse` clears its saved state.
*   When a reverse exits 2, or `apply` exits 2, the helper leaves the file `reverse-failed` in the saved state. It leaves none when it cannot write there. `confirm` then exits 2 and leaves the timer and the service as they are. For a firewall fix whose signed block it does not accept, it exits 1, and its reason says that a `reverse` failed. A later `reverse` that succeeds removes the saved state with the file.

To list the applied steps and reverse one by hand, run as root:

```sh
/usr/local/sbin/seawall-helper inspect pending
/usr/local/sbin/seawall-helper reverse <plan id>
```

The exit code of `apply`, `confirm` and `reverse` tells the result:

*   0: the mode succeeded. It prints nothing.
*   1: the mode failed and the target is as before: nothing changed, or the helper restored the saved state. `confirm` and `reverse` also exit 1 for a plan id with no saved state. `confirm` also does so for a firewall fix whose signed block it does not accept or whose step file it cannot read. This `confirm` changed nothing, but the step can still be there, and an earlier `reverse` can have failed. `confirm` also exits 1 when the table of a `firewall_restrict_port` step is not loaded. It exits 2 for that when it removes a table file that no `confirm` has confirmed.
*   2: the mode failed and the target can be changed. The saved state stays for a later `reverse`. `reverse` also exits 2 when it reversed the plan in one kind and failed in another. `confirm` also exits 2 after a failed reverse of the plan, or after an `apply` of it that exited 2, except for the firewall fix that exit code 1 names. It exits 2 too when it cannot make a firewall step last.
*   3: `apply` only. Another run of the helper holds the plan id or its nonce. The plan id already has a saved state or a scheduled reverse. Or this run did not get its locks, and another run had claimed the nonce of the plan. This run changed nothing, but the other run can change the target. A copy of the same signed plan that reached the helper first is one such run.
*   4: only over SSH, when the answer was cut. The mode can have run, or can still run. Run `inspect pending`, and read the points on a `reverse` and a `confirm` that are cut off above.
*   64: the helper refused the input, as for `inspect`, or `apply` or `apply cancel` refused a signed plan ("A signed plan").

Each exit code but 0 prints one line with the reason on stderr.
