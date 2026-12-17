# Install the helper on a target

The operator installs the Seawall helper on each target server with their own administrator access. The tool never installs or updates the helper. These steps put four things on the target: two system accounts, the helper script, the permission rule and the tool's two public keys. The design is in [docs/designs/seawall.md](../docs/designs/seawall.md), "What the tool places on a target" and "The helper".

The steps hold for Debian 13 and Ubuntu 24.04 LTS. Run them as root, from a copy of this repository's `helper/` folder.

## What you need

*   The tool's two public keys: the read key for `seawall-read` and the write key for `seawall-write`.
*   These packages: `openssh-server`, `iproute2`, `nftables`, `passwd`, `dpkg`, `sudo`, `systemd`, `coreutils` and `libc-bin`. Step 1 installs the ones that a minimal install leaves out.

A Debian 13 install with a root password has no `sudo` until you install it. Run step 1 as root, with `su -`.

## 1. Install the packages

```sh
apt-get install openssh-server iproute2 nftables sudo
```

The other packages are part of every Debian 13 and Ubuntu 24.04 install.

## 2. Create the two accounts

Each account is a system account with a home folder and `/bin/sh` as its login shell. The login shell runs the forced command of step 5.

```sh
for account in seawall-read seawall-write; do
  useradd --system --user-group --create-home --home-dir "/var/lib/$account" --shell /bin/sh "$account"
done
```

The accounts get no password. Debian and Ubuntu set `UsePAM yes` in `/etc/ssh/sshd_config`, and with it `sshd` lets a key log in to an account that has no password.

## 3. Install the helper

```sh
install -o root -g root -m 0755 seawall-helper /usr/local/sbin/seawall-helper
```

## 4. Install the permission rule

Check the rule first, then install it:

```sh
visudo -cf sudoers.d/seawall
install -o root -g root -m 0440 sudoers.d/seawall /etc/sudoers.d/seawall
visudo -c
```

The rule lets `seawall-read` run `seawall-helper inspect` and `seawall-write` run `seawall-helper apply`, `confirm` and `reverse`, as root, with no password. The helper checks every argument, so the wildcards in the rule give no more than the helper allows. This version of the helper refuses `apply`, `confirm` and `reverse`.

## 5. Install the public keys

Put the read key in the `authorized_keys` file of `seawall-read`, and the write key in that of `seawall-write`. Replace `<read key>` and `<write key>` with the key lines, such as `ssh-ed25519 AAAA... seawall-read`:

```sh
install_key() {
  install -d -o "$1" -g "$1" -m 0700 "/var/lib/$1/.ssh"
  printf '%s\n' "restrict,command=\"set -f; exec sudo -n /usr/local/sbin/seawall-helper \$SSH_ORIGINAL_COMMAND\" $2" \
    >"/var/lib/$1/.ssh/authorized_keys"
  chown "$1:$1" "/var/lib/$1/.ssh/authorized_keys"
  chmod 0600 "/var/lib/$1/.ssh/authorized_keys"
}
install_key seawall-read '<read key>'
install_key seawall-write '<write key>'
```

Each line in `authorized_keys` then reads:

```text
restrict,command="set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND" ssh-ed25519 AAAA... seawall-read
```

*   `restrict` turns off forwarding, the terminal and the other extras of the key.
*   `command=` runs the helper whatever command the client sends. The words of the client's command become the helper's arguments. They are split on blanks, with globbing off, and the shell never reads them as commands, so `inspect pending; id` reaches the helper as three words and the helper refuses it.
*   `sudo -n` never asks for a password. It refuses any mode that the rule does not give the account.

`sshd` reads the file only when its owners and modes pass `StrictModes`: `.ssh` mode 0700 and `authorized_keys` mode 0600, both owned by the account, and a home folder that is not group-writable or world-writable. The steps above set them.

## 6. Check the install

```sh
sudo -u seawall-read sudo -n /usr/local/sbin/seawall-helper inspect helper_checksum
```

It prints the SHA-256 checksum of the installed helper. It equals `sha256sum helper/seawall-helper` of the copy that the tool ships. `seawall scope check` compares the two and refuses a target where they differ.

## The facts

`seawall-helper inspect <fact> [<argument>]` prints one fact on one line and changes nothing on the target.

| Fact | Argument | Values |
| --- | --- | --- |
| `ssh_password_login` | None | `enabled` or `disabled` |
| `account_state` | An account name that matches `^[a-z_][a-z0-9_-]{0,31}$` | `absent`, `locked` or `unlocked` |
| `listening` | A TCP port from 1 to 65535, with no leading zero | `not-listening`, `local-only`, `non-local firewall=allowed`, `non-local firewall=restricted` or `non-local firewall=blocked` |
| `package_version` | A package name that matches `^[a-z0-9][a-z0-9+.-]+$` | The installed version, such as `1:10.0p1-7+deb13u4`, or `not-installed` |
| `helper_checksum` | None | The 64 hex digits of the SHA-256 checksum of `/usr/local/sbin/seawall-helper` |
| `pending` | None | The plan ids with a saved state or a scheduled reverse, one per line and sorted, or `none` |

`ssh_password_login` is `enabled` when SSH takes the account password: `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` with `UsePAM yes`, where PAM asks for the password. Each counts globally or in a `Match` block.

The firewall part of `listening` reads `nft list ruleset` for the address families that the listener serves. A table with `flags dormant` filters nothing and does not count. It is `blocked` when an input chain with `policy drop` has no accept rule for the port, `restricted` when every such accept rule carries a source-address match, and `allowed` otherwise. When the helper is unsure, it reports `allowed`.

The exit code tells the result:

*   0: the helper printed the fact.
*   1: the helper cannot read the fact, for example because a command failed or printed an unexpected form. It prints one line with the reason on stderr and never guesses a value.
*   64: the helper refused the input: no mode, an unknown mode, a mode that is not written yet, an unknown fact, a wrong number of arguments or an argument that breaks its rule. It prints one line with the reason on stderr and runs no command.

`ssh_password_login` runs `sshd -T`, which needs the folder `/run/sshd` that the `ssh` service creates. When `ssh` is not running, the fact exits 1. A read over SSH always finds `ssh` running, also on Ubuntu 24.04, where the first connection starts it.
