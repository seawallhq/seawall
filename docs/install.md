# Install Seawall on the tool's machine

These steps install milestone M0 of Seawall on the tool's machine: the `seawall` command line and the gateway service. They hold for Debian 13 and Ubuntu 24.04 LTS. Each target server also needs the helper, which [helper/install.md](../helper/install.md) installs. The design is in [docs/designs/seawall.md](designs/seawall.md), "Processes on the tool's machine" and "8. `packaging/` (M0)".

Run the steps from the root of a copy of this repository. The steps that write under `/etc`, `/usr/local/bin` and `/var/lib` run with `sudo`. `seawall init` runs with `sudo` too, because it sets the owners of the keys.

## What you need

*   A Debian 13 or Ubuntu 24.04 machine with systemd. It needs SSH access to each target.
*   The Rust toolchain that `rust-toolchain.toml` pins, to build the programs. rustup installs it.

## 1. Build and install the programs

Build as your own user, then install as root:

```sh
cargo build --release --locked
sudo install -o root -g root -m 0755 target/release/seawall target/release/seawall-gatewayd /usr/local/bin/
```

## 2. Create the users and groups

```sh
sudo install -D -o root -g root -m 0644 packaging/sysusers.conf /etc/sysusers.d/seawall.conf
sudo systemd-sysusers
```

This creates two service users with no password and no login shell. `seawall-gw` runs the gateway, and `seawall-exec` runs the executor. Each user gets a group of its own name. It also creates the two role groups, `seawall-operators` and `seawall-approvers`.

## 3. Install the configuration file

```sh
sudo install -D -o root -g root -m 0644 packaging/config.toml /etc/seawall/config.toml
```

The file holds four settings with these defaults:

*   The guard delay: 300 seconds.
*   The plan expiry: 86400 seconds, 24 hours.
*   The record folder: `/var/lib/seawall/record`.
*   The record file size: 16777216 bytes, 16 MiB.

The gateway reads the guard delay and the plan expiry at each `fix_plan`. A missing or invalid file makes `fix_plan` refuse with `config_invalid`. The gateway takes its record folder from the unit and its record file size from a constant. Both match the file.

## 4. Create the installation and the keys

```sh
sudo seawall init
```

`seawall init` writes the installation identifier to `/etc/seawall/installation`. It also creates two SSH key pairs: the read key for the gateway and the write key for the executor. It prints the identifier and both public key lines. Keep the public lines for the targets. They are also in `/var/lib/seawall/keys/read.pub` and `/var/lib/seawall/keys/write.pub`.

## 5. Write the scope file

The scope file lists the targets. Write it to `/etc/seawall/scope.toml`, owner root and mode 0644. It holds addresses and host keys, and no secret. Each target has a `name`, a `host`, a `port` (default 22) and the target's `ssh-ed25519` host key line. For example:

```toml
[[target]]
name = "web1"
host = "192.0.2.10"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."
```

On the target, `cat /etc/ssh/ssh_host_ed25519_key.pub` prints its host key line. The design gives the rules of the file in "Processes on the tool's machine", under "Scope file".

## 6. Start the gateway

```sh
sudo install -o root -g root -m 0644 packaging/seawall-gatewayd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now seawall-gatewayd.service
systemctl status seawall-gatewayd.service
```

The unit reads the installation identifier from `/etc/seawall/installation`. Before `seawall init` has run, the start fails, and `systemctl status` names the missing file.

Never install or enable `packaging/seawall-executord.service` before M2 ships the fix flow of the gateway. Until then nothing calls `seawall-executord`, and its arguments can change.

## 7. Give people their roles

The gateway decides the role of each caller from the caller's groups. A member of `seawall-operators` can view and plan. A member of `seawall-approvers` can also approve. Any other user has no role, and the gateway refuses that user.

```sh
sudo usermod -aG seawall-operators <user>
```

The record folder belongs to the group `seawall-operators`. So add an approver who runs the `seawall evidence` commands to `seawall-operators` too. A new group takes effect at the user's next login.

## 8. Prepare each target

Follow [helper/install.md](../helper/install.md) on each target. It installs the two accounts, the helper, its permission rule and the two public keys from step 4.

## 9. Check the targets

```sh
seawall scope check
```

It prints each target with its state. A target is `clean` when its host key matches the scope file. Its helper must also match the helper that ships with the tool.

Then run the checks:

```sh
seawall check
```

It prints one line for each check on each target, with its state, such as `clean` or `finding`.

## Layout

| Path | Owner and mode | What it holds |
| --- | --- | --- |
| `/usr/local/bin/seawall` | root, 0755 | The command line |
| `/usr/local/bin/seawall-gatewayd` | root, 0755 | The gateway |
| `/usr/local/bin/seawall-executord` | root, 0755 | The executor, from milestone M2 |
| `/etc/sysusers.d/seawall.conf` | root, 0644 | The service users and the role groups |
| `/etc/systemd/system/seawall-gatewayd.service` | root, 0644 | The gateway unit |
| `/etc/systemd/system/seawall-executord.service` | root, 0644 | The executor unit, from milestone M2 |
| `/etc/seawall/` | root, 0755 | The configuration and the scope file |
| `/etc/seawall/config.toml` | root, 0644 | The configuration file |
| `/etc/seawall/installation` | root, 0644 | The installation identifier, from `seawall init` |
| `/etc/seawall/scope.toml` | root, 0644 | The scope file |
| `/var/lib/seawall/` | root, 0755 | The home folder of both service users |
| `/var/lib/seawall/keys/` | root, 0755 | The keys, from `seawall init` |
| `/var/lib/seawall/keys/gw/` | `seawall-gw`, 0700 | The read key `read`, mode 0600 |
| `/var/lib/seawall/keys/exec/` | `seawall-exec`, 0700 | The write key `write`, mode 0600 |
| `/var/lib/seawall/keys/read.pub`, `write.pub` | root, 0644 | The public key lines for the targets |
| `/var/lib/seawall/record/` | `seawall-gw`, group `seawall-operators`, 0750 | The record. Its files are 0640. systemd creates the folder when the gateway starts |
| `/run/seawall/` | `seawall-gw`, 0755 | The gateway socket `gateway.sock`, mode 0666. systemd creates the folder when the gateway starts |
| `/run/seawall-executor/` | `seawall-exec`, 0755 | The executor socket `executor.sock`, from milestone M2 |
