#!/bin/sh
# range/provision.sh: provisions one range machine. It runs once, as root, inside the
# machine, from the cloud-init runcmd that range/up.sh writes. up.sh puts this script, the
# file provision.env and staging copies of the permission rule and of the approvers file in
# /var/lib/seawall-range/, and the amd64 helper binary on the cloud-init seed, the vfat disk with
# the label CIDATA. The steps follow helper/install.md. Beyond them, it installs and starts
# qemu-guest-agent, the admin channel of the range (range/README.md), and adds no account,
# sudo rule or SSH setting for it.
#
# The script stops at the first error. Then it writes "seawall-range: provision failed" to the
# serial console, where up.sh looks for it. It installs the helper as its last command, so a
# helper_checksum read that works means that every step before it is done.
set -eu

stage=/var/lib/seawall-range

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "seawall-range: provision failed (exit $rc)" >/dev/ttyS0 || true
  fi
}
trap on_exit EXIT

# provision.env sets SEAWALL_PLANTED (1 or 0), SEAWALL_PACKAGE, SEAWALL_PACKAGE_VERSION,
# SEAWALL_APT_SNAPSHOT, SEAWALL_GUEST_PASSWORD (planted only), SEAWALL_READ_KEY and
# SEAWALL_WRITE_KEY. up.sh checks every value before it writes the file.
# shellcheck source=/dev/null
. "$stage/provision.env"

export DEBIAN_FRONTEND=noninteractive
apt_get() {
  apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false "$@"
}

# The apt sources: the dated snapshot of range/machines.toml, so that both package versions
# stay installable. Ubuntu also needs universe, where qemu-guest-agent is; Debian has it in main.
# shellcheck source=/dev/null
. /etc/os-release
ts=$SEAWALL_APT_SNAPSHOT
case "$ID" in
  debian)
    archive="http://snapshot.debian.org/archive/debian/$ts/"
    security="http://snapshot.debian.org/archive/debian-security/$ts/"
    components=main
    ;;
  ubuntu)
    archive="http://snapshot.ubuntu.com/ubuntu/$ts/"
    security=$archive
    components="main universe"
    ;;
  *)
    echo "provision.sh: unknown distribution $ID" >&2
    exit 1
    ;;
esac
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
printf 'deb %s %s %s
deb %s %s-security %s
' \
  "$archive" "$VERSION_CODENAME" "$components" "$security" "$VERSION_CODENAME" "$components" \
  >/etc/apt/sources.list.d/seawall-range-snapshot.list
apt_get update

# helper/install.md step 1: the packages. python3 serves the planted listener, and
# qemu-guest-agent answers on the admin channel that range/up.sh gives the machine.
apt_get install openssh-server iproute2 nftables sudo python3 qemu-guest-agent
# The package's udev rule can have started the agent already; a start of a running unit does
# nothing.
systemctl start qemu-guest-agent

# Step 2: the two accounts.
for account in seawall-read seawall-write; do
  useradd --system --user-group --create-home --home-dir "/var/lib/$account" --shell /bin/sh "$account"
done

# Step 4: the permission rule.
visudo -cf "$stage/sudoers.d/seawall"
install -o root -g root -m 0440 "$stage/sudoers.d/seawall" /etc/sudoers.d/seawall
visudo -c

# Step 5: the public keys, with the forced command.
install_key() {
  install -d -o "$1" -g "$1" -m 0700 "/var/lib/$1/.ssh"
  printf '%s\n' "restrict,command=\"set -f; exec sudo -n /usr/local/sbin/seawall-helper \$SSH_ORIGINAL_COMMAND\" $2" \
    >"/var/lib/$1/.ssh/authorized_keys"
  chown "$1:$1" "/var/lib/$1/.ssh/authorized_keys"
  chmod 0600 "/var/lib/$1/.ssh/authorized_keys"
}
install_key seawall-read "$SEAWALL_READ_KEY"
install_key seawall-write "$SEAWALL_WRITE_KEY"

# The weaknesses of a planted machine, or their absence on a clean one. The file sorts after
# the helper's 00-seawall.conf and before 50-cloud-init.conf and 60-cloudimg-settings.conf,
# and sshd keeps the first value it reads.
sshd_conf=/etc/ssh/sshd_config.d/10-seawall-range.conf
if [ "$SEAWALL_PLANTED" = 1 ]; then
  printf 'PasswordAuthentication yes\n' >"$sshd_conf"

  useradd --create-home --shell /bin/bash guest
  printf 'guest:%s\n' "$SEAWALL_GUEST_PASSWORD" | chpasswd

  install -d -o root -g root -m 0755 "$stage/www"
  cat >/etc/systemd/system/seawall-range-www.service <<'EOF'
[Unit]
Description=Seawall range: the planted listener on port 8080
After=network.target

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 8080 --directory /var/lib/seawall-range/www

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now seawall-range-www.service

  apt_get install "$SEAWALL_PACKAGE=$SEAWALL_PACKAGE_VERSION"
  apt-mark hold "$SEAWALL_PACKAGE"
else
  printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >"$sshd_conf"
  apt_get install "$SEAWALL_PACKAGE=$SEAWALL_PACKAGE_VERSION"
fi
# Ubuntu 24.04 starts ssh through ssh.socket, so ssh.service can be stopped here. A stopped
# service reads the new file when the first connection starts it.
systemctl try-reload-or-restart ssh

# The fixture of the failing helper command of range/test-inspect.sh, on debian-clean only: a dpkg
# status entry for the package seawall-range-broken in the state half-installed, which
# "inspect package_version" cannot read (helper/install.md). No apt or dpkg command runs after
# it, and no shipped check file names the package, so the full check of the machine stays clean.
if [ "$ID" = debian ] && [ "$SEAWALL_PLANTED" = 0 ]; then
  printf '\n%s\n' 'Package: seawall-range-broken
Status: install ok half-installed
Priority: optional
Section: misc
Maintainer: Seawall range <range@invalid>
Architecture: all
Version: 1.0
Description: Seawall range fixture: a package that dpkg left half-installed' >>/var/lib/dpkg/status
fi

# Step 6: the approvers file, with the range's test approver key.
install -d -o root -g root -m 0755 /etc/seawall-target
install -o root -g root -m 0644 "$stage/approvers" /etc/seawall-target/approvers

# Step 3, last: the helper binary, from the seed that range/up.sh wrote. The seed is mounted
# read-only and only for the install. Nothing writes the helper's path before.
seed=$stage/seed
mkdir -p "$seed"
mount -o ro /dev/disk/by-label/CIDATA "$seed"
install -o root -g root -m 0755 "$seed/seawall-helper" /usr/local/sbin/seawall-helper
umount "$seed"
echo "seawall-range: provision done" >/dev/ttyS0 || true
