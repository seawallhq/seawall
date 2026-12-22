#!/bin/sh
# range/provision.sh: provisions one range machine. It runs as root, inside the machine, from the
# cloud-init runcmd that range/up.sh writes. up.sh puts this script, the file provision.env and
# staging copies of the permission rule, of the approvers file, of the boot unit
# seawall-firewall.service and of its nftables.service drop-in in /var/lib/seawall-range/, and the
# amd64 helper binary and the machine's plant script plants.sh on the cloud-init seed, the
# vfat disk with the label CIDATA. The steps follow helper/install.md. Beyond them, it installs
# and starts qemu-guest-agent, the admin channel of the range (range/README.md), and adds no
# account, sudo rule or SSH setting for it.
#
# The role of the machine (range/machines.toml) sets the apt sources:
#   clean, planted  the sources become the dated snapshot of the image, and python3 is installed
#                   for the planted listener. On Ubuntu, they also have the suite noble-updates
#                   of the snapshot: the image has libraries from it, and some plant packages
#                   install only with a package of the same version.
#   default         /etc/apt stays as the image has it. Each apt call of this script reads the
#                   snapshot list and keeps its package lists and cache in folders of its own
#                   under /var/lib/seawall-range/apt/, so the image's running apt timers share
#                   only the dpkg lock with it.
# Then it runs plants.sh, the output of seawall-library plants for the machine. A default
# machine's script runs no action.
#
# With SEAWALL_BOOT_KERNEL set, it installs linux-image-<release> from the snapshot, makes it
# GRUB's default entry, enables the unit seawall-range-provision.service, which runs this script
# again on the next boot, and reboots. cloud-init does not run runcmd again. The second run sees
# the marker file rebooting, fails unless uname -r is the release, disables the unit and goes on
# after the kernel step.
#
# The script stops at the first error. Then it writes "seawall-range: provision failed" to the
# serial console, where up.sh looks for it. It installs the helper as its last command, so a
# helper_checksum read that works means that every step before it is done.
#
# At the start of each step, it writes "seawall-range: step <name> <epoch seconds> <uptime seconds>"
# to the serial console, from which up.sh says how long each step took. The steps are package-lists,
# packages, kernel (only with SEAWALL_BOOT_KERNEL), accounts, plants, helper and done.
set -eu

stage=/var/lib/seawall-range
rebooting=0

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$rebooting" = 0 ]; then
    echo "seawall-range: provision failed (exit $rc)" >/dev/ttyS0 || true
  fi
}
trap on_exit EXIT

# step <name>: marks the start of a step on the serial console. The line feed before it ends a line that
# the kernel or a service left open. A mark that cannot be written is lost, and the script goes on.
step() {
  uptime=0
  {
    read -r uptime _ </proc/uptime
    printf '\nseawall-range: step %s %s %s\n' "$1" "$(date +%s)" "${uptime%%.*}" >/dev/ttyS0
  } 2>/dev/null || true
}

# provision.env sets SEAWALL_ROLE (default, clean or planted), SEAWALL_BOOT_KERNEL (a kernel
# release or empty), SEAWALL_APT_SNAPSHOT, SEAWALL_READ_KEY and SEAWALL_WRITE_KEY. up.sh checks
# every value before it writes the file.
# shellcheck source=/dev/null
. "$stage/provision.env"

export DEBIAN_FRONTEND=noninteractive
case "$SEAWALL_ROLE" in
  clean | planted)
    apt_get() {
      apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false "$@"
    }
    ;;
  default)
    apt_get() {
      apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false \
        -o Dir::Etc::SourceList="$stage/snapshot.list" -o Dir::Etc::SourceParts=/nonexistent \
        -o Dir::State::Lists="$stage/apt/lists" -o Dir::Cache="$stage/apt/cache" "$@"
    }
    ;;
  *)
    echo "provision.sh: unknown role $SEAWALL_ROLE" >&2
    exit 1
    ;;
esac

# shellcheck source=/dev/null
. /etc/os-release

if [ -e "$stage/rebooting" ]; then
  # The second run, after the reboot into SEAWALL_BOOT_KERNEL.
  release=$(uname -r)
  if [ "$release" != "$SEAWALL_BOOT_KERNEL" ]; then
    echo "seawall-range: booted the kernel $release, not $SEAWALL_BOOT_KERNEL" >/dev/ttyS0 || true
    exit 1
  fi
  systemctl disable seawall-range-provision.service
  rm -f "$stage/rebooting"
else
  step package-lists
  # The apt sources: the dated snapshot of range/machines.toml, so that the planted and the
  # fixed package versions stay installable. Ubuntu also needs universe, where qemu-guest-agent
  # is; Debian has it in main.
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
  if [ "$SEAWALL_ROLE" = default ]; then
    list=$stage/snapshot.list
    mkdir -p "$stage/apt/lists/partial" "$stage/apt/cache/archives/partial"
  else
    list=/etc/apt/sources.list.d/seawall-range-snapshot.list
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
  fi
  printf 'deb %s %s %s
deb %s %s-security %s
' \
    "$archive" "$VERSION_CODENAME" "$components" "$security" "$VERSION_CODENAME" "$components" \
    >"$list"
  if [ "$ID" = ubuntu ] && [ "$SEAWALL_ROLE" != default ]; then
    printf 'deb %s %s-updates %s\n' "$archive" "$VERSION_CODENAME" "$components" >>"$list"
  fi
  apt_get update

  step packages
  # helper/install.md step 1: the packages. qemu-guest-agent answers on the admin channel that
  # range/up.sh gives the machine, and python3 serves the planted listener.
  packages="openssh-server iproute2 nftables sudo qemu-guest-agent"
  [ "$SEAWALL_ROLE" = default ] || packages="$packages python3"
  # shellcheck disable=SC2086
  apt_get install $packages
  # The package's udev rule can have started the agent already; a start of a running unit does
  # nothing.
  systemctl start qemu-guest-agent

  if [ -n "$SEAWALL_BOOT_KERNEL" ]; then
    step kernel
    apt_get install "linux-image-$SEAWALL_BOOT_KERNEL"
    update-grub
    # The ids of GRUB's menu entries, as /etc/grub.d/10_linux writes them: the submenu
    # gnulinux-advanced-<device id> and its entry gnulinux-<release>-advanced-<device id>.
    ids=$(grep -o "'gnulinux-[^']*'" /boot/grub/grub.cfg | tr -d "'")
    submenu=$(printf '%s\n' "$ids" | awk 'index($0, "gnulinux-advanced-") == 1 { print; exit }')
    entry=$(printf '%s\n' "$ids" | awk -v p="gnulinux-$SEAWALL_BOOT_KERNEL-advanced-" 'index($0, p) == 1 { print; exit }')
    if [ -z "$submenu" ] || [ -z "$entry" ]; then
      echo "seawall-range: /boot/grub/grub.cfg has no menu entry of the kernel $SEAWALL_BOOT_KERNEL" >/dev/ttyS0 || true
      exit 1
    fi
    printf 'GRUB_DEFAULT="%s>%s"\n' "$submenu" "$entry" >/etc/default/grub.d/99-seawall-range.cfg
    update-grub
    cat >/etc/systemd/system/seawall-range-provision.service <<EOF
[Unit]
Description=Seawall range: provisioning after the reboot into the range kernel
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$stage/provision.sh

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable seawall-range-provision.service
    touch "$stage/rebooting"
    rebooting=1
    systemctl reboot
    exit 0
  fi
fi

step accounts
# Step 2: the two accounts.
for account in seawall-read seawall-write; do
  useradd --system --user-group --create-home --home-dir "/var/lib/$account" --shell /bin/sh --password '*' "$account"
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

# The seed, read-only, from up.sh. After a reboot its device can come up after this unit starts.
seed=$stage/seed
i=0
until [ -e /dev/disk/by-label/CIDATA ]; do
  i=$((i + 1))
  [ "$i" -le 60 ] || { echo "provision.sh: no disk with the label CIDATA" >&2; exit 1; }
  sleep 1
done
mkdir -p "$seed"
mount -o ro /dev/disk/by-label/CIDATA "$seed"

step plants
# The plants of the machine's role, from range/plants.toml.
sh "$seed/plants.sh"

# The fixture of the failing helper command of the case helper-fails of seawall-range-test
# (crates/range-test), on debian-planted only: a
# dpkg status entry for the package seawall-range-broken in the state half-installed, which
# "inspect package_version" cannot read (helper/install.md). No apt or dpkg command runs after
# it, and no shipped check names the package, so the checks of the machine read as before.
if [ "$ID" = debian ] && [ "$SEAWALL_ROLE" = planted ]; then
  printf '\n%s\n' 'Package: seawall-range-broken
Status: install ok half-installed
Priority: optional
Section: misc
Maintainer: Seawall range <range@invalid>
Architecture: all
Version: 1.0
Description: Seawall range fixture: a package that dpkg left half-installed' >>/var/lib/dpkg/status
fi

step helper
# Step 6: the approvers file, with the range's test approver key.
install -d -o root -g root -m 0755 /etc/seawall-target
install -o root -g root -m 0644 "$stage/approvers" /etc/seawall-target/approvers

# The boot unit of the firewall tables and the drop-in of nftables.service. The unit is only
# enabled, not started: it runs the helper, which comes last, and the table file of a planted
# machine must stay unloaded.
install -o root -g root -m 0644 "$stage/seawall-firewall.service" \
  /etc/systemd/system/seawall-firewall.service
install -d -o root -g root -m 0755 /etc/systemd/system/nftables.service.d
install -o root -g root -m 0644 "$stage/nftables-seawall.conf" \
  /etc/systemd/system/nftables.service.d/seawall.conf
systemctl daemon-reload
systemctl enable seawall-firewall.service

# Step 3, last: the helper binary, from the seed. Nothing writes the helper's path before.
install -o root -g root -m 0755 "$seed/seawall-helper" /usr/local/sbin/seawall-helper
umount "$seed"
step "done"
echo "seawall-range: provision done" >/dev/ttyS0 || true
