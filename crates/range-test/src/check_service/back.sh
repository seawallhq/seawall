#!/bin/sh
# Takes away what plant.sh, refusals.sh, sandbox.sh, mounts.sh, reach.sh and attack.sh made and puts back what was
# there. It works after a part of each too, and does nothing when there is nothing. The agent runs it as
# root. refusals.sh, mounts.sh, reach.sh and attack.sh clean up themselves. The paths here are those with a name of the case, for a
# run that was killed before that.
set -eu
kept=/var/lib/seawall-range-kept
for service in check files read-ssh read-firewall check-root fix-firewall undo-firewall fix-ssh undo-ssh; do
  rm -f "/run/systemd/system/seawall-$service@.service.d/range.conf"
done
systemctl stop seawall-range-cgroup.service seawall-range-victim.service seawall-range-udev.service \
  seawall-range-root.service seawall-range-nobody.service seawall-range-fix-account.service 2>/dev/null || true
# The slow service first, so that no stop waits for it. A path of an automount that still waits is not opened.
systemctl stop seawall-range-slow.service 2>/dev/null || true
for auto in home srv-seawall_range_slow usr-lib-seawall_range_slow; do
  systemctl stop "$auto.automount" "$auto.mount" 2>/dev/null || true
  rm -f "/run/systemd/system/$auto.automount" "/run/systemd/system/$auto.mount"
done
rmdir /srv/seawall_range_slow /usr/lib/seawall_range_slow 2>/dev/null || true
umount /usr/lib/seawall-range/late 2>/dev/null || true
rm -f /run/systemd/system/seawall-range-slow.service /etc/ssh/sshd_config.d/seawall-range-slow.conf
rm -f /run/systemd/system/seawall-range-cgroup.service /run/systemd/system/seawall-range-victim.service \
  /run/systemd/system/seawall-range-udev.service
systemctl daemon-reload
# The signed firewall fix of mounts.sh. The undo of the helper also stops its timer. What a killed run left without
# a whole state goes after that.
for path in /var/lib/seawall-target/firewall/mounts-* /var/lib/seawall-pending/firewall/mounts-*; do
  [ -e "$path" ] || continue
  id=${path##*/}
  /usr/local/sbin/seawall-helper reverse "$id" || true
  systemctl stop "seawall-undo-firewall@$id.timer" 2>/dev/null || true
  nft delete table inet "seawall-$id" 2>/dev/null || true
  rm -rf "/var/lib/seawall-target/firewall/$id" "/var/lib/seawall-pending/firewall/$id"
done
# The folder has two mounts, one over the other.
while umount /srv/seawall-range/two 2>/dev/null; do :; done
nft delete table inet seawall_range_probe 2>/dev/null || true
nft delete table inet seawall-seawall-range 2>/dev/null || true
ip address delete 203.0.113.77/32 dev lo 2>/dev/null || true
# Only the copy that attack.sh planted has this text.
for path in /etc/shadow- /var/backups/shadow.bak; do
  if [ "$(cat "$path" 2>/dev/null)" = seawall-range ]; then rm "$path"; fi
done
rm -rf /etc/pam.d/seawall-range-link /etc/pam.d/seawall-range-folder /etc/seawall-range.conf \
  /etc/rsyslog.d/seawall-range.conf /root/.ssh/seawall-range /etc/ssl/private/seawall-range \
  /etc/ssh/seawall-range-open /etc/ssh/sshd_config.d/seawall-range-link.conf /home/seawall-range \
  /var/lib/seawall-target/ssh/seawall-range /var/lib/seawall-pending/ssh/seawall-range \
  /var/lib/seawall-target/firewall/seawall-range /var/lib/seawall-pending/firewall/seawall-range \
  /var/lib/seawall-range-reach \
  /usr/lib/seawall-range /seawall-range /etc/seawall-range.key /etc/seawall-range.sock /run/seawall-range.sock
if id seawall-range >/dev/null 2>&1; then userdel seawall-range; fi
[ -d "$kept" ] || exit 0
if [ -f "$kept/new" ]; then
  while read -r path; do rm -rf "/${path:?}"; done <"$kept/new"
fi
[ ! -f "$kept/old.tar" ] || tar -C / -xpf "$kept/old.tar"
rm -rf "$kept"
