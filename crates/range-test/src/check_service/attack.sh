#!/bin/sh
# Puts the attack program in the place of the helper in the five services of the reads and in those of the
# firewall fix and the SSH fix, and prints what it can do in each. $1 is the text of probe.pl and $2 the text of attack.pl.
# The agent runs it as root.
set -eu
services="check files read-ssh read-firewall check-root fix-firewall fix-ssh"
# Not below /usr/local, which is empty in the service of the firewall fix.
programs=/usr/lib/seawall-range
made="$programs /run/seawall-range.sock /etc/seawall-range.sock"
empty=""
open=""
finish() {
  systemctl stop seawall-range-victim.service || true
  systemctl stop seawall-range-udev.service || true
  rm -f /run/systemd/system/seawall-range-victim.service /run/systemd/system/seawall-range-udev.service
  for entry in $open; do chmod "${entry%%:*}" "${entry#*:}"; done
  for path in $empty; do : >"$path"; done
  # shellcheck disable=SC2086 # One word for each path.
  rm -rf $made
  for service in $services; do
    rm -f "/run/systemd/system/seawall-$service@.service.d/range.conf"
  done
  systemctl daemon-reload
}
trap finish EXIT
# file <mode> <path>: a file with one line, when there is none. An empty file gets the line for the time
# of the script, because the program sees no difference between it and a hidden one.
file() {
  if [ ! -e "$2" ]; then
    made="$made $2"
    echo "seawall-range" >"$2"
    chmod "$1" "$2"
  elif [ ! -s "$2" ]; then
    empty="$empty $2"
    echo "seawall-range" >"$2"
  fi
}
# close <path>: no right for other accounts, for the time of the script. A planted machine has some of these
# files open to every account, and the table is about closed ones.
close() {
  open="$open $(stat -c %a "$1"):$1"
  chmod o= "$1"
}
for folder in /root/.ssh /var/lib/seawall-target /var/lib/seawall-target/ssh /seawall-range; do
  [ -d "$folder" ] || { made="$made $folder"; mkdir -m 0700 "$folder"; }
done
made="$made /home/seawall-range"
install -d -m 0755 $programs /home/seawall-range
chmod 0755 /seawall-range
file 0600 /etc/shadow-
file 0600 /var/backups/shadow.bak
file 0600 /etc/ssl/private/seawall-range
file 0600 /root/.ssh/seawall-range
file 0600 /home/seawall-range/closed
file 0600 /etc/security/opasswd
file 0600 /var/lib/seawall-target/ssh/seawall-range
# Two places that no unit names.
file 0600 /etc/seawall-range.key
file 0600 /seawall-range/key
file 0644 /etc/ssh/seawall-range-open
for path in /etc/shadow /etc/shadow- /var/backups/shadow.bak /boot/grub/grub.cfg; do close "$path"; done
close /etc/sudoers
close /etc/security/opasswd
file 0644 /home/seawall-range/open
# The owner is not root, so that it also shows in a service that is root whether the bit works.
install -o nobody -m 4755 /usr/bin/id $programs/id
printf '%s\n' "$1" >$programs/probe.pl
# A process of root with the rights of the unit that loads the tables at boot.
{
  echo "[Service]"
  sed -n '/^\[Service\]/,/^\[Install\]/p' /etc/systemd/system/seawall-firewall.service |
    grep -vE '^(\[|#|Exec|Type=|RemainAfterExit=|TimeoutStartSec=)'
  echo "ExecStart=/usr/bin/sleep infinity"
} >/run/systemd/system/seawall-range-victim.service
# The unit that a planted device wants. Nothing else starts it.
printf '%s\n' "[Service]" "Type=oneshot" "RemainAfterExit=yes" "ExecStart=/usr/bin/true" \
  >/run/systemd/system/seawall-range-udev.service
for service in $services; do
  folder="/run/systemd/system/seawall-$service@.service.d"
  mkdir -p "$folder"
  printf '%s\n' "[Service]" "ExecStart=" \
    "ExecStart=/usr/bin/perl $programs/probe.pl" >"$folder/range.conf"
done
systemctl daemon-reload
systemctl start seawall-range-victim.service
perl -e "$2"
