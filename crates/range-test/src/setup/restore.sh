#!/bin/sh
# Puts back what save.sh saved in the folder $1, also after a part of the case. The agent runs it as root.
set -eu
[ -e "$1/saved" ] || exit 0
for name in fix-ssh fix-account fix-firewall guard-firewall check files read-ssh read-firewall check-root; do
  systemctl disable --now "seawall-$name.socket" 2>/dev/null || true
done
systemctl stop 'seawall-*@*.service'
rm -rf /etc/seawall-target /etc/systemd/system/seawall-* /run/seawall-target
rm -f /etc/systemd/system/sockets.target.wants/seawall-*
for file in passwd group shadow gshadow; do cp -p "$1/accounts/$file" "/etc/$file"; done
tar -C / --numeric-owner -xpf "$1/installed.tar"
systemctl daemon-reload
for file in /etc/systemd/system/seawall-*.socket; do systemctl enable --now "${file##*/}"; done
if grep -qx enabled "$1/boot-unit"; then systemctl enable seawall-firewall.service; fi
# The units that settle.sh stopped. They come last, so a fault of snapd cannot keep the install away.
if [ -s "$1/snapd" ]; then xargs systemctl start <"$1/snapd"; fi
