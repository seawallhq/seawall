#!/bin/sh
# Removes what the uninstall commands leave, such as the approvers file and the units of the range. The
# machine then has nothing of Seawall, as before a first install. The agent runs it as root.
set -eu
rm -rf /etc/seawall-target /etc/systemd/system/seawall-*
find /etc/systemd/system -name 'seawall-*' -type l -delete
systemctl daemon-reload
for account in read write check files read-ssh read-firewall fix-firewall; do
  if grep -q "^seawall-$account:" /etc/passwd /etc/group; then
    echo "the uninstall commands left seawall-$account" >&2
    exit 1
  fi
done
[ ! -e /usr/local/sbin/seawall-helper ]
