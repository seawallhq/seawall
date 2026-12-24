#!/bin/sh
# Takes away what old.sh made, as "Replace an earlier helper" of helper/install.md does. It works after
# a part of old.sh too. The agent runs it as root.
set -eu
for account in seawall-read seawall-write; do
  i=0
  until usermod -d "/etc/seawall-target/login/$account" "$account"; do
    i=$((i + 1))
    [ "$i" -le 20 ] || exit 1
    sleep 1
  done
done
rm -f /etc/sudoers.d/seawall
rm -rf /var/lib/seawall-read /var/lib/seawall-write
