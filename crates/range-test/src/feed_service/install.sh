#!/bin/sh
# Installs the gateway and the download from the files in the folder $1, as docs/install.md does, with a
# key that is thrown away and an empty scope file. Then it starts the gateway, before any download. It
# prints the version of systemd and the folder of the kept copy.
set -eu
cd "$1"
version=$(systemctl --version)
echo "${version%%
*}"
install -o root -g root -m 0755 seawall-fetch seawall-gatewayd /usr/local/bin/
install -D -o root -g root -m 0644 sysusers.conf /etc/sysusers.d/seawall.conf
systemd-sysusers
install -d -o root -g root -m 0755 /etc/seawall /var/lib/seawall /var/lib/seawall/keys
install -o root -g root -m 0644 config.toml approvers approvers-revoked /etc/seawall/
echo range >/etc/seawall/installation
: >/etc/seawall/scope.toml
chmod 0644 /etc/seawall/installation /etc/seawall/scope.toml
install -d -o seawall-gw -g seawall-gw -m 0700 /var/lib/seawall/keys/gw
ssh-keygen -q -t ed25519 -N '' -C range -f /var/lib/seawall/keys/gw/read
chown seawall-gw:seawall-gw /var/lib/seawall/keys/gw/read
install -o root -g root -m 0644 seawall-gatewayd.service seawall-fetch.service seawall-fetch.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start seawall-gatewayd.service
tries=0
until [ -S /run/seawall/gateway.sock ]; do
  tries=$((tries + 1))
  if [ "$tries" -gt 100 ]; then
    journalctl -u seawall-gatewayd.service -n 20 -o cat >&2
    exit 1
  fi
  sleep 0.2
done
systemctl is-active seawall-gatewayd.service
if [ -e /var/lib/seawall-feed ]; then
  echo "/var/lib/seawall-feed is there before the first download" >&2
  exit 1
fi
stat -c '%n %U %G %a' /var/lib/seawall/advisories
