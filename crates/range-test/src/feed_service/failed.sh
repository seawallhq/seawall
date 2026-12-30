#!/bin/sh
# Stops the server of the case and removes its authority. The next download must fail and leave the data. It
# prints the state of the unit and what the run said.
# --fresh also removes the links to the authority in /etc/ssl/certs.
set -eu
systemctl stop seawall-range-feed.service
rm -f /usr/local/share/ca-certificates/seawall-range-feed.crt
update-ca-certificates --fresh >/dev/null 2>&1
before=$(readlink /var/lib/seawall-feed/current)
start=$(date +%s)
if systemctl start seawall-fetch.service 2>/dev/null; then
  echo "a download without a server ends well" >&2
  exit 1
fi
systemctl is-failed seawall-fetch.service
if [ "$(readlink /var/lib/seawall-feed/current)" != "$before" ]; then
  echo "a failed download changed the data" >&2
  exit 1
fi
journalctl --sync
journalctl -u seawall-fetch.service --since "@$start" -o cat | grep '^seawall-fetch: '
