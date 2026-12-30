#!/bin/sh
# Removes everything that the case feed-service made, also after a part of it. The agent runs it as root.
set -u
systemctl stop seawall-fetch.timer seawall-fetch.service seawall-gatewayd.service seawall-range-feed.service 2>/dev/null
systemctl disable seawall-fetch.timer 2>/dev/null
rm -rf /run/systemd/system/seawall-fetch.service.d /etc/seawall /var/lib/seawall /var/lib/seawall-feed \
  /var/lib/seawall-range-feed /srv/seawall-feeds \
  /etc/seawall-range-open /usr/seawall-range-open /var/lib/seawall-range-open /tmp/seawall-range-open
rm -f /etc/systemd/system/seawall-fetch.service /etc/systemd/system/seawall-fetch.timer \
  /etc/systemd/system/seawall-gatewayd.service /etc/sysusers.d/seawall.conf \
  /var/lib/systemd/timers/stamp-seawall-fetch.timer \
  /usr/local/bin/seawall-fetch /usr/local/bin/seawall-gatewayd
systemctl daemon-reload
systemctl reset-failed seawall-fetch.service seawall-gatewayd.service seawall-range-feed.service 2>/dev/null
# Without --fresh, the links to a removed certificate stay in /etc/ssl/certs.
if [ -e /usr/local/share/ca-certificates/seawall-range-feed.crt ] ||
  [ -L /etc/ssl/certs/seawall-range-feed.pem ]; then
  rm -f /usr/local/share/ca-certificates/seawall-range-feed.crt
  update-ca-certificates --fresh >/dev/null 2>&1
fi
for user in seawall-retest seawall-exec seawall-gw seawall-lookup seawall-feed; do
  if getent passwd "$user" >/dev/null; then userdel "$user"; fi
done
for group in seawall-retest seawall-exec seawall-gw seawall-lookup seawall-feed seawall-operators seawall-approvers; do
  if getent group "$group" >/dev/null; then groupdel "$group"; fi
done
left=$(
  getent passwd seawall-feed seawall-gw
  getent group seawall-operators
  ls -d /etc/seawall /var/lib/seawall /var/lib/seawall-feed /etc/systemd/system/seawall-fetch.* \
    /etc/ssl/certs/seawall-range-feed.pem 2>/dev/null
)
if [ -n "$left" ]; then
  echo "the case feed-service left $left" >&2
  exit 1
fi
