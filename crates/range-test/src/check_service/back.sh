#!/bin/sh
# Takes away what plant.sh, refusals.sh, sandbox.sh and attack.sh made and puts back what was there. It
# works after a part of each too, and does nothing when there is nothing. The agent runs it as root.
# refusals.sh and attack.sh clean up themselves. The paths here are those with a name of the case, for a
# run that was killed before that.
set -eu
kept=/var/lib/seawall-range-kept
rm -f /run/systemd/system/seawall-check@.service.d/range.conf \
  /run/systemd/system/seawall-files@.service.d/range.conf \
  /run/systemd/system/seawall-check-root@.service.d/range.conf
systemctl daemon-reload
rm -rf /etc/pam.d/seawall-range-link /etc/pam.d/seawall-range-folder /etc/seawall-range.conf \
  /etc/rsyslog.d/seawall-range.conf /root/.ssh/seawall-range /etc/ssl/private/seawall-range \
  /etc/ssh/seawall-range-open /home/seawall-range /var/lib/seawall-target/seawall-range \
  /usr/local/lib/seawall-range
if id seawall-range >/dev/null 2>&1; then userdel seawall-range; fi
[ -d "$kept" ] || exit 0
if [ -f "$kept/new" ]; then
  while read -r path; do rm -rf "/${path:?}"; done <"$kept/new"
fi
[ ! -f "$kept/old.tar" ] || tar -C / -xpf "$kept/old.tar"
rm -rf "$kept"
