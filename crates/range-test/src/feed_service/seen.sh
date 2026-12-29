#!/bin/sh
# What a run since the time $1 has left: the result of the unit, what it said, and the data as the gateway's
# user reads it.
set -u
systemctl show seawall-fetch.service -p Result -p ActiveState
journalctl --sync
journalctl -u seawall-fetch.service --since "@$1" -o cat
runuser -u seawall-gw -- cat /var/lib/seawall-feed/current/meta.json 2>&1
exit 0
