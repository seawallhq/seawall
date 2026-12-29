#!/bin/sh
# Keeps the programs of the image that change /etc on their own from doing so during the case. The folder
# $1 is the one of save.sh. The agent runs it as root.
set -eu
# At its start, fwupd changes the mode of its file from the 0644 of the image to 0640, once. Its timer can
# start it at any time. So this start makes the change before the first state, also when fwupd ran before.
# The agent waits for 60 seconds and does not end the script, so the limit here is lower.
if systemctl cat fwupd.service >/dev/null 2>&1; then
  chmod 0644 /etc/fwupd/fwupd.conf
  timeout 50 systemctl restart fwupd.service
fi
# A snap refresh writes unit files at any time, so snapd stops until restore.sh starts it again. The names
# are there before the stop, so restore.sh also takes back a stop that was cut short.
for unit in snapd.socket snapd.service; do
  if systemctl is-active --quiet "$unit"; then echo "$unit"; fi
done >"$1/snapd"
if [ -s "$1/snapd" ]; then systemctl stop snapd.socket snapd.service; fi
