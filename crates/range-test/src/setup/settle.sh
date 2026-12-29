#!/bin/sh
# Prepares the programs of the image that change /etc on their own. The folder $1 is the one of save.sh.
# The agent runs it as root, through limit.sh. fwupd.sh runs directly after it.
set -eu
# At its start, fwupd changes the mode of its file from the 0644 of the image to 0640, once. The case
# begins with the mode of the image, also when fwupd ran before.
if [ -e /etc/fwupd/fwupd.conf ]; then chmod 0644 /etc/fwupd/fwupd.conf; fi
# A snap refresh writes unit files at any time, so snapd stops until snapd.sh starts it again. The names
# are there before the stop, so snapd.sh also takes back a stop that was cut short.
for unit in snapd.socket snapd.service; do
  if systemctl is-active --quiet "$unit"; then echo "$unit"; fi
done >"$1/snapd"
if [ -s "$1/snapd" ]; then systemctl stop snapd.socket snapd.service; fi
