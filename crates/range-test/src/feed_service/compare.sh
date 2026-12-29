#!/bin/sh
# Prints the values $2 of the unit as systemd holds them, then its lines about the units since the time $1.
# A key that systemd does not know, or a value that it refuses, has a line with the file and the line number.
set -eu
systemctl show seawall-fetch.service --all -p "$2"
journalctl --sync
journalctl _PID=1 --since "@$1" -o cat | grep -F /seawall-fetch. || true
