#!/bin/sh
# Enables the timer as the guide does, prints the seconds until its next run, and disables it again.
set -eu
systemctl enable --now seawall-fetch.timer
next=$(systemctl show seawall-fetch.timer -p NextElapseUSecRealtime --value)
echo $(($(date -d "$next" +%s) - $(date +%s)))
systemctl disable --now seawall-fetch.timer
