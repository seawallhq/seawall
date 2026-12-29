#!/bin/sh
# Starts the units of snapd that settle.sh stopped. Their names are in the folder $1. The agent runs it as
# root, through limit.sh.
set -eu
if [ -s "$1/snapd" ]; then xargs systemctl start <"$1/snapd"; fi
