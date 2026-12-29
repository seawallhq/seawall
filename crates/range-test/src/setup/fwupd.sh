#!/bin/sh
# Restarts fwupd where the machine has it, and then prints "started". It returns when the daemon is ready.
# A restart, because a timer can have started fwupd already. The agent runs it as root, through limit.sh.
set -eu
if systemctl cat fwupd.service >/dev/null 2>&1; then
  systemctl restart fwupd.service
  echo started
fi
