#!/bin/sh
# Saves everything of Seawall on this machine in the folder $1, for restore.sh. The agent runs it as root.
# The packed files keep their numeric owners, which are right again with the saved account files.
set -eu
cd /
find etc usr/local var/lib -name '*seawall*' -prune ! -path var/lib/seawall-range -print0 |
  tar --null --numeric-owner -cpf "$1/installed.tar" -T -
mkdir -p "$1/accounts"
for file in passwd group shadow gshadow; do cp -p "/etc/$file" "$1/accounts/$file"; done
systemctl is-enabled seawall-firewall.service >"$1/boot-unit" || true
: >"$1/saved"
# A planted machine has this file open to every account. The check service could then read it without the
# part for it, and the case is about a closed one. restore.sh puts the saved mode back.
chmod o= /etc/shadow
