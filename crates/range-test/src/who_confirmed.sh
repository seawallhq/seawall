#!/bin/sh
# Fails unless the service of the fix kind $1 got `confirm $1 $2`, and the service of the firewall fix no
# confirm of the plan id $2. The journal can be behind the answer, so the script waits for the line.
set -eu
kind=$1
plan=$2
i=0
until journalctl -q -o cat -u "seawall-fix-$kind@*" 2>/dev/null |
  grep -E "^call fix-$kind uid=[0-9]+ confirm $kind $plan\$" >/dev/null; do
  i=$((i + 1))
  [ "$i" -le 40 ] || { echo "the service of the $kind fix has no confirm of $plan in its journal" >&2; exit 1; }
  sleep 0.5
done
journalctl --sync
if journalctl -q -o cat -u 'seawall-fix-firewall@*' | grep -E "^call .* confirm (.* )?$plan\$" >&2; then
  echo "the service of the firewall fix got the confirm of $plan" >&2
  exit 1
fi
