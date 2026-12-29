#!/bin/sh
# Restarts the gateway after the first download. It prints the record lines of the import, and the files of
# the kept copy.
set -eu
systemctl restart seawall-gatewayd.service
tries=0
until [ -S /run/seawall/gateway.sock ]; do
  tries=$((tries + 1))
  if [ "$tries" -gt 100 ]; then
    journalctl -u seawall-gatewayd.service -n 20 -o cat >&2
    exit 1
  fi
  sleep 0.2
done
grep -h '"kind":"data_import"' /var/lib/seawall/record/evidence-*.jsonl
stat -c '%n %U' /var/lib/seawall/advisories/*.meta.json
