#!/usr/bin/env bash
# range/domain/tool-start.sh: the start of the container tool. It sets the default routes through sink, waits
# for the capture, and starts seawall-lookupd and the gateway, each under its own user and with the
# arguments and folders of its unit in packaging/. seawall-lookupd also gets --certspotter, which its unit
# leaves out, so that the range has both certificate search services on, and the addresses of stub-ct in
# place of the services on the internet. The container ends when one of the
# two programs ends.
set -euo pipefail

config=/range/config
pcap=/range/capture/tool.pcap
stub=https://stub-ct.range-infra

# A packet to an address outside the range then leaves eth0, where the capture sees it.
ip route replace default via 10.89.0.250
ip -6 route replace default via 2001:db8:89::250

install -m 0644 "$config/ca.crt" /usr/local/share/ca-certificates/seawall-range.crt
update-ca-certificates >/dev/null 2>&1

# The programs start only when the capture runs: tcpdump writes the 24-byte header of the file first.
for ((i = 0; ; i++)); do
  size=$(stat -c %s "$pcap" 2>/dev/null || echo 0)
  [ "$size" -lt 24 ] || break
  if [ "$i" -ge 60 ]; then
    echo "tool-start.sh: no capture after 60 seconds" >&2
    exit 1
  fi
  sleep 1
done

install -m 0644 "$config/scope.toml" /etc/seawall/scope.toml
seawall init
install -d -o seawall-lookup -g seawall-lookup -m 0750 /run/seawall-lookup
install -d -o seawall-gw -g seawall-operators -m 0755 /run/seawall
install -d -o seawall-gw -g seawall-operators -m 0750 /var/lib/seawall/record
install -d -o seawall-gw -g seawall-operators -m 0750 /var/lib/seawall/content

(
  umask 0007
  exec setpriv --reuid seawall-lookup --regid seawall-lookup --init-groups --no-new-privs --bounding-set=-all \
    seawall-lookupd --socket /run/seawall-lookup/lookup.sock --root-hints "$config/root-hints.txt" \
    --certspotter --ct-crtsh-url "$stub:8441" --ct-certspotter-url "$stub:8442" --rdap-url "$stub:8443"
) &
(
  umask 0027
  exec setpriv --reuid seawall-gw --regid seawall-operators --init-groups --no-new-privs --bounding-set=-all \
    seawall-gatewayd --socket /run/seawall/gateway.sock --record /var/lib/seawall/record \
    --installation "$(cat /etc/seawall/installation)" --scope /etc/seawall/scope.toml \
    --approvers /etc/seawall/approvers --approvers-revoked /etc/seawall/approvers-revoked \
    --content /var/lib/seawall/content --read-key /var/lib/seawall/keys/gw/read
) &
trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM INT

rc=0
wait -n || rc=$?
echo "tool-start.sh: a program ended with exit $rc" >&2
exit 1
