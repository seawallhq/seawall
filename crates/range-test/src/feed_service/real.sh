#!/bin/sh
# The first run of the guide, with the packaged files and the real feeds. It does not wait for the end. It
# prints the time of the start.
set -eu
cmp "$1/config.toml" /etc/seawall/config.toml
cmp "$1/seawall-fetch.service" /etc/systemd/system/seawall-fetch.service
rm -rf /var/lib/seawall-feed
date +%s
systemctl start --no-block seawall-fetch.service
