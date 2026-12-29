#!/bin/sh
# Runs the commands $2 of docs/install.md for a machine without internet access, in a folder with copied feed
# files that only root can read, and with a umask that closes new files. The feed folder does not exist. It
# prints the time of the copied files, then the data as the gateway's user reads it.
set -eu
install -o root -g root -m 0644 "$1/config.toml" /etc/seawall/config.toml
rm -rf /var/lib/seawall-feed
install -d -m 0700 "$1/copies"
install -m 0600 "$1/json" "$1/osv-all.tar.xz" "$1/copies/"
cd "$1/copies"
touch -d '2 days ago' json osv-all.tar.xz
date -u -r json +%Y-%m-%dT%H:%M:%SZ
umask 077
sh -euc "$2" >&2
runuser -u seawall-gw -- cat /var/lib/seawall-feed/current/meta.json
