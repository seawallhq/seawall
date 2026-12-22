#!/bin/sh
# apt-install.sh <package>...: installs Debian packages from the snapshot of the date DEBIAN_SNAPSHOT
# (pins.env). Every image of the domain range but builder runs it while it is built. apt checks the
# signatures of the snapshot. The dates in it are past, so apt must not check those.
set -eu

: "${DEBIAN_SNAPSHOT:?is not set}"
rm -f /etc/apt/sources.list.d/*
for suite in "debian trixie" "debian trixie-updates" "debian-security trixie-security"; do
  echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/${suite% *}/$DEBIAN_SNAPSHOT ${suite#* } main"
done >/etc/apt/sources.list
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=5 update
apt-get -o Acquire::Retries=5 install -y --no-install-recommends "$@"
rm -rf /var/lib/apt/lists/*
