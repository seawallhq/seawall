#!/bin/sh
# Starts the check service, the file reader, the two fixes and the undo of the SSH fix with one right too
# many, and each program reader without its right, one after another, and prints the answer of each. $1 is the text of call.pl.
# back.sh takes the drop-ins away. The agent runs it as root.
set -eu
# with <service> <directive>...: the service has these directives too.
with() {
  folder="/run/systemd/system/seawall-$1@.service.d"
  shift
  mkdir -p "$folder"
  { echo "[Service]"; printf '%s\n' "$@"; } >"$folder/range.conf"
  systemctl daemon-reload
}
check() {
  said=$(runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect os_release 2>&1) && code=0 || code=$?
  echo "check: $code $said"
}
files() {
  runuser -u seawall-check -- perl -e "$1" files "read /etc/shadow"
}
with check CapabilityBoundingSet=CAP_KILL AmbientCapabilities=CAP_KILL
check
with check User=root
check
with check SystemCallFilter= RestrictNamespaces=no RestrictRealtime=no LockPersonality=no \
  MemoryDenyWriteExecute=no ProtectClock=no ProtectHostname=no SystemCallArchitectures=
check
rm /run/systemd/system/seawall-check@.service.d/range.conf
with files CapabilityBoundingSet=CAP_KILL AmbientCapabilities=CAP_KILL
files "$1"
with files User=root
files "$1"
with files User=seawall-check
files "$1"
with files TemporaryFileSystem=
files "$1"
rm /run/systemd/system/seawall-files@.service.d/range.conf
# fact <words>: the fact through the check service, which asks the reader.
fact() {
  said=$(runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect "$@" 2>&1) && code=0 || code=$?
  echo "$1: $code $said"
}
with read-ssh CapabilityBoundingSet= AmbientCapabilities=
fact sshd_option permitrootlogin
with read-firewall CapabilityBoundingSet= AmbientCapabilities=
fact firewall_input
with read-firewall TemporaryFileSystem=
fact firewall_input
# fix <service> <step and its words>: a call with no signed plan. The service looks at its own rights first.
fix() {
  service=$1
  shift
  said=$(runuser -u seawall-write -- /usr/local/sbin/seawall-helper ask \
    apply "$@" sandbox 30 </dev/null 2>&1) && code=0 || code=$?
  echo "$service: $code $said"
}
firewall() {
  with fix-firewall "$@"
  fix fix-firewall firewall_restrict_port 8080 10.0.0.0/8
}
ssh() {
  with fix-ssh "$@"
  fix fix-ssh ssh_disable_password_login
}
firewall CapabilityBoundingSet=CAP_KILL AmbientCapabilities=CAP_KILL
firewall User=root
firewall BindReadOnlyPaths=/proc
# The folders of the unit that are empty, without /run.
empty=$(sed -n 's/^TemporaryFileSystem=//p' /etc/systemd/system/seawall-fix-firewall@.service)
firewall TemporaryFileSystem= "TemporaryFileSystem=$(echo "$empty" | sed 's|/run:ro ||')" \
  BindReadOnlyPaths=/run
ssh CapabilityBoundingSet= AmbientCapabilities=
ssh CapabilityBoundingSet=CAP_KILL AmbientCapabilities=CAP_KILL
ssh User=nobody
ssh BindReadOnlyPaths=/proc
ssh ReadWritePaths=/etc
ssh ReadOnlyPaths= "ReadOnlyPaths=-/dev/mqueue -/root /sys"
ssh MountFlags=
ssh SystemCallFilter= RestrictNamespaces=no RestrictRealtime=no LockPersonality=no \
  MemoryDenyWriteExecute=no ProtectClock=no ProtectHostname=no SystemCallArchitectures= \
  RestrictAddressFamilies= PrivateDevices=no
empty=$(sed -n 's/^TemporaryFileSystem=//p' /etc/systemd/system/seawall-fix-ssh@.service)
ssh TemporaryFileSystem= "TemporaryFileSystem=$(echo "$empty" | sed 's|/run:ro /run/sshd:ro,mode=0755 ||')" \
  BindReadOnlyPaths=/run
# The undo of an SSH fix answers in its journal only. systemd does not wait for it. back.sh takes the
# state away.
state=/var/lib/seawall-target/ssh/seawall-range
undo=seawall-undo-ssh@seawall-range.service
# undo <directive>...: the undo of a plan that changed nothing.
undo() {
  install -d -m 0700 "$state"
  printf '%s' ssh_disable_password_login >"$state/step"
  with undo-ssh "$@"
  cursor=$(journalctl -n 1 --show-cursor -o cat --no-pager | sed -n 's/^-- cursor: //p')
  systemctl start "$undo"
  said=""
  tries=0
  while { [ -z "$said" ] || systemctl --quiet is-active "$undo"; } && [ "$tries" -lt 60 ]; do
    sleep 0.5
    tries=$((tries + 1))
    said=$(journalctl -u "$undo" --after-cursor "$cursor" -o cat --no-pager |
      grep '^seawall-helper: ' || true)
  done
  echo "undo-ssh: $said"
  if [ -e "$state/step" ]; then echo "undo-ssh: the state is there"; else echo "undo-ssh: the state is gone"; fi
}
undo BindReadOnlyPaths=/proc
# As a mount that systemd cannot close. The undo names it and goes on.
undo ReadWritePaths=/srv
