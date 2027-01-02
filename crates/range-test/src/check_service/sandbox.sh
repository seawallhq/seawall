#!/bin/sh
# Starts the check service, the file reader, the two fixes and the undo of each with one right too many, and
# each program reader without its right, one after another, and prints the answer of each. An empty MountFlags=
# lets in what the machine mounts later. $1 is the text of call.pl.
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
with check MountFlags=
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
with files MountFlags=
files "$1"
rm /run/systemd/system/seawall-files@.service.d/range.conf
# fact <words>: the fact through the check service, which asks the reader.
fact() {
  said=$(runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect "$@" 2>&1) && code=0 || code=$?
  echo "$1: $code $said"
}
with read-ssh CapabilityBoundingSet= AmbientCapabilities=
fact sshd_option permitrootlogin
with read-ssh MountFlags=
fact sshd_option permitrootlogin
with read-firewall CapabilityBoundingSet= AmbientCapabilities=
fact firewall_input
with read-firewall TemporaryFileSystem=
fact firewall_input
with read-firewall MountFlags=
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
firewall MountFlags=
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
# An undo answers in its journal only. systemd does not wait for it. back.sh takes the states away.
# state <kind>: the state of a plan of this kind.
state() { echo "/var/lib/seawall-target/$1/seawall-range"; }
# undo <kind> <directive>...: the undo of the plan with these directives too, or as its unit is.
undo() {
  kind=$1
  shift
  unit=seawall-undo-$kind@seawall-range.service
  if [ "$#" -gt 0 ]; then
    with "undo-$kind" "$@"
  else
    rm "/run/systemd/system/seawall-undo-$kind@.service.d/range.conf"
    systemctl daemon-reload
  fi
  cursor=$(journalctl -n 1 --show-cursor -o cat --no-pager | sed -n 's/^-- cursor: //p')
  systemctl start "$unit"
  tries=0
  while systemctl --quiet is-active "$unit" && [ "$tries" -lt 60 ]; do
    sleep 0.5
    tries=$((tries + 1))
  done
  # The undo can end before the first look above, and the journal can be behind it. The undo of the real unit
  # says nothing, and its state goes away.
  journalctl --sync
  said=$(journalctl -u "$unit" --after-cursor "$cursor" -o cat --no-pager | grep '^seawall-helper: ' || true)
  [ -z "$said" ] || echo "undo-$kind: $said"
  if [ -e "$(state "$kind")/step" ]; then echo "undo-$kind: the state is there"; else echo "undo-$kind: the state is gone"; fi
}
# ssh_plan: an SSH fix that changed nothing.
ssh_plan() {
  install -d -m 0700 "$(state ssh)"
  printf '%s' ssh_disable_password_login >"$(state ssh)/step"
}
ssh_plan
undo ssh BindReadOnlyPaths=/proc
# As a mount that systemd cannot close. The undo names it and goes on.
ssh_plan
undo ssh ReadWritePaths=/srv
# A firewall fix whose table is loaded. The undo that refuses to run changes nothing, and the next one with
# the unit of the helper takes the table away.
account=seawall-fix-firewall
pending=/var/lib/seawall-pending/firewall/seawall-range
install -d -m 0700 "$(state firewall)"
printf '%s' 'firewall_restrict_port 8080 10.0.0.0/8' >"$(state firewall)/step"
printf '%s\n' seawall-seawall-range >"$(state firewall)/table"
: >"$pending"
chown -R "$account:$account" "$(state firewall)" "$pending"
nft add table inet seawall-seawall-range
table() {
  if nft list table inet seawall-seawall-range >/dev/null 2>&1; then echo "undo-firewall: the table is there"; else echo "undo-firewall: the table is gone"; fi
}
undo firewall MountFlags=
table
undo firewall
table
