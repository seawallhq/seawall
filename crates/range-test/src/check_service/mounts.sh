#!/bin/sh
# What the services see of a file system that the machine mounts while they run, and of one behind an
# automount that is not mounted. A line that starts with "log " goes to the log only, and one with "value " is
# the line of the planted account in the fact accounts. $1 is the seconds that the mount of the automounts takes:
# a call that starts one waits that long. The agent runs it as root.
set -eu
slow=$1
programs=/usr/lib/seawall-range
late=$programs/late
answers=/var/lib/seawall-range-reach
services="check files read-ssh read-firewall fix-firewall undo-firewall"
plan=seawall-range
account=seawall-fix-firewall
# The one below /usr/lib is in the root folder of the firewall fix too.
autos="srv-seawall_range_slow usr-lib-seawall_range_slow"
dropin=/etc/ssh/sshd_config.d/seawall-range-slow.conf
finish() {
  rm -f "$dropin"
  for service in $services; do
    systemctl stop "seawall-$service@$plan.service" || true
    rm -f "/run/systemd/system/seawall-$service@.service.d/range.conf"
  done
  # The slow service first, so that no stop waits for it.
  systemctl stop seawall-range-slow.service || true
  for auto in $autos; do
    systemctl stop "$auto.automount" "$auto.mount" || true
    rm -f "/run/systemd/system/$auto.automount" "/run/systemd/system/$auto.mount"
  done
  rm -f /run/systemd/system/seawall-range-slow.service
  systemctl daemon-reload
  if mountpoint -q "$late"; then umount "$late"; fi
  rm -rf "$programs" "$answers" "/var/lib/seawall-target/firewall/$plan" "/var/lib/seawall-pending/firewall/$plan"
  rmdir /srv/seawall_range_slow /usr/lib/seawall_range_slow || true
  if id "$plan" >/dev/null 2>&1; then userdel "$plan"; fi
}
trap finish EXIT
systemctl start seawall-check.socket

# --- A file system that comes while a service runs ---
install -d -m 0755 "$programs" "$late"
install -d -m 0700 "$answers"
# The probe stands in the place of the helper. A tag shared: or master: is a mount where a later one can arrive.
cat >"$programs/late.sh" <<'END'
mounts=0
joined=none
while read -r _ _ _ _ point _ rest; do
  mounts=$((mounts + 1))
  case "${rest%% - *}" in *shared:* | *master:*) [ "$joined" != none ] || joined=$point ;; esac
done </proc/self/mountinfo
echo "log $*: $mounts mounts, the first where a new one can arrive: $joined"
echo ready
tries=0
until [ -e /usr/lib/seawall-range/go ] || [ "$tries" -ge 100 ]; do tries=$((tries + 1)); sleep 0.1; done
if [ -e /usr/lib/seawall-range/late/mark ]; then echo "$*: it sees the later mount"; else echo "$*: it does not see the later mount"; fi
END
# wait_for <word>: each answer has a line with the word.
wait_for() {
  tries=0
  for service in $services; do
    until grep -q "$1" "$answers/$service"; do
      tries=$((tries + 1))
      [ "$tries" -lt 150 ] || { echo "$service has no line with $1" >&2; exit 1; }
      sleep 0.1
    done
  done
}
# later <text> <directive>...: all the services at once with these directives too, and then a new mount.
later() {
  text=$1
  shift
  for service in $services; do
    : >"$answers/$service"
    folder="/run/systemd/system/seawall-$service@.service.d"
    mkdir -p "$folder"
    printf '%s\n' "[Service]" "StandardInput=null" "StandardOutput=append:$answers/$service" "ExecStart=" \
      "ExecStart=/bin/sh $programs/late.sh $service$text" "$@" >"$folder/range.conf"
  done
  systemctl daemon-reload
  for service in $services; do systemctl start "seawall-$service@$plan.service"; done
  wait_for ready
  mount -t tmpfs tmpfs "$late"
  : >"$late/mark"
  : >"$programs/go"
  wait_for "the later mount"
  for service in $services; do grep -v ready "$answers/$service"; done
  umount "$late"
  rm "$programs/go"
}
later ""
# The control: without the line of the unit, the same probe sees the mount.
later " without MountFlags=" MountFlags=
for service in $services; do rm "/run/systemd/system/seawall-$service@.service.d/range.conf"; done

# --- An automount that is not mounted ---
printf '%s\n' "[Unit]" "Description=Seawall range: a slow mount" "[Service]" "Type=oneshot" \
  "ExecStart=/usr/bin/sleep $slow" >/run/systemd/system/seawall-range-slow.service
for auto in $autos; do
  where="/$(echo "$auto" | tr - /)"
  printf '%s\n' "[Unit]" "Requires=seawall-range-slow.service" "After=seawall-range-slow.service" "[Mount]" \
    "What=tmpfs" "Where=$where" "Type=tmpfs" >"/run/systemd/system/$auto.mount"
  printf '%s\n' "[Automount]" "Where=$where" >"/run/systemd/system/$auto.automount"
done
useradd --no-create-home --home-dir /srv/seawall_range_slow/home --shell /bin/sh "$plan"
systemctl daemon-reload
for auto in $autos; do systemctl start "$auto.automount"; done
echo "Include /srv/seawall_range_slow/*.conf" >"$dropin"
# timed <name> <command>...: runs it and says whether it waited for the slow service.
timed() {
  name=$1
  shift
  start=$(date +%s%N)
  "$@"
  took=$((($(date +%s%N) - start) / 1000000))
  echo "log $name took $took ms"
  if [ "$took" -lt $((slow * 1000)) ]; then echo "$name: no wait"; else echo "$name: it waited"; fi
  for auto in $autos; do echo "$name: $auto.mount is $(systemctl is-active "$auto.mount" || true)"; done
}
# fact <who> <words>...: the answer about the planted account, or the whole line of an error.
fact() {
  who=$1
  shift
  case "$who" in
    root) said=$(/usr/local/sbin/seawall-helper inspect "$@" 2>&1) && code=0 || code=$? ;;
    *) said=$(runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect "$@" 2>&1) && code=0 || code=$? ;;
  esac
  if [ "$code" = 0 ]; then
    said=$(echo "$said" | grep "^$plan ")
    echo "value $said"
    said=$(echo "$said" | cut -d ' ' -f 13,15)
  fi
  echo "$who $1: $code $said"
}
facts() {
  fact "$1" accounts
  fact "$1" sshd_option permitrootlogin
  fact "$1" ssh_password_login
  fact "$1" sshd_host_keys
}
timed "the facts of the service" facts service
timed "the facts of root" facts root
rm "$dropin"
# gone: the undo goes to its end. The name of the plan goes after its state.
gone() {
  tries=0
  while [ -e "/var/lib/seawall-target/firewall/$plan" ] || [ -e "/var/lib/seawall-pending/firewall/$plan" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 300 ] || { echo "the state is left"; exit 1; }
    sleep 0.1
  done
}
# applied: the state of a firewall fix that changed nothing.
applied() {
  state=/var/lib/seawall-target/firewall/$plan
  install -d -m 0700 "$state"
  printf '%s' 'firewall_restrict_port 8080 10.0.0.0/8' >"$state/step"
  printf '%s\n' "seawall-$plan" >"$state/table"
  : >"/var/lib/seawall-pending/firewall/$plan"
  chown -R "$account:$account" "$state" "/var/lib/seawall-pending/firewall/$plan"
}
fix() {
  runuser -u seawall-write -- /usr/local/sbin/seawall-helper ask reverse "$plan"
  gone
}
undo() {
  systemctl start "seawall-undo-firewall@$plan.service"
  gone
}
applied
timed "the firewall fix" fix
applied
timed "the undo of the firewall fix" undo
