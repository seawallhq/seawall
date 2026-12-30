#!/bin/sh
# Runs the calls of reach.pl in the place of a program that the SSH fix or the firewall fix starts, after
# the helper has set its filter, and in that of each undo. $1 is the text of reach.pl. A stand-in for sshd
# or nft runs them and then the real program, so the fix goes on to its end. One line is the control: root
# with no limit makes the same calls. The stand-in for sshd also tries to write in the home folders and in
# a folder whose automount is not mounted. The agent runs it as root.
set -eu
programs=/usr/lib/seawall-range
# The service has few folders that it can write. sshd reads only the names with .conf in this one.
lines=/etc/ssh/sshd_config.d/seawall-range.lines
# The firewall fix has another account and an almost empty root folder, so it gets a folder of its own. The
# folder /var/lib/seawall-range holds the installed files and the plants of the machine.
firewall_folder=/var/lib/seawall-range-reach
firewall_lines=$firewall_folder/lines
account=seawall-fix-firewall
plan=seawall-range
auto=/srv/seawall_range
units=/run/systemd/system/srv-seawall_range
# The last one has the account of the firewall fix, so there only the filter refuses a signal to it. No unit of
# range/plants.toml has one of these names, because the script stops each of them.
dummies="seawall-range-root seawall-range-nobody seawall-range-fix-account"
finish() {
  for dummy in $dummies; do systemctl stop "$dummy.service" || true; done
  for service in fix-ssh undo-ssh fix-firewall undo-firewall; do
    rm -f "/run/systemd/system/seawall-$service@.service.d/range.conf"
  done
  systemctl stop srv-seawall_range.automount srv-seawall_range.mount || true
  rm -f "$units.automount" "$units.mount"
  systemctl daemon-reload
  for kind in ssh firewall; do
    rm -rf "/var/lib/seawall-target/$kind/$plan" "/var/lib/seawall-pending/$kind/$plan"
  done
  rm -rf "$programs" "$firewall_folder"
  rm -f "$lines" /home/seawall-range-write /root/seawall-range-write
  rmdir "$auto" || true
}
trap finish EXIT
install -d -m 0755 "$programs"
printf '%s\n' "$1" >"$programs/reach.pl"
systemd-run --quiet --collect --unit=seawall-range-root /usr/bin/sleep infinity
systemd-run --quiet --collect --unit=seawall-range-nobody --uid=nobody /usr/bin/sleep infinity
systemd-run --quiet --collect --unit=seawall-range-fix-account --uid="$account" /usr/bin/sleep infinity
pids=""
for dummy in $dummies; do pids="$pids $(systemctl show -p MainPID --value "$dummy.service")"; done
: >"$lines"
install -d -o "$account" -g "$account" -m 0755 "$firewall_folder"
install -o "$account" -g "$account" -m 0644 /dev/null "$firewall_lines"
# shellcheck disable=SC2086 # One word for each process.
perl "$programs/reach.pl" "$lines" outside $pids
# stand_in <place>: the unit of the place runs reach.pl before each sshd.
stand_in() {
  # sshd needs /run/sshd, and Ubuntu 24.04 has none before the first login. The unit gives its own.
  printf '%s\n' "#!/bin/sh" "perl $programs/reach.pl $lines $1$pids" \
    "[ -d /run/sshd ] && [ -z \"\$(ls -A /run/sshd)\" ] && ! touch /run/sshd/range 2>/dev/null &&" \
    "  echo '$1 /run/sshd is empty and read-only' >>$lines" \
    "for folder in /home /root $auto; do" \
    "  touch \$folder/seawall-range-write 2>/dev/null || echo \"$1 \$folder is read-only\" >>$lines" \
    "done" \
    "exec $programs/sshd \"\$@\"" >"$programs/$1"
  chmod 0755 "$programs/$1"
  mkdir -p "/run/systemd/system/seawall-$1-ssh@.service.d"
  printf '%s\n' "[Service]" "BindReadOnlyPaths=/usr/sbin/sshd:$programs/sshd" \
    "BindReadOnlyPaths=$programs/$1:/usr/sbin/sshd" \
    >"/run/systemd/system/seawall-$1-ssh@.service.d/range.conf"
}
# firewall_stand_in <place>: the same for each nft. The unit gives the folder of the lines too.
firewall_stand_in() {
  printf '%s\n' "#!/bin/sh" "perl $programs/reach.pl $firewall_lines firewall-$1$pids" \
    "exec $programs/nft \"\$@\"" >"$programs/firewall-$1"
  chmod 0755 "$programs/firewall-$1"
  mkdir -p "/run/systemd/system/seawall-$1-firewall@.service.d"
  printf '%s\n' "[Service]" "BindReadOnlyPaths=/usr/sbin/nft:$programs/nft" \
    "BindReadOnlyPaths=$programs/firewall-$1:/usr/sbin/nft" "BindPaths=$firewall_folder" \
    >"/run/systemd/system/seawall-$1-firewall@.service.d/range.conf"
}
: >"$programs/sshd"
: >"$programs/nft"
stand_in fix
stand_in undo
firewall_stand_in fix
firewall_stand_in undo
printf '%s\n' "[Mount]" "What=tmpfs" "Where=$auto" "Type=tmpfs" >"$units.mount"
printf '%s\n' "[Automount]" "Where=$auto" >"$units.automount"
systemctl daemon-reload
# waiting: the automount is there and nobody uses it.
waiting() {
  systemctl stop srv-seawall_range.mount
  systemctl restart srv-seawall_range.automount
}
# applied: the state of an applied SSH fix that changed nothing. Its undo runs sshd all the same.
applied() {
  install -d -m 0700 "/var/lib/seawall-target/ssh/$plan"
  printf '%s' ssh_disable_password_login >"/var/lib/seawall-target/ssh/$plan/step"
  : >"/var/lib/seawall-pending/ssh/$plan"
}
# firewall_applied: the same for a firewall fix. Its undo runs nft for a table that is not there.
firewall_applied() {
  state=/var/lib/seawall-target/firewall/$plan
  install -d -m 0700 "$state"
  printf '%s' 'firewall_restrict_port 8080 10.0.0.0/8' >"$state/step"
  printf '%s\n' "seawall-$plan" >"$state/table"
  : >"/var/lib/seawall-pending/firewall/$plan"
  chown -R "$account:$account" "$state" "/var/lib/seawall-pending/firewall/$plan"
}
# gone <kind> <place>: the undo goes to its end. systemd does not wait for the service of the timer. The name
# goes after the state, and while it is there, a reverse of this plan id goes to the service of its kind.
gone() {
  tries=0
  while [ -e "/var/lib/seawall-target/$1/$plan" ] || [ -e "/var/lib/seawall-pending/$1/$plan" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || { echo "$1 $2 left the state"; exit 1; }
    sleep 0.5
  done
}
# ask_reverse: the front gives up when the service says nothing for 10 seconds. After 5 seconds, the console of
# the machine gets what waits in the kernel, because nothing shows that later. systemd itself can be one of them.
ask_reverse() {
  {
    sleep 5
    {
      echo "reach.sh: a reverse takes 5 seconds"
      ps -eo pid,stat,wchan:30,args | awk '$2 ~ /^D/ || /seawall-helper|sd-executor/ { print substr($0, 1, 150) }'
      grep -v -e el0 -e entry_SYSCALL /proc/1/stack || true
      cat /proc/pressure/io || true
    } 2>&1 | head -n 30 >/dev/console
  } >/dev/null 2>&1 &
  watcher=$!
  code=0
  runuser -u seawall-write -- /usr/local/sbin/seawall-helper ask reverse "$plan" || code=$?
  kill "$watcher" 2>/dev/null || true
  return "$code"
}
applied
waiting
ask_reverse
gone ssh fix
applied
waiting
systemctl start "seawall-undo-ssh@$plan.service"
gone ssh undo
firewall_applied
ask_reverse
gone firewall fix
firewall_applied
systemctl start "seawall-undo-firewall@$plan.service"
gone firewall undo
# A fix starts sshd or nft more than once, and each time has the same lines. The order must not follow the
# language of the machine.
LC_ALL=C sort -u "$lines" "$firewall_lines"
for dummy in $dummies; do systemctl --quiet is-active "$dummy.service"; done
