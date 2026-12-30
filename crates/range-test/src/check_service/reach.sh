#!/bin/sh
# Runs the calls of reach.pl in the place of a program that the SSH fix starts, after the helper has set
# its filter, and in that of its undo. $1 is the text of reach.pl. A stand-in for sshd runs them and then
# the real sshd, so the fix goes on to its end. The first line is the control: root with no limit makes
# the same calls. It also tries to write in the home folders and in a folder whose automount is not
# mounted. The agent runs it as root.
set -eu
programs=/usr/lib/seawall-range
drop_ins="/run/systemd/system/seawall-fix-ssh@.service.d /run/systemd/system/seawall-undo-ssh@.service.d"
# The service has few folders that it can write. sshd reads only the names with .conf in this one.
lines=/etc/ssh/sshd_config.d/seawall-range.lines
plan=seawall-range
auto=/srv/seawall_range
units=/run/systemd/system/srv-seawall_range
dummies="seawall-range-root seawall-range-nobody"
finish() {
  for dummy in $dummies; do systemctl stop "$dummy.service" || true; done
  for folder in $drop_ins; do rm -f "$folder/range.conf"; done
  systemctl stop srv-seawall_range.automount srv-seawall_range.mount || true
  rm -f "$units.automount" "$units.mount"
  systemctl daemon-reload
  rm -rf "$programs" "/var/lib/seawall-target/ssh/$plan" "/var/lib/seawall-pending/ssh/$plan"
  rm -f "$lines" /home/seawall-range-write /root/seawall-range-write
  rmdir "$auto" || true
}
trap finish EXIT
install -d -m 0755 "$programs"
printf '%s\n' "$1" >"$programs/reach.pl"
systemd-run --quiet --collect --unit=seawall-range-root /usr/bin/sleep infinity
systemd-run --quiet --collect --unit=seawall-range-nobody --uid=nobody /usr/bin/sleep infinity
pids=""
for dummy in $dummies; do pids="$pids $(systemctl show -p MainPID --value "$dummy.service")"; done
: >"$lines"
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
: >"$programs/sshd"
stand_in fix
stand_in undo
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
# gone <place>: the undo goes to its end. systemd does not wait for the service of the timer.
gone() {
  tries=0
  while [ -e "/var/lib/seawall-target/ssh/$plan" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || { echo "$1 left the state"; exit 1; }
    sleep 0.5
  done
}
applied
waiting
runuser -u seawall-write -- /usr/local/sbin/seawall-helper ask reverse "$plan"
gone fix
applied
waiting
systemctl start "seawall-undo-ssh@$plan.service"
gone undo
# A fix starts sshd more than once, and each time has the same lines. The order must not follow the
# language of the machine.
LC_ALL=C sort -u "$lines"
for dummy in $dummies; do systemctl --quiet is-active "$dummy.service"; done
