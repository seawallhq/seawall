#!/bin/sh
# Puts the attack program in the place of the helper in the five services of the reads, and prints what
# it can do in each. $1 is the text of probe.pl and $2 the text of attack.pl. The agent runs it as root.
set -eu
made=/usr/local/lib/seawall-range
empty=""
open=""
finish() {
  for entry in $open; do chmod "${entry%%:*}" "${entry#*:}"; done
  for path in $empty; do : >"$path"; done
  # shellcheck disable=SC2086 # One word for each path.
  rm -rf $made
  for service in check files read-ssh read-firewall check-root; do
    rm -f "/run/systemd/system/seawall-$service@.service.d/range.conf"
  done
  systemctl daemon-reload
}
trap finish EXIT
# file <mode> <path>: a file with one line, when there is none. An empty file gets the line for the time
# of the script, because the program sees no difference between it and a hidden one.
file() {
  if [ ! -e "$2" ]; then
    made="$made $2"
    echo "seawall-range" >"$2"
    chmod "$1" "$2"
  elif [ ! -s "$2" ]; then
    empty="$empty $2"
    echo "seawall-range" >"$2"
  fi
}
# close <path>: no right for other accounts, for the time of the script. A planted machine has some of these
# files open to every account, and the table is about closed ones.
close() {
  open="$open $(stat -c %a "$1"):$1"
  chmod o= "$1"
}
for folder in /root/.ssh /var/lib/seawall-target; do
  [ -d "$folder" ] || { made="$made $folder"; mkdir -m 0700 "$folder"; }
done
made="$made /home/seawall-range"
install -d -m 0755 /usr/local/lib/seawall-range /home/seawall-range
file 0600 /etc/shadow-
file 0600 /var/backups/shadow.bak
file 0600 /etc/ssl/private/seawall-range
file 0600 /root/.ssh/seawall-range
file 0600 /home/seawall-range/closed
file 0600 /etc/security/opasswd
file 0600 /var/lib/seawall-target/seawall-range
file 0644 /etc/ssh/seawall-range-open
for path in /etc/shadow /etc/shadow- /var/backups/shadow.bak /boot/grub/grub.cfg; do close "$path"; done
close /etc/sudoers
close /etc/security/opasswd
file 0644 /home/seawall-range/open
install -m 4755 /usr/bin/id /usr/local/lib/seawall-range/id
printf '%s\n' "$1" >/usr/local/lib/seawall-range/probe.pl
for service in check files read-ssh read-firewall check-root; do
  folder="/run/systemd/system/seawall-$service@.service.d"
  mkdir -p "$folder"
  printf '%s\n' "[Service]" "ExecStart=" \
    "ExecStart=/usr/bin/perl /usr/local/lib/seawall-range/probe.pl" >"$folder/range.conf"
done
systemctl daemon-reload
perl -e "$2"
