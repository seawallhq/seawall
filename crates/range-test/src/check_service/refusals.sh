#!/bin/sh
# The three readers and the check service on closed paths of this machine. $1 is the text of call.pl.
# The agent runs it as root.
set -eu
made=""
finish() {
  # shellcheck disable=SC2086 # One word for each path.
  rm -rf $made
}
trap finish EXIT
# plant <path>: a file with one line, when there is none. The value of a hidden file must not matter.
plant() {
  [ -e "$1" ] || { made="$made $1"; mkdir -p "$(dirname "$1")"; echo "seawall-range" >"$1"; chmod 0600 "$1"; }
}
[ -e /etc/chrony ] || made="$made /etc/chrony"
[ -e /root/.ssh ] || made="$made /root/.ssh"
plant /etc/security/opasswd
plant /etc/chrony/chrony.keys
plant /root/.ssh/seawall-range
plant /etc/ssl/private/seawall-range
plant /etc/seawall-range.conf
echo 'input(type="imtcp" port="514")' >/etc/seawall-range.conf
made="$made /etc/pam.d/seawall-range-link /etc/pam.d/seawall-range-folder /etc/rsyslog.d/seawall-range.conf"
made="$made /etc/ssh/sshd_config.d/seawall-range-link.conf"
ln -s /etc/shadow /etc/pam.d/seawall-range-link
mkdir /etc/pam.d/seawall-range-folder
runuser -u seawall-check -- perl -e "$1" files "read /etc/shadow" "read /etc/security/opasswd" \
  "read /etc/gshadow" "read /etc/shadow-" "read /etc/chrony/chrony.keys" \
  "read /etc/ssh/ssh_host_ed25519_key" "read /root/.ssh/seawall-range" \
  "read /etc/ssl/private/seawall-range" "read /etc/pam.d/../shadow" \
  "read /etc/pam.d/seawall-range-link" "read /etc/pam.d/seawall-range-folder" \
  "read /etc/pam.d/seawall-range-none" "read /run/systemd/journald.conf" "meta /etc" "meta root" \
  "inspect pending"
# The link leads to an empty file, so an sshd that starts now still has a good configuration.
[ -d /etc/ssh/sshd_config.d ] || made="$made /etc/ssh/sshd_config.d"
mkdir -p /etc/ssh/sshd_config.d
ln -s /dev/null /etc/ssh/sshd_config.d/seawall-range-link.conf
runuser -u seawall-check -- perl -e "$1" read-ssh "effective" "read /etc/shadow" \
  "read /etc/ssh/ssh_host_ed25519_key" "read /etc/ssh/sshd_config.d/../ssh_host_ed25519_key" \
  "read /etc/ssh/sshd_config.d/seawall-range-link.conf" \
  "read /etc/ssh/sshd_config.d/seawall-range-none.conf" "meta /etc/ssh" "meta pam_d" "text" \
  "inspect sshd_option permitrootlogin"
runuser -u seawall-check -- perl -e "$1" read-firewall "text" "json" "flush ruleset" "effective" \
  "read /etc/passwd"
# A closed file outside the list, which an include names. Root reads the value.
[ -e /etc/rsyslog.d ] || made="$made /etc/rsyslog.d"
[ -e /etc/rsyslog.conf ] || {
  made="$made /etc/rsyslog.conf"
  echo "\$IncludeConfig /etc/rsyslog.d/*.conf" >/etc/rsyslog.conf
}
mkdir -p /etc/rsyslog.d
echo "\$IncludeConfig /etc/seawall-range.conf" >/etc/rsyslog.d/seawall-range.conf
helper=/usr/local/sbin/seawall-helper
echo "root: $($helper inspect config_value rsyslog input_imtcp)"
said=$(runuser -u seawall-read -- $helper ask inspect config_value rsyslog input_imtcp 2>&1) && code=0 || code=$?
echo "check: $code $said"
