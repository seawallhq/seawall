#!/bin/sh
# Closes files and folders that a fact reads, plants a value in each, and keeps what was there for
# back.sh, which runs first. The agent runs it as root.
set -eu
kept=/var/lib/seawall-range-kept
mkdir -m 0700 "$kept"
# Every path that this script makes or changes, a folder before its files.
for path in etc/ssh/ssh_host_seawall_case_key etc/ssh/sshd_config.d \
  etc/ssh/sshd_config.d/zz-seawall-range.conf etc/environment etc/security/limits.d \
  etc/security/limits.d/zz-seawall-range.conf etc/sudoers.d etc/sudoers.d/seawall-range \
  etc/rsyslog.conf etc/rsyslog.d etc/rsyslog.d/seawall-range.conf \
  etc/chrony etc/chrony/chrony.conf etc/chrony/conf.d etc/chrony/conf.d/seawall-range.conf \
  etc/aide etc/aide/aide.conf etc/aide/aide.conf.d etc/aide/aide.conf.d/seawall-range \
  etc/audit etc/audit/rules.d etc/audit/rules.d/zz-seawall-range.rules \
  etc/sysctl.conf etc/sysctl.d/zz-seawall-range.conf \
  etc/apt/apt.conf.d/zzz-seawall-range etc/modprobe.d etc/modprobe.d/seawall-range.conf \
  run/log/journal run/log/journal/seawall-range \
  srv/seawall-range tmp/seawall-range-path var/tmp/seawall-range-home; do
  if [ -e "/$path" ]; then echo "$path" >>"$kept/old"; else echo "$path" >>"$kept/new"; fi
done
tar -C / --no-recursion -cf "$kept/old.tar" -T "$kept/old"

# closed <path>: the file, with the text of the standard input, which only root can read.
closed() {
  mkdir -p "$(dirname "$1")"
  cat >"$1"
  chmod 0640 "$1"
}
# No key, and a name that sshd does not read. The host keys of the machine stay as they are.
echo "# Seawall range: not a key." >/etc/ssh/ssh_host_seawall_case_key
chmod 0644 /etc/ssh/ssh_host_seawall_case_key
# A drop-in as cloud images have one, which only root can read. Its block is about no account that logs in.
closed /etc/ssh/sshd_config.d/zz-seawall-range.conf <<EOF
Match User seawall-range
  MaxSessions 7
EOF
chmod 0600 /etc/ssh/sshd_config.d/zz-seawall-range.conf
# sshd as root needs this folder for -T, and the SSH reader does not. It stays: systemd makes the same one.
install -d -m 0755 /run/sshd
# A service that may make control groups, and gives its own one the name of the SSH server.
cat >/run/systemd/system/seawall-range-cgroup.service <<'EOF'
[Unit]
Description=Seawall range: a listener in a control group with the name of another service

[Service]
Delegate=yes
ExecStart=/bin/sh -c 'group="/sys/fs/cgroup$$(cut -d: -f3 /proc/self/cgroup)/ssh.service" && mkdir "$$group" && echo $$$$ >"$$group/cgroup.procs" && exec perl -MIO::Socket::INET -e "@kept = IO::Socket::INET->new(LocalAddr => q(127.0.0.1:19533), Listen => 1) or die; sleep"'
EOF
systemctl daemon-reload
systemctl start seawall-range-cgroup.service
tries=0
until ss -Hltn | grep -qF 127.0.0.1:19533; do
  tries=$((tries + 1))
  [ "$tries" -lt 50 ] || { echo "the planted listener does not start" >&2; exit 1; }
  sleep 0.1
done
closed /etc/security/limits.d/zz-seawall-range.conf <<EOF
* hard core 4242
EOF
chmod 0750 /etc/security/limits.d
closed /etc/sudoers.d/seawall-range <<EOF
seawall-range ALL=(root) /usr/bin/true
EOF
chmod 0750 /etc/sudoers.d
[ -e /etc/rsyslog.conf ] || echo "\$IncludeConfig /etc/rsyslog.d/*.conf" >/etc/rsyslog.conf
closed /etc/rsyslog.d/seawall-range.conf <<EOF
module(load="imtcp")
input(type="imtcp" port="514")
EOF
if [ ! -e /etc/chrony/chrony.conf ]; then
  mkdir -p /etc/chrony
  echo "confdir /etc/chrony/conf.d" >/etc/chrony/chrony.conf
fi
closed /etc/chrony/conf.d/seawall-range.conf <<EOF
server range.invalid maxpoll 9
EOF
if [ ! -e /etc/aide/aide.conf ]; then
  mkdir -p /etc/aide
  echo "@@x_include /etc/aide/aide.conf.d ^[a-zA-Z0-9_-]+\$" >/etc/aide/aide.conf
fi
closed /etc/aide/aide.conf.d/seawall-range <<EOF
/usr/sbin/auditctl p+i+n+u+g+s+b+acl+xattrs+sha512
EOF
# augenrules reads the folder at each boot. Debian and Ubuntu close it too.
closed /etc/audit/rules.d/zz-seawall-range.rules <<EOF
-w /etc/sudoers -p wa
-w /etc/sudoers.d -p wa
EOF
chmod 0750 /etc/audit/rules.d
# A link to a closed file, as Debian 12 and Ubuntu have one. The kernel has no such setting.
closed /etc/sysctl.conf <<EOF
vm.seawall_range = 4242
EOF
ln -s ../sysctl.conf /etc/sysctl.d/zz-seawall-range.conf
# apt-config and modprobe leave out a file that they cannot read, and end with 0. In apt the last file by
# name wins, so this name sorts after the zz-seawall-range files of the plants.
closed /etc/apt/apt.conf.d/zzz-seawall-range <<EOF
APT::Periodic::Unattended-Upgrade "42";
EOF
closed /etc/modprobe.d/seawall-range.conf <<EOF
install seawall-range /bin/false
EOF
# The folder of a volatile journal, as systemd closes it. journald reads only names of a machine id.
mkdir -p /run/log/journal/seawall-range
closed /run/log/journal/seawall-range/seawall-range.journal </dev/null
chmod 2750 /run/log/journal/seawall-range
# One folder at two paths, with a file that everyone can write. The second path had a tmpfs before, as /tmp
# of Debian 13 has one.
mkdir -p /srv/seawall-range/one /srv/seawall-range/two
echo >/srv/seawall-range/one/seawall-range-open
chmod 0666 /srv/seawall-range/one/seawall-range-open
mount -t tmpfs tmpfs /srv/seawall-range/two
mount --bind /srv/seawall-range/one /srv/seawall-range/two
# Two folders that a private /tmp of the check service would hide.
mkdir -m 0777 /tmp/seawall-range-path
chmod 0777 /tmp/seawall-range-path
grep -v '^PATH=' /etc/environment >"$kept/environment" || true
echo 'PATH="/usr/sbin:/usr/bin:/tmp/seawall-range-path"' >>"$kept/environment"
closed /etc/environment <"$kept/environment"
useradd --no-create-home --home-dir /var/tmp/seawall-range-home --shell /bin/sh seawall-range
install -d -o seawall-range -g seawall-range -m 0751 /var/tmp/seawall-range-home
