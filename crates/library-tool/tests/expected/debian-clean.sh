#!/bin/sh
# The plants of the range machine debian-clean: role clean, distribution debian 13, variant none.
# seawall-library plants wrote this file from range/plants.toml.
set -eu
umask 022

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/10-seawall-range.conf'
printf '%s' 'PasswordAuthentication no
KbdInteractiveAuthentication no
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.1.3-0+deb13u1'
