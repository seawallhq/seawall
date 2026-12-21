#!/bin/sh
# The plants of the range machine ubuntu-clean: role clean, distribution ubuntu 24.04, variant none.
# seawall-library plants wrote this file from range/plants.toml.
set -eu
umask 022

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
printf '%s' 'PasswordAuthentication no
KbdInteractiveAuthentication no
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'
chown 'root:root' '/etc/ssh/sshd_config.d/10-seawall-range.conf'
chmod '0644' '/etc/ssh/sshd_config.d/10-seawall-range.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# default-account-unlocked

# management-port-public

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1ubuntu0.2'
apt-mark hold 'libde265-0'
