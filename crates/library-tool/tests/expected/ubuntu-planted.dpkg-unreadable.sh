#!/bin/sh
# The plants of the range machine ubuntu-planted: role planted, distribution ubuntu 24.04, variant dpkg-unreadable.
# seawall-library plants wrote this file from range/plants.toml.
set -eu
umask 022

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/10-seawall-range.conf'
printf '%s' 'PasswordAuthentication yes
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# default-account-unlocked
useradd --create-home --uid '2000' --shell '/bin/bash' 'guest'
passwd -d 'guest'

# management-port-public
mkdir -p '/var/lib/seawall-range/www'
install -o 'root' -g 'root' -m '0644' /dev/null '/var/lib/seawall-range/www/index.html'
printf '%s' 'Seawall range
' >'/var/lib/seawall-range/www/index.html'
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-www.service'
printf '%s' '[Unit]
Description=Seawall range: the planted listener on port 8080
After=network.target

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 8080 --directory /var/lib/seawall-range/www

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-www.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-www.service'

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1build3'
apt-mark hold 'libde265-0'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'seawall-range not a dpkg field' >>'/var/lib/dpkg/status'
