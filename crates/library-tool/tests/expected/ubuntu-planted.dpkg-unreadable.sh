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

# ssh-access-limited
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
printf '%s' '# Seawall range: no list of users or groups.
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers +aes256-cbc
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers +aes256-cbc
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-empty-passwords-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
printf '%s' 'PermitEmptyPasswords yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-gssapi-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
printf '%s' 'GSSAPIAuthentication yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-hostbased-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
printf '%s' 'HostbasedAuthentication yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ignore-rhosts
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
printf '%s' 'IgnoreRhosts no
' >'/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms +diffie-hellman-group14-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms +diffie-hellman-group14-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-login-grace-time
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
printf '%s' 'LoginGraceTime 120
' >'/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs +hmac-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs +hmac-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-match-overrides
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-match.conf'
printf '%s' 'Match User nobody
  PermitRootLogin yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-match.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-auth-tries
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
printf '%s' 'MaxAuthTries 10
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-startups
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
printf '%s' 'MaxStartups 10:30:100
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-root-login-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
printf '%s' 'PermitRootLogin yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-tcp-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
printf '%s' 'AllowTcpForwarding yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-use-pam
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
printf '%s' 'UsePAM no
' >'/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
printf '%s' 'X11Forwarding yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-user-environment-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
printf '%s' 'PermitUserEnvironment yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-log-level
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
printf '%s' 'LogLevel QUIET
' >'/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-banner
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
printf '%s' 'Banner none
' >'/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-count
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
printf '%s' 'ClientAliveCountMax 3
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-interval
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
printf '%s' 'ClientAliveInterval 0
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-sessions
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
printf '%s' 'MaxSessions 20
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-localhost
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
printf '%s' 'X11UseLocalhost no
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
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

# firewall-default-drop
systemctl daemon-reload
systemctl enable --now -- 'nftables.service'

# firewall-loopback-only-local
systemctl daemon-reload
systemctl enable --now -- 'nftables.service'

# firewall-open-ports-ruled
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-8081.service'
printf '%s' '[Unit]
Description=Seawall range: the planted listener on port 8081
After=network.target

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 8081 --directory /var/lib/seawall-range/www

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-8081.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-8081.service'

# firewall-unexpected-listener
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-9999.service'
printf '%s' '[Unit]
Description=Seawall range: the planted listener on port 9999
After=network.target

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 9999 --directory /var/lib/seawall-range/www

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-9999.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-9999.service'

# firewall-seawall-tables-loaded
mkdir -p '/etc/seawall-target/nftables'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/seawall-target/nftables/seawall-range.nft'
printf '%s' 'table inet seawall-range {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 9999 drop
	}
}
' >'/etc/seawall-target/nftables/seawall-range.nft'

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1build3'
apt-mark hold 'libde265-0'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'seawall-range not a dpkg field' >>'/var/lib/dpkg/status'
