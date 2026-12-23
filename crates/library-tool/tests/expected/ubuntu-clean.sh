#!/bin/sh
# The plants of the range machine ubuntu-clean: role clean, distribution ubuntu 24.04, variant none.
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

# ssh-access-limited
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
printf '%s' 'AllowGroups seawall-read seawall-write
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-empty-passwords-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
printf '%s' 'PermitEmptyPasswords no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-gssapi-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
printf '%s' 'GSSAPIAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-hostbased-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
printf '%s' 'HostbasedAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ignore-rhosts
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
printf '%s' 'IgnoreRhosts yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-login-grace-time
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
printf '%s' 'LoginGraceTime 60
' >'/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-auth-tries
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
printf '%s' 'MaxAuthTries 4
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-startups
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
printf '%s' 'MaxStartups 10:30:60
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-root-login-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
printf '%s' 'PermitRootLogin no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-tcp-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
printf '%s' 'AllowTcpForwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-use-pam
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
printf '%s' 'UsePAM yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
printf '%s' 'X11Forwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-user-environment-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
printf '%s' 'PermitUserEnvironment no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-log-level
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
printf '%s' 'LogLevel VERBOSE
' >'/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-banner
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
printf '%s' 'Banner /etc/issue.net
' >'/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-count
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
printf '%s' 'ClientAliveCountMax 1
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-interval
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
printf '%s' 'ClientAliveInterval 300
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-sessions
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
printf '%s' 'MaxSessions 10
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-localhost
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
printf '%s' 'X11UseLocalhost yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1ubuntu0.2'

# firewall-default-drop
mkdir -p '/etc/seawall-target/nftables'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/seawall-target/nftables/seawall-default.nft'
printf '%s' 'table inet seawall-default {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		iifname != "lo" ip saddr 127.0.0.0/8 drop
		iifname != "lo" ip6 saddr ::1 drop
		ct state established,related accept
		ip protocol icmp accept
		icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		udp sport 67 udp dport 68 accept
		ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
		tcp dport { 22, 5355 } accept
		udp dport 5355 accept
	}
}
' >'/etc/seawall-target/nftables/seawall-default.nft'
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-firewall.service'
printf '%s' '[Unit]
Description=Seawall range: the firewall table of a clean machine

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/seawall-target/nftables/seawall-default.nft

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-firewall.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-firewall.service'

# package-ftp-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false purge 'ftp'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false purge 'tnftp'

# package-telnet-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false purge 'telnet'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false purge 'inetutils-telnet'

# service-apport-off
systemctl daemon-reload
systemctl mask --now -- 'apport.service'

# service-ctrl-alt-del-off
systemctl daemon-reload
systemctl mask --now -- 'ctrl-alt-del.target'

# accounts-inactive
if [ -s '/etc/default/useradd' ] && [ -n "$(tail -c 1 '/etc/default/useradd')" ]; then printf '\n' >>'/etc/default/useradd'; fi
printf '%s\n' 'INACTIVE=45' >>'/etc/default/useradd'

# accounts-pass-max-days
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_MAX_DAYS 365' >>'/etc/login.defs'

# accounts-pass-min-days
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_MIN_DAYS 1' >>'/etc/login.defs'

# accounts-pass-warn-age
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_WARN_AGE 7' >>'/etc/login.defs'

# accounts-root-umask
if [ -s '/root/.bashrc' ] && [ -n "$(tail -c 1 '/root/.bashrc')" ]; then printf '\n' >>'/root/.bashrc'; fi
printf '%s\n' 'umask 027' >>'/root/.bashrc'

# accounts-shell-timeout
mkdir -p '/etc/profile.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/profile.d/seawall-range-tmout.sh'
printf '%s' 'TMOUT=900
readonly TMOUT
export TMOUT
' >'/etc/profile.d/seawall-range-tmout.sh'

# accounts-umask-login-defs
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'UMASK 027' >>'/etc/login.defs'

# su-restricted
groupadd -- 'sugroup'
if [ -s '/etc/pam.d/su' ] && [ -n "$(tail -c 1 '/etc/pam.d/su')" ]; then printf '\n' >>'/etc/pam.d/su'; fi
printf '%s\n' 'auth required pam_wheel.so use_uid group=sugroup' >>'/etc/pam.d/su'

# sudo-logfile
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-logfile'
printf '%s' 'Defaults logfile=/var/log/sudo.log
' >'/etc/sudoers.d/10-seawall-range-logfile'
