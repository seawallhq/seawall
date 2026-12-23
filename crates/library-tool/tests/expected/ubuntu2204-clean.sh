#!/bin/sh
# The plants of the range machine ubuntu2204-clean: role clean, distribution ubuntu 22.04, variant none.
# seawall-library plants wrote this file from range/plants.toml.
# Every value is literal, also one with a dollar sign.
# shellcheck disable=SC2016
set -eu
umask 022

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/10-seawall-range.conf'
printf '%s' 'PasswordAuthentication no
KbdInteractiveAuthentication no
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-access-limited
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
printf '%s' 'AllowGroups seawall-read seawall-write
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ciphers-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-empty-passwords-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
printf '%s' 'PermitEmptyPasswords no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-gssapi-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
printf '%s' 'GSSAPIAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-hostbased-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
printf '%s' 'HostbasedAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-ignore-rhosts
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
printf '%s' 'IgnoreRhosts yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-kex-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-login-grace-time
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
printf '%s' 'LoginGraceTime 60
' >'/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-macs-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-auth-tries
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
printf '%s' 'MaxAuthTries 4
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-startups
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
printf '%s' 'MaxStartups 10:30:60
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-root-login-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
printf '%s' 'PermitRootLogin no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-tcp-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
printf '%s' 'AllowTcpForwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-use-pam
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
printf '%s' 'UsePAM yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
printf '%s' 'X11Forwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-user-environment-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
printf '%s' 'PermitUserEnvironment no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-log-level
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
printf '%s' 'LogLevel VERBOSE
' >'/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-banner
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
printf '%s' 'Banner /etc/issue.net
' >'/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-count
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
printf '%s' 'ClientAliveCountMax 1
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-client-alive-interval
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
printf '%s' 'ClientAliveInterval 300
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-max-sessions
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
printf '%s' 'MaxSessions 10
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-x11-localhost
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
printf '%s' 'X11UseLocalhost yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ssh.service'

# ssh-config-perms
chmod '0600' '/etc/ssh/sshd_config'

# ssh-dropin-perms
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-perms.conf'
printf '%s' '# Seawall range: a drop-in that only root can read.
' >'/etc/ssh/sshd_config.d/11-seawall-range-perms.conf'
chmod '0600' '/etc/ssh/sshd_config.d/60-cloudimg-settings.conf'

# ssh-host-private-keys
mkdir -p '/etc/ssh'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/ssh_host_seawall_range_key'
printf '%s' '# Seawall range: not a key.
' >'/etc/ssh/ssh_host_seawall_range_key'

# ssh-host-public-keys
chmod '0644' '/etc/ssh/ssh_host_ed25519_key.pub'

# ssh-client-ciphers-fips
mkdir -p '/etc/ssh/ssh_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf'

# ssh-client-macs-fips
mkdir -p '/etc/ssh/ssh_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/ssh_config.d/10-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/ssh_config.d/10-seawall-range-macs.conf'

# package-below-fixed
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.8-1ubuntu0.3'

# pam-pwquality-minlen
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libpam-pwquality=1.4.4-1build2'
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf'
printf '%s' 'minlen = 14
' >'/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf'

# pam-pwquality-classes
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf'
printf '%s' 'minclass = 4
' >'/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf'

# pam-pwquality-dictcheck
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf'
printf '%s' '# Seawall range: the default of dictcheck.
' >'/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf'

# pam-pwquality-difok
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-difok.conf'
printf '%s' 'difok = 8
' >'/etc/security/pwquality.conf.d/11-seawall-range-difok.conf'

# pam-pwquality-enforcing
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf'
printf '%s' '# Seawall range: the default of enforcing.
' >'/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf'

# pam-pwquality-maxrepeat
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf'
printf '%s' 'maxrepeat = 3
' >'/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf'

# pam-pwquality-maxsequence
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf'
printf '%s' 'maxsequence = 3
' >'/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf'

# pam-pwquality-root
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf'
printf '%s' 'enforce_for_root
' >'/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf'

# pam-lastlog
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/login'
printf '%s' 'auth optional pam_faildelay.so delay=4000000
auth requisite pam_nologin.so
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close
session required pam_loginuid.so
session optional pam_motd.so motd=/run/motd.dynamic
session optional pam_motd.so noupdate
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open
session required pam_env.so readenv=1
session required pam_env.so readenv=1 envfile=/etc/default/locale
@include common-auth
auth optional pam_group.so
session required pam_limits.so
session optional pam_lastlog.so showfailed
session optional pam_mail.so standard
session optional pam_keyinit.so force revoke
@include common-account
@include common-session
@include common-password
' >'/etc/pam.d/login'

# pam-faildelay
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/login'
printf '%s' 'auth optional pam_faildelay.so delay=4000000
auth requisite pam_nologin.so
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close
session required pam_loginuid.so
session optional pam_motd.so motd=/run/motd.dynamic
session optional pam_motd.so noupdate
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open
session required pam_env.so readenv=1
session required pam_env.so readenv=1 envfile=/etc/default/locale
@include common-auth
auth optional pam_group.so
session required pam_limits.so
session optional pam_lastlog.so showfailed
session optional pam_mail.so standard
session optional pam_keyinit.so force revoke
@include common-account
@include common-session
@include common-password
' >'/etc/pam.d/login'

# pam-faillock-audit
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
' >'/etc/security/faillock.conf'

# pam-faillock-deny
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
' >'/etc/security/faillock.conf'

# pam-faillock-interval
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
' >'/etc/security/faillock.conf'

# pam-faillock-root
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
' >'/etc/security/faillock.conf'

# pam-faillock-unlock-time
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
' >'/etc/security/faillock.conf'

# pam-nullok-off
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-auth'
printf '%s' 'auth requisite pam_faillock.so preauth
auth [success=2 default=ignore] pam_unix.so
auth [default=die] pam_faillock.so authfail
auth requisite pam_deny.so
auth required pam_permit.so
auth required pam_faillock.so authsucc
' >'/etc/pam.d/common-auth'
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/sudo'
printf '%s' 'session required pam_limits.so
session required pam_env.so readenv=1 user_readenv=0
session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0
auth [success=1 default=ignore] pam_unix.so
auth requisite pam_deny.so
auth required pam_permit.so
@include common-account
@include common-session-noninteractive
' >'/etc/pam.d/sudo'

# pam-pwhistory-present
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-password'
printf '%s' 'password requisite pam_pwquality.so retry=3
password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt
password requisite pam_deny.so
password required pam_permit.so
' >'/etc/pam.d/common-password'

# pam-unix-strong-hash
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-password'
printf '%s' 'password requisite pam_pwquality.so retry=3
password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt
password requisite pam_deny.so
password required pam_permit.so
' >'/etc/pam.d/common-password'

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

# service-apport-off
systemctl daemon-reload
systemctl mask --now -- 'apport.service'

# service-ctrl-alt-del-off
systemctl daemon-reload
systemctl mask --now -- 'ctrl-alt-del.target'

# logging-remote-host
mkdir -p '/etc/rsyslog.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/rsyslog.d/zz-seawall-range-omfwd.conf'
printf '%s' 'action(type="omfwd" target="192.0.2.10" port="514" protocol="tcp")
' >'/etc/rsyslog.d/zz-seawall-range-omfwd.conf'

# at-allow-exists
mkdir -p '/etc'
install -o 'root' -g 'daemon' -m '0640' /dev/null '/etc/at.allow'
printf '%s' 'root
' >'/etc/at.allow'

# at-files-perms
mkdir -p '/etc'
install -o 'root' -g 'daemon' -m '0640' /dev/null '/etc/at.deny'
printf '%s' 'nobody
' >'/etc/at.deny'

# cron-allow-perms
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/cron.allow'
printf '%s' 'root
' >'/etc/cron.allow'

# cron-crontab-perms
chmod '0600' '/etc/crontab'

# cron-d-perms
chmod '0700' '/etc/cron.d'

# cron-daily-perms
chmod '0700' '/etc/cron.daily'

# cron-hourly-perms
chmod '0700' '/etc/cron.hourly'

# cron-monthly-perms
chmod '0700' '/etc/cron.monthly'

# cron-weekly-perms
chmod '0700' '/etc/cron.weekly'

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
