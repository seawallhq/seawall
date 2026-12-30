#!/bin/sh
# The plants of the range machine debian-planted: role planted, distribution debian 13, variant two-managers.
# seawall-library plants wrote this file from range/plants.toml.
# Every value is literal, also one with a dollar sign.
# shellcheck disable=SC2016
set -eu
umask 022

fstab_line() {
  # $1: a line for /etc/fstab.
  if [ -n "$(tail -c 1 /etc/fstab)" ]; then echo >>/etc/fstab; fi
  printf '%s\n' "$1" >>/etc/fstab
}

second_disk() {
  # Copies the folder $1 to the second disk of the machine, and mounts the copy at the folder with the
  # options $2. The disk has one ext4 file system with a folder for each mount. Only a line of /etc/fstab
  # says whether the folder is done: a mount of the image, such as a tmpfs at /tmp, has none, so the copy
  # goes over it.
  disk=/dev/disk/by-id/virtio-seawall-disk2
  store=/mnt/seawall-disk2
  copy=$store/$(printf '%s' "${1#/}" | tr / _)
  line="$copy $1 none $2 0 0"
  found=$(awk -v folder="$1" '$1 !~ /^#/ && $2 == folder' /etc/fstab)
  if [ "$found" = "$line" ]; then return 0; fi
  if [ -n "$found" ]; then
    echo "second_disk: /etc/fstab has another line for $1" >&2
    exit 1
  fi
  if ! mountpoint -q "$store"; then
    if [ ! -e "$disk" ]; then
      echo "second_disk: the machine has no disk $disk" >&2
      exit 1
    fi
    # blkid exits 2 when it finds nothing on the disk. A disk that holds something is never formatted.
    empty=0
    blkid -p "$disk" >/dev/null || empty=$?
    if [ "$empty" = 2 ]; then mkfs.ext4 -q "$disk"; fi
    mkdir -p "$store"
    fstab_line "$disk $store ext4 defaults 0 0"
    systemctl daemon-reload
    mount "$store"
  fi
  # Only /var/log/audit is missing on an image.
  if [ ! -d "$1" ]; then mkdir -m 0700 "$1"; fi
  # A file that a program writes during the copy, or between the copy and the mount, can be lost. So the
  # programs that write to /var all the time stop. The stop of a socket also stops its service, so the
  # list is complete before the first stop.
  active=
  case $1 in
    /var | /var/log)
      journalctl --relinquish-var
      for unit in syslog.socket rsyslog.service snapd.socket snapd.service; do
        if systemctl is-active --quiet "$unit"; then active="$active $unit"; fi
      done
      ;;
  esac
  for unit in $active; do systemctl stop "$unit"; done
  # cp fails when a file goes away during the copy.
  tries=1
  until rm -rf "$copy" && mkdir "$copy" && cp -ax "$1/." "$copy/"; do
    if [ "$tries" -ge 3 ]; then
      echo "second_disk: $1 cannot be copied" >&2
      exit 1
    fi
    tries=$((tries + 1))
  done
  fstab_line "$line"
  systemctl daemon-reload
  mount "$1"
  for unit in $active; do systemctl start "$unit"; done
  case $1 in
    /var | /var/log) journalctl --flush ;;
  esac
}

# mount-var-nodev
second_disk '/var' 'bind'

# mount-var-nosuid
second_disk '/var' 'bind'

# mount-var-log-nodev
second_disk '/var/log' 'bind'

# mount-var-log-nosuid
second_disk '/var/log' 'bind'

# mount-var-log-noexec
second_disk '/var/log' 'bind'

# mount-var-log-audit-nodev
second_disk '/var/log/audit' 'bind'

# mount-var-log-audit-nosuid
second_disk '/var/log/audit' 'bind'

# mount-var-log-audit-noexec
second_disk '/var/log/audit' 'bind'

# mount-var-tmp-nodev
second_disk '/var/tmp' 'bind'

# mount-var-tmp-nosuid
second_disk '/var/tmp' 'bind'

# mount-var-tmp-noexec
second_disk '/var/tmp' 'bind'

# mount-home-nodev
second_disk '/home' 'bind'

# mount-home-nosuid
second_disk '/home' 'bind'

# mount-tmp-nodev
second_disk '/tmp' 'bind'

# mount-tmp-nosuid
second_disk '/tmp' 'bind'

# mount-tmp-noexec
second_disk '/tmp' 'bind'

# mount-dev-shm-nodev
if [ -s '/etc/fstab' ] && [ -n "$(tail -c 1 '/etc/fstab')" ]; then printf '\n' >>'/etc/fstab'; fi
printf '%s\n' 'tmpfs /dev/shm tmpfs defaults 0 0' >>'/etc/fstab'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-remount-fs.service'

# mount-dev-shm-nosuid
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-remount-fs.service'

# mount-dev-shm-noexec
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-remount-fs.service'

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

# ssh-config-perms
chmod '0666' '/etc/ssh/sshd_config'

# ssh-dropin-perms
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0666' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-perms.conf'
printf '%s' '# Seawall range: a drop-in that every account can write.
' >'/etc/ssh/sshd_config.d/11-seawall-range-perms.conf'

# ssh-host-private-keys
mkdir -p '/etc/ssh'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/ssh_host_seawall_range_key'
printf '%s' '# Seawall range: not a key.
' >'/etc/ssh/ssh_host_seawall_range_key'

# ssh-host-public-keys
chmod '0666' '/etc/ssh/ssh_host_ed25519_key.pub'

# ssh-client-ciphers-fips
mkdir -p '/etc/ssh/ssh_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf'
printf '%s' '# Seawall range: no Ciphers line.
' >'/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf'

# ssh-client-macs-fips
mkdir -p '/etc/ssh/ssh_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/ssh_config.d/10-seawall-range-macs.conf'
printf '%s' '# Seawall range: no MACs line.
' >'/etc/ssh/ssh_config.d/10-seawall-range-macs.conf'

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
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1+deb13u2'
apt-mark hold 'libde265-0'

# pam-pwquality-minlen
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libpam-pwquality=1.4.5-5'
apt-mark hold 'libpam-pwquality'
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf'
printf '%s' 'minlen = 8
' >'/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf'

# pam-pwquality-classes
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf'
printf '%s' '# Seawall range: the default of minclass.
' >'/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf'

# pam-pwquality-dictcheck
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf'
printf '%s' 'dictcheck = 0
' >'/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf'

# pam-pwquality-difok
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-difok.conf'
printf '%s' '# Seawall range: the default of difok.
' >'/etc/security/pwquality.conf.d/11-seawall-range-difok.conf'

# pam-pwquality-enforcing
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf'
printf '%s' 'enforcing = 0
' >'/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf'

# pam-pwquality-maxrepeat
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf'
printf '%s' '# Seawall range: the default of maxrepeat.
' >'/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf'

# pam-pwquality-maxsequence
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf'
printf '%s' '# Seawall range: the default of maxsequence.
' >'/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf'

# pam-pwquality-root
mkdir -p '/etc/security/pwquality.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf'
printf '%s' '# Seawall range: the default of enforce_for_root.
' >'/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf'

# pam-lastlog
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/login'
printf '%s' 'auth requisite pam_nologin.so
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
session optional pam_mail.so standard
session optional pam_keyinit.so force revoke
@include common-account
@include common-session
@include common-password
' >'/etc/pam.d/login'

# pam-faildelay
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/login'
printf '%s' 'auth requisite pam_nologin.so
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
session optional pam_mail.so standard
session optional pam_keyinit.so force revoke
@include common-account
@include common-session
@include common-password
' >'/etc/pam.d/login'

# pam-faillock-audit
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 10
fail_interval = 60
unlock_time = 60
' >'/etc/security/faillock.conf'

# pam-faillock-deny
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 10
fail_interval = 60
unlock_time = 60
' >'/etc/security/faillock.conf'

# pam-faillock-interval
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 10
fail_interval = 60
unlock_time = 60
' >'/etc/security/faillock.conf'

# pam-faillock-root
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 10
fail_interval = 60
unlock_time = 60
' >'/etc/security/faillock.conf'

# pam-faillock-unlock-time
mkdir -p '/etc/security'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/faillock.conf'
printf '%s' 'deny = 10
fail_interval = 60
unlock_time = 60
' >'/etc/security/faillock.conf'

# pam-nullok-off
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-auth'
printf '%s' 'auth requisite pam_faillock.so preauth
auth [success=2 default=ignore] pam_unix.so nullok
auth [default=die] pam_faillock.so authfail
auth requisite pam_deny.so
auth required pam_permit.so
auth required pam_faillock.so authsucc
' >'/etc/pam.d/common-auth'

# pam-pwhistory-present
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-password'
printf '%s' 'password requisite pam_pwquality.so retry=3
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass md5
password requisite pam_deny.so
password required pam_permit.so
' >'/etc/pam.d/common-password'

# pam-unix-strong-hash
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-password'
printf '%s' 'password requisite pam_pwquality.so retry=3
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass md5
password requisite pam_deny.so
password required pam_permit.so
' >'/etc/pam.d/common-password'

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

# boot-coredump-storage-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'systemd-coredump=257.13-1~deb13u1'
apt-mark hold 'systemd-coredump'

# boot-console-lock-tool
rm -f -- '/usr/bin/vlock'

# boot-apparmor-enforce
mkdir -p '/etc/seawall-range'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/seawall-range/apparmor-sleep'
printf '%s' 'profile /usr/bin/sleep flags=(complain) {
}
' >'/etc/seawall-range/apparmor-sleep'

# boot-apparmor-no-unconfined
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-unconfined.service'
printf '%s' '[Unit]
Description=Seawall range: a program that started before its AppArmor profile
After=apparmor.service

[Service]
Type=exec
ExecStart=/usr/bin/sleep infinity
ExecStartPost=/usr/sbin/apparmor_parser -r /etc/seawall-range/apparmor-sleep

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-unconfined.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-unconfined.service'

# package-ftp-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'ftp=20230507-2'
apt-mark hold 'ftp'

# package-nis-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'nis=4.5'
apt-mark hold 'nis'

# package-rsh-client-absent
mkdir -p '/var/lib/dpkg/info'
install -o 'root' -g 'root' -m '0644' /dev/null '/var/lib/dpkg/info/rsh-client.list'
printf '%s' '' >'/var/lib/dpkg/info/rsh-client.list'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Package: rsh-client' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Status: install ok installed' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Priority: optional' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Section: misc' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Maintainer: Seawall range <range@invalid>' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Architecture: all' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Version: 0.17-1' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Description: Seawall range stand-in: an installed rsh client' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' '' >>'/var/lib/dpkg/status'

# package-telnet-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'telnet=0.17+2.6-3+deb13u3'
apt-mark hold 'telnet'

# service-avahi-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'avahi-daemon=0.8-16'
apt-mark hold 'avahi-daemon'

# service-bluetooth-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'bluez=5.82-1.1'
apt-mark hold 'bluez'

# service-cups-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'cups-daemon=2.4.10-3+deb13u2'
apt-mark hold 'cups-daemon'

# service-dhcp-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'kea-dhcp4-server=2.6.3-1+deb13u1'
apt-mark hold 'kea-dhcp4-server'

# service-dns-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'bind9=1:9.20.30-1~deb13u1'
apt-mark hold 'bind9'

# service-dnsmasq-off
mkdir -p '/etc/dnsmasq.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/dnsmasq.d/seawall-range.conf'
printf '%s' 'port=0
' >'/etc/dnsmasq.d/seawall-range.conf'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'dnsmasq=2.91-1+deb13u2'
apt-mark hold 'dnsmasq'

# service-ftp-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'vsftpd=3.0.5-0.2'
apt-mark hold 'vsftpd'

# service-inetd-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'inetutils-inetd=2:2.6-3+deb13u3'
apt-mark hold 'inetutils-inetd'

# service-ldap-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'slapd=2.6.10+dfsg-1'
apt-mark hold 'slapd'

# service-mail-imap-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'dovecot-imapd=1:2.4.1+dfsg1-6+deb13u7'
apt-mark hold 'dovecot-imapd'

# service-mta-local-only
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'postfix=3.10.13-0+deb13u1'
apt-mark hold 'postfix'

# service-nfs-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'nfs-kernel-server=1:2.8.3-1'
apt-mark hold 'nfs-kernel-server'

# service-nis-server-off
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/defaultdomain'
printf '%s' 'seawall-range
' >'/etc/defaultdomain'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'ypserv=4.2-2+b2'
apt-mark hold 'ypserv'
systemctl daemon-reload
systemctl enable --now -- 'ypserv.service'

# service-rpcbind-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'rpcbind=1.2.7-1'
apt-mark hold 'rpcbind'

# service-rsync-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'rsync=3.5.0+ds1-0+deb13u2'
apt-mark hold 'rsync'
systemctl daemon-reload
systemctl enable --now -- 'rsync.service'

# service-samba-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'samba=2:4.22.11+dfsg-0+deb13u2'
apt-mark hold 'samba'

# service-snmp-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'snmpd=5.9.4+dfsg-2+deb13u1'
apt-mark hold 'snmpd'

# service-telnet-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'inetutils-telnetd=2:2.6-3+deb13u3'
apt-mark hold 'inetutils-telnetd'
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/inetutils-telnetd.socket'
printf '%s' '[Unit]
Description=Seawall range: the planted telnet server on port 23

[Socket]
ListenStream=23
Accept=yes

[Install]
WantedBy=sockets.target
' >'/etc/systemd/system/inetutils-telnetd.socket'
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/inetutils-telnetd@.service'
printf '%s' '[Unit]
Description=Seawall range: one connection of the planted telnet server

[Service]
ExecStart=-/usr/sbin/telnetd
StandardInput=socket
' >'/etc/systemd/system/inetutils-telnetd@.service'
systemctl daemon-reload
systemctl enable --now -- 'inetutils-telnetd.socket'

# service-tftp-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'tftpd-hpa=5.2+20240610-3'
apt-mark hold 'tftpd-hpa'

# service-web-proxy-off
mkdir -p '/etc/squid/conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/squid/conf.d/seawall-range.conf'
printf '%s' 'shutdown_lifetime 1 seconds
' >'/etc/squid/conf.d/seawall-range.conf'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'squid=6.13-2+deb13u4'
apt-mark hold 'squid'

# service-web-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'nginx=1.26.3-3+deb13u12'
apt-mark hold 'nginx'

# service-x-display-manager-off
mkdir -p '/etc/lightdm/lightdm.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/lightdm/lightdm.conf.d/90-seawall-range.conf'
printf '%s' '[LightDM]
start-default-seat=false
' >'/etc/lightdm/lightdm.conf.d/90-seawall-range.conf'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'lightdm=1.32.0-6+deb13u1'
apt-mark hold 'lightdm'
systemctl daemon-reload
systemctl enable --now -- 'lightdm.service'

# package-prelink-absent
mkdir -p '/var/lib/dpkg/info'
install -o 'root' -g 'root' -m '0644' /dev/null '/var/lib/dpkg/info/prelink.list'
printf '%s' '' >'/var/lib/dpkg/info/prelink.list'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Package: prelink' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Status: install ok installed' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Priority: optional' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Section: misc' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Maintainer: Seawall range <range@invalid>' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Architecture: all' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Version: 0.0.20131005-1' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' 'Description: Seawall range stand-in: an installed prelink' >>'/var/lib/dpkg/status'
if [ -s '/var/lib/dpkg/status' ] && [ -n "$(tail -c 1 '/var/lib/dpkg/status')" ]; then printf '\n' >>'/var/lib/dpkg/status'; fi
printf '%s\n' '' >>'/var/lib/dpkg/status'

# service-failed-units
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-failed.service'
printf '%s' '[Unit]
Description=Seawall range: the planted service that fails

[Service]
ExecStart=/bin/false

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-failed.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-failed.service'

# service-restart-loop
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-restart.service'
printf '%s' '[Unit]
Description=Seawall range: the planted service that keeps restarting
StartLimitIntervalSec=0

[Service]
ExecStart=/bin/false
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-restart.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-restart.service'

# package-ldap-client-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'ldap-utils=2.6.10+dfsg-1'
apt-mark hold 'ldap-utils'

# package-talk-absent
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'talk=0.17-19'
apt-mark hold 'talk'

# service-apport-off
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/apport.service'
printf '%s' '[Unit]
Description=Seawall range: a stand-in for the crash reporter

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/apport.service'
systemctl daemon-reload
systemctl enable --now -- 'apport.service'

# service-autofs-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'autofs=5.1.9-1.2+b1'
apt-mark hold 'autofs'

# service-ctrl-alt-del-off
systemctl daemon-reload
systemctl unmask -- 'ctrl-alt-del.target'

# service-kdump-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'kdump-tools=1:1.10.7'
apt-mark hold 'kdump-tools'

# logging-rsyslog-active
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'rsyslog=8.2504.0-1+deb13u2'
apt-mark hold 'rsyslog'
systemctl daemon-reload
systemctl disable -- 'rsyslog.service'

# logging-journal-remote-off
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/systemd-journal-remote.service'
printf '%s' '[Unit]
Description=Seawall range: a stand-in for the journal service of remote entries

[Service]
DynamicUser=yes
ExecStart=/usr/bin/sleep infinity
' >'/etc/systemd/system/systemd-journal-remote.service'
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/systemd-journal-remote.socket'
printf '%s' '[Unit]
Description=Seawall range: a stand-in for the journal socket of remote entries

[Socket]
ListenStream=127.0.0.1:19532

[Install]
WantedBy=sockets.target
' >'/etc/systemd/system/systemd-journal-remote.socket'
systemctl daemon-reload
systemctl enable --now -- 'systemd-journal-remote.socket'

# logging-rsyslog-no-listen
mkdir -p '/etc/rsyslog.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/rsyslog.d/zz-seawall-range-imtcp.conf'
printf '%s' 'module(load="imtcp")
input(type="imtcp" address="127.0.0.1" port="10514")
' >'/etc/rsyslog.d/zz-seawall-range-imtcp.conf'

# logging-forward-to-syslog
mkdir -p '/etc/systemd/journald.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journald.conf.d/zz-seawall-range-forwardtosyslog.conf'
printf '%s' '[Journal]
ForwardToSyslog=no
' >'/etc/systemd/journald.conf.d/zz-seawall-range-forwardtosyslog.conf'

# logging-journald-persistent
mkdir -p '/etc/systemd/journald.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journald.conf.d/zz-seawall-range-storage.conf'
printf '%s' '[Journal]
Storage=volatile
' >'/etc/systemd/journald.conf.d/zz-seawall-range-storage.conf'

# logging-remote-host
mkdir -p '/etc/systemd/journal-upload.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'
printf '%s' '# Seawall range: no remote log host.
' >'/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'

# logging-rsyslog-file-mode
mkdir -p '/etc/rsyslog.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/rsyslog.d/zz-seawall-range-filecreatemode.conf'
printf '%s' '$FileCreateMode 0644
' >'/etc/rsyslog.d/zz-seawall-range-filecreatemode.conf'

# logging-journald-compress
mkdir -p '/etc/systemd/journald.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journald.conf.d/zz-seawall-range-compress.conf'
printf '%s' '[Journal]
Compress=no
' >'/etc/systemd/journald.conf.d/zz-seawall-range-compress.conf'

# logging-logrotate-present
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'logrotate=3.22.0-1'
apt-mark hold 'logrotate'
systemctl daemon-reload
systemctl disable --now -- 'logrotate.timer'

# time-daemon-active
systemctl daemon-reload
systemctl mask --now -- 'systemd-timesyncd.service'

# time-chrony-user
mkdir -p '/etc/chrony'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/chrony/chrony.conf'
printf '%s' 'confdir /etc/chrony/conf.d
user root
' >'/etc/chrony/chrony.conf'

# time-servers-set
mkdir -p '/etc/systemd/timesyncd.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf'
printf '%s' '# Seawall range: no time server.
' >'/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf'

# time-synchronised
systemctl daemon-reload
systemctl mask --now -- 'systemd-timesyncd.service'

# time-rtc-utc
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/adjtime'
printf '%s' '0.0 0 0.0
0
LOCAL
' >'/etc/adjtime'

# audit-rules-access
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-cron
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-delete
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-identity
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-journal
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-logins
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-mac-policy
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-modules
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-mounts
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-perm-mod
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-perm-tools
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-priv-standard
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-session
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-sudo-log
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-sudoers
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-system-locale
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-time-change
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-immutable
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'auditd=1:4.0.2-2+deb13u1'
apt-mark hold 'auditd'

# audit-space-left-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-admin-space-left-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-disk-full-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-disk-error-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-max-log-file
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-max-log-file-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 1
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ignore
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
use_libwrap = yes
tcp_listen_queue = 5
tcp_max_per_addr = 1
tcp_client_max_idle = 0
transport = TCP
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
' >'/etc/audit/auditd.conf'

# audit-conf-perms
chmod '0644' '/etc/audit/auditd.conf'

# audit-log-dir-perms
chmod '0755' '/var/log/audit'

# audit-log-files-perms
chmod '0644' '/var/log/audit/audit.log'

# audit-tools-perms
chmod '0757' '/sbin/auditctl'

# audit-aide-scheduled
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'aide=0.19.1-2+deb13u6'
apt-mark hold 'aide'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'aide-common=0.19.1-2+deb13u6'
apt-mark hold 'aide-common'
systemctl daemon-reload
systemctl disable --now -- 'dailyaidecheck.timer'

# audit-aide-audit-tools
mkdir -p '/etc/aide/aide.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/aide/aide.conf.d/90_seawall_range'
printf '%s' '# Seawall range: no line for the audit tools.
' >'/etc/aide/aide.conf.d/90_seawall_range'

# cron-active
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'cron=3.0pl1-197'
apt-mark hold 'cron'
systemctl daemon-reload
systemctl disable --now -- 'cron.service'

# at-allow-exists
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'at=3.2.5-2.2'
apt-mark hold 'at'

# at-files-perms
mkdir -p '/etc'
install -o 'root' -g 'daemon' -m '0666' /dev/null '/etc/at.deny'
printf '%s' 'nobody
' >'/etc/at.deny'

# cron-allow-perms
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0666' /dev/null '/etc/cron.allow'
printf '%s' 'root
' >'/etc/cron.allow'

# cron-crontab-perms
chmod '0644' '/etc/crontab'

# cron-d-perms
chmod '0755' '/etc/cron.d'

# cron-daily-perms
chmod '0755' '/etc/cron.daily'

# cron-hourly-perms
chmod '0755' '/etc/cron.hourly'

# cron-monthly-perms
chmod '0755' '/etc/cron.monthly'

# cron-weekly-perms
chmod '0755' '/etc/cron.weekly'

# accounts-empty-password
useradd --create-home --uid '2002' --shell '/bin/bash' 'guest2'
passwd -d 'guest2'

# firewall-one-manager
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'ufw=0.36.2-9'
apt-mark hold 'ufw'
mkdir -p '/etc/ufw'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/ufw/user.rules'
printf '%s' '*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
:ufw-user-forward - [0:0]
:ufw-before-logging-input - [0:0]
:ufw-before-logging-output - [0:0]
:ufw-before-logging-forward - [0:0]
:ufw-user-logging-input - [0:0]
:ufw-user-logging-output - [0:0]
:ufw-user-logging-forward - [0:0]
:ufw-after-logging-input - [0:0]
:ufw-after-logging-output - [0:0]
:ufw-after-logging-forward - [0:0]
:ufw-logging-deny - [0:0]
:ufw-logging-allow - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
### RULES ###

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### END RULES ###

### LOGGING ###
-A ufw-after-logging-input -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-A ufw-after-logging-forward -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-I ufw-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10
-A ufw-logging-deny -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-A ufw-logging-allow -j LOG --log-prefix "[UFW ALLOW] " -m limit --limit 3/min --limit-burst 10
### END LOGGING ###

### RATE LIMITING ###
-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT
-A ufw-user-limit-accept -j ACCEPT
### END RATE LIMITING ###
COMMIT
' >'/etc/ufw/user.rules'
mkdir -p '/etc/ufw'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/ufw/user6.rules'
printf '%s' '*filter
:ufw6-user-input - [0:0]
:ufw6-user-output - [0:0]
:ufw6-user-forward - [0:0]
:ufw6-before-logging-input - [0:0]
:ufw6-before-logging-output - [0:0]
:ufw6-before-logging-forward - [0:0]
:ufw6-user-logging-input - [0:0]
:ufw6-user-logging-output - [0:0]
:ufw6-user-logging-forward - [0:0]
:ufw6-after-logging-input - [0:0]
:ufw6-after-logging-output - [0:0]
:ufw6-after-logging-forward - [0:0]
:ufw6-logging-deny - [0:0]
:ufw6-logging-allow - [0:0]
:ufw6-user-limit - [0:0]
:ufw6-user-limit-accept - [0:0]
### RULES ###

### tuple ### allow tcp 22 ::/0 any ::/0 in
-A ufw6-user-input -p tcp --dport 22 -j ACCEPT

### END RULES ###

### LOGGING ###
-A ufw6-after-logging-input -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-A ufw6-after-logging-forward -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-I ufw6-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10
-A ufw6-logging-deny -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-A ufw6-logging-allow -j LOG --log-prefix "[UFW ALLOW] " -m limit --limit 3/min --limit-burst 10
### END LOGGING ###

### RATE LIMITING ###
-A ufw6-user-limit -m limit --limit 3/minute -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw6-user-limit -j REJECT
-A ufw6-user-limit-accept -j ACCEPT
### END RATE LIMITING ###
COMMIT
' >'/etc/ufw/user6.rules'
mkdir -p '/etc/ufw'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ufw/ufw.conf'
printf '%s' 'ENABLED=yes
LOGLEVEL=low
' >'/etc/ufw/ufw.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'ufw.service'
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

# accounts-password-shadowed
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'guest3:seawall-range-no-password:2003:100::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'

# accounts-root-locked
entries=$(mktemp)
awk -F: -v OFS=: -v name='root' -v field=2 -v value='seawall-range-no-password' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/shadow' >"$entries"
cat "$entries" >'/etc/shadow'
rm -f "$entries"

# accounts-duplicate-name
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'dupname:x:2008:100::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'dupname:x:2009:100::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'

# accounts-duplicate-uid
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'guest4:x:2000:100::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'

# accounts-encrypt-method
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'ENCRYPT_METHOD MD5' >>'/etc/login.defs'

# accounts-home-owner-mode
chmod '0777' '/home/guest2'

# accounts-invalid-shell-locked
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'svcplant:x:2007:100::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'
if [ -s '/etc/shadow' ] && [ -n "$(tail -c 1 '/etc/shadow')" ]; then printf '\n' >>'/etc/shadow'; fi
printf '%s\n' 'svcplant:seawall-range-no-password:20000:1:365:7:30::' >>'/etc/shadow'

# accounts-root-path
if [ -s '/etc/environment' ] && [ -n "$(tail -c 1 '/etc/environment')" ]; then printf '\n' >>'/etc/environment'; fi
printf '%s\n' 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/tmp"' >>'/etc/environment'

# accounts-shadow-group-empty
entries=$(mktemp)
awk -F: -v OFS=: -v name='shadow' -v field=4 -v value='svcplant' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/group' >"$entries"
cat "$entries" >'/etc/group'
rm -f "$entries"

# accounts-system-no-shell
entries=$(mktemp)
awk -F: -v OFS=: -v name='daemon' -v field=7 -v value='/bin/bash' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/passwd' >"$entries"
cat "$entries" >'/etc/passwd'
rm -f "$entries"

# accounts-uid0-only-root
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'toor:x:0:0::/root:/usr/sbin/nologin' >>'/etc/passwd'

# groups-gid0-only-root
if [ -s '/etc/group' ] && [ -n "$(tail -c 1 '/etc/group')" ]; then printf '\n' >>'/etc/group'; fi
printf '%s\n' 'wheel0:x:0:' >>'/etc/group'

# accounts-existing-max-age
entries=$(mktemp)
awk -F: -v OFS=: -v name='svcplant' -v field=5 -v value='99999' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/shadow' >"$entries"
cat "$entries" >'/etc/shadow'
rm -f "$entries"

# accounts-existing-min-age
entries=$(mktemp)
awk -F: -v OFS=: -v name='svcplant' -v field=4 -v value='0' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/shadow' >"$entries"
cat "$entries" >'/etc/shadow'
rm -f "$entries"

# accounts-existing-inactive
entries=$(mktemp)
awk -F: -v OFS=: -v name='svcplant' -v field=7 -v value='' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/shadow' >"$entries"
cat "$entries" >'/etc/shadow'
rm -f "$entries"

# accounts-gid-exists
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'guest5:x:2005:4242::/nonexistent:/usr/sbin/nologin' >>'/etc/passwd'

# accounts-home-exists
if [ -s '/etc/passwd' ] && [ -n "$(tail -c 1 '/etc/passwd')" ]; then printf '\n' >>'/etc/passwd'; fi
printf '%s\n' 'guest6:x:2006:100::/home/guest6:/bin/bash' >>'/etc/passwd'

# accounts-inactive
if [ -s '/etc/default/useradd' ] && [ -n "$(tail -c 1 '/etc/default/useradd')" ]; then printf '\n' >>'/etc/default/useradd'; fi
printf '%s\n' 'INACTIVE=-1' >>'/etc/default/useradd'

# accounts-last-change-past
entries=$(mktemp)
awk -F: -v OFS=: -v name='guest2' -v field=3 -v value='29000' '$1 == name { $field = value; found = 1 } { print } END { exit !found }' '/etc/shadow' >"$entries"
cat "$entries" >'/etc/shadow'
rm -f "$entries"

# accounts-nologin-not-in-shells
if [ -s '/etc/shells' ] && [ -n "$(tail -c 1 '/etc/shells')" ]; then printf '\n' >>'/etc/shells'; fi
printf '%s\n' '/usr/sbin/nologin' >>'/etc/shells'

# accounts-pass-max-days
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_MAX_DAYS 99999' >>'/etc/login.defs'

# accounts-pass-min-days
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_MIN_DAYS 0' >>'/etc/login.defs'

# accounts-pass-warn-age
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'PASS_WARN_AGE 0' >>'/etc/login.defs'

# accounts-root-umask
if [ -s '/root/.bashrc' ] && [ -n "$(tail -c 1 '/root/.bashrc')" ]; then printf '\n' >>'/root/.bashrc'; fi
printf '%s\n' 'umask 022' >>'/root/.bashrc'

# accounts-shell-timeout
mkdir -p '/etc/profile.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/profile.d/seawall-range-tmout.sh'
printf '%s' 'TMOUT=0
' >'/etc/profile.d/seawall-range-tmout.sh'

# accounts-umask-login-defs
if [ -s '/etc/login.defs' ] && [ -n "$(tail -c 1 '/etc/login.defs')" ]; then printf '\n' >>'/etc/login.defs'; fi
printf '%s\n' 'UMASK 022' >>'/etc/login.defs'

# groups-duplicate-gid
if [ -s '/etc/group' ] && [ -n "$(tail -c 1 '/etc/group')" ]; then printf '\n' >>'/etc/group'; fi
printf '%s\n' 'dupgrp:x:100:' >>'/etc/group'

# groups-duplicate-name
if [ -s '/etc/group' ] && [ -n "$(tail -c 1 '/etc/group')" ]; then printf '\n' >>'/etc/group'; fi
printf '%s\n' 'dupgroup:x:2101:' >>'/etc/group'
if [ -s '/etc/group' ] && [ -n "$(tail -c 1 '/etc/group')" ]; then printf '\n' >>'/etc/group'; fi
printf '%s\n' 'dupgroup:x:2102:' >>'/etc/group'

# files-hosts-equiv
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/hosts.equiv'
printf '%s' '# Seawall range: no host is trusted.
' >'/etc/hosts.equiv'

# files-bin-dirs
chmod '0757' '/usr/local/bin'

# files-group
chmod '0646' '/etc/group'

# files-group-backup
chmod '0646' '/etc/group-'

# files-gshadow
chmod '0644' '/etc/gshadow'

# files-gshadow-backup
chmod '0644' '/etc/gshadow-'

# files-lib-dirs
chmod '0757' '/usr/local/lib'

# files-opasswd
chmod '0644' '/etc/security/opasswd'

# files-passwd
chmod '0646' '/etc/passwd'

# files-passwd-backup
chmod '0646' '/etc/passwd-'

# files-shadow
chmod '0644' '/etc/shadow'

# files-shadow-backup
chmod '0644' '/etc/shadow-'

# files-tls-private-keys
mkdir -p '/etc/ssl/private'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssl/private/seawall-range.key'
printf '%s' '# Seawall range: this file holds no key.
' >'/etc/ssl/private/seawall-range.key'

# files-auth-log
mkdir -p '/var/log'
install -o 'root' -g 'adm' -m '0644' /dev/null '/var/log/auth.log'
printf '%s' '# Seawall range: a log file that users can read.
' >'/var/log/auth.log'

# files-cloud-init-log
chmod '0644' '/var/log/cloud-init.log'

# files-journal-dirs
chmod '2757' '/var/log/journal'

# files-journal-files
mkdir -p '/var/log/journal/seawall-range'
install -o 'root' -g 'systemd-journal' -m '0644' /dev/null '/var/log/journal/seawall-range/seawall-range.txt'
printf '%s' '# Seawall range: no journal.
' >'/var/log/journal/seawall-range/seawall-range.txt'

# files-journalctl
chmod '0757' '/usr/bin/journalctl'

# files-syslog
mkdir -p '/var/log'
install -o 'root' -g 'adm' -m '0644' /dev/null '/var/log/syslog'
printf '%s' '# Seawall range: a log file that users can read.
' >'/var/log/syslog'

# files-var-log-dir
chmod '0757' '/var/log'

# files-wtmp-btmp
chmod '0666' '/var/log/wtmp'

# files-issue
chmod '0646' '/etc/issue'

# files-issue-net
chmod '0646' '/etc/issue.net'

# files-motd
chmod '0646' '/etc/motd'

# files-shells
chmod '0646' '/etc/shells'

# su-restricted
if [ -s '/etc/pam.d/su' ] && [ -n "$(tail -c 1 '/etc/pam.d/su')" ]; then printf '\n' >>'/etc/pam.d/su'; fi
printf '%s\n' '# Seawall range: no pam_wheel.so rule.' >>'/etc/pam.d/su'

# sudo-all-rules-listed
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-all'
printf '%s' 'guest ALL=(ALL) ALL
' >'/etc/sudoers.d/10-seawall-range-all'

# sudo-no-authenticate
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-authenticate'
printf '%s' 'Defaults:guest !authenticate
' >'/etc/sudoers.d/10-seawall-range-authenticate'

# sudo-nopasswd-rules
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-nopasswd'
printf '%s' 'guest ALL=(ALL) NOPASSWD: ALL
' >'/etc/sudoers.d/10-seawall-range-nopasswd'

# sudo-timestamp-timeout
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-timeout'
printf '%s' 'Defaults timestamp_timeout=-1
' >'/etc/sudoers.d/10-seawall-range-timeout'

# sudo-use-pty
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-pty'
printf '%s' 'Defaults !use_pty
' >'/etc/sudoers.d/10-seawall-range-pty'

# sudoers-dropin-perms
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sudoers.d/10-seawall-range-perms'
printf '%s' '# Seawall range: a file that every user can read.
' >'/etc/sudoers.d/10-seawall-range-perms'

# sudoers-perms
chmod '0644' '/etc/sudoers'

# sudo-logfile
mkdir -p '/etc/sudoers.d'
install -o 'root' -g 'root' -m '0440' /dev/null '/etc/sudoers.d/10-seawall-range-logfile'
printf '%s' '# Seawall range: no log file.
' >'/etc/sudoers.d/10-seawall-range-logfile'

# sysctl-ipv4-forwarding-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf'
printf '%s' 'net.ipv4.ip_forward = 1
' >'/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf'
sysctl -q -w 'net.ipv4.ip_forward'='1'
[ "$(sysctl -n 'net.ipv4.ip_forward' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.ip_forward'='1' >&2; exit 1; }

# sysctl-ipv6-forwarding-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf'
printf '%s' 'net.ipv6.conf.all.forwarding = 1
' >'/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf'
sysctl -q -w 'net.ipv6.conf.all.forwarding'='1'
[ "$(sysctl -n 'net.ipv6.conf.all.forwarding' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.forwarding'='1' >&2; exit 1; }

# sysctl-tcp-syncookies
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf'
printf '%s' 'net.ipv4.tcp_syncookies = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf'
sysctl -q -w 'net.ipv4.tcp_syncookies'='0'
[ "$(sysctl -n 'net.ipv4.tcp_syncookies' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.tcp_syncookies'='0' >&2; exit 1; }

# sysctl-aslr-full
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf'
printf '%s' 'kernel.randomize_va_space = 0
' >'/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf'
sysctl -q -w 'kernel.randomize_va_space'='0'
[ "$(sysctl -n 'kernel.randomize_va_space' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'kernel.randomize_va_space'='0' >&2; exit 1; }

# sysctl-bpf-jit-harden
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf'
printf '%s' 'net.core.bpf_jit_harden = 0
' >'/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf'
sysctl -q -w 'net.core.bpf_jit_harden'='0'
[ "$(sysctl -n 'net.core.bpf_jit_harden' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.core.bpf_jit_harden'='0' >&2; exit 1; }

# sysctl-dmesg-restrict
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf'
printf '%s' 'kernel.dmesg_restrict = 0
' >'/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf'
sysctl -q -w 'kernel.dmesg_restrict'='0'
[ "$(sysctl -n 'kernel.dmesg_restrict' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'kernel.dmesg_restrict'='0' >&2; exit 1; }

# sysctl-kexec-off
rm -f -- '/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf'

# sysctl-kptr-restrict
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf'
printf '%s' 'kernel.kptr_restrict = 0
' >'/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf'
sysctl -q -w 'kernel.kptr_restrict'='0'
[ "$(sysctl -n 'kernel.kptr_restrict' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'kernel.kptr_restrict'='0' >&2; exit 1; }

# sysctl-protected-fifos
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf'
printf '%s' 'fs.protected_fifos = 0
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf'
sysctl -q -w 'fs.protected_fifos'='0'
[ "$(sysctl -n 'fs.protected_fifos' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'fs.protected_fifos'='0' >&2; exit 1; }

# sysctl-protected-hardlinks
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf'
printf '%s' 'fs.protected_hardlinks = 0
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf'
sysctl -q -w 'fs.protected_hardlinks'='0'
[ "$(sysctl -n 'fs.protected_hardlinks' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'fs.protected_hardlinks'='0' >&2; exit 1; }

# sysctl-protected-regular
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf'
printf '%s' 'fs.protected_regular = 0
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf'
sysctl -q -w 'fs.protected_regular'='0'
[ "$(sysctl -n 'fs.protected_regular' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'fs.protected_regular'='0' >&2; exit 1; }

# sysctl-protected-symlinks
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf'
printf '%s' 'fs.protected_symlinks = 0
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf'
sysctl -q -w 'fs.protected_symlinks'='0'
[ "$(sysctl -n 'fs.protected_symlinks' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'fs.protected_symlinks'='0' >&2; exit 1; }

# sysctl-ptrace-scope
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf'
printf '%s' 'kernel.yama.ptrace_scope = 0
' >'/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf'
sysctl -q -w 'kernel.yama.ptrace_scope'='0'
[ "$(sysctl -n 'kernel.yama.ptrace_scope' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'kernel.yama.ptrace_scope'='0' >&2; exit 1; }

# sysctl-suid-dumpable-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf'
printf '%s' 'fs.suid_dumpable = 1
' >'/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf'
sysctl -q -w 'fs.suid_dumpable'='1'
[ "$(sysctl -n 'fs.suid_dumpable' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'fs.suid_dumpable'='1' >&2; exit 1; }

# sysctl-unprivileged-bpf-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf'
printf '%s' 'kernel.unprivileged_bpf_disabled = 0
' >'/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf'
sysctl -q -w 'kernel.unprivileged_bpf_disabled'='0'
[ "$(sysctl -n 'kernel.unprivileged_bpf_disabled' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'kernel.unprivileged_bpf_disabled'='0' >&2; exit 1; }

# sysctl-ipv4-all-log-martians
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf'
printf '%s' 'net.ipv4.conf.all.log_martians = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf'
sysctl -q -w 'net.ipv4.conf.all.log_martians'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.log_martians' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.log_martians'='0' >&2; exit 1; }

# sysctl-ipv4-default-log-martians
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf'
printf '%s' 'net.ipv4.conf.default.log_martians = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf'
sysctl -q -w 'net.ipv4.conf.default.log_martians'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.log_martians' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.log_martians'='0' >&2; exit 1; }

# sysctl-icmp-bogus-ignored
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf'
printf '%s' 'net.ipv4.icmp_ignore_bogus_error_responses = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf'
sysctl -q -w 'net.ipv4.icmp_ignore_bogus_error_responses'='0'
[ "$(sysctl -n 'net.ipv4.icmp_ignore_bogus_error_responses' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.icmp_ignore_bogus_error_responses'='0' >&2; exit 1; }

# sysctl-icmp-broadcasts-ignored
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf'
printf '%s' 'net.ipv4.icmp_echo_ignore_broadcasts = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf'
sysctl -q -w 'net.ipv4.icmp_echo_ignore_broadcasts'='0'
[ "$(sysctl -n 'net.ipv4.icmp_echo_ignore_broadcasts' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.icmp_echo_ignore_broadcasts'='0' >&2; exit 1; }

# sysctl-ipv4-all-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf'
printf '%s' 'net.ipv4.conf.all.accept_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.accept_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.accept_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.accept_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-all-rp-filter
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf'
printf '%s' 'net.ipv4.conf.all.rp_filter = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf'
sysctl -q -w 'net.ipv4.conf.all.rp_filter'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.rp_filter' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.rp_filter'='0' >&2; exit 1; }

# sysctl-ipv4-all-secure-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf'
printf '%s' 'net.ipv4.conf.all.secure_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.secure_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.secure_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.secure_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-all-send-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf'
printf '%s' 'net.ipv4.conf.all.send_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.send_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.send_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.send_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-all-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf'
printf '%s' 'net.ipv4.conf.all.accept_source_route = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf'
sysctl -q -w 'net.ipv4.conf.all.accept_source_route'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.accept_source_route' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.accept_source_route'='1' >&2; exit 1; }

# sysctl-ipv4-default-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf'
printf '%s' 'net.ipv4.conf.default.accept_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.accept_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.accept_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.accept_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-default-rp-filter
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf'
printf '%s' 'net.ipv4.conf.default.rp_filter = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf'
sysctl -q -w 'net.ipv4.conf.default.rp_filter'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.rp_filter' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.rp_filter'='0' >&2; exit 1; }

# sysctl-ipv4-default-secure-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf'
printf '%s' 'net.ipv4.conf.default.secure_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.secure_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.secure_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.secure_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-default-send-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf'
printf '%s' 'net.ipv4.conf.default.send_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.send_redirects'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.send_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.send_redirects'='1' >&2; exit 1; }

# sysctl-ipv4-default-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf'
printf '%s' 'net.ipv4.conf.default.accept_source_route = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf'
sysctl -q -w 'net.ipv4.conf.default.accept_source_route'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.accept_source_route' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.accept_source_route'='1' >&2; exit 1; }

# sysctl-ipv6-all-accept-ra-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf'
printf '%s' 'net.ipv6.conf.all.accept_ra = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_ra'='1'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_ra' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_ra'='1' >&2; exit 1; }

# sysctl-ipv6-all-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf'
printf '%s' 'net.ipv6.conf.all.accept_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_redirects'='1'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_redirects'='1' >&2; exit 1; }

# sysctl-ipv6-all-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf'
printf '%s' 'net.ipv6.conf.all.accept_source_route = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_source_route'='1'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_source_route' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_source_route'='1' >&2; exit 1; }

# sysctl-ipv6-default-accept-ra-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf'
printf '%s' 'net.ipv6.conf.default.accept_ra = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_ra'='1'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_ra' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_ra'='1' >&2; exit 1; }

# sysctl-ipv6-default-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf'
printf '%s' 'net.ipv6.conf.default.accept_redirects = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_redirects'='1'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_redirects' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_redirects'='1' >&2; exit 1; }

# sysctl-ipv6-default-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf'
printf '%s' 'net.ipv6.conf.default.accept_source_route = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_source_route'='1'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_source_route' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_source_route'='1' >&2; exit 1; }

# sysctl-sysrq-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf'
printf '%s' 'kernel.sysrq = 1
' >'/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf'
sysctl -q -w 'kernel.sysrq'='1'
[ "$(sysctl -n 'kernel.sysrq' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'kernel.sysrq'='1' >&2; exit 1; }

# kmod-bluetooth-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-bluetooth.conf'
printf '%s' 'install bluetooth /sbin/modprobe --ignore-install bluetooth
' >'/etc/modprobe.d/zz-seawall-range-bluetooth.conf'

# kmod-dccp-off
modprobe -- 'dccp'

# kmod-rds-off
modprobe -- 'rds'

# kmod-sctp-off
modprobe -- 'sctp'

# kmod-tipc-off
modprobe -- 'tipc'

# kmod-firewire-core-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-firewire-core.conf'
printf '%s' 'install firewire-core /sbin/modprobe --ignore-install firewire-core
' >'/etc/modprobe.d/zz-seawall-range-firewire-core.conf'

# kmod-usb-storage-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-usb-storage.conf'
printf '%s' 'install usb-storage /sbin/modprobe --ignore-install usb-storage
' >'/etc/modprobe.d/zz-seawall-range-usb-storage.conf'

# kmod-cramfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-cramfs.conf'
printf '%s' 'install cramfs /sbin/modprobe --ignore-install cramfs
' >'/etc/modprobe.d/zz-seawall-range-cramfs.conf'

# kmod-freevxfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-freevxfs.conf'
printf '%s' 'install freevxfs /sbin/modprobe --ignore-install freevxfs
' >'/etc/modprobe.d/zz-seawall-range-freevxfs.conf'

# kmod-hfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-hfs.conf'
printf '%s' 'install hfs /sbin/modprobe --ignore-install hfs
' >'/etc/modprobe.d/zz-seawall-range-hfs.conf'

# kmod-hfsplus-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-hfsplus.conf'
printf '%s' 'install hfsplus /sbin/modprobe --ignore-install hfsplus
' >'/etc/modprobe.d/zz-seawall-range-hfsplus.conf'

# kmod-jffs2-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-jffs2.conf'
printf '%s' 'install jffs2 /sbin/modprobe --ignore-install jffs2
' >'/etc/modprobe.d/zz-seawall-range-jffs2.conf'

# kmod-overlay-off
modprobe -- 'overlay'

# kmod-squashfs-off
modprobe -- 'squashfs'

# kmod-udf-off
modprobe -- 'udf'

# boot-apt-authenticated
mkdir -p '/etc/apt/sources.list.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/apt/sources.list.d/zz-seawall-range-unsigned.sources'
printf '%s' 'Types: deb
URIs: file:/var/lib/seawall-range-unsigned
Suites: ./
Trusted: yes
' >'/etc/apt/sources.list.d/zz-seawall-range-unsigned.sources'

# boot-auto-security-updates
mkdir -p '/etc/apt/apt.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf'
printf '%s' 'APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Enable "0";
' >'/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf'

# boot-grub-password
if [ -s '/boot/grub/grub.cfg' ] && [ -n "$(tail -c 1 '/boot/grub/grub.cfg')" ]; then printf '\n' >>'/boot/grub/grub.cfg'; fi
printf '%s\n' '# Seawall range: no password.' >>'/boot/grub/grub.cfg'

# boot-core-dumps-limited
mkdir -p '/etc/security/limits.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/limits.d/zz-seawall-range-core.conf'
printf '%s' '* hard core unlimited
' >'/etc/security/limits.d/zz-seawall-range-core.conf'

# boot-grub-cfg-perms
chmod '0666' '/boot/grub/grub.cfg'

# boot-apt-remove-unused
mkdir -p '/etc/apt/apt.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/apt/apt.conf.d/zz-seawall-range-unused.conf'
printf '%s' 'Unattended-Upgrade::Remove-Unused-Dependencies "false";
' >'/etc/apt/apt.conf.d/zz-seawall-range-unused.conf'

# boot-banner-issue
if [ -s '/etc/issue' ] && [ -n "$(tail -c 1 '/etc/issue')" ]; then printf '\n' >>'/etc/issue'; fi
printf '%s\n' 'Debian GNU/Linux 13' >>'/etc/issue'

# boot-banner-issue-net
if [ -s '/etc/issue.net' ] && [ -n "$(tail -c 1 '/etc/issue.net')" ]; then printf '\n' >>'/etc/issue.net'; fi
printf '%s\n' 'Debian GNU/Linux 13' >>'/etc/issue.net'

# boot-banner-motd
if [ -s '/etc/motd' ] && [ -n "$(tail -c 1 '/etc/motd')" ]; then printf '\n' >>'/etc/motd'; fi
printf '%s\n' 'Debian GNU/Linux 13' >>'/etc/motd'

# boot-max-logins
mkdir -p '/etc/security/limits.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/limits.d/zz-seawall-range-maxlogins.conf'
printf '%s' '* hard maxlogins -5
' >'/etc/security/limits.d/zz-seawall-range-maxlogins.conf'
