#!/bin/sh
# The plants of the range machine debian-clean: role clean, distribution debian 13, variant none.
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
second_disk '/var' 'bind,nodev,nosuid'

# mount-var-nosuid
second_disk '/var' 'bind,nodev,nosuid'

# mount-var-log-nodev
second_disk '/var/log' 'bind,nodev,nosuid,noexec'

# mount-var-log-nosuid
second_disk '/var/log' 'bind,nodev,nosuid,noexec'

# mount-var-log-noexec
second_disk '/var/log' 'bind,nodev,nosuid,noexec'

# mount-var-log-audit-nodev
second_disk '/var/log/audit' 'bind,nodev,nosuid,noexec'

# mount-var-log-audit-nosuid
second_disk '/var/log/audit' 'bind,nodev,nosuid,noexec'

# mount-var-log-audit-noexec
second_disk '/var/log/audit' 'bind,nodev,nosuid,noexec'

# mount-var-tmp-nodev
second_disk '/var/tmp' 'bind,nodev,nosuid,noexec'

# mount-var-tmp-nosuid
second_disk '/var/tmp' 'bind,nodev,nosuid,noexec'

# mount-var-tmp-noexec
second_disk '/var/tmp' 'bind,nodev,nosuid,noexec'

# mount-home-nodev
second_disk '/home' 'bind,nodev,nosuid'

# mount-home-nosuid
second_disk '/home' 'bind,nodev,nosuid'

# mount-tmp-nodev
second_disk '/tmp' 'bind,nodev,nosuid,noexec'

# mount-tmp-nosuid
second_disk '/tmp' 'bind,nodev,nosuid,noexec'

# mount-tmp-noexec
second_disk '/tmp' 'bind,nodev,nosuid,noexec'

# mount-dev-shm-nodev
if [ -s '/etc/fstab' ] && [ -n "$(tail -c 1 '/etc/fstab')" ]; then printf '\n' >>'/etc/fstab'; fi
printf '%s\n' 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >>'/etc/fstab'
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
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.1.3-0+deb13u1'

# pam-pwquality-minlen
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libpam-pwquality=1.4.5-5'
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
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libpam-lastlog2=2.41.5-0+deb13u1'
mkdir -p '/etc/pam.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/pam.d/common-session'
printf '%s' 'session [default=1] pam_permit.so
session requisite pam_deny.so
session required pam_permit.so
session optional pam_umask.so
session required pam_unix.so
session optional pam_systemd.so
' >'/etc/pam.d/common-session'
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
session optional pam_lastlog2.so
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
session optional pam_lastlog2.so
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

# boot-coredump-storage-off
mkdir -p '/etc/systemd/coredump.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/coredump.conf.d/zz-seawall-range.conf'
printf '%s' '[Coredump]
Storage=none
ProcessSizeMax=0
' >'/etc/systemd/coredump.conf.d/zz-seawall-range.conf'

# boot-console-lock-tool
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'vlock=2.2.2-12'

# boot-apparmor-enforce
mkdir -p '/etc/systemd/system'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/seawall-range-apparmor.service'
printf '%s' '[Unit]
Description=Seawall range: every AppArmor profile in enforce mode
After=apparmor.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/find /etc/apparmor.d -maxdepth 1 -type f -exec /bin/sed -i -e "s/ *flags=(complain)//" -e "/flags=(/s/, *complain//" -e "/flags=(/s/complain, *//" -e "/flags=(/s/ complain//" {} +
ExecStart=/usr/sbin/apparmor_parser --write-cache -r -- /etc/apparmor.d

[Install]
WantedBy=multi-user.target
' >'/etc/systemd/system/seawall-range-apparmor.service'
systemctl daemon-reload
systemctl enable --now -- 'seawall-range-apparmor.service'

# service-ctrl-alt-del-off
systemctl daemon-reload
systemctl mask --now -- 'ctrl-alt-del.target'

# logging-remote-host
mkdir -p '/etc/systemd/journal-upload.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'
printf '%s' '[Upload]
URL=http://192.0.2.10:19532
' >'/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'

# logging-logrotate-present
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'logrotate=3.22.0-1'
systemctl daemon-reload
systemctl enable --now -- 'logrotate.timer'

# time-servers-set
mkdir -p '/etc/systemd/timesyncd.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf'
printf '%s' '[Time]
NTP=0.debian.pool.ntp.org 1.debian.pool.ntp.org 2.debian.pool.ntp.org 3.debian.pool.ntp.org
' >'/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf'
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-timesyncd.service'

# audit-rules-access
mkdir -p '/etc/audit/rules.d'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/rules.d/zz-seawall-range.rules'
printf '%s' '-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset
-w /etc/cron.d -p wa
-w /var/spool/cron -p wa
-a always,exit -F arch=b64 -S rename,renameat,rmdir,unlink,unlinkat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S rename,renameat,rmdir,unlink,unlinkat -F auid>=1000 -F auid!=unset
-w /etc/group -p wa
-w /etc/passwd -p wa
-w /etc/gshadow -p wa
-w /etc/shadow -p wa
-w /etc/security/opasswd -p wa
-w /etc/nsswitch.conf -p wa
-w /etc/pam.conf -p wa
-w /etc/pam.d -p wa
-w /var/log/journal -p wa
-w /var/log/faillog -p wa
-w /var/log/lastlog -p wa
-w /var/run/faillock -p wa
-w /etc/apparmor -p wa
-w /etc/apparmor.d -p wa
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset
-w /usr/bin/kmod -p x
-w /usr/sbin/modprobe -p x
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0
-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset
-w /usr/sbin/fdisk -p x
-a always,exit -F path=/usr/sbin/apparmor_parser -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chage -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chfn -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/chsh -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/crontab -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/gpasswd -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/mount -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/newgrp -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/sbin/pam_timestamp_check -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/ssh-agent -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/lib/openssh/ssh-keysign -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/sudoedit -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/bin/umount -F perm=x -F auid>=1000 -F auid!=unset
-a always,exit -F path=/usr/sbin/unix_update -F perm=x -F auid>=1000 -F auid!=unset
-w /var/run/utmp -p wa
-w /var/log/wtmp -p wa
-w /var/log/btmp -p wa
-w /var/log/sudo.log -p wa
-w /etc/sudoers -p wa
-w /etc/sudoers.d -p wa
-a always,exit -F arch=b64 -S sethostname,setdomainname
-a always,exit -F arch=b32 -S sethostname,setdomainname
-w /etc/issue -p wa
-w /etc/issue.net -p wa
-w /etc/hosts -p wa
-w /etc/networks -p wa
-w /etc/network -p wa
-w /etc/netplan -p wa
-a always,exit -F arch=b64 -S adjtimex,settimeofday
-a always,exit -F arch=b32 -S adjtimex,settimeofday
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0
-w /etc/localtime -p wa
-e 2
' >'/etc/audit/rules.d/zz-seawall-range.rules'

# audit-rules-immutable
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'auditd=1:4.0.2-2+deb13u1'

# audit-space-left-action
mkdir -p '/etc/audit'
install -o 'root' -g 'root' -m '0640' /dev/null '/etc/audit/auditd.conf'
printf '%s' 'local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = root
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 32
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = keep_logs
space_left = 75
space_left_action = single
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = single
disk_full_action = halt
disk_error_action = halt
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
systemctl daemon-reload
systemctl try-reload-or-restart -- 'auditd.service'

# audit-conf-perms
chmod '0750' '/etc/audit'
chmod '0750' '/etc/audit/rules.d'

# audit-aide-scheduled
mkdir -p '/etc/systemd/system/dailyaidecheck.timer.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf'
printf '%s' '[Timer]
OnCalendar=
OnCalendar=2099-01-01
RandomizedDelaySec=0
Persistent=false
' >'/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'aide=0.19.1-2+deb13u6'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'aide-common=0.19.1-2+deb13u6'
systemctl daemon-reload
systemctl enable --now -- 'dailyaidecheck.timer'
mkdir -p '/var/lib/aide'
install -o 'root' -g 'root' -m '0600' /dev/null '/var/lib/aide/aide.db'
printf '%s' '# Seawall range: no database.
' >'/var/lib/aide/aide.db'

# audit-aide-audit-tools
mkdir -p '/etc/aide/aide.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/aide/aide.conf.d/90_seawall_range'
printf '%s' '/usr/sbin/auditctl p+i+n+u+g+s+b+acl+xattrs+sha512
' >'/etc/aide/aide.conf.d/90_seawall_range'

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

# cron-d-perms
chmod '0700' '/etc/cron.d'

# cron-daily-perms
chmod '0700' '/etc/cron.daily'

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

# sysctl-ipv4-forwarding-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf'
printf '%s' 'net.ipv4.ip_forward = 0
' >'/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf'
sysctl -q -w 'net.ipv4.ip_forward'='0'
[ "$(sysctl -n 'net.ipv4.ip_forward' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.ip_forward'='0' >&2; exit 1; }

# sysctl-ipv6-forwarding-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf'
printf '%s' 'net.ipv6.conf.all.forwarding = 0
' >'/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf'
sysctl -q -w 'net.ipv6.conf.all.forwarding'='0'
[ "$(sysctl -n 'net.ipv6.conf.all.forwarding' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.forwarding'='0' >&2; exit 1; }

# sysctl-tcp-syncookies
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf'
printf '%s' 'net.ipv4.tcp_syncookies = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf'
sysctl -q -w 'net.ipv4.tcp_syncookies'='1'
[ "$(sysctl -n 'net.ipv4.tcp_syncookies' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.tcp_syncookies'='1' >&2; exit 1; }

# sysctl-aslr-full
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf'
printf '%s' 'kernel.randomize_va_space = 2
' >'/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf'
sysctl -q -w 'kernel.randomize_va_space'='2'
[ "$(sysctl -n 'kernel.randomize_va_space' | tr -s '\t ' ' ')" = '2' ] || { echo "the kernel did not take" 'kernel.randomize_va_space'='2' >&2; exit 1; }

# sysctl-bpf-jit-harden
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf'
printf '%s' 'net.core.bpf_jit_harden = 2
' >'/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf'
sysctl -q -w 'net.core.bpf_jit_harden'='2'
[ "$(sysctl -n 'net.core.bpf_jit_harden' | tr -s '\t ' ' ')" = '2' ] || { echo "the kernel did not take" 'net.core.bpf_jit_harden'='2' >&2; exit 1; }

# sysctl-dmesg-restrict
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf'
printf '%s' 'kernel.dmesg_restrict = 1
' >'/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf'
sysctl -q -w 'kernel.dmesg_restrict'='1'
[ "$(sysctl -n 'kernel.dmesg_restrict' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'kernel.dmesg_restrict'='1' >&2; exit 1; }

# sysctl-kexec-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf'
printf '%s' 'kernel.kexec_load_disabled = 1
' >'/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf'
sysctl -q -w 'kernel.kexec_load_disabled'='1'
[ "$(sysctl -n 'kernel.kexec_load_disabled' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'kernel.kexec_load_disabled'='1' >&2; exit 1; }

# sysctl-kptr-restrict
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf'
printf '%s' 'kernel.kptr_restrict = 1
' >'/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf'
sysctl -q -w 'kernel.kptr_restrict'='1'
[ "$(sysctl -n 'kernel.kptr_restrict' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'kernel.kptr_restrict'='1' >&2; exit 1; }

# sysctl-protected-fifos
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf'
printf '%s' 'fs.protected_fifos = 1
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf'
sysctl -q -w 'fs.protected_fifos'='1'
[ "$(sysctl -n 'fs.protected_fifos' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'fs.protected_fifos'='1' >&2; exit 1; }

# sysctl-protected-hardlinks
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf'
printf '%s' 'fs.protected_hardlinks = 1
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf'
sysctl -q -w 'fs.protected_hardlinks'='1'
[ "$(sysctl -n 'fs.protected_hardlinks' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'fs.protected_hardlinks'='1' >&2; exit 1; }

# sysctl-protected-regular
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf'
printf '%s' 'fs.protected_regular = 2
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf'
sysctl -q -w 'fs.protected_regular'='2'
[ "$(sysctl -n 'fs.protected_regular' | tr -s '\t ' ' ')" = '2' ] || { echo "the kernel did not take" 'fs.protected_regular'='2' >&2; exit 1; }

# sysctl-protected-symlinks
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf'
printf '%s' 'fs.protected_symlinks = 1
' >'/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf'
sysctl -q -w 'fs.protected_symlinks'='1'
[ "$(sysctl -n 'fs.protected_symlinks' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'fs.protected_symlinks'='1' >&2; exit 1; }

# sysctl-ptrace-scope
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf'
printf '%s' 'kernel.yama.ptrace_scope = 1
' >'/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf'
sysctl -q -w 'kernel.yama.ptrace_scope'='1'
[ "$(sysctl -n 'kernel.yama.ptrace_scope' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'kernel.yama.ptrace_scope'='1' >&2; exit 1; }

# sysctl-suid-dumpable-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf'
printf '%s' 'fs.suid_dumpable = 0
' >'/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf'
sysctl -q -w 'fs.suid_dumpable'='0'
[ "$(sysctl -n 'fs.suid_dumpable' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'fs.suid_dumpable'='0' >&2; exit 1; }

# sysctl-unprivileged-bpf-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf'
printf '%s' 'kernel.unprivileged_bpf_disabled = 2
' >'/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf'
sysctl -q -w 'kernel.unprivileged_bpf_disabled'='2'
[ "$(sysctl -n 'kernel.unprivileged_bpf_disabled' | tr -s '\t ' ' ')" = '2' ] || { echo "the kernel did not take" 'kernel.unprivileged_bpf_disabled'='2' >&2; exit 1; }

# sysctl-ipv4-all-log-martians
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf'
printf '%s' 'net.ipv4.conf.all.log_martians = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf'
sysctl -q -w 'net.ipv4.conf.all.log_martians'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.log_martians' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.log_martians'='1' >&2; exit 1; }

# sysctl-ipv4-default-log-martians
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf'
printf '%s' 'net.ipv4.conf.default.log_martians = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf'
sysctl -q -w 'net.ipv4.conf.default.log_martians'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.log_martians' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.log_martians'='1' >&2; exit 1; }

# sysctl-icmp-bogus-ignored
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf'
printf '%s' 'net.ipv4.icmp_ignore_bogus_error_responses = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf'
sysctl -q -w 'net.ipv4.icmp_ignore_bogus_error_responses'='1'
[ "$(sysctl -n 'net.ipv4.icmp_ignore_bogus_error_responses' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.icmp_ignore_bogus_error_responses'='1' >&2; exit 1; }

# sysctl-icmp-broadcasts-ignored
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf'
printf '%s' 'net.ipv4.icmp_echo_ignore_broadcasts = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf'
sysctl -q -w 'net.ipv4.icmp_echo_ignore_broadcasts'='1'
[ "$(sysctl -n 'net.ipv4.icmp_echo_ignore_broadcasts' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.icmp_echo_ignore_broadcasts'='1' >&2; exit 1; }

# sysctl-ipv4-all-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf'
printf '%s' 'net.ipv4.conf.all.accept_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.accept_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.accept_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.accept_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-all-rp-filter
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf'
printf '%s' 'net.ipv4.conf.all.rp_filter = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf'
sysctl -q -w 'net.ipv4.conf.all.rp_filter'='1'
[ "$(sysctl -n 'net.ipv4.conf.all.rp_filter' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.rp_filter'='1' >&2; exit 1; }

# sysctl-ipv4-all-secure-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf'
printf '%s' 'net.ipv4.conf.all.secure_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.secure_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.secure_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.secure_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-all-send-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf'
printf '%s' 'net.ipv4.conf.all.send_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf'
sysctl -q -w 'net.ipv4.conf.all.send_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.send_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.send_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-all-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf'
printf '%s' 'net.ipv4.conf.all.accept_source_route = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf'
sysctl -q -w 'net.ipv4.conf.all.accept_source_route'='0'
[ "$(sysctl -n 'net.ipv4.conf.all.accept_source_route' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.all.accept_source_route'='0' >&2; exit 1; }

# sysctl-ipv4-default-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf'
printf '%s' 'net.ipv4.conf.default.accept_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.accept_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.accept_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.accept_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-default-rp-filter
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf'
printf '%s' 'net.ipv4.conf.default.rp_filter = 1
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf'
sysctl -q -w 'net.ipv4.conf.default.rp_filter'='1'
[ "$(sysctl -n 'net.ipv4.conf.default.rp_filter' | tr -s '\t ' ' ')" = '1' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.rp_filter'='1' >&2; exit 1; }

# sysctl-ipv4-default-secure-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf'
printf '%s' 'net.ipv4.conf.default.secure_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.secure_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.secure_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.secure_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-default-send-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf'
printf '%s' 'net.ipv4.conf.default.send_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf'
sysctl -q -w 'net.ipv4.conf.default.send_redirects'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.send_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.send_redirects'='0' >&2; exit 1; }

# sysctl-ipv4-default-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf'
printf '%s' 'net.ipv4.conf.default.accept_source_route = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf'
sysctl -q -w 'net.ipv4.conf.default.accept_source_route'='0'
[ "$(sysctl -n 'net.ipv4.conf.default.accept_source_route' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv4.conf.default.accept_source_route'='0' >&2; exit 1; }

# sysctl-ipv6-all-accept-ra-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf'
printf '%s' 'net.ipv6.conf.all.accept_ra = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_ra'='0'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_ra' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_ra'='0' >&2; exit 1; }

# sysctl-ipv6-all-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf'
printf '%s' 'net.ipv6.conf.all.accept_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_redirects'='0'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_redirects'='0' >&2; exit 1; }

# sysctl-ipv6-all-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf'
printf '%s' 'net.ipv6.conf.all.accept_source_route = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf'
sysctl -q -w 'net.ipv6.conf.all.accept_source_route'='0'
[ "$(sysctl -n 'net.ipv6.conf.all.accept_source_route' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.all.accept_source_route'='0' >&2; exit 1; }

# sysctl-ipv6-default-accept-ra-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf'
printf '%s' 'net.ipv6.conf.default.accept_ra = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_ra'='0'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_ra' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_ra'='0' >&2; exit 1; }

# sysctl-ipv6-default-accept-redirects-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf'
printf '%s' 'net.ipv6.conf.default.accept_redirects = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_redirects'='0'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_redirects' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_redirects'='0' >&2; exit 1; }

# sysctl-ipv6-default-source-route-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf'
printf '%s' 'net.ipv6.conf.default.accept_source_route = 0
' >'/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf'
sysctl -q -w 'net.ipv6.conf.default.accept_source_route'='0'
[ "$(sysctl -n 'net.ipv6.conf.default.accept_source_route' | tr -s '\t ' ' ')" = '0' ] || { echo "the kernel did not take" 'net.ipv6.conf.default.accept_source_route'='0' >&2; exit 1; }

# sysctl-sysrq-off
mkdir -p '/etc/sysctl.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf'
printf '%s' 'kernel.sysrq = 176
' >'/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf'
sysctl -q -w 'kernel.sysrq'='176'
[ "$(sysctl -n 'kernel.sysrq' | tr -s '\t ' ' ')" = '176' ] || { echo "the kernel did not take" 'kernel.sysrq'='176' >&2; exit 1; }

# kmod-bluetooth-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-bluetooth.conf'
printf '%s' 'install bluetooth /bin/false
blacklist bluetooth
' >'/etc/modprobe.d/zz-seawall-range-bluetooth.conf'

# kmod-dccp-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-dccp.conf'
printf '%s' 'install dccp /bin/false
blacklist dccp
' >'/etc/modprobe.d/zz-seawall-range-dccp.conf'

# kmod-rds-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-rds.conf'
printf '%s' 'install rds /bin/false
blacklist rds
' >'/etc/modprobe.d/zz-seawall-range-rds.conf'

# kmod-sctp-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-sctp.conf'
printf '%s' 'install sctp /bin/false
blacklist sctp
' >'/etc/modprobe.d/zz-seawall-range-sctp.conf'

# kmod-tipc-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-tipc.conf'
printf '%s' 'install tipc /bin/false
blacklist tipc
' >'/etc/modprobe.d/zz-seawall-range-tipc.conf'

# kmod-firewire-core-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-firewire-core.conf'
printf '%s' 'install firewire-core /bin/false
blacklist firewire-core
' >'/etc/modprobe.d/zz-seawall-range-firewire-core.conf'

# kmod-usb-storage-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-usb-storage.conf'
printf '%s' 'install usb-storage /bin/false
blacklist usb-storage
' >'/etc/modprobe.d/zz-seawall-range-usb-storage.conf'

# kmod-cramfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-cramfs.conf'
printf '%s' 'install cramfs /bin/false
blacklist cramfs
' >'/etc/modprobe.d/zz-seawall-range-cramfs.conf'

# kmod-freevxfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-freevxfs.conf'
printf '%s' 'install freevxfs /bin/false
blacklist freevxfs
' >'/etc/modprobe.d/zz-seawall-range-freevxfs.conf'

# kmod-hfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-hfs.conf'
printf '%s' 'install hfs /bin/false
blacklist hfs
' >'/etc/modprobe.d/zz-seawall-range-hfs.conf'

# kmod-hfsplus-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-hfsplus.conf'
printf '%s' 'install hfsplus /bin/false
blacklist hfsplus
' >'/etc/modprobe.d/zz-seawall-range-hfsplus.conf'

# kmod-jffs2-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-jffs2.conf'
printf '%s' 'install jffs2 /bin/false
blacklist jffs2
' >'/etc/modprobe.d/zz-seawall-range-jffs2.conf'

# kmod-overlay-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-overlay.conf'
printf '%s' 'install overlay /bin/false
blacklist overlay
' >'/etc/modprobe.d/zz-seawall-range-overlay.conf'

# kmod-squashfs-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-squashfs.conf'
printf '%s' 'install squashfs /bin/false
blacklist squashfs
' >'/etc/modprobe.d/zz-seawall-range-squashfs.conf'

# kmod-udf-off
mkdir -p '/etc/modprobe.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/modprobe.d/zz-seawall-range-udf.conf'
printf '%s' 'install udf /bin/false
blacklist udf
' >'/etc/modprobe.d/zz-seawall-range-udf.conf'

# boot-auto-security-updates
mkdir -p '/etc/apt/apt.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf'
printf '%s' 'APT::Periodic::Unattended-Upgrade "1";
' >'/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf'

# boot-grub-password
if [ -s '/boot/grub/grub.cfg' ] && [ -n "$(tail -c 1 '/boot/grub/grub.cfg')" ]; then printf '\n' >>'/boot/grub/grub.cfg'; fi
printf '%s\n' 'if [ "x" = "y" ]; then' >>'/boot/grub/grub.cfg'
if [ -s '/boot/grub/grub.cfg' ] && [ -n "$(tail -c 1 '/boot/grub/grub.cfg')" ]; then printf '\n' >>'/boot/grub/grub.cfg'; fi
printf '%s\n' 'set superusers="seawall-range"' >>'/boot/grub/grub.cfg'
if [ -s '/boot/grub/grub.cfg' ] && [ -n "$(tail -c 1 '/boot/grub/grub.cfg')" ]; then printf '\n' >>'/boot/grub/grub.cfg'; fi
printf '%s\n' 'password_pbkdf2 seawall-range grub.pbkdf2.sha512.10000.seawall-fixture-secret' >>'/boot/grub/grub.cfg'
if [ -s '/boot/grub/grub.cfg' ] && [ -n "$(tail -c 1 '/boot/grub/grub.cfg')" ]; then printf '\n' >>'/boot/grub/grub.cfg'; fi
printf '%s\n' 'fi' >>'/boot/grub/grub.cfg'

# boot-core-dumps-limited
mkdir -p '/etc/security/limits.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/limits.d/zz-seawall-range-core.conf'
printf '%s' '* hard core 0
' >'/etc/security/limits.d/zz-seawall-range-core.conf'

# boot-grub-cfg-perms
chmod '0600' '/boot/grub/grub.cfg'

# boot-apt-remove-unused
mkdir -p '/etc/apt/apt.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/apt/apt.conf.d/zz-seawall-range-unused.conf'
printf '%s' 'Unattended-Upgrade::Remove-Unused-Dependencies "true";
' >'/etc/apt/apt.conf.d/zz-seawall-range-unused.conf'

# boot-banner-issue
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/issue'
printf '%s' 'Seawall range: only people with permission may use this machine.
' >'/etc/issue'

# boot-banner-issue-net
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/issue.net'
printf '%s' 'Seawall range: only people with permission may use this machine.
' >'/etc/issue.net'

# boot-banner-motd
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/motd'
printf '%s' 'Seawall range: only people with permission may use this machine.
' >'/etc/motd'

# boot-max-logins
mkdir -p '/etc/security/limits.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/security/limits.d/zz-seawall-range-maxlogins.conf'
printf '%s' '* hard maxlogins 10
' >'/etc/security/limits.d/zz-seawall-range-maxlogins.conf'
