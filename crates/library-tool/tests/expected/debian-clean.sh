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

step() {
  # Marks the start of a step on the serial console, as step of range/provision.sh does.
  if [ -z "${SEAWALL_RANGE_CONSOLE:-}" ]; then return 0; fi
  uptime=0
  {
    read -r uptime _ </proc/uptime
    printf '\nseawall-range: step %s %s %s\n' "$1" "$(date +%s)" "${uptime%%.*}" >"$SEAWALL_RANGE_CONSOLE"
  } 2>/dev/null || true
}

lost=0
missing() {
  # The functions must_* check that a plant took effect. $1 is the check id of the plant in each of them. A plant
  # that is missing gives a line, and must_end then fails the script.
  echo "plants.sh: the plant $1 did not take effect: $2" >&2
  lost=1
}

must_end() {
  if [ "$lost" != 0 ]; then exit 1; fi
}

read_packages() {
  installed=$(dpkg-query -W -f='${Package}=${Version} ${Status}\n')
}

must_package() {
  # $2: <name>=<version>. $3: the state in the words of dpkg.
  case "
$installed
" in
    *"
$2 $3
"*) ;;
    *) missing "$1" "the package $2 is not '$3'" ;;
  esac
}

must_no_package() {
  case "
$installed" in
    *"
$2="*) missing "$1" "the package $2 is still there" ;;
  esac
}

must_mode() {
  # chmod keeps the setgid bit of a folder when the mode starts with 0.
  kept=$3
  case $3 in 0*) kept=2${3#0} ;; esac
  if [ -z "$(find -H "$2" -prune \( -perm "$3" -o -type d -perm "$kept" \) 2>/dev/null)" ]; then
    missing "$1" "the mode of $2 is not $3"
  fi
}

must_file() {
  # $3: the owner. $4: the group. $5: the SHA-256, or nothing when programs write to the file.
  if [ -z "$(find -H "$2" -prune -type f -user "$3" -group "$4" 2>/dev/null)" ]; then
    missing "$1" "$2 is not a file of $3:$4"
  elif [ -n "$5" ]; then
    case "$(sha256sum <"$2")" in
      "$5 "*) ;;
      *) missing "$1" "$2 has another content" ;;
    esac
  fi
}

must_not_exist() {
  if [ -e "$2" ] || [ -L "$2" ]; then missing "$1" "$2 is still there"; fi
}

must_line() {
  # $3, $4 and $5: the lines that the plant appended, with a tab between two of them. They must be in one paragraph,
  # because a line such as "Status: install ok installed" is in the file of every machine.
  block="$3$tab$4$tab$5" awk '
    function judge(i) {
      for (i = 1; i <= n; i++) if (want[i] != "" && !(want[i] in have)) return
      found = 1
    }
    BEGIN { n = split(ENVIRON["block"], want, "\t") }
    /^$/ { judge(); split("", have); next }
    { have[$0] = 1 }
    END { judge(); exit !found }' "$2" 2>/dev/null ||
    missing "$1" "$2 has no paragraph with the lines $3 $4 $5"
}

must_field() {
  # $3: the name of the entry. $4: the number of the field. $5: its value.
  awk -F: -v name="$3" -v field="$4" -v value="$5" \
    '$1 == name { found = 1; if ($field "" != value "") other = 1 } END { exit (!found || other) }' "$2" ||
    missing "$1" "field $4 of $3 in $2 is not '$5'"
}

must_unit() {
  # $3: enabled, disabled, stopped, which is disabled and not active, masked or unmasked.
  state=$(systemctl is-enabled -- "$2" 2>/dev/null || true)
  case "$3 $state" in
    'enabled ' | 'enabled disabled' | 'enabled masked'* | 'enabled not-found') ;;
    'disabled enabled'* | 'stopped enabled'* | 'unmasked masked'*) ;;
    'masked masked') return 0 ;;
    masked*) ;;
    stopped*) if ! systemctl is-active --quiet -- "$2"; then return 0; fi ;;
    *) return 0 ;;
  esac
  missing "$1" "the unit $2 is not $3 but '$state'"
}

must_sysctl() {
  if [ "$(sysctl -n "$2" | tr -s '\t ' ' ')" != "$3" ]; then missing "$1" "$2 is not $3"; fi
}

must_module() {
  if lsmod | grep "^$(printf '%s' "$2" | tr - _) " >/dev/null; then return 0; fi
  if [ "$(modinfo -F filename -- "$2" 2>/dev/null)" = '(builtin)' ]; then return 0; fi
  missing "$1" "the kernel does not have the module $2"
}

must_no_failed_unit() {
  # $@: the units that a plant names, without .service or .timer.
  # A package can install well while one of its services fails. One plant wants a failed unit, and no other may be there.
  # A oneshot program that a timer starts, such as apt-daily, can fail for a reason of the network. It only gives a
  # line when no plant names it. A systemctl without an answer ends the script.
  units=$(systemctl list-units --failed --plain --no-legend)
  for unit in $(echo "$units" | awk '$1 != "seawall-range-failed.service" { print $1 }'); do
    kind=$(systemctl show -p Type -p TriggeredBy -- "$unit")
    named=
    case " $* " in *" ${unit%.service} "*) named=1 ;; esac
    if [ -z "$named" ] && echo "$kind" | grep -qx 'Type=oneshot' &&
      echo "$kind" | grep -Eq '^TriggeredBy=.*\.timer( |$)'; then
      echo "plants.sh: the unit $unit failed. A timer starts it and no plant names it, so the script goes on" >&2
      continue
    fi
    echo "plants.sh: the unit $unit failed, and no plant wants that" >&2
    lost=1
  done
}

check_plants() {
  # Runs the checks on standard input. A line has the name of a function must_*, the check id and the words, with a
  # tab after each.
  tab=$(printf '\t')
  while IFS=$tab read -r check id one two three four <&3; do
    "must_$check" "$id" "$one" "$two" "$three" "$four"
  done 3<&0 </dev/null
}

must_mount() {
  # $3: the options of the line in /etc/fstab.
  if ! mountpoint -q "$2" ||
    ! awk -v folder="$2" -v options="$3" '$2 == folder && $4 == options { found = 1 } END { exit !found }' /etc/fstab; then
    missing "$1" "$2 is not mounted from the second disk with $3"
  fi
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

# mount-dev-shm-noexec
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-remount-fs.service'

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/10-seawall-range.conf'
printf '%s' 'PasswordAuthentication no
KbdInteractiveAuthentication no
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'

# ssh-access-limited
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
printf '%s' 'AllowGroups seawall-read seawall-write
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'

# ssh-ciphers-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'

# ssh-ciphers-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers aes256-ctr,aes256-gcm@openssh.com,aes192-ctr,aes128-ctr,aes128-gcm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'

# ssh-empty-passwords-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
printf '%s' 'PermitEmptyPasswords no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'

# ssh-gssapi-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
printf '%s' 'GSSAPIAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'

# ssh-hostbased-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
printf '%s' 'HostbasedAuthentication no
' >'/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'

# ssh-ignore-rhosts
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
printf '%s' 'IgnoreRhosts yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'

# ssh-kex-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'

# ssh-kex-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'

# ssh-login-grace-time
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
printf '%s' 'LoginGraceTime 60
' >'/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'

# ssh-macs-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'

# ssh-macs-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'

# ssh-max-auth-tries
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
printf '%s' 'MaxAuthTries 4
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'

# ssh-max-startups
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
printf '%s' 'MaxStartups 10:30:60
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'

# ssh-root-login-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
printf '%s' 'PermitRootLogin no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'

# ssh-tcp-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
printf '%s' 'AllowTcpForwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'

# ssh-use-pam
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
printf '%s' 'UsePAM yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'

# ssh-x11-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
printf '%s' 'X11Forwarding no
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'

# ssh-user-environment-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
printf '%s' 'PermitUserEnvironment no
' >'/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'

# ssh-log-level
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
printf '%s' 'LogLevel VERBOSE
' >'/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'

# ssh-banner
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
printf '%s' 'Banner /etc/issue.net
' >'/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'

# ssh-client-alive-count
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
printf '%s' 'ClientAliveCountMax 1
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'

# ssh-client-alive-interval
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
printf '%s' 'ClientAliveInterval 300
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'

# ssh-max-sessions
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0600' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
printf '%s' 'MaxSessions 10
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'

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

# The packages of the plants, after the files that they read at their first start.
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
mkdir -p '/etc/systemd/system/dailyaidecheck.timer.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf'
printf '%s' '[Timer]
OnCalendar=
OnCalendar=2099-01-01
RandomizedDelaySec=0
Persistent=false
' >'/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf'
step plant-install
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.1.3-0+deb13u1' 'libpam-pwquality=1.4.5-5' 'libpam-lastlog2=2.41.5-0+deb13u1' 'vlock=2.2.2-12' 'logrotate=3.22.0-1' 'auditd=1:4.0.2-2+deb13u1' 'aide=0.19.1-2+deb13u6' 'aide-common=0.19.1-2+deb13u6'
read_packages
must_package 'package-below-fixed' 'libde265-0=1.1.3-0+deb13u1' 'install ok installed'
must_package 'pam-pwquality-minlen' 'libpam-pwquality=1.4.5-5' 'install ok installed'
must_package 'pam-lastlog' 'libpam-lastlog2=2.41.5-0+deb13u1' 'install ok installed'
must_package 'boot-console-lock-tool' 'vlock=2.2.2-12' 'install ok installed'
must_package 'logging-logrotate-present' 'logrotate=3.22.0-1' 'install ok installed'
must_package 'audit-rules-immutable' 'auditd=1:4.0.2-2+deb13u1' 'install ok installed'
must_package 'audit-aide-scheduled' 'aide=0.19.1-2+deb13u6' 'install ok installed'
must_package 'audit-aide-scheduled' 'aide-common=0.19.1-2+deb13u6' 'install ok installed'
step plant-settings

# pam-pwquality-minlen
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
systemctl mask --now -- 'ctrl-alt-del.target'

# logging-remote-host
mkdir -p '/etc/systemd/journal-upload.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'
printf '%s' '[Upload]
URL=http://192.0.2.10:19532
' >'/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf'

# logging-logrotate-present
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

# Each plant took effect.
step plant-check
check_plants <<'PLANTS'
mount	mount-var-nosuid	/var	bind,nodev,nosuid
mount	mount-var-log-noexec	/var/log	bind,nodev,nosuid,noexec
mount	mount-var-log-audit-noexec	/var/log/audit	bind,nodev,nosuid,noexec
mount	mount-var-tmp-noexec	/var/tmp	bind,nodev,nosuid,noexec
mount	mount-home-nosuid	/home	bind,nodev,nosuid
mount	mount-tmp-noexec	/tmp	bind,nodev,nosuid,noexec
line	mount-dev-shm-nodev	/etc/fstab	tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0
file	ssh-password-login	/etc/ssh/sshd_config.d/10-seawall-range.conf	root	root	13f9ae8c96d385aa4521ec4ce26d2a081e56f656b1ea551b73d47d7a6f95746d
mode	ssh-password-login	/etc/ssh/sshd_config.d/10-seawall-range.conf	0600
file	ssh-access-limited	/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf	root	root	c651e2dd0dac1f64db363bf85c81576eadc89282f5d311978d4ddfc567ae944c
mode	ssh-access-limited	/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf	0600
file	ssh-ciphers-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf	root	root	6b37616dd8e71af7a5e18cd4ffad0f48587d42eb97709ed705c0eb84ad6685f0
mode	ssh-ciphers-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf	0600
file	ssh-empty-passwords-off	/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf	root	root	fd12819f1f826880fa88ec69f112777e92adb6955ce2c0cabe744e1c89909f0a
mode	ssh-empty-passwords-off	/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf	0600
file	ssh-gssapi-off	/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf	root	root	ab347f624a75b0ad83cb1c5ff454df3ca640db61428af62ddcc0129c530e8beb
mode	ssh-gssapi-off	/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf	0600
file	ssh-hostbased-off	/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf	root	root	6c4b55d23cb5c27324eea994bc1a56103fe690194fc1d021dea759f0b4acc355
mode	ssh-hostbased-off	/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf	0600
file	ssh-ignore-rhosts	/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf	root	root	b305a70b87fd90b0b0e3d9785d7caeb0d331bd880bc9295b6918a5c08f33f188
mode	ssh-ignore-rhosts	/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf	0600
file	ssh-kex-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf	root	root	54e31b87bfa869b4bc0805b24d1d2aab096a8b7739d782e0492080cc3f896953
mode	ssh-kex-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf	0600
file	ssh-login-grace-time	/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf	root	root	1182cec5fd28e2c4ddd01f92be323258ff42b95df5972cdde0ce48cf7f3a8367
mode	ssh-login-grace-time	/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf	0600
file	ssh-macs-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-macs.conf	root	root	b0bca1b1815cfe5c240cdf9e91cc226eea9001f39d3e74999e572eb61e901201
mode	ssh-macs-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-macs.conf	0600
file	ssh-max-auth-tries	/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf	root	root	0e0ee8dd2c00fab8e1cd9073df367a213b72abdfe05a9aa751d61000837a587c
mode	ssh-max-auth-tries	/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf	0600
file	ssh-max-startups	/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf	root	root	98a58845ffb4c8a7731e19db1eb0f439ce9466bbe3b2940068d1d85a6dfcd45e
mode	ssh-max-startups	/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf	0600
file	ssh-root-login-off	/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf	root	root	44c91857f34b1ec68e246ebcbad66c4b9380b41c3490c719bdfd6696ba7b40b5
mode	ssh-root-login-off	/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf	0600
file	ssh-tcp-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf	root	root	9922a332327bb07f24c8fe44333ac70a7d603264cf0acc524f2ec50f0b6abb45
mode	ssh-tcp-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf	0600
file	ssh-use-pam	/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf	root	root	460ee66438b31c08cb7f783d0d039d2b52e654338a42b5ae79f57dc6c9b874c6
mode	ssh-use-pam	/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf	0600
file	ssh-x11-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf	root	root	447cb173eb1bc7cf37ff6d9b4afa4350ef2ccac618e86d431707f8a6084c350e
mode	ssh-x11-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf	0600
file	ssh-user-environment-off	/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf	root	root	74ab5741893fbf2aa572f210dfc9a21201fe831c4085639f4e41ca86bc3ec1de
mode	ssh-user-environment-off	/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf	0600
file	ssh-log-level	/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf	root	root	43ef0a04707122a2a95d0965bab247845d13671a112823390c7bdc433c058b3f
mode	ssh-log-level	/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf	0600
file	ssh-banner	/etc/ssh/sshd_config.d/11-seawall-range-banner.conf	root	root	4eae01c1d9d439bdf27c37d6ce3a2b1359b2a7633a48c3f3c6320b63f16e09cd
mode	ssh-banner	/etc/ssh/sshd_config.d/11-seawall-range-banner.conf	0600
file	ssh-client-alive-count	/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf	root	root	08e1744ffe31b8c784d5124dd0823177d70b329ebcdacde385f94109e2d422b4
mode	ssh-client-alive-count	/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf	0600
file	ssh-client-alive-interval	/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf	root	root	515b3b8caa2649b199b24b3958d7bee9610b96fdcd68d84984ee2721bf4c1b83
mode	ssh-client-alive-interval	/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf	0600
file	ssh-max-sessions	/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf	root	root	a7b8d9328a8d615c2bf484d1f45663e5c800b3bc0c0f06839fb16eb40a4429fa
mode	ssh-max-sessions	/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf	0600
file	ssh-x11-localhost	/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf	root	root	64fec3c6aacfabf5694e4149c821a0a25c1694289f8c93525482a0f0a3edc1c0
mode	ssh-x11-localhost	/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf	0600
mode	ssh-config-perms	/etc/ssh/sshd_config	0600
file	ssh-dropin-perms	/etc/ssh/sshd_config.d/11-seawall-range-perms.conf	root	root	6c6569f662c1ab50beea0f5d36a89c8b510f8641bc65b7a6363d3d03b6b7b901
mode	ssh-dropin-perms	/etc/ssh/sshd_config.d/11-seawall-range-perms.conf	0600
file	ssh-host-private-keys	/etc/ssh/ssh_host_seawall_range_key	root	root	15ba3290e5008d53f8ed4eee774abb6c72ffdce26f102fb571941fb094defc1d
mode	ssh-host-private-keys	/etc/ssh/ssh_host_seawall_range_key	0600
mode	ssh-host-public-keys	/etc/ssh/ssh_host_ed25519_key.pub	0644
file	ssh-client-ciphers-fips	/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf	root	root	6b37616dd8e71af7a5e18cd4ffad0f48587d42eb97709ed705c0eb84ad6685f0
mode	ssh-client-ciphers-fips	/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf	0644
file	ssh-client-macs-fips	/etc/ssh/ssh_config.d/10-seawall-range-macs.conf	root	root	b0bca1b1815cfe5c240cdf9e91cc226eea9001f39d3e74999e572eb61e901201
mode	ssh-client-macs-fips	/etc/ssh/ssh_config.d/10-seawall-range-macs.conf	0644
file	pam-pwquality-minlen	/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf	root	root	2cc56c13d5af1e0cdd63abae69bae8342f28393031d78cca984b4ec22fd8b831
mode	pam-pwquality-minlen	/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf	0644
file	pam-pwquality-classes	/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf	root	root	6420f04891bcd6535807903ffb097f4e8b19082be5058cbaf7286b72483bf8ea
mode	pam-pwquality-classes	/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf	0644
file	pam-pwquality-dictcheck	/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf	root	root	fe4603d7777ff5b4969f3abfe99b932950ef267449dd5fe7236e8c25048df993
mode	pam-pwquality-dictcheck	/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf	0644
file	pam-pwquality-difok	/etc/security/pwquality.conf.d/11-seawall-range-difok.conf	root	root	37d943b727a7aaef77ac74dd29176a3e8a40bd0c131d584c10970560bfaae3a1
mode	pam-pwquality-difok	/etc/security/pwquality.conf.d/11-seawall-range-difok.conf	0644
file	pam-pwquality-enforcing	/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf	root	root	4df73cf905f0545791727021292ba75ad01147e7152b59477833d6e5d6e0b6eb
mode	pam-pwquality-enforcing	/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf	0644
file	pam-pwquality-maxrepeat	/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf	root	root	76f410a18a0c1d32f3227ee42780f82d18066dd5af4b64c3728c7dd743593878
mode	pam-pwquality-maxrepeat	/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf	0644
file	pam-pwquality-maxsequence	/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf	root	root	a30a5f9fb28a67111fdda268c680f5916717e635251e0a72ac03ae98794e1eac
mode	pam-pwquality-maxsequence	/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf	0644
file	pam-pwquality-root	/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf	root	root	db10950300c9f78c042a18aa7998af0cc48145f24b9cdb84f270d03da4ac15e0
mode	pam-pwquality-root	/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf	0644
file	pam-lastlog	/etc/pam.d/common-session	root	root	e5e44d68b02a4dcd31e6e54fa57db746f2e63c0577abc5882e9e8e4341c09049
mode	pam-lastlog	/etc/pam.d/common-session	0644
file	pam-faildelay	/etc/pam.d/login	root	root	28eb8796d0425b5451da898b123ee178aa6bfa51dda3fc55dd74c40ab80123a4
mode	pam-faildelay	/etc/pam.d/login	0644
file	pam-faillock-unlock-time	/etc/security/faillock.conf	root	root	bcd00b314f1ee1a95a0c6c3618d25bebee496f7222dcd642e01912bef544c0b4
mode	pam-faillock-unlock-time	/etc/security/faillock.conf	0644
file	pam-nullok-off	/etc/pam.d/common-auth	root	root	969f1ebb4302ca161369ce58a1cb61adb745c477c231bce8d87390ad0e51403f
mode	pam-nullok-off	/etc/pam.d/common-auth	0644
file	pam-unix-strong-hash	/etc/pam.d/common-password	root	root	da2a183dfac4f63f14ab5db2199934f1db5110bc4b8c39a996b04d47dbdc2984
mode	pam-unix-strong-hash	/etc/pam.d/common-password	0644
file	firewall-default-drop	/etc/seawall-target/nftables/seawall-default.nft	root	root	552f012e765acd6cf94698cf417f99da52249c7f55503e43567d0d75cdb9a9f6
mode	firewall-default-drop	/etc/seawall-target/nftables/seawall-default.nft	0644
file	firewall-default-drop	/etc/systemd/system/seawall-range-firewall.service	root	root	2a7713c61eca521ef6adcca7f05041db444b66f516a31e2a34846ce93a5aac55
mode	firewall-default-drop	/etc/systemd/system/seawall-range-firewall.service	0644
unit	firewall-default-drop	seawall-range-firewall.service	enabled
file	boot-coredump-storage-off	/etc/systemd/coredump.conf.d/zz-seawall-range.conf	root	root	6868e6143a5f267d1917b20f970db2219d8be52ede292e97a0e8410da0061a7f
mode	boot-coredump-storage-off	/etc/systemd/coredump.conf.d/zz-seawall-range.conf	0644
file	boot-apparmor-enforce	/etc/systemd/system/seawall-range-apparmor.service	root	root	f117d9d1c4a2c6acfaf69553650489a269cbaf34ce6ba4e9b947dea854db3875
mode	boot-apparmor-enforce	/etc/systemd/system/seawall-range-apparmor.service	0644
unit	boot-apparmor-enforce	seawall-range-apparmor.service	enabled
unit	service-ctrl-alt-del-off	ctrl-alt-del.target	masked
file	logging-remote-host	/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf	root	root	97bdadb2971320b67f6c7aeac6505a77f54f39a6b9e4d5a92258c78431c9a11a
mode	logging-remote-host	/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf	0644
unit	logging-logrotate-present	logrotate.timer	enabled
file	time-servers-set	/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf	root	root	9ff9c8625624414ab115e7941ec80298a6bc1e9fa0a73f0ff4ca79febc77dc8f
mode	time-servers-set	/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf	0644
file	audit-rules-access	/etc/audit/rules.d/zz-seawall-range.rules	root	root	49d53ec2700dcc1b1283ed5ccfec912f0ea42dd08da79ae95133d36c97dc9fe3
mode	audit-rules-access	/etc/audit/rules.d/zz-seawall-range.rules	0640
file	audit-space-left-action	/etc/audit/auditd.conf	root	root	abdceca95bca0ec0493236ed1a89429b7b09d5edb2909897fd00b804d0826a7e
mode	audit-space-left-action	/etc/audit/auditd.conf	0640
mode	audit-conf-perms	/etc/audit	0750
mode	audit-conf-perms	/etc/audit/rules.d	0750
file	audit-aide-scheduled	/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf	root	root	456a8cebb7ca00049498786bb94db7b111b6c65879e56f2a4ddb5211ee397c28
mode	audit-aide-scheduled	/etc/systemd/system/dailyaidecheck.timer.d/zz-seawall-range.conf	0644
unit	audit-aide-scheduled	dailyaidecheck.timer	enabled
file	audit-aide-scheduled	/var/lib/aide/aide.db	root	root	11bf8240479b29674000303266d9a651f6bfc0a9b9be02fce5ff1d6b01d636c9
mode	audit-aide-scheduled	/var/lib/aide/aide.db	0600
file	audit-aide-audit-tools	/etc/aide/aide.conf.d/90_seawall_range	root	root	f7f109bd0bfe41c2dbf172e562042c32d28b719a43b4d1b5d04540446c04314f
mode	audit-aide-audit-tools	/etc/aide/aide.conf.d/90_seawall_range	0644
file	at-allow-exists	/etc/at.allow	root	daemon	53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a
mode	at-allow-exists	/etc/at.allow	0640
file	at-files-perms	/etc/at.deny	root	daemon	4161b287516ae47148f01146b29d942dd4f24bc97c6c54f393a3be7b528a78de
mode	at-files-perms	/etc/at.deny	0640
file	cron-allow-perms	/etc/cron.allow	root	root	53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a
mode	cron-allow-perms	/etc/cron.allow	0640
mode	cron-d-perms	/etc/cron.d	0700
mode	cron-daily-perms	/etc/cron.daily	0700
mode	cron-weekly-perms	/etc/cron.weekly	0700
line	accounts-inactive	/etc/default/useradd	INACTIVE=45
line	accounts-pass-max-days	/etc/login.defs	PASS_MAX_DAYS 365
line	accounts-pass-min-days	/etc/login.defs	PASS_MIN_DAYS 1
line	accounts-pass-warn-age	/etc/login.defs	PASS_WARN_AGE 7
line	accounts-root-umask	/root/.bashrc	umask 027
file	accounts-shell-timeout	/etc/profile.d/seawall-range-tmout.sh	root	root	98c6040c973bc7b5fb8930524c860ee4f2dc3a8ed86930a3b8deeb4e0cbc6ea9
mode	accounts-shell-timeout	/etc/profile.d/seawall-range-tmout.sh	0644
line	accounts-umask-login-defs	/etc/login.defs	UMASK 027
field	su-restricted	/etc/group	sugroup	1	sugroup
line	su-restricted	/etc/pam.d/su	auth required pam_wheel.so use_uid group=sugroup
file	sudo-logfile	/etc/sudoers.d/10-seawall-range-logfile	root	root	b8d10f1b96ec731074cfe10d72cab656a599f4a59b35e156de8034336e788353
mode	sudo-logfile	/etc/sudoers.d/10-seawall-range-logfile	0440
file	sysctl-ipv4-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf	root	root	6d522a1a1d6bcfe68b1435bfb839f4e072d9af14a1f38ae02ed6400233d71d69
mode	sysctl-ipv4-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf	0644
sysctl	sysctl-ipv4-forwarding-off	net.ipv4.ip_forward	0
file	sysctl-ipv6-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf	root	root	5383573ce48baa91dbc100af57dddb7e780a035148e0a59562947c7244f5d5c2
mode	sysctl-ipv6-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf	0644
sysctl	sysctl-ipv6-forwarding-off	net.ipv6.conf.all.forwarding	0
file	sysctl-tcp-syncookies	/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf	root	root	16a8920b42663e2629fc339fe6798d596ba44fee1311eb49e1221cc895638f74
mode	sysctl-tcp-syncookies	/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf	0644
sysctl	sysctl-tcp-syncookies	net.ipv4.tcp_syncookies	1
file	sysctl-aslr-full	/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf	root	root	047c30b9ac5c5528d8dc99984defac12d7303646c6372a472513852406afb4e4
mode	sysctl-aslr-full	/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf	0644
sysctl	sysctl-aslr-full	kernel.randomize_va_space	2
file	sysctl-bpf-jit-harden	/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf	root	root	6d84a7bd7bf24b3dea6037960b16e63bc70cd934f67af75b7c370b390c1f813b
mode	sysctl-bpf-jit-harden	/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf	0644
sysctl	sysctl-bpf-jit-harden	net.core.bpf_jit_harden	2
file	sysctl-dmesg-restrict	/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf	root	root	6cdf895f5d6966ccbc6554b0b8e37cd51bb49ed7e4d3649eae8e844ec71e510d
mode	sysctl-dmesg-restrict	/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf	0644
sysctl	sysctl-dmesg-restrict	kernel.dmesg_restrict	1
file	sysctl-kexec-off	/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf	root	root	705ef3c227b8b77eb06d90dc7f598b6892b751e489c13b195faef3849dacc896
mode	sysctl-kexec-off	/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf	0644
sysctl	sysctl-kexec-off	kernel.kexec_load_disabled	1
file	sysctl-kptr-restrict	/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf	root	root	cb1d242c3178a0d6968751776cd101b70ced2878b1eaac8a457f79a2dc2f6bb8
mode	sysctl-kptr-restrict	/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf	0644
sysctl	sysctl-kptr-restrict	kernel.kptr_restrict	1
file	sysctl-protected-fifos	/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf	root	root	d9243f52596aed8bd8c8567d3608232368519994b93a9d67bd0820ffb4a0b48b
mode	sysctl-protected-fifos	/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf	0644
sysctl	sysctl-protected-fifos	fs.protected_fifos	1
file	sysctl-protected-hardlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf	root	root	7c358ac91672325b9541a4a237e6912b0b8fb67cc027b70b946f295bb070f4fb
mode	sysctl-protected-hardlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf	0644
sysctl	sysctl-protected-hardlinks	fs.protected_hardlinks	1
file	sysctl-protected-regular	/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf	root	root	fa288694d49f9680499cf88e08030fde8d2afaa02bd0ab203d34ce87f65c4787
mode	sysctl-protected-regular	/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf	0644
sysctl	sysctl-protected-regular	fs.protected_regular	2
file	sysctl-protected-symlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf	root	root	b7cbfec9c246a1836da4a76bdca7121ee441169006a6b0a85e145e9b26b0d138
mode	sysctl-protected-symlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf	0644
sysctl	sysctl-protected-symlinks	fs.protected_symlinks	1
file	sysctl-ptrace-scope	/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf	root	root	4e09c874aeede91f704c6c32072de5c79133a05f35d93096642d3641909c1118
mode	sysctl-ptrace-scope	/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf	0644
sysctl	sysctl-ptrace-scope	kernel.yama.ptrace_scope	1
file	sysctl-suid-dumpable-off	/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf	root	root	4ec58270552220b39b48606d4445c1ecb2f1ba40350ef5253e11acb85a3f73fb
mode	sysctl-suid-dumpable-off	/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf	0644
sysctl	sysctl-suid-dumpable-off	fs.suid_dumpable	0
file	sysctl-unprivileged-bpf-off	/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf	root	root	7cd75e8fd3a1d4929adcaf9d7d483cbebbf5aa484cbdbbbd3cb0fad69e5e52cd
mode	sysctl-unprivileged-bpf-off	/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf	0644
sysctl	sysctl-unprivileged-bpf-off	kernel.unprivileged_bpf_disabled	2
file	sysctl-ipv4-all-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf	root	root	bd1d255a54ed33644de4c9d85ec1de67028105381302a3919f2a2b5d73be72ea
mode	sysctl-ipv4-all-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf	0644
sysctl	sysctl-ipv4-all-log-martians	net.ipv4.conf.all.log_martians	1
file	sysctl-ipv4-default-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf	root	root	2721d7d610564dca6097d6c79d446a0b0926a24f5b0896a3aff52356a56a27d3
mode	sysctl-ipv4-default-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf	0644
sysctl	sysctl-ipv4-default-log-martians	net.ipv4.conf.default.log_martians	1
file	sysctl-icmp-bogus-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf	root	root	bef96fbfffbd41cc31a7fb116f697aedada3ef3c48edc68f5d4ac61e32130be2
mode	sysctl-icmp-bogus-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf	0644
sysctl	sysctl-icmp-bogus-ignored	net.ipv4.icmp_ignore_bogus_error_responses	1
file	sysctl-icmp-broadcasts-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf	root	root	0166303e5da9447b527ce34f966b46f246f323937ed543cbac5f0821531ed92d
mode	sysctl-icmp-broadcasts-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf	0644
sysctl	sysctl-icmp-broadcasts-ignored	net.ipv4.icmp_echo_ignore_broadcasts	1
file	sysctl-ipv4-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf	root	root	4a9f49add67f8425007cc1e72a07a5cfbd0d44d8a8b1dba25e490be606f7487d
mode	sysctl-ipv4-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf	0644
sysctl	sysctl-ipv4-all-accept-redirects-off	net.ipv4.conf.all.accept_redirects	0
file	sysctl-ipv4-all-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf	root	root	5a901936ab74aa5f147baa681bb15e5c181c07f3a125a37aa965b9d0084cf019
mode	sysctl-ipv4-all-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf	0644
sysctl	sysctl-ipv4-all-rp-filter	net.ipv4.conf.all.rp_filter	1
file	sysctl-ipv4-all-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf	root	root	dd463b0ba98b0a243534e70059c7ffbd449317448b10745b890cb6716b5ff2c7
mode	sysctl-ipv4-all-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf	0644
sysctl	sysctl-ipv4-all-secure-redirects-off	net.ipv4.conf.all.secure_redirects	0
file	sysctl-ipv4-all-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf	root	root	264ec94b1f35460beeef364aa1694dc5ab795ed7771e3de27d3fefda4eb0b736
mode	sysctl-ipv4-all-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf	0644
sysctl	sysctl-ipv4-all-send-redirects-off	net.ipv4.conf.all.send_redirects	0
file	sysctl-ipv4-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf	root	root	0e21a86f635fbba0de63eebb0707cce0ab7d79d70a7797789d897b6b4cc3a28a
mode	sysctl-ipv4-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf	0644
sysctl	sysctl-ipv4-all-source-route-off	net.ipv4.conf.all.accept_source_route	0
file	sysctl-ipv4-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf	root	root	c15a2c13f0cd06478ebd44157861996475a035c95686d80639412aad23392fa2
mode	sysctl-ipv4-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf	0644
sysctl	sysctl-ipv4-default-accept-redirects-off	net.ipv4.conf.default.accept_redirects	0
file	sysctl-ipv4-default-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf	root	root	5b410c73976d8acf0526686acfd2def4c4bab40810170ba37cd060264a8e08e5
mode	sysctl-ipv4-default-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf	0644
sysctl	sysctl-ipv4-default-rp-filter	net.ipv4.conf.default.rp_filter	1
file	sysctl-ipv4-default-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf	root	root	d320a64a14c8f15a1be17ef531f035e833ec069279173b480666271a62ec6e1b
mode	sysctl-ipv4-default-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf	0644
sysctl	sysctl-ipv4-default-secure-redirects-off	net.ipv4.conf.default.secure_redirects	0
file	sysctl-ipv4-default-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf	root	root	ff3249136095e7285ecd6fb40dd55bdecf7d1c9b96fa694d155f5070f29a6356
mode	sysctl-ipv4-default-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf	0644
sysctl	sysctl-ipv4-default-send-redirects-off	net.ipv4.conf.default.send_redirects	0
file	sysctl-ipv4-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf	root	root	7fc732c5950a471fda13d036fc08a1c3a0f1adff70d0bef8d6fdce0c63882406
mode	sysctl-ipv4-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf	0644
sysctl	sysctl-ipv4-default-source-route-off	net.ipv4.conf.default.accept_source_route	0
file	sysctl-ipv6-all-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf	root	root	ed50da64472b34860425aa3429ce3bc467c57cc6ab92fabaf229dd2cd035b5d5
mode	sysctl-ipv6-all-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf	0644
sysctl	sysctl-ipv6-all-accept-ra-off	net.ipv6.conf.all.accept_ra	0
file	sysctl-ipv6-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf	root	root	e0d0f21fee8ef14f792150b9cce6de6f2d19a6e502bb7353c93a619ef8c26972
mode	sysctl-ipv6-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf	0644
sysctl	sysctl-ipv6-all-accept-redirects-off	net.ipv6.conf.all.accept_redirects	0
file	sysctl-ipv6-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf	root	root	350c15c73df43daf394c25f86b73883dd3751a6c426752476d7e25943074fce4
mode	sysctl-ipv6-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf	0644
sysctl	sysctl-ipv6-all-source-route-off	net.ipv6.conf.all.accept_source_route	0
file	sysctl-ipv6-default-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf	root	root	7522cd0c73bf5835c41cb641da41d4aba19f3d9abae629e9c7a705f3f88e3ec5
mode	sysctl-ipv6-default-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf	0644
sysctl	sysctl-ipv6-default-accept-ra-off	net.ipv6.conf.default.accept_ra	0
file	sysctl-ipv6-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf	root	root	65edfcafbda2a704a16320b35c8eef7df871e6ab318bb69fde53025a1108cca4
mode	sysctl-ipv6-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf	0644
sysctl	sysctl-ipv6-default-accept-redirects-off	net.ipv6.conf.default.accept_redirects	0
file	sysctl-ipv6-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf	root	root	98716befd3780f400bd9bddf92c05f60aec2dbfbba0af2edd6b6b15ed05f1f6b
mode	sysctl-ipv6-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf	0644
sysctl	sysctl-ipv6-default-source-route-off	net.ipv6.conf.default.accept_source_route	0
file	sysctl-sysrq-off	/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf	root	root	15855ecef0482ed5b225748884b8c8eb5b541996c90f416eeebad7cefea63c3b
mode	sysctl-sysrq-off	/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf	0644
sysctl	sysctl-sysrq-off	kernel.sysrq	176
file	kmod-bluetooth-off	/etc/modprobe.d/zz-seawall-range-bluetooth.conf	root	root	15f9842300a49f4863f38514a98087763256bf14dba4ce9c7c8068ba5faef52d
mode	kmod-bluetooth-off	/etc/modprobe.d/zz-seawall-range-bluetooth.conf	0644
file	kmod-dccp-off	/etc/modprobe.d/zz-seawall-range-dccp.conf	root	root	593a6c4ddeaa727102a7b9b3c4190b00ec2f73ff0d3cc4fd055df36e4afc3d2a
mode	kmod-dccp-off	/etc/modprobe.d/zz-seawall-range-dccp.conf	0644
file	kmod-rds-off	/etc/modprobe.d/zz-seawall-range-rds.conf	root	root	972b3d873e6e5493a05a2237191c63ff47d11ef23683b563e9979a791fb8be2b
mode	kmod-rds-off	/etc/modprobe.d/zz-seawall-range-rds.conf	0644
file	kmod-sctp-off	/etc/modprobe.d/zz-seawall-range-sctp.conf	root	root	f47dd3c4aacf3baeeebd75cf20c450104675e2b46f91fd898c16e018453b868d
mode	kmod-sctp-off	/etc/modprobe.d/zz-seawall-range-sctp.conf	0644
file	kmod-tipc-off	/etc/modprobe.d/zz-seawall-range-tipc.conf	root	root	c5fdd731397c1f999c180afd769cefdcf03327de2c56ba5ab928359f27ee9c27
mode	kmod-tipc-off	/etc/modprobe.d/zz-seawall-range-tipc.conf	0644
file	kmod-firewire-core-off	/etc/modprobe.d/zz-seawall-range-firewire-core.conf	root	root	ba359d42ba0e11afa5a6d39258c5d410f789e61f419e96a7135481173729e4b2
mode	kmod-firewire-core-off	/etc/modprobe.d/zz-seawall-range-firewire-core.conf	0644
file	kmod-usb-storage-off	/etc/modprobe.d/zz-seawall-range-usb-storage.conf	root	root	84319bf9f63f39c4519e2eb40e081f4b548262dd3593efa9e4102ecab52baa5b
mode	kmod-usb-storage-off	/etc/modprobe.d/zz-seawall-range-usb-storage.conf	0644
file	kmod-cramfs-off	/etc/modprobe.d/zz-seawall-range-cramfs.conf	root	root	6f0453eba90b7fc0883d94a45a5dc51b827a6d7272ac15b81f52c9119d653171
mode	kmod-cramfs-off	/etc/modprobe.d/zz-seawall-range-cramfs.conf	0644
file	kmod-freevxfs-off	/etc/modprobe.d/zz-seawall-range-freevxfs.conf	root	root	24c8244281c7eb70d4ed6d4073bf9dd1fa6783695fd65eeedf3bc7844982b5e9
mode	kmod-freevxfs-off	/etc/modprobe.d/zz-seawall-range-freevxfs.conf	0644
file	kmod-hfs-off	/etc/modprobe.d/zz-seawall-range-hfs.conf	root	root	d44daa8c2c8af2a83318085ef34c7a79ef3d170f4b984c2a6dab62ba71edc033
mode	kmod-hfs-off	/etc/modprobe.d/zz-seawall-range-hfs.conf	0644
file	kmod-hfsplus-off	/etc/modprobe.d/zz-seawall-range-hfsplus.conf	root	root	f27d823786e61ee9ab65de3cb58a5eb6d4c084f2805ca21f38f58722d86c0c6e
mode	kmod-hfsplus-off	/etc/modprobe.d/zz-seawall-range-hfsplus.conf	0644
file	kmod-jffs2-off	/etc/modprobe.d/zz-seawall-range-jffs2.conf	root	root	a8e56f17502532469328de58538e64ea8e10fd622d8cc12423f786e0d9e02663
mode	kmod-jffs2-off	/etc/modprobe.d/zz-seawall-range-jffs2.conf	0644
file	kmod-overlay-off	/etc/modprobe.d/zz-seawall-range-overlay.conf	root	root	7f958bf00b15bbdd78a5b5485e4913e8f57ff17e05429d170ea61069fc588872
mode	kmod-overlay-off	/etc/modprobe.d/zz-seawall-range-overlay.conf	0644
file	kmod-squashfs-off	/etc/modprobe.d/zz-seawall-range-squashfs.conf	root	root	45211c444dda72b5a06e741bb84900312d0dc163fa924bb6112442159d0eee35
mode	kmod-squashfs-off	/etc/modprobe.d/zz-seawall-range-squashfs.conf	0644
file	kmod-udf-off	/etc/modprobe.d/zz-seawall-range-udf.conf	root	root	8c969ca581990210648542cd602e0294a377506eabe69a25e1fc5c1bf1a181bb
mode	kmod-udf-off	/etc/modprobe.d/zz-seawall-range-udf.conf	0644
file	boot-auto-security-updates	/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf	root	root	cdbb23b058d1840774bf59db79996eb72c18da3e12235eed643b902a62a8d10b
mode	boot-auto-security-updates	/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf	0644
line	boot-grub-password	/boot/grub/grub.cfg	if [ "x" = "y" ]; then	set superusers="seawall-range"	password_pbkdf2 seawall-range grub.pbkdf2.sha512.10000.seawall-fixture-secret	fi
file	boot-core-dumps-limited	/etc/security/limits.d/zz-seawall-range-core.conf	root	root	8643c993948f4797309ea9631d8b5bfe0e79170b859510b339bc7ccd12a1b03a
mode	boot-core-dumps-limited	/etc/security/limits.d/zz-seawall-range-core.conf	0644
mode	boot-grub-cfg-perms	/boot/grub/grub.cfg	0600
file	boot-apt-remove-unused	/etc/apt/apt.conf.d/zz-seawall-range-unused.conf	root	root	36a8a788d26fb37c4c81323b7522d594c5be08398d611c35805b3ef735080859
mode	boot-apt-remove-unused	/etc/apt/apt.conf.d/zz-seawall-range-unused.conf	0644
file	boot-banner-issue	/etc/issue	root	root	59fd9967b948aa7734e45f262608f4577b740642a60df94817c869c10c9367e1
mode	boot-banner-issue	/etc/issue	0644
file	boot-banner-issue-net	/etc/issue.net	root	root	59fd9967b948aa7734e45f262608f4577b740642a60df94817c869c10c9367e1
mode	boot-banner-issue-net	/etc/issue.net	0644
file	boot-banner-motd	/etc/motd	root	root	59fd9967b948aa7734e45f262608f4577b740642a60df94817c869c10c9367e1
mode	boot-banner-motd	/etc/motd	0644
file	boot-max-logins	/etc/security/limits.d/zz-seawall-range-maxlogins.conf	root	root	9eb0f496dc500017d45effade48923c988e31cf2d33867c74fea8105821a79ed
mode	boot-max-logins	/etc/security/limits.d/zz-seawall-range-maxlogins.conf	0644
PLANTS
must_no_failed_unit 'auditd' 'chrony' 'dailyaidecheck' 'logrotate' 'seawall-range-apparmor' 'seawall-range-firewall' 'ssh' 'systemd-remount-fs' 'systemd-timesyncd'
must_end
