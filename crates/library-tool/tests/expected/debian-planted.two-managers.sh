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

# mount-dev-shm-noexec
systemctl daemon-reload
systemctl try-reload-or-restart -- 'systemd-remount-fs.service'

# ssh-password-login
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/10-seawall-range.conf'
printf '%s' 'PasswordAuthentication yes
' >'/etc/ssh/sshd_config.d/10-seawall-range.conf'

# ssh-access-limited
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'
printf '%s' '# Seawall range: no list of users or groups.
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf'

# ssh-ciphers-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers +aes256-cbc
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'

# ssh-ciphers-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'
printf '%s' 'Ciphers +aes256-cbc
' >'/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf'

# ssh-empty-passwords-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'
printf '%s' 'PermitEmptyPasswords yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf'

# ssh-gssapi-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'
printf '%s' 'GSSAPIAuthentication yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf'

# ssh-hostbased-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'
printf '%s' 'HostbasedAuthentication yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf'

# ssh-ignore-rhosts
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'
printf '%s' 'IgnoreRhosts no
' >'/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf'

# ssh-kex-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms +diffie-hellman-group14-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'

# ssh-kex-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'
printf '%s' 'KexAlgorithms +diffie-hellman-group14-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf'

# ssh-login-grace-time
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'
printf '%s' 'LoginGraceTime 120
' >'/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf'

# ssh-macs-fips
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs +hmac-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'

# ssh-macs-no-weak
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'
printf '%s' 'MACs +hmac-sha1
' >'/etc/ssh/sshd_config.d/11-seawall-range-macs.conf'

# ssh-match-overrides
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-match.conf'
printf '%s' 'Match User nobody
  PermitRootLogin yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-match.conf'

# ssh-max-auth-tries
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'
printf '%s' 'MaxAuthTries 10
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf'

# ssh-max-startups
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'
printf '%s' 'MaxStartups 10:30:100
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf'

# ssh-root-login-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'
printf '%s' 'PermitRootLogin yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf'

# ssh-tcp-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'
printf '%s' 'AllowTcpForwarding yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf'

# ssh-use-pam
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'
printf '%s' 'UsePAM no
' >'/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf'

# ssh-x11-forwarding-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'
printf '%s' 'X11Forwarding yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf'

# ssh-user-environment-off
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'
printf '%s' 'PermitUserEnvironment yes
' >'/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf'

# ssh-log-level
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'
printf '%s' 'LogLevel QUIET
' >'/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf'

# ssh-banner
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'
printf '%s' 'Banner none
' >'/etc/ssh/sshd_config.d/11-seawall-range-banner.conf'

# ssh-client-alive-count
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'
printf '%s' 'ClientAliveCountMax 3
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf'

# ssh-client-alive-interval
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'
printf '%s' 'ClientAliveInterval 0
' >'/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf'

# ssh-max-sessions
mkdir -p '/etc/ssh/sshd_config.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'
printf '%s' 'MaxSessions 20
' >'/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf'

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

# The packages of the plants, after the files that they read at their first start.
mkdir -p '/etc/dnsmasq.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/dnsmasq.d/seawall-range.conf'
printf '%s' 'port=0
' >'/etc/dnsmasq.d/seawall-range.conf'
mkdir -p '/etc/squid/conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/squid/conf.d/seawall-range.conf'
printf '%s' 'shutdown_lifetime 1 seconds
' >'/etc/squid/conf.d/seawall-range.conf'
mkdir -p '/etc/lightdm/lightdm.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/lightdm/lightdm.conf.d/90-seawall-range.conf'
printf '%s' '[LightDM]
start-default-seat=false
' >'/etc/lightdm/lightdm.conf.d/90-seawall-range.conf'
rm -f -- '/etc/audit/rules.d/zz-seawall-range.rules'
step plant-install
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'libde265-0=1.0.15-1+deb13u2' 'libpam-pwquality=1.4.5-5' 'systemd-coredump=257.13-1~deb13u1' 'ftp=20230507-2' 'nis=4.5' 'telnet=0.17+2.6-3+deb13u3' 'avahi-daemon=0.8-16' 'bluez=5.82-1.1' 'cups-daemon=2.4.10-3+deb13u2' 'kea-dhcp4-server=2.6.3-1+deb13u1' 'bind9=1:9.20.30-1~deb13u1' 'dnsmasq=2.91-1+deb13u2' 'vsftpd=3.0.5-0.2' 'inetutils-inetd=2:2.6-3+deb13u3' 'slapd=2.6.10+dfsg-1' 'dovecot-imapd=1:2.4.1+dfsg1-6+deb13u7' 'postfix=3.10.13-0+deb13u1' 'nfs-kernel-server=1:2.8.3-1' 'rpcbind=1.2.7-1' 'rsync=3.5.0+ds1-0+deb13u2' 'samba=2:4.22.11+dfsg-0+deb13u2' 'snmpd=5.9.4+dfsg-2+deb13u1' 'tftpd-hpa=5.2+20240610-3' 'squid=6.13-2+deb13u4' 'nginx=1.26.3-3+deb13u12' 'lightdm=1.32.0-6+deb13u1' 'ldap-utils=2.6.10+dfsg-1' 'talk=0.17-19' 'kdump-tools=1:1.10.7' 'rsyslog=8.2504.0-1+deb13u2' 'logrotate=3.22.0-1' 'auditd=1:4.0.2-2+deb13u1' 'aide=0.19.1-2+deb13u6' 'aide-common=0.19.1-2+deb13u6' 'cron=3.0pl1-197' 'at=3.2.5-2.2' 'ufw=0.36.2-9'
apt-mark hold 'libde265-0' 'libpam-pwquality' 'systemd-coredump' 'ftp' 'nis' 'telnet' 'avahi-daemon' 'bluez' 'cups-daemon' 'kea-dhcp4-server' 'bind9' 'dnsmasq' 'vsftpd' 'inetutils-inetd' 'slapd' 'dovecot-imapd' 'postfix' 'nfs-kernel-server' 'rpcbind' 'rsync' 'samba' 'snmpd' 'tftpd-hpa' 'squid' 'nginx' 'lightdm' 'ldap-utils' 'talk' 'kdump-tools' 'rsyslog' 'logrotate' 'auditd' 'aide' 'aide-common' 'cron' 'at' 'ufw'
read_packages
must_package 'package-below-fixed' 'libde265-0=1.0.15-1+deb13u2' 'hold ok installed'
must_package 'pam-pwquality-minlen' 'libpam-pwquality=1.4.5-5' 'hold ok installed'
must_package 'boot-coredump-storage-off' 'systemd-coredump=257.13-1~deb13u1' 'hold ok installed'
must_package 'package-ftp-client-absent' 'ftp=20230507-2' 'hold ok installed'
must_package 'package-nis-client-absent' 'nis=4.5' 'hold ok installed'
must_package 'package-telnet-client-absent' 'telnet=0.17+2.6-3+deb13u3' 'hold ok installed'
must_package 'service-avahi-off' 'avahi-daemon=0.8-16' 'hold ok installed'
must_package 'service-bluetooth-off' 'bluez=5.82-1.1' 'hold ok installed'
must_package 'service-cups-off' 'cups-daemon=2.4.10-3+deb13u2' 'hold ok installed'
must_package 'service-dhcp-server-off' 'kea-dhcp4-server=2.6.3-1+deb13u1' 'hold ok installed'
must_package 'service-dns-server-off' 'bind9=1:9.20.30-1~deb13u1' 'hold ok installed'
must_package 'service-dnsmasq-off' 'dnsmasq=2.91-1+deb13u2' 'hold ok installed'
must_package 'service-ftp-server-off' 'vsftpd=3.0.5-0.2' 'hold ok installed'
must_package 'service-inetd-off' 'inetutils-inetd=2:2.6-3+deb13u3' 'hold ok installed'
must_package 'service-ldap-server-off' 'slapd=2.6.10+dfsg-1' 'hold ok installed'
must_package 'service-mail-imap-off' 'dovecot-imapd=1:2.4.1+dfsg1-6+deb13u7' 'hold ok installed'
must_package 'service-mta-local-only' 'postfix=3.10.13-0+deb13u1' 'hold ok installed'
must_package 'service-nfs-server-off' 'nfs-kernel-server=1:2.8.3-1' 'hold ok installed'
must_package 'service-rpcbind-off' 'rpcbind=1.2.7-1' 'hold ok installed'
must_package 'service-rsync-server-off' 'rsync=3.5.0+ds1-0+deb13u2' 'hold ok installed'
must_package 'service-samba-off' 'samba=2:4.22.11+dfsg-0+deb13u2' 'hold ok installed'
must_package 'service-snmp-off' 'snmpd=5.9.4+dfsg-2+deb13u1' 'hold ok installed'
must_package 'service-tftp-server-off' 'tftpd-hpa=5.2+20240610-3' 'hold ok installed'
must_package 'service-web-proxy-off' 'squid=6.13-2+deb13u4' 'hold ok installed'
must_package 'service-web-server-off' 'nginx=1.26.3-3+deb13u12' 'hold ok installed'
must_package 'service-x-display-manager-off' 'lightdm=1.32.0-6+deb13u1' 'hold ok installed'
must_package 'package-ldap-client-absent' 'ldap-utils=2.6.10+dfsg-1' 'hold ok installed'
must_package 'package-talk-absent' 'talk=0.17-19' 'hold ok installed'
must_package 'service-kdump-off' 'kdump-tools=1:1.10.7' 'hold ok installed'
must_package 'logging-rsyslog-active' 'rsyslog=8.2504.0-1+deb13u2' 'hold ok installed'
must_package 'logging-logrotate-present' 'logrotate=3.22.0-1' 'hold ok installed'
must_package 'audit-rules-immutable' 'auditd=1:4.0.2-2+deb13u1' 'hold ok installed'
must_package 'audit-aide-scheduled' 'aide=0.19.1-2+deb13u6' 'hold ok installed'
must_package 'audit-aide-scheduled' 'aide-common=0.19.1-2+deb13u6' 'hold ok installed'
must_package 'cron-active' 'cron=3.0pl1-197' 'hold ok installed'
must_package 'at-allow-exists' 'at=3.2.5-2.2' 'hold ok installed'
must_package 'firewall-one-manager' 'ufw=0.36.2-9' 'hold ok installed'
step plant-settings

# pam-pwquality-minlen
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

# service-nis-server-off
mkdir -p '/etc'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/defaultdomain'
printf '%s' 'seawall-range
' >'/etc/defaultdomain'
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'ypserv=4.2-2+b2'
apt-mark hold 'ypserv'
read_packages
must_package 'service-nis-server-off' 'ypserv=4.2-2+b2' 'hold ok installed'
systemctl daemon-reload
systemctl enable --now -- 'ypserv.service'

# service-rsync-server-off
systemctl enable --now -- 'rsync.service'

# service-telnet-server-off
DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install 'inetutils-telnetd=2:2.6-3+deb13u3'
apt-mark hold 'inetutils-telnetd'
read_packages
must_package 'service-telnet-server-off' 'inetutils-telnetd=2:2.6-3+deb13u3' 'hold ok installed'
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

# service-x-display-manager-off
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
read_packages
must_package 'service-autofs-off' 'autofs=5.1.9-1.2+b1' 'hold ok installed'

# service-ctrl-alt-del-off
systemctl daemon-reload
systemctl unmask -- 'ctrl-alt-del.target'

# logging-rsyslog-active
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
systemctl daemon-reload
systemctl disable --now -- 'logrotate.timer'

# time-daemon-active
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
systemctl daemon-reload
systemctl disable --now -- 'dailyaidecheck.timer'

# audit-aide-audit-tools
mkdir -p '/etc/aide/aide.conf.d'
install -o 'root' -g 'root' -m '0644' /dev/null '/etc/aide/aide.conf.d/90_seawall_range'
printf '%s' '# Seawall range: no line for the audit tools.
' >'/etc/aide/aide.conf.d/90_seawall_range'

# cron-active
systemctl daemon-reload
systemctl disable --now -- 'cron.service'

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

# Each plant took effect.
step plant-check
check_plants <<'PLANTS'
mount	mount-var-nosuid	/var	bind
mount	mount-var-log-noexec	/var/log	bind
mount	mount-var-log-audit-noexec	/var/log/audit	bind
mount	mount-var-tmp-noexec	/var/tmp	bind
mount	mount-home-nosuid	/home	bind
mount	mount-tmp-noexec	/tmp	bind
line	mount-dev-shm-nodev	/etc/fstab	tmpfs /dev/shm tmpfs defaults 0 0
file	ssh-password-login	/etc/ssh/sshd_config.d/10-seawall-range.conf	root	root	6bf43c7543d384fe7c3442bd97b1c91b9da62b51521184b6c1e421a7ef8bac1d
mode	ssh-password-login	/etc/ssh/sshd_config.d/10-seawall-range.conf	0644
file	ssh-access-limited	/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf	root	root	b0da508767a918f0ecef7fcc07210820ca30278c71de1aff90773cb074d37d68
mode	ssh-access-limited	/etc/ssh/sshd_config.d/11-seawall-range-allowgroups.conf	0644
file	ssh-ciphers-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf	root	root	14f7becb06d491c0b8236683f94f363f7b1fb73107e1cc9e6231d6548aa0d133
mode	ssh-ciphers-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-ciphers.conf	0644
file	ssh-empty-passwords-off	/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf	root	root	8b7206918c5d4367ed893ddeb14de19848a36116d2f52d7f9066f9be4a4dc3ba
mode	ssh-empty-passwords-off	/etc/ssh/sshd_config.d/11-seawall-range-permitemptypasswords.conf	0644
file	ssh-gssapi-off	/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf	root	root	50e81da6dd797b7581e6196e0fb21cf58bde6a3db762c39af64bc2fca1d49cfc
mode	ssh-gssapi-off	/etc/ssh/sshd_config.d/11-seawall-range-gssapiauthentication.conf	0644
file	ssh-hostbased-off	/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf	root	root	aa25b89422b46833cb8e01816b59eb0ea0f91e999c3b062d3cd6479fa34b2466
mode	ssh-hostbased-off	/etc/ssh/sshd_config.d/11-seawall-range-hostbasedauthentication.conf	0644
file	ssh-ignore-rhosts	/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf	root	root	5415a492572754771ae849ea0795e2a7ffca8e5f5ced23b2c2afccdc619ee82e
mode	ssh-ignore-rhosts	/etc/ssh/sshd_config.d/11-seawall-range-ignorerhosts.conf	0644
file	ssh-kex-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf	root	root	ce0f8f268804c1c41931a5b2c7b520c3922a8f67f4e8e359e40752c785d08ecf
mode	ssh-kex-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-kexalgorithms.conf	0644
file	ssh-login-grace-time	/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf	root	root	955a8b8ff732e43c498907fa88561d60e52c8f852aca68144e47c4b73555968d
mode	ssh-login-grace-time	/etc/ssh/sshd_config.d/11-seawall-range-logingracetime.conf	0644
file	ssh-macs-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-macs.conf	root	root	7142da53df39131a422513fd593642754eb72b680d67f50b350706a3c6e0c582
mode	ssh-macs-no-weak	/etc/ssh/sshd_config.d/11-seawall-range-macs.conf	0644
file	ssh-match-overrides	/etc/ssh/sshd_config.d/11-seawall-range-match.conf	root	root	3a83955f9f2c10877aa253012a6aa5975d501d1d49149127dfd73bf36b9f8490
mode	ssh-match-overrides	/etc/ssh/sshd_config.d/11-seawall-range-match.conf	0644
file	ssh-max-auth-tries	/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf	root	root	8f35dbbc0457f8c1a76d2ad3f737593fa4bd821b7daa7b2ac9a77639c714a351
mode	ssh-max-auth-tries	/etc/ssh/sshd_config.d/11-seawall-range-maxauthtries.conf	0644
file	ssh-max-startups	/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf	root	root	39e000993a9e4d846cc466da3c0e7d4a4f7507dc4defda72b750bac027cc0200
mode	ssh-max-startups	/etc/ssh/sshd_config.d/11-seawall-range-maxstartups.conf	0644
file	ssh-root-login-off	/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf	root	root	e7be8a5b180550215af6a66239c484957fea9f7f8102b15185b0361b53c30657
mode	ssh-root-login-off	/etc/ssh/sshd_config.d/11-seawall-range-permitrootlogin.conf	0644
file	ssh-tcp-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf	root	root	05b520f7b6f221149ba5666d358b3ba8c9f96784e1cec2de932086716d405e7a
mode	ssh-tcp-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-allowtcpforwarding.conf	0644
file	ssh-use-pam	/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf	root	root	30a75f5dc23194b00befaecbaf6510cd1e9d510068981973eb3fb3be0efc9e9f
mode	ssh-use-pam	/etc/ssh/sshd_config.d/11-seawall-range-usepam.conf	0644
file	ssh-x11-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf	root	root	26ef7f2f9340bb01c3f40a506f70d79a2f8dbd7f401fa8755288e55eda845303
mode	ssh-x11-forwarding-off	/etc/ssh/sshd_config.d/11-seawall-range-x11forwarding.conf	0644
file	ssh-user-environment-off	/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf	root	root	1a7b8b143f562ed151d39e6d6295c4999580dbd8427906f7f4989bc1fe0d7c66
mode	ssh-user-environment-off	/etc/ssh/sshd_config.d/11-seawall-range-permituserenvironment.conf	0644
file	ssh-log-level	/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf	root	root	4f84cbdfe78bc98123d88814b4aee87b2596120928f647339c52eb2a8987e82b
mode	ssh-log-level	/etc/ssh/sshd_config.d/11-seawall-range-loglevel.conf	0644
file	ssh-banner	/etc/ssh/sshd_config.d/11-seawall-range-banner.conf	root	root	ef110348d6ce83796bf30108dcc81ece5a8651a77862f100ac0810dedd43af44
mode	ssh-banner	/etc/ssh/sshd_config.d/11-seawall-range-banner.conf	0644
file	ssh-client-alive-count	/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf	root	root	353ad4ba4fe6a25faa25fa447e45b9516def0939b10e8794c9095d5e8221e750
mode	ssh-client-alive-count	/etc/ssh/sshd_config.d/11-seawall-range-clientalivecountmax.conf	0644
file	ssh-client-alive-interval	/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf	root	root	7cc7f480b83c9c633277dfeefca3eb4f250323830abb059c41e149da6de4d717
mode	ssh-client-alive-interval	/etc/ssh/sshd_config.d/11-seawall-range-clientaliveinterval.conf	0644
file	ssh-max-sessions	/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf	root	root	27772cfe7f5833abccaf027ef305e558798348ab2c772afe4f2a8d8b54ec27f1
mode	ssh-max-sessions	/etc/ssh/sshd_config.d/11-seawall-range-maxsessions.conf	0644
file	ssh-x11-localhost	/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf	root	root	95b570413d863cd1e1b940b4c14e752bdc906e64816f2ee80f356bfc1c263c5a
mode	ssh-x11-localhost	/etc/ssh/sshd_config.d/11-seawall-range-x11uselocalhost.conf	0644
mode	ssh-config-perms	/etc/ssh/sshd_config	0666
file	ssh-dropin-perms	/etc/ssh/sshd_config.d/11-seawall-range-perms.conf	root	root	e6a75813474932697fb0eaf16282a017e2c0eac2a3a7fcf70d78864980d2ebdc
mode	ssh-dropin-perms	/etc/ssh/sshd_config.d/11-seawall-range-perms.conf	0666
file	ssh-host-private-keys	/etc/ssh/ssh_host_seawall_range_key	root	root	15ba3290e5008d53f8ed4eee774abb6c72ffdce26f102fb571941fb094defc1d
mode	ssh-host-private-keys	/etc/ssh/ssh_host_seawall_range_key	0644
mode	ssh-host-public-keys	/etc/ssh/ssh_host_ed25519_key.pub	0666
file	ssh-client-ciphers-fips	/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf	root	root	4010e969aae787e6c302f1b7bdf763ca9cbbfdb3ca526e7a70cb86ee9e541ac6
mode	ssh-client-ciphers-fips	/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf	0644
file	ssh-client-macs-fips	/etc/ssh/ssh_config.d/10-seawall-range-macs.conf	root	root	b07dee646f41e6aa62b65ab44eab3e3717f64b1bf19d5b56d1478247b97c496d
mode	ssh-client-macs-fips	/etc/ssh/ssh_config.d/10-seawall-range-macs.conf	0644
field	default-account-unlocked	/etc/passwd	guest	1	guest
field	default-account-unlocked	/etc/shadow	guest	2	
file	management-port-public	/var/lib/seawall-range/www/index.html	root	root	026d11203399b7b06a0c355bb5346202a42b8fe083ec0f9b5c84cce5e68ea855
mode	management-port-public	/var/lib/seawall-range/www/index.html	0644
file	management-port-public	/etc/systemd/system/seawall-range-www.service	root	root	f928f34e46610a1e8f49ce5b4700924802a68e40c3651fb19809399b63e27059
mode	management-port-public	/etc/systemd/system/seawall-range-www.service	0644
unit	management-port-public	seawall-range-www.service	enabled
file	pam-pwquality-minlen	/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf	root	root	eff529d9b235720f1248b05af1e70c8ce8e7b34701c999b24a32dc37b68fb846
mode	pam-pwquality-minlen	/etc/security/pwquality.conf.d/11-seawall-range-minlen.conf	0644
file	pam-pwquality-classes	/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf	root	root	fc152730c76865a15637ffc0c208a4523c14f947d7df3166aa13397e850547d4
mode	pam-pwquality-classes	/etc/security/pwquality.conf.d/11-seawall-range-minclass.conf	0644
file	pam-pwquality-dictcheck	/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf	root	root	16024e8895388c87504028f0769a0269199591fa9a228747460db4081f15fc2e
mode	pam-pwquality-dictcheck	/etc/security/pwquality.conf.d/11-seawall-range-dictcheck.conf	0644
file	pam-pwquality-difok	/etc/security/pwquality.conf.d/11-seawall-range-difok.conf	root	root	3a3203d438c47b2668668b4196f259456edbd94b049aee6741fc6cfcb88ab55e
mode	pam-pwquality-difok	/etc/security/pwquality.conf.d/11-seawall-range-difok.conf	0644
file	pam-pwquality-enforcing	/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf	root	root	6000379f15249bfc4e963e5e616217f09f4ac9a3dd3d1480a0f9a541a8055004
mode	pam-pwquality-enforcing	/etc/security/pwquality.conf.d/11-seawall-range-enforcing.conf	0644
file	pam-pwquality-maxrepeat	/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf	root	root	bf6cbe7c9fe7512132d1c3f8fb405e5c76616f2b60cc447d0885e3eda4493e0b
mode	pam-pwquality-maxrepeat	/etc/security/pwquality.conf.d/11-seawall-range-maxrepeat.conf	0644
file	pam-pwquality-maxsequence	/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf	root	root	e742c303ff02c3178ca97ff1d4fc38e849ffdb86266776b770844f8455edcc1e
mode	pam-pwquality-maxsequence	/etc/security/pwquality.conf.d/11-seawall-range-maxsequence.conf	0644
file	pam-pwquality-root	/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf	root	root	d81d184744130e4a07d29d57cf98217472f8368f078225c3b84b3b5f7046e122
mode	pam-pwquality-root	/etc/security/pwquality.conf.d/11-seawall-range-enforce_for_root.conf	0644
file	pam-faildelay	/etc/pam.d/login	root	root	0ea8646feb86c878e2268aeb0f9bb81a1373cc7e53a7a6c7d8b00095b78cb2d1
mode	pam-faildelay	/etc/pam.d/login	0644
file	pam-faillock-unlock-time	/etc/security/faillock.conf	root	root	ed95ce8398f995d93f7859eea89151a010d4527b9e6149533beacfef8a4eb5f9
mode	pam-faillock-unlock-time	/etc/security/faillock.conf	0644
file	pam-nullok-off	/etc/pam.d/common-auth	root	root	b0cc1eefd952717a931f3f37ca431e1cc30f1757f7a71cbb490f8202fd7a4826
mode	pam-nullok-off	/etc/pam.d/common-auth	0644
file	pam-unix-strong-hash	/etc/pam.d/common-password	root	root	289d382146282893854874dfa0e2ac2689278ae44182a575359ee888804c8dee
mode	pam-unix-strong-hash	/etc/pam.d/common-password	0644
unit	firewall-loopback-only-local	nftables.service	enabled
file	firewall-open-ports-ruled	/etc/systemd/system/seawall-range-8081.service	root	root	eeb981dc1fdfb8d6aa76578df8f0ae078aec9396bfa16538630afa60e05fb5dc
mode	firewall-open-ports-ruled	/etc/systemd/system/seawall-range-8081.service	0644
unit	firewall-open-ports-ruled	seawall-range-8081.service	enabled
file	firewall-unexpected-listener	/etc/systemd/system/seawall-range-9999.service	root	root	ca2072e25dca85cbc297fe7a65c1e86098851d02282871f397ea024bc5fb8f0e
mode	firewall-unexpected-listener	/etc/systemd/system/seawall-range-9999.service	0644
unit	firewall-unexpected-listener	seawall-range-9999.service	enabled
file	firewall-seawall-tables-loaded	/etc/seawall-target/nftables/seawall-range.nft	root	root	8412d751eaecdc1d099f678118ae2753832c33bf2920509eaafa87c27125749d
mode	firewall-seawall-tables-loaded	/etc/seawall-target/nftables/seawall-range.nft	0644
not_exist	boot-console-lock-tool	/usr/bin/vlock
file	boot-apparmor-enforce	/etc/seawall-range/apparmor-sleep	root	root	92412f810cb5be7c77d783d8f9f9c33100ee735134770ac751a01cbe82ac995a
mode	boot-apparmor-enforce	/etc/seawall-range/apparmor-sleep	0644
file	boot-apparmor-no-unconfined	/etc/systemd/system/seawall-range-unconfined.service	root	root	4a64d0432fc322df31b0e65524e6a3beb8ffad1c71655529ba30ecfcbdf5614b
mode	boot-apparmor-no-unconfined	/etc/systemd/system/seawall-range-unconfined.service	0644
unit	boot-apparmor-no-unconfined	seawall-range-unconfined.service	enabled
file	package-rsh-client-absent	/var/lib/dpkg/info/rsh-client.list	root	root	e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
mode	package-rsh-client-absent	/var/lib/dpkg/info/rsh-client.list	0644
line	package-rsh-client-absent	/var/lib/dpkg/status	Package: rsh-client	Status: install ok installed	Priority: optional	Section: misc	Maintainer: Seawall range <range@invalid>	Architecture: all	Version: 0.17-1	Description: Seawall range stand-in: an installed rsh client
file	service-dnsmasq-off	/etc/dnsmasq.d/seawall-range.conf	root	root	9da7031188ef3a5cdd45b3bd29a2e4f931d051dcb9a700390972d1d4151b5646
mode	service-dnsmasq-off	/etc/dnsmasq.d/seawall-range.conf	0644
file	service-nis-server-off	/etc/defaultdomain	root	root	2812f52c7a8d163841191267ceffa4d62e390490c209c72ad08134a802ddc269
mode	service-nis-server-off	/etc/defaultdomain	0644
unit	service-nis-server-off	ypserv.service	enabled
unit	service-rsync-server-off	rsync.service	enabled
file	service-telnet-server-off	/etc/systemd/system/inetutils-telnetd.socket	root	root	98a791ff62385cfe567ee8d7a09756594309666dce95cc0dda9806cd171cb185
mode	service-telnet-server-off	/etc/systemd/system/inetutils-telnetd.socket	0644
file	service-telnet-server-off	/etc/systemd/system/inetutils-telnetd@.service	root	root	9c171f52fe9c62253c3c365afc30149181ded819495bb7a889fabf8a9b049ee0
mode	service-telnet-server-off	/etc/systemd/system/inetutils-telnetd@.service	0644
unit	service-telnet-server-off	inetutils-telnetd.socket	enabled
file	service-web-proxy-off	/etc/squid/conf.d/seawall-range.conf	root	root	b9e9e614028f6310a364cbac74ee4db56e530978981518d848cb86ecc54ee809
mode	service-web-proxy-off	/etc/squid/conf.d/seawall-range.conf	0644
file	service-x-display-manager-off	/etc/lightdm/lightdm.conf.d/90-seawall-range.conf	root	root	028c4d4574551de537e66eadf846c09155edb1e2e7e8d71a77a3f0c78116b0ad
mode	service-x-display-manager-off	/etc/lightdm/lightdm.conf.d/90-seawall-range.conf	0644
unit	service-x-display-manager-off	lightdm.service	enabled
file	package-prelink-absent	/var/lib/dpkg/info/prelink.list	root	root	e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
mode	package-prelink-absent	/var/lib/dpkg/info/prelink.list	0644
line	package-prelink-absent	/var/lib/dpkg/status	Package: prelink	Status: install ok installed	Priority: optional	Section: misc	Maintainer: Seawall range <range@invalid>	Architecture: all	Version: 0.0.20131005-1	Description: Seawall range stand-in: an installed prelink
file	service-failed-units	/etc/systemd/system/seawall-range-failed.service	root	root	a38221fe23d640afbcf80adbb561208242a129c6446b701640b952e2163df833
mode	service-failed-units	/etc/systemd/system/seawall-range-failed.service	0644
unit	service-failed-units	seawall-range-failed.service	enabled
file	service-restart-loop	/etc/systemd/system/seawall-range-restart.service	root	root	d4ba33851affe1c176357cb96755de764583bda35a4bde24c1868bb984ef6571
mode	service-restart-loop	/etc/systemd/system/seawall-range-restart.service	0644
unit	service-restart-loop	seawall-range-restart.service	enabled
file	service-apport-off	/etc/systemd/system/apport.service	root	root	4474dd71f864db9d27ad9603a90d4f966c72d86eaa269395bae21448561c0577
mode	service-apport-off	/etc/systemd/system/apport.service	0644
unit	service-apport-off	apport.service	enabled
unit	service-ctrl-alt-del-off	ctrl-alt-del.target	unmasked
unit	logging-rsyslog-active	rsyslog.service	disabled
file	logging-journal-remote-off	/etc/systemd/system/systemd-journal-remote.service	root	root	5ccb7f734e29fff124bf98c2f87010c0bb9692c04f485ee6dae7e85082c4002b
mode	logging-journal-remote-off	/etc/systemd/system/systemd-journal-remote.service	0644
file	logging-journal-remote-off	/etc/systemd/system/systemd-journal-remote.socket	root	root	2d268e487504b4f3230feb34e4586be73f9cbd403f8ec14124751b5c5595c043
mode	logging-journal-remote-off	/etc/systemd/system/systemd-journal-remote.socket	0644
unit	logging-journal-remote-off	systemd-journal-remote.socket	enabled
file	logging-rsyslog-no-listen	/etc/rsyslog.d/zz-seawall-range-imtcp.conf	root	root	9aaa765ce1f163645a760e492137a0c6eda57a4b35984adfc1235814779800f9
mode	logging-rsyslog-no-listen	/etc/rsyslog.d/zz-seawall-range-imtcp.conf	0644
file	logging-forward-to-syslog	/etc/systemd/journald.conf.d/zz-seawall-range-forwardtosyslog.conf	root	root	9e8b9436606b69cb85ec2ea86150238bc1ee4c6134fde1f5e6409855ed91f22c
mode	logging-forward-to-syslog	/etc/systemd/journald.conf.d/zz-seawall-range-forwardtosyslog.conf	0644
file	logging-journald-persistent	/etc/systemd/journald.conf.d/zz-seawall-range-storage.conf	root	root	c0c9a711f7554fdd02650409b098fc0636b8f3f574f03d927c6df84f5ec82a7f
mode	logging-journald-persistent	/etc/systemd/journald.conf.d/zz-seawall-range-storage.conf	0644
file	logging-remote-host	/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf	root	root	2e54c3427b9171720d774cecc567a100bdfe1652f7c798fdb1577a20afb43a98
mode	logging-remote-host	/etc/systemd/journal-upload.conf.d/zz-seawall-range-url.conf	0644
file	logging-rsyslog-file-mode	/etc/rsyslog.d/zz-seawall-range-filecreatemode.conf	root	root	4a88b583481a43e45263b4a63b9173a53e9e756d28df24cbf2c6df048347faad
mode	logging-rsyslog-file-mode	/etc/rsyslog.d/zz-seawall-range-filecreatemode.conf	0644
file	logging-journald-compress	/etc/systemd/journald.conf.d/zz-seawall-range-compress.conf	root	root	47d383617e1f8860c99f17e63baef0e8eef287433f2b0e38fc35a63e6049717e
mode	logging-journald-compress	/etc/systemd/journald.conf.d/zz-seawall-range-compress.conf	0644
unit	logging-logrotate-present	logrotate.timer	stopped
file	time-chrony-user	/etc/chrony/chrony.conf	root	root	0f70a854664b10620f4440a95aee27274b873bb01f135320c3b39ef46cabe1f5
mode	time-chrony-user	/etc/chrony/chrony.conf	0644
file	time-servers-set	/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf	root	root	08f847489023bb56478e30dbacae48873ee259abbc23777b4aa03152bcb9fbca
mode	time-servers-set	/etc/systemd/timesyncd.conf.d/zz-seawall-range.conf	0644
unit	time-synchronised	systemd-timesyncd.service	masked
file	time-rtc-utc	/etc/adjtime	root	root	de2a54395e89e39cd461ab63ba89f8ec5e75313e560aa88f600cee8a673a1310
mode	time-rtc-utc	/etc/adjtime	0644
not_exist	audit-rules-immutable	/etc/audit/rules.d/zz-seawall-range.rules
file	audit-max-log-file-action	/etc/audit/auditd.conf	root	root	ccbbf7cbc7a7adead053d85456558adbc3598c7a8467b1772f75955f5bf48b12
mode	audit-conf-perms	/etc/audit/auditd.conf	0644
mode	audit-log-dir-perms	/var/log/audit	0755
mode	audit-log-files-perms	/var/log/audit/audit.log	0644
mode	audit-tools-perms	/sbin/auditctl	0757
unit	audit-aide-scheduled	dailyaidecheck.timer	stopped
file	audit-aide-audit-tools	/etc/aide/aide.conf.d/90_seawall_range	root	root	eb79c3744527e5ae6128184ef63d9906356269425a79938011d013203e2112d5
mode	audit-aide-audit-tools	/etc/aide/aide.conf.d/90_seawall_range	0644
unit	cron-active	cron.service	stopped
file	at-files-perms	/etc/at.deny	root	daemon	4161b287516ae47148f01146b29d942dd4f24bc97c6c54f393a3be7b528a78de
mode	at-files-perms	/etc/at.deny	0666
file	cron-allow-perms	/etc/cron.allow	root	root	53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a
mode	cron-allow-perms	/etc/cron.allow	0666
mode	cron-crontab-perms	/etc/crontab	0644
mode	cron-d-perms	/etc/cron.d	0755
mode	cron-daily-perms	/etc/cron.daily	0755
mode	cron-hourly-perms	/etc/cron.hourly	0755
mode	cron-monthly-perms	/etc/cron.monthly	0755
mode	cron-weekly-perms	/etc/cron.weekly	0755
field	accounts-empty-password	/etc/passwd	guest2	1	guest2
field	accounts-empty-password	/etc/shadow	guest2	2	
file	firewall-one-manager	/etc/ufw/user.rules	root	root	6398538b7da3fde0cff53585ffa7212a0d23d87ae05362d5333a67dceb720437
mode	firewall-one-manager	/etc/ufw/user.rules	0640
file	firewall-one-manager	/etc/ufw/user6.rules	root	root	0e8688803c218f5e38986a47a4b664492b51df41e59813f5caf9f04f3c787b41
mode	firewall-one-manager	/etc/ufw/user6.rules	0640
file	firewall-one-manager	/etc/ufw/ufw.conf	root	root	a264d2c28ab0a023fa4e1a5ddbe32dfe6beb9b89e81bbe18172c1e944a499800
mode	firewall-one-manager	/etc/ufw/ufw.conf	0644
file	firewall-one-manager	/etc/seawall-target/nftables/seawall-default.nft	root	root	552f012e765acd6cf94698cf417f99da52249c7f55503e43567d0d75cdb9a9f6
mode	firewall-one-manager	/etc/seawall-target/nftables/seawall-default.nft	0644
file	firewall-one-manager	/etc/systemd/system/seawall-range-firewall.service	root	root	2a7713c61eca521ef6adcca7f05041db444b66f516a31e2a34846ce93a5aac55
mode	firewall-one-manager	/etc/systemd/system/seawall-range-firewall.service	0644
unit	firewall-one-manager	seawall-range-firewall.service	enabled
line	accounts-password-shadowed	/etc/passwd	guest3:seawall-range-no-password:2003:100::/nonexistent:/usr/sbin/nologin
field	accounts-root-locked	/etc/shadow	root	2	seawall-range-no-password
line	accounts-duplicate-name	/etc/passwd	dupname:x:2008:100::/nonexistent:/usr/sbin/nologin	dupname:x:2009:100::/nonexistent:/usr/sbin/nologin
line	accounts-duplicate-uid	/etc/passwd	guest4:x:2000:100::/nonexistent:/usr/sbin/nologin
line	accounts-encrypt-method	/etc/login.defs	ENCRYPT_METHOD MD5
mode	accounts-home-owner-mode	/home/guest2	0777
line	accounts-invalid-shell-locked	/etc/passwd	svcplant:x:2007:100::/nonexistent:/usr/sbin/nologin
line	accounts-root-path	/etc/environment	PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/tmp"
field	accounts-shadow-group-empty	/etc/group	shadow	4	svcplant
field	accounts-system-no-shell	/etc/passwd	daemon	7	/bin/bash
line	accounts-uid0-only-root	/etc/passwd	toor:x:0:0::/root:/usr/sbin/nologin
line	groups-gid0-only-root	/etc/group	wheel0:x:0:
field	accounts-existing-max-age	/etc/shadow	svcplant	5	99999
field	accounts-existing-min-age	/etc/shadow	svcplant	4	0
field	accounts-existing-inactive	/etc/shadow	svcplant	7	
line	accounts-gid-exists	/etc/passwd	guest5:x:2005:4242::/nonexistent:/usr/sbin/nologin
line	accounts-home-exists	/etc/passwd	guest6:x:2006:100::/home/guest6:/bin/bash
line	accounts-inactive	/etc/default/useradd	INACTIVE=-1
field	accounts-last-change-past	/etc/shadow	guest2	3	29000
line	accounts-nologin-not-in-shells	/etc/shells	/usr/sbin/nologin
line	accounts-pass-max-days	/etc/login.defs	PASS_MAX_DAYS 99999
line	accounts-pass-min-days	/etc/login.defs	PASS_MIN_DAYS 0
line	accounts-pass-warn-age	/etc/login.defs	PASS_WARN_AGE 0
line	accounts-root-umask	/root/.bashrc	umask 022
file	accounts-shell-timeout	/etc/profile.d/seawall-range-tmout.sh	root	root	b46784b7f62ab906f93d38e67fb0ac71da8b3687ccca4742c127eb4312fc40a8
mode	accounts-shell-timeout	/etc/profile.d/seawall-range-tmout.sh	0644
line	accounts-umask-login-defs	/etc/login.defs	UMASK 022
line	groups-duplicate-gid	/etc/group	dupgrp:x:100:
line	groups-duplicate-name	/etc/group	dupgroup:x:2101:	dupgroup:x:2102:
file	files-hosts-equiv	/etc/hosts.equiv	root	root	b7cbb2ca760236db967c267dccf77a0ca7dd12af17e2745932ae78c75000f478
mode	files-hosts-equiv	/etc/hosts.equiv	0644
mode	files-bin-dirs	/usr/local/bin	0757
mode	files-group	/etc/group	0646
mode	files-group-backup	/etc/group-	0646
mode	files-gshadow	/etc/gshadow	0644
mode	files-gshadow-backup	/etc/gshadow-	0644
mode	files-lib-dirs	/usr/local/lib	0757
mode	files-opasswd	/etc/security/opasswd	0644
mode	files-passwd	/etc/passwd	0646
mode	files-passwd-backup	/etc/passwd-	0646
mode	files-shadow	/etc/shadow	0644
mode	files-shadow-backup	/etc/shadow-	0644
file	files-tls-private-keys	/etc/ssl/private/seawall-range.key	root	root	77c4297a1007df37fe1138869718fd6b0e1314919dacd6b0fcd95f28cd623363
mode	files-tls-private-keys	/etc/ssl/private/seawall-range.key	0644
file	files-auth-log	/var/log/auth.log	root	adm	
mode	files-auth-log	/var/log/auth.log	0644
mode	files-cloud-init-log	/var/log/cloud-init.log	0644
mode	files-journal-dirs	/var/log/journal	2757
file	files-journal-files	/var/log/journal/seawall-range/seawall-range.txt	root	systemd-journal	
mode	files-journal-files	/var/log/journal/seawall-range/seawall-range.txt	0644
mode	files-journalctl	/usr/bin/journalctl	0757
file	files-syslog	/var/log/syslog	root	adm	
mode	files-syslog	/var/log/syslog	0644
mode	files-var-log-dir	/var/log	0757
mode	files-wtmp-btmp	/var/log/wtmp	0666
mode	files-issue	/etc/issue	0646
mode	files-issue-net	/etc/issue.net	0646
mode	files-motd	/etc/motd	0646
mode	files-shells	/etc/shells	0646
line	su-restricted	/etc/pam.d/su	# Seawall range: no pam_wheel.so rule.
file	sudo-all-rules-listed	/etc/sudoers.d/10-seawall-range-all	root	root	cf0e90955fce3e7478cac062ca9164d38424a751015ccc3525d88ff2078ece31
mode	sudo-all-rules-listed	/etc/sudoers.d/10-seawall-range-all	0440
file	sudo-no-authenticate	/etc/sudoers.d/10-seawall-range-authenticate	root	root	a001bdd29ff285ed600ca639ac9ae3dae26043dbff0c54864e257ef2e5a0effd
mode	sudo-no-authenticate	/etc/sudoers.d/10-seawall-range-authenticate	0440
file	sudo-nopasswd-rules	/etc/sudoers.d/10-seawall-range-nopasswd	root	root	b23f10c37362637ce3d41c3ed0c6d24c9e76f9683c2317e1fba7e117d19eb447
mode	sudo-nopasswd-rules	/etc/sudoers.d/10-seawall-range-nopasswd	0440
file	sudo-timestamp-timeout	/etc/sudoers.d/10-seawall-range-timeout	root	root	fd244c0d90b10d400c0e0632746f7ad98f17acd76ded89dc6a07fb980d0e3f0e
mode	sudo-timestamp-timeout	/etc/sudoers.d/10-seawall-range-timeout	0440
file	sudo-use-pty	/etc/sudoers.d/10-seawall-range-pty	root	root	9d7e51637d1df12027c5b3a1927fcb6907db34f9c5d674999516b6a596261c89
mode	sudo-use-pty	/etc/sudoers.d/10-seawall-range-pty	0440
file	sudoers-dropin-perms	/etc/sudoers.d/10-seawall-range-perms	root	root	cfd1964af36f5c99b72047f1d4f13737a61bc856033cc50d33f496a4ab8e1dc6
mode	sudoers-dropin-perms	/etc/sudoers.d/10-seawall-range-perms	0644
mode	sudoers-perms	/etc/sudoers	0644
file	sudo-logfile	/etc/sudoers.d/10-seawall-range-logfile	root	root	de12a3400cbe5fc40464f894999310148aa7b6aa2cdce42892ac404142611916
mode	sudo-logfile	/etc/sudoers.d/10-seawall-range-logfile	0440
file	sysctl-ipv4-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf	root	root	e2c2ac17097616ee184af9965776f83ad87dcf9e82ada5c8a3ea0f8371813fe8
mode	sysctl-ipv4-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv4.ip_forward.conf	0644
sysctl	sysctl-ipv4-forwarding-off	net.ipv4.ip_forward	1
file	sysctl-ipv6-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf	root	root	e2c4094b08db4a7d298fa3771a031f556c8cf136a3a1a6c2e505bd8ec496576d
mode	sysctl-ipv6-forwarding-off	/etc/sysctl.d/zz-seawall-range-0-net.ipv6.conf.all.forwarding.conf	0644
sysctl	sysctl-ipv6-forwarding-off	net.ipv6.conf.all.forwarding	1
file	sysctl-tcp-syncookies	/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf	root	root	c7a22ba880d36a0610e522b382def5058415c66a18b33a0aef1e9014ec4a2849
mode	sysctl-tcp-syncookies	/etc/sysctl.d/zz-seawall-range-net.ipv4.tcp_syncookies.conf	0644
sysctl	sysctl-tcp-syncookies	net.ipv4.tcp_syncookies	0
file	sysctl-aslr-full	/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf	root	root	f1db9797c5a157fdb63f2475931afe7ffc29059ffeacc1b5a865a72c3b4e4cae
mode	sysctl-aslr-full	/etc/sysctl.d/zz-seawall-range-kernel.randomize_va_space.conf	0644
sysctl	sysctl-aslr-full	kernel.randomize_va_space	0
file	sysctl-bpf-jit-harden	/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf	root	root	e4d73e87cda02272fa581717cc7a1befceac6b90253d63a52a4392cdeae4ebd6
mode	sysctl-bpf-jit-harden	/etc/sysctl.d/zz-seawall-range-net.core.bpf_jit_harden.conf	0644
sysctl	sysctl-bpf-jit-harden	net.core.bpf_jit_harden	0
file	sysctl-dmesg-restrict	/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf	root	root	0ccede1887575ae52e57824dd53cd9f65cf13b249a3757097e9c06dc16ac535e
mode	sysctl-dmesg-restrict	/etc/sysctl.d/zz-seawall-range-kernel.dmesg_restrict.conf	0644
sysctl	sysctl-dmesg-restrict	kernel.dmesg_restrict	0
not_exist	sysctl-kexec-off	/etc/sysctl.d/zz-seawall-range-kernel.kexec_load_disabled.conf
file	sysctl-kptr-restrict	/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf	root	root	439aef8fba2c74ff4e2f6d9a182ae951fe557aa128747f038ca983ae0b088a77
mode	sysctl-kptr-restrict	/etc/sysctl.d/zz-seawall-range-kernel.kptr_restrict.conf	0644
sysctl	sysctl-kptr-restrict	kernel.kptr_restrict	0
file	sysctl-protected-fifos	/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf	root	root	b29e4780e0ed42a607a6ca205cbd84cc784e9055fdc436d43d6d0c4ef115761d
mode	sysctl-protected-fifos	/etc/sysctl.d/zz-seawall-range-fs.protected_fifos.conf	0644
sysctl	sysctl-protected-fifos	fs.protected_fifos	0
file	sysctl-protected-hardlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf	root	root	9f56f05309112a1a9ab45c61e8b7d9b19c96b135aaeecc0c2672b6a210aa3bb9
mode	sysctl-protected-hardlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_hardlinks.conf	0644
sysctl	sysctl-protected-hardlinks	fs.protected_hardlinks	0
file	sysctl-protected-regular	/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf	root	root	68347a846b50eb3f5fe996e3f772f37cc927abf8a28bc7061d8e63f2a048072b
mode	sysctl-protected-regular	/etc/sysctl.d/zz-seawall-range-fs.protected_regular.conf	0644
sysctl	sysctl-protected-regular	fs.protected_regular	0
file	sysctl-protected-symlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf	root	root	66ab29a10cbafc08ceeff10ad0fc8b6b36dd6965d27c2fb2f7c491e8e47c95f0
mode	sysctl-protected-symlinks	/etc/sysctl.d/zz-seawall-range-fs.protected_symlinks.conf	0644
sysctl	sysctl-protected-symlinks	fs.protected_symlinks	0
file	sysctl-ptrace-scope	/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf	root	root	bff35af1770be9ebe8cbc1a33b658fdc603ba16a2e14e4434dc08a52ed391dce
mode	sysctl-ptrace-scope	/etc/sysctl.d/zz-seawall-range-kernel.yama.ptrace_scope.conf	0644
sysctl	sysctl-ptrace-scope	kernel.yama.ptrace_scope	0
file	sysctl-suid-dumpable-off	/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf	root	root	b6b6365dc290e974a2639c870dc5d9b5914bcdda997f11b5b85f331fe11dbe5d
mode	sysctl-suid-dumpable-off	/etc/sysctl.d/zz-seawall-range-fs.suid_dumpable.conf	0644
sysctl	sysctl-suid-dumpable-off	fs.suid_dumpable	1
file	sysctl-unprivileged-bpf-off	/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf	root	root	40dd35047a3cd7e7e4e42a2243b0dd9d72eb8782a02ab3ce6c90a0ca1198b3d2
mode	sysctl-unprivileged-bpf-off	/etc/sysctl.d/zz-seawall-range-kernel.unprivileged_bpf_disabled.conf	0644
sysctl	sysctl-unprivileged-bpf-off	kernel.unprivileged_bpf_disabled	0
file	sysctl-ipv4-all-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf	root	root	8f149e15ee3ec5b07935e971f967c7cb028449e4dd4627ffafc3c2f8c2818d9b
mode	sysctl-ipv4-all-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.log_martians.conf	0644
sysctl	sysctl-ipv4-all-log-martians	net.ipv4.conf.all.log_martians	0
file	sysctl-ipv4-default-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf	root	root	5f65f6fc746675efe5c1a495c763c61614d994ef6e480c06514ffca3852da6df
mode	sysctl-ipv4-default-log-martians	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.log_martians.conf	0644
sysctl	sysctl-ipv4-default-log-martians	net.ipv4.conf.default.log_martians	0
file	sysctl-icmp-bogus-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf	root	root	c598932384feeec14ca7f556711be8c6323b85802caa11fc10e8c4f747617fec
mode	sysctl-icmp-bogus-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_ignore_bogus_error_responses.conf	0644
sysctl	sysctl-icmp-bogus-ignored	net.ipv4.icmp_ignore_bogus_error_responses	0
file	sysctl-icmp-broadcasts-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf	root	root	2ec3711b81aa995535a1d39dec6d8913faafa1d3e69af6f0b231d83c99263269
mode	sysctl-icmp-broadcasts-ignored	/etc/sysctl.d/zz-seawall-range-net.ipv4.icmp_echo_ignore_broadcasts.conf	0644
sysctl	sysctl-icmp-broadcasts-ignored	net.ipv4.icmp_echo_ignore_broadcasts	0
file	sysctl-ipv4-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf	root	root	62460494c5687d6626df1ba70b342abde1f4c817c3326589134baee3b40b582d
mode	sysctl-ipv4-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_redirects.conf	0644
sysctl	sysctl-ipv4-all-accept-redirects-off	net.ipv4.conf.all.accept_redirects	1
file	sysctl-ipv4-all-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf	root	root	6122e6c65afb85f6e0f4a45a4e2b96766ff6069b4e9f0bf97de31dbd6171ee4c
mode	sysctl-ipv4-all-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.rp_filter.conf	0644
sysctl	sysctl-ipv4-all-rp-filter	net.ipv4.conf.all.rp_filter	0
file	sysctl-ipv4-all-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf	root	root	fa9b1ca64e8397ab480bb1e9d8f2396abc7c36b1d8412c0928fb6c2a6290b275
mode	sysctl-ipv4-all-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.secure_redirects.conf	0644
sysctl	sysctl-ipv4-all-secure-redirects-off	net.ipv4.conf.all.secure_redirects	1
file	sysctl-ipv4-all-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf	root	root	b28a4c2b872d53c1574515b3763d1ef2aabef470cd265922c6b732f8dd70755f
mode	sysctl-ipv4-all-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.send_redirects.conf	0644
sysctl	sysctl-ipv4-all-send-redirects-off	net.ipv4.conf.all.send_redirects	1
file	sysctl-ipv4-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf	root	root	d76614ccf4551e76a77d0cdf30918e3693ace69ad9d20d2d4ea80d7f9e74f168
mode	sysctl-ipv4-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.all.accept_source_route.conf	0644
sysctl	sysctl-ipv4-all-source-route-off	net.ipv4.conf.all.accept_source_route	1
file	sysctl-ipv4-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf	root	root	22b35a998eece8c84568012bc2bd36554b05c7960a73b5b91c1e230cb7818134
mode	sysctl-ipv4-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_redirects.conf	0644
sysctl	sysctl-ipv4-default-accept-redirects-off	net.ipv4.conf.default.accept_redirects	1
file	sysctl-ipv4-default-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf	root	root	618d63cace5ba44daf4f7f25053f023d86f3d2192573fc9f7786a0c18b2ac535
mode	sysctl-ipv4-default-rp-filter	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.rp_filter.conf	0644
sysctl	sysctl-ipv4-default-rp-filter	net.ipv4.conf.default.rp_filter	0
file	sysctl-ipv4-default-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf	root	root	b161f714a58b70670e5f150a9a7e39e6ed50e8aeabc185029cac428c9233eb20
mode	sysctl-ipv4-default-secure-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.secure_redirects.conf	0644
sysctl	sysctl-ipv4-default-secure-redirects-off	net.ipv4.conf.default.secure_redirects	1
file	sysctl-ipv4-default-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf	root	root	6cc05c7e78f386f056c378df690a38437c9b8be8df0e88c783e4edc2fddcfc27
mode	sysctl-ipv4-default-send-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.send_redirects.conf	0644
sysctl	sysctl-ipv4-default-send-redirects-off	net.ipv4.conf.default.send_redirects	1
file	sysctl-ipv4-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf	root	root	3575f9a1c3f805e50ad58347f9533a2b1bc941a3bdb81775e2909a350adc8736
mode	sysctl-ipv4-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv4.conf.default.accept_source_route.conf	0644
sysctl	sysctl-ipv4-default-source-route-off	net.ipv4.conf.default.accept_source_route	1
file	sysctl-ipv6-all-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf	root	root	9a1887e5a25f2e957fc1142c7b2b4b20f8b5e42ea6e78041aa5c0a54b871dd14
mode	sysctl-ipv6-all-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_ra.conf	0644
sysctl	sysctl-ipv6-all-accept-ra-off	net.ipv6.conf.all.accept_ra	1
file	sysctl-ipv6-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf	root	root	c2a915d75dbd754d6c04db2e43fb3e65daa8982ff668bd4d4ca076f2924439c7
mode	sysctl-ipv6-all-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_redirects.conf	0644
sysctl	sysctl-ipv6-all-accept-redirects-off	net.ipv6.conf.all.accept_redirects	1
file	sysctl-ipv6-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf	root	root	de552ac302b2cd04bde413b20f0c780404e3f11a0984292da5d1fd835e258556
mode	sysctl-ipv6-all-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.all.accept_source_route.conf	0644
sysctl	sysctl-ipv6-all-source-route-off	net.ipv6.conf.all.accept_source_route	1
file	sysctl-ipv6-default-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf	root	root	fc3c68a3082fd793230bffa908aeaf1f288910f11f2343313f5658b8b553f945
mode	sysctl-ipv6-default-accept-ra-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_ra.conf	0644
sysctl	sysctl-ipv6-default-accept-ra-off	net.ipv6.conf.default.accept_ra	1
file	sysctl-ipv6-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf	root	root	adfde540dc6ca141bd6aa3cd02cbd3a9511f57bb97349f11038e27bbd139d2ef
mode	sysctl-ipv6-default-accept-redirects-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_redirects.conf	0644
sysctl	sysctl-ipv6-default-accept-redirects-off	net.ipv6.conf.default.accept_redirects	1
file	sysctl-ipv6-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf	root	root	b3322faadbda25d404ca95bd97350993bd44e37462a26c30644c90ce0ff75148
mode	sysctl-ipv6-default-source-route-off	/etc/sysctl.d/zz-seawall-range-net.ipv6.conf.default.accept_source_route.conf	0644
sysctl	sysctl-ipv6-default-source-route-off	net.ipv6.conf.default.accept_source_route	1
file	sysctl-sysrq-off	/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf	root	root	67b6ebe8a8e52cd60266f418b7af77c2ef0b2b6596de494ec5c37824f355a3ae
mode	sysctl-sysrq-off	/etc/sysctl.d/zz-seawall-range-kernel.sysrq.conf	0644
sysctl	sysctl-sysrq-off	kernel.sysrq	1
file	kmod-bluetooth-off	/etc/modprobe.d/zz-seawall-range-bluetooth.conf	root	root	d7bee23b735a9fa5e62e280a76173a415fdc6916d65c80f2861d11188c6dbb8f
mode	kmod-bluetooth-off	/etc/modprobe.d/zz-seawall-range-bluetooth.conf	0644
module	kmod-dccp-off	dccp
module	kmod-rds-off	rds
module	kmod-sctp-off	sctp
module	kmod-tipc-off	tipc
file	kmod-firewire-core-off	/etc/modprobe.d/zz-seawall-range-firewire-core.conf	root	root	01f5a9ef42dda7863dd59d6094d7fa1fd5feb83bc199c0c278ee1f11cec11487
mode	kmod-firewire-core-off	/etc/modprobe.d/zz-seawall-range-firewire-core.conf	0644
file	kmod-usb-storage-off	/etc/modprobe.d/zz-seawall-range-usb-storage.conf	root	root	2ba1e957b893bedda88ab19bd6388ede0b3f3f9c9bed658f09f4d53d62a363b3
mode	kmod-usb-storage-off	/etc/modprobe.d/zz-seawall-range-usb-storage.conf	0644
file	kmod-cramfs-off	/etc/modprobe.d/zz-seawall-range-cramfs.conf	root	root	c9b0415423fc9adfd288d2d4c14ac12acac89e4e016df1c0d1e85117b0d4c230
mode	kmod-cramfs-off	/etc/modprobe.d/zz-seawall-range-cramfs.conf	0644
file	kmod-freevxfs-off	/etc/modprobe.d/zz-seawall-range-freevxfs.conf	root	root	6b3eb054582dba02f90361e4162318f75f3f4bed38e47d79f441b5303cb2cc55
mode	kmod-freevxfs-off	/etc/modprobe.d/zz-seawall-range-freevxfs.conf	0644
file	kmod-hfs-off	/etc/modprobe.d/zz-seawall-range-hfs.conf	root	root	1968706a7b6cfd6f07961a3860d35c6f1ad653b75339c1164f64d551147fe47e
mode	kmod-hfs-off	/etc/modprobe.d/zz-seawall-range-hfs.conf	0644
file	kmod-hfsplus-off	/etc/modprobe.d/zz-seawall-range-hfsplus.conf	root	root	e08806cce6f424dcfbd7f8b6cbe09c29a8d308ab891a0c8c82031c695a0df2d3
mode	kmod-hfsplus-off	/etc/modprobe.d/zz-seawall-range-hfsplus.conf	0644
file	kmod-jffs2-off	/etc/modprobe.d/zz-seawall-range-jffs2.conf	root	root	811b68e4cd1ec2131c4713c5ac168a29783db4edd3bee7a26338ef2cc6b2c907
mode	kmod-jffs2-off	/etc/modprobe.d/zz-seawall-range-jffs2.conf	0644
module	kmod-overlay-off	overlay
module	kmod-squashfs-off	squashfs
module	kmod-udf-off	udf
file	boot-apt-authenticated	/etc/apt/sources.list.d/zz-seawall-range-unsigned.sources	root	root	5788065bf7c1602f3eee2e61bec522fa69fe6823a078e960f42453d0c498fc5c
mode	boot-apt-authenticated	/etc/apt/sources.list.d/zz-seawall-range-unsigned.sources	0644
file	boot-auto-security-updates	/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf	root	root	dbf13b8c05561581486957cab8f892f0ee46826b797a452bdd2f3704f9c30676
mode	boot-auto-security-updates	/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf	0644
line	boot-grub-password	/boot/grub/grub.cfg	# Seawall range: no password.
file	boot-core-dumps-limited	/etc/security/limits.d/zz-seawall-range-core.conf	root	root	b47e562d0e00f79aad458fae594c81dd62527fc95bdcc8cc974b95a35345896f
mode	boot-core-dumps-limited	/etc/security/limits.d/zz-seawall-range-core.conf	0644
mode	boot-grub-cfg-perms	/boot/grub/grub.cfg	0666
file	boot-apt-remove-unused	/etc/apt/apt.conf.d/zz-seawall-range-unused.conf	root	root	bae940711596b5504ec8d9f38b5ba0117240da0ae384282f7be00a0766dfa4bd
mode	boot-apt-remove-unused	/etc/apt/apt.conf.d/zz-seawall-range-unused.conf	0644
line	boot-banner-issue	/etc/issue	Debian GNU/Linux 13
line	boot-banner-issue-net	/etc/issue.net	Debian GNU/Linux 13
line	boot-banner-motd	/etc/motd	Debian GNU/Linux 13
file	boot-max-logins	/etc/security/limits.d/zz-seawall-range-maxlogins.conf	root	root	d3afaed3126a67e97375d204664ad0a3227cd936e07a3c1585f0548889ebc3ea
mode	boot-max-logins	/etc/security/limits.d/zz-seawall-range-maxlogins.conf	0644
PLANTS
must_no_failed_unit 'apache2' 'apport' 'autofs' 'avahi-daemon' 'bluetooth' 'chrony' 'cron' 'cups' 'dailyaidecheck' 'dnsmasq' 'dovecot' 'gdm' 'gdm3' 'inetd' 'inetutils-inetd' 'isc-dhcp-server' 'isc-dhcp-server6' 'kdump-tools' 'kea-dhcp4-server' 'kea-dhcp6-server' 'lightdm' 'logrotate' 'named' 'nfs-server' 'nftables' 'nginx' 'nmbd' 'proftpd' 'pure-ftpd' 'rpcbind' 'rsync' 'rsyslog' 'samba-ad-dc' 'sddm' 'seawall-range-8081' 'seawall-range-9999' 'seawall-range-failed' 'seawall-range-firewall' 'seawall-range-restart' 'seawall-range-unconfined' 'seawall-range-www' 'slapd' 'smbd' 'snmpd' 'squid' 'ssh' 'systemd-remount-fs' 'systemd-timesyncd' 'tftpd-hpa' 'ufw' 'vsftpd' 'xinetd' 'ypserv'
must_end
