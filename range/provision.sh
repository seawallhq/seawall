#!/bin/sh
# range/provision.sh: provisions one range machine. It runs as root, inside the machine, from the
# cloud-init runcmd that range/up.sh writes. up.sh puts this script, the file provision.env and
# staging copies of the units of the way in, of the approvers file, of the boot unit
# seawall-firewall.service and of the nftables.service drop-ins in /var/lib/seawall-range/. The amd64
# helper binary and the machine's plant script plants.sh are on the cloud-init seed, the vfat disk
# with the label CIDATA. The steps follow helper/install.md. Beyond them, it installs and starts
# qemu-guest-agent, the admin channel of the range (range/README.md), and adds no account, sudo rule
# or SSH setting for it.
#
# The role of the machine (range/machines.toml) sets the apt sources:
#   clean, planted  the sources become the dated snapshot of the image, and python3 is installed
#                   for the planted listener. On Ubuntu, they also have the suite
#                   <codename>-updates of the snapshot (noble-updates or jammy-updates): the image has
#                   libraries from it, and some plant packages install only with a package of the same
#                   version.
#   default         /etc/apt stays as the image has it. The apt calls of this script keep their
#                   package lists and cache in folders of their own under
#                   /var/lib/seawall-range/apt/, so the image's running apt timers share only the
#                   dpkg lock with it.
# On every role, apt reads the source list of /var/lib/seawall-range/apt/ during the script. It takes the
# signed package lists of the snapshot from the seed, and the packages that they name from the
# distribution's normal archive. What either lacks comes from the snapshot archive. When one of them gives
# a wrong file, the script goes on with the snapshot archive alone.
# A machine of up.sh --drift has no snapshot: SEAWALL_APT_SNAPSHOT is empty. apt then reads only the
# distribution's normal archives, with their newest packages.
# Then it runs plants.sh, the output of seawall-library plants for the machine. A default
# machine's script runs no action.
#
# With SEAWALL_BOOT_KERNEL set, it installs linux-image-<release> from the snapshot, makes it
# GRUB's default entry, enables the unit seawall-range-provision.service, which runs this script
# again on the next boot, and reboots. cloud-init does not run runcmd again. The second run sees
# the marker file rebooting, fails unless uname -r is the release, disables the unit and goes on
# after the kernel step.
#
# A prepared disk (range/README.md, "Prepared disks") splits this in two. The phase, SEAWALL_PHASE, is one of these:
#   full     everything above in one boot
#   prepare  every step up to the plants, without a key of the run. Then the script seals the disk: it removes what
#            only one machine may have, enables the two units below and shuts the machine down
#   start    a boot from an overlay on that disk. The unit seawall-range-identity.service runs "provision.sh identity"
#            before the services that need a key, and seawall-range-start.service runs "provision.sh start" after the
#            boot. The seed has the settings (start.env), the approvers file and the host key. The script plants again
#            what a boot changes, and goes on with the clock and the step helper as in the phase full
#
# The script stops at the first error. Then it writes "seawall-range: provision failed" to the
# serial console, where up.sh looks for it. It installs the helper as its last command, so a
# helper_checksum read that works means that every step before it is done. Directly before that, it checks
# that a line written to /dev/log reaches the journal.
#
# At the start of each step, it writes "seawall-range: step <name> <epoch seconds> <uptime seconds>"
# to the serial console, from which up.sh says how long each step took. The steps are package-lists,
# packages, kernel (only with SEAWALL_BOOT_KERNEL), accounts, plant-packages,
# plants, clock (only where systemd-timesyncd runs), helper and done. The phase prepare ends with the step seal, after
# which the script writes "seawall-range: disk sealed". The phase start has the steps identity, settle, keys and
# runtime before the clock.
set -eu

stage=/var/lib/seawall-range
rebooting=0

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$rebooting" = 0 ]; then
    echo "seawall-range: provision failed (exit $rc)" >/dev/ttyS0 || true
  fi
}
trap on_exit EXIT

# step <name>: marks the start of a step on the serial console. The line feed before it ends a line that
# the kernel or a service left open. A mark that cannot be written is lost, and the script goes on.
step() {
  uptime=0
  {
    read -r uptime _ </proc/uptime
    printf '\nseawall-range: step %s %s %s\n' "$1" "$(date +%s)" "${uptime%%.*}" >/dev/ttyS0
  } 2>/dev/null || true
}

# The seed, read-only, from up.sh. It is not below /var, because a plant can mount another /var. After a
# reboot its device can come up after this script starts. apt reads the lists on it as the user _apt, so only the
# seed of a start from a prepared disk, which has no lists, is for root alone.
seed=/run/seawall-range-seed
# mount_seed <umask of its files>
mount_seed() {
  i=0
  until [ -e /dev/disk/by-label/CIDATA ]; do
    i=$((i + 1))
    [ "$i" -le 60 ] || { echo "provision.sh: no disk with the label CIDATA" >&2; exit 1; }
    sleep 1
  done
  mkdir -p "$seed"
  mount -o "ro,umask=$1" /dev/disk/by-label/CIDATA "$seed"
}

# provision.env sets SEAWALL_PHASE (full, prepare or start), SEAWALL_ROLE (default, clean or planted),
# SEAWALL_BOOT_KERNEL (a kernel release or empty), SEAWALL_APT_SNAPSHOT (empty for the current archive), SEAWALL_READ_KEY and
# SEAWALL_WRITE_KEY. up.sh checks every value before it writes the file. The two keys are missing in the phase prepare.
# On a prepared disk, the settings of the start are on the seed, and the file is that of the setup.
part=${1:-}
case "$part" in
  '')
    # shellcheck source=/dev/null
    . "$stage/provision.env"
    ;;
  identity | start)
    mount_seed 077
    # shellcheck source=/dev/null
    . "$seed/start.env"
    ;;
  *)
    echo "provision.sh: unknown part $part" >&2
    exit 1
    ;;
esac
case "$part:$SEAWALL_PHASE" in
  :full | :prepare | identity:start | start:start) ;;
  *)
    echo "provision.sh: the phase $SEAWALL_PHASE does not go with this call: '$part'" >&2
    exit 1
    ;;
esac

export DEBIAN_FRONTEND=noninteractive
# The settings of every apt call of this script and of plants.sh, from write_apt_conf.
export APT_CONFIG="$stage/apt/apt.conf"
case "$SEAWALL_ROLE" in
  clean | planted | default) ;;
  *)
    echo "provision.sh: unknown role $SEAWALL_ROLE" >&2
    exit 1
    ;;
esac

# shellcheck source=/dev/null
. /etc/os-release

# write_apt_conf: the apt settings of the role. The source list is a file of this script, so that /etc/apt
# never names an archive that changes, and a default machine keeps the image's own lists and cache. apt tries a
# download again up to 8 times, with pauses of 1, 2, 4, 8, 16 and then 30 seconds, when the server is
# down or answers with an error such as 503. apt's own default, 3 new tries, ends after 7 seconds. A file that the
# server does not have, or any other error, still fails at once.
write_apt_conf() {
  mkdir -p "$stage/apt"
  {
    printf 'Dir::Etc::SourceList "%s";\n' "$stage/apt/sources.list"
    printf 'Dir::Etc::SourceParts "/nonexistent";\n'
    printf 'Acquire::Retries "8";\n'
    if [ "$SEAWALL_ROLE" = default ]; then
      mkdir -p "$stage/apt/lists/partial" "$stage/apt/cache/archives/partial"
      printf 'Dir::State::Lists "%s";\n' "$stage/apt/lists"
      printf 'Dir::Cache "%s";\n' "$stage/apt/cache"
    fi
  } >"$stage/apt/apt.conf"
}

# source_lines <URL of the archive> <URL of the security archive>: the lines of a source list.
source_lines() {
  components=main
  [ "$ID" != ubuntu ] || components="main universe"
  printf 'deb %s %s %s\n' "$1" "$VERSION_CODENAME" "$components"
  printf 'deb %s %s-security %s\n' "$2" "$VERSION_CODENAME" "$components"
  if [ "$ID" = ubuntu ] && [ "$SEAWALL_ROLE" != default ]; then
    printf 'deb %s %s-updates %s\n' "$1" "$VERSION_CODENAME" "$components"
  fi
}

# write_sources <seed|live|snapshot>: where apt reads from. All three give the packages of the snapshot. Without a
# snapshot, all three are the normal archives alone, and sources is snapshot, so that no other source follows.
#   seed      for an update: the lists on the seed first, then the snapshot archive
#   live      for the packages after that update: the distribution's normal archive first, which is fast,
#             then the snapshot archive. The lists on the machine give the version and the hash of each
#             package, so the normal archive can give only a package of the snapshot. Never run an update
#             with it: the normal archive has newer lists.
#   snapshot  the snapshot archive alone, when one of the others gave a wrong file
write_sources() {
  sources=$1
  ts=$SEAWALL_APT_SNAPSHOT
  case "$ID" in
    debian)
      archive=http://snapshot.debian.org/archive/debian/$ts/
      security=http://snapshot.debian.org/archive/debian-security/$ts/
      live=http://deb.debian.org/debian/
      live_security=http://security.debian.org/debian-security/
      seed_security=security
      ;;
    ubuntu)
      archive=http://snapshot.ubuntu.com/ubuntu/$ts/
      security=$archive
      live=http://archive.ubuntu.com/ubuntu/
      live_security=$live
      seed_security=main
      ;;
    *)
      echo "provision.sh: unknown distribution $ID" >&2
      exit 1
      ;;
  esac
  if [ -z "$ts" ]; then
    sources=snapshot
    source_lines "$live" "$live_security" >"$stage/apt/sources.list"
    return 0
  fi
  case "$sources" in
    seed)
      live=file:$seed/lists/main/
      live_security=file:$seed/lists/$seed_security/
      ;;
    live) ;;
    snapshot)
      source_lines "$archive" "$security" >"$stage/apt/sources.list"
      return 0
      ;;
  esac
  # A mirror list has one archive on each line. The priority sets the order. Ubuntu has one list for all its
  # suites: with a second list, apt 2.4 of Ubuntu 22.04 sometimes gives a package the bytes of another one, and
  # then refuses and repeats nearly every download without an end.
  printf '%s\tpriority:1\n%s\tpriority:2\n' "$live" "$archive" >"$stage/apt/main.mirrors"
  security_mirrors=$stage/apt/main.mirrors
  if [ "$live_security $security" != "$live $archive" ]; then
    security_mirrors=$stage/apt/security.mirrors
    printf '%s\tpriority:1\n%s\tpriority:2\n' "$live_security" "$security" >"$security_mirrors"
  fi
  source_lines "mirror+file:$stage/apt/main.mirrors" "mirror+file:$security_mirrors" >"$stage/apt/sources.list"
}

# apt_get <argument>...: apt-get with the options of every call. An update fails when one source gives no
# InRelease, which is only a warning without the error mode. It skips the lists that nothing here reads:
# the translations, those of command-not-found and the software catalogue. With download_limit, the call ends
# after that many seconds.
download_limit=""
apt_get() {
  if [ "$1" = update ]; then
    set -- -o APT::Update::Error-Mode=any -o Acquire::Languages=none \
      -o Acquire::IndexTargets::deb::CNF::DefaultEnabled=false \
      -o Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false "$@"
  fi
  ${download_limit:+timeout -k 10 "$download_limit"} apt-get -y -q \
    -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false "$@"
}

# use_snapshot <attempts>: the snapshot archive alone from now on, with its lists. The update gets that many
# attempts, 10 seconds apart, because a short network error fails it.
use_snapshot() {
  if [ -n "$SEAWALL_APT_SNAPSHOT" ]; then
    echo "provision.sh: an apt call failed, now with the snapshot archive alone" >&2
  else
    echo "provision.sh: an apt call failed, now again with the current archive" >&2
  fi
  write_sources snapshot
  attempt=1
  until apt_get update; do
    [ "$attempt" -lt "$1" ] || return 1
    attempt=$((attempt + 1))
    sleep 10
  done
}

# fetch_or_snapshot <apt-get argument>...: runs the call. When it fails, it runs it once more with the
# snapshot archive alone. For an update, use_snapshot is that second run.
fetch_or_snapshot() {
  apt_get "$@" && return 0
  use_snapshot 3 || return 1
  [ "$1" = update ] || apt_get "$@"
}

# prefetch <package>...: downloads the packages for plants.sh and never fails. A download that lasts longer
# than 300 seconds counts as failed. It installs nothing, so its end leaves no half-done package. After a
# failed download, plants.sh gets each package from the snapshot archive. When that archive gives no lists, the
# sources of before come back. Their lists are still there, because apt removes other lists only after a good
# update.
prefetch() {
  download_limit=300
  prefetched=0
  apt_get --no-install-recommends --download-only install "$@" || prefetched=$?
  download_limit=""
  [ "$prefetched" != 0 ] || return 0
  echo "provision.sh: the download of the plant packages failed (exit $prefetched)" >&2
  [ "$sources" = snapshot ] || use_snapshot 1 || {
    echo "provision.sh: the snapshot archive gives no lists, back to both archives" >&2
    write_sources live
  }
}

# plant_packages <plant script>: the <name>=<version> of each package that the script installs, one a line.
plant_packages() {
  sed -n "s/^DEBIAN_FRONTEND=noninteractive apt-get .* install \('[^']*'\( '[^']*'\)*\)\$/\1/p" "$1" |
    tr ' ' '\n' | tr -d "'"
}

# check_log <socket>: fails unless a line that a program writes to the socket of the system log is in the
# journal. The process id keeps out a line of an earlier run, and _TRANSPORT=syslog keeps out a line that came
# another way. A line can reach the journal a moment later, so the read is tried 10 times, 1 second apart.
check_log() {
  if [ ! -S "$1" ]; then
    echo "provision.sh: the system log has no socket $1" >&2
    exit 1
  fi
  line="the provision script $$ checks the system log"
  logger --socket-errors=on -u "$1" -t seawall-range "$line"
  journalctl --sync
  attempt=1
  until journalctl -q -b -o cat -t seawall-range _TRANSPORT=syslog | grep -qxF "$line"; do
    if [ "$attempt" -ge 10 ]; then
      echo "provision.sh: a line written to $1 is not in the journal" >&2
      exit 1
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
}

# wait_clock <seconds>: waits until the kernel counts the clock as synchronised, which the check
# time-synchronised reads. Each boot starts without that state, and it comes with the first answer of a time
# server. When the seconds are over, the script stops, because the machine reaches no time server and the
# range cannot test its clock.
wait_clock() {
  waited=0
  until [ "$(timedatectl show --property=NTPSynchronized --value)" = yes ]; do
    if [ "$waited" -ge "$1" ]; then
      echo "provision.sh: no time server set the clock in $1 seconds. Does the network let UDP port 123 out?" >&2
      exit 1
    fi
    waited=$((waited + 1))
    sleep 1
  done
}

# clock: waits for the clock where a time daemon runs. Only a planted machine without the variant two-time-daemons
# runs none.
clock() {
  if systemctl is-active --quiet systemd-timesyncd.service; then
    step clock
    wait_clock 120
  fi
}

# Step 5 of helper/install.md: the public keys, with the forced command.
install_key() {
  file=/etc/seawall-target/login/$1/.ssh/authorized_keys
  install -o root -g "$1" -m 0640 /dev/null "$file"
  printf '%s\n' "restrict,command=\"set -f; exec /usr/local/sbin/seawall-helper ask \$SSH_ORIGINAL_COMMAND\" $2" >"$file"
}
install_keys() {
  install_key seawall-read "$SEAWALL_READ_KEY"
  install_key seawall-write "$SEAWALL_WRITE_KEY"
}

# install_helper <approvers file>: the last step of the phases full and start.
install_helper() {
  step helper
  # Step 6: the approvers file, with the range's test approver key.
  install -o root -g root -m 0644 "$1" /etc/seawall-target/approvers

  # The boot unit of the firewall tables and the drop-ins of nftables.service. The unit is only
  # enabled, not started: it runs the helper, which comes last.
  install -o root -g root -m 0644 "$stage/seawall-firewall.service" \
    /etc/systemd/system/seawall-firewall.service
  install -d -o root -g root -m 0755 /etc/systemd/system/nftables.service.d
  install -o root -g root -m 0644 "$stage/nftables-seawall.conf" \
    /etc/systemd/system/nftables.service.d/seawall.conf
  install -o root -g root -m 0644 "$stage/nftables-seawall-ruleset.conf" \
    /etc/systemd/system/nftables.service.d/00-seawall.conf
  systemctl daemon-reload
  systemctl enable seawall-firewall.service

  # A plant can take the socket of the system log away, and then no program logs.
  check_log /dev/log

  # Step 3, last: the helper binary, from the seed. Nothing writes the helper's path before.
  install -o root -g root -m 0755 "$seed/seawall-helper" /usr/local/sbin/seawall-helper
  umount "$seed"
  step "done"
  echo "seawall-range: provision done" >/dev/ttyS0 || true
}

# ---------------------------------------------------------------------------------------
# The prepared disk: the seal, and what a start does in place of the setup.

host_key=/etc/ssh/ssh_host_ed25519_key

# install_host_key: writes the host key of the seed into the files that cloud-init made. They keep their owner and
# their mode, which the plant of ssh-host-public-keys sets.
install_host_key() {
  cat "$seed/host_key" >"$host_key"
  cat "$seed/host_key.pub" >"$host_key.pub"
}

# record_modes: a line "<mode> <user id> <group id> <path>" for each folder and file outside the folders that only
# programs and packages use. A file that goes away during the search is no fault. The mode has 5 digits, because
# chmod keeps the setgid bit of a folder with fewer.
record_modes() {
  { find /boot /etc /home /root /usr/bin /usr/sbin /usr/local /var -xdev \( -type d -o -type f \) \
    -printf '%m %U %G %p\n' 2>/dev/null || true; } |
    awk '{ mode = $1; while (length(mode) < 5) mode = "0" mode; print mode substr($0, length($1) + 1) }'
}

# changed_modes <recorded> <now>: the recorded line of each path that has another line now. A path that is gone or new
# gives none.
changed_modes() {
  awk '
    { path = substr($0, length($1) + length($2) + length($3) + 4) }
    FILENAME == ARGV[1] { now[path] = $0; next }
    path in now && now[path] != $0 { print }' "$2" "$1"
}

# restore_modes <recorded>: gives each path its recorded owner and mode back. At a boot, auditd sets the modes of its
# log, and systemd-tmpfiles those of /var/log, /var/log/journal and /var/log/wtmp, which plants change.
restore_modes() {
  record_modes >"$stage/modes.now"
  changed_modes "$1" "$stage/modes.now" >"$stage/modes.changed"
  while read -r mode user group path; do
    echo "provision.sh: the boot changed $path, now again $mode $user:$group"
    chown "$user:$group" "$path"
    chmod "$mode" "$path"
  done <"$stage/modes.changed"
  rm -f "$stage/modes.now" "$stage/modes.changed"
}

# runtime_lines <plant script>: the lines that set only the running kernel, in their order: the modules, the sysctl
# values and the check of each value. scripts/tests/test_range_prepared.sh fails when a plant script has a command
# that is neither here nor on its list of commands whose result a boot keeps.
runtime_lines() {
  # shellcheck disable=SC2016 # The text of the plant script, not its value.
  sed -n -e '/^modprobe -- /p' -e '/^sysctl -q -w /p' -e '/^\[ "\$(sysctl -n /p' "$1"
}

# restart_rsyslog: after a full setup, rsyslog runs without the drop-ins of the plants, because it started before them
# and only the checks read them. A boot loads them. It would open the port of a planted machine and send the log of a
# clean one to another host. A planted rsyslog is also off at boot. So rsyslog starts again here without the drop-ins.
# A disabled rsyslog has no alias syslog.service. After a boot, syslog.socket does not start without the alias, and
# rsyslog does not start without the socket. So rsyslog is enabled while it starts.
restart_rsyslog() {
  systemctl cat rsyslog.service >/dev/null 2>&1 || return 0
  enabled=$(systemctl is-enabled rsyslog.service || true)
  mkdir -p "$stage/rsyslog.d"
  for file in /etc/rsyslog.d/zz-seawall-range-*.conf; do
    [ ! -e "$file" ] || mv "$file" "$stage/rsyslog.d/"
  done
  [ "$enabled" != disabled ] || systemctl enable rsyslog.service
  systemctl restart rsyslog.service
  [ "$enabled" != disabled ] || systemctl disable rsyslog.service
  for file in "$stage"/rsyslog.d/*.conf; do
    [ ! -e "$file" ] || mv "$file" /etc/rsyslog.d/
  done
  rmdir "$stage/rsyslog.d"
}

# wait_restarts <unit> <restarts>: waits until the planted unit that keeps restarting has restarted that often, since
# the counter starts again at each boot. A machine without the unit does not wait.
wait_restarts() {
  [ -e "/etc/systemd/system/$1" ] || return 0
  waited=0
  until [ "$(systemctl show --property=NRestarts --value "$1")" -ge "$2" ]; do
    waited=$((waited + 1))
    [ "$waited" -le 60 ] || { echo "provision.sh: $1 did not restart $2 times in 60 seconds" >&2; exit 1; }
    sleep 1
  done
}

# settle: waits for the end of the boot. A planted unit fails, so the state degraded is as good as running.
settle() {
  timeout 600 systemctl is-system-running --wait >/dev/null || true
  state=$(systemctl is-system-running || true)
  case "$state" in
    running | degraded) ;;
    *)
      echo "provision.sh: the boot did not end, the system is '$state'" >&2
      exit 1
      ;;
  esac
}

# filesystems: the mount point of each file system of the two disks, one a line. A file system that is mounted in
# several places counts once, at the place that shows its root folder. Without such a place, or with a type that the
# seal cannot clean, the script stops.
filesystems() {
  findmnt --real -rn -o MAJ:MIN,FSROOT,FSTYPE,SOURCE,TARGET | awk '
    $4 !~ /^\/dev\// || $4 ~ /^\/dev\/loop/ { next }
    $3 != "ext4" && $3 != "vfat" { print "provision.sh: the seal does not know the file system " $0 >"/dev/stderr"; bad = 1 }
    { all[$1] = $0; n++ }
    $2 == "/" && !($1 in root) { root[$1] = $5; print $5 }
    END {
      for (id in all) if (!(id in root)) { print "provision.sh: no mount shows the root of " all[id] >"/dev/stderr"; bad = 1 }
      if (!n) { print "provision.sh: no file system of a disk is mounted" >"/dev/stderr"; bad = 1 }
      exit bad
    }'
}

# search <grep argument>...: the names of the files that grep finds. No match is no fault, and any other failure is.
search() {
  found=0
  grep -rla "$@" || found=$?
  [ "$found" -le 1 ] || { echo "provision.sh: a search for keys and ids failed" >&2; return 1; }
}

# key_files <root>: each file with a private key in the file system, outside the folders of the packages.
key_files() {
  for entry in "$1"/* "$1"/.[!.]*; do
    [ "$entry" != "$1/usr" ] || entry=$1/usr/local
    if [ -L "$entry" ] || [ ! -e "$entry" ]; then continue; fi
    search -E -e '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----' "$entry" || return 1
  done
}

# remove_ids <root>: removes the keys, the journal, the seeds of random numbers and the time stamps of the timers from
# the whole file system. The second disk has a copy of /var in /mnt/seawall-disk2/var and further copies of its
# folders, so the names count and not the place. The part identity makes the keys of bind9 and of the package ssl-cert
# again. Samba and systemd make their own. Without its time stamp, a timer waits for its next date, as at a first boot.
# With one that is days old, its job would start at once.
remove_ids() {
  find "$1" -xdev -type f \( -path '*/samba/private/secrets.tdb' -o -path '*/bind/rndc.key' \
    -o -path '*/ssl/private/ssl-cert-snakeoil.key' -o -path '*/ssl/certs/ssl-cert-snakeoil.pem' \
    -o -path '*/systemd/random-seed' -o -path '*/systemd/credential.secret' -o -path '*/systemd/timers/stamp-*' \
    -o -path '*/dbus/machine-id' \) -exec rm -f {} +
  # The journal is in a folder with the id of the machine as its name.
  find "$1" -xdev -type d -path '*journal/*' | grep -E 'journal/[0-9a-f]{32}$' >"$stage/journals" || true
  while read -r folder; do rm -rf "$folder"; done <"$stage/journals"
  rm -f "$stage/journals"
}

# clean_filesystem <mount point> <id of the machine> <host key>: cleans one file system. A second mount of it shows
# also the files below the mounts of other folders. The marker has the host key: the search must find it, and later
# up.sh looks for its text in the stored disk. So each disk has a deleted file that must have left nothing.
clean_filesystem() {
  below=/run/seawall-range-below
  mkdir -p "$below"
  mount --bind "$1" "$below"
  remove_ids "$below"
  printf '%s\n' "$3" >"$below/seawall-range-marker"
  sync "$below/seawall-range-marker"
  key_files "$below" >"$stage/keys"
  if ! grep -qxF "$below/seawall-range-marker" "$stage/keys"; then
    echo "provision.sh: the search for private keys does not find the marker on $1" >&2
    exit 1
  fi
  rm "$below/seawall-range-marker"
  if grep -vxF "$below/seawall-range-marker" "$stage/keys"; then
    echo "provision.sh: a prepared disk must not have the private keys above, on $1" >&2
    exit 1
  fi
  # A log can name the id, such as a line of journald in /var/log/syslog. The file keeps its owner and its mode.
  search -F -e "$2" "$below" >"$stage/ids"
  while read -r file; do
    echo "provision.sh: the seal replaces the id of the machine in $file"
    sed "s/$2/00000000000000000000000000000000/g" "$file" >"$stage/without-id"
    cat "$stage/without-id" >"$file"
  done <"$stage/ids"
  rm -f "$stage/keys" "$stage/ids" "$stage/without-id"
  umount "$below"
}

# free_blocks <mount point>: gives the free blocks back to the host, so that the content of a deleted file is not in
# the stored disk. The journal of ext4 keeps old names of files, so the kernel first writes zeros over it
# (EXT4_IOC_CHECKPOINT with the flag ZEROOUT, from Linux 5.14 on).
free_blocks() {
  if [ "$(findmnt -n -o FSTYPE --target "$1")" = ext4 ]; then
    python3 -c 'import fcntl, os, struct, sys
fcntl.ioctl(os.open(sys.argv[1], os.O_RDONLY), 0x4004662B, struct.pack("I", 2))' "$1"
  else
    zero_free "$1"
  fi
  fstrim -v "$1"
}

# zero_free <mount point>: writes zeros over every free block of the small file system of the boot files. A block of it
# can be smaller than a cluster of the disk file, which QEMU does not give back.
zero_free() {
  # Each dd ends with an error, because the file system is full then. The kernel writes to vfat in pages of 4096 bytes
  # and refuses a page whose clusters are not all free. So the last clusters stay free after the first file, and the
  # second file takes them with writes of 512 bytes, the smallest sector.
  dd if=/dev/zero of="$1/seawall-range-zeros" bs=65536 2>/dev/null || true
  dd if=/dev/zero of="$1/seawall-range-rest" bs=512 2>/dev/null || true
  sync
  if [ "$(df -P "$1" | awk 'NR == 2 { print $4 }')" != 0 ]; then
    echo "provision.sh: $1 has free blocks without zeros: $(df -P "$1" | tail -n 1)" >&2
    exit 1
  fi
  # A full folder has no place for the second name when no cluster is free any more.
  rm -f "$1/seawall-range-zeros" "$1/seawall-range-rest"
  sync
}

# unit <name> <type> <argument> <lines of [Unit]>: writes and enables a unit that runs this script at the next boot. It
# writes to the console, where up.sh reads the last lines after a failure.
unit() {
  cat >"/etc/systemd/system/$1" <<EOF
[Unit]
Description=Seawall range: provision.sh $3
$4

[Service]
Type=$2
ExecStart=$stage/provision.sh $3
SyslogIdentifier=seawall-range
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
EOF
  systemctl enable "$1"
}

# seal: the end of the phase prepare. The disk keeps no key, no id of this machine and no seed of random numbers.
seal() {
  step seal
  if [ -e /usr/local/sbin/seawall-helper ]; then
    echo "provision.sh: a prepared disk must not have the helper" >&2
    exit 1
  fi
  id=$(cat /etc/machine-id)
  if ! printf '%s\n' "$id" | grep -Eqx '[0-9a-f]{32}'; then
    echo "provision.sh: the machine has no id" >&2
    exit 1
  fi
  # up.sh looks for this id in the stored disks.
  printf '\nseawall-range: machine id %s\n' "$id" >/dev/ttyS0
  record_modes >"$stage/modes"
  umount "$seed"
  mounts=$(filesystems)

  # The journal goes back to the memory first, because journald writes a line with the id then. Each of these services
  # writes its file again when it stops, so it stops before the file goes.
  journalctl --relinquish-var
  # The socket of the system log would start rsyslog again.
  for service in syslog.socket smbd.service nmbd.service rsyslog.service systemd-random-seed.service; do
    if systemctl is-active --quiet "$service"; then systemctl stop "$service"; fi
  done
  key=$(cat "$host_key")
  : >"$host_key"
  : >"$host_key.pub"
  # With an empty file, systemd makes a new id at the next boot and does not take that boot for the first one, which
  # would set every unit back to the default of the distribution.
  : >/etc/machine-id
  # The downloaded packages, which are installed.
  rm -f /var/cache/apt/archives/*.deb "$stage"/apt/cache/archives/*.deb
  for mount in $mounts; do clean_filesystem "$mount" "$id" "$key"; done

  unit seawall-range-identity.service oneshot identity "After=local-fs.target
Before=ssh.service named.service dovecot.service postfix.service nginx.service"
  # With the type exec, the unit counts as started while the script runs. So the script can wait for the end of the
  # boot, which waits for each unit.
  unit seawall-range-start.service exec start "Wants=network-online.target
After=network-online.target seawall-range-identity.service"
  sync
  for mount in $mounts; do free_blocks "$mount"; done
  sync
  echo "seawall-range: disk sealed" >/dev/ttyS0
  systemctl --no-block poweroff
}

# identity: the keys of this start, before a service reads them.
identity() {
  step identity
  install_host_key
  if command -v rndc-confgen >/dev/null && id bind >/dev/null 2>&1; then
    rndc-confgen -a >/dev/null
    chown bind:bind /etc/bind/rndc.key
    chmod 0640 /etc/bind/rndc.key
  fi
  if command -v make-ssl-cert >/dev/null; then
    make-ssl-cert generate-default-snakeoil --force-overwrite
  fi
  umount "$seed"
}

# after_boot: the part start.
after_boot() {
  step settle
  settle
  step keys
  install_keys
  step runtime
  { echo 'set -eu'; runtime_lines "$seed/plants.sh"; } >"$stage/runtime.sh"
  sh "$stage/runtime.sh"
  restart_rsyslog
  wait_restarts seawall-range-restart.service 6
  restore_modes "$stage/modes"
  # The machine is then as after a full setup, and its next boot is a normal one.
  systemctl disable seawall-range-identity.service seawall-range-start.service
  rm -f /etc/systemd/system/seawall-range-identity.service /etc/systemd/system/seawall-range-start.service \
    "$stage/modes" "$stage/runtime.sh"
  clock
  install_helper "$seed/approvers"
}

case "$part" in
  identity)
    identity
    exit 0
    ;;
  start)
    after_boot
    exit 0
    ;;
esac

if [ -e "$stage/rebooting" ]; then
  # The second run, after the reboot into SEAWALL_BOOT_KERNEL.
  release=$(uname -r)
  if [ "$release" != "$SEAWALL_BOOT_KERNEL" ]; then
    echo "seawall-range: booted the kernel $release, not $SEAWALL_BOOT_KERNEL" >/dev/ttyS0 || true
    exit 1
  fi
  systemctl disable seawall-range-provision.service
  rm -f "$stage/rebooting"
  mount_seed 022
  # The first run left its source list, of live or of snapshot. prefetch needs to know which.
  sources=snapshot
  if grep -q mirror+file: "$stage/apt/sources.list"; then
    sources=live
  fi
else
  step package-lists
  mount_seed 022
  # The apt sources: the dated snapshot of range/machines.toml, so that the planted and the fixed package
  # versions stay installable. Ubuntu also needs universe, where qemu-guest-agent is; Debian has it in main.
  write_apt_conf
  if [ "$SEAWALL_ROLE" != default ]; then
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
    write_sources snapshot
    cp "$stage/apt/sources.list" /etc/apt/sources.list.d/seawall-range-snapshot.list
  fi
  write_sources seed
  fetch_or_snapshot update
  # After a fallback, apt has the lists of the snapshot sources, so those stay.
  [ "$sources" = snapshot ] || write_sources live

  step packages
  # helper/install.md step 1: the packages. qemu-guest-agent answers on the admin channel that
  # range/up.sh gives the machine, and python3 serves the planted listener.
  packages="openssh-server iproute2 nftables sudo dbus qemu-guest-agent"
  [ "$SEAWALL_ROLE" = default ] || packages="$packages python3"
  # shellcheck disable=SC2086
  fetch_or_snapshot install $packages
  # The package's udev rule can have started the agent already; a start of a running unit does
  # nothing.
  systemctl start qemu-guest-agent

  if [ -n "$SEAWALL_BOOT_KERNEL" ]; then
    step kernel
    fetch_or_snapshot install "linux-image-$SEAWALL_BOOT_KERNEL"
    update-grub
    # The ids of GRUB's menu entries, as /etc/grub.d/10_linux writes them: the submenu
    # gnulinux-advanced-<device id> and its entry gnulinux-<release>-advanced-<device id>.
    ids=$(grep -o "'gnulinux-[^']*'" /boot/grub/grub.cfg | tr -d "'")
    submenu=$(printf '%s\n' "$ids" | awk 'index($0, "gnulinux-advanced-") == 1 { print; exit }')
    entry=$(printf '%s\n' "$ids" | awk -v p="gnulinux-$SEAWALL_BOOT_KERNEL-advanced-" 'index($0, p) == 1 { print; exit }')
    if [ -z "$submenu" ] || [ -z "$entry" ]; then
      echo "seawall-range: /boot/grub/grub.cfg has no menu entry of the kernel $SEAWALL_BOOT_KERNEL" >/dev/ttyS0 || true
      exit 1
    fi
    printf 'GRUB_DEFAULT="%s>%s"\n' "$submenu" "$entry" >/etc/default/grub.d/99-seawall-range.cfg
    update-grub
    cat >/etc/systemd/system/seawall-range-provision.service <<EOF
[Unit]
Description=Seawall range: provisioning after the reboot into the range kernel
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$stage/provision.sh

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable seawall-range-provision.service
    touch "$stage/rebooting"
    rebooting=1
    systemctl reboot
    exit 0
  fi
fi

step accounts
# Step 2: the two accounts of the keys, with login folders that root owns, and the accounts of the
# services, with no login.
install -d -o root -g root -m 0755 /etc/seawall-target /etc/seawall-target/login
for account in seawall-read seawall-write; do
  useradd --system --user-group --no-create-home --home-dir "/etc/seawall-target/login/$account" --shell /bin/sh --password '*' "$account"
  install -d -o root -g "$account" -m 0750 "/etc/seawall-target/login/$account" "/etc/seawall-target/login/$account/.ssh"
done
for account in seawall-check seawall-files seawall-read-ssh seawall-fix-firewall; do
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
done

# Step 4: the way in, a service for each socket.
# The folders and lock files of the firewall fix, which its service cannot make. A second run changes
# nothing. The names of the plans come before the saved states. A folder of saved states with no folder of
# the names is a fault, so no command makes the names there. No command replaces a lock file. The
# commands with -hR give the account the files of an earlier version, or of an account with another user id.
install -d -o root -g root -m 0755 /etc/seawall-target/root
install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0755 /etc/seawall-target/nftables
if [ -d /var/lib/seawall-pending/firewall ] || [ ! -d /var/lib/seawall-target/firewall ]; then
  install -d -o root -g root -m 0755 /var/lib/seawall-pending
  install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0755 /var/lib/seawall-pending/firewall
  chown -hR seawall-fix-firewall:seawall-fix-firewall /var/lib/seawall-pending/firewall
fi
install -d -o root -g root -m 0700 /var/lib/seawall-target
install -d -o seawall-fix-firewall -g seawall-fix-firewall -m 0700 /var/lib/seawall-target/firewall
for lock in /etc/seawall-target/.lock /var/lib/seawall-target/.lock; do
  (umask 077 && : >>"$lock")
  chown root:seawall-fix-firewall "$lock"
  chmod 0640 "$lock"
done
chown -hR seawall-fix-firewall:seawall-fix-firewall /etc/seawall-target/nftables /var/lib/seawall-target/firewall
# The folders of the SSH fix, which its service cannot make either. The names follow the rule above.
if [ -d /var/lib/seawall-pending/ssh ] || [ ! -d /var/lib/seawall-target/ssh ]; then
  install -d -o root -g root -m 0755 /var/lib/seawall-pending /var/lib/seawall-pending/ssh
fi
install -d -o root -g root -m 0700 /var/lib/seawall-target/ssh
for unit in seawall-check seawall-files seawall-check-root seawall-read-ssh seawall-fix-ssh seawall-fix-account seawall-fix-firewall seawall-guard-ssh seawall-guard-firewall; do
  install -o root -g root -m 0644 "$stage/$unit.socket" "$stage/$unit@.service" /etc/systemd/system/
done
install -o root -g root -m 0644 "$stage/seawall-undo-ssh@.service" "$stage/seawall-undo-firewall@.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket
# The firewall reader, which the guide installs with commands of its own.
useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin seawall-read-firewall
install -o root -g root -m 0644 "$stage/seawall-read-firewall.socket" "$stage/seawall-read-firewall@.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now seawall-read-firewall.socket

# Step 5. The disk of the phase prepare gets the host key of its setup here, so early that the key is written to the disk
# before the seal deletes it. up.sh then looks for it in the stored disk.
if [ "$SEAWALL_PHASE" = prepare ]; then
  install_host_key
else
  install_keys
fi

step plant-packages
# One download of every package that the plants install. When it fails, plants.sh downloads the packages.
packages=$(plant_packages "$seed/plants.sh")
if [ -n "$packages" ]; then
  # shellcheck disable=SC2086
  prefetch $packages
fi

step plants
# The plants of the machine's role, from range/plants.toml. The script marks its parts on the console: plant-install,
# plant-settings and plant-check. It fails when a plant did not take effect.
SEAWALL_RANGE_CONSOLE=/dev/ttyS0 sh "$seed/plants.sh"

# The fixture of the failing helper command of the case helper-fails of seawall-range-test
# (crates/range-test), on debian-planted, the planted machine of Debian 13, only: a
# dpkg status entry for the package seawall-range-broken in the state half-installed, which
# "inspect package_version" cannot read (helper/install.md). No apt or dpkg command runs after
# it, and no shipped check names the package, so the checks of the machine read as before.
if [ "$ID $VERSION_ID" = "debian 13" ] && [ "$SEAWALL_ROLE" = planted ]; then
  printf '\n%s\n' 'Package: seawall-range-broken
Status: install ok half-installed
Priority: optional
Section: misc
Maintainer: Seawall range <range@invalid>
Architecture: all
Version: 1.0
Description: Seawall range fixture: a package that dpkg left half-installed' >>/var/lib/dpkg/status
fi

if [ "$SEAWALL_PHASE" = prepare ]; then
  seal
  exit 0
fi
clock
install_helper "$stage/approvers"
