#!/bin/sh
# range/up.sh: starts the range machines on the range host and waits until each has the helper
# and both accounts installed and its plant script run. range/README.md describes the range, and
# range/machines.toml lists the images and the machines with their roles.
#
# Usage:
#   up.sh                                  start every machine of the machines file
#   up.sh --distribution <d>[,<d>...]      start the machines of these distributions of the
#                                          machines file, such as debian-13 or
#                                          debian-12,ubuntu-22.04. The first - of each is read as
#                                          a blank.
#   up.sh [--distribution <d>[,<d>...]] --planted
#                                          start only the planted machines, of these distributions or of all,
#                                          for the cases of seawall-range-test that need no other
#   up.sh --fetch [--distribution <d>[,<d>...]] [--planted]
#                                          download the images that the same start without --fetch needs, and
#                                          start nothing. It needs no helper
#   up.sh --machine <name>                 start this one machine of the machines file, such as
#                                          debian-default
#   up.sh --drift                          start the default machines, each from the newest daily build of its
#                                          image, with the current package archive
#   up.sh --prepare [--distribution <d>[,<d>...]]
#                                          make the prepared disks of the machines in <dir>/prepared/, and
#                                          leave no machine running
#   up.sh --prepared-key [--distribution <d>[,<d>...]]
#                                          print one digest of everything that can change these disks
#   up.sh --variant <name> <run folder>    restart each planted machine of the running range
#                                          whose distribution has the variant in range/plants.toml,
#                                          with the variant's plant script
#   up.sh --variant-end <run folder>       restart each machine that runs a variant with its base
#                                          plant script
# The run folder is <dir>/run of the running range.
#
# Each machine is one qemu-kvm process of this user, with user-mode networking and one
# forward from 127.0.0.1:<ssh_port> to the machine's port 22. A machine with the key address
# (127.0.0.<n>, n from 2 to 254) also gets the forwards <address>:<ssh_port> to its port 22 and
# <address>:8080 to its port 8080, so that the health check tcp_connect of the fix cases of
# seawall-range-test has a port 8080 to reach. Each machine also gets the admin channel: a virtio-serial port
# org.qemu.guest_agent.0 on the Unix socket <dir>/run/<machine>.qga of this host, where the
# guest agent that provision.sh installs answers. Only this host reaches the socket, as only
# this host reaches the forwards on 127.0.0.1. A socket path is at most 107 bytes, so up.sh
# refuses a SEAWALL_RANGE_DIR that makes one longer before it starts anything. QEMU itself answers on the
# Unix socket <dir>/run/<machine>.qmp, through which seawall-range-test reads the state of a machine after a
# failure. It needs no root.
#
# Each machine gets a plant script, the output of seawall-library plants <machine> [<variant>]
# (crates/library-tool), on its cloud-init seed as plants.sh. range/provision.sh runs it.
#
# Variables:
#   SEAWALL_RANGE_DIR       where the images and the run's files go. Required: from the
#                           environment, or else from its line in range/local.env, an
#                           untracked file that .gitignore lists. No tracked file names it.
#   SEAWALL_RANGE_TIMEOUT   seconds to wait for all started machines (default 1200)
#   SEAWALL_RANGE_LIFETIME  a fallback limit: timeout(1) stops each machine after it (default 4h)
#   SEAWALL_RANGE_MACHINES  the machines file (default range/machines.toml next to this script)
#   SEAWALL_RANGE_OVMF_CODE the UEFI firmware code (default /usr/share/edk2/ovmf/OVMF_CODE.fd, the
#                           path on RHEL and its rebuilds)
#   SEAWALL_RANGE_OVMF_VARS the UEFI variable store that each machine copies (default
#                           /usr/share/edk2/ovmf/OVMF_VARS.fd)
#   SEAWALL_RANGE_HELPER    the absolute path of an amd64 helper binary to install. When it is
#                           unset or empty, up.sh builds the helper with
#                           cargo run --locked -p xtask -- helper-build, which also writes
#                           helper/SHA256SUMS. Either way, the binary's SHA-256 must be the
#                           seawall-helper-x86_64 line of that file. A variant start and
#                           --variant-end install the run's copy of the helper instead.
#   SEAWALL_RANGE_PLANTS    the absolute path of a folder of plant scripts that seawall-library
#                           plants wrote, named <machine>.sh and <machine>.<variant>.sh, as in
#                           crates/library-tool/tests/expected/. When it is unset or empty, up.sh
#                           runs cargo run --locked -p library-tool -- plants <machine> [<variant>].
#   SEAWALL_RANGE_PREPARED  true: a full start uses the prepared disks of <dir>/prepared/. require: it also fails when
#                           a machine cannot use one. Unset, empty or false: every machine gets the full setup.
#   SEAWALL_CHECK_ALL       true, as in the daily run and a release: no prepared disk is used, whatever
#                           SEAWALL_RANGE_PREPARED says
#   SEAWALL_RANGE_OWNER     a token that a full start writes to <dir>/run/owner, when it is set.
#                           scripts/check-integration.sh sets it, to know the range that it started
#                           from another one.
#
# A full start gets the apt package lists of each image that has a codename in the machines file, with
# range/package-lists.sh, into <dir>/package-lists/, which stays for the next start. Each machine gets
# the lists of its release on its seed. A list that is missing makes the start slower and does not end it.
#
# A prepared disk holds a machine after its plants, without the helper, the keys and the values of one run. A full
# start with SEAWALL_RANGE_PREPARED puts an overlay on it in place of the setup from nothing. range/prepared.sh has
# the key of a disk, its checks and the way it is stored. A machine whose disk is missing, damaged or of another key
# gets the full setup, and a line says why. --variant-end uses the disk again. A drift start and a variant use none.
#
# With --drift, the tables [drift.<image>] of the machines file take the place of the pinned images. up.sh gets
# the published checksum file over HTTPS and boots only an image that matches it. The packages come from the
# current archive, and no package lists go on the seeds. It prints the build of each image.
#
# A full start refuses when <dir>/run/ exists. It makes <dir>/run/ under the lock <dir>/run.lock, an empty
# file that it removes at once, and refuses when that file exists. A start that gets KILL in that moment
# leaves the file. Remove it then, when no other start is running.
#
# Exit 0 when every started machine is ready, or when --variant-end finds no variant to end.
# Exit 2 on a wrong argument, with the usage. Exit 1 on any other failure. On any failure after
# a machine was started or stopped, and on HUP, INT or TERM then, it runs range/down.sh, so that
# no machine of the range stays running.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
dir=${SEAWALL_RANGE_DIR:-}
if [ -z "$dir" ] && [ -r "$here/local.env" ]; then
  dir=$(sed -n 's/^SEAWALL_RANGE_DIR=//p' "$here/local.env" | tail -n 1)
fi
wait_s=${SEAWALL_RANGE_TIMEOUT:-1200}
lifetime=${SEAWALL_RANGE_LIFETIME:-4h}
machines_file=${SEAWALL_RANGE_MACHINES:-$here/machines.toml}
ovmf_code=${SEAWALL_RANGE_OVMF_CODE:-/usr/share/edk2/ovmf/OVMF_CODE.fd}
ovmf_vars=${SEAWALL_RANGE_OVMF_VARS:-/usr/share/edk2/ovmf/OVMF_VARS.fd}
helper_var=${SEAWALL_RANGE_HELPER:-}
plants_var=${SEAWALL_RANGE_PLANTS:-}
sums=$repo/helper/SHA256SUMS
# The sockets of the way in, the services behind them and the two undo services, in helper/.
way_in_units="seawall-check.socket seawall-check@.service
  seawall-files.socket seawall-files@.service
  seawall-check-root.socket seawall-check-root@.service
  seawall-read-ssh.socket seawall-read-ssh@.service
  seawall-read-firewall.socket seawall-read-firewall@.service
  seawall-fix-ssh.socket seawall-fix-ssh@.service
  seawall-fix-account.socket seawall-fix-account@.service
  seawall-fix-firewall.socket seawall-fix-firewall@.service
  seawall-guard-ssh.socket seawall-guard-ssh@.service seawall-undo-ssh@.service
  seawall-guard-firewall.socket seawall-guard-firewall@.service seawall-undo-firewall@.service"
boot_unit=$repo/helper/seawall-firewall.service
boot_drop_in=$repo/helper/nftables-seawall.conf
ruleset_drop_in=$repo/helper/nftables-seawall-ruleset.conf
provision=$here/provision.sh
prepared_script=$here/prepared.sh
prepared_var=${SEAWALL_RANGE_PREPARED:-}
package_lists=$here/package-lists.sh
plants_file=$here/plants.toml

die() {
  echo "up.sh: $*" >&2
  exit 1
}

usage() {
  echo "usage: up.sh [[--distribution <d>[,<d>...]] [--planted] | --fetch [--distribution <d>[,<d>...]] [--planted] | --machine <name> | --drift | --prepare [--distribution <d>[,<d>...]] | --prepared-key [--distribution <d>[,<d>...]] | --variant <name> <run folder> | --variant-end <run folder>]" >&2
  exit 2
}

# ---------------------------------------------------------------------------------------
# 1. Checks before anything starts: the arguments and the files first, then this host.

mode=all
some=""
want_list=""
want_dists=""
want_machine=""
planted=""
drift=""
variant=""
run_arg=""
# prepare is disks for --prepare, key for --prepared-key, and else empty.
prepare=""
case "${1:-}" in
  --prepare) prepare=disks ;;
  --prepared-key) prepare=key ;;
esac
if [ -n "$prepare" ]; then
  shift
  case "$#:${1:-}" in
    0: | 2:--distribution) ;;
    *) usage ;;
  esac
fi
fetch=""
if [ "${1:-}" = --fetch ]; then
  fetch=yes
  shift
  case "${1:-}" in
    '' | --distribution | --planted) ;;
    *) usage ;;
  esac
fi
case "${1:-}" in
  '') [ "$#" -eq 0 ] || usage ;;
  --distribution)
    [ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ "$3" = --planted ] && planted=yes; } || usage
    some=yes
    want_list=$2
    ;;
  --planted)
    [ "$#" -eq 1 ] || usage
    planted=yes
    ;;
  --machine)
    [ "$#" -eq 2 ] && [ -n "$2" ] || usage
    want_machine=$2
    ;;
  --drift)
    [ "$#" -eq 1 ] || usage
    drift=yes
    ;;
  --variant)
    [ "$#" -eq 3 ] || usage
    printf '%s\n' "$2" | grep -Eqx '[a-z0-9][a-z0-9-]*' || usage
    mode=variant
    variant=$2
    run_arg=$3
    ;;
  --variant-end)
    [ "$#" -eq 2 ] || usage
    mode=end
    run_arg=$2
    ;;
  *) usage ;;
esac

case "$dir" in
  '') die "SEAWALL_RANGE_DIR is not set: set it in the environment or in range/local.env" ;;
  /*) ;;
  *) die "SEAWALL_RANGE_DIR must be an absolute path: $dir" ;;
esac
case "$wait_s" in
  '' | *[!0-9]*) die "SEAWALL_RANGE_TIMEOUT must be a number of seconds: $wait_s" ;;
esac
case "$lifetime" in
  '' | *[!0-9smhd]* | [!0-9]* | *[smhd]?*) die "SEAWALL_RANGE_LIFETIME must be a duration such as 900 or 4h: $lifetime" ;;
esac
# timeout(1) reads a duration of zero as no limit at all.
case "${lifetime%[smhd]}" in
  *[!0]*) ;;
  *) die "SEAWALL_RANGE_LIFETIME must be more than zero: $lifetime" ;;
esac
case "$prepared_var" in
  '' | false) prepared_var="" ;;
  true | require) ;;
  *) die "SEAWALL_RANGE_PREPARED must be true, require or false: $prepared_var" ;;
esac
# --fetch gets the image also for a prepared disk, which has only what differs from the image.
if [ "$mode" != all ] || [ -n "$drift" ] || [ -n "$prepare$fetch" ]; then
  prepared_var=""
elif [ -n "$prepared_var" ] && [ "${SEAWALL_CHECK_ALL:-}" = true ]; then
  [ "$prepared_var" != require ] || die "SEAWALL_RANGE_PREPARED=require does not go with SEAWALL_CHECK_ALL=true"
  echo "up.sh: SEAWALL_CHECK_ALL is true, so every machine gets the full setup"
  prepared_var=""
fi
case "$plants_var" in
  '' | /*) ;;
  *) die "SEAWALL_RANGE_PLANTS must be an absolute path: $plants_var" ;;
esac
[ -z "$plants_var" ] || [ -d "$plants_var" ] || die "SEAWALL_RANGE_PLANTS is not a folder: $plants_var"
# cargo runs in the repository, so the machines file it reads must not depend on this folder.
case "$machines_file" in
  /*) ;;
  *) machines_file=$(pwd)/$machines_file ;;
esac
for f in "$machines_file" "$here/scope.toml" "$plants_file"; do
  [ -r "$f" ] || die "$f is missing"
done
run=$dir/run
if [ "$mode" != all ]; then
  [ "${run_arg%/}" = "$run" ] || die "the run folder must be $run, not $run_arg"
  [ -f "$run/machines" ] || die "$run is not the folder of a running range: it has no machines file"
fi

# Read the machines file. Each line is a comment, a blank line, a table header or one
# "key = value". The result is one "<table> <key> <value>" line per value, with the quotes
# of a string removed. The table of the n-th [[machine]] is "machine.<n>".
conf=$(awk '
  /^[ \t]*(#.*)?$/ { next }
  /^\[defaults\]$/ { table = "defaults"; next }
  /^\[(image|drift)\.[a-z0-9-]+\]$/ { table = substr($0, 2, length($0) - 2); next }
  /^\[\[machine\]\]$/ { m++; table = "machine." m; next }
  /^[a-z0-9_]+ = ("[^"\\]*"|[0-9]+|true|false)$/ {
    if (table == "") { print "line " NR " comes before the first table" > "/dev/stderr"; exit 1 }
    key = $1; value = substr($0, length(key) + 4)
    if (value ~ /^"/) value = substr(value, 2, length(value) - 2)
    print table, key, value
    next
  }
  { print "line " NR " is not a table header or a key = value line: " $0 > "/dev/stderr"; exit 1 }
' "$machines_file") || die "$machines_file is not in the flat format that up.sh reads"

# get_optional <table> <key>: the value, or nothing when the key is missing.
get_optional() {
  printf '%s\n' "$conf" | awk -v t="$1" -v k="$2" '
    $1 == t && $2 == k { sub(/^[^ ]+ [^ ]+ /, ""); print; exit }'
}

# get <table> <key>: the value, or exit 1 with the missing key.
get() {
  v=$(printf '%s\n' "$conf" | awk -v t="$1" -v k="$2" '
    $1 == t && $2 == k { sub(/^[^ ]+ [^ ]+ /, ""); print; found = 1; exit }
    END { exit !found }') || die "$machines_file has no $2 in [$1]"
  printf '%s\n' "$v"
}

# check <value> <pattern> <what>: the whole value must match the extended regular expression.
check() {
  printf '%s\n' "$1" | grep -Eqx "$2" || die "$machines_file: $3 is not valid: $1"
}

memory=$(get defaults memory_mib)
cpus=$(get defaults cpus)
disk=$(get defaults disk_gib)
check "$memory" '[1-9][0-9]*' memory_mib
check "$cpus" '[1-9][0-9]*' cpus
check "$disk" '[1-9][0-9]*' disk_gib

all_machines=$(printf '%s\n' "$conf" | awk '$1 ~ /^machine\./ && $2 == "name" { print $1 }')
[ -n "$all_machines" ] || die "$machines_file lists no [[machine]]"
names=""
ports=""
addresses=""
for m in $all_machines; do
  name=$(get "$m" name)
  check "$name" '[a-z][a-z0-9-]{0,30}' "the name of $m"
  case " $names " in *" $name "*) die "$machines_file: machine $name appears twice" ;; esac
  for key in $(printf '%s\n' "$conf" | awk -v t="$m" '$1 == t { print $2 }'); do
    case "$key" in
      name | image | distribution | role | ssh_port | address | second_disk | boot_kernel) ;;
      *) die "$machines_file: machine $name has the unknown key $key" ;;
    esac
  done
  port=$(get "$m" ssh_port)
  check "$port" '[1-9][0-9]{3,4}' "ssh_port of $name"
  [ "$port" -le 65535 ] || die "$machines_file: ssh_port of $name is above 65535: $port"
  case " $ports " in *" $port "*) die "$machines_file: port $port appears twice" ;; esac
  check "$(get "$m" image)" '[a-z0-9-]+' "image of $name"
  check "$(get "$m" distribution)" '[a-z]+ [0-9.]+' "distribution of $name"
  check "$(get "$m" role)" 'default|clean|planted' "role of $name"
  second_disk=$(get_optional "$m" second_disk)
  [ -z "$second_disk" ] || check "$second_disk" 'true|false' "second_disk of $name"
  boot_kernel=$(get_optional "$m" boot_kernel)
  [ -z "$boot_kernel" ] || check "$boot_kernel" '[0-9][A-Za-z0-9.+~-]*' "boot_kernel of $name"
  address=$(get_optional "$m" address)
  if [ -n "$address" ]; then
    check "$address" '127\.0\.0\.([2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])' "address of $name"
    case " $addresses " in *" $address "*) die "$machines_file: address $address appears twice" ;; esac
    addresses="$addresses $address"
  fi
  # The admin channel's socket: sun_path holds 108 bytes with the closing NUL. The path of the QMP
  # socket <machine>.qmp is as long.
  socket_bytes=$(printf '%s' "$dir/run/$name.qga" | wc -c | tr -d ' ')
  [ "$socket_bytes" -le 107 ] ||
    die "the admin channel socket $dir/run/$name.qga is $socket_bytes bytes, over the 107 bytes of a Unix socket path: use a shorter SEAWALL_RANGE_DIR"
  names="$names $name"
  ports="$ports $port"
done

# The keys of every image, also of one that no machine of this start has. up.sh reads only the names of the
# advisory pins, planted_source and those after it: seawall-library advisories-fixture checks their values.
image_keys=$(printf '%s\n' "$conf" | awk '$1 ~ /^image\./ { print $1, $2 }')
while read -r image key; do
  case "$key" in
    "" | url | sha256 | planted_package | planted_version | fixed_version | apt_snapshot | codename) ;;
    planted_source | advisory_ids | kernel_fixed_version | kernel_advisory_ids | boot_kernel_old) ;;
    *) die "$machines_file: [$image] has the unknown key $key" ;;
  esac
done <<EOF
$image_keys
EOF

# The same for the drift tables, each of which belongs to an image.
drift_keys=$(printf '%s\n' "$conf" | awk '$1 ~ /^drift\./ { print $1, $2 }')
while read -r table key; do
  case "$key" in
    "") continue ;;
    url | sums_url | build_url) ;;
    *) die "$machines_file: [$table] has the unknown key $key" ;;
  esac
  [ -n "$(get_optional "image.${table#drift.}" url)" ] || die "$machines_file: [$table] has no [image.${table#drift.}]"
done <<EOF
$drift_keys
EOF

# distributions_of <list> <known>: one line per entry of the comma-separated list, with its first -
# as a blank. The status is 1 when an entry is empty, is given twice or is no line of <known>.
distributions_of() {
  taken=""
  rest=$1,
  while [ -n "$rest" ]; do
    entry=${rest%%,*}
    rest=${rest#*,}
    case "$entry" in
      '' | *[!a-z0-9.-]*)
        echo "up.sh: not a distribution: '$entry'" >&2
        return 1
        ;;
    esac
    case ",$taken," in
      *",$entry,"*)
        echo "up.sh: the distribution $entry is given twice" >&2
        return 1
        ;;
    esac
    taken=$taken,$entry
    name=$(printf '%s\n' "$entry" | sed 's/-/ /')
    if ! printf '%s\n' "$2" | grep -qxF -e "$name"; then
      echo "up.sh: no machine has the distribution $entry" >&2
      return 1
    fi
    printf '%s\n' "$name"
  done
}

if [ -n "$some" ]; then
  known=$(for m in $all_machines; do get "$m" distribution; done)
  want_dists=$(distributions_of "$want_list" "$known") || usage
fi

# The scope file must list the same targets, by name and port, as the machines file, because
# step 6 fills in its host keys from the machines of a run.
want_targets=$(for m in $all_machines; do printf '%s %s\n' "$(get "$m" name)" "$(get "$m" ssh_port)"; done | sort)
got_targets=$(awk '
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^port = [0-9]+$/ { print name, $3 }
' "$here/scope.toml" | sort)
[ "$want_targets" = "$got_targets" ] ||
  die "$here/scope.toml does not list the same names and ports as $machines_file"

# table_of <name>: the table of the machine with that name, or exit 1.
table_of() {
  for t in $all_machines; do
    if [ "$(get "$t" name)" = "$1" ]; then
      printf '%s\n' "$t"
      return 0
    fi
  done
  die "$machines_file has no machine $1"
}

only=""
if [ -n "$want_machine" ]; then
  only=$(table_of "$want_machine") || usage
fi

# variant_distributions <variant>: one line per distribution of the plants of that variant in
# range/plants.toml, or "*" for a plant that names no distribution and so applies to each.
variant_distributions() {
  awk -v v="$1" '
    function flush() {
      if (inplant && var == v) {
        if (dists == "") print "*"
        else { n = split(dists, d, "\""); for (i = 2; i <= n; i += 2) print d[i] }
      }
      var = ""; dists = ""
    }
    /^\[\[plant\]\]$/ { flush(); inplant = 1; next }
    /^variant = "[^"]*"$/ { var = $0; sub(/^variant = "/, "", var); sub(/"$/, "", var) }
    /^distributions = \[.*\]$/ { dists = $0; sub(/^distributions = /, "", dists) }
    END { flush() }
  ' "$plants_file"
}

# in_start <distribution> <role>: whether a full start without --machine has the machines of that distribution
# and role.
in_start() {
  [ -z "$drift" ] || [ "$2" = default ] || return 1
  [ -z "$planted" ] || [ "$2" = planted ] || return 1
  [ -z "$some" ] || printf '%s\n' "$want_dists" | grep -qxF -e "$1"
}

# The machines of this start: every machine, those of the chosen distributions or role, the one chosen
# machine, the default machines for --drift, or the machines of the running range that a variant restarts.
machines=""
case "$mode" in
  all)
    for m in ${only:-$all_machines}; do
      if in_start "$(get "$m" distribution)" "$(get "$m" role)"; then
        machines="$machines $m"
      fi
    done
    ;;
  variant)
    for f in "$run"/*.variant; do
      [ ! -f "$f" ] || die "the variant $(cat "$f") runs on $(basename "$f" .variant): run up.sh --variant-end $run first"
    done
    dists=$(variant_distributions "$variant")
    [ -n "$dists" ] || die "range/plants.toml has no plant of the variant $variant"
    while read -r name; do
      [ -n "$name" ] || continue
      m=$(table_of "$name")
      [ "$(get "$m" role)" = planted ] || continue
      if printf '%s\n' "$dists" | grep -qxF -e '*' -e "$(get "$m" distribution)"; then
        machines="$machines $m"
      fi
    done <"$run/machines"
    [ -n "$machines" ] || die "no planted machine of $run has a distribution of the variant $variant"
    ;;
  end)
    for f in "$run"/*.variant; do
      [ -f "$f" ] || continue
      machines="$machines $(table_of "$(basename "$f" .variant)")"
    done
    if [ -z "$machines" ]; then
      echo "up.sh: no variant runs in $run, nothing to end"
      exit 0
    fi
    ;;
esac

# A machine with a boot_kernel reboots inside its setup, so it has no prepared disk.
if [ -n "$prepare" ]; then
  rest=$machines
  machines=""
  for m in $rest; do
    if [ -n "$(get_optional "$m" boot_kernel)" ]; then
      echo "up.sh: $(get "$m" name) has a boot_kernel, so it gets no prepared disk" >&2
    else
      machines="$machines $m"
    fi
  done
  [ -n "$machines" ] || die "no machine of this start can have a prepared disk"
fi

images=""
for m in $machines; do
  image=$(get "$m" image)
  case " $images " in *" $image "*) ;; *) images="$images $image" ;; esac
done
if [ -n "$drift" ]; then
  [ -n "$machines" ] || die "$machines_file has no machine with the role default"
  for image in $images; do
    for key in url sums_url build_url; do
      check "$(get "drift.$image" "$key")" 'https://[A-Za-z0-9./_+-]+' "$key of drift.$image"
    done
  done
fi

# The checks of this host. The digest of --prepared-key needs no machine.
[ "$prepare" = key ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || die "/dev/kvm is not readable and writable for $(id -un)"
if [ -x /usr/libexec/qemu-kvm ]; then
  qemu=/usr/libexec/qemu-kvm
elif command -v qemu-system-x86_64 >/dev/null 2>&1; then
  qemu=$(command -v qemu-system-x86_64)
else
  die "qemu-kvm is missing: neither /usr/libexec/qemu-kvm nor qemu-system-x86_64 on PATH"
fi
tools="qemu-img mkfs.vfat mcopy ssh-keygen ssh curl sha256sum ss setsid timeout base64"
# cargo builds the helper of a full start when SEAWALL_RANGE_HELPER names none. It writes the
# plant scripts of a full or variant start when SEAWALL_RANGE_PLANTS names no folder of them. A
# variant start installs the run's copy of the helper, and --variant-end reuses the run's plant
# scripts, so --variant-end never needs cargo.
# A prepared disk holds no helper.
[ "$prepare" != key ] || tools="sha256sum"
case $mode in
  all)
    if { [ -z "$helper_var" ] && [ -z "$prepare" ]; } || [ -z "$plants_var" ]; then
      tools="$tools cargo"
    fi
    ;;
  variant)
    [ -n "$plants_var" ] || tools="$tools cargo"
    ;;
esac
[ -z "$drift" ] || tools="$tools sha512sum"
for tool in $tools; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is missing"
done

# has_loader: whether QEMU has the device loader. QEMU of RHEL and its rebuilds has none and refuses to start
# with it. A QEMU that fails or hangs here counts as one without the device.
has_loader() {
  devices=$(timeout 10 "$qemu" -device help 2>/dev/null </dev/null) || return 1
  case "$devices" in
    *'name "loader"'*) return 0 ;;
    *) return 1 ;;
  esac
}
loader=""
if has_loader; then
  loader=yes
else
  echo "up.sh: $qemu lists no device loader: a machine can hang after a restart when the UEFI firmware lacks the edk2 fix e4f99a85" >&2
fi
for f in "$ovmf_code" "$ovmf_vars" "$boot_unit" "$boot_drop_in" "$ruleset_drop_in" "$provision" "$package_lists" "$prepared_script"; do
  [ -r "$f" ] || die "$f is missing"
done
for unit in $way_in_units; do
  [ -r "$repo/helper/$unit" ] || die "$repo/helper/$unit is missing"
done

# check_helper <binary>: dies unless the SHA-256 of the binary is the amd64 line of helper/SHA256SUMS, which
# the gateway of this tree expects.
check_helper() {
  [ -r "$sums" ] || die "$sums is missing: run cargo run --locked -p xtask -- helper-build"
  want_sum=$(awk '$2 == "seawall-helper-x86_64" { print $1; exit }' "$sums")
  printf '%s\n' "$want_sum" | grep -Eqx '[0-9a-f]{64}' ||
    die "$sums has no seawall-helper-x86_64 line"
  got_sum=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got_sum" = "$want_sum" ] ||
    die "the helper $1 has SHA-256 $got_sum, helper/SHA256SUMS says $want_sum"
}

# The helper: the binary that SEAWALL_RANGE_HELPER names, or else the amd64 build of this
# tree, or for a variant the copy of the running range. A prepared disk and --fetch need none. The
# build is of both architectures, because only that writes helper/SHA256SUMS.
helper=""
if [ -n "$prepare$fetch" ]; then
  :
elif [ "$mode" != all ]; then
  helper=$run/seawall-helper
  [ -f "$helper" ] || die "$run has no copy of the helper"
elif [ -n "$helper_var" ]; then
  case "$helper_var" in
    /*) ;;
    *) die "SEAWALL_RANGE_HELPER must be an absolute path: $helper_var" ;;
  esac
  [ -f "$helper_var" ] && [ -r "$helper_var" ] ||
    die "SEAWALL_RANGE_HELPER is not a readable regular file: $helper_var"
  helper=$helper_var
else
  echo "up.sh: building the helper"
  (cd "$repo" && cargo run --locked -p xtask -- helper-build) ||
    die "the helper build failed"
  helper=$repo/target/helper/seawall-helper-x86_64
fi
[ -n "$prepare$fetch" ] || check_helper "$helper"

# small_file <url>: prints a small published file. A stalled call ends after 60 seconds.
small_file() {
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 10 --max-time 60 "$1"
}

# published_sum <file name>: reads a checksum file and prints the checksum of the one line with that name, 64 or
# 128 hex digits. A * can stand before the name. The status is 1 without such a line and with two of them.
published_sum() {
  awk -v name="$1" '
    NF == 2 && ($2 == name || $2 == "*" name) { sum = $1; lines++ }
    END { if (lines == 1) print sum }' | grep -Ex '[0-9a-f]{64}|[0-9a-f]{128}'
}

# build_id: reads the file of a build and prints its id: the first "version" of Debian, such as 20261229-2707, or
# the serial of Ubuntu, such as 20261215. It prints unknown when the file has neither.
build_id() {
  id=$(sed -n -e 's/^ *"version": "\([0-9]\{8\}-[0-9]\{1,\}\)",\{0,1\}$/\1/p' \
    -e 's/^serial=\([0-9]\{8\}[0-9.]*\)$/\1/p' | head -n 1)
  printf '%s\n' "${id:-unknown}"
}

# pin_drift <image>: puts the newest daily build in the place of the pinned image in conf: its URL, its published
# checksum and its build id, with an empty apt_snapshot and no codename. So the machines read the current archive
# and get no package lists. Without a build id the start goes on, because the checksum names the build too.
pin_drift() {
  drift_url=$(get "drift.$1" url)
  drift_sums=$(small_file "$(get "drift.$1" sums_url)") || die "the checksum file of drift.$1 cannot be fetched"
  drift_sum=$(printf '%s\n' "$drift_sums" | published_sum "${drift_url##*/}") ||
    die "the checksum file of drift.$1 has no single valid line for ${drift_url##*/}"
  drift_build=$(small_file "$(get "drift.$1" build_url)") || drift_build=""
  drift_build=$(printf '%s\n' "$drift_build" | build_id)
  conf=$(printf '%s\n' "$conf" | awk -v t="image.$1" -v url="$drift_url" -v sum="$drift_sum" -v build="$drift_build" '
    $1 == t && ($2 == "url" || $2 == "sha256" || $2 == "apt_snapshot" || $2 == "codename" || $2 == "build") { next }
    { print }
    END { print t, "url", url; print t, "sha256", sum; print t, "apt_snapshot", ""; print t, "build", build }')
}

sum_form='[0-9a-f]{64}'
snapshot_form='[0-9]{8}T[0-9]{6}Z'
if [ -n "$drift" ]; then
  sum_form='[0-9a-f]{64}|[0-9a-f]{128}'
  snapshot_form=''
  for image in $images; do
    pin_drift "$image"
  done
fi
for image in $images; do
  check "$(get "image.$image" url)" 'https://[A-Za-z0-9./_+-]+' "url of image.$image"
  check "$(get "image.$image" sha256)" "$sum_form" "sha256 of image.$image"
  check "$(get "image.$image" apt_snapshot)" "$snapshot_form" "apt_snapshot of image.$image"
  codename=$(get_optional "image.$image" codename)
  [ -z "$codename" ] || check "$codename" '[a-z]+' "codename of image.$image"
done

# image_file <image>: the local copy, named after the image and its checksum, so that a new
# pin of the same URL gets a new file.
image_file() {
  printf '%s/images/%s-%s.qcow2\n' "$dir" "$1" "$(get "image.$1" sha256 | cut -c1-12)"
}

# lists_name <table>: the folder in <dir>/package-lists/ with the package lists of the machine,
# <id>-<codename>-<snapshot>, or nothing when its image has no codename.
lists_name() {
  lists_image=image.$(get "$1" image)
  lists_codename=$(get_optional "$lists_image" codename)
  if [ -n "$lists_codename" ]; then
    lists_id=$(get "$1" distribution)
    printf '%s-%s-%s\n' "${lists_id%% *}" "$lists_codename" "$(get "$lists_image" apt_snapshot)"
  fi
}

# get_lists: runs package-lists.sh once for each folder of lists_name of this start, all within the same
# 300 seconds. Each run gets an equal share of the time left, so a release with a slow archive leaves time
# for the ones after it. A failure is a line and does not end the start.
get_lists() {
  lists_end=$(($(date +%s) + 300))
  lists_all=""
  for m in $machines; do
    lists=$(lists_name "$m")
    [ -n "$lists" ] || continue
    case " $lists_all " in *" $lists "*) ;; *) lists_all="$lists_all $lists" ;; esac
  done
  # shellcheck disable=SC2086
  set -- $lists_all
  while [ "$#" -gt 0 ]; do
    rest=${1#*-}
    now=$(date +%s)
    "$package_lists" "${1%%-*}" "${rest%%-*}" "${rest#*-}" "$dir/package-lists/$1" \
      "$((now + (lists_end - now) / $#))" ||
      echo "up.sh: package-lists.sh failed for $1, the machines read the snapshot archive" >&2
    shift
  done
}

# fetch_plants <name> <variant or empty> <file>: the plant script of the machine, from
# SEAWALL_RANGE_PLANTS or from seawall-library plants. It must start with #!/bin/sh.
fetch_plants() {
  if [ -n "$plants_var" ]; then
    src=$plants_var/$1${2:+.$2}.sh
    [ -f "$src" ] || die "SEAWALL_RANGE_PLANTS has no plant script $src"
    cp "$src" "$3"
  else
    (cd "$repo" && SEAWALL_RANGE_MACHINES=$machines_file cargo run --locked -q -p library-tool -- plants "$1" ${2:+"$2"}) >"$3" ||
      die "seawall-library plants $1 ${2:-} failed"
  fi
  [ "$(head -n 1 "$3")" = '#!/bin/sh' ] || die "the plant script of $1 does not start with #!/bin/sh: $3"
}

# shellcheck source=range/prepared.sh
. "$prepared_script"

if [ "$prepare" = key ]; then
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/seawall-range-key.XXXXXX") || die "cannot make a folder for the plant scripts"
  trap 'rm -rf "$scratch"' EXIT
  trap 'exit 1' HUP INT TERM
  : >"$scratch/keys"
  for m in $machines; do
    fetch_plants "$(get "$m" name)" "" "$scratch/plants.sh"
    key=$(prepared_key "$m" "$scratch/plants.sh") || die "the key of $(get "$m" name) cannot be made"
    printf '%s %s\n' "$(get "$m" name)" "$key" >>"$scratch/keys"
  done
  sum_of "$scratch/keys" || die "the digest of the keys cannot be made"
  exit 0
fi

if [ "$mode" = all ] && [ -z "$fetch" ]; then
  [ ! -e "$run" ] || die "$run exists from an earlier run, live or not: run range/down.sh first"
  [ ! -e "$run.lock" ] || die "$run.lock exists: another start may hold it, remove it only when no other start is running"
  for m in $machines; do
    port=$(get "$m" ssh_port)
    if [ -n "$(ss -Hltn "sport = :$port")" ]; then
      die "port $port is in use on this host"
    fi
  done
  # The forwards on a machine's address: a listener on that address or on a wildcard address
  # holds the port.
  for m in $machines; do
    address=$(get_optional "$m" address)
    [ -n "$address" ] || continue
    for port in "$(get "$m" ssh_port)" 8080; do
      if ss -Hltn "sport = :$port" | awk -v a="$address" -v p="$port" '
        $4 == a ":" p || $4 == "0.0.0.0:" p || $4 == "*:" p || $4 == "[::]:" p { found = 1 }
        END { exit !found }'; then
        die "port $port of $address is in use on this host"
      fi
    done
  done
fi

# ---------------------------------------------------------------------------------------
# 2. The images: downloaded once, checked on every start of the range.

# download_image <url> <file>. For a drift image, a stalled download ends too.
download_image() {
  if [ -n "$drift" ]; then
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 10 \
      --speed-limit 1024 --speed-time 60 -o "$2" "$1"
  else
    curl -fsSL --retry 3 -o "$2" "$1"
  fi
}

# fetch_image <image>: downloads the image unless its file is there, and checks the file. When the checksum is
# another one, it removes the file, says why in mismatch and returns 1. It runs as a condition, where set -e is
# off, so each command that must work ends the script itself.
fetch_image() {
  url=$(get "image.$1" url)
  sum=$(get "image.$1" sha256)
  file=$(image_file "$1")
  if [ ! -f "$file" ]; then
    echo "up.sh: downloading $url"
    rm -f "$file.part"
    if ! download_image "$url" "$file.part"; then
      rm -f "$file.part"
      [ -z "$drift" ] || die "the download of drift.$1 failed"
      die "the download of image.$1 failed: a dated build can leave the mirror, see range/README.md"
    fi
    mv "$file.part" "$file" || die "cannot make $file"
  fi
  if [ "${#sum}" -eq 128 ]; then
    got=$(sha512sum "$file" | cut -d' ' -f1)
  else
    got=$(sha256sum "$file" | cut -d' ' -f1)
  fi
  [ "$got" != "$sum" ] || return 0
  rm -f "$file"
  mismatch="image.$1 has SHA-$((${#sum} * 4)) $got, not $sum: the file is removed"
  return 1
}

# get_image <image>: the image file of this start, checked. The folder of a daily build can move to the next build
# between the download of its checksum file and that of its image, so a drift image gets three tries, each with a
# new checksum and a new build id.
get_image() {
  try=1
  until fetch_image "$1"; do
    [ -n "$drift" ] && [ "$try" -lt 3 ] || die "$mismatch"
    echo "up.sh: $mismatch, trying again" >&2
    try=$((try + 1))
    pin_drift "$1"
  done
  [ -z "$drift" ] ||
    echo "up.sh: the drift image $1 is build $(get "image.$1" build), checksum $(get "image.$1" sha256 | cut -c1-12)"
}

if [ "$mode" = all ]; then
  mkdir -p "$dir/images"
  for image in $images; do
    get_image "$image"
  done
else
  for image in $images; do
    [ -f "$(image_file "$image")" ] || die "the image file of image.$image is missing"
  done
fi

[ -z "$fetch" ] || exit 0

# ---------------------------------------------------------------------------------------
# 3. The run's keys and plant scripts. From the first change to the range on, any failure, HUP,
# INT or TERM runs down.sh.

armed=0
# claim_run: takes the lock run.lock, makes run/, which must not exist, and marks it with the owner before
# anything starts. The shell makes the lock itself: with noclobber it opens the file with O_EXCL, so only one
# of two starts gets it. The exit code of mkdir is no lock: the mkdir of uutils coreutils 0.10.0 can exit 0
# in two calls at the same time. The holder removes the lock at once. From then on, run/ itself stops every
# other start. A signal waits until it is known what this start made. mkdir ignores the signals, because a
# signal to the whole process group could end it after it made run/. A signal can end the first rm too, so the
# second one ignores them. The command is true and not ":", because a failed redirection of ":" ends a POSIX sh.
claim_run() {
  locked=0
  unlocked=0
  signalled=0
  trap 'signalled=1' HUP INT TERM
  set -C
  if { true >"$run.lock"; }; then
    locked=1
  fi
  set +C
  if [ "$locked" = 1 ]; then
    if [ ! -e "$run" ] && [ ! -L "$run" ] && (trap '' HUP INT TERM && exec mkdir -m 0700 "$run"); then
      armed=1
    fi
    if rm -f "$run.lock" || { trap '' HUP INT TERM && rm -f "$run.lock"; }; then
      unlocked=1
    fi
  fi
  trap 'exit 1' HUP INT TERM
  [ "$signalled" = 0 ] || exit 1
  [ "$locked" = 1 ] || die "$run.lock exists or cannot be made: another start may hold it, remove it only when no other start is running"
  [ "$unlocked" = 1 ] || die "$run.lock cannot be removed: remove it before the next start"
  [ "$armed" = 1 ] || die "$run exists or cannot be made: another range may run there, run range/down.sh first"
  if [ -n "${SEAWALL_RANGE_OWNER:-}" ]; then
    printf '%s\n' "$SEAWALL_RANGE_OWNER" >"$run/owner"
  fi
}
on_exit() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ "$rc" -ne 0 ] && [ "$armed" = 1 ]; then
    echo "up.sh: stopping the range" >&2
    SEAWALL_RANGE_DIR=$dir "$here/down.sh" >&2 ||
      echo "up.sh: down.sh failed: look for qemu-kvm processes of $(id -un)" >&2
    echo "up.sh: the console and QEMU logs are in $dir/logs/" >&2
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 1' HUP INT TERM
umask 077

if [ "$prepare" = disks ]; then
  # No key of a run. start_machine makes a host key for each machine, which no later start uses.
  claim_run
  for m in $machines; do
    name=$(get "$m" name)
    fetch_plants "$name" "" "$run/$name.plants.sh"
    printf '%s\n' "$name" >>"$run/machines"
  done
  get_lists
elif [ "$mode" = all ]; then
  claim_run
  ssh-keygen -q -t ed25519 -N '' -C seawall-read -f "$run/read_key"
  ssh-keygen -q -t ed25519 -N '' -C seawall-write -f "$run/write_key"
  # The range's test approver key, without a passphrase, and its two approvers files: the tool's
  # side, "<key id> <user> <key type> <base64 public key>", and the targets' side, "<key id> <key
  # type> <base64 public key> <comment>", which provision.sh installs as
  # /etc/seawall-target/approvers.
  ssh-keygen -q -t ed25519 -N '' -C range-approver -f "$run/approver_ed25519"
  approver_key=$(cut -d' ' -f1,2 "$run/approver_ed25519.pub")
  printf 'range-approver %s %s\n' "$(id -un)" "$approver_key" >"$run/approvers"
  printf 'range-approver %s range-approver\n' "$approver_key" >"$run/approvers.target"
  : >"$run/known_hosts"
  # A variant start reuses the helper that this start checked.
  cp "$helper" "$run/seawall-helper"
  for m in $machines; do
    name=$(get "$m" name)
    fetch_plants "$name" "" "$run/$name.plants.sh"
    printf '%s\n' "$name" >>"$run/machines"
  done
  # <name>.prepared marks a machine that starts from its prepared disk.
  full=""
  for m in $machines; do
    name=$(get "$m" name)
    if [ -z "$prepared_var" ]; then
      full=yes
      continue
    fi
    fault=$(prepared_fault "$m" "$run/$name.plants.sh") || fault="its check failed"
    if [ -z "$fault" ]; then
      : >"$run/$name.prepared"
      echo "up.sh: $name starts from its prepared disk"
    elif [ "$prepared_var" = require ]; then
      die "$name has no prepared disk that fits: $fault"
    else
      full=yes
      echo "up.sh: $name gets the full setup, because it has no prepared disk that fits: $fault"
    fi
  done
  [ -z "$full" ] || get_lists
elif [ "$mode" = variant ]; then
  # Every script before any machine stops.
  for m in $machines; do
    name=$(get "$m" name)
    fetch_plants "$name" "$variant" "$run/$name.$variant.plants.sh"
  done
  # A variant gets the full setup. When its machine started from a prepared disk, no start got the package lists yet.
  for m in $machines; do
    [ ! -e "$run/$(get "$m" name).prepared" ] || { get_lists; break; }
  done
else
  for m in $machines; do
    name=$(get "$m" name)
    [ -f "$run/$name.plants.sh" ] || die "$run has no base plant script of $name"
  done
fi

b64() {
  base64 <"$1" | tr -d '\n'
}

# write_file <name> <mode> <source>: an entry of write_files, for /var/lib/seawall-range/<name>.
write_file() {
  echo "  - path: /var/lib/seawall-range/$1"
  echo '    owner: root:root'
  echo "    permissions: '$2'"
  echo '    encoding: b64'
  echo "    content: $(b64 "$3")"
}

# ---------------------------------------------------------------------------------------
# 4. Seed, disks and start.

# log_stem <name> <log suffix>: the name of a start's logs without its ending: <name><log suffix>,
# or with .2, .3 and so on added when an earlier start of the run has a log of that name.
log_stem() {
  stem=$1$2
  n=1
  while [ -e "$run/$stem.console" ] || [ -e "$run/$stem.qemu.log" ]; do
    n=$((n + 1))
    stem=$1$2.$n
  done
  printf '%s\n' "$stem"
}

# copy_lists <seed> <folder>: puts the package lists on the seed as the folder lists. A failure is a line and
# does not end the start: apt in the machine refuses a cut list, and provision.sh then reads the snapshot.
copy_lists() {
  mcopy -s -i "$1" "$2" ::lists ||
    echo "up.sh: the package lists did not fit or were not found, the machine reads the snapshot archive: $2" >&2
}

# start_machine <table> <plant script> <log suffix> [<phase>]: writes the machine's seed and disks and
# starts it. The phase is full, the default, for the whole setup, prepare for the setup of a prepared disk, or start for
# a start from one. The console and QEMU logs are <stem>.console and <stem>.qemu.log, with the stem of
# log_stem, and <name>.console-file names the console file for wait_ready.
start_machine() {
  m=$1
  phase=${4:-full}
  name=$(get "$m" name)
  port=$(get "$m" ssh_port)
  image=$(get "$m" image)
  role=$(get "$m" role)
  logs=$run/$(log_stem "$name" "$3")
  console=$logs.console
  forwards="hostfwd=tcp:127.0.0.1:$port-:22"
  address=$(get_optional "$m" address)
  if [ -n "$address" ]; then
    forwards="$forwards,hostfwd=tcp:$address:$port-:22,hostfwd=tcp:$address:8080-:8080"
  fi

  if [ ! -f "$run/$name.host_key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C "$name" -f "$run/$name.host_key"
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$run/$name.host_key.pub")" >>"$run/known_hosts"
  fi
  # A prepared disk gets no key of a run.
  {
    printf "SEAWALL_PHASE='%s'\n" "$phase"
    printf "SEAWALL_ROLE='%s'\n" "$role"
    printf "SEAWALL_BOOT_KERNEL='%s'\n" "$(get_optional "$m" boot_kernel)"
    printf "SEAWALL_APT_SNAPSHOT='%s'\n" "$(get "image.$image" apt_snapshot)"
    if [ "$phase" != prepare ]; then
      printf "SEAWALL_READ_KEY='%s seawall-read'\n" "$(cut -d' ' -f1,2 "$run/read_key.pub")"
      printf "SEAWALL_WRITE_KEY='%s seawall-write'\n" "$(cut -d' ' -f1,2 "$run/write_key.pub")"
    fi
  } >"$run/$name.provision.env"

  {
    echo '#cloud-config'
    # A default machine keeps what its image does: the SSH password setting, the image's
    # default account and the apt timers.
    if [ "$role" != default ]; then
      if [ "$role" = planted ]; then
        echo 'ssh_pwauth: true'
      else
        echo 'ssh_pwauth: false'
      fi
      # No default account: the images would create debian or ubuntu, an account of the
      # account list of default-account-unlocked, and the clean machines must have none.
      echo 'users: []'
    fi
    echo 'ssh_deletekeys: true'
    if [ "$phase" = full ]; then
      echo 'ssh_genkeytypes: []'
      echo 'ssh_keys:'
      echo '  ed25519_private: |'
      sed 's/^/    /' "$run/$name.host_key"
      echo "  ed25519_public: $(cut -d' ' -f1,2 "$run/$name.host_key.pub")"
    else
      # cloud-init keeps its user data on the disk, so the key of a prepared disk is not in it.
      echo 'ssh_genkeytypes: [ed25519]'
    fi
    if [ "$role" != default ] || [ "$phase" = prepare ]; then
      echo 'bootcmd:'
    fi
    if [ "$phase" = prepare ]; then
      # Until the end of this boot only. snapd makes a device key at its first start, which is then that of
      # each later start. The apt jobs of a default machine would change its packages.
      echo '  - [sh, -c, "systemctl mask --runtime --now snapd.socket snapd.service snapd.seeded.service apt-daily.timer apt-daily-upgrade.timer || true"]'
    fi
    if [ "$role" != default ]; then
      echo '  - [sh, -c, "systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true; systemctl mask apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true"]'
    fi
    # A prepared disk has these files already, and a unit on it runs the script.
    if [ "$phase" != start ]; then
      echo 'write_files:'
      # The helper binary and the plant script do not go here. They go on the seed as files of
      # their own, below.
      write_file provision.sh 0700 "$provision"
      write_file provision.env 0600 "$run/$name.provision.env"
      [ "$phase" = prepare ] || write_file approvers 0644 "$run/approvers.target"
      for unit in $way_in_units; do
        write_file "$unit" 0644 "$repo/helper/$unit"
      done
      write_file seawall-firewall.service 0644 "$boot_unit"
      write_file nftables-seawall.conf 0644 "$boot_drop_in"
      write_file nftables-seawall-ruleset.conf 0644 "$ruleset_drop_in"
      echo 'runcmd:'
      echo '  - [/var/lib/seawall-range/provision.sh]'
    fi
  } >"$run/$name.user-data"
  # A new instance id on each start, so that cloud-init runs on the fresh disk. A prepared disk keeps its id, so
  # that cloud-init takes the start from it for one more boot of the same machine and sets up nothing again.
  instance=$(date +%s)
  [ "$phase" = full ] || instance=prepared
  printf 'instance-id: seawall-range-%s-%s\nlocal-hostname: %s\n' "$name" "$instance" "$name" >"$run/$name.meta-data"

  # A 64 MiB seed, with room for the helper binary and the package lists. The lists go last, so that a
  # full seed never costs a file that the machine needs. A restart gets fresh disks and a fresh copy
  # of the UEFI variables, and the old admin channel and QMP sockets go.
  rm -f "$run/$name.seed.img" "$run/$name.qcow2" "$run/$name.disk2.img" "$run/$name.qga" "$run/$name.qmp"
  mkfs.vfat -n CIDATA -C "$run/$name.seed.img" 65536 >/dev/null
  mcopy -i "$run/$name.seed.img" "$run/$name.user-data" ::user-data
  mcopy -i "$run/$name.seed.img" "$run/$name.meta-data" ::meta-data
  [ "$phase" = prepare ] || mcopy -i "$run/$name.seed.img" "$helper" ::seawall-helper
  mcopy -i "$run/$name.seed.img" "$2" ::plants.sh
  if [ "$phase" != full ]; then
    mcopy -i "$run/$name.seed.img" "$run/$name.host_key" ::host_key
    mcopy -i "$run/$name.seed.img" "$run/$name.host_key.pub" ::host_key.pub
  fi
  if [ "$phase" = start ]; then
    mcopy -i "$run/$name.seed.img" "$run/$name.provision.env" ::start.env
    mcopy -i "$run/$name.seed.img" "$run/approvers.target" ::approvers
  fi
  lists=$(lists_name "$m")
  [ -z "$lists" ] || [ "$phase" = start ] || copy_lists "$run/$name.seed.img" "$dir/package-lists/$lists"
  cp "$ovmf_vars" "$run/$name.vars.fd"
  # The disk of --prepare gives freed blocks back, so that a deleted key does not stay in the file.
  discard=""
  cluster=""
  if [ "$phase" = start ]; then
    qemu-img create -q -f qcow2 -F qcow2 -b "$dir/prepared/$name.qcow2" "$run/$name.qcow2"
  else
    # A freed block that is smaller than a cluster of the qcow2 file keeps its text. QEMU gives the cluster size to the
    # guest as the discard granularity, so fstrim of ext4 skips the block, and QEMU ignores a smaller discard
    # (qcow2_co_pdiscard). A cluster has 64 KiB by default, and a block of ext4 has 4 KiB.
    [ "$phase" = full ] || {
      discard=",discard=unmap,detect-zeroes=unmap"
      cluster="-o cluster_size=4k"
    }
    # shellcheck disable=SC2086
    qemu-img create -q -f qcow2 $cluster -F qcow2 -b "$(image_file "$image")" "$run/$name.qcow2" "${disk}G"
  fi
  qemu_log=$logs.qemu.log
  # No disk outlives the power of its machine: each start makes new ones, and --prepare stores a disk only after its
  # machine powered off and QEMU ended. So QEMU need not wait for the disk of the host at each sync of the machine. A
  # reboot in the machine keeps what it wrote, because QEMU goes on.
  cache=",cache=unsafe"
  # The positional parameters become the extra QEMU arguments: the loader devices and the second disk.
  set --
  # At each reset, the two devices write zero to two values in RAM that OVMF of edk2-stable202511 reads at its
  # start: the page count of a memory map and the number of processors. RAM keeps its content over a reset, so
  # the firmware can find data of the Linux before there, and then hangs before its first output. See
  # https://bugs.launchpad.net/ubuntu/+source/edk2/+bug/2175541. The devices can go when no range host has a
  # firmware of that release without the fix.
  if [ -n "$loader" ]; then
    set -- -device "loader,addr=0x812008,data=0,data-len=8" -device "loader,addr=0x8120c0,data=0,data-len=8"
  fi
  if [ "$(get_optional "$m" second_disk)" = true ]; then
    # A sparse file. The action second_disk of the plant script finds the disk by its serial.
    disk2_format=raw
    if [ "$phase" = start ]; then
      disk2_format=qcow2
      qemu-img create -q -f qcow2 -F qcow2 -b "$dir/prepared/$name.disk2.qcow2" "$run/$name.disk2.img"
    else
      qemu-img create -q -f raw "$run/$name.disk2.img" 4G
    fi
    set -- "$@" -drive "if=none,id=disk2,format=$disk2_format,file=$run/$name.disk2.img$cache$discard" \
      -device "virtio-blk-pci,drive=disk2,serial=seawall-disk2"
  fi
  printf '%s\n' "$console" >"$run/$name.console-file"
  date +%s >"$run/$name.started"
  printf '%s\n' "$phase" >"$run/$name.phase"

  setsid timeout -k 20 "$lifetime" "$qemu" \
    -name "seawall-range-$name" \
    -machine q35 -enable-kvm -cpu host -m "$memory" -smp "$cpus" \
    -display none -monitor none \
    -qmp "unix:$run/$name.qmp,server=on,wait=off" \
    -serial "file:$console" \
    -pidfile "$run/$name.pid" \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
    -drive "if=pflash,format=raw,unit=1,file=$run/$name.vars.fd" \
    -drive "if=virtio,format=qcow2,file=$run/$name.qcow2$cache$discard" \
    -drive "if=virtio,format=raw,file=$run/$name.seed.img" \
    "$@" \
    -netdev "user,id=net0,$forwards" \
    -device virtio-net-pci,netdev=net0 \
    -chardev "socket,path=$run/$name.qga,server=on,wait=off,id=qga0" \
    -device virtio-serial \
    -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
    </dev/null >"$qemu_log" 2>&1 &
  # The launcher (timeout, which runs qemu-kvm) gets a pid file of its own, so that down.sh can
  # stop a machine that has not written its qemu pid file yet.
  echo "$!" >"$run/$name.launcher.pid"

  i=0
  until [ -s "$run/$name.pid" ]; do
    i=$((i + 1))
    [ "$i" -le 10 ] || die "$name: qemu-kvm wrote no pid file within 10 seconds, see ${qemu_log##*/} in $dir/logs/"
    sleep 1
  done
  echo "up.sh: $name started, port $port"
}

# ---------------------------------------------------------------------------------------
# 5. Wait until each machine answers helper_checksum with the helper's checksum. The
# provision script installs the helper last, so the answer also means that the packages,
# the accounts and the plants are in place.

# step_report <console> <started> <elapsed seconds> [ready]: the seconds of each step of a start, such as
# "boot 25 s, package-lists 5 s, plants 90 s still running", from the marks that provision.sh writes to
# the console. The step boot lasts from <started>, the start of the machine in seconds since 1970, to the
# first mark, so it has the time of the firmware and of the boot loader. Without any mark, it lasts until
# now. The last step without a mark after it gets the rest of the elapsed time. With ready, it lacks the
# words "still running": the helper answers a moment before the mark done.
step_report() {
  { cat "$1" 2>/dev/null || true; } | LC_ALL=C awk -v started="$2" -v elapsed="$3" -v ready="${4:-}" '
    function add(name, seconds, more) {
      if (seconds < 0) seconds = 0
      total += seconds
      line = line (line == "" ? "" : ", ") name " " seconds " s" more
    }
    { sub(/\r$/, "") }
    /^seawall-range: step [a-z-]+ [0-9]+ [0-9]+$/ {
      if (last == "") add("boot", $4 - started, "")
      else add(last, $4 - since, "")
      last = $3
      since = $4
    }
    END {
      if (last == "") last = "boot"
      if (last != "done") add(last, elapsed - total, ready == "ready" ? "" : " still running")
      print line
    }'
}

# slowest_step <report>: the step of a step_report that took longest, such as
# "plants (90 seconds, still running)".
slowest_step() {
  printf '%s\n' "$1" | tr ',' '\n' | awk '
    BEGIN { most = -1 }
    $2 + 0 > most { most = $2 + 0; name = $1; more = $4 == "still" ? ", still running" : "" }
    END { print name " (" most " seconds" more ")" }'
}

# provision_output <console>: the last 20 lines that cloud-init, and so provision.sh with its apt calls, wrote to
# the console, without the lines of systemd around them. After the mark of a failure, only 5 more lines count, because
# cloud-init can print the output of its earlier stages when it ends. On a prepared disk, the units of provision.sh write there
# under the name seawall-range. After a reboot into a boot_kernel, a systemd unit runs
# the script, and its output is in the journal only.
provision_output() {
  { cat "$1" 2>/dev/null || true; } | tr -d '\r' | LC_ALL=C awk '
    /seawall-range: provision failed/ { failed = 1 }
    failed && after == 5 { next }
    failed && /(cloud-init|seawall-range)\[[0-9]+\]: / { after++ }
    /(cloud-init|seawall-range)\[[0-9]+\]: / { sub(/^.*(cloud-init|seawall-range)\[[0-9]+\]: /, ""); line[n++ % 20] = $0 }
    END { for (i = (n > 20 ? n - 20 : 0); i < n; i++) print "  " line[i % 20] }'
}

# elapsed <name>: the seconds since the machine started.
elapsed() {
  echo "$(($(date +%s) - $(cat "$run/$1.started")))"
}

# memory_mib <pid>: the resident memory of the process in MiB, or - when it cannot be read.
memory_mib() {
  kib=$(ps -o rss= -p "$1" 2>/dev/null) || kib=""
  printf '%s\n' "$kib" | awk '$1 ~ /^[0-9]+$/ { mib = int($1 / 1024) } END { print (mib == "" ? "-" : mib) }'
}

# disk_mib <name>: the disk space of the machine's files in run/ in MiB, or - when it cannot be read.
disk_mib() {
  kib=$(du -ck "$run/$1".* 2>/dev/null) || kib=""
  printf '%s\n' "$kib" | awk '
    $2 == "total" && $1 ~ /^[0-9]+$/ { mib = int($1 / 1024) }
    END { print (mib == "" ? "-" : mib) }'
}

# say_phase <name>: for a failed start, says when the machine started from its prepared disk. Such a machine gets no
# second try with the full setup: the disk passed every case before it was stored, so a start that fails can show a
# fault of the change, and a new try would hide it.
say_phase() {
  [ "$(cat "$run/$1.phase" 2>/dev/null)" != start ] ||
    echo "up.sh: $1 started from its prepared disk. SEAWALL_RANGE_PREPARED=false gives the full setup" >&2
}

# check_provision <name>: ends the start when the provision script of the machine failed.
check_provision() {
  console=$(cat "$run/$1.console-file")
  if grep -q 'seawall-range: provision failed' "$console" 2>/dev/null; then
    steps=$(step_report "$console" "$(cat "$run/$1.started")" "$(elapsed "$1")")
    steps=${steps##*, }
    echo "up.sh: the last output of provision.sh on $1:" >&2
    provision_output "$console" >&2
    say_phase "$1"
    die "$1: the provision script failed in the step ${steps%% *}, see ${console##*/} in $dir/logs/"
  fi
}

# late <tables>: ends the start with the slowest step of each machine that is not ready in time.
late() {
  for m in $1; do
    name=$(get "$m" name)
    steps=$(step_report "$(cat "$run/$name.console-file")" "$(cat "$run/$name.started")" "$(elapsed "$name")")
    echo "up.sh: $name not ready, the slowest step is $(slowest_step "$steps"): $steps" >&2
    echo "up.sh: the last output of provision.sh on $name:" >&2
    provision_output "$(cat "$run/$name.console-file")" >&2
    say_phase "$name"
  done
  die "not every machine was ready within $wait_s seconds"
}

# wait_sealed <tables>: waits until each machine of --prepare has sealed its disk and has shut down, at most
# SEAWALL_RANGE_TIMEOUT seconds. A machine that ends in another way left a disk that nobody may use. The others go on
# then, so that one run gives the reason of each failure, and the command fails at the end.
wait_sealed() {
  deadline=$(($(date +%s) + wait_s))
  unsealed=""
  pending=$1
  while :; do
    next=""
    for m in $pending; do
      name=$(get "$m" name)
      console=$(cat "$run/$name.console-file")
      if ! (check_provision "$name"); then
        unsealed="$unsealed $name"
        continue
      fi
      pid=$(cat "$run/$name.pid" 2>/dev/null || true)
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        next="$next $m"
        continue
      fi
      # The launcher is a child of this shell, and its exit code is that of QEMU.
      ended=0
      wait "$(cat "$run/$name.launcher.pid")" || ended=$?
      if [ "$ended" != 0 ]; then
        echo "up.sh: $name: QEMU ended with $ended, see the QEMU log of ${console##*/} in $dir/logs/" >&2
        unsealed="$unsealed $name"
        continue
      fi
      # A script that fails right before the machine stops.
      if ! (check_provision "$name"); then
        unsealed="$unsealed $name"
        continue
      fi
      if ! grep -q 'seawall-range: disk sealed' "$console"; then
        echo "up.sh: $name: the machine stopped before its disk was sealed, see ${console##*/} in $dir/logs/" >&2
        echo "up.sh: the last output of provision.sh on $name:" >&2
        provision_output "$console" >&2
        unsealed="$unsealed $name"
        continue
      fi
      took=$(elapsed "$name")
      echo "up.sh: $name is sealed after $took seconds: $(step_report "$console" "$(cat "$run/$name.started")" "$took" ready)"
    done
    pending=$next
    [ -n "$pending" ] || break
    [ "$(date +%s)" -lt "$deadline" ] || late "$pending"
    sleep 5
  done
  [ -z "$unsealed" ] || die "no disk is stored, because these machines did not seal theirs:$unsealed"
}

# wait_ready <tables>: waits for the machines, at most SEAWALL_RANGE_TIMEOUT seconds.
wait_ready() {
  deadline=$(($(date +%s) + wait_s))
  pending=$1
  while :; do
    next=""
    for m in $pending; do
      name=$(get "$m" name)
      port=$(get "$m" ssh_port)
      check_provision "$name"
      pid=$(cat "$run/$name.pid" 2>/dev/null || true)
      if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        die "$name: qemu-kvm is no longer running, see the QEMU log of ${console##*/} in $dir/logs/"
      fi
      got=$(timeout 30 ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
        -o UserKnownHostsFile="$run/known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
        -i "$run/read_key" -p "$port" seawall-read@127.0.0.1 inspect helper_checksum \
        </dev/null 2>/dev/null) || got=""
      if [ "$got" = "$want_sum" ]; then
        took=$(elapsed "$name")
        echo "up.sh: $name ready"
        echo "up.sh: $name took $took seconds: $(step_report "$console" "$(cat "$run/$name.started")" "$took" ready)"
      else
        next="$next $m"
      fi
    done
    pending=$next
    [ -n "$pending" ] || break
    [ "$(date +%s)" -lt "$deadline" ] || late "$pending"
    sleep 5
  done
}

# restart <table> <plant script> <log suffix>: stops one machine of the running range and
# starts it again on fresh disks.
restart() {
  armed=1
  SEAWALL_RANGE_DIR=$dir "$here/down.sh" --machine "$(get "$1" name)" ||
    die "down.sh --machine $(get "$1" name) failed"
  start_machine "$@"
}

if [ "$prepare" = disks ]; then
  for m in $machines; do
    start_machine "$m" "$run/$(get "$m" name).plants.sh" "" prepare
  done
  wait_sealed "$machines"
  store_all "$machines"
  SEAWALL_RANGE_DIR=$dir "$here/down.sh"
  echo "up.sh: the prepared disks are in $dir/prepared/"
  exit 0
fi

case "$mode" in
  all)
    for m in $machines; do
      name=$(get "$m" name)
      phase=full
      [ ! -e "$run/$name.prepared" ] || phase=start
      start_machine "$m" "$run/$name.plants.sh" "" "$phase"
    done
    wait_ready "$machines"
    ;;
  variant)
    for m in $machines; do
      name=$(get "$m" name)
      restart "$m" "$run/$name.$variant.plants.sh" ".$variant"
      printf '%s\n' "$variant" >"$run/$name.variant"
    done
    wait_ready "$machines"
    for m in $machines; do
      echo "up.sh: $(get "$m" name) runs the variant $variant"
    done
    exit 0
    ;;
  end)
    for m in $machines; do
      name=$(get "$m" name)
      phase=full
      [ ! -e "$run/$name.prepared" ] || phase=start
      restart "$m" "$run/$name.plants.sh" ".base" "$phase"
    done
    wait_ready "$machines"
    for m in $machines; do
      rm -f "$run/$(get "$m" name).variant"
      echo "up.sh: $(get "$m" name) runs its base plants again"
    done
    exit 0
    ;;
esac

# ---------------------------------------------------------------------------------------
# 6. The run's scope file, with the targets of the started machines and this run's host keys,
# and the summary.

started=$(for m in $machines; do get "$m" name; done)
awk -v run="$run" -v started="$started" '
  BEGIN { n = split(started, s, "\n"); for (i = 1; i <= n; i++) keep[s[i]] = 1 }
  function flush() { if (block != "" && (name in keep)) printf "%s", block; block = ""; name = "" }
  /^\[\[target\]\]$/ { flush(); intarget = 1 }
  !intarget { print; next }
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^host_key = ""$/ && (name in keep) {
    file = run "/" name ".host_key.pub"
    if ((getline key < file) <= 0) { print "no host key for target " name > "/dev/stderr"; exit 1 }
    split(key, part, " ")
    block = block "host_key = \"" part[1] " " part[2] "\"\n"
    next
  }
  { block = block $0 "\n" }
  END { flush() }
' "$here/scope.toml" >"$run/scope.toml"

printf '%-16s %-6s %-6s %-11s %s\n' MACHINE PORT STATE MEMORY_MIB DISK_MIB
for m in $machines; do
  name=$(get "$m" name)
  printf '%-16s %-6s %-6s %-11s %s\n' "$name" "$(get "$m" ssh_port)" ready \
    "$(memory_mib "$(cat "$run/$name.pid")")" "$(disk_mib "$name")"
done
echo "up.sh: the scope file of this run is $run/scope.toml, and its keys are in $run/"
echo "up.sh: the admin channel of each machine is the socket $run/<machine>.qga"
