#!/bin/sh
# range/up.sh: starts the four range machines on the range host and waits until each has
# the helper and both accounts installed. range/README.md describes the range, and
# range/machines.toml lists the images and the machines.
#
# Each machine is one qemu-kvm process of this user, with user-mode networking and one
# forward from 127.0.0.1:<ssh_port> to the machine's port 22. A machine with the key address
# (127.0.0.<n>, n from 2 to 254) also gets the forwards <address>:<ssh_port> to its port 22 and
# <address>:8080 to its port 8080, so that the health check tcp_connect of range/test-fixes.sh has
# a port 8080 to reach. Each machine also gets the admin channel: a virtio-serial port
# org.qemu.guest_agent.0 on the Unix socket <dir>/run/<machine>.qga of this host, where the
# guest agent that provision.sh installs answers. Only this host reaches the socket, as only
# this host reaches the forwards on 127.0.0.1. A socket path is at most 107 bytes, so up.sh
# refuses a SEAWALL_RANGE_DIR that makes one longer before it starts anything. It needs no root.
#
# Variables:
#   SEAWALL_RANGE_DIR       where the images and the run's files go. Required: from the
#                           environment, or else from its line in range/local.env, an
#                           untracked file that .gitignore lists. No tracked file names it.
#   SEAWALL_RANGE_TIMEOUT   seconds to wait for all four machines (default 600)
#   SEAWALL_RANGE_LIFETIME  a fallback limit: timeout(1) stops each machine after it (default 4h)
#   SEAWALL_RANGE_MACHINES  the machines file (default range/machines.toml next to this script)
#   SEAWALL_RANGE_OVMF_CODE the UEFI firmware code (default /usr/share/edk2/ovmf/OVMF_CODE.fd, the
#                           path on RHEL and its rebuilds)
#   SEAWALL_RANGE_OVMF_VARS the UEFI variable store that each machine copies (default
#                           /usr/share/edk2/ovmf/OVMF_VARS.fd)
#   SEAWALL_RANGE_HELPER    the absolute path of an amd64 helper binary to install. When it is
#                           unset or empty, up.sh builds the helper with
#                           cargo run --locked -p xtask -- helper-build --target
#                           x86_64-unknown-linux-musl. Either way, the binary's SHA-256 must
#                           be the seawall-helper-x86_64 line of helper/SHA256SUMS.
#
# Exit 0 when all four machines are ready. On any failure after <dir>/run/ was created, and on
# HUP, INT or TERM, it runs range/down.sh, so that no machine stays running, and exits 1.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
dir=${SEAWALL_RANGE_DIR:-}
if [ -z "$dir" ] && [ -r "$here/local.env" ]; then
  dir=$(sed -n 's/^SEAWALL_RANGE_DIR=//p' "$here/local.env" | tail -n 1)
fi
wait_s=${SEAWALL_RANGE_TIMEOUT:-600}
lifetime=${SEAWALL_RANGE_LIFETIME:-4h}
machines_file=${SEAWALL_RANGE_MACHINES:-$here/machines.toml}
ovmf_code=${SEAWALL_RANGE_OVMF_CODE:-/usr/share/edk2/ovmf/OVMF_CODE.fd}
ovmf_vars=${SEAWALL_RANGE_OVMF_VARS:-/usr/share/edk2/ovmf/OVMF_VARS.fd}
helper_var=${SEAWALL_RANGE_HELPER:-}
sums=$repo/helper/SHA256SUMS
sudoers=$repo/helper/sudoers.d/seawall
provision=$here/provision.sh

die() {
  echo "up.sh: $*" >&2
  exit 1
}

# ---------------------------------------------------------------------------------------
# 1. Checks before anything starts.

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

[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm is not readable and writable for $(id -un)"
if [ -x /usr/libexec/qemu-kvm ]; then
  qemu=/usr/libexec/qemu-kvm
elif command -v qemu-system-x86_64 >/dev/null 2>&1; then
  qemu=$(command -v qemu-system-x86_64)
else
  die "qemu-kvm is missing: neither /usr/libexec/qemu-kvm nor qemu-system-x86_64 on PATH"
fi
tools="qemu-img mkfs.vfat mcopy ssh-keygen ssh curl sha256sum ss setsid timeout base64"
# cargo builds the helper when SEAWALL_RANGE_HELPER names none.
[ -n "$helper_var" ] || tools="$tools cargo"
for tool in $tools; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is missing"
done
for f in "$ovmf_code" "$ovmf_vars" "$sums" "$sudoers" "$provision" "$here/scope.toml" "$machines_file"; do
  [ -r "$f" ] || die "$f is missing"
done

# The helper: the binary that SEAWALL_RANGE_HELPER names, or else the amd64 build of this
# tree. Its SHA-256 must be the amd64 line of helper/SHA256SUMS, which the gateway of this
# tree expects.
if [ -n "$helper_var" ]; then
  case "$helper_var" in
    /*) ;;
    *) die "SEAWALL_RANGE_HELPER must be an absolute path: $helper_var" ;;
  esac
  [ -f "$helper_var" ] && [ -r "$helper_var" ] ||
    die "SEAWALL_RANGE_HELPER is not a readable regular file: $helper_var"
  helper=$helper_var
else
  echo "up.sh: building the amd64 helper"
  (cd "$repo" && cargo run --locked -p xtask -- helper-build --target x86_64-unknown-linux-musl) ||
    die "the helper build failed"
  helper=$repo/target/helper/seawall-helper-x86_64
fi
want_sum=$(awk '$2 == "seawall-helper-x86_64" { print $1; exit }' "$sums")
printf '%s\n' "$want_sum" | grep -Eqx '[0-9a-f]{64}' ||
  die "$sums has no seawall-helper-x86_64 line"
got_sum=$(sha256sum "$helper" | cut -d' ' -f1)
[ "$got_sum" = "$want_sum" ] ||
  die "the helper $helper has SHA-256 $got_sum, helper/SHA256SUMS says $want_sum"
[ ! -e "$dir/run" ] || die "$dir/run exists from an earlier run, live or not: run range/down.sh first"

# Read the machines file. Each line is a comment, a blank line, a table header or one
# "key = value". The result is one "<table> <key> <value>" line per value, with the quotes
# of a string removed. The table of the n-th [[machine]] is "machine.<n>".
conf=$(awk '
  /^[ \t]*(#.*)?$/ { next }
  /^\[defaults\]$/ { table = "defaults"; next }
  /^\[image\.[a-z0-9-]+\]$/ { table = substr($0, 2, length($0) - 2); next }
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

machines=$(printf '%s\n' "$conf" | awk '$1 ~ /^machine\./ && $2 == "name" { print $1 }')
[ -n "$machines" ] || die "$machines_file lists no [[machine]]"
names=""
ports=""
images=""
addresses=""
for m in $machines; do
  name=$(get "$m" name)
  check "$name" '[a-z][a-z0-9-]{0,30}' "the name of $m"
  case " $names " in *" $name "*) die "$machines_file: machine $name appears twice" ;; esac
  port=$(get "$m" ssh_port)
  check "$port" '[1-9][0-9]{3,4}' "ssh_port of $name"
  [ "$port" -le 65535 ] || die "$machines_file: ssh_port of $name is above 65535: $port"
  case " $ports " in *" $port "*) die "$machines_file: port $port appears twice" ;; esac
  check "$(get "$m" planted)" 'true|false' "planted of $name"
  image=$(get "$m" image)
  check "$image" '[a-z0-9-]+' "image of $name"
  address=$(get_optional "$m" address)
  if [ -n "$address" ]; then
    check "$address" '127\.0\.0\.([2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])' "address of $name"
    case " $addresses " in *" $address "*) die "$machines_file: address $address appears twice" ;; esac
    addresses="$addresses $address"
  fi
  # The admin channel's socket: sun_path holds 108 bytes with the closing NUL.
  socket_bytes=$(printf '%s' "$dir/run/$name.qga" | wc -c | tr -d ' ')
  [ "$socket_bytes" -le 107 ] ||
    die "the admin channel socket $dir/run/$name.qga is $socket_bytes bytes, over the 107 bytes of a Unix socket path: use a shorter SEAWALL_RANGE_DIR"
  names="$names $name"
  ports="$ports $port"
  case " $images " in *" $image "*) ;; *) images="$images $image" ;; esac
done
for image in $images; do
  check "$(get "image.$image" url)" 'https://[A-Za-z0-9./_+-]+' "url of image.$image"
  check "$(get "image.$image" sha256)" '[0-9a-f]{64}' "sha256 of image.$image"
  check "$(get "image.$image" planted_package)" '[a-z0-9][a-z0-9+.-]+' "planted_package of image.$image"
  check "$(get "image.$image" planted_version)" '[A-Za-z0-9.+:~-]+' "planted_version of image.$image"
  check "$(get "image.$image" fixed_version)" '[A-Za-z0-9.+:~-]+' "fixed_version of image.$image"
  check "$(get "image.$image" apt_snapshot)" '[0-9]{8}T[0-9]{6}Z' "apt_snapshot of image.$image"
done

# The scope file must list the same targets, by name and port, as the machines file, because
# step 6 fills in its host keys from the machines of this run.
want_targets=$(for m in $machines; do printf '%s %s\n' "$(get "$m" name)" "$(get "$m" ssh_port)"; done | sort)
got_targets=$(awk '
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^port = [0-9]+$/ { print name, $3 }
' "$here/scope.toml" | sort)
[ "$want_targets" = "$got_targets" ] ||
  die "$here/scope.toml does not list the same names and ports as $machines_file"

for port in $ports; do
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

# image_file <image>: the local copy, named after the image and its checksum, so that a new
# pin of the same URL gets a new file.
image_file() {
  printf '%s/images/%s-%s.qcow2\n' "$dir" "$1" "$(get "image.$1" sha256 | cut -c1-12)"
}

# ---------------------------------------------------------------------------------------
# 2. The images: downloaded once, checked on every run.

mkdir -p "$dir/images"
for image in $images; do
  url=$(get "image.$image" url)
  sum=$(get "image.$image" sha256)
  file=$(image_file "$image")
  if [ ! -f "$file" ]; then
    echo "up.sh: downloading $url"
    rm -f "$file.part"
    if ! curl -fsSL --retry 3 -o "$file.part" "$url"; then
      rm -f "$file.part"
      die "the download of image.$image failed: a dated build can leave the mirror, see range/README.md"
    fi
    mv "$file.part" "$file"
  fi
  got=$(sha256sum "$file" | cut -d' ' -f1)
  if [ "$got" != "$sum" ]; then
    rm -f "$file"
    die "image.$image has SHA-256 $got, not $sum: the file is removed"
  fi
done

# ---------------------------------------------------------------------------------------
# 3. The run's keys and password. From here on, any failure, HUP, INT or TERM runs down.sh.

run=$dir/run
armed=0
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

mkdir -m 0700 "$run"
armed=1
umask 077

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
password=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)
check "$password" '[A-Za-z0-9]{24}' "the generated password"
printf '%s\n' "$password" >"$run/guest_password"
: >"$run/known_hosts"

b64() {
  base64 <"$1" | tr -d '\n'
}

# ---------------------------------------------------------------------------------------
# 4. Seed, disks and start, one machine at a time.

for m in $machines; do
  name=$(get "$m" name)
  port=$(get "$m" ssh_port)
  image=$(get "$m" image)
  forwards="hostfwd=tcp:127.0.0.1:$port-:22"
  address=$(get_optional "$m" address)
  if [ -n "$address" ]; then
    forwards="$forwards,hostfwd=tcp:$address:$port-:22,hostfwd=tcp:$address:8080-:8080"
  fi

  ssh-keygen -q -t ed25519 -N '' -C "$name" -f "$run/$name.host_key"
  printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$run/$name.host_key.pub")" >>"$run/known_hosts"

  if [ "$(get "$m" planted)" = true ]; then
    flag=1
    pwauth=true
    version=$(get "image.$image" planted_version)
    guest_password=$password
  else
    flag=0
    pwauth=false
    version=$(get "image.$image" fixed_version)
    guest_password=""
  fi
  {
    printf "SEAWALL_PLANTED='%s'\n" "$flag"
    printf "SEAWALL_PACKAGE='%s'\n" "$(get "image.$image" planted_package)"
    printf "SEAWALL_PACKAGE_VERSION='%s'\n" "$version"
    printf "SEAWALL_APT_SNAPSHOT='%s'\n" "$(get "image.$image" apt_snapshot)"
    printf "SEAWALL_GUEST_PASSWORD='%s'\n" "$guest_password"
    printf "SEAWALL_READ_KEY='%s seawall-read'\n" "$(cut -d' ' -f1,2 "$run/read_key.pub")"
    printf "SEAWALL_WRITE_KEY='%s seawall-write'\n" "$(cut -d' ' -f1,2 "$run/write_key.pub")"
  } >"$run/$name.provision.env"

  {
    echo '#cloud-config'
    echo "ssh_pwauth: $pwauth"
    # No default account: the images would create debian or ubuntu, an unlocked account of the
    # account list of default-account-unlocked, and the clean machines must have none.
    echo 'users: []'
    echo 'ssh_deletekeys: true'
    echo 'ssh_genkeytypes: []'
    echo 'ssh_keys:'
    echo '  ed25519_private: |'
    sed 's/^/    /' "$run/$name.host_key"
    echo "  ed25519_public: $(cut -d' ' -f1,2 "$run/$name.host_key.pub")"
    echo 'bootcmd:'
    echo '  - [sh, -c, "systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true; systemctl mask apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true"]'
    echo 'write_files:'
    # The helper binary does not go here. It goes on the seed as a file of its own, below.
    for entry in "provision.sh:0700:$provision" "provision.env:0600:$run/$name.provision.env" \
      "sudoers.d/seawall:0440:$sudoers" "approvers:0644:$run/approvers.target"; do
      target=${entry%%:*}
      rest=${entry#*:}
      echo "  - path: /var/lib/seawall-range/$target"
      echo '    owner: root:root'
      echo "    permissions: '${rest%%:*}'"
      echo '    encoding: b64'
      echo "    content: $(b64 "${rest#*:}")"
    done
    echo 'runcmd:'
    echo '  - [/var/lib/seawall-range/provision.sh]'
  } >"$run/$name.user-data"
  printf 'instance-id: seawall-range-%s-%s\nlocal-hostname: %s\n' "$name" "$(date +%s)" "$name" >"$run/$name.meta-data"

  # A 16 MiB seed, with room for the helper binary.
  mkfs.vfat -n CIDATA -C "$run/$name.seed.img" 16384 >/dev/null
  mcopy -i "$run/$name.seed.img" "$run/$name.user-data" ::user-data
  mcopy -i "$run/$name.seed.img" "$run/$name.meta-data" ::meta-data
  mcopy -i "$run/$name.seed.img" "$helper" ::seawall-helper
  cp "$ovmf_vars" "$run/$name.vars.fd"
  qemu-img create -q -f qcow2 -F qcow2 -b "$(image_file "$image")" "$run/$name.qcow2" "${disk}G"

  setsid timeout -k 20 "$lifetime" "$qemu" \
    -name "seawall-range-$name" \
    -machine q35 -enable-kvm -cpu host -m "$memory" -smp "$cpus" \
    -display none -monitor none \
    -serial "file:$run/$name.console" \
    -pidfile "$run/$name.pid" \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
    -drive "if=pflash,format=raw,unit=1,file=$run/$name.vars.fd" \
    -drive "if=virtio,format=qcow2,file=$run/$name.qcow2" \
    -drive "if=virtio,format=raw,file=$run/$name.seed.img" \
    -netdev "user,id=net0,$forwards" \
    -device virtio-net-pci,netdev=net0 \
    -chardev "socket,path=$run/$name.qga,server=on,wait=off,id=qga0" \
    -device virtio-serial \
    -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
    </dev/null >"$run/$name.qemu.log" 2>&1 &
  # The launcher (timeout, which runs qemu-kvm) gets a pid file of its own, so that down.sh can
  # stop a machine that has not written its qemu pid file yet.
  echo "$!" >"$run/$name.launcher.pid"

  i=0
  until [ -s "$run/$name.pid" ]; do
    i=$((i + 1))
    [ "$i" -le 10 ] || die "$name: qemu-kvm wrote no pid file within 10 seconds, see $name.qemu.log in $dir/logs/"
    sleep 1
  done
  echo "up.sh: $name started, port $port"
done

# ---------------------------------------------------------------------------------------
# 5. Wait until each machine answers helper_checksum with the helper's checksum. The
# provision script installs the helper last, so the answer also means that the packages,
# the accounts and the weaknesses are in place.

deadline=$(($(date +%s) + wait_s))
pending=$machines
while :; do
  next=""
  for m in $pending; do
    name=$(get "$m" name)
    port=$(get "$m" ssh_port)
    if grep -q 'seawall-range: provision failed' "$run/$name.console" 2>/dev/null; then
      die "$name: the provision script failed, see $name.console in $dir/logs/"
    fi
    pid=$(cat "$run/$name.pid" 2>/dev/null || true)
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
      die "$name: qemu-kvm is no longer running, see $name.qemu.log in $dir/logs/"
    fi
    got=$(timeout 30 ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
      -o UserKnownHostsFile="$run/known_hosts" -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
      -i "$run/read_key" -p "$port" seawall-read@127.0.0.1 inspect helper_checksum \
      </dev/null 2>/dev/null) || got=""
    if [ "$got" = "$want_sum" ]; then
      echo "up.sh: $name ready"
    else
      next="$next $m"
    fi
  done
  pending=$next
  [ -n "$pending" ] || break
  if [ "$(date +%s)" -ge "$deadline" ]; then
    for m in $pending; do
      echo "up.sh: $(get "$m" name) not ready" >&2
    done
    die "not every machine was ready within $wait_s seconds"
  fi
  sleep 5
done

# ---------------------------------------------------------------------------------------
# 6. The run's scope file, with this run's host keys, and the summary.

awk -v run="$run" '
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^host_key = ""$/ {
    file = run "/" name ".host_key.pub"
    if ((getline key < file) <= 0) { print "no host key for target " name > "/dev/stderr"; exit 1 }
    split(key, part, " ")
    print "host_key = \"" part[1] " " part[2] "\""
    next
  }
  { print }
' "$here/scope.toml" >"$run/scope.toml"

printf '%-16s %-6s %s\n' MACHINE PORT STATE
for m in $machines; do
  printf '%-16s %-6s %s\n' "$(get "$m" name)" "$(get "$m" ssh_port)" ready
done
echo "up.sh: the scope file of this run is $run/scope.toml, and its keys are in $run/"
echo "up.sh: the admin channel of each machine is the socket $run/<machine>.qga"
