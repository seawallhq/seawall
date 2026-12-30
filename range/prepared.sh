# shellcheck shell=sh disable=SC2154 # up.sh sets the variables that this file reads.
# range/prepared.sh: the functions of range/up.sh for the prepared disks. up.sh reads this file. It is no script of its
# own. range/README.md, "Prepared disks", describes them.
#
# <dir>/prepared/ has these files for each machine:
#   <name>.qcow2        what the setup changed on the first disk, on top of the pinned image ../images/<image file>
#   <name>.disk2.qcow2  the second disk, when the machine has one
#   <name>.manifest     three lines: "key <digest>", "disk <SHA-256>" and "disk2 <SHA-256>", or "disk2 none"
#
# The key is a digest of everything that can change a disk. A start uses a disk only when the key that it makes itself
# is the key in the manifest and both checksums fit.

# sum_of <file>: the SHA-256 of the file. The status is 1 when the file cannot be read.
sum_of() {
  sum=$(sha256sum <"$1") || return 1
  sum=${sum%% *}
  [ "${#sum}" = 64 ] || return 1
  printf '%s\n' "$sum"
}

# prepared_inputs <table> <plant script>: one line for each input of the machine's prepared disk. Each file that
# start_machine gives to a machine of --prepare must be here, and scripts/tests/test_range_prepared.sh compares the two.
# The machines file has the checksum of the image, the date of the packages and the size of the disk. The plant script
# stands for range/plants.toml and for the program that writes it. up.sh writes the cloud-init data, and this file
# stores the disk. QEMU and the firmware are the hardware that the setup ran on.
prepared_inputs() {
  echo "form 1"
  echo "machine $(get "$1" name)" || return 1
  version=$("$qemu" --version) || return 1
  echo "qemu $(printf '%s\n' "$version" | head -n 1)"
  for input in "ovmf-code:$ovmf_code" "ovmf-vars:$ovmf_vars" "machines.toml:$machines_file" "plants.sh:$2" \
    "up.sh:$here/up.sh" "prepared.sh:$prepared_script" "provision.sh:$provision" "package-lists.sh:$package_lists" \
    "seawall-firewall.service:$boot_unit" "nftables-seawall.conf:$boot_drop_in" \
    "nftables-seawall-ruleset.conf:$ruleset_drop_in"; do
    sum=$(sum_of "${input#*:}") || return 1
    echo "${input%%:*} $sum"
  done
  for unit in $way_in_units; do
    sum=$(sum_of "$repo/helper/$unit") || return 1
    echo "$unit $sum"
  done
}

# prepared_key <table> <plant script>: the key of the machine's prepared disk. The status is 1 when an input cannot
# be read, so a missing input never makes a key.
prepared_key() {
  inputs=$(prepared_inputs "$1" "$2") || return 1
  key=$(printf '%s\n' "$inputs" | sha256sum) || return 1
  key=${key%% *}
  [ "${#key}" = 64 ] || return 1
  printf '%s\n' "$key"
}

# prepared_fault <table> <plant script>: why the machine cannot start from its prepared disk, or nothing when it can.
prepared_fault() {
  stored=$dir/prepared/$(get "$1" name)
  if [ -n "$(get_optional "$1" boot_kernel)" ]; then
    echo "the machine has a boot_kernel"
    return 0
  fi
  if [ ! -f "$stored.manifest" ]; then
    echo "$stored.manifest is missing"
    return 0
  fi
  second=none
  if [ "$(get_optional "$1" second_disk)" = true ]; then
    second='[0-9a-f]{64}'
  fi
  if [ "$(wc -l <"$stored.manifest" | tr -d ' ')" != 3 ] ||
    ! sed -n 1p "$stored.manifest" | grep -Eqx 'key [0-9a-f]{64}' ||
    ! sed -n 2p "$stored.manifest" | grep -Eqx 'disk [0-9a-f]{64}' ||
    ! sed -n 3p "$stored.manifest" | grep -Eqx "disk2 $second"; then
    echo "$stored.manifest has another form"
    return 0
  fi
  key=$(prepared_key "$1" "$2") || { echo "its key cannot be made"; return 0; }
  if [ "$(sed -n 's/^key //p' "$stored.manifest")" != "$key" ]; then
    echo "it is of another key, so an input changed"
    return 0
  fi
  for part in disk disk2; do
    want=$(sed -n "s/^$part //p" "$stored.manifest")
    [ "$want" != none ] || continue
    file=$stored.qcow2
    [ "$part" = disk ] || file=$stored.disk2.qcow2
    got=$(sum_of "$file" 2>/dev/null) || got=""
    if [ "$got" != "$want" ]; then
      echo "$file is missing or damaged"
      return 0
    fi
  done
}

# scan_disk <disk> <patterns> <scratch file>: ends the start when one of the patterns is anywhere in the content of
# the disk, also in a block that no file uses. grep reads the zeros of an empty block as line ends, so that no line is
# larger than the memory. Only its exit code 1 means that nothing was found.
scan_disk() {
  qemu-img convert -O raw "$1" "$3" || die "$1 cannot be read"
  found=0
  LC_ALL=C grep -z -a -q -F -f "$2" "$3" || found=$?
  rm -f "$3"
  case "$found" in
    1) ;;
    0) die "$1 holds the machine id or a part of the host key of its setup, so it is not stored" ;;
    *) die "the scan of $1 for keys failed" ;;
  esac
}

# store_prepared <table> <plant script>: writes the disks of a machine that sealed them and shut down to
# <dir>/prepared/, compressed. The manifest goes last, so a store that was cut short leaves no disk that a start takes.
store_prepared() {
  name=$(get "$1" name)
  base=$(image_file "$(get "$1" image)")
  stored=$dir/prepared/$name
  key=$(prepared_key "$1" "$2") || die "the key of $name cannot be made"
  mkdir -p "$dir/prepared"
  rm -f "$stored.manifest" "$stored.qcow2" "$stored.disk2.qcow2"
  # The host key of the setup was in a file of each file system, which the seal deleted. When it is not in the disks any
  # more, a deleted file leaves nothing. The machine wrote its id to the console. The first line of the key is the same for every key of its type, so it is no pattern.
  awk 'NR > 2 && !/-----/ && length($0) >= 16' "$run/$name.host_key" >"$run/$name.patterns"
  [ -s "$run/$name.patterns" ] || die "the host key of $name gives nothing to look for"
  id=$(tr -d '\r' <"$(cat "$run/$name.console-file")" | sed -n 's/^seawall-range: machine id //p')
  printf '%s\n' "$id" | grep -Eqx '[0-9a-f]{32}' && [ "${#id}" = 32 ] || die "$name did not write its machine id"
  printf '%s\n' "$id" >>"$run/$name.patterns"

  # Only what differs from the image. The path of the image is relative, because the next host has another folder.
  qemu-img convert -O qcow2 -c -o compression_type=zstd -B "$base" -F qcow2 "$run/$name.qcow2" "$stored.qcow2" ||
    die "the disk of $name cannot be stored"
  qemu-img rebase -u -F qcow2 -b "../images/${base##*/}" "$stored.qcow2" || die "the disk of $name cannot be stored"
  scan_disk "$stored.qcow2" "$run/$name.patterns" "$run/$name.scan"
  disk_sum=$(sum_of "$stored.qcow2") || die "$stored.qcow2 cannot be read"
  disk2_sum=none
  if [ "$(get_optional "$1" second_disk)" = true ]; then
    qemu-img convert -f raw -O qcow2 -c -o compression_type=zstd "$run/$name.disk2.img" "$stored.disk2.qcow2" ||
      die "the second disk of $name cannot be stored"
    scan_disk "$stored.disk2.qcow2" "$run/$name.patterns" "$run/$name.scan"
    disk2_sum=$(sum_of "$stored.disk2.qcow2") || die "$stored.disk2.qcow2 cannot be read"
  fi
  printf 'key %s\ndisk %s\ndisk2 %s\n' "$key" "$disk_sum" "$disk2_sum" >"$stored.manifest"
  # The size is that of the compressed files.
  echo "up.sh: $name is stored, $(du -ck "$stored".* | awk '$2 == "total" { print int($1 / 1024) }') MiB"
}
