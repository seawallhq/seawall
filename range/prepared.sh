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

# place_in <raw disk> <byte>: where the byte is on the disk, for the message of scan_disk: a file, or a block of no file.
# The folder of the journal has the id of the machine as its name, so <id> stands for it in the path.
# It needs sfdisk and debugfs. Without them, or with an answer that it does not know, it prints nothing.
place_in() {
  { command -v sfdisk && command -v debugfs; } >/dev/null 2>&1 || return 0
  # The start of the partition in bytes, or 0 for a file system without a partition table.
  start=$(sfdisk -d "$1" 2>/dev/null | tr -d ' ' | awk -F '[=,]' -v at="$2" '
    /:start=/ { if ($2 * 512 <= at && at < ($2 + $4) * 512) from = $2 * 512 }
    END { print from + 0 }')
  size=$(debugfs -R "show_super_stats -h" "$1?offset=$start" 2>/dev/null | sed -n 's/^Block size: *//p')
  [ -n "$size" ] || return 0
  block=$((($2 - start) / size))
  inode=$(debugfs -R "icheck $block" "$1?offset=$start" 2>/dev/null | awk -v block="$block" '$1 == block { print $2 }')
  case "$inode" in
    '') ;;
    *[!0-9]*) echo ", in a block of no file" ;;
    *)
      path=$(debugfs -R "ncheck $inode" "$1?offset=$start" 2>/dev/null | awk -v inode="$inode" '$1 == inode { print $2; exit }' |
        sed -E 's/[0-9a-f]{32}/<id>/g')
      echo ", in the file ${path:-with the inode $inode}"
      ;;
  esac
}

# say_found <disk> <patterns> <raw disk>: a line for the first places of each pattern. It names the kind of the pattern
# and never prints the text. The last pattern is the id of the machine, and the others are lines of the key.
say_found() {
  patterns=$(wc -l <"$2")
  number=0
  while read -r pattern; do
    number=$((number + 1))
    kind="a part of the host key"
    [ "$number" -lt "$patterns" ] || kind="the machine id"
    printf '%s\n' "$pattern" >"$3.pattern"
    # grep prints the byte, a colon and the text, with a zero byte after each.
    { LC_ALL=C grep -z -a -b -o -F -f "$3.pattern" "$3" || true; } | tr '\0' '\n' | cut -d: -f1 | sed 5q >"$3.places"
    while read -r at; do
      echo "up.sh: $1 has $kind at byte $at$(place_in "$3" "$at" || true)" >&2
    done <"$3.places"
  done <"$2"
  rm -f "$3.pattern" "$3.places"
}

# scan_disk <disk> <patterns> <scratch file>: fails when one of the patterns is anywhere in the content of the disk, also
# in a block that no file uses, and prints one line with the result. grep reads the zeros of an empty block as line ends, so that no line is
# larger than the memory. Only its exit code 1 means that nothing was found.
scan_disk() {
  qemu-img convert -O raw "$1" "$3" || {
    echo "up.sh: $1 cannot be read" >&2
    rm -f "$3"
    return 1
  }
  found=0
  LC_ALL=C grep -z -a -q -F -f "$2" "$3" || found=$?
  if [ "$found" = 0 ]; then say_found "$1" "$2" "$3" || true; fi
  rm -f "$3"
  case "$found" in
    1)
      echo "up.sh: $1 has no machine id and no part of the host key"
      return 0
      ;;
    0) echo "up.sh: $1 holds the machine id or a part of the host key of its setup, so it is not stored" >&2 ;;
    *) echo "up.sh: the scan of $1 for keys failed" >&2 ;;
  esac
  return 1
}

# store_prepared <table> <plant script>: writes the disks of a machine that sealed them and shut down to
# <dir>/prepared/, compressed. The manifest goes last, so a store that was cut short leaves no disk that a start takes.
# When the scan refuses a disk, it removes the disks of the machine, adds the name to $refused and goes on.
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
  bad=""
  scan_disk "$stored.qcow2" "$run/$name.patterns" "$run/$name.scan" || bad=yes
  disk_sum=$(sum_of "$stored.qcow2") || die "$stored.qcow2 cannot be read"
  disk2_sum=none
  if [ "$(get_optional "$1" second_disk)" = true ]; then
    qemu-img convert -f raw -O qcow2 -c -o compression_type=zstd "$run/$name.disk2.img" "$stored.disk2.qcow2" ||
      die "the second disk of $name cannot be stored"
    scan_disk "$stored.disk2.qcow2" "$run/$name.patterns" "$run/$name.scan" || bad=yes
    disk2_sum=$(sum_of "$stored.disk2.qcow2") || die "$stored.disk2.qcow2 cannot be read"
  fi
  if [ -n "$bad" ]; then
    rm -f "$stored.qcow2" "$stored.disk2.qcow2"
    refused="$refused $name"
    return 0
  fi
  printf 'key %s\ndisk %s\ndisk2 %s\n' "$key" "$disk_sum" "$disk2_sum" >"$stored.manifest"
}

# store_all <tables>: stores the disks of each machine. It scans every disk first, so that one run names every bad one.
# With one bad disk, it keeps no disk of the set and ends the start.
store_all() {
  refused=""
  for m in $1; do
    store_prepared "$m" "$run/$(get "$m" name).plants.sh"
  done
  for m in $1; do
    stored=$dir/prepared/$(get "$m" name)
    if [ -n "$refused" ]; then
      rm -f "$stored.manifest" "$stored.qcow2" "$stored.disk2.qcow2"
    else
      # The size is that of the compressed files.
      echo "up.sh: ${stored##*/} is stored, $(du -ck "$stored".* | awk '$2 == "total" { print int($1 / 1024) }') MiB"
    fi
  done
  [ -z "$refused" ] || die "no disk of this set is stored, because of$refused"
}
