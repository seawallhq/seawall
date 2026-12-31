#!/usr/bin/env bash
# Tests the prepared disks of the range: their key, the checks before a start uses one, the scan before one is stored,
# what goes on the seed of each phase, the seal and the start in range/provision.sh, scripts/range-disks.sh and the workflows. It takes the
# functions out of the scripts and runs them with sh and stub programs, so it starts no virtual machine.
#
# check.sh runs this test when one of these changes: scripts/range-disks.sh range/up.sh range/prepared.sh range/provision.sh range/package-lists.sh range/machines.toml helper/ .github/ crates/library-tool/tests/expected/ scripts/check-integration.sh
# shellcheck disable=SC2016
set -uo pipefail

while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep -E '^(GIT_|GITHUB_|GH_|SEAWALL_)')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
up="$root/range/up.sh"
provision="$root/range/provision.sh"
expected="$root/crates/library-tool/tests/expected"
work="$(mktemp -d "${TMPDIR:-/tmp}/range-prepared.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_prepared: FAIL $1"
  failures=$((failures + 1))
}
# same <name> <got> <want>
same() { [ "$2" = "$3" ] || fail "$1: got '$2', not '$3'"; }

# take <script> <file> <function>...: writes the functions of the script to the file.
take() {
  local script="$1" file="$2" name
  shift 2
  for name in "$@"; do
    sed -n "/^$name() {\$/,/^}\$/p" "$script" >"$work/one.sh"
    [ "$(tail -n 1 "$work/one.sh")" = '}' ] || { fail "$script has no function $name"; exit 1; }
    cat "$work/one.sh" >>"$file"
  done
}
take "$up" "$work/up-functions.sh" die get_optional get image_file lists_name copy_lists b64 write_file log_stem \
  start_machine wait_sealed
sed -n '/^  full=""$/,/^  \[ -z "\$full" \] || get_lists$/p' "$up" >"$work/choose.sh"
[ -s "$work/choose.sh" ] || { fail "range/up.sh does not choose the machines with a prepared disk"; exit 1; }

# A repository of its own, so that each input can change.
tree="$work/tree"
mkdir -p "$tree/range" "$tree/helper" "$work/bin" "$work/dir/images"
cp "$up" "$root/range/prepared.sh" "$provision" "$root/range/package-lists.sh" "$tree/range/"
cp "$root"/helper/seawall-* "$root"/helper/*.conf "$tree/helper/"
units="$(sed -n '/^way_in_units="/,/"$/p' "$up")"
[ -n "$units" ] || { fail "range/up.sh has no list way_in_units"; exit 1; }
echo code >"$work/code.fd"
echo vars >"$work/vars.fd"
echo machines >"$work/machines.toml"
printf '#!/bin/sh\n' >"$work/plants.sh"
echo image >"$work/dir/images/debian-13-0123456789ab.qcow2"
echo HELPER >"$work/seawall-helper"

cat >"$work/env.sh" <<'EOS'
set -eu
work=$1
repo=$work/tree here=$work/tree/range dir=$work/dir
run=$dir/run
qemu=$work/bin/qemu ovmf_code=$work/code.fd ovmf_vars=$work/vars.fd machines_file=$work/machines.toml
provision=$here/provision.sh prepared_script=$here/prepared.sh package_lists=$here/package-lists.sh
boot_unit=$repo/helper/seawall-firewall.service
boot_drop_in=$repo/helper/nftables-seawall.conf ruleset_drop_in=$repo/helper/nftables-seawall-ruleset.conf
helper=$work/seawall-helper loader="" memory=1024 cpus=1 disk=8 lifetime=4h wait_s=5
conf="machine.1 name m
machine.1 ssh_port 2201
machine.1 image debian-13
machine.1 role ${ROLE:-clean}
machine.1 distribution debian 13
machine.1 second_disk ${DISK2:-true}
image.debian-13 sha256 0123456789abcdef
image.debian-13 apt_snapshot 20261201T000000Z"
[ -z "${KERNEL:-}" ] || conf="$conf
machine.1 boot_kernel $KERNEL"
. "$work/units.sh"
. "$work/up-functions.sh"
. "$here/prepared.sh"
EOS
echo "$units" >"$work/units.sh"
# run <shell text>: runs the text with the functions of up.sh and prepared.sh.
run() { PATH="$work/bin:$PATH" sh -c '. "$1/env.sh"; eval "$2"' sh "$work" "$1" 2>&1; }

stub() {
  { echo '#!/bin/sh'; cat; } >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
stub qemu <<'EOS'
if [ "$1" = --version ]; then cat "$(dirname "$0")/../qemu-version"; exit; fi
printf '%s\n' "$@" >"$SEED/args"
while [ "$1" != -pidfile ]; do shift; done
echo 77 >"$2"
EOS
printf 'QEMU emulator version 10.2.0\nCopyright\n' >"$work/qemu-version"

# --- The key -------------------------------------------------------------------------------------------------------

key() { run 'prepared_key machine.1 "$work/plants.sh"'; }
first="$(key)"
[[ "$first" =~ ^[0-9a-f]{64}$ ]] || fail "the key is no digest: $first"
same "the key of the same inputs" "$(key)" "$first"
inputs=("$work/code.fd" "$work/vars.fd" "$work/machines.toml" "$work/plants.sh" "$work/qemu-version"
  "$tree/range/up.sh" "$tree/range/prepared.sh" "$tree/range/provision.sh" "$tree/range/package-lists.sh"
  "$tree/helper/seawall-firewall.service" "$tree/helper/nftables-seawall.conf"
  "$tree/helper/nftables-seawall-ruleset.conf")
# shellcheck source=/dev/null
. "$work/units.sh"
# shellcheck disable=SC2154
for unit in $way_in_units; do inputs+=("$tree/helper/$unit"); done
# Each line of the inputs, except the form and the name of the machine, belongs to one file above.
same "the number of inputs" "$(run 'prepared_inputs machine.1 "$work/plants.sh"' | wc -l | tr -d ' ')" \
  "$((${#inputs[@]} + 2))"
for file in "${inputs[@]}"; do
  cp "$file" "$work/kept"
  # In front, because only the first line of the version counts. A comment keeps prepared.sh a script.
  { echo "# another"; cat "$work/kept"; } >"$file"
  other="$(key)"
  [[ "$other" =~ ^[0-9a-f]{64}$ ]] && [ "$other" != "$first" ] || fail "a change of ${file#"$work"/} does not change the key: $other"
  if [ "$file" != "$tree/range/prepared.sh" ]; then
    rm "$file"
    if other="$(key)"; then fail "there is a key without ${file#"$work"/}: $other"; fi
  fi
  cp "$work/kept" "$file"
done
same "the key after each input is back" "$(key)" "$first"

# --- The seeds -----------------------------------------------------------------------------------------------------

stub mkfs.vfat </dev/null
stub qemu-img <<'EOS'
echo "$*" >>"$SEED/qemu-img"
EOS
stub mcopy <<'EOS'
while [ "$#" -gt 2 ]; do shift; done
cp -R "$1" "$SEED/${2#::}"
echo "${2#::} $1" >>"$SEED/files"
EOS
stub setsid <<'EOS'
exec "$@"
EOS
stub timeout <<'EOS'
if [ "$1" = -k ]; then shift 3; else shift; fi
exec "$@"
EOS
stub base64 <<'EOS'
exec /usr/bin/env -i PATH=/usr/bin:/bin base64 "$@"
EOS
# seed <phase>: starts a machine in the phase. Its seed is in the folder seed-<phase>.
seed() {
  export SEED="$work/seed-$1"
  rm -rf "$work/dir/run"
  mkdir -p "$SEED" "$work/dir/run"
  echo "ssh-ed25519 READKEY c" >"$work/dir/run/read_key.pub"
  echo "ssh-ed25519 WRITEKEY c" >"$work/dir/run/write_key.pub"
  echo "ssh-ed25519 APPROVER c" >"$work/dir/run/approvers.target"
  run "start_machine machine.1 \"\$work/plants.sh\" '' $1" >"$SEED/out"
  grep -qxF "up.sh: m started, port 2201" "$SEED/out" || fail "phase $1: the machine did not start: $(cat "$SEED/out")"
  # What cloud-init keeps on the disk, with the files in it decoded.
  {
    cat "$SEED/user-data"
    sed -n 's/^    content: *//p' "$SEED/user-data" | while read -r text; do echo "$text" | openssl base64 -d -A; done
  } >"$SEED/kept"
}
for phase in full prepare start; do seed "$phase"; done
names() { awk '{ print $1 }' "$work/seed-$1/files" | LC_ALL=C sort | tr '\n' ' '; }
# No disk of a machine outlives it, so QEMU does not wait for the disk of the host.
for phase in full prepare start; do
  same "phase $phase: the disks with cache=unsafe" "$(grep -cE '^(if=virtio|if=none,id=disk2),format=[a-z0-9]+,file=[^,]*/run/m\.(qcow2|disk2\.img),cache=unsafe(,discard=unmap,detect-zeroes=unmap)?$' "$work/seed-$phase/args")" 2
done
same "the seed of a full start" "$(names full)" "meta-data plants.sh seawall-helper user-data "
same "the seed of a prepared disk" "$(names prepare)" "host_key host_key.pub meta-data plants.sh user-data "
same "the seed of a start from it" "$(names start)" \
  "approvers host_key host_key.pub meta-data plants.sh seawall-helper start.env user-data "

# Nothing of a run is on the seed of a prepared disk, and the search finds each value on the other seeds.
for value in READKEY WRITEKEY APPROVER HELPER; do
  ! grep -rqF "$value" "$work/seed-prepare" || fail "the seed of a prepared disk has $value"
  grep -rqF "$value" "$work/seed-start" || fail "the seed of a start has no $value"
done
begin='BEGIN [A-Z ]*PRIVATE KEY-----'
grep -q "$begin" "$work/seed-full/kept" || fail "the search for a private key does not find the one of a full start"
for phase in prepare start; do
  ! grep -q "$begin" "$work/seed-$phase/kept" || fail "phase $phase: cloud-init would keep a private key on the disk"
done
same "the id of both boots" "$(cat "$work/seed-prepare/meta-data")" "$(cat "$work/seed-start/meta-data")"
grep -q '^\(write_files\|runcmd\):' "$work/seed-start/user-data" && fail "a start from a prepared disk runs the setup"

# Each file that a prepared disk gets is an input of its key. up.sh makes the others.
{
  awk '{ print $1 }' "$work/seed-prepare/files"
  sed -n 's|^  - path: *.*/\([^/"]*\)"*$|\1|p' "$work/seed-prepare/user-data"
} | grep -vxE 'user-data|meta-data|host_key|host_key\.pub|provision\.env' >"$work/given"
[ "$(wc -l <"$work/given")" -ge 6 ] || fail "the test does not find the files of a prepared disk: $(cat "$work/given")"
run 'prepared_inputs machine.1 "$work/plants.sh"' | awk '{ print $1 }' >"$work/input-names"
while read -r name; do
  grep -qxF -- "$name" "$work/input-names" || fail "the key does not cover $name, which a prepared disk gets"
done <"$work/given"
grep -qF 'discard=unmap' "$work/seed-prepare/args" || fail "the disk of a prepared machine does not give free blocks back"
# QEMU keeps the text of a freed block that is smaller than a cluster of the file.
grep -qF -- "-o cluster_size=4k -F qcow2 -b $work/dir/images/" "$work/seed-prepare/qemu-img" ||
  fail "the disk of a prepared machine has clusters that are larger than a block of ext4"
grep -qF -- "-b $work/dir/prepared/m.qcow2" "$work/seed-start/qemu-img" || fail "a start does not use the prepared disk"
grep -qF -- "-b $work/dir/prepared/m.disk2.qcow2" "$work/seed-start/qemu-img" || fail "a start does not use the second disk"

# --- Store, scan and use -------------------------------------------------------------------------------------------

# The stub convert copies the file before the last one. With SCAN=leak, the raw copy of the disk whose content has the word
# LEAKS also has a line of the host key or the machine id.
stub qemu-img <<'EOS'
command=$1
case "$*" in *"-O raw"*) raw=yes ;; *) raw="" ;; esac
[ "$command" != rebase ] || exit 0
[ -z "$raw" ] || [ "${SCAN:-}" != unreadable ] || exit 1
while [ "$#" -gt 2 ]; do shift; done
cp "$1" "$2"
if [ -n "$raw" ] && [ "${SCAN:-}" = leak ] && grep -aq "$LEAKS" "$1"; then printf '\0\0%s\0' "$LEAK" >>"$2"; fi
EOS
ssh-keygen -q -t ed25519 -N '' -C m -f "$work/key" || exit 1
id=0123456789abcdef0123456789abcdef
store() {
  rm -rf "$work/dir/run" "$work/dir/prepared"
  mkdir -p "$work/dir/run"
  cp "$work/key" "$work/dir/run/m.host_key"
  printf 'disk one m\0' >"$work/dir/run/m.qcow2"
  printf 'disk two m\0' >"$work/dir/run/m.disk2.img"
  printf '%s\n' "$work/dir/run/m.console" >"$work/dir/run/m.console-file"
  printf 'boot\n\nseawall-range: machine id %s\r\n' "${CONSOLE_ID-$id}" >"$work/dir/run/m.console"
  # A second machine with the same disks, for STORE="machine.1 machine.2". The words m and n name the machine in the content of a disk.
  for file in m.host_key m.console; do cp "$work/dir/run/$file" "$work/dir/run/n${file#m}"; done
  printf 'disk one n\0' >"$work/dir/run/n.qcow2"
  printf 'disk two n\0' >"$work/dir/run/n.disk2.img"
  printf '%s\n' "$work/dir/run/n.console" >"$work/dir/run/n.console-file"
  cp "$work/plants.sh" "$work/dir/run/m.plants.sh"
  cp "$work/plants.sh" "$work/dir/run/n.plants.sh"
  STORE="${STORE:-machine.1}" run 'conf="$conf
$(echo "$conf" | sed -n "s/^machine.1 /machine.2 /p" | sed "s/ name m\$/ name n/")"
    store_all "$STORE"' >"$work/out"
}
fault() { run 'prepared_fault machine.1 "$work/plants.sh"'; }

store || fail "a clean disk is not stored: $(cat "$work/out")"
same "the fault of a stored disk" "$(fault)" ""
for disk in one two; do
  for leak in "$(sed -n 3p "$work/key")" "$(sed -n 4p "$work/key")" "$(sed -n 5p "$work/key")" "$id"; do
    export LEAK="$leak" LEAKS="disk $disk"
    if SCAN=leak store; then fail "disk $disk is stored with $leak"; fi
    [ ! -e "$work/dir/prepared/m.manifest" ] || fail "disk $disk has a manifest with $leak"
  done
done
# One bad disk refuses the whole set, wherever it is. Every disk is scanned and has its line.
for leaks in 'disk one m' 'disk two m' 'disk one n' 'disk two n'; do
  LEAK="$id" LEAKS="$leaks"
  if STORE="machine.1 machine.2" SCAN=leak store; then fail "a set is stored with a bad disk: $leaks"; fi
  same "$leaks: what is left of the set" "$(ls "$work/dir/prepared")" ""
  same "$leaks: a line for each disk" "$(grep -cE 'qcow2 (holds the machine id or|has no machine id and)' "$work/out")" 4
  ! grep -q 'is stored, [0-9]' "$work/out" || fail "$leaks: a disk counts as stored: $(cat "$work/out")"
done
same "the bad machine" "$(tail -n 1 "$work/out")" "up.sh: no disk of this set is stored, because of n"
STORE="machine.1 machine.2" store || fail "a clean set is not stored: $(cat "$work/out")"
same "the machines of a clean set" "$(grep -c 'is stored, [0-9]' "$work/out")" 2
# The message names the kind and the place, and never the text.
# The stubs know one partition, from byte 1024 on, with blocks of 1024 bytes: block 1 is in a file, and block 2 is free.
stub sfdisk <<'EOS'
printf '%s\n' 'label: gpt' "$2"'1 : start=           2, size=        2000, type=X'
EOS
stub debugfs <<'EOS'
case "$2 $3" in
  "show_super_stats -h $work/raw?offset=1024") echo 'Block size:               1024' ;;
  "icheck 1 "*) printf 'Block\tInode number\n1\t12\n' ;;
  "icheck 2 "*) printf 'Block\tInode number\n2\t<block not found>\n' ;;
  "ncheck 12 "*) printf 'Inode\tPathname\n12\t%s\n' "${FOUND_IN:-/etc/a}" ;;
esac
EOS
line="$(sed -n 4p "$work/key")"
{ head -c 2100 /dev/zero; printf '%s' "$line"; head -c 1000 /dev/zero; printf '%s\0' "$id"; } >"$work/raw"
printf '%s\n' "$(sed -n 3p "$work/key")" "$line" "$id" >"$work/patterns"
export work
said="$(run 'say_found m.qcow2 "$work/patterns" "$work/raw"')"
same "what a disk holds" "$said" "up.sh: m.qcow2 has a part of the host key at byte 2100, in the file /etc/a
up.sh: m.qcow2 has the machine id at byte $((3100 + ${#line})), in a block of no file"
# The folder of the journal has the id as its name.
said="$(FOUND_IN="/var/log/journal/$id/system.journal" run 'say_found m.qcow2 "$work/patterns" "$work/raw"')"
same "a path with the id" "$(head -n 1 <<<"$said")" \
  "up.sh: m.qcow2 has a part of the host key at byte 2100, in the file /var/log/journal/<id>/system.journal"
! grep -qF "$id" <<<"$said" || fail "the message has the id of the machine"
rm "$work/bin/sfdisk" "$work/bin/debugfs"
LEAK="$line" LEAKS="disk one"
if SCAN=leak store; then fail "a disk is stored with a line of the key"; fi
grep -q 'has a part of the host key at byte [0-9]' "$work/out" || fail "no place of the key: $(cat "$work/out")"
! grep -qF "$line" "$work/out" || fail "the message has the key"
if CONSOLE_ID=0123 store; then fail "a disk is stored without the id of its machine"; fi
if SCAN=unreadable store; then fail "a disk that cannot be scanned is stored"; fi
[ ! -e "$work/dir/prepared/m.manifest" ] || fail "a disk that cannot be scanned has a manifest"
same "the scan with a failed grep" "$(
  stub grep <<<'exit 2'
  run 'scan_disk "$work/code.fd" "$work/vars.fd" "$work/raw"' | tail -n 1
  rm "$work/bin/grep"
)" "up.sh: the scan of $work/code.fd for keys failed"

# refused <name> <part of the fault> <shell text>: stores the disk, changes something and asks again.
refused() {
  local got
  store || fail "$1: not stored"
  (cd "$work/dir/prepared" && eval "$3")
  got="$(fault)"
  case "$got" in
    *"$2"*) ;;
    *) fail "$1: the fault is '$got'" ;;
  esac
}
refused "no manifest" "is missing" 'rm m.manifest'
refused "no disk" "is missing or damaged" 'rm m.qcow2'
refused "a cut disk" "is missing or damaged" ': >m.qcow2'
refused "another second disk" "is missing or damaged" 'echo x >>m.disk2.qcow2'
refused "no second disk" "is missing or damaged" 'rm m.disk2.qcow2'
refused "a cut manifest" "another form" 'sed 3d m.manifest >x; mv x m.manifest'
refused "a manifest without the second disk" "another form" 'sed "s/^disk2 .*/disk2 none/" m.manifest >x; mv x m.manifest'
refused "a manifest with a line more" "another form" 'echo more >>m.manifest'
refused "another key" "another key" 'sed "s/^key ./key g/;s/g/0/;s/^key 0/key 1/" m.manifest >x; sed "1s/.\$/0/;1s/^key ../key 00/" x >m.manifest'
refused "a key that cannot be made" "cannot be made" 'mv "$work/code.fd" "$work/code.gone"'
mv "$work/code.gone" "$work/code.fd"
store
same "a machine with a boot_kernel" "$(KERNEL=6.1.0-9-amd64 fault)" "the machine has a boot_kernel"

# The choice of each start.
# choose <value of prepared_var>: the output and the exit code.
choose() {
  rm -f "$work/dir/run/m.prepared"
  cp "$work/plants.sh" "$work/dir/run/m.plants.sh"
  PREPARED="$1" CHOOSE="$work/choose.sh" run 'machines=machine.1 prepared_var=$PREPARED
    get_lists() { echo lists; }
    . "$CHOOSE"; echo "went on"'
  [ ! -e "$work/dir/run/m.prepared" ] || echo marked
}
same "a disk that fits" "$(choose true)" $'up.sh: m starts from its prepared disk\nwent on\nmarked'
same "no prepared disks" "$(choose "")" $'lists\nwent on'
echo x >>"$work/dir/prepared/m.qcow2"
same "a damaged disk" "$(choose true)" "up.sh: m gets the full setup, because it has no prepared disk that fits: $work/dir/prepared/m.qcow2 is missing or damaged
lists
went on"
same "a damaged disk that must fit" "$(choose require)" \
  "up.sh: m has no prepared disk that fits: $work/dir/prepared/m.qcow2 is missing or damaged"

# wait_sealed takes only a machine that sealed its disk and ended.
take "$up" "$work/up-functions.sh" step_report slowest_step provision_output elapsed say_phase check_provision late
# sealed <console text> <exit code of QEMU>
sealed() {
  printf '%s\n' "$1" >"$work/console"
  run "printf '%s\n' \"\$work/console\" >\"\$run/m.console-file\"; date +%s >\"\$run/m.started\"; rm -f \"\$run/m.pid\"
    (exit $2) & echo \$! >\"\$run/m.launcher.pid\"
    wait_sealed machine.1; echo stored"
}
same "a sealed machine" "$(sealed 'seawall-range: disk sealed' 0 | tail -n 1)" stored
# not_sealed <name> <part of the reason> <console text> <exit code of QEMU>
not_sealed() {
  local got
  got="$(sealed "$3" "$4")"
  case "$got" in *"$2"*) ;; *) fail "$1: the reason is '$got'" ;; esac
  same "$1: the end" "$(printf '%s\n' "$got" | tail -n 1)" "up.sh: no disk is stored, because these machines did not seal theirs: m"
}
not_sealed "a machine without a seal" "stopped before its disk was sealed" nothing 0
not_sealed "a killed machine" "QEMU ended with 124" 'seawall-range: disk sealed' 124
not_sealed "a failed setup" "the provision script failed" 'seawall-range: provision failed (exit 1)' 0
# One run gives the reason of each machine. The first one still runs, as a machine does after a failed script.
got="$(run 'conf="$conf
machine.2 name n
machine.3 name o"
  for name in m n o; do
    printf "%s\n" "$work/$name.console" >"$run/$name.console-file"
    date +%s >"$run/$name.started"
    rm -f "$run/$name.pid"
    true & echo $! >"$run/$name.launcher.pid"
  done
  echo $$ >"$run/m.pid"
  printf "%s\n" "cloud-init[7]: reason of m" "seawall-range: provision failed (exit 1)" >"$work/m.console"
  printf "%s\n" "seawall-range: disk sealed" >"$work/n.console"
  printf "%s\n" "cloud-init[7]: reason of o" "seawall-range: provision failed (exit 1)" >"$work/o.console"
  wait_sealed "machine.1 machine.2 machine.3"; echo stored')"
for text in "  reason of m" "up.sh: n is sealed after" "  reason of o"; do
  case "$got" in *"$text"*) ;; *) fail "several machines: no '$text' in '$got'" ;; esac
done
same "several machines: the end" "$(printf '%s\n' "$got" | tail -n 1)" "up.sh: no disk is stored, because these machines did not seal theirs: m o"

# --- The arguments of up.sh ----------------------------------------------------------------------------------------

# refuses <name> <exit code> <message> <SEAWALL_RANGE_PREPARED> <SEAWALL_CHECK_ALL> <argument>...
refuses() {
  local name="$1" want="$2" message="$3" prepared="$4" all="$5" code=0
  shift 5
  SEAWALL_RANGE_DIR="$work/none" SEAWALL_RANGE_HELPER="$work/none" SEAWALL_RANGE_PREPARED="$prepared" \
    SEAWALL_CHECK_ALL="$all" sh "$up" "$@" >"$work/out" 2>&1 || code=$?
  same "$name: exit code" "$code" "$want"
  grep -qF -- "$message" "$work/out" || fail "$name: no '$message': $(cat "$work/out")"
}
refuses "an unknown value" 1 "SEAWALL_RANGE_PREPARED must be true, require or false: yes" yes ""
refuses "the daily run" 1 "SEAWALL_CHECK_ALL is true, so every machine gets the full setup" true true
refuses "the daily run must not require one" 1 "does not go with SEAWALL_CHECK_ALL=true" require true
refuses "--prepare with one machine" 2 "usage: up.sh" "" "" --prepare --machine debian-clean
refuses "--prepared-key with a variant" 2 "usage: up.sh" "" "" --prepared-key --variant x y

# --- provision.sh --------------------------------------------------------------------------------------------------

take "$provision" "$work/provision-functions.sh" changed_modes runtime_lines filesystems search key_files remove_ids clean_filesystem \
  free_blocks zero_free unit seal restart_rsyslog wait_restarts after_boot
printf '%s\n' '00755 0 0 /var/log' '00600 0 4 /var/log/a b' '02755 0 0 /var/log/journal' '00644 0 0 /gone' >"$work/before"
printf '%s\n' '00775 0 104 /var/log' '00600 0 4 /var/log/a b' '02755 0 0 /var/log/journal' '00644 0 0 /new' >"$work/now"
same "the modes that a boot changed" "$(sh -c '. "$1"; changed_modes "$2" "$3"' sh "$work/provision-functions.sh" \
  "$work/before" "$work/now")" '00755 0 0 /var/log'

# Each command of a plant script is on one of two lists: a boot keeps its result, or runtime_lines runs it again. A
# new form fails here, and then somebody decides. Functions and quoted texts of several lines are left out. The marks
# and the checks of the plants, must_* and check_plants with its list, change nothing.
keeps="^(set -eu|umask 022|mkdir -p |install -o |printf |chmod |rm -f |if \\[ -s |apt-mark |DEBIAN_FRONTEND=|entries=|awk |cat \"\\\$entries\" >|lost=0\$|step |read_packages\$|must_[a-z_]+( |\$)|check_plants |useradd |groupadd |passwd -d |second_disk |systemctl (daemon-reload|unmask|enable|disable|mask|try-reload-or-restart)( |\$))"
for script in "$expected"/*-planted.sh "$expected"/*-clean.sh "$expected"/*-default.sh; do
  awk '
    function quotes(s) { return gsub(/\047/, "", s) }
    skip { if ($0 == "}") skip = 0; next }
    list { if ($0 == "PLANTS") list = 0; next }
    /^check_plants <<.PLANTS.$/ { list = 1 }
    open { if (quotes($0) % 2) open = 0; next }
    /^[a-z_0-9]+\(\) \{$/ { skip = 1; next }
    /^#/ || /^$/ { next }
    { print; if (quotes($0) % 2) open = 1 }' "$script" >"$work/commands"
  sh -c '. "$1"; runtime_lines "$2"' sh "$work/provision-functions.sh" "$script" >"$work/runtime"
  other="$(grep -vE "$keeps" "$work/commands" | grep -vxFf "$work/runtime" | cut -c1-120 | sort -u | head -n 3)"
  [ -z "$other" ] || fail "${script##*/}: does a boot keep this? $other"
  same "${script##*/}: sysctl values and their checks" "$(grep -c '^sysctl -q -w ' "$work/runtime")" \
    "$(grep -c '^\[ "\$(sysctl -n ' "$work/runtime")"
  sh -n "$work/runtime" || fail "${script##*/}: the runtime lines are no shell script"
done
grep -q '^modprobe -- ' "$expected/debian-planted.sh" || fail "the test finds no modprobe in debian-planted.sh"

# The seal, on two folders in place of the two disks. The stub of mount moves a folder to the second mount point, and
# umount moves it back.
sed -E 's#(^|[ "=(>])/run/seawall-range-below#\1$BELOW#g; s#(^|[ "=(>])/(etc|var|home|root|run|usr|dev/ttyS0)([/ ]|$)#\1$ROOT/\2\3#g' \
  "$work/provision-functions.sh" >"$work/seal.sh"
# The seal removes files, so it runs only when no path of this host is left in it.
sed -E '/^ *#/d; /^    \$4 !~ /d; s#"?/dev/(stderr|null|zero)"?##g' "$work/seal.sh" >"$work/paths" || exit 1
if [ ! -s "$work/paths" ] || grep -E '(^|[ "=(>])/(etc|var|home|root|run|usr|dev|mnt)' "$work/paths"; then
  fail "the seal has a path outside the folder of the test"
  exit 1
fi
stub systemctl <<'EOS'
case "$1" in
  is-active) exit "${ACTIVE:-1}" ;;
  show) echo 6 ;;
  cat) exit 0 ;;
esac
echo "systemctl $*"
EOS
for tool in journalctl sync; do stub "$tool" <<<"echo \"$tool \$*\""; done
stub python3 <<'EOS'
case "$2" in *'0x4004662B, struct.pack("I", 2)'*) echo "clear $3" ;; esac
EOS
stub fstrim <<'EOS'
echo "fstrim $*"
[ "${TRIM:-}" != fails ]
EOS
# dd must stay a stub here: the real one would fill the disk of this host.
stub dd <<'EOS'
for word; do case "$word" in of=*) file="${word#of=}" ;; bs=*) size="${word#bs=}" ;; esac; done
echo zeros >"$file"
echo "zeros $file $size"
exit 1
EOS
stub df <<'EOS'
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/vda15 100 100 %s 100%% %s\n' "${FREE:-0}" "$2"
EOS
stub findmnt <<'EOS'
case "$*" in *--target*) if [ "$5" = "$EFI" ]; then echo vfat; else echo ext4; fi; exit ;; esac
echo "8:1 / ext4 /dev/vda1 $ROOT"
echo "8:32 /var ext4 /dev/vdc[/var] $ROOT/var"
echo "8:32 ${DISK2_ROOT:-/} ext4 /dev/vdc $DISK2"
echo "8:15 / vfat /dev/vda15 $EFI"
echo "7:0 / squashfs /dev/loop0 /snap/core/1"
echo "0:30 / tmpfs tmpfs $ROOT/tmp"
[ -z "${MORE:-}" ] || echo "$MORE"
EOS
stub mount <<'EOS'
[ "$1" = --bind ] || exit 1
rmdir "$3" && mv "$2" "$3" && echo "$2" >"$3.from"
EOS
stub umount <<'EOS'
[ "$1" = "$BELOW" ] || exit 0
mv "$1" "$(cat "$1.from")"
EOS
# seals <name>: seals a machine with the folders $work/<name>/{root,disk2,efi}, and prints the exit code. BEFORE changes
# them. On the second disk, var/log is below the mount of var_log, so the machine itself never shows it.
ids=(var/lib/samba/private/secrets.tdb etc/bind/rndc.key etc/ssl/private/ssl-cert-snakeoil.key etc/ssl/certs/ssl-cert-snakeoil.pem
  var/lib/systemd/random-seed var/lib/systemd/credential.secret var/lib/dbus/machine-id var/lib/systemd/timers/stamp-a.timer
  "var/log/journal/$id/system.journal")
seals() {
  export ROOT="$work/$1/root" DISK2="$work/$1/disk2" EFI="$work/$1/efi" BELOW="$work/$1/below"
  local folder file
  for folder in "$ROOT" "$DISK2"; do
    for file in "${ids[@]}"; do
      mkdir -p "$(dirname "$folder/$file")"
      echo secret >"$folder/$file"
    done
    mkdir -p "$folder/var/log/journal/seawall-range" "$folder/usr/share"
    # A package can have a key, such as one of its tests.
    cp "$work/key" "$folder/usr/share/example"
  done
  rm -r "${DISK2:?}/usr"
  mkdir -p "$DISK2/var_log/journal/$id" "$EFI" "$ROOT/etc/ssh" "$ROOT/etc/systemd/system" "$ROOT/home" "$ROOT/run" \
    "$ROOT/usr/local/sbin" "$ROOT/dev" "$work/$1/stage"
  echo journal >"$DISK2/var_log/journal/$id/user.journal"
  echo "Runtime Journal (/run/log/journal/$id) is 4M" >"$DISK2/var_log/syslog"
  echo "$id" >"$ROOT/etc/machine-id"
  cp "$work/key" "$ROOT/etc/ssh/ssh_host_ed25519_key"
  echo public >"$ROOT/etc/ssh/ssh_host_ed25519_key.pub"
  ln -s nowhere "$ROOT/vmlinuz"
  eval "${BEFORE:-}"
  STAGE="$work/$1/stage" PATH="$work/bin:$PATH" sh -c 'set -eu; stage=$STAGE seed=$ROOT/seed host_key=$ROOT/etc/ssh/ssh_host_ed25519_key
    step() { :; }
    record_modes() { echo modes; }
    . "$1"; seal' sh "$work/seal.sh" >"$work/out" 2>&1
  echo $?
}
same "the seal" "$(ACTIVE=0 seals good)" 0
grep -q 'disk sealed' "$work/good/root/dev/ttyS0" || fail "the seal writes no mark: $(cat "$work/out")"
same "the last call" "$(tail -n 1 "$work/out")" 'systemctl --no-block poweroff'
for service in syslog.socket smbd.service nmbd.service rsyslog.service systemd-random-seed.service; do
  grep -qxF "systemctl stop $service" "$work/out" || fail "the seal does not stop $service"
done
# The socket would start rsyslog again.
same "the first stop" "$(grep '^systemctl stop' "$work/out" | head -n 1)" "systemctl stop syslog.socket"
# The journal of ext4 is cleared and the free blocks go back, on each file system and after the last file went.
same "the free blocks" "$(sed -n '/^systemctl enable seawall-range-start/,$p' "$work/out" | sed "s|$work/good/||" |
  grep -E '^(clear|fstrim|zeros)' | tr '\n' ';')" \
  "clear root;fstrim -v root;clear disk2;fstrim -v disk2;zeros efi/seawall-range-zeros 65536;zeros efi/seawall-range-rest 512;fstrim -v efi;"
same "the files of zeros on a sealed disk" "$(ls "$work/good/efi")" ""
rm "$work/good/root/dev/ttyS0" "$work/good/root/usr/share/example"
left="$(grep -rlE "$id|PRIVATE KEY" "$work/good/root" "$work/good/disk2" "$work/good/efi")"
same "keys and ids on a sealed disk" "$left" ""
same "names with the id on a sealed disk" "$(find "$work/good" -name "$id")" ""
same "the log keeps its text" "$(cat "$work/good/disk2/var_log/syslog")" \
  "Runtime Journal (/run/log/journal/00000000000000000000000000000000) is 4M"
for file in machine-id ssh/ssh_host_ed25519_key ssh/ssh_host_ed25519_key.pub; do
  [ -f "$work/good/root/etc/$file" ] && [ ! -s "$work/good/root/etc/$file" ] || fail "/etc/$file is not empty"
done
for disk in root disk2; do
  for file in "${ids[@]}"; do [ ! -e "$work/good/$disk/$file" ] || fail "the seal leaves $file on $disk"; done
  [ -d "$work/good/$disk/var/log/journal/seawall-range" ] || fail "the seal removes the planted folder of the journal"
done
for name in identity start; do
  grep -q "provision.sh $name\$" "$work/good/root/etc/systemd/system/seawall-range-$name.service" || fail "no unit for $name"
done
# unsealed <name> <BEFORE> <part of the reason>: the seal fails and writes no mark.
unsealed() {
  same "$1: exit code" "$(BEFORE="$2" seals "$1")" 1
  ! grep -rq 'disk sealed' "$work/$1" || fail "$1: the disk counts as sealed"
  grep -qF -- "$3" "$work/out" || fail "$1: another reason: $(cat "$work/out")"
}
unsealed key-on-the-root 'cp "$work/key" "$ROOT/home/id"' /home/id
unsealed key-of-the-machine 'cp "$work/key" "$ROOT/usr/local/id"' /usr/local/id
unsealed key-below-a-mount 'mkdir -p "$DISK2/var/log/old"; cp "$work/key" "$DISK2/var/log/old/id"' /var/log/old/id
unsealed key-at-boot 'cp "$work/key" "$EFI/id"' /below/id
unsealed with-the-helper 'echo x >"$ROOT/usr/local/sbin/seawall-helper"' "must not have the helper"
unsealed no-id ': >"$ROOT/etc/machine-id"' "has no id"
TRIM=fails unsealed no-trim '' "fstrim -v"
FREE=4 unsealed no-zeros '' "has free blocks without zeros"
# A search that breaks off proves nothing. The stub fails only for the id, and then only for the private keys.
for name in id key; do
  text="$id"
  [ "$name" = id ] || text='PRIVATE KEY'
  stub grep <<EOS
case "\$1:\$*" in -rla:*"$text"*) PATH=/usr/bin:/bin grep "\$@"; exit 2 ;; esac
PATH=/usr/bin:/bin exec grep "\$@"
EOS
  unsealed "broken-search-$name" '' "a search for keys and ids failed"
  rm "$work/bin/grep"
done
MORE="8:48 / xfs /dev/vdd /srv" unsealed unknown-type '' "does not know the file system"
DISK2_ROOT=/var_log unsealed no-root '' "no mount shows the root"

# The start does each thing that a boot loses, and installs the helper last.
for function in settle install_keys clock install_helper restore_modes restart_rsyslog wait_restarts runtime_lines; do
  echo "$function() { echo \"did $function\" >>\"\$DONE\"; }"
done >"$work/did.sh"
mkdir -p "$work/start"
DONE="$work/done" ROOT="$work/start" PATH="$work/bin:$PATH" sh -c 'set -eu; stage=$ROOT seed=$ROOT/seed
  step() { :; }
  . "$1"; . "$2"; after_boot' sh "$work/seal.sh" "$work/did.sh" >"$work/out" 2>&1 || fail "the start fails: $(cat "$work/out")"
same "the work of a start" "$(tr '\n' ';' <"$work/done")" \
  "did settle;did install_keys;did runtime_lines;did restart_rsyslog;did wait_restarts;did restore_modes;did clock;did install_helper;"
# With the real runtime_lines, the lines run.
printf '%s\n' "modprobe -- 'rds'" "sysctl -q -w 'a.b'='1'" >"$work/start/seed"
stub modprobe <<<'echo "modprobe $*"'
stub sysctl <<<'echo "sysctl $*"'
sed '/^runtime_lines/d' "$work/did.sh" >"$work/did-less.sh"
sed 's#"$seed/plants.sh"#"$seed"#' "$work/seal.sh" >"$work/seal-start.sh"
DONE="$work/done" ROOT="$work/start" PATH="$work/bin:$PATH" sh -c 'set -eu; stage=$ROOT seed=$ROOT/seed
  step() { :; }
  . "$1"; . "$2"; after_boot' sh "$work/seal-start.sh" "$work/did-less.sh" >"$work/out" 2>&1
same "the runtime lines of a start" "$(grep -E '^(modprobe|sysctl)' "$work/out" | tr '\n' ';')" "modprobe -- rds;sysctl -q -w a.b=1;"
# rsyslog starts without the drop-ins of the plants, which come back.
export ROOT="$work/start"
mkdir -p "$ROOT/etc/rsyslog.d"
echo plant >"$ROOT/etc/rsyslog.d/zz-seawall-range-a.conf"
stub systemctl <<'EOS'
case "$1" in
  cat) exit 0 ;;
  is-enabled) echo "$ENABLED"; [ "$ENABLED" = enabled ]; exit ;;
  restart) ls "$ROOT/etc/rsyslog.d" | sed 's/^/seen /' ;;
esac
echo "systemctl $*"
EOS
restarts() { ENABLED="$1" PATH="$work/bin:$PATH" sh -c 'set -eu; stage=$ROOT; . "$1"; restart_rsyslog' sh "$work/seal.sh"; }
same "rsyslog" "$(restarts enabled)" "systemctl restart rsyslog.service"
# Without its alias syslog.service, a disabled rsyslog does not start after a boot.
same "an rsyslog that a plant disabled" "$(restarts disabled | tr '\n' ';')" \
  "systemctl enable rsyslog.service;systemctl restart rsyslog.service;systemctl disable rsyslog.service;"
same "the settings of rsyslog" "$(cat "$ROOT/etc/rsyslog.d/zz-seawall-range-a.conf")" plant

# --- scripts/range-disks.sh ----------------------------------------------------------------------------------------

script="$root/scripts/range-disks.sh"
a="$(printf 'a%.0s' $(seq 64))" b="$(printf 'b%.0s' $(seq 64))" c="$(printf 'c%.0s' $(seq 64))"
history="$work/history"
git init -q "$history"
commit() { git -C "$history" -c user.name=t -c user.email=t@example.org commit -q --allow-empty -m "$1"; git -C "$history" rev-parse HEAD; }
on_main="$(commit one)"
git -C "$history" update-ref refs/remotes/origin/main HEAD
elsewhere="$(commit two)"
# The stub gh has the runs of the event push in RUNS and the artifacts of run <id> in the file artifacts-<id>.
stub gh <<'EOS'
case "$2" in
  *"/runs?branch=main&status=success&event=push&"*) [ "$RUNS" != fails ] || exit 1; printf '%s' "$RUNS" ;;
  *"/runs?branch=main&status=success&event="*) ;;
  *"/actions/runs/"*) id=${2#*/actions/runs/}; cat "$ARTIFACTS/artifacts-${id%%/*}" ;;
  *) exit 1 ;;
esac
EOS
printf '%s\n' "range-disks-$a-7-1-$b" other "range-disks-$a-7-1-short" "range-disks-$a-$b" >"$work/artifacts-1"
echo "range-disks-$a-8-2-$c" >"$work/artifacts-2"
good=".github/workflows/range-disks.yml push main success o/r o/r"
# trusted <lines of runs>
trusted() { (cd "$history" && RUNS="$1" ARTIFACTS="$work" GH_REPO=o/r PATH="$work/bin:$PATH" bash "$script" trusted 2>/dev/null); }
same "a run on main" "$(trusted "1 $on_main $good"$'\n')" "$a:7-1:$b"
same "two runs on main, the newest first" "$(trusted "1 $on_main $good"$'\n'"2 $on_main $good"$'\n'"1 $on_main $good"$'\n')" "$a:8-2:$c,$a:7-1:$b"
# distrusts <name> <line of the run>: the run vouches for nothing, and the script fails.
distrusts() {
  local got
  if got="$(trusted "$2"$'\n')"; then fail "$1 vouches for disks: $got"; fi
  same "$1, with a run on main" "$(trusted "2 $on_main $good"$'\n'"$2"$'\n')" "$a:8-2:$c"
}
distrusts "a commit outside main" "1 $elsewhere $good"
distrusts "another workflow" "1 $on_main ${good/range-disks.yml/other.yml}"
distrusts "a pull request" "1 $on_main ${good/ push / pull_request }"
distrusts "another branch" "1 $on_main ${good/ main / topic }"
distrusts "a failed run" "1 $on_main ${good/success/failure}"
distrusts "a branch main of a fork" "1 $on_main ${good% o/r} fork/r"
if trusted fails; then fail "no answer of GitHub vouches for disks"; fi

same "the newest record of a digest" "$(bash "$script" record "$a" "$b:9-1:$a,$a:8-2:$c,$a:7-1:$b")" "8-2 $c"
for list in "" "$b:7-1:$a" "$a:7-1:short" "$a:$b"; do
  if bash "$script" record "$a" "$list" 2>/dev/null; then fail "the list '$list' has a record"; fi
done

# As actions/cache does it: the archive is kept, and only its checksum decides.
export GITHUB_WORKSPACE="$work/ws/repo/repo" SEAWALL_KEPT_ARCHIVE="$work/kept.archive"
folder="$work/ws/temp/prepared"
mkdir -p "$GITHUB_WORKSPACE" "$folder"
echo disk >"$folder/m.qcow2"
printf 'key %s\ndisk %s\ndisk2 none\n' "$a" "$(sha256sum <"$folder/m.qcow2" | cut -d' ' -f1)" >"$folder/m.manifest"
tar -cf "$work/plain" -P -C "$GITHUB_WORKSPACE" ../../temp/prepared
gzip -c "$work/plain" >"$work/archive"
# gzip in place of zstd, which is no tool of check.sh.
# GNU tar adds an argument -d of its own, and the tar of macOS adds none.
stub zstd <<<'case "$*" in "-d --long=30" | "-d --long=30 -d") exec gzip -d -c ;; *) exit 1 ;; esac'
# unpacks <checksum>
unpacks() { PATH="$work/bin:$PATH" bash "$script" unpack "$SEAWALL_KEPT_ARCHIVE" "$folder" "$1"; }
archive_sum="$(sha256sum <"$work/archive" | cut -d' ' -f1)"
bash "$script" keep "$work/keep"
# keeps: calls tar like the action.
keeps() {
  cp "$work/archive" "$work/downloaded"
  rm -rf "$folder"
  PATH="$work/keep:$PATH" tar -xf "$work/downloaded" -P -C "$GITHUB_WORKSPACE" --use-compress-program unzstd
}
keeps || fail "the archive is not kept"
[ ! -e "$folder" ] || fail "the archive is unpacked before its check"
if unpacks "$b" 2>"$work/out"; then fail "an archive that main did not store is unpacked"; fi
grep -q "for which main vouches" "$work/out" || fail "no reason: $(cat "$work/out")"
[ ! -e "$folder" ] || fail "an archive that main did not store leaves files"
if unpacks "$archive_sum" 2>/dev/null; then fail "a missing archive counts"; fi
keeps
unpacks "$archive_sum" || fail "the archive of main is not unpacked"
same "the content" "$(cat "$folder/m.qcow2" 2>&1)" disk
bash "$script" sizes "$folder" >"$work/out" || fail "the sizes: $(cat "$work/out")"
grep -q '^all disks: ' "$work/out" || fail "no sum of the sizes"
echo x >>"$folder/m.qcow2"
if bash "$script" sizes "$folder" >/dev/null 2>&1; then fail "a damaged disk passes the check after the save"; fi
if PATH="$work/keep:$PATH" tar -tf "$work/archive" 2>/dev/null; then fail "tar of keep takes another call"; fi

# --- The workflows -------------------------------------------------------------------------------------------------

disks="$(grep -vE '^ *#' "$root/.github/workflows/range-disks.yml")"
integration="$(grep -vE '^ *#' "$root/.github/workflows/integration.yml")"
block() { awk -v key="$1:" '$0 == key { on = 1; next } on && /^[^ ]/ { on = 0 } on && NF' <<<"$disks"; }
line() { grep -qxF -- "$2" <<<"$1" || fail "workflow: no line '$2'"; }
same "range-disks: triggers" "$(block on)" '  push:
    branches: [main]
  schedule:
    - cron: "23 5 * * *"
  workflow_dispatch:'
same "range-disks: rights" "$(block permissions)" $'  contents: read\n  actions: read'
same "range-disks: blocks of rights" "$(grep -c 'permissions:' <<<"$disks")" 1
same "range-disks: tokens" "$(grep -E 'GH_TOKEN|github\.token|secrets\.' <<<"$disks")" '          GH_TOKEN: ${{ github.token }}'
line "$disks" "    if: github.ref == 'refs/heads/main'"
line "$disks" '          SEAWALL_RANGE_PREPARED: require'
line "$disks" '    shell: bash'
! grep -q 'continue-on-error' <<<"$disks" || fail "range-disks: continue-on-error hides a failure"
same "range-disks: checkouts without the token" "$(grep -c 'persist-credentials: false' <<<"$disks")" \
  "$(grep -c 'uses: actions/checkout@' <<<"$disks")"
same "actions without a pin" "$(printf '%s\n' "$disks" "$integration" | grep -E '^ *(- )?uses: actions/' | grep -Ev '@[0-9a-f]{40} # v')" ""
same "range-disks: the order of the steps" "$(grep -oE '(up\.sh --prepare |check-integration\.sh ""|cache/save|cache/restore|range-disks\.sh (trusted|record|keep|unpack|sizes)|upload-artifact)' <<<"$disks" | tr '\n' ';')" \
  'range-disks.sh trusted;range-disks.sh record;cache/restore;up.sh --prepare ;range-disks.sh sizes;check-integration.sh "";cache/save;range-disks.sh keep;cache/restore;range-disks.sh unpack;range-disks.sh sizes;upload-artifact;'
# Every case runs before the save, so the job names no cases.
same "range-disks: a choice of cases" "$(grep -E 'INTEGRATION_(CASES|GROUP)|CHECK_ALL' <<<"$disks")" ""
line "$disks" '          fail-on-cache-miss: true'
# Only disks with a record of an earlier run are not tested again. Each step of the setup and the test has the same
# condition, and the entry of this run has its number.
line "$disks" "        if: steps.tested.outputs.entry != ''"
same "range-disks: the entries" "$(grep -E '^          key: ' <<<"$disks" | sed 's/.*digest }}-//' | tr '\n' ';')" \
  '${{ steps.tested.outputs.entry }};${{ github.run_id }}-${{ github.run_attempt }};${{ steps.entry.outputs.entry }};'
line "$disks" "          ENTRY: \${{ steps.cache.outputs.cache-hit == 'true' && steps.tested.outputs.entry || format('{0}-{1}', github.run_id, github.run_attempt) }}"
line "$disks" "          TESTED: \${{ steps.cache.outputs.cache-hit == 'true' && steps.tested.outputs.sum || '' }}"
line "$disks" '          scripts/range-disks.sh unpack "$archive" "$RUNNER_TEMP/seawall-range/prepared" "${TESTED:-$sum}"'
line "$disks" '          [ -n "$TESTED" ] || cat "$RUNNER_TEMP"/seawall-range/prepared/*.manifest | cmp - "$RUNNER_TEMP/tested"'
same "range-disks: the steps without tested disks" "$(grep -c "^        if: steps.cache.outputs.cache-hit != 'true'\$" <<<"$disks")" 6
line "$disks" '          name: ${{ steps.record.outputs.name }}'
limits="$(sed -n 's/^        timeout-minutes: //p' <<<"$disks")"
same "range-disks: limits of the steps" "$(grep -c . <<<"$limits")" "$(grep -c '^      - ' <<<"$disks")"
[ "$(awk '{ sum += $1 } END { print sum }' <<<"$limits")" -lt "$(sed -n 's/^    timeout-minutes: //p' <<<"$disks")" ] ||
  fail "range-disks: the steps take more minutes than the job has"
for pin in RUSTUP_VERSION RUSTUP_SHA256 EVERYSTATE_VERSION EVERYSTATE_SHA256; do
  same "range-disks: $pin" "$(sed -n "s/^      $pin: //p" <<<"$disks")" "$(sed -nE "s/^ +$pin: //p" <<<"$integration")"
done
# Every distribution is in one job.
same "range-disks: the distributions" \
  "$(sed -n 's/^            distributions: //p' <<<"$disks" | tr ',' '\n' | sort | tr '\n' ' ')" \
  "$(sed -n 's/^distribution = "\(.*\)"$/\1/p' "$root/range/machines.toml" | tr ' ' - | sort -u | tr '\n' ' ')"
# Only range-disks.yml saves disks, and no leg takes one in the daily run or a release.
same "workflows that save a cache" "$(grep -rlE 'actions/cache(/save)?@' "$root/.github" | sed 's|.*/||' | tr '\n' ' ')" "range-disks.yml "
same "both use one version of the cache action" \
  "$(printf '%s\n' "$disks" "$integration" | grep -oE 'actions/cache/[a-z]+@.*' | sed 's/.*@//' | sort -u | wc -l | tr -d ' ')" 1
line "$integration" "          && (github.event_name == 'pull_request' || github.event_name == 'merge_group')"
line "$integration" "          SEAWALL_RANGE_PREPARED: \${{ steps.unpack.outputs.disks == 'yes' }}"
# The checksums come from the job plan, and the archive stays whole until its check.
line "$integration" '      disks: ${{ steps.disks.outputs.disks }}'
line "$integration" '          if disks="$(scripts/range-disks.sh trusted)"; then'
line "$integration" '          TRUSTED: ${{ needs.plan.outputs.disks }}'
line "$integration" '          SUM: ${{ steps.disks.outputs.sum }}'
# An entry has all machines of a pair of distributions. So a leg asks for the digest of its whole pair, also when it
# starts only the planted machines, and both files have the same pairs.
for name in disks integration; do
  same "$name: the digest of the pair" "$(grep -c 'digest="$(range/up.sh --prepared-key --distribution "$DISTRIBUTIONS")"' <<<"${!name}")" 1
done
pairs="$(sed -n 's/^ *distributions: \([a-z0-9.,-]*\)$/\1/p' <<<"$disks" | sort)"
same "the number of pairs" "$(grep -c , <<<"$pairs")" 2
same "the pairs of the legs" "$(grep -o 'distributions: "[a-z0-9.,-]*,[a-z0-9.,-]*"' "$root/scripts/check-integration.sh" | cut -d'"' -f2 | sort)" "$pairs"
# Without the folder on PATH, the tar of the system unpacks the archive before its check.
for name in disks integration; do
  same "$name: the line after keep" "$(grep -A1 -F 'range-disks.sh keep "$RUNNER_TEMP/keep"' <<<"${!name}" | tail -n +2 | sed 's/^ *//')" \
    'echo "$RUNNER_TEMP/keep" >> "$GITHUB_PATH"'
done
same "integration: the order of the steps" \
  "$(grep -oE '(range-disks\.sh [a-z]+|cache/restore|check-integration\.sh "")' <<<"$integration" | tr '\n' ';')" \
  'range-disks.sh trusted;range-disks.sh record;range-disks.sh keep;cache/restore;range-disks.sh unpack;check-integration.sh "";'
same "every restore keeps the archive, except one that only looks" "$(printf '%s\n' "$disks" "$integration" |
  grep -cE 'SEAWALL_KEPT_ARCHIVE:|lookup-only: true')" "$(printf '%s\n' "$disks" "$integration" | grep -c 'cache/restore@')"
# Only the job plan may read the runs.
same "integration: rights" "$(grep -cE '^ +actions: read$' <<<"$integration")" 1
same "integration: other rights" "$(grep -E '^ +[a-z-]+: write|write-all' <<<"$integration")" ""

[ "$failures" -eq 0 ] || exit 1
echo "test_range_prepared: PASS"
