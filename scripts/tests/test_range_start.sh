#!/usr/bin/env bash
# Tests how range/up.sh gives QEMU the two loader devices, which clear at each reset what the UEFI firmware
# reads at its start: the function has_loader, the check that calls it, and the function start_machine. It takes
# them out of the script and runs them with sh and with stub programs, so it starts no virtual machine.
#
# check.sh runs this test when one of these changes: range/up.sh
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-start.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_start: FAIL $1"
  failures=$((failures + 1))
}

for name in die get_optional get has_loader image_file lists_name copy_lists b64 write_file log_stem start_machine; do
  sed -n "/^$name() {\$/,/^}\$/p" "$root/range/up.sh" >"$work/one.sh"
  if [ "$(tail -n 1 "$work/one.sh")" != '}' ]; then
    echo "test_range_start: FAIL range/up.sh has no function $name"
    exit 1
  fi
  cat "$work/one.sh" >>"$work/functions.sh"
done
sed -n '/^loader=""$/,/^fi$/p' "$root/range/up.sh" >"$work/check.sh"
if [ "$(tail -n 1 "$work/check.sh")" != 'fi' ]; then
  echo "test_range_start: FAIL range/up.sh has no check that calls has_loader"
  exit 1
fi

# The start of one machine, as up.sh does it. $1 is the folder of the case.
cat >"$work/start.sh" <<'EOS'
set -eu
dir=$1
here=$(dirname "$0")
run=$dir/run
qemu=$here/bin/qemu
memory=1024 cpus=1 disk=8 lifetime=4h
ovmf_code=$here/code.fd ovmf_vars=$here/vars.fd helper=$here/file provision=$here/file way_in_units=
boot_unit=$here/file boot_drop_in=$here/file ruleset_drop_in=$here/file machines_file=$here/machines.toml
conf='machine.1 name m
machine.1 ssh_port 2201
machine.1 image debian-13
machine.1 role clean
machine.1 distribution debian 13
image.debian-13 sha256 0123456789abcdef
image.debian-13 apt_snapshot 20261201T000000Z'
[ "$STUB_DISK" = "" ] || conf="$conf
machine.1 second_disk $STUB_DISK"
. "$here/functions.sh"
. "$here/check.sh"
start_machine machine.1 "$here/file" ""
echo "the script went on"
EOS

mkdir "$work/bin"
stub() {
  { echo '#!/bin/sh'; cat; } >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
for tool in mkfs.vfat mcopy qemu-img; do
  stub "$tool" </dev/null
done
stub ssh-keygen <<'EOS'
while [ "$1" != -f ]; do shift; done
echo key >"$2"
echo "ssh-ed25519 AAAA comment" >"$2.pub"
EOS
stub setsid <<'EOS'
exec "$@"
EOS
# With STUB_HELP=hang, timeout ends the question for the devices, as it does after its 10 seconds.
stub timeout <<'EOS'
if [ "$1" = -k ]; then
  shift 3
else
  echo "$1" >>"$STUB_CASE/limits"
  [ "$STUB_HELP" != hang ] || exit 124
  shift
fi
exec "$@"
EOS
stub qemu <<'EOS'
if [ "$*" = "-device help" ]; then
  echo asked >>"$STUB_CASE/asked"
  case "$STUB_HELP" in
    loader) printf 'Misc devices:\nname "guest-loader", desc "Guest Loader"\nname "loader", desc "Generic Loader"\n' ;;
    none) printf 'Misc devices:\nname "guest-loader", desc "Guest Loader"\nname "vmcoreinfo"\n' ;;
    fails) echo 'name "loader", desc "Generic Loader"'; exit 1 ;;
    empty) ;;
  esac
  exit 0
fi
printf '%s\n' "$@" >"$STUB_CASE/args.new"
mv "$STUB_CASE/args.new" "$STUB_CASE/args"
while [ "$1" != -pidfile ]; do shift; done
echo 77 >"$2"
EOS
for file in code.fd vars.fd file; do
  echo "$file" >"$work/$file"
done

# start <case> <answer to -device help> <second_disk>: the exit code and the output of the start, with the
# folder of the case replaced by <case>.
start() {
  mkdir -p "$work/$1/run"
  echo "ssh-ed25519 AAAA comment" | tee "$work/$1/run/read_key.pub" "$work/$1/run/write_key.pub" >"$work/$1/run/approvers.target"
  STUB_CASE="$work/$1" STUB_HELP="$2" STUB_DISK="$3" PATH="$work/bin:$PATH" \
    sh "$work/start.sh" "$work/$1" >"$work/$1/out" 2>&1
  echo "exit $?" >>"$work/$1/out"
}
# args <case>: the command line of QEMU, one argument on a line, with the folder of the case as <case>.
args() {
  sed "s|$work/$1/|<case>/|g" "$work/$1/args" 2>/dev/null
}

missing="up.sh: $work/bin/qemu lists no device loader: a machine can hang after a restart when the UEFI firmware lacks the edk2 fix e4f99a85"
went_on='up.sh: m started, port 2201
the script went on
exit 0'
first='loader,addr=0x812008,data=0,data-len=8'
second='loader,addr=0x8120c0,data=0,data-len=8'
devices="-device
$first
-device
$second"
drive='-drive
if=none,id=disk2,format=raw,file=<case>/run/m.disk2.img,cache=unsafe
-device
virtio-blk-pci,drive=disk2,serial=seawall-disk2'

for disk in "" false true; do
  has="has-$disk"
  start "$has" loader "$disk"
  [ "$(cat "$work/$has/out")" = "$went_on" ] || fail "QEMU has the device, second_disk '$disk': $(cat "$work/$has/out")"
  got="$(args "$has")"
  for value in "$first" "$second"; do
    [ "$(printf '%s\n' "$got" | grep -cxF -e "$value")" = 1 ] || fail "second_disk '$disk': $value is not there once"
  done
  case "$got" in
    *"$devices"*) ;;
    *) fail "second_disk '$disk': the two devices are not arguments of -device: $got" ;;
  esac
  want=0
  [ "$disk" != true ] || want=1
  [ "$(printf '%s\n' "$got" | grep -cF disk2.img)" = "$want" ] || fail "second_disk '$disk': the wrong second disk"
  [ "$disk" != true ] || case "$got" in
    *"$drive"*) ;;
    *) fail "the second disk has no drive with a device: $got" ;;
  esac
  grep -qxF 'if=virtio,format=qcow2,file=<case>/run/m.qcow2,cache=unsafe' <<<"$got" ||
    fail "second_disk '$disk': the first disk has no cache=unsafe: $got"
  [ "$(cat "$work/$has/asked")" = asked ] || fail "up.sh does not ask QEMU for its devices once"
  [ "$(cat "$work/$has/limits")" = 10 ] || fail "the question for the devices has no limit of 10 seconds"

  # No device, for each reason: the same command line without the two devices, and one line that says so.
  for help in none fails empty hang; do
    start "$help-$disk" "$help" "$disk"
    [ "$(cat "$work/$help-$disk/out")" = "$missing"$'\n'"$went_on" ] ||
      fail "device help: $help, second_disk '$disk': $(cat "$work/$help-$disk/out")"
    [ "$(args "$help-$disk")" = "${got/"$devices"$'\n'/}" ] ||
      fail "device help: $help, second_disk '$disk': another command line: $(args "$help-$disk")"
  done
done

[ "$failures" -eq 0 ] || exit 1
echo "test_range_start: PASS"
