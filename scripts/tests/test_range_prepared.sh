#!/usr/bin/env bash
# Tests the prepared disks of the range: their key, the checks before a start uses one, the scan before one is stored,
# what goes on the seed of each phase, the seal of range/provision.sh, and the workflow range-disks.yml. It takes the
# functions out of the scripts and runs them with sh and stub programs, so it starts no virtual machine.
#
# check.sh runs this test when one of these changes: range/up.sh range/prepared.sh range/provision.sh range/package-lists.sh range/machines.toml helper/ .github/ crates/library-tool/tests/expected/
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
grep -qF -- "-b $work/dir/prepared/m.qcow2" "$work/seed-start/qemu-img" || fail "a start does not use the prepared disk"
grep -qF -- "-b $work/dir/prepared/m.disk2.qcow2" "$work/seed-start/qemu-img" || fail "a start does not use the second disk"

# --- Store, scan and use -------------------------------------------------------------------------------------------

# The stub convert copies the file before the last one. With SCAN=leak, the raw copy also has a line of the host key.
stub qemu-img <<'EOS'
command=$1
case "$*" in *"-O raw"*) raw=yes ;; *) raw="" ;; esac
[ "$command" != rebase ] || exit 0
[ -z "$raw" ] || [ "${SCAN:-}" != unreadable ] || exit 1
while [ "$#" -gt 2 ]; do shift; done
cp "$1" "$2"
if [ -n "$raw" ] && [ "${SCAN:-}" = leak ]; then printf '\0\0%s\0' "$LEAK" >>"$2"; fi
EOS
ssh-keygen -q -t ed25519 -N '' -C m -f "$work/key" || exit 1
store() {
  rm -rf "$work/dir/run" "$work/dir/prepared"
  mkdir -p "$work/dir/run"
  cp "$work/key" "$work/dir/run/m.host_key"
  printf 'disk one\0' >"$work/dir/run/m.qcow2"
  printf 'disk two\0' >"$work/dir/run/m.disk2.img"
  run 'store_prepared machine.1 "$work/plants.sh"' >"$work/out"
}
fault() { run 'prepared_fault machine.1 "$work/plants.sh"'; }

store || fail "a clean disk is not stored: $(cat "$work/out")"
same "the fault of a stored disk" "$(fault)" ""
for line in 3 4 5; do
  LEAK="$(sed -n "${line}p" "$work/key")"
  export LEAK
  if SCAN=leak store; then fail "a disk with line $line of the host key is stored"; fi
  [ ! -e "$work/dir/prepared/m.manifest" ] || fail "a disk with line $line of the host key has a manifest"
done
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
take "$up" "$work/up-functions.sh" step_report slowest_step provision_output elapsed check_provision late
# sealed <console text> <exit code of QEMU>
sealed() {
  printf '%s\n' "$1" >"$work/console"
  run "printf '%s\n' \"\$work/console\" >\"\$run/m.console-file\"; date +%s >\"\$run/m.started\"; rm -f \"\$run/m.pid\"
    (exit $2) & echo \$! >\"\$run/m.launcher.pid\"
    wait_sealed machine.1; echo stored" | tail -n 1
}
same "a sealed machine" "$(sealed 'seawall-range: disk sealed' 0)" stored
case "$(sealed 'nothing' 0)" in *"stopped before its disk was sealed"*) ;; *) fail "a machine without a seal is stored" ;; esac
case "$(sealed 'seawall-range: disk sealed' 124)" in *"QEMU ended with 124"*) ;; *) fail "a killed machine is stored" ;; esac
case "$(sealed 'seawall-range: provision failed (exit 1)' 0)" in *"the provision script failed"*) ;; *) fail "a failed setup is stored" ;; esac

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

take "$provision" "$work/provision-functions.sh" changed_modes runtime_lines key_files remove_ids unit seal
printf '%s\n' '00755 0 0 /var/log' '00600 0 4 /var/log/a b' '02755 0 0 /var/log/journal' '00644 0 0 /gone' >"$work/before"
printf '%s\n' '00775 0 104 /var/log' '00600 0 4 /var/log/a b' '02755 0 0 /var/log/journal' '00644 0 0 /new' >"$work/now"
same "the modes that a boot changed" "$(sh -c '. "$1"; changed_modes "$2" "$3"' sh "$work/provision-functions.sh" \
  "$work/before" "$work/now")" '00755 0 0 /var/log'

# Each command of a plant script is on one of two lists: a boot keeps its result, or runtime_lines runs it again. A
# new form fails here, and then somebody decides. Functions and quoted texts of several lines are left out.
keeps="^(set -eu|umask 022|mkdir -p |install -o |printf |chmod |rm -f |if \\[ -s |apt-mark |DEBIAN_FRONTEND=|entries=|awk |cat \"\\\$entries\" >|useradd |groupadd |passwd -d |second_disk |systemctl (daemon-reload|unmask|enable|disable|mask|try-reload-or-restart)( |\$))"
for script in "$expected"/*-planted.sh "$expected"/*-clean.sh "$expected"/*-default.sh; do
  awk '
    function quotes(s) { return gsub(/\047/, "", s) }
    skip { if ($0 == "}") skip = 0; next }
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

# The seal, below a folder in place of the root folder. mount --bind shows a second copy.
sed -E 's#(^|[ "=(>])/(etc|var|home|root|run|usr|dev)([/ ]|$)#\1$ROOT/\2\3#g' "$work/provision-functions.sh" |
  sed -E 's#^(.*(key_files|remove_ids)) ""#\1 "$ROOT"#' >"$work/seal.sh"
# The seal removes files, so it runs only when no path of this host is left in it.
if grep -vE '^ *#' "$work/seal.sh" | grep -E '(key_files|remove_ids) ""|(^|[ "=(>])/(etc|var|home|root|run|usr|dev)' ||
  [ "$(grep -cE '(key_files|remove_ids) "\$ROOT"' "$work/seal.sh")" != 3 ]; then
  fail "the seal has a path outside the folder of the test"
  exit 1
fi
id=0123456789abcdef0123456789abcdef
stub systemctl <<<'case "$1" in is-active) exit 1 ;; esac; echo "systemctl $*"'
for tool in journalctl fstrim sync umount; do stub "$tool" </dev/null; done
stub mount <<'EOS'
cp -R "$BELOW/." "$ROOT/run/seawall-range-root"
EOS
# seals <name>: seals a machine with the folder $work/<name>, and prints the exit code. BEFORE changes the folder.
seals() {
  export ROOT="$work/$1" BELOW="$work/$1-below"
  local folder
  for folder in "$ROOT" "$BELOW"; do
    mkdir -p "$folder/etc/ssh" "$folder/etc/systemd/system" "$folder/etc/bind" "$folder/etc/ssl/private" "$folder/home" \
      "$folder/root" "$folder/usr/local/sbin" "$folder/var/log/journal/$id" "$folder/var/log/journal/seawall-range" \
      "$folder/var/lib/systemd/timers" "$folder/var/lib/dbus" "$folder/run" "$folder/dev" "$folder/stage"
    echo "$id" | tee "$folder/etc/machine-id" >"$folder/var/lib/dbus/machine-id"
    echo seed | tee "$folder/var/lib/systemd/random-seed" "$folder/var/lib/systemd/timers/stamp-a.timer" \
      "$folder/etc/bind/rndc.key" >"$folder/var/log/journal/$id/system.journal"
    cat "$work/key" >"$folder/etc/ssl/private/ssl-cert-snakeoil.key"
  done
  cat "$work/key" >"$ROOT/etc/ssh/ssh_host_ed25519_key"
  echo public >"$ROOT/etc/ssh/ssh_host_ed25519_key.pub"
  eval "${BEFORE:-}"
  PATH="$work/bin:$PATH" sh -c 'set -eu; stage=$ROOT/stage seed=$ROOT/seed host_key=$ROOT/etc/ssh/ssh_host_ed25519_key
    step() { :; }
    record_modes() { echo modes; }
    . "$1"; seal' sh "$work/seal.sh" >"$work/out" 2>&1
  echo $?
}
same "the seal" "$(seals good)" 0
grep -q 'disk sealed' "$work/good/dev/ttyS0" || fail "the seal writes no mark: $(cat "$work/out")"
grep -qxF 'systemctl --no-block poweroff' "$work/out" || fail "the machine does not shut down"
# The stub of mount makes a second /etc/machine-id, which is the same file on a machine.
rm "$work/good/run/seawall-range-root/etc/machine-id"
! grep -rq "$id\|PRIVATE KEY" "$work/good" || fail "a sealed disk has a key or the id of the machine"
for file in machine-id ssh/ssh_host_ed25519_key ssh/ssh_host_ed25519_key.pub; do
  [ -f "$work/good/etc/$file" ] && [ ! -s "$work/good/etc/$file" ] || fail "/etc/$file is not empty"
done
for part in good good/run/seawall-range-root; do
  for file in "var/log/journal/$id" var/lib/systemd/random-seed var/lib/systemd/timers/stamp-a.timer etc/bind/rndc.key; do
    [ ! -e "$work/$part/$file" ] || fail "the seal leaves $part/$file"
  done
  [ -d "$work/$part/var/log/journal/seawall-range" ] || fail "the seal removes the planted folder of the journal"
done
for name in identity start; do
  grep -q "provision.sh $name\$" "$work/good/etc/systemd/system/seawall-range-$name.service" || fail "no unit for $name"
done
same "a private key that is left" "$(BEFORE='cp "$work/key" "$ROOT/home/id"' seals left)" 1
same "a private key below a mount" "$(BEFORE='cp "$work/key" "$BELOW/var/id"' seals below)" 1
same "a disk with the helper" "$(BEFORE='echo x >"$ROOT/usr/local/sbin/seawall-helper"' seals helper)" 1
same "a search that finds nothing" "$(BEFORE=': >"$ROOT/etc/ssh/ssh_host_ed25519_key"' seals blind)" 1
for name in left below helper blind; do
  [ ! -s "$work/$name/dev/ttyS0" ] || fail "$name: the disk counts as sealed"
done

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
same "range-disks: rights" "$(grep -A2 'permissions:' <<<"$disks" | grep -v '^$')" $'permissions:\n  contents: read'
same "range-disks: tokens" "$(grep -E 'GH_TOKEN|github\.token|secrets\.' <<<"$disks")" ""
line "$disks" "    if: github.ref == 'refs/heads/main'"
line "$disks" '          SEAWALL_RANGE_PREPARED: require'
line "$disks" '    shell: bash'
! grep -q 'continue-on-error' <<<"$disks" || fail "range-disks: continue-on-error hides a failure"
same "range-disks: checkouts without the token" "$(grep -c 'persist-credentials: false' <<<"$disks")" \
  "$(grep -c 'uses: actions/checkout@' <<<"$disks")"
same "actions without a pin" "$(printf '%s\n' "$disks" "$integration" | grep -E '^ *(- )?uses: actions/' | grep -Ev '@[0-9a-f]{40} # v')" ""
same "range-disks: the order of the steps" "$(grep -oE '(up\.sh --prepare |check-integration\.sh ""|cache/save)' <<<"$disks" | tr '\n' ';')" \
  'up.sh --prepare ;check-integration.sh "";cache/save;'
limits="$(sed -n 's/^        timeout-minutes: //p' <<<"$disks")"
same "range-disks: limits of the steps" "$(grep -c . <<<"$limits")" "$(grep -c '^      - ' <<<"$disks")"
[ "$(awk '{ sum += $1 } END { print sum }' <<<"$limits")" -lt "$(sed -n 's/^    timeout-minutes: //p' <<<"$disks")" ] ||
  fail "range-disks: the steps take more minutes than the job has"
for pin in RUSTUP_VERSION RUSTUP_SHA256; do
  same "range-disks: $pin" "$(sed -n "s/^      $pin: //p" <<<"$disks")" "$(sed -n "s/^  $pin: //p" <<<"$integration")"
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
line "$integration" "          SEAWALL_RANGE_PREPARED: \${{ steps.disks.outputs.key != '' }}"

[ "$failures" -eq 0 ] || exit 1
echo "test_range_prepared: PASS"
