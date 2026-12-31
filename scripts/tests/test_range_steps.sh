#!/usr/bin/env bash
# Tests the functions of range/up.sh that say where the start of a range machine spends its time:
# step_report and slowest_step, which read the step marks that range/provision.sh writes to the console,
# provision_output, which picks the output of the script out of the console,
# and memory_mib and disk_mib of the summary. It takes the functions out of the script and runs them with
# sh on written consoles and with a stub ps and du, so it starts no virtual machine.
#
# check.sh runs this test when one of these changes: range/up.sh range/provision.sh crates/library-tool/tests/expected/
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-steps.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_steps: FAIL $1"
  failures=$((failures + 1))
}

echo 'set -eu' >"$work/functions.sh"
for name in step_report slowest_step provision_output memory_mib disk_mib; do
  sed -n "/^$name() {\$/,/^}\$/p" "$root/range/up.sh" >"$work/one.sh"
  if [ "$(tail -n 1 "$work/one.sh")" != '}' ]; then
    echo "test_range_steps: FAIL range/up.sh has no function $name"
    exit 1
  fi
  cat "$work/one.sh" >>"$work/functions.sh"
done
# The step function of range/provision.sh, with a file in place of the serial console and /proc/uptime.
sed -n '/^step() {$/,/^}$/p' "$root/range/provision.sh" |
  sed -e "s|/dev/ttyS0|\"\$SERIAL\"|" -e "s|/proc/uptime|\"\$UPTIME\"|" >"$work/step.sh"
[ "$(tail -n 1 "$work/step.sh")" = '}' ] || fail "range/provision.sh has no function step"

console="$work/console"
# call <function> <argument>...: the output of the function under set -eu.
call() {
  # shellcheck disable=SC2016
  sh -c '. "$1"; shift; "$@"; echo "exit 0"' sh "$work/functions.sh" "$@" 2>&1
}
# is <name> <want> <function> <argument>...: the function prints the line and does not end the script.
is() {
  local name=$1 want=$2 got
  shift 2
  got="$(call "$@")"
  [ "$got" = "$want"$'\nexit 0' ] || fail "$name: got '$got', not '$want'"
}
# marks <name> <epoch> <uptime>...: one mark for each three arguments.
marks() {
  while [ "$#" -gt 0 ]; do
    printf 'seawall-range: step %s %s %s\n' "$1" "$2" "$3"
    shift 3
  done
}

# The machine starts at 975. The kernel is up 4 seconds later, after the firmware and the boot loader, so the
# uptime at the first mark is 21 and not 25.
all="boot 25 s, package-lists 5 s, packages 14 s, accounts 1 s, plants 60 s, helper 2 s"
finished=(package-lists 1000 21 packages 1005 26 accounts 1019 40 plants 1020 41 helper 1080 101 "done" 1082 103)
marks "${finished[@]}" >"$console"
is "all marks" "$all" step_report "$console" 975 110 ready
is "all marks, late" "$all" step_report "$console" 975 110
is "the slowest of all marks" "plants (60 seconds)" slowest_step "$all"

# As a serial console has it: carriage returns, and lines of the kernel and of cloud-init between them.
{
  printf '[    1.0] Linux version 6\r\nseawall-range: step\r\n'
  marks "${finished[@]}" | sed $'s/$/\r/' | sed $'s/^/[   21.0] cloud-init: seawall-range: step x 1 2 3\\\n/'
  printf 'seawall-range: provision done\r\n\377\376\r\n'
} >"$console"
is "carriage returns and other lines" "$all" step_report "$console" 975 110 ready

# No mark done.
marks package-lists 1000 21 packages 1005 26 >"$console"
running="boot 25 s, package-lists 5 s, packages 570 s still running"
is "a running step" "$running" step_report "$console" 975 600
is "a running step that is the slowest" "packages (570 seconds, still running)" slowest_step "$running"
is "a ready machine without the mark done" "${running% still running}" step_report "$console" 975 600 ready
marks package-lists 1000 21 packages 1500 521 >"$console"
running="boot 25 s, package-lists 500 s, packages 75 s still running"
is "a slow step before the running one" "$running" step_report "$console" 975 600
is "a finished step that is the slowest" "package-lists (500 seconds)" slowest_step "$running"
printf 'seawall-range: step plants 15' >>"$console"
is "a mark that is cut" "$running" step_report "$console" 975 600

# No mark at all.
: >"$console"
is "an empty console" "boot 40 s still running" step_report "$console" 975 40
is "no console" "boot 40 s still running" step_report "$work/none" 975 40
is "no console, ready" "boot 40 s" step_report "$work/none" 975 40 ready
is "the slowest without a mark" "boot (40 seconds, still running)" slowest_step "boot 40 s still running"

# A clock that was set back, and an elapsed time below the sum of the marks.
marks package-lists 1000 21 packages 990 26 accounts 995 31 >"$console"
is "a mark before the one ahead of it" "boot 25 s, package-lists 0 s, packages 5 s, accounts 0 s still running" \
  step_report "$console" 975 20

# The output of provision.sh between the lines of systemd: the last 20 lines, in their order.
{
  printf '[  1.0] Linux version 6\r\n'
  for i in $(seq 1 25); do
    printf '[   %s.5] cloud-init[1277]: Get:%s http://archive.example/ubuntu a [1 kB]\r\n' "$i" "$i"
    printf '[  OK  ] Started Session %s of User seawall-read.\r\n' "$i"
  done
} >"$console"
want="$(for i in $(seq 6 25); do echo "  Get:$i http://archive.example/ubuntu a [1 kB]"; done)"
is "the output of provision.sh" "$want" provision_output "$console"
printf 'cloud-init[7]: one\ncloud-init[7]: two\n' >"$console"
is "a short output of provision.sh" $'  one\n  two' provision_output "$console"
printf '[ 9.1] seawall-range[812]: one\r\nseawall-range: step runtime 1 2\r\n[ 9.2] seawall-range[812]: two\r\n' >"$console"
is "the output of a start from a prepared disk" $'  one\n  two' provision_output "$console"
# cloud-init 25 prints the output of its earlier stages when it ends, after the reason of a failure.
{
  printf 'cloud-init[7]: the reason\nseawall-range: provision failed (exit 1)\n'
  for i in $(seq 1 25); do echo "cloud-init[7]: later $i"; done
} >"$console"
is "the output after a failure" $'  the reason\n  later 1\n  later 2\n  later 3\n  later 4\n  later 5' provision_output "$console"
[ "$(call provision_output "$work/none")" = "exit 0" ] || fail "no console: the output of provision.sh"

# The second boot after the step kernel. The uptime starts again, and the steps go on.
marks package-lists 1000 21 packages 1005 26 kernel 1010 31 accounts 1100 15 plants 1101 16 helper 1102 17 "done" 1103 18 >"$console"
is "a second boot" "boot 25 s, package-lists 5 s, packages 5 s, kernel 90 s, accounts 1 s, plants 1 s, helper 1 s" \
  step_report "$console" 975 130 ready

# The marks that provision.sh writes. A console or an uptime that cannot be used does not end the script.
echo '21.48 60.10' >"$work/uptime"
# shellcheck disable=SC2016
run_step='set -eu; . "$1"; step package-lists; step "done"; echo "exit 0"'
: >"$console"
got="$(SERIAL="$work/serial" UPTIME="$work/uptime" sh -c "$run_step" sh "$work/step.sh" 2>&1)"
[ "$got" = "exit 0" ] || fail "step printed '$got'"
grep -Eqx 'seawall-range: step done [0-9]+ 21' "$work/serial" || fail "step wrote no mark of its form"
got="$(SERIAL="$work/no/serial" UPTIME="$work/uptime" sh -c "$run_step" sh "$work/step.sh" 2>&1)"
[ "$got" = "exit 0" ] || fail "a serial console that cannot be written: '$got'"
got="$(SERIAL="$work/serial" UPTIME="$work/none" sh -c "$run_step" sh "$work/step.sh" 2>&1)"
[ "$got" = "exit 0" ] || fail "an uptime that cannot be read: '$got'"

# The steps that provision.sh marks, in the order of the script. Its functions, with the steps clock to runtime, come first.
got="$(sed -n 's/^ *step "\{0,1\}\([a-z-]*\)"\{0,1\}$/\1/p' "$root/range/provision.sh" | tr '\n' ' ')"
want="clock helper done seal identity settle keys runtime package-lists packages kernel accounts plant-packages plants "
[ "$got" = "$want" ] || fail "provision.sh marks the steps '$got', not '$want'"

# The parts that a plant script marks, in their order. provision.sh gives it the console.
parts="$(sed -n 's/^step \([a-z-]*\)$/\1/p' "$root/crates/library-tool/tests/expected/debian-planted.sh" | tr '\n' ' ')"
[ "$parts" = "plant-install plant-settings plant-check " ] || fail "a plant script marks the parts '$parts'"
# shellcheck disable=SC2016
grep -qx 'SEAWALL_RANGE_CONSOLE=/dev/ttyS0 sh "$seed/plants.sh"' "$root/range/provision.sh" ||
  fail "provision.sh does not give the plant script the console"
sed -n '/^step() {$/,/^}$/p' "$root/crates/library-tool/tests/expected/debian-planted.sh" |
  sed -e "s|/proc/uptime|\"\$UPTIME\"|" >"$work/plant-step.sh"
rm -f "$work/serial"
# shellcheck disable=SC2016
got="$(SEAWALL_RANGE_CONSOLE="$work/serial" UPTIME="$work/uptime" sh -c 'set -eu; . "$1"; step plant-install; echo "exit 0"' \
  sh "$work/plant-step.sh" 2>&1)"
[ "$got" = "exit 0" ] || fail "the mark of a plant script printed '$got'"
grep -Eqx 'seawall-range: step plant-install [0-9]+ 21' "$work/serial" || fail "a plant script wrote no mark of its form"

# The memory and the disk of the summary, with a stub ps and du.
mkdir "$work/bin" "$work/run"
for tool in ps du; do
  # shellcheck disable=SC2016
  printf '#!/bin/sh\nprintf "%%s" "$STUB_OUT"\nexit "$STUB_EXIT"\n' >"$work/bin/$tool"
  chmod +x "$work/bin/$tool"
done
export run="$work/run" STUB_OUT STUB_EXIT
PATH="$work/bin:$PATH"
STUB_EXIT=0 STUB_OUT=$' 943104\n'
is "memory" 921 memory_mib 77
STUB_OUT=$'512\t/x/debian-planted.qcow2\n1048576\ttotal\n'
is "disk" 1024 disk_mib debian-planted
STUB_OUT=''
is "ps prints nothing" - memory_mib 77
is "du prints nothing" - disk_mib debian-planted
STUB_EXIT=1
is "ps fails" - memory_mib 77
is "du fails" - disk_mib debian-planted
STUB_OUT=$'512\ttotal\n'
is "du fails after some output" - disk_mib debian-planted

[ "$failures" -eq 0 ] || exit 1
echo "test_range_steps: PASS"
