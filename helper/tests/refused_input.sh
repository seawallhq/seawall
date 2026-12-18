#!/usr/bin/env bash
# Checks that the helper refuses every case of the refused-input list of the design
# (docs/designs/seawall.md, "2. `helper/` (M0)") and of the input rules of helper/install.md.
#
# Usage: bash helper/tests/refused_input.sh [--on-target] [--list] [<helper path>]
#
# With --list, the test runs nothing: it prints each refused case on one line, as the printf %q
# form of its words, and no accepted case. The case with no words is an empty line, and the case
# of one empty word is ''. range/test-m2.sh sends these cases to the range machines over SSH.
#
# Each case runs the helper with sh and must exit 64, print nothing on stdout and one line on
# stderr. The last line is "refused_input: PASS <n> cases" (exit 0) or
# "refused_input: FAIL <n> of <m>" (exit 1).
#
# A case that the helper wrongly accepts runs a command and can change the machine, so the
# test refuses to run as root unless --on-target is given. As a normal user, a refused case
# reaches no command, so the test runs on the build machine (macOS or Linux). Without
# --on-target, a few valid inputs also run and must not exit 64: as a normal user they fail
# at the state directory (exit 1) and change nothing. They show that the refusals come from
# the rules and not from a helper that refuses everything.
set -uo pipefail

on_target=0
list=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --on-target) on_target=1 ;;
    --list) list=1 ;;
    *) break ;;
  esac
  shift
done
if [ "$#" -gt 1 ]; then
  echo "usage: refused_input.sh [--on-target] [--list] [<helper path>]" >&2
  exit 2
fi
root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 2
helper="${1:-$root/helper/seawall-helper}"
if [ "$(id -u)" -eq 0 ] && [ "$on_target" -eq 0 ] && [ "$list" -eq 0 ]; then
  echo "refused_input: refusing to run as root without --on-target" >&2
  exit 2
fi
if [ "$list" -eq 0 ] && [ ! -f "$helper" ]; then
  echo "refused_input: no helper at $helper" >&2
  exit 2
fi

scratch="$(mktemp -d "${TMPDIR:-/tmp}/refused_input.XXXXXX")" || exit 2
trap 'rm -rf "$scratch"' EXIT

total=0
failed=0

# refused <argument>...: the helper must exit 64 with no stdout and one line on stderr.
refused() {
  local rc lines word line=""
  if [ "$list" -eq 1 ]; then
    for word in "$@"; do
      line="$line${line:+ }$(printf '%q' "$word")"
    done
    printf '%s\n' "$line"
    return
  fi
  total=$((total + 1))
  sh "$helper" "$@" >"$scratch/out" 2>"$scratch/err" </dev/null
  rc=$?
  lines="$(wc -l <"$scratch/err" | tr -d ' ')"
  if [ "$rc" -ne 64 ] || [ -s "$scratch/out" ] || [ "$lines" != 1 ] ||
    [ "$(wc -c <"$scratch/err" | tr -d ' ')" -le 1 ]; then
    failed=$((failed + 1))
    printf 'refused_input: not refused (exit %s, %s stderr lines): %q\n' "$rc" "$lines" "$*"
  fi
}

# accepted <argument>...: a valid input that must pass the input rules (exit other than 64).
accepted() {
  local rc
  [ "$list" -eq 0 ] || return 0
  total=$((total + 1))
  sh "$helper" "$@" >/dev/null 2>&1 </dev/null
  rc=$?
  if [ "$rc" -eq 64 ]; then
    failed=$((failed + 1))
    printf 'refused_input: valid input refused: %q\n' "$*"
  fi
}

ssh_step=ssh_disable_password_login
fw_step=firewall_restrict_port

# Modes.
refused
refused unknown
refused APPLY p1
refused Inspect pending
refused ''

# Step types.
refused apply
refused apply unknown_step p1
refused apply SSH_DISABLE_PASSWORD_LOGIN p1
refused apply '' p1

# Ports.
for port in 0 65536 022 1a -1 '' 99999 ' 22' '22 '; do
  refused apply "$fw_step" "$port" 10.0.0.1 p1
done

# Allowed addresses.
seventeen=10.0.0.1
for i in $(seq 2 17); do
  seventeen="$seventeen,10.0.0.$i"
done
for addresses in 10.0.0.256 10.0.0 010.0.0.1 10.0.0.1/33 10.0.0.0/0 10.0.0.1/8 10.0.0.0/08 \
  10.0.0.1/ 10.0.0.0.1 ::/0 2001:DB8::1 2001:db8:::1 2001:db8::1::2 1:2:3:4:5:6:7:8:9 \
  1:2:3:4:5:6:7 1:2:3:4:5:6:7:8:: ::ffff:10.0.0.1 2001:db8::/129 2001:db8::1/64 \
  2001:0db8::1 2001:db8::12345 :1:: '10.0.0.1,' ,10.0.0.1 10.0.0.1,,10.0.0.2 "$seventeen" any \
  '' 10.0.0.1/32/1; do
  refused apply "$fw_step" 22 "$addresses" p1
done

# Accounts.
for account in alice seawall-read seawall-write root Admin 1admin 'admin;' \
  abcdefghijabcdefghijabcdefghijabc ''; do
  refused apply account_lock "$account" p1
done

# Plan ids.
long_id="$(printf 'a%.0s' $(seq 1 65))"
for plan_id in '' -p "$long_id" a/b .. . .p1 'p 1' 1p 9 300 0abc; do
  refused apply "$ssh_step" "$plan_id"
  refused confirm "$plan_id"
  refused reverse "$plan_id"
done
# A plan id starts with a letter or _, so a guard delay in the place of the plan id is refused.
refused apply "$ssh_step" 300
refused apply account_lock admin 300
refused apply "$fw_step" 22 10.0.0.1 300
refused apply "$ssh_step" 300 60

# Guard delays.
for delay in 0 29 3601 060 5m -30 30s 1e3 ''; do
  refused apply "$ssh_step" p1 "$delay"
done

# Extra and missing arguments.
refused apply "$ssh_step"
refused apply "$ssh_step" p1 300 extra
refused apply account_lock
refused apply account_lock admin
refused apply account_lock admin p1 300 extra
refused apply "$fw_step"
refused apply "$fw_step" 22
refused apply "$fw_step" 22 10.0.0.1
refused apply "$fw_step" 22 10.0.0.1 p1 300 extra
refused confirm
refused confirm p1 extra
refused reverse
refused reverse p1 extra

# Shell metacharacters in each parameter position: appended to a valid word, and a leading -.
nl='
'
# shellcheck disable=SC2016 # the metacharacters are meant literally
metas=(';id' '|id' '&id' '$(id)' '`id`' '*' ' id' "${nl}id" "'id" '"id')
for meta in "${metas[@]}" lead; do
  m() {
    if [ "$meta" = lead ]; then printf -- '-%s' "$1"; else printf '%s%s' "$1" "$meta"; fi
  }
  refused "$(m apply)" "$ssh_step" p1
  refused apply "$(m "$ssh_step")" p1
  refused apply "$ssh_step" "$(m p1)"
  refused apply "$ssh_step" p1 "$(m 300)"
  refused apply account_lock "$(m admin)" p1
  refused apply account_lock admin "$(m p1)"
  refused apply account_lock admin p1 "$(m 300)"
  refused apply "$fw_step" "$(m 22)" 10.0.0.1 p1
  refused apply "$fw_step" 22 "$(m 10.0.0.1)" p1
  refused apply "$fw_step" 22 "$(m 2001:db8::1)" p1
  refused apply "$fw_step" 22 10.0.0.1 "$(m p1)"
  refused apply "$fw_step" 22 10.0.0.1 p1 "$(m 300)"
  refused confirm "$(m p1)"
  refused reverse "$(m p1)"
  refused inspect "$(m pending)"
  refused inspect account_state "$(m admin)"
  refused inspect listening "$(m 22)"
  refused inspect package_version "$(m openssh-server)"
  refused inspect os_release "$(m x)"
done

# The inspect refusals stay.
refused inspect
refused inspect unknown_fact
refused inspect pending extra
refused inspect ssh_password_login extra
refused inspect helper_checksum extra
refused inspect os_release extra
refused inspect account_state
refused inspect account_state Admin
refused inspect account_state admin extra
refused inspect listening
refused inspect listening 0
refused inspect listening 65536
refused inspect package_version
refused inspect package_version -x

# A read-only fact: exit 0 or 1 wherever it runs, never 64.
accepted inspect os_release

if [ "$on_target" -eq 0 ]; then
  accepted apply "$ssh_step" p1
  accepted apply "$ssh_step" p1 30
  accepted apply "$ssh_step" p1 3600
  accepted apply account_lock admin p1
  accepted apply account_lock ubuntu A_1-b 300
  accepted apply account_lock admin _p1
  accepted confirm _p1
  accepted reverse z9
  accepted apply "$fw_step" 1 10.0.0.1 p1
  accepted apply "$fw_step" 65535 10.0.0.0/8,192.168.1.0/24,0.0.0.0/1 p1
  accepted apply "$fw_step" 22 2001:db8::/32,::1,fe80::/10,1:2:3:4:5:6:7:8,1:2:3:4:5:6:7:: p1 60
  accepted apply "$fw_step" 22 "$(printf '10.0.0.%s,' $(seq 1 15))10.0.0.16" p1
  accepted confirm "${long_id%a}"
  accepted reverse "${long_id%a}"
fi

if [ "$list" -eq 1 ]; then
  exit 0
fi
if [ "$failed" -eq 0 ]; then
  echo "refused_input: PASS $total cases"
  exit 0
fi
echo "refused_input: FAIL $failed of $total"
exit 1
