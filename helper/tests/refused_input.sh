#!/usr/bin/env bash
# Prints every case of the refused-input list of the design (docs/designs/seawall.md, "2.
# `helper/`") and of the input rules of helper/install.md.
#
# Usage: bash helper/tests/refused_input.sh --list
#
# It runs nothing: it prints each refused case on one line, as the printf %q form of its
# words. The case with no words is an empty line, and the case of one empty word is ''.
# range/test-fixes.sh sends these cases to the range machines over SSH.
#
# The helper is the Rust binary of crates/helper. Its tests run the same cases:
# crates/helper/tests/refused_input.rs and binary.rs, with the list in
# crates/helper/tests/common/mod.rs. This file stays only for range/test-fixes.sh. The port of the
# shell range tests to seawall-range-test (docs/designs/check_library.md, "Testing") deletes both.
set -uo pipefail

if [ "$#" -ne 1 ] || [ "$1" != --list ]; then
  echo "usage: refused_input.sh --list" >&2
  exit 2
fi

# refused <argument>...: prints one refused case.
refused() {
  local word line=""
  for word in "$@"; do
    line="$line${line:+ }$(printf '%q' "$word")"
  done
  printf '%s\n' "$line"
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
refused inspect approver_keys extra
refused inspect account_state
refused inspect account_state Admin
refused inspect account_state admin extra
refused inspect listening
refused inspect listening 0
refused inspect listening 65536
refused inspect package_version
refused inspect package_version -x
