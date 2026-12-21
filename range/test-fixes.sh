#!/usr/bin/env bash
# range/test-fixes.sh: the fix range test. It plans, approves and reverses the fixes, and sends the
# refused inputs, against the planted and clean machines of one run of range/up.sh.
# range/README.md, "The fix range test", describes it.
#
# Usage: range/test-fixes.sh <run folder> [<export folder>]
#
# The run folder holds the scope.toml, read_key, write_key, known_hosts, approvers and
# approver_ed25519 of a range run: <dir>/run/ on the range host or on the CI runner. Every fix
# approve signs with approver_ed25519, the range's approver key, which range/up.sh enrolled in
# approvers for the user that ran it, and on each machine. The test never writes to it. With an export
# folder, which must not exist, the test copies the checked export of its record there.
#
# The test changes the planted machines and reverses each change. The cases, in order, each with
# one "ok <case>" line:
#   build          the gateway, the executor and the command line of this tree, and a gateway
#                  built from a changed scratch copy whose ssh_reconnect limit is 1 millisecond
#   check          seawall check: each of the three reversible checks gives finding on
#                  each planted machine
#   fix-closes     for each reversible check and planted machine: fix plan and fix approve, signed
#                  with the range's approver key, end applied, and seawall check --target gives
#                  clean for that check
#   reverse        fix reverse of each of those plans ends reversed, the fact read over SSH
#                  equals its value before the plan, and pending does not list the plan id
#   health-fails   with the changed gateway, for each reversible check and planted machine: fix
#                  approve ends reversed after ssh_reconnect fails with timeout, the fact equals
#                  its prior value, and pending does not list the plan id
#   guard-reverse  the two reachability-affecting steps, applied directly as seawall-write with a
#                  plan block signed by ssh-keygen and a guard delay of 30 seconds and no
#                  confirm: each fact changes, and within 120 seconds each target reverses both
#                  steps by itself
#   refused-input  each case of helper/tests/refused_input.sh --list that SSH can carry, sent
#                  through the forced command to each clean machine: refused, and pending none
#   verify-chain   seawall evidence export of the record of both gateways, scripts/verify_chain.py
#                  on the copy, and the copy to the export folder when one is given
# The first failure prints "FAIL <case>: <what differed>" and stops the run. The last line is
# "test-fixes: PASS" (exit 0) or "test-fixes: FAIL <case>" (exit 1). A usage error exits 2.
#
# Each planted machine needs the key address in the machines file, so that tcp_connect reaches
# its port 8080 (range/README.md). Variables:
#   SEAWALL_RANGE_MACHINES  the machines file (default range/machines.toml next to this script),
#                           the one that range/up.sh read for the run
#   CARGO_TARGET_DIR        the Cargo build folder of both builds (default target/ of this tree)
#
# Linux only, because the gateway and the executor read the caller's user from the socket only
# there, and because the planted machines listen on loopback addresses other than 127.0.0.1. It
# needs cargo, python3 and ssh, and no root: both roles of the gateway are the primary group of
# the user that runs the test, and the executor serves that user.
set -euo pipefail

usage() {
  echo "usage: range/test-fixes.sh <run folder> [<export folder>]" >&2
  exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
run_dir=$1
export_dir=${2:-}
for f in scope.toml read_key write_key known_hosts approvers approver_ed25519; do
  if [ ! -r "$run_dir/$f" ]; then
    echo "test-fixes.sh: $run_dir has no readable $f" >&2
    exit 2
  fi
done
if [ -n "$export_dir" ] && [ -e "$export_dir" ]; then
  echo "test-fixes.sh: the export folder $export_dir exists" >&2
  exit 2
fi
if [ "$(uname -s)" != Linux ]; then
  echo "test-fixes.sh: runs on Linux only" >&2
  exit 2
fi
for tool in cargo python3 ssh ssh-keygen; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "test-fixes.sh: $tool is missing" >&2
    exit 2
  fi
done

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
machines_file=${SEAWALL_RANGE_MACHINES:-$here/machines.toml}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target}

scratch=$(mktemp -d "${TMPDIR:-/tmp}/seawall-test-fixes.XXXXXX")
gw_pid=""
ex_pid=""
case_name=setup

stop_gateway() {
  if [ -n "$gw_pid" ]; then
    kill -TERM "$gw_pid" 2>/dev/null || true
    wait "$gw_pid" 2>/dev/null || true
    gw_pid=""
  fi
  rm -f "$scratch/gateway.sock"
}

stop_executor() {
  if [ -n "$ex_pid" ]; then
    kill -TERM "$ex_pid" 2>/dev/null || true
    wait "$ex_pid" 2>/dev/null || true
    ex_pid=""
  fi
  rm -f "$scratch/executor.sock"
}

cleanup() {
  stop_gateway
  stop_executor
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

ok() {
  echo "ok $case_name"
}

fail() {
  local log
  echo "FAIL $case_name: $*"
  for log in gateway executor; do
    if [ -s "$scratch/$log.log" ]; then
      echo "test-fixes.sh: the last lines of the $log's output:"
      tail -n 20 "$scratch/$log.log"
    fi
  done
  echo "test-fixes: FAIL $case_name"
  exit 1
}

# ---------------------------------------------------------------------------------------
# The run's files, copied: the keys with mode 0600, the known hosts, and the scope file with
# the address of each planted machine as its host.

install -m 0600 "$run_dir/read_key" "$scratch/read_key"
install -m 0600 "$run_dir/write_key" "$scratch/write_key"
install -m 0600 "$run_dir/approver_ed25519" "$scratch/approver_ed25519"
cp "$run_dir/known_hosts" "$scratch/known_hosts"
cp "$run_dir/approvers" "$scratch/approvers"
printf '# No key is revoked in the range test.\n' >"$scratch/approvers-revoked"
[ -r "$machines_file" ] || fail "the machines file $machines_file is missing"

# One "<name> <role> <address or ->" line for each [[machine]] of the machines file. The
# default machines are not part of this test.
machines=$(awk '
  function flush() {
    if (name != "") print name, role, (address == "" ? "-" : address)
    name = ""; role = ""; address = ""
  }
  /^\[\[machine\]\]$/ { flush(); in_machine = 1; next }
  /^\[/ { flush(); in_machine = 0; next }
  in_machine && /^name = "[^"]*"$/ { name = $3; gsub(/"/, "", name) }
  in_machine && /^role = "[a-z]+"$/ { role = $3; gsub(/"/, "", role) }
  in_machine && /^address = "[^"]*"$/ { address = $3; gsub(/"/, "", address) }
  END { flush() }
' "$machines_file")
planted=$(awk '$2 == "planted" { print $1 }' <<<"$machines")
clean=$(awk '$2 == "clean" { print $1 }' <<<"$machines")
[ -n "$planted" ] || fail "$machines_file lists no planted machine"
[ -n "$clean" ] || fail "$machines_file lists no clean machine"
address_map=""
for name in $planted; do
  address=$(awk -v n="$name" '$1 == n { print $3 }' <<<"$machines")
  [[ $address =~ ^127\.0\.0\.[0-9]+$ ]] ||
    fail "the planted machine $name has no address in $machines_file"
  address_map="$address_map $name=$address"
done

awk -v map="$address_map" '
  BEGIN {
    n = split(map, pairs, " ")
    for (i = 1; i <= n; i++) { split(pairs[i], kv, "="); addr[kv[1]] = kv[2] }
  }
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^host = "/ && (name in addr) { print "host = \"" addr[name] "\""; next }
  { print }
' "$run_dir/scope.toml" >"$scratch/scope.toml"

declare -A port
for name in $planted $clean; do
  port[$name]=$(awk -v n="$name" '
    /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
    name == n && /^port = [0-9]+$/ { print $3; exit }
  ' "$scratch/scope.toml")
  [ -n "${port[$name]}" ] || fail "the scope file has no port for $name"
done

printf 'guard_delay_seconds = 120\nplan_expiry_seconds = 3600\n' >"$scratch/config.toml"
group=$(id -gn)
user=$(id -un)
mkdir "$scratch/bin"

# ---------------------------------------------------------------------------------------
# The builds. Each build writes release/seawall-gatewayd in the one build folder, so the binary
# is copied out after each one.

case_name=build

# copy_tree <folder>: a scratch copy of this tree, without the build folder and git, with new
# modification times (tar -m), so that Cargo builds its crates again in the shared build folder.
copy_tree() {
  mkdir "$1"
  tar -C "$repo" --exclude=./target --exclude=./.git -cf - . | tar -C "$1" -xmf -
}

cargo build --release --locked --manifest-path "$repo/Cargo.toml" -p gateway -p executor -p cli ||
  fail "cargo build of this tree failed"
for bin in seawall-gatewayd seawall-executord seawall; do
  cp "$CARGO_TARGET_DIR/release/$bin" "$scratch/bin/$bin"
done
mv "$scratch/bin/seawall-gatewayd" "$scratch/bin/gateway-main"

copy_tree "$scratch/tree-health"
health_file=$scratch/tree-health/crates/gateway/src/health.rs
sed 's/^pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);$/pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_millis(1);/' \
  "$health_file" >"$health_file.new"
mv "$health_file.new" "$health_file"
grep -qx 'pub const SSH_RECONNECT_TIMEOUT: Duration = Duration::from_millis(1);' "$health_file" ||
  fail "the changed copy of health.rs does not set SSH_RECONNECT_TIMEOUT to 1 millisecond"
cargo build --release --locked --manifest-path "$scratch/tree-health/Cargo.toml" -p gateway ||
  fail "cargo build of $scratch/tree-health failed"
cp "$CARGO_TARGET_DIR/release/seawall-gatewayd" "$scratch/bin/gateway-ssh-health"
if cmp -s "$scratch/bin/gateway-main" "$scratch/bin/gateway-ssh-health"; then
  fail "the gateway-ssh-health build is the same binary as the gateway of this tree"
fi
rm -rf "$scratch/tree-health"
ok

seawall=$scratch/bin/seawall
socket=$scratch/gateway.sock
executor_socket=$scratch/executor.sock
record=$scratch/record

# wait_socket <path> <pid> <what>: waits up to 30 seconds for the socket of a starting service.
wait_socket() {
  local i=0
  until [ -S "$1" ]; do
    kill -0 "$2" 2>/dev/null || fail "$3 stopped at its start"
    i=$((i + 1))
    [ "$i" -le 30 ] || fail "$3 had no socket within 30 seconds"
    sleep 1
  done
}

# start_executor: starts the executor, which serves the user that runs the test.
start_executor() {
  "$scratch/bin/seawall-executord" --socket "$executor_socket" --write-key "$scratch/write_key" \
    --scope "$scratch/scope.toml" --gateway-user "$user" >>"$scratch/executor.log" 2>&1 &
  ex_pid=$!
  wait_socket "$executor_socket" "$ex_pid" "the executor"
}

# start_gateway <gateway name>: starts the gateway and waits for its socket. The gateway opens
# the record before it binds the socket, and stop_gateway removes the socket, so the socket is
# there only once this gateway listens.
start_gateway() {
  "$scratch/bin/$1" --socket "$socket" --record "$record" --installation test-fixes \
    --scope "$scratch/scope.toml" --approvers "$scratch/approvers" \
    --approvers-revoked "$scratch/approvers-revoked" --read-key "$scratch/read_key" \
    --operators-group "$group" --approvers-group "$group" \
    --config "$scratch/config.toml" --executor-socket "$executor_socket" \
    >>"$scratch/gateway.log" 2>&1 &
  gw_pid=$!
  wait_socket "$socket" "$gw_pid" "the gateway $1"
}

# target_ssh <account> <machine> <command>: runs the forced command of the account's key on the
# machine, through the forward on 127.0.0.1, with the run's key and known hosts only.
target_ssh() {
  local key=$scratch/read_key
  [ "$1" = seawall-write ] && key=$scratch/write_key
  timeout 120 ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
    -o UserKnownHostsFile="$scratch/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
    -i "$key" -p "${port[$2]}" "$1@127.0.0.1" "$3" </dev/null
}

# target_ssh_in <file> <account> <machine> <command>: target_ssh with the file on the standard
# input of the command.
target_ssh_in() {
  local key=$scratch/read_key
  [ "$2" = seawall-write ] && key=$scratch/write_key
  timeout 120 ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
    -o UserKnownHostsFile="$scratch/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
    -i "$key" -p "${port[$3]}" "$2@127.0.0.1" "$4" <"$1"
}

# signed_plan <machine> <plan id> <step> <args or -> <guard>: writes $scratch/signed.in, the
# input of a direct apply: the plan block, as the gateway builds it, then its signature by the
# range's approver key. The host key is the machine's entry in the run's known hosts, the
# not-after time one hour from now, and the nonce 16 random bytes in hex.
signed_plan() {
  local machine=$1 entry host_key not_after nonce
  entry=$(awk -v h="[127.0.0.1]:${port[$machine]}" '$1 == h { print $2, $3; exit }' "$scratch/known_hosts")
  [ -n "$entry" ] || fail "the known hosts have no entry for $machine"
  host_key=$(ssh-keygen -lf /dev/stdin <<<"$entry" | awk '{ print $2 }')
  not_after=$(date -u -d "@$(($(date +%s) + 3600))" +%Y-%m-%dT%H:%M:%SZ)
  nonce=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  rm -f "$scratch/plan.block" "$scratch/plan.block.sig"
  printf 'seawall-plan 1\ntarget %s\nhost-key %s\nplan %s\nstep %s\nargs %s\nguard %s\nnot-after %s\nnonce %s\n' \
    "$machine" "$host_key" "$2" "$3" "$4" "$5" "$not_after" "$nonce" >"$scratch/plan.block"
  ssh-keygen -q -Y sign -n seawall-plan -f "$scratch/approver_ed25519" "$scratch/plan.block" ||
    fail "ssh-keygen could not sign the plan block of $2"
  cat "$scratch/plan.block" "$scratch/plan.block.sig" >"$scratch/signed.in"
}

# The fact that each reversible check reads, and the argument of its finding.
declare -A fact_words=(
  [ssh-password-login]="ssh_password_login"
  [default-account-unlocked]="account_state guest"
  [management-port-public]="listening 8080"
)
declare -A finding_argument=(
  [ssh-password-login]=""
  [default-account-unlocked]="guest"
  [management-port-public]="8080"
)
reversible="ssh-password-login default-account-unlocked management-port-public"
value=""
now=""
before=""

# fact <machine> <check>: prints the fact of the check, read as seawall-read. It runs in a
# command substitution, where fail cannot end the test, so the caller checks its exit.
fact() {
  target_ssh seawall-read "$1" "inspect ${fact_words[$2]}"
}

# read_fact <variable> <machine> <check>: the fact into the variable, or the case fails.
read_fact() {
  local read_value
  read_value=$(fact "$2" "$3") || fail "inspect ${fact_words[$3]} failed on $2"
  printf -v "$1" '%s' "$read_value"
}

# expect_not_pending <machine> <plan id>...: pending on the machine lists none of the plan ids.
expect_not_pending() {
  local machine=$1 pending id
  shift
  pending=$(target_ssh seawall-read "$machine" "inspect pending") || fail "inspect pending failed on $machine"
  for id in "$@"; do
    if grep -qx -- "$id" <<<"$pending"; then
      fail "pending on $machine still lists $id"
    fi
  done
}

# sw <want exit> <argument>...: runs seawall --json with the arguments and the gateway socket,
# and fails the case unless it exits <want exit>. The JSON goes to $scratch/out.json.
sw() {
  local want=$1 rc=0
  shift
  "$seawall" --json "$@" --socket "$socket" >"$scratch/out.json" 2>"$scratch/out.err" || rc=$?
  [ "$rc" -eq "$want" ] ||
    fail "seawall $* exited $rc, not $want: $(head -c 2000 "$scratch/out.json") $(head -c 500 "$scratch/out.err")"
}

# expect <assertion> [<argument>...]: runs one assertion of $scratch/assert.py on
# $scratch/out.json. What the assertion prints goes to $assert_out.
expect() {
  assert_out=$(python3 "$scratch/assert.py" "$scratch/out.json" "$@" 2>&1) || fail "$assert_out"
}

cat >"$scratch/assert.py" <<'EOF'
"""The assertions of range/test-fixes.sh on the JSON of one seawall command."""
import json
import re
import sys

FP = re.compile(r"[0-9a-f]{64}")


def need(cond, what):
    if not cond:
        print(what)
        sys.exit(1)


def line_state(out, target, check):
    lines = out.get("lines")
    need(isinstance(lines, list), f"the response has no lines array: {out}")
    found = [line for line in lines if line.get("target") == target and line.get("check") == check]
    need(len(found) == 1, f"not one line for {target} {check}: {lines}")
    return found[0].get("state")


def main():
    path, case, args = sys.argv[1], sys.argv[2], sys.argv[3:]
    with open(path, encoding="utf-8") as f:
        out = json.load(f)
    need(FP.fullmatch(str(out.get("fingerprint"))), f"the response has no fingerprint: {out}")
    if case == "state":
        # state <target> <check> <want>: the state of the check line.
        state = line_state(out, args[0], args[1])
        need(state == args[2], f"{args[0]} {args[1]} is {state}, not {args[2]}")
    elif case == "plan":
        # plan <target> <check>: prints the plan id of a fix plan response.
        plan = out.get("plan") or {}
        need(out.get("ok") is True, f"fix plan is not ok: {out}")
        need(plan.get("check") == args[1], f"the plan is for {plan.get('check')}, not {args[1]}")
        need(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", str(plan.get("plan_id"))), f"no plan id: {out}")
        print(plan["plan_id"], end="")
    elif case == "ended":
        # ended <plan id> <want state>: the plan state of fix approve or fix reverse.
        need(out.get("plan_id") == args[0], f"the response is for plan {out.get('plan_id')}, not {args[0]}")
        need(out.get("state") == args[1], f"plan {args[0]} ended {out.get('state')}, not {args[1]}: {out}")
    elif case == "health-timeout":
        # health-timeout: the ssh_reconnect line failed with timeout.
        health = [h for h in out.get("health") or [] if h.get("health") == "ssh_reconnect"]
        need(len(health) == 1, f"not one ssh_reconnect line: {out.get('health')}")
        need(health[0].get("passed") is False, f"ssh_reconnect passed: {health[0]}")
        need(health[0].get("reason") == "timeout", f"ssh_reconnect failed with {health[0].get('reason')}, not timeout")
    else:
        need(False, f"unknown assertion {case}")


main()
EOF

# plan <machine> <check>: fix plan of the finding, with its plan id in $plan_id.
plan() {
  local argument=${finding_argument[$2]}
  if [ -n "$argument" ]; then
    sw 0 fix plan "$1" "$2" "$argument"
  else
    sw 0 fix plan "$1" "$2"
  fi
  expect plan "$1" "$2"
  plan_id=$assert_out
}

start_executor
start_gateway gateway-main

# ---------------------------------------------------------------------------------------
# Every reversible check gives a finding on each planted machine.

case_name=check
sw 1 check
for machine in $planted; do
  for check in $reversible; do
    expect state "$machine" "$check" finding
  done
done
ok

# ---------------------------------------------------------------------------------------
# The fix of each finding closes it. The plans stay applied for the reverse case.

case_name=fix-closes
declare -A prior applied_plan
for machine in $planted; do
  for check in $reversible; do
    read_fact value "$machine" "$check"
    prior[$machine/$check]=$value
    plan "$machine" "$check"
    sw 0 fix approve "$plan_id" --key "$scratch/approver_ed25519"
    expect ended "$plan_id" applied
    applied_plan[$machine/$check]=$plan_id
    # The other checks can still give findings, so the check exits 0 or 1.
    rc=0
    "$seawall" --json check --target "$machine" --socket "$socket" >"$scratch/out.json" 2>"$scratch/out.err" || rc=$?
    [ "$rc" -le 1 ] || fail "seawall check --target $machine exited $rc"
    expect state "$machine" "$check" clean
  done
done
ok

# ---------------------------------------------------------------------------------------
# The reverse of each plan restores the fact to its prior value.

case_name=reverse
for machine in $planted; do
  for check in $reversible; do
    plan_id=${applied_plan[$machine/$check]}
    sw 0 fix reverse "$plan_id"
    expect ended "$plan_id" reversed
    read_fact now "$machine" "$check"
    [ "$now" = "${prior[$machine/$check]}" ] ||
      fail "$machine ${fact_words[$check]} is '$now' after the reverse, not '${prior[$machine/$check]}'"
    expect_not_pending "$machine" "$plan_id"
  done
done
ok
stop_gateway

# ---------------------------------------------------------------------------------------
# A failed health check reverses the step.

case_name=health-fails
start_gateway gateway-ssh-health
for machine in $planted; do
  for check in $reversible; do
    read_fact before "$machine" "$check"
    plan "$machine" "$check"
    sw 1 fix approve "$plan_id" --key "$scratch/approver_ed25519"
    expect ended "$plan_id" reversed
    expect health-timeout
    read_fact now "$machine" "$check"
    [ "$now" = "$before" ] ||
      fail "$machine ${fact_words[$check]} is '$now' after the failed health check, not '$before'"
    expect_not_pending "$machine" "$plan_id"
  done
done
ok
stop_gateway

# ---------------------------------------------------------------------------------------
# The tool disconnected: the two reachability-affecting steps, applied with a guard delay and
# never confirmed, are reversed by the target itself. The record holds no line of this case.

case_name=guard-reverse
stamp=$(date +%s)
guard_ssh=m2_guard_ssh_$stamp
guard_fw=m2_guard_fw_$stamp
declare -A guard_prior
for machine in $planted; do
  for check in ssh-password-login management-port-public; do
    read_fact value "$machine" "$check"
    guard_prior[$machine/$check]=$value
  done
  signed_plan "$machine" "$guard_ssh" ssh_disable_password_login - 30
  target_ssh_in "$scratch/signed.in" seawall-write "$machine" \
    "apply ssh_disable_password_login $guard_ssh 30" >/dev/null ||
    fail "apply ssh_disable_password_login with a guard delay failed on $machine"
  signed_plan "$machine" "$guard_fw" firewall_restrict_port "8080 10.0.0.0/8" 30
  target_ssh_in "$scratch/signed.in" seawall-write "$machine" \
    "apply firewall_restrict_port 8080 10.0.0.0/8 $guard_fw 30" >/dev/null ||
    fail "apply firewall_restrict_port with a guard delay failed on $machine"
  for check in ssh-password-login management-port-public; do
    read_fact now "$machine" "$check"
    [ "$now" != "${guard_prior[$machine/$check]}" ] ||
      fail "$machine ${fact_words[$check]} is still '$now' after the apply"
  done
done
deadline=$(($(date +%s) + 120))
for machine in $planted; do
  until pending=$(target_ssh seawall-read "$machine" "inspect pending") &&
    ! grep -qx -e "$guard_ssh" -e "$guard_fw" <<<"$pending"; do
    [ "$(date +%s)" -lt "$deadline" ] ||
      fail "pending on $machine still lists a guard plan 120 seconds after the apply: ${pending:-no answer}"
    sleep 5
  done
  for check in ssh-password-login management-port-public; do
    read_fact now "$machine" "$check"
    [ "$now" = "${guard_prior[$machine/$check]}" ] ||
      fail "$machine ${fact_words[$check]} is '$now' after the guard reverse, not '${guard_prior[$machine/$check]}'"
  done
done
ok

# ---------------------------------------------------------------------------------------
# The refused-input list, through the forced command of each key. The forced command splits the
# command on blanks, so a case with an empty word or a blank inside a word would reach the helper
# as another input: such a case, and the case with no words, are not sent. scripts/check.sh runs
# them with the exact words.

case_name=refused-input
bash "$repo/helper/tests/refused_input.sh" --list >"$scratch/refused.list" ||
  fail "helper/tests/refused_input.sh --list failed"
sent=0
not_sent=0
words=()
while IFS= read -r line; do
  # The line is printf %q words that refused_input.sh wrote.
  eval "words=($line)"
  sendable=1
  [ "${#words[@]}" -gt 0 ] || sendable=0
  for word in "${words[@]}"; do
    if [ -z "$word" ] || [[ $word == *[[:space:]]* ]]; then
      sendable=0
    fi
  done
  if [ "$sendable" = 0 ]; then
    not_sent=$((not_sent + 1))
    continue
  fi
  account="seawall-write"
  [ "${words[0]}" = inspect ] && account="seawall-read"
  for machine in $clean; do
    rc=0
    target_ssh "$account" "$machine" "${words[*]}" >"$scratch/case.out" 2>"$scratch/case.err" || rc=$?
    [ ! -s "$scratch/case.out" ] || fail "$machine printed on stdout for: $line"
    case ${words[0]} in
      inspect | apply | confirm | reverse)
        [ "$rc" -eq 64 ] || fail "$machine exited $rc, not 64, for: $line: $(head -c 300 "$scratch/case.err")"
        [ "$(wc -l <"$scratch/case.err" | tr -d ' ')" = 1 ] ||
          fail "$machine printed not one stderr line for: $line: $(head -c 300 "$scratch/case.err")"
        ;;
      *)
        [ "$rc" -eq 1 ] || fail "$machine exited $rc, not the 1 of sudo's refusal, for: $line"
        ;;
    esac
  done
  sent=$((sent + 1))
done <"$scratch/refused.list"
echo "test-fixes.sh: refused-input sent $sent cases to each clean machine; $not_sent cases cannot pass the forced command and were not sent"
[ "$sent" -gt 0 ] || fail "no case was sent"
for machine in $clean; do
  pending=$(target_ssh seawall-read "$machine" "inspect pending") || fail "inspect pending failed on $machine"
  [ "$pending" = none ] || fail "pending on $machine is '$pending', not none"
done
ok

# ---------------------------------------------------------------------------------------
# The record of both gateways: an export, the chain check of the Python script, and the copy.

case_name=verify-chain
"$seawall" --json evidence export "$scratch/export" --record "$record" >"$scratch/out.json" 2>&1 ||
  fail "seawall evidence export failed: $(head -c 2000 "$scratch/out.json")"
python3 "$repo/scripts/verify_chain.py" "$scratch/export" >"$scratch/verify.out" 2>&1 ||
  fail "scripts/verify_chain.py failed: $(tail -n 5 "$scratch/verify.out")"
if [ -n "$export_dir" ]; then
  cp -R "$scratch/export" "$export_dir" || fail "the copy to $export_dir failed"
fi
ok

echo "test-fixes: PASS"
