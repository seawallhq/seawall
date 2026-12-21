#!/usr/bin/env bash
# range/test-inspect.sh: the check range test. It runs the checks, read-only, against the four
# planted and clean machines of one run of range/up.sh: debian-planted, debian-clean,
# ubuntu-planted and ubuntu-clean. Its scratch copy of the run's scope file holds only these four
# targets, so the default machines are not part of this test. range/README.md, "The check range
# test", describes it.
#
# Usage: range/test-inspect.sh <run folder>
#
# The run folder holds the scope.toml and the read_key of a range run: <dir>/run/ on the range
# host or on the CI runner, or a scratch copy of the two files. The test never writes to it.
#
# The cases, in order, each with one "ok <case>" line:
#   build            the gateway and the command line of this tree, and two gateways built from
#                    changed scratch copies of the tree, for the failure cases below
#   full-check       seawall check on the four targets: each check gives finding on
#                    debian-planted and ubuntu-planted and clean on debian-clean and ubuntu-clean
#   clean-target     seawall check --target debian-clean exits 0
#   host-key         the scope file pins the host key of debian-clean for debian-planted:
#                    refused, host_key_mismatch
#   helper-checksum  a gateway whose helper/SHA256SUMS has 64 zeros as its x86_64 line:
#                    refused, helper_checksum_mismatch on debian-clean
#   helper-fails     a gateway whose packages.toml names seawall-range-broken, which
#                    range/provision.sh leaves half-installed on debian-planted: check_failed,
#                    read_failed, read_reason cannot_read, and the other three checks finding
#   verify-chain     seawall evidence export of the record of all three gateways, then
#                    scripts/verify_chain.py on the copy
# The first failure prints "FAIL <case>: <what differed>" and stops the run. The last line is
# "test-inspect: PASS" (exit 0) or "test-inspect: FAIL <case>" (exit 1). A usage error exits 2.
#
# Variables:
#   SEAWALL_RANGE_TARGET_HOST  the host of each target in the scratch copy of the scope file
#                              (default 127.0.0.1). A gateway in a container that reaches the
#                              tunnel of range/README.md sets host.docker.internal.
#   CARGO_TARGET_DIR           the Cargo build folder of all three builds (default target/ of
#                              this tree)
#
# Linux only, because the gateway reads the caller's user from the socket only there. It needs
# cargo and python3, and no root: both roles of the gateway are the primary group of the user
# that runs the test, so the test needs no new group.
set -euo pipefail

usage() {
  echo "usage: range/test-inspect.sh <run folder>" >&2
  exit 2
}

[ "$#" -eq 1 ] || usage
run_dir=$1
if [ ! -r "$run_dir/scope.toml" ] || [ ! -r "$run_dir/read_key" ]; then
  echo "test-inspect.sh: $run_dir has no readable scope.toml and read_key" >&2
  exit 2
fi
target_host=${SEAWALL_RANGE_TARGET_HOST:-127.0.0.1}
if ! [[ $target_host =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "test-inspect.sh: SEAWALL_RANGE_TARGET_HOST is not a host name or address: $target_host" >&2
  exit 2
fi
if [ "$(uname -s)" != Linux ]; then
  echo "test-inspect.sh: runs on Linux only" >&2
  exit 2
fi
for tool in cargo python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "test-inspect.sh: $tool is missing" >&2
    exit 2
  fi
done

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target}

scratch=$(mktemp -d "${TMPDIR:-/tmp}/seawall-test-inspect.XXXXXX")
gw_pid=""
case_name=setup

stop_gateway() {
  if [ -n "$gw_pid" ]; then
    kill -TERM "$gw_pid" 2>/dev/null || true
    wait "$gw_pid" 2>/dev/null || true
    gw_pid=""
  fi
  rm -f "$scratch/gateway.sock"
}

cleanup() {
  stop_gateway
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

ok() {
  echo "ok $case_name"
}

fail() {
  echo "FAIL $case_name: $*"
  if [ -s "$scratch/gateway.log" ]; then
    echo "test-inspect.sh: the last lines of the gateway's output:"
    tail -n 20 "$scratch/gateway.log"
  fi
  echo "test-inspect: FAIL $case_name"
  exit 1
}

# ---------------------------------------------------------------------------------------
# The run's files, copied: the read key with mode 0600, and the scope file with the four targets
# of this test only and the host of each replaced. The gateway needs its two approvers files, and this test approves no
# plan, so both hold a comment only.

install -m 0600 "$run_dir/read_key" "$scratch/read_key"
printf '# This test approves no plan.\n' >"$scratch/approvers"
printf '# This test approves no plan.\n' >"$scratch/approvers-revoked"
awk -v host="$target_host" '
  BEGIN { split("debian-planted debian-clean ubuntu-planted ubuntu-clean", t, " "); for (i in t) keep[t[i]] = 1 }
  function flush() { if (block != "" && (name in keep)) printf "%s", block; block = ""; name = "" }
  /^\[\[target\]\]$/ { flush(); intarget = 1 }
  !intarget { print; next }
  /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name) }
  /^host = "/ { $0 = "host = \"" host "\"" }
  { block = block $0 "\n" }
  END { flush() }
' "$run_dir/scope.toml" >"$scratch/scope.base"
for name in debian-planted debian-clean ubuntu-planted ubuntu-clean; do
  grep -qxF "name = \"$name\"" "$scratch/scope.base" ||
    { echo "test-inspect.sh: the scope file of $run_dir has no target $name" >&2; exit 2; }
done
cp "$scratch/scope.base" "$scratch/scope.toml"
group=$(id -gn)
mkdir "$scratch/bin"

# ---------------------------------------------------------------------------------------
# The three builds. Each build writes release/seawall-gatewayd in the one build folder, so the
# binary is copied out after each one.

case_name=build

# copy_tree <folder>: a scratch copy of this tree, without the build folder and git. The copy
# gets new modification times (tar -m), so that Cargo builds its crates again: the build folder
# is shared, and Cargo judges a file by its time.
copy_tree() {
  mkdir "$1"
  tar -C "$repo" --exclude=./target --exclude=./.git -cf - . | tar -C "$1" -xmf -
}

# build <tree> <gateway name>: builds the gateway and the command line of <tree> and copies the
# gateway out as <gateway name>.
build() {
  cargo build --release --locked --manifest-path "$1/Cargo.toml" -p gateway -p cli ||
    fail "cargo build of $1 failed"
  cp "$CARGO_TARGET_DIR/release/seawall-gatewayd" "$scratch/bin/$2"
}

build "$repo" gateway-main
cp "$CARGO_TARGET_DIR/release/seawall" "$scratch/bin/seawall"

copy_tree "$scratch/tree-helper"
# The copy's gateway expects 64 zeros as the amd64 helper's checksum, so the installed helper
# matches no line.
zeros=0000000000000000000000000000000000000000000000000000000000000000
sums_file=$scratch/tree-helper/helper/SHA256SUMS
sed "s/^[0-9a-f]\{64\}  seawall-helper-x86_64$/$zeros  seawall-helper-x86_64/" "$sums_file" >"$sums_file.new"
mv "$sums_file.new" "$sums_file"
grep -qx "$zeros  seawall-helper-x86_64" "$sums_file" ||
  fail "the changed copy of helper/SHA256SUMS has no zero x86_64 line"
build "$scratch/tree-helper" gateway-helper

copy_tree "$scratch/tree-broken"
checks_file=$scratch/tree-broken/checks-library/packages.toml
sed 's/argument = "libde265-0"/argument = "seawall-range-broken"/' "$checks_file" >"$checks_file.new"
mv "$checks_file.new" "$checks_file"
grep -qF 'argument = "seawall-range-broken"' "$checks_file" ||
  fail "the changed copy of packages.toml does not name seawall-range-broken"
build "$scratch/tree-broken" gateway-broken
for changed in gateway-helper gateway-broken; do
  if cmp -s "$scratch/bin/gateway-main" "$scratch/bin/$changed"; then
    fail "the $changed build is the same binary as the gateway of this tree"
  fi
done
rm -rf "$scratch/tree-helper" "$scratch/tree-broken"
ok

seawall=$scratch/bin/seawall
socket=$scratch/gateway.sock
record=$scratch/record

# start_gateway <gateway name>: starts the gateway and waits up to 30 seconds for its socket.
# The gateway opens the record before it binds the socket, and stop_gateway removes the socket,
# so the socket is there only once this gateway listens.
start_gateway() {
  "$scratch/bin/$1" --socket "$socket" --record "$record" --installation test-inspect \
    --scope "$scratch/scope.toml" --approvers "$scratch/approvers" \
    --approvers-revoked "$scratch/approvers-revoked" --read-key "$scratch/read_key" \
    --operators-group "$group" --approvers-group "$group" >>"$scratch/gateway.log" 2>&1 &
  gw_pid=$!
  local i=0
  until [ -S "$socket" ]; do
    kill -0 "$gw_pid" 2>/dev/null || fail "the gateway $1 stopped at its start"
    i=$((i + 1))
    [ "$i" -le 30 ] || fail "the gateway $1 had no socket within 30 seconds"
    sleep 1
  done
}

# check <want exit> [<argument> ...]: runs seawall --json check with the arguments, and fails the
# case unless it exits <want exit>. The JSON goes to $scratch/out.json.
check() {
  local want=$1 rc=0
  shift
  "$seawall" --json check --socket "$socket" "$@" >"$scratch/out.json" 2>"$scratch/out.err" || rc=$?
  [ "$rc" -eq "$want" ] ||
    fail "seawall check $* exited $rc, not $want: $(head -c 2000 "$scratch/out.json") $(head -c 500 "$scratch/out.err")"
}

# expect <assertion>: runs one assertion of $scratch/assert.py on $scratch/out.json.
expect() {
  local why
  why=$(python3 "$scratch/assert.py" "$1" "$scratch/out.json" 2>&1) || fail "$why"
}

cat >"$scratch/assert.py" <<'EOF'
"""The assertions of range/test-inspect.sh on the JSON of one seawall check."""
import json
import re
import sys

CHECKS = {"default-account-unlocked", "management-port-public", "package-below-fixed", "ssh-password-login"}
PLANTED = {"debian-planted", "ubuntu-planted"}
CLEAN = {"debian-clean", "ubuntu-clean"}
FP = re.compile(r"[0-9a-f]{64}")


def need(cond, what):
    if not cond:
        print(what)
        sys.exit(1)


def check_lines(out, targets, want):
    """One line for each check on each target, with the state and reason of want(target, check)."""
    lines = out.get("lines")
    need(isinstance(lines, list), "the response has no lines array")
    need(len(lines) == 4 * len(targets), f"{len(lines)} lines, not {4 * len(targets)}")
    seen = {}
    for line in lines:
        key = (line.get("target"), line.get("check"))
        need(key[0] in targets and key[1] in CHECKS, f"an unexpected line: {line}")
        need(key not in seen, f"a second line for {key}")
        seen[key] = line
        need(FP.fullmatch(str(line.get("fingerprint"))), f"no fingerprint: {line}")
        state, reason = want(*key)
        need(line.get("state") == state, f"{key[0]} {key[1]} is {line.get('state')}, not {state}")
        need(line.get("reason") == reason, f"{key[0]} {key[1]} has reason {line.get('reason')}, not {reason}")
    return seen


def refused(out, target, reason):
    lines = out.get("lines")
    need(isinstance(lines, list) and len(lines) == 1, f"not one line: {lines}")
    line = lines[0]
    need(line.get("target") == target, f"the line is for {line.get('target')}, not {target}")
    need(line.get("check") is None, f"the check is {line.get('check')}, not null")
    need(line.get("state") == "refused", f"the state is {line.get('state')}, not refused")
    need(line.get("reason") == reason, f"the reason is {line.get('reason')}, not {reason}")


def main():
    case, path = sys.argv[1], sys.argv[2]
    with open(path, encoding="utf-8") as f:
        out = json.load(f)
    need(out.get("ok") is True, f"ok is not true: {out}")
    need(FP.fullmatch(str(out.get("fingerprint"))), "the response has no fingerprint")
    if case == "full-check":
        check_lines(out, PLANTED | CLEAN, lambda t, c: ("finding" if t in PLANTED else "clean", None))
    elif case == "clean-target":
        check_lines(out, {"debian-clean"}, lambda t, c: ("clean", None))
    elif case == "host-key":
        refused(out, "debian-planted", "host_key_mismatch")
    elif case == "helper-checksum":
        refused(out, "debian-clean", "helper_checksum_mismatch")
    elif case == "helper-fails":
        lines = check_lines(
            out,
            {"debian-planted"},
            lambda t, c: ("check_failed", "read_failed") if c == "package-below-fixed" else ("finding", None),
        )
        results = lines[("debian-planted", "package-below-fixed")].get("results") or []
        broken = [r for r in results if r.get("argument") == "seawall-range-broken"]
        need(len(broken) == 1, f"no single result for seawall-range-broken: {results}")
        need(broken[0].get("read_reason") == "cannot_read",
             f"read_reason is {broken[0].get('read_reason')}, not cannot_read")
    else:
        need(False, f"unknown assertion {case}")


main()
EOF

# ---------------------------------------------------------------------------------------
# The gateway of this tree: finding, clean and a wrong host key.

start_gateway gateway-main

case_name=full-check
check 1
expect full-check
ok

case_name=clean-target
check 0 --target debian-clean
expect clean-target
ok

# The scope file is edited in place, with no restart: the gateway reads it at each request.
case_name=host-key
clean_key=$(awk '
  /^name = "/ { name = $0 }
  name == "name = \"debian-clean\"" && /^host_key = "/ { print; exit }
' "$scratch/scope.base")
[ -n "$clean_key" ] || fail "the scope file has no host_key of debian-clean"
awk -v key="$clean_key" '
  /^name = "/ { name = $0 }
  name == "name = \"debian-planted\"" && /^host_key = "/ { print key; next }
  { print }
' "$scratch/scope.base" >"$scratch/scope.toml"
check 1 --target debian-planted
expect host-key
ok
cp "$scratch/scope.base" "$scratch/scope.toml"
stop_gateway

# ---------------------------------------------------------------------------------------
# The gateway with a changed helper/SHA256SUMS: the installed helper is not the one it ships.

case_name=helper-checksum
start_gateway gateway-helper
check 1 --target debian-clean
expect helper-checksum
ok
stop_gateway

# ---------------------------------------------------------------------------------------
# The gateway whose package check reads the half-installed package: a failing helper command.

case_name=helper-fails
start_gateway gateway-broken
check 1 --target debian-planted
expect helper-fails
ok
stop_gateway

# ---------------------------------------------------------------------------------------
# The record of all three gateways: an export, and the chain check of the Python script.

case_name=verify-chain
"$seawall" --json evidence export "$scratch/export" --record "$record" >"$scratch/out.json" 2>&1 ||
  fail "seawall evidence export failed: $(head -c 2000 "$scratch/out.json")"
python3 "$repo/scripts/verify_chain.py" "$scratch/export" >"$scratch/verify.out" 2>&1 ||
  fail "scripts/verify_chain.py failed: $(tail -n 5 "$scratch/verify.out")"
ok

echo "test-inspect: PASS"
