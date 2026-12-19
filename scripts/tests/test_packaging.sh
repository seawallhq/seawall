#!/usr/bin/env bash
# Checks that the files in packaging/ agree with each other and with the programs.
# The gateway reads the guard delay and the plan expiry from packaging/config.toml, and this test
# keeps the values from drifting.
# It reads only repository files.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
pkg="$root/packaging"
gw="$pkg/seawall-gatewayd.service"
ex="$pkg/seawall-executord.service"
rt="$pkg/seawall-retest.service"
tm="$pkg/seawall-retest.timer"

fail() { echo "test_packaging: FAIL $*"; exit 1; }

# The value of the first "Key=" line of a unit file.
unit_value() { sed -n "s/^$2=//p" "$1" | head -n 1; }

# config.toml: exactly the four keys, with the defaults of the design.
# tomllib needs Python 3.11 or later, as AGENTS.md "Before you begin" says.
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
  fail "python3 is $(python3 -V 2>&1), and this test needs Python 3.11 or later for tomllib"
out="$(python3 - "$pkg/config.toml" 2>&1 <<'EOF'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    c = tomllib.load(f)
want = {"guard_delay_seconds", "plan_expiry_seconds", "record_dir", "record_file_bytes"}
if set(c) != want:
    sys.exit(f"keys are {sorted(c)}")
g = c["guard_delay_seconds"]
if type(g) is not int or g != 300 or not 30 <= g <= 3600:
    sys.exit(f"guard_delay_seconds is {g!r}")
if c["plan_expiry_seconds"] != 86400 or type(c["plan_expiry_seconds"]) is not int:
    sys.exit(f"plan_expiry_seconds is {c['plan_expiry_seconds']!r}")
if c["record_dir"] != "/var/lib/seawall/record":
    sys.exit(f"record_dir is {c['record_dir']!r}")
if type(c["record_file_bytes"]) is not int or c["record_file_bytes"] != 16777216:
    sys.exit(f"record_file_bytes is {c['record_file_bytes']!r}")
print(c["record_dir"])
EOF
)" || fail "config.toml: $out"
record_dir="$out"

grep -qxF 'const RECORD_FILE_BYTES: u64 = 16 * 1024 * 1024;' "$root/crates/gateway/src/main.rs" ||
  fail "the gateway's RECORD_FILE_BYTES is not 16 * 1024 * 1024, the record_file_bytes of config.toml"

# The gateway unit passes what the CLI and init expect.
gw_exec="$(unit_value "$gw" ExecStart)"
[ -n "$gw_exec" ] || fail "the gateway unit has no ExecStart="
for arg in "--record $record_dir " "--socket /run/seawall/gateway.sock " \
  "--approvers /etc/seawall/approvers " "--approvers-revoked /etc/seawall/approvers-revoked " \
  "--read-key /var/lib/seawall/keys/gw/read'" "< /etc/seawall/installation "; do
  case "$gw_exec" in
    *"$arg"*) ;;
    *) fail "the gateway ExecStart= lacks '$arg'" ;;
  esac
done

# The two approvers files ship with their header and no key line: only comment lines, and no
# empty line, which the gateway refuses.
for name in approvers approvers-revoked; do
  f="$pkg/$name"
  [ -f "$f" ] || fail "packaging/$name is missing"
  case "$(head -n 1 "$f")" in
    "# /etc/seawall/$name: "*) ;;
    *) fail "packaging/$name has no header line" ;;
  esac
  if grep -qv '^#' "$f"; then
    fail "packaging/$name has a line that is not a comment"
  fi
done
# The executor unit passes its socket, the write key of init, the scope file and the gateway's
# user.
ex_exec="$(unit_value "$ex" ExecStart)"
[ -n "$ex_exec" ] || fail "the executor unit has no ExecStart="
for arg in "--socket /run/seawall-executor/executor.sock " \
  "--write-key /var/lib/seawall/keys/exec/write " "--scope /etc/seawall/scope.toml " \
  "--gateway-user seawall-gw"; do
  case "$ex_exec " in
    *"$arg"*) ;;
    *) fail "the executor ExecStart= lacks '$arg'" ;;
  esac
done
grep -qxF 'const DEFAULT_SOCKET: &str = "/run/seawall/gateway.sock";' "$root/crates/cli/src/main.rs" ||
  fail "the CLI's DEFAULT_SOCKET is not /run/seawall/gateway.sock"

[ "/var/lib/$(unit_value "$gw" StateDirectory)" = "$record_dir" ] ||
  fail "the gateway StateDirectory= is not the record_dir of config.toml"

# Each unit's runtime folder is the folder of its socket.
for pair in "$gw:seawall" "$ex:seawall-executor"; do
  unit="${pair%:*}"
  want="${pair##*:}"
  [ "$(unit_value "$unit" RuntimeDirectory)" = "$want" ] ||
    fail "$(basename "$unit") RuntimeDirectory= is not $want"
  socket="$(unit_value "$unit" ExecStart | sed -n 's/.*--socket \([^ ]*\).*/\1/p')"
  [ "$(dirname "$socket")" = "/run/$want" ] ||
    fail "$(basename "$unit") socket $socket is not in /run/$want"
done

# The service users are the init defaults.
[ "$(unit_value "$gw" User)" = seawall-gw ] || fail "the gateway User= is not seawall-gw"
[ "$(unit_value "$ex" User)" = seawall-exec ] || fail "the executor User= is not seawall-exec"

# sysusers.conf makes the three users and the gateway's two role groups, and puts the re-test
# user in the operators group.
for line in '^u seawall-gw ' '^u seawall-exec ' '^u seawall-retest ' '^g seawall-operators ' \
  '^g seawall-approvers ' '^m seawall-retest seawall-operators$'; do
  grep -q "$line" "$pkg/sysusers.conf" || fail "sysusers.conf has no line $line"
done

# The re-test service runs seawall retest as seawall-retest, after the gateway, and waits longer
# than the read timeout of retest in the command line.
[ "$(unit_value "$rt" User)" = seawall-retest ] || fail "the retest User= is not seawall-retest"
[ "$(unit_value "$rt" Type)" = oneshot ] || fail "the retest Type= is not oneshot"
[ "$(unit_value "$rt" ExecStart)" = "/usr/local/bin/seawall retest" ] ||
  fail "the retest ExecStart= is not /usr/local/bin/seawall retest"
[ "$(unit_value "$rt" After)" = seawall-gatewayd.service ] ||
  fail "the retest After= is not seawall-gatewayd.service"
read_timeout="$(sed -n '/^pub(crate) const CHECK_LIMITS: Limits = Limits {$/,/^};$/s/^ *read_timeout: Duration::from_secs(\([0-9]*\)),$/\1/p' \
  "$root/crates/cli/src/commands/check.rs")"
[ -n "$read_timeout" ] || fail "no read_timeout in the CLI's CHECK_LIMITS, which retest uses"
grep -qxF '    ask(socket, request, &CHECK_LIMITS, retest_outcome)' "$root/crates/cli/src/commands/retest.rs" ||
  fail "the CLI's retest does not use CHECK_LIMITS"
start_timeout="$(unit_value "$rt" TimeoutStartSec)"
case "$start_timeout" in
  '' | *[!0-9]*) fail "the retest TimeoutStartSec= is not a number of seconds" ;;
esac
[ "$start_timeout" -gt "$read_timeout" ] ||
  fail "the retest TimeoutStartSec= $start_timeout is not above the read timeout $read_timeout"

# The timer starts the re-test service.
[ "$(unit_value "$tm" Unit)" = seawall-retest.service ] ||
  fail "the retest timer does not name seawall-retest.service"
[ -n "$(unit_value "$tm" OnCalendar)" ] || fail "the retest timer has no OnCalendar="

echo "test_packaging: PASS"
