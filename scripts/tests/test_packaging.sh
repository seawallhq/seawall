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
lk="$pkg/seawall-lookupd.service"
cs="$pkg/seawall-copy-fetch.socket"
cf="$pkg/seawall-copy-fetch@.service"
fs="$pkg/seawall-fetch.service"
ft="$pkg/seawall-fetch.timer"

fail() { echo "test_packaging: FAIL $*"; exit 1; }

# The values of the "Key=" lines of a unit file, and the first of them.
unit_values() { sed -n "s/^$2=//p" "$1"; }
unit_value() { unit_values "$1" "$2" | head -n 1; }

# has_lines <unit>: each line of the standard input stands in the unit, and its key stands there once.
has_lines() {
  local unit="$1" line key
  while IFS= read -r line; do
    key="${line%%=*}"
    [ "$(grep -c "^$key=" "$unit")" = 1 ] || fail "$(basename "$unit") does not have $key= exactly once"
    grep -qxF -- "$line" "$unit" ||
      fail "$(basename "$unit") has $key=$(unit_value "$unit" "$key") and not $line"
  done
}

# config.toml: exactly the four keys and the table [advisories], with the defaults of the design. The
# tests of crates/gateway and crates/fetch compare the values of the table with the defaults.
# tomllib needs Python 3.11 or later, as AGENTS.md "Before you begin" says.
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
  fail "python3 is $(python3 -V 2>&1), and this test needs Python 3.11 or later for tomllib"
out="$(python3 - "$pkg/config.toml" 2>&1 <<'EOF'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    c = tomllib.load(f)
want = {"guard_delay_seconds", "plan_expiry_seconds", "record_dir", "record_file_bytes", "advisories"}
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
if set(c["advisories"]) != {"max_age_days", "feed_dir", "sources"}:
    sys.exit(f"the keys of [advisories] are {sorted(c['advisories'])}")
print(c["record_dir"], c["advisories"]["feed_dir"])
EOF
)" || fail "config.toml: $out"
read -r record_dir feed_dir <<<"$out"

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
  fail "the first StateDirectory= of the gateway is not the record_dir of config.toml"

# systemd makes the record folder, the content folder and the folder of the kept copy of the security
# data, which only the gateway writes and the operators read. The unit, the gateway's default and the
# uninstall name one content folder and one folder of the kept copy.
[ "$(unit_values "$gw" StateDirectory)" = $'seawall/record\nseawall/content\nseawall/advisories' ] ||
  fail "the gateway StateDirectory= lines are not seawall/record, seawall/content and seawall/advisories"
[ "$(unit_values "$gw" StateDirectoryMode)" = 0750 ] ||
  fail "the gateway StateDirectoryMode= is not 0750"
[ "$(unit_value "$gw" Group)" = seawall-operators ] ||
  fail "the gateway Group= is not seawall-operators"
content_dir="/var/lib/$(unit_values "$gw" StateDirectory | sed -n 2p)"
case "$gw_exec" in
  *"--content $content_dir "*) ;;
  *) fail "the gateway ExecStart= lacks '--content $content_dir '" ;;
esac
grep -qxF "            .unwrap_or_else(|| \"$content_dir\".into())" "$root/crates/gateway/src/main.rs" ||
  fail "the gateway's default --content is not $content_dir"
grep -qxF "const CONTENT: &str = \"$content_dir\";" "$root/crates/cli/src/commands/uninstall.rs" ||
  fail "the CONTENT of the uninstall is not $content_dir"
kept_dir="/var/lib/$(unit_values "$gw" StateDirectory | sed -n 3p)"
case "$gw_exec" in
  *"--advisories-dir $kept_dir "*) ;;
  *) fail "the gateway ExecStart= lacks '--advisories-dir $kept_dir '" ;;
esac
grep -qxF "            .unwrap_or_else(|| \"$kept_dir\".into())" "$root/crates/gateway/src/main.rs" ||
  fail "the gateway's default --advisories-dir is not $kept_dir"

# Each unit's runtime folder is the folder of its socket.
for pair in "$gw:seawall" "$ex:seawall-executor" "$lk:seawall-lookup"; do
  unit="${pair%:*}"
  want="${pair##*:}"
  [ "$(unit_value "$unit" RuntimeDirectory)" = "$want" ] ||
    fail "$(basename "$unit") RuntimeDirectory= is not $want"
  socket="$(unit_value "$unit" ExecStart | sed -n 's/.*--socket \([^ ]*\).*/\1/p')"
  [ "$(dirname "$socket")" = "/run/$want" ] ||
    fail "$(basename "$unit") socket $socket is not in /run/$want"
done

# The gateway unit starts the lookup service and goes on without it. A unit can have several lines of
# both keys. The unit passes no --lookup-socket, so the gateway's default is the lookup unit's socket.
for line in Wants=seawall-lookupd.service After=seawall-lookupd.service; do
  grep -qxF "$line" "$gw" || fail "the gateway unit has no line $line"
done
if grep -qE '^(Requires|Requisite|BindsTo|PartOf)=.*seawall-lookupd' "$gw"; then
  fail "the gateway unit does not run without the lookup service"
fi
case "$gw_exec" in
  *--lookup-socket*) fail "the gateway ExecStart= has --lookup-socket, and this test reads the default" ;;
esac
lookup_socket="$(unit_value "$lk" ExecStart | sed -n 's/.*--socket \([^ ]*\).*/\1/p')"
grep -qxF "            .unwrap_or_else(|| \"$lookup_socket\".into())" "$root/crates/gateway/src/main.rs" ||
  fail "the gateway's default --lookup-socket is not $lookup_socket, the socket of the lookup unit"

# The gateway starts after the executor, which it can ask to use up signed blocks at its start, and
# it does not need it.
grep -qxF 'After=seawall-executord.service' "$gw" ||
  fail "the gateway unit has no line After=seawall-executord.service"
if grep -qE '^(Wants|Requires|Requisite|BindsTo)=.*seawall-executord' "$gw"; then
  fail "the gateway unit wants or requires seawall-executord.service"
fi

# The service users are the init defaults.
[ "$(unit_value "$gw" User)" = seawall-gw ] || fail "the gateway User= is not seawall-gw"
[ "$(unit_value "$ex" User)" = seawall-exec ] || fail "the executor User= is not seawall-exec"

# sysusers.conf makes the five users and the gateway's two role groups, puts the re-test user in
# the operators group, and the gateway's user in the groups of the lookup socket and of the feed folder.
for line in '^u seawall-gw ' '^u seawall-exec ' '^u seawall-retest ' '^g seawall-operators ' \
  '^g seawall-approvers ' '^m seawall-retest seawall-operators$' '^u seawall-lookup ' \
  '^m seawall-gw seawall-lookup$' '^u seawall-feed .* /var/lib/seawall-feed /usr/sbin/nologin$' \
  '^m seawall-gw seawall-feed$'; do
  grep -q "$line" "$pkg/sysusers.conf" || fail "sysusers.conf has no line $line"
done

# The re-test service runs seawall retest as seawall-retest, after the gateway, and sets no time
# limit, because the command bounds itself by the number of targets.
[ "$(unit_value "$rt" User)" = seawall-retest ] || fail "the retest User= is not seawall-retest"
[ "$(unit_value "$rt" Type)" = oneshot ] || fail "the retest Type= is not oneshot"
[ "$(unit_value "$rt" ExecStart)" = "/usr/local/bin/seawall retest" ] ||
  fail "the retest ExecStart= is not /usr/local/bin/seawall retest"
[ "$(unit_value "$rt" After)" = seawall-gatewayd.service ] ||
  fail "the retest After= is not seawall-gatewayd.service"
[ "$(unit_value "$rt" TimeoutStartSec)" = infinity ] ||
  fail "the retest TimeoutStartSec= is not infinity"
grep -qxF '    retest_within(socket, as_json, &TIMING)' "$root/crates/cli/src/commands/retest.rs" ||
  fail "the CLI's retest does not use the bounds of TIMING"
grep -qxF '    follow: follow_bound,' "$root/crates/cli/src/commands/check.rs" ||
  fail "the CLI's TIMING does not follow a run for follow_bound"

# The timer starts the re-test service.
[ "$(unit_value "$tm" Unit)" = seawall-retest.service ] ||
  fail "the retest timer does not name seawall-retest.service"
[ -n "$(unit_value "$tm" OnCalendar)" ] || fail "the retest timer has no OnCalendar="

# The lookup unit has each key of "The lookup service" of domain_assessment.md once, with the value
# there. The test range runs the program without systemd, so nothing else checks them.
while IFS= read -r line; do
  key="${line%%=*}"
  [ "$(grep -c "^$key=" "$lk")" = 1 ] || fail "the lookup unit does not have $key= exactly once"
  grep -qxF -- "$line" "$lk" ||
    fail "the lookup unit has $key=$(unit_value "$lk" "$key") and not $line"
done <<'EOF'
ExecStart=/usr/local/bin/seawall-lookupd --socket /run/seawall-lookup/lookup.sock
Restart=on-failure
RestartSec=5s
User=seawall-lookup
Group=seawall-lookup
UMask=0007
RuntimeDirectory=seawall-lookup
RuntimeDirectoryMode=0750
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
InaccessiblePaths=/var/lib/seawall /etc/seawall
TemporaryFileSystem=/run:ro
BindPaths=/run/seawall-lookup
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
CapabilityBoundingSet=
MemoryMax=256M
EOF
if grep -q '^[^#].*/keys/' "$lk"; then
  fail "the lookup unit names a key path"
fi
if grep -q '^IPAddressAllow=' "$lk"; then
  fail "the lookup unit has IPAddressAllow=, which goes before IPAddressDeny="
fi
[ ! -e "$pkg/seawall-lookupd.socket" ] ||
  fail "packaging/ has a socket unit, and the lookup service binds its socket itself"

# IPAddressDeny= is the set of "Reserved blocks" of the design. A key can have several lines.
denied="$(sed -n 's/^IPAddressDeny=//p' "$lk" | tr ' ' '\n' | LC_ALL=C sort)"
reserved="$(grep '^\*\*Reserved blocks\.\*\* ' "$root/docs/designs/domain_assessment.md" |
  sed 's/ An address in .*//' | grep -oE '[0-9a-f:.]+/[0-9]+' | LC_ALL=C sort)"
[ -n "$reserved" ] || fail "no reserved blocks in domain_assessment.md"
[ "$denied" = "$reserved" ] ||
  fail "IPAddressDeny= of the lookup unit is not the reserved blocks of domain_assessment.md:" \
    "$(diff <(echo "$denied") <(echo "$reserved"))"

# The package shelf holds no key and no way to a copy. Each key of its two units stands once, with
# this value, because no range machine runs them yet.
has_lines "$cs" <<'EOF'
SocketUser=root
SocketGroup=root
SocketMode=0600
Accept=yes
MaxConnections=1
TriggerLimitIntervalSec=0
EOF
has_lines "$cf" <<'EOF'
ExecStart=/usr/local/bin/seawall-copy-fetch --service --shelf /var/lib/seawall-copy-fetch
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=3600
User=seawall-copy-fetch
Group=seawall-copy-fetch
UMask=0027
StateDirectory=seawall-copy-fetch
StateDirectoryMode=0750
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
InaccessiblePaths=-/etc/seawall -/var/lib/seawall -/var/lib/seawall-copyd
TemporaryFileSystem=/run:ro
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
CapabilityBoundingSet=
EOF
if grep -qE '^(AmbientCapabilities|BindPaths|BindReadOnlyPaths|ReadWritePaths|SupplementaryGroups|LoadCredential|IPAddressAllow)=|^[^#].*/keys/' "$cf"; then
  fail "the unit of the package shelf has a right or a view that it must not have"
fi
[ "$(sed -n 's/^IPAddressDeny=//p' "$cf" | tr ' ' '\n' | LC_ALL=C sort)" = "$reserved" ] ||
  fail "IPAddressDeny= of the package shelf is not the reserved blocks of domain_assessment.md"
grep -q '^u seawall-copy-fetch ' "$pkg/sysusers-copy.conf" ||
  fail "sysusers-copy.conf has no user seawall-copy-fetch"

# The download of the security data, with each limit of docs/designs/check_library_advisories.md, "Units
# and user". The range case feed-service shows what the limits do on the four systemd versions.
has_lines "$fs" <<'EOF'
Wants=network-online.target
After=network-online.target
Type=oneshot
ExecStart=/usr/local/bin/seawall-fetch --config /etc/seawall/config.toml
TimeoutStartSec=12h
User=seawall-feed
Group=seawall-feed
UMask=0027
StateDirectory=seawall-feed
StateDirectoryMode=0750
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
InaccessiblePaths=-/var/lib/seawall
TemporaryFileSystem=/etc/seawall:ro
BindReadOnlyPaths=-/etc/seawall/config.toml
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
CapabilityBoundingSet=
MemoryMax=512M
EOF
if grep -qE '^(AmbientCapabilities|BindPaths|ReadWritePaths|SupplementaryGroups|LoadCredential)=|^[^#].*/keys/' "$fs"; then
  fail "the unit of the download has a right or a view that it must not have"
fi
has_lines "$ft" <<'EOF'
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
Unit=seawall-fetch.service
WantedBy=timers.target
EOF
# The configuration, the unit and the uninstall name one folder of the data.
[ "/var/lib/$(unit_value "$fs" StateDirectory)" = "$feed_dir" ] ||
  fail "the StateDirectory= of seawall-fetch.service is not the feed_dir of config.toml, $feed_dir"
grep -qxF "const ADVISORIES: [&str; 2] = [\"$feed_dir\", \"$kept_dir\"];" \
  "$root/crates/cli/src/commands/uninstall.rs" ||
  fail "the ADVISORIES of the uninstall are not $feed_dir and $kept_dir"
# The gateway starts on a machine where the download has never run.
if grep -qE '^[^#].*seawall-fe(ed|tch)' "$gw"; then
  fail "the gateway unit names the download or its folder"
fi

# The build of the install guide leaves out the test hooks, which sit behind a Cargo feature.
build="$(grep '^cargo build ' "$root/docs/install.md")"
[ -n "$build" ] || fail "docs/install.md has no build command"
case "$build" in
  *--features* | *--all-features*) fail "the build of docs/install.md turns on a feature" ;;
esac

echo "test_packaging: PASS"
