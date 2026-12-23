#!/usr/bin/env bash
# Checks the firewall boot unit and the nftables.service drop-in in helper/. The unit starts before
# the network, and no local run starts it with systemd, so this test holds the directives that the
# loader depends on. It also checks that the test range, the install steps and the uninstall
# commands name the same paths. It reads only repository files.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
unit="$root/helper/seawall-firewall.service"
drop_in="$root/helper/nftables-seawall.conf"
unit_path=/etc/systemd/system/seawall-firewall.service
drop_in_path=/etc/systemd/system/nftables.service.d/seawall.conf
tables_dir=/etc/seawall-target/nftables
loader="/usr/local/sbin/seawall-helper load-tables"

fail() { echo "test_helper_units: FAIL $*"; exit 1; }

# lines <file>: the directives of a unit file, without comments, sections and empty lines.
lines() { grep -v -e '^#' -e '^\[' -e '^$' "$1"; }

[ -f "$unit" ] || fail "helper/seawall-firewall.service is missing"
[ -f "$drop_in" ] || fail "helper/nftables-seawall.conf is missing"
grep -qF "$unit_path" "$unit" || fail "the unit's header does not name $unit_path"
grep -qF "$drop_in_path" "$drop_in" || fail "the drop-in's header does not name $drop_in_path"

# The unit has exactly these directives.
want="$(LC_ALL=C sort <<EOF
Description=Seawall firewall tables
Documentation=https://github.com/seawallhq/seawall/blob/main/helper/install.md
DefaultDependencies=no
RequiresMountsFor=/usr/local/sbin /etc/seawall-target /var/lib/seawall-target
After=local-fs.target nftables.service ufw.service firewalld.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
StartLimitIntervalSec=0
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=$loader
ExecReload=$loader
TimeoutStartSec=420
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=-/var/lib/seawall-target
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=ENOSYS
CapabilityBoundingSet=CAP_NET_ADMIN
WantedBy=multi-user.target
EOF
)"
got="$(lines "$unit" | LC_ALL=C sort)"
[ "$got" = "$want" ] ||
  fail "the directives of the unit differ: $(diff <(echo "$want") <(echo "$got"))"

# The drop-in has no mount unit in its order. One puts nftables.service in an ordering cycle when
# /var is on a network mount. systemd then leaves out a start, and the server can run with no
# firewall.
if lines "$drop_in" | grep -E '[a-z-]+\.mount|RequiresMountsFor=|WantsMountsFor=|remote-fs' >/dev/null; then
  fail "the drop-in orders nftables.service after a mount unit"
fi
# The drop-in runs the loader after each start and reload of nftables.service. The leading - keeps
# a failure of the helper away from that service. The order after local-fs.target makes the saved
# states readable, also when /var is a mount of its own.
want="$(printf '%s\n' After=local-fs.target TimeoutStartSec=420 "ExecStartPost=-$loader" "ExecReload=-$loader")"
got="$(lines "$drop_in")"
[ "$got" = "$want" ] ||
  fail "the directives of the drop-in differ: $(diff <(echo "$want") <(echo "$got"))"
[ "$(grep -e '^\[' -e '^After=' "$drop_in")" = "$(printf '%s\n' '[Unit]' After=local-fs.target '[Service]')" ] ||
  fail "the drop-in does not have After= in [Unit] and the rest in [Service]"

# The start timeout of both covers the longest wait of the loader for the lock, and a minute more.
wait="$(sed -n 's/^pub const LOAD_LOCK_WAIT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' \
  "$root/crates/helper/src/write.rs")"
[ -n "$wait" ] || fail "the helper has no LOAD_LOCK_WAIT in seconds"
for f in "$unit" "$drop_in"; do
  timeout="$(sed -n 's/^TimeoutStartSec=//p' "$f")"
  [ "$timeout" -ge "$((wait + 60))" ] ||
    fail "TimeoutStartSec= of $f does not cover the lock wait of $wait seconds"
done

# The helper has the mode, and names the same unit and folder.
grep -qF '"load-tables"' "$root/crates/helper/src/lib.rs" || fail "the helper has no mode load-tables"
grep -qF "\"$(basename "$unit_path")\"" "$root/crates/helper/src/write.rs" ||
  fail "the helper does not name $(basename "$unit_path")"
grep -qF "\"$tables_dir\"" "$root/crates/helper/src/inspect.rs" ||
  fail "the helper does not name $tables_dir"

# The sudo rule does not name the mode.
if grep -qF load-tables "$root/helper/sudoers.d/seawall"; then
  fail "the permission rule names load-tables"
fi

# The test range and the install steps install and enable the same files.
for f in range/provision.sh helper/install.md; do
  for text in "$unit_path" "$drop_in_path" "systemctl daemon-reload" \
    "systemctl enable seawall-firewall.service"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
done

# The uninstall commands of the command line and of docs/install.md remove them.
for f in crates/cli/src/commands/uninstall.rs docs/install.md; do
  for text in "systemctl disable seawall-firewall.service" "$unit_path" "$drop_in_path" \
    "systemctl daemon-reload" "rm -rf $tables_dir"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
done

echo "test_helper_units: PASS"
