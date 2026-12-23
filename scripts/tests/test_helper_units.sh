#!/usr/bin/env bash
# Checks the two firewall boot units and the nftables.service drop-in in helper/. They start around
# the network and the mounts, and no local run starts them with systemd, so this test holds the
# directives that the loader depends on. It refuses an order that can make a cycle at boot, in the
# files and in altered copies in a temporary folder. It also checks that the test range, the install
# steps and the uninstall commands name the same paths. It reads only repository files.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
unit="$root/helper/seawall-firewall.service"
early="$root/helper/seawall-firewall-early.service"
drop_in="$root/helper/nftables-seawall.conf"
unit_path=/etc/systemd/system/seawall-firewall.service
early_path=/etc/systemd/system/seawall-firewall-early.service
drop_in_path=/etc/systemd/system/nftables.service.d/seawall.conf
tables_dir=/etc/seawall-target/nftables
loader="/usr/local/sbin/seawall-helper load-tables"

fail() { echo "test_helper_units: FAIL $*"; exit 1; }

# lines <file>: the directives of a unit file, without comments, sections and empty lines.
lines() { grep -v -e '^#' -e '^\[' -e '^$' "$1"; }

[ -f "$unit" ] || fail "helper/seawall-firewall.service is missing"
[ -f "$early" ] || fail "helper/seawall-firewall-early.service is missing"
[ -f "$drop_in" ] || fail "helper/nftables-seawall.conf is missing"
grep -qF "$unit_path" "$unit" || fail "the unit's header does not name $unit_path"
grep -qF "$early_path" "$early" || fail "the early unit's header does not name $early_path"
grep -qF "$drop_in_path" "$drop_in" || fail "the drop-in's header does not name $drop_in_path"

# The directives that both units have.
shared="$(cat <<EOF
Documentation=https://github.com/seawallhq/seawall/blob/main/helper/install.md
DefaultDependencies=no
Conflicts=shutdown.target
Type=oneshot
RemainAfterExit=yes
UMask=0077
TimeoutStartSec=420
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=-/var/lib/seawall-target
ProtectHome=yes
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

# has_exactly <file> <name>: the unit has the shared directives, the ones on the standard input, and
# no other.
has_exactly() {
  local want got
  want="$({ echo "$shared"; cat; } | LC_ALL=C sort)"
  got="$(lines "$1" | LC_ALL=C sort)"
  [ "$got" = "$want" ] ||
    fail "the directives of the $2 differ: $(diff <(echo "$want") <(echo "$got"))"
}

# The boot unit waits for its mounts and for the other firewall services.
has_exactly "$unit" "boot unit" <<EOF
Description=Seawall firewall tables
RequiresMountsFor=/usr/local/sbin /etc/seawall-target /var/lib/seawall-target
After=systemd-remount-fs.service seawall-firewall-early.service nftables.service ufw.service firewalld.service
Before=shutdown.target
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
StartLimitIntervalSec=0
ExecStart=$loader
ExecReload=$loader
Also=seawall-firewall-early.service
EOF

# The early unit comes before the network services and waits for no mount. The leading - keeps it
# from failing when /var is not mounted yet.
has_exactly "$early" "early boot unit" <<EOF
Description=Seawall firewall tables before the network
After=systemd-remount-fs.service nftables.service
Before=systemd-networkd.service NetworkManager.service networking.service connman.service dhcpcd.service wicked.service shutdown.target
ExecStart=-$loader
EOF

# The drop-in runs the loader after each start and reload of nftables.service. The leading - keeps
# a failure of the helper away from that service.
want="$(printf '%s\n' TimeoutStartSec=420 "ExecStartPost=-$loader" "ExecReload=-$loader")"
got="$(lines "$drop_in")"
[ "$got" = "$want" ] ||
  fail "the directives of the drop-in differ: $(diff <(echo "$want") <(echo "$got"))"
[ "$(grep '^\[' "$drop_in")" = "[Service]" ] || fail "the drop-in has another section than [Service]"

# values <file> <directive ...>: the words of these directives, one on each line.
values() {
  local file="$1" name
  shift
  for name in "$@"; do
    sed -n "s/^[[:space:]]*${name}[[:space:]]*=//p" "$file" | tr -s '[:space:]' '\n' | sed '/^$/d'
  done
}

# bad_order <early|late|drop-in> <file>: prints the reason and succeeds when the file has an order
# that can make a cycle at boot. A mount can need the network. So what the network waits for must
# not wait for a mount, or for a unit that waits for one.
bad_order() {
  local kind="$1" file="$2" word
  case "$kind" in
    early)
      while read -r word; do
        case "$word" in
          *.mount | *.automount | /* | local-fs.target | remote-fs.target | \
            network-online.target | sysinit.target | basic.target | \
            systemd-tmpfiles-setup.service | ufw.service | firewalld.service)
            echo "the early unit waits for $word"
            return 0
            ;;
        esac
      done < <(values "$file" After Requires Requisite BindsTo Wants RequiresMountsFor \
        WantsMountsFor)
      while read -r word; do
        case "$word" in
          network-pre.target | network.target | network-online.target)
            echo "the early unit names $word"
            return 0
            ;;
        esac
      done < <(values "$file" Before Wants)
      if [ -n "$(values "$file" PrivateTmp StateDirectory)" ]; then
        echo "PrivateTmp= or StateDirectory= makes the early unit wait for a mount"
        return 0
      fi
      if [ "$(values "$file" DefaultDependencies)" != no ]; then
        echo "the early unit has the default dependencies"
        return 0
      fi
      ;;
    late)
      while read -r word; do
        if [ "$word" != shutdown.target ]; then
          echo "the boot unit waits for /var and comes before $word"
          return 0
        fi
      done < <(values "$file" Before)
      if grep -qx network-pre.target < <(values "$file" Wants); then
        echo "the boot unit wants network-pre.target"
        return 0
      fi
      ;;
    drop-in)
      if grep -q '^[[:space:]]*\[Unit\]' "$file"; then
        echo "the drop-in has a [Unit] section"
        return 0
      fi
      ;;
    *) fail "bad_order has no kind $kind" ;;
  esac
  return 1
}

why="$(bad_order early "$early")" && fail "$why"
why="$(bad_order late "$unit")" && fail "$why"
why="$(bad_order drop-in "$drop_in")" && fail "$why"

# Each altered copy can bring a cycle back, so bad_order must refuse it.
scratch="$(mktemp -d "${TMPDIR:-/tmp}/test_helper_units.XXXXXX")" || fail "no temporary folder"
trap 'rm -rf "$scratch"' EXIT

# refuse <early|late|drop-in> <name>: bad_order refuses the file on the standard input, which differs
# from the real one.
refuse() {
  local original="$unit"
  [ "$1" = early ] && original="$early"
  [ "$1" = drop-in ] && original="$drop_in"
  cat >"$scratch/unit"
  cmp -s "$original" "$scratch/unit" && fail "the copy of the $1 file with $2 is not altered"
  bad_order "$1" "$scratch/unit" >/dev/null || fail "bad_order takes the $1 file with $2"
}

# with_line <file> <section> <line>: the file with one more line in the section.
with_line() { awk -v section="[$2]" -v line="$3" '{ print } $0 == section { print line }' "$1"; }

for name in After Requires Requisite BindsTo Wants; do
  for word in var.mount var-lib.mount local-fs.target remote-fs.target network-online.target \
    sysinit.target basic.target systemd-tmpfiles-setup.service ufw.service firewalld.service; do
    refuse early "$name=$word" < <(with_line "$early" Unit "$name=$word")
  done
done
for line in RequiresMountsFor=/var/lib/seawall-target WantsMountsFor=/var \
  Before=network-pre.target Before=network.target Before=network-online.target \
  Wants=network-pre.target "After=nftables.service var.mount" "After = var.mount"; do
  refuse early "$line" < <(with_line "$early" Unit "$line")
done
for line in PrivateTmp=yes StateDirectory=seawall-target; do
  refuse early "$line" < <(with_line "$early" Service "$line")
done
refuse early "no DefaultDependencies=" < <(sed '/^DefaultDependencies=/d' "$early")
refuse early "default dependencies" < <(sed 's/^\(DefaultDependencies\)=no/\1=yes/' "$early")
for line in Before=network-pre.target Before=network.target Before=systemd-networkd.service \
  Before=ufw.service Wants=network-pre.target; do
  refuse late "$line" < <(with_line "$unit" Unit "$line")
done
refuse drop-in "After=local-fs.target" < <(printf '[Unit]\nAfter=local-fs.target\n'; cat "$drop_in")
refuse drop-in "After=var.mount" < <(cat "$drop_in"; printf '[Unit]\nAfter=var.mount\n')

# One unit for everything, after the mounts and before the network, is the cycle itself.
one_unit() {
  sed -e 's/^After=.*/After=local-fs.target nftables.service ufw.service firewalld.service/' \
    -e 's/^Before=.*/Before=network-pre.target shutdown.target/' \
    -e '/^Also=/d' "$unit"
}
refuse late "the order of one unit" < <(one_unit)
refuse early "the order of one unit" < <(one_unit)

# The start timeout of each covers the longest wait of the loader for the lock, and a minute more.
wait="$(sed -n 's/^pub const LOAD_LOCK_WAIT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' \
  "$root/crates/helper/src/write.rs")"
[ -n "$wait" ] || fail "the helper has no LOAD_LOCK_WAIT in seconds"
for f in "$unit" "$early" "$drop_in"; do
  timeout="$(sed -n 's/^TimeoutStartSec=//p' "$f")"
  [ "$timeout" -ge "$((wait + 60))" ] ||
    fail "TimeoutStartSec= of $f does not cover the lock wait of $wait seconds"
done

# The helper has the mode, and names the same unit and folder.
grep -qF '"load-tables"' "$root/crates/helper/src/lib.rs" || fail "the helper has no mode load-tables"
grep -qF "\"$(basename "$unit_path")\"" "$root/crates/helper/src/write.rs" ||
  fail "the helper does not name $(basename "$unit_path")"
grep -qF "\"$tables_dir\"" "$root/crates/helper/src/inspect/firewall.rs" ||
  fail "the helper does not name $tables_dir"

# The sudo rule does not name the mode.
if grep -qF load-tables "$root/helper/sudoers.d/seawall"; then
  fail "the permission rule names load-tables"
fi

# The test range and the install steps install and enable the same files.
for f in range/provision.sh helper/install.md; do
  for text in "$unit_path" "$early_path" "$drop_in_path" "systemctl daemon-reload" \
    "systemctl enable seawall-firewall.service"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
done

# The uninstall commands of the command line and of docs/install.md remove them.
for f in crates/cli/src/commands/uninstall.rs docs/install.md; do
  for text in "systemctl disable seawall-firewall.service" "$unit_path" "$early_path" "$drop_in_path" \
    "systemctl daemon-reload" "rm -rf $tables_dir"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
done

echo "test_helper_units: PASS"
