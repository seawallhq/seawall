#!/usr/bin/env bash
# Checks the units in helper/: the sockets of the way in with their services, the firewall boot unit
# and the two nftables.service drop-ins. No local run starts them with systemd, so this test holds the
# directives that the way in and the loader depend on. It runs the shell lines of both drop-ins with
# stubs in place of the helper, nft and systemctl. It refuses an order that can make a cycle at boot, in the
# files and in altered copies in a temporary folder. It also checks that the test range, the install
# steps and the uninstall commands name the same paths, and that the uninstall commands have the order
# that keeps the undo of a fix. crates/helper/tests/units.rs holds the limits of the firewall fix, of the
# SSH fix and of their undo services. It reads only repository files.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
unit="$root/helper/seawall-firewall.service"
drop_in="$root/helper/nftables-seawall.conf"
ruleset_drop_in="$root/helper/nftables-seawall-ruleset.conf"
unit_path=/etc/systemd/system/seawall-firewall.service
drop_in_path=/etc/systemd/system/nftables.service.d/seawall.conf
ruleset_drop_in_path=/etc/systemd/system/nftables.service.d/00-seawall.conf
path_drop_in=/etc/systemd/system/nftables.service.d/seawall-path.conf
tables_dir=/etc/seawall-target/nftables
tables_lock=/etc/seawall-target/.lock
loader="/usr/local/sbin/seawall-helper load-tables"

fail() { echo "test_helper_units: FAIL $*"; exit 1; }

# lines <file>: the directives of a unit file, without comments, sections and empty lines.
lines() { grep -v -e '^#' -e '^\[' -e '^$' "$1"; }

[ -f "$unit" ] || fail "helper/seawall-firewall.service is missing"
[ -f "$drop_in" ] || fail "helper/nftables-seawall.conf is missing"
[ -f "$ruleset_drop_in" ] || fail "helper/nftables-seawall-ruleset.conf is missing"
grep -qF "$unit_path" "$unit" || fail "the unit's header does not name $unit_path"
grep -qF "$drop_in_path" "$drop_in" || fail "the drop-in's header does not name $drop_in_path"
for path in "$ruleset_drop_in_path" "$path_drop_in"; do
  grep -qF "$path" "$ruleset_drop_in" || fail "the second drop-in's header does not name $path"
done

# The boot unit comes before the network services and waits for no mount. An ExecStart= with no
# leading - makes a table that does not load show as a failed unit.
want="$(LC_ALL=C sort <<EOF
Description=Seawall firewall tables
Documentation=https://github.com/seawallhq/seawall/blob/main/helper/install.md
DefaultDependencies=no
After=nftables.service
Before=systemd-networkd.service NetworkManager.service networking.service connman.service dhcpcd.service wicked.service shutdown.target
Conflicts=shutdown.target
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
ProtectHome=yes
DevicePolicy=closed
BindReadOnlyPaths=/dev
NoExecPaths=/dev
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
  fail "the directives of the boot unit differ: $(diff <(echo "$want") <(echo "$got"))"

# The drop-in runs the loader after each start, reload and stop of nftables.service. After a failure, it
# restarts the boot unit, which then shows it. The leading - keeps both away from that service.
# load_line <limit>: the shell line with this limit of the loader.
load_line() {
  printf '%s' "-/bin/sh -c '/usr/bin/timeout -k 5 $1 $loader || exec /usr/bin/timeout 20 /bin/systemctl" \
    " --no-block --job-mode=fail restart seawall-firewall.service'"
}
want="$(printf '%s\n' TimeoutStartSec=600 "ExecStartPost=$(load_line 330)" \
  "ExecReload=$(load_line 330)" "ExecStopPost=$(load_line 40)")"
got="$(lines "$drop_in")"
[ "$got" = "$want" ] ||
  fail "the directives of the drop-in differ: $(diff <(echo "$want") <(echo "$got"))"

# The second drop-in replaces the three stock commands. Each new command falls back to the stock one.
# shellcheck disable=SC2016 # systemd and the shell of the unit read the $ signs.
load='/bin/sh -c '\''f=$${SEAWALL_RULESET:-/etc/nftables.conf}; /usr/bin/timeout -k 5 120 /usr/local/sbin/seawall-helper load-ruleset "/$${f#/}" || exec /usr/sbin/nft -f "$$f"'\'
flush='/bin/sh -c '\''/usr/bin/timeout -k 5 30 /usr/local/sbin/seawall-helper load-ruleset none || exec /usr/sbin/nft flush ruleset'\'
want="$(printf '%s\n' ExecStart= "ExecStart=$load" ExecReload= "ExecReload=$load" \
  ExecStop= "ExecStop=$flush")"
got="$(lines "$ruleset_drop_in")"
[ "$got" = "$want" ] ||
  fail "the directives of the second drop-in differ: $(diff <(echo "$want") <(echo "$got"))"
for f in "$drop_in" "$ruleset_drop_in"; do
  [ "$(grep '^\[' "$f")" = "[Service]" ] || fail "$f has another section than [Service]"
done

# The drop-in replaces every command of the service with one file. So the header and the install steps
# name a service with more than one command, which must not get it.
for f in "$ruleset_drop_in" "$root/helper/install.md"; do
  grep -qF "more than one command" "$f" || fail "$f does not name a service with more than one command"
done

# systemd splits the value of Environment= at a space and expands %, so the operator's path never
# holds one. The helper takes no such character, and the header and the install steps name the case.
# The install steps list the characters that the helper takes.
grep -qF 'c.is_ascii_alphanumeric() || b"._/+@:-".contains(&c)' "$root/crates/helper/src/lib.rs" ||
  fail "the helper takes other characters in the path than the install steps list"
grep -qF 'A-Z a-z 0-9 . _ / + @ : -.' "$ruleset_drop_in" ||
  fail "the second drop-in's header does not list the characters of the path"
# shellcheck disable=SC2016 # The backticks of the page.
grep -qF 'digits and the characters `.`, `_`, `/`, `+`, `@`, `:` and `-`.' "$root/helper/install.md" ||
  fail "helper/install.md does not list the characters of the path"
for f in "$ruleset_drop_in" "$root/helper/install.md"; do
  grep -qE 'any other path, such as one with a space or a `?%' "$f" ||
    fail "$f does not name a path with a space or a %"
done

# nft on some releases looks for a relative include in the folder of the file that -f names. The
# helper gives nft the file in another way and refuses an include outside /etc, so the header and the
# install steps name the rule.
for f in "$ruleset_drop_in" "$root/helper/install.md"; do
  grep -qE 'not directly in .?/etc.*must have no .?include' "$f" ||
    fail "$f does not name an include in a file outside /etc"
done

# systemd reads one $ as a variable of its own, so each $ of a shell line is doubled.
if grep -qF '$' < <(lines "$ruleset_drop_in" | sed 's/\$\$//g'); then
  fail "the second drop-in has a \$ that is not doubled"
fi

# systemd applies drop-ins in the order of their names, so the operator's override.conf wins.
first="$(printf '%s\n' "$(basename "$ruleset_drop_in_path")" override.conf "$(basename "$drop_in_path")" |
  LC_ALL=C sort | head -n 1)"
[ "$first" = "$(basename "$ruleset_drop_in_path")" ] ||
  fail "$ruleset_drop_in_path does not come before a drop-in of the operator"

# values <file> <directive ...>: the words of these directives, one on each line.
values() {
  local file="$1" name
  shift
  for name in "$@"; do
    sed -n "s/^[[:space:]]*${name}[[:space:]]*=//p" "$file" | tr -s '[:space:]' '\n' | sed '/^$/d'
  done
}

# bad_order <unit|drop-in> <file>: prints the reason and succeeds when the file has an order that can
# make a cycle at boot. A mount can need the network. So what the network waits for must not wait for
# a mount, or for a unit that waits for one. It also refuses what keeps another unit or the boot unit
# itself from starting at boot.
bad_order() {
  local kind="$1" file="$2" name word
  case "$kind" in
    unit)
      while read -r word; do
        case "$word" in
          *.mount | *.automount | local-fs.target | local-fs-pre.target | remote-fs.target | \
            network-online.target | sysinit.target | basic.target | \
            systemd-tmpfiles-setup.service | ufw.service | firewalld.service)
            echo "the boot unit waits for $word"
            return 0
            ;;
        esac
      done < <(values "$file" After Requires Requisite BindsTo Wants)
      # firewalld.service can conflict with nftables.service. A dependency on that service then keeps
      # firewalld.service from starting.
      if grep -qxF nftables.service < <(values "$file" PartOf BindsTo Requires Requisite Wants \
        Upholds StopPropagatedFrom); then
        echo "the boot unit depends on the state of nftables.service"
        return 0
      fi
      while read -r word; do
        case "$word" in
          network-pre.target | network.target | network-online.target)
            echo "the boot unit names $word"
            return 0
            ;;
        esac
      done < <(values "$file" Before Wants)
      for name in RequiresMountsFor WantsMountsFor ReadWritePaths PrivateTmp StateDirectory; do
        if [ -n "$(values "$file" "$name")" ]; then
          echo "$name= can make the boot unit wait for a mount"
          return 0
        fi
      done
      while read -r word; do
        if [ "$word" != /dev ]; then
          echo "a bind mount of $word can make the boot unit wait for a mount"
          return 0
        fi
      done < <(values "$file" BindPaths BindReadOnlyPaths)
      # systemd can fail to make this /dev so early in the boot, and the unit then does not run.
      if grep -qxiE 'yes|true|on|1' < <(values "$file" PrivateDevices); then
        echo "PrivateDevices= can keep the boot unit from starting"
        return 0
      fi
      if grep -qE '/var(/|[[:space:]]|$)' < <(lines "$file"); then
        echo "the boot unit names a path in /var"
        return 0
      fi
      if [ "$(values "$file" DefaultDependencies)" != no ]; then
        echo "the boot unit has the default dependencies"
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

why="$(bad_order unit "$unit")" && fail "$why"
why="$(bad_order drop-in "$drop_in")" && fail "$why"
why="$(bad_order drop-in "$ruleset_drop_in")" && fail "$why"

# Each altered copy can bring a cycle back, so bad_order must refuse it.
scratch="$(mktemp -d "${TMPDIR:-/tmp}/test_helper_units.XXXXXX")" || fail "no temporary folder"
trap 'rm -rf "$scratch"' EXIT

# refuse <unit|drop-in> <name>: bad_order refuses the file on the standard input, which differs from
# the real one.
refuse() {
  local original="$unit"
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
    refuse unit "$name=$word" < <(with_line "$unit" Unit "$name=$word")
  done
done
for line in RequiresMountsFor=/var/lib/seawall-target RequiresMountsFor=/usr/local/sbin \
  WantsMountsFor=/var Before=network-pre.target Before=network.target Before=network-online.target \
  Wants=network-pre.target "After=nftables.service var.mount" "After = var.mount" \
  ConditionPathExists=/var/lib/seawall-target; do
  refuse unit "$line" < <(with_line "$unit" Unit "$line")
done
for name in PartOf BindsTo Requires Requisite Wants Upholds StopPropagatedFrom; do
  refuse unit "$name=nftables.service" < <(with_line "$unit" Unit "$name=nftables.service")
done
for line in PrivateTmp=yes PrivateDevices=yes BindReadOnlyPaths=/usr/local/sbin \
  BindPaths=/etc/seawall-target StateDirectory=seawall-target ReadWritePaths=-/var/lib/seawall-target \
  ReadWritePaths=/etc/seawall-target ReadOnlyPaths=/var; do
  refuse unit "$line" < <(with_line "$unit" Service "$line")
done
refuse unit "no DefaultDependencies=" < <(sed '/^DefaultDependencies=/d' "$unit")
refuse unit "default dependencies" < <(sed 's/^\(DefaultDependencies\)=no/\1=yes/' "$unit")
refuse drop-in "After=local-fs.target" < <(printf '[Unit]\nAfter=local-fs.target\n'; cat "$drop_in")
refuse drop-in "After=var.mount" < <(cat "$drop_in"; printf '[Unit]\nAfter=var.mount\n')

# After the mounts and before the network is the cycle itself.
refuse unit "the order after the mounts" < <(sed \
  -e 's/^After=.*/After=local-fs.target nftables.service ufw.service firewalld.service/' \
  -e 's/^Before=.*/Before=network-pre.target shutdown.target/' "$unit")

# The start timeout of each covers the longest wait of the loader for the lock, and a minute more.
wait="$(sed -n 's/^pub const LOAD_LOCK_WAIT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' \
  "$root/crates/helper/src/write.rs")"
[ -n "$wait" ] || fail "the helper has no LOAD_LOCK_WAIT in seconds"
for f in "$unit" "$drop_in"; do
  timeout="$(sed -n 's/^TimeoutStartSec=//p' "$f")"
  [ "$timeout" -ge "$((wait + 60))" ] ||
    fail "TimeoutStartSec= of $f does not cover the lock wait of $wait seconds"
done

# The start timeout is for each command. It also covers a helper of the second drop-in that hangs
# until timeout kills it, and then 7 minutes for the stock command.
timeout="$(sed -n 's/^TimeoutStartSec=//p' "$drop_in")"
[ "$timeout" -ge "$((125 + 420))" ] || fail "TimeoutStartSec= of the drop-in is too short"

# The loader's own limit in the drop-in covers its longest wait for the lock and half a minute for the
# load. With the call of systemctl after it, it ends before systemd fails nftables.service.
# limit_of <directive>: the seconds that the shell line gives the loader.
limit_of() { sed -n "s|^$1=-/bin/sh -c '/usr/bin/timeout -k 5 \([0-9]*\) .*|\1|p" "$drop_in"; }
for name in ExecStartPost ExecReload; do
  limit="$(limit_of "$name")"
  [ "$limit" -ge "$((wait + 30))" ] || fail "$name= ends the loader during its wait for the lock"
  [ "$((limit + 5 + 20))" -lt "$timeout" ] || fail "$name= can take longer than TimeoutStartSec="
done
[ "$(($(limit_of ExecStopPost) + 5 + 20))" -lt 90 ] ||
  fail "ExecStopPost= can take longer than the default stop timeout"

# case_of <file> <directive>: the shell line of a drop-in as systemd gives it to /bin/sh, with the
# stubs of the folder $scratch/stubs in place of the programs.
case_of() {
  local line
  line="$(sed -n "s|^$2=-\{0,1\}/bin/sh -c '\(.*\)'$|\1|p" "$1")"
  [ -n "$line" ] || fail "$1 has no shell line in $2="
  # shellcheck disable=SC2016 # The $$ of the file.
  printf '%s\n' "$line" | sed -e 's/\$\$/$/g' -e "s|/usr/bin/timeout|$stubs/timeout|g" \
    -e "s|/usr/local/sbin/seawall-helper|$stubs/helper|g" -e "s|/usr/sbin/nft|$stubs/nft|g" \
    -e "s|/bin/systemctl|$stubs/systemctl|g"
}

# stub <name> <body>: a program that notes its words in the log, then does the body.
stub() {
  printf '#!/bin/sh\necho "%s $*" >>"%s"\n%s\n' "$1" "$stubs/log" "$2" >"$stubs/$1"
  chmod +x "$stubs/$1"
}

stubs="$scratch/stubs"
mkdir "$stubs" || fail "no folder for the stubs"
# timeout [-k 5] <limit> <program> <words>: runs the program, and gives 127 for a missing one.
# shellcheck disable=SC2016 # The stub reads the $ signs.
stub timeout 'case "$1 $2" in
  "-k 5") shift 3 ;;
  "20 "*/systemctl) shift ;;
  *) exit 99 ;;
esac
"$@"
exit $?'

# run <directive> <helper words> <stock words> <variable or empty>: runs the shell line with each end
# of the helper and of the stock command.
run() {
  local line helper nft end want got code path="$4"
  line="$(case_of "$ruleset_drop_in" "$1")"
  for helper in "exit 0" "exit 1" "exit 64" missing "kill -9 \$\$"; do
    if [ "$helper" = missing ]; then rm -f "$stubs/helper"; else stub helper "$helper"; fi
    for nft in 0 1; do
      stub nft "exit $nft"
      : >"$stubs/log"
      (
        unset SEAWALL_RULESET
        [ "$path" = unset ] || export SEAWALL_RULESET="$path"
        exec /bin/sh -c "$line"
      ) >/dev/null 2>&1
      code=$?
      got="$(grep -v '^timeout ' "$stubs/log")"
      want=""
      [ "$helper" = missing ] || want="helper $2"
      end=0
      if [ "$helper" != "exit 0" ]; then
        # The stock command runs once, and its exit code is the result.
        want="${want:+$want
}nft $3"
        end=$nft
      fi
      [ "$got" = "$want" ] || fail "$1 with the helper '$helper' and the path '$path' ran: $got"
      [ "$code" = "$end" ] || fail "$1 with the helper '$helper' and nft $nft exited $code"
    done
  done
}

for name in ExecStart ExecReload; do
  for path in unset ""; do
    run "$name" "load-ruleset /etc/nftables.conf" "-f /etc/nftables.conf" "$path"
  done
  run "$name" "load-ruleset /etc/mine.nft" "-f /etc/mine.nft" /etc/mine.nft
  # The word that flushes the operator's rules at a stop never comes from the variable.
  run "$name" "load-ruleset /none" "-f none" none
done
run ExecStop "load-ruleset none" "flush ruleset" unset

# The lines of the first drop-in: a load that worked asks systemd for nothing. Every other end of the
# helper restarts the boot unit once, without a wait and without a cancel of another job.
stub systemctl "exit 0"
for name in ExecStartPost ExecReload ExecStopPost; do
  line="$(case_of "$drop_in" "$name")"
  for helper in "exit 0" "exit 1" "exit 64" missing "kill -9 \$\$"; do
    if [ "$helper" = missing ]; then rm -f "$stubs/helper"; else stub helper "$helper"; fi
    : >"$stubs/log"
    /bin/sh -c "$line" >/dev/null 2>&1
    got="$(grep -v '^timeout ' "$stubs/log")"
    want=""
    [ "$helper" = missing ] || want="helper load-tables"
    [ "$helper" = "exit 0" ] || want="${want:+$want
}systemctl --no-block --job-mode=fail restart seawall-firewall.service"
    [ "$got" = "$want" ] || fail "$name with the helper '$helper' ran: $got"
  done
done

# The helper has the modes, and names the same unit and folder.
for mode in load-tables load-ruleset; do
  grep -qF "\"$mode\"" "$root/crates/helper/src/lib.rs" || fail "the helper has no mode $mode"
done
recipe="$root/crates/protocol/src/recipe.rs"
grep -qF "\"$(basename "$unit_path")\"" "$recipe" ||
  fail "the helper does not name $(basename "$unit_path")"
grep -qF "\"$tables_dir\"" "$recipe" ||
  fail "the helper does not name $tables_dir"

# The way in: the sockets, each with a service of its name for each connection.
way_in="$root/crates/helper/src/way_in.rs"
names="fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall"
# The sockets of the guards are not in "names", because the uninstall closes them later than the others.
# Every socket but the one of the firewall reader, which a target can lack.
sockets="seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket"

# The limits that the check service and its three readers all have. The file reader hides /home instead.
shared_limits=(NoNewPrivileges=yes ProtectSystem=strict MountFlags=private "ReadOnlyPaths=-/dev/shm -/dev/mqueue"
  "ReadOnlyPaths=/proc/sys /sys")
home_limits=("${shared_limits[@]}" ReadOnlyPaths=-/home)
late_limits=(RestrictNamespaces=yes RestrictRealtime=yes LockPersonality=yes
  MemoryDenyWriteExecute=yes ProtectClock=yes ProtectHostname=yes SystemCallArchitectures=native)
refused_groups="@mount @debug @module @reboot @swap @raw-io @clock @cpu-emulation @obsolete"
refused_calls="SystemCallFilter=~open_by_handle_at name_to_handle_at $refused_groups"

# bad_way_in <socket|service> <name> <file>: prints the difference and succeeds when the directives,
# with their sections, are not the ones of this unit. A lost group or mode opens the socket to
# another account. A lost TriggerLimitIntervalSec= lets 200 calls close it for good. A lost
# StandardOutput= or StandardError= puts stray text on the connection. A lost limit of the check
# service or of a reader gives a flaw there more rights than docs/threat-model.md says.
# name_to_handle_at in the filter of the check service hides the unit of each port.
bad_way_in() {
  local kind="$1" name="$2" file="$3" user=root group=seawall-write most=8 mode=0660 longest=300 limits=() about want got line
  case "$name" in
    check)
      group=seawall-read most=16 longest=440 about="the reads of seawall-read"
      limits=(User=seawall-check Group=seawall-check CapabilityBoundingSet= AmbientCapabilities=
        "${home_limits[@]}" DevicePolicy=closed "${late_limits[@]}"
        "SystemCallFilter=~open_by_handle_at $refused_groups syslog"
        SystemCallErrorNumber=EPERM UMask=0077)
      ;;
    files)
      group=seawall-check most=64 about="the closed files for the check service"
      limits=(User=seawall-files Group=seawall-files CapabilityBoundingSet=CAP_DAC_READ_SEARCH
        AmbientCapabilities=CAP_DAC_READ_SEARCH "${shared_limits[@]}" TemporaryFileSystem=/run:ro
        "InaccessiblePaths=-/root/.ssh -/home -/etc/ssh -/etc/security/opasswd -/etc/gshadow -/var/lib/seawall-target"
        PrivateTmp=yes PrivateDevices=yes PrivateNetwork=yes RestrictAddressFamilies=AF_UNIX
        ProtectKernelModules=yes ProtectKernelLogs=yes "${late_limits[@]}" "$refused_calls"
        SystemCallErrorNumber=EPERM UMask=0077)
      ;;
    check-root)
      group=seawall-check most=64 about="the reads that need root for the check service"
      ;;
    read-ssh)
      group=seawall-check most=64 about="the SSH configuration for the check service"
      limits=(User=seawall-read-ssh Group=seawall-read-ssh CapabilityBoundingSet=CAP_DAC_READ_SEARCH
        AmbientCapabilities=CAP_DAC_READ_SEARCH "${home_limits[@]}"
        "InaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow- -/var/backups/shadow.bak -/var/backups/gshadow.bak"
        "InaccessiblePaths=-/etc/security/opasswd -/etc/sudoers -/etc/sudoers.d -/etc/ssl/private -/root/.ssh -/boot -/var/lib/seawall-target"
        "InaccessiblePaths=-/etc/pki/tls/private"
        DevicePolicy=closed "${late_limits[@]}" "$refused_calls syslog"
        SystemCallErrorNumber=EPERM UMask=0077)
      ;;
    read-firewall)
      group=seawall-check most=64 about="the firewall rules for the check service"
      limits=(User=seawall-read-firewall Group=seawall-read-firewall
        CapabilityBoundingSet=CAP_NET_ADMIN AmbientCapabilities=CAP_NET_ADMIN "${home_limits[@]}"
        TemporaryFileSystem=/run:ro PrivateTmp=yes PrivateDevices=yes
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK" ProtectKernelModules=yes ProtectKernelLogs=yes
        "${late_limits[@]}" "$refused_calls" SystemCallErrorNumber=EPERM UMask=0077)
      ;;
    fix-ssh)
      about="the fixes of the SSH server for seawall-write"
      # As for fix-firewall below. The service has no User=, because it runs as root.
      while read -r line; do limits+=("$line"); done \
        < <(sed -n '/^CapabilityBoundingSet=/,$p' "$root/helper/seawall-undo-ssh@.service")
      ;;
    fix-account) about="the fixes of the local accounts for seawall-write" ;;
    fix-firewall)
      about="the fixes of the firewall for seawall-write"
      # units.rs compares both files with the recipe, so this holds only that no line is lost.
      while read -r line; do limits+=("$line"); done \
        < <(sed -n '/^User=/,$p' "$root/helper/seawall-undo-firewall@.service")
      ;;
    guard-ssh)
      group=root most=64 mode=0600 longest=25 about="the undo timers of the SSH fixes"
      ;;
    guard-firewall)
      user=seawall-fix-firewall group=root most=64 mode=0600 longest=25 about="the undo timers of the firewall fixes"
      ;;
    *) fail "bad_way_in has no name $name" ;;
  esac
  if [ "$kind" = socket ]; then
    want="$(printf '%s\n' '[Unit]' "Description=Seawall: the way in for $about" '[Socket]' \
      "ListenStream=/run/seawall-target/$name.sock" "SocketUser=$user" "SocketGroup=$group" \
      "SocketMode=$mode" DirectoryMode=0755 Accept=yes "MaxConnections=$most" \
      TriggerLimitIntervalSec=0 '[Install]' WantedBy=sockets.target)"
  else
    want="$(printf '%s\n' '[Unit]' "Description=Seawall: $about" CollectMode=inactive-or-failed \
      '[Service]' "ExecStart=/usr/local/sbin/seawall-helper serve $name" StandardInput=socket \
      StandardOutput=journal StandardError=journal "RuntimeMaxSec=$longest" ${limits[@]+"${limits[@]}"})"
  fi
  got="$(grep -v -e '^#' -e '^$' "$file")"
  [ "$got" != "$want" ] || return 1
  diff <(echo "$want") <(echo "$got")
  return 0
}

for name in $names guard-ssh guard-firewall; do
  for kind in socket service; do
    file="$root/helper/seawall-$name.socket"
    [ "$kind" = socket ] || file="$root/helper/seawall-$name@.service"
    [ -f "$file" ] || fail "$file is missing"
    grep -qF "/etc/systemd/system/$(basename "$file")" "$file" || fail "the header of $file lacks its path"
    why="$(bad_way_in "$kind" "$name" "$file")" && fail "the directives of $file differ: $why"
    # A copy without one of its lines must not pass.
    while read -r line; do
      grep -vxF -- "$line" "$file" >"$scratch/unit"
      bad_way_in "$kind" "$name" "$scratch/unit" >/dev/null || fail "bad_way_in takes $file without $line"
    done < <(lines "$file")
  done
  # The front connects to this socket, and the service has this name.
  grep -qF "\"$name\"" "$way_in" || fail "the helper has no service $name"
done
for change in fix-ssh:SocketGroup=seawall-write:SocketGroup=seawall-read \
  guard-ssh:SocketMode=0600:SocketMode=0660 guard-ssh:SocketGroup=root:SocketGroup=seawall-write \
  guard-ssh:SocketUser=root:SocketUser=seawall-fix-firewall \
  guard-firewall:SocketMode=0600:SocketMode=0660 guard-firewall:SocketGroup=root:SocketGroup=seawall-write \
  guard-firewall:SocketUser=seawall-fix-firewall:SocketUser=seawall-write \
  check:SocketMode=0660:SocketMode=0666 check:SocketUser=root:SocketUser=seawall-read \
  check:DirectoryMode=0755:DirectoryMode=0777; do
  name="${change%%:*}"
  change="${change#*:}"
  sed "s/^${change%%:*}\$/${change#*:}/" "$root/helper/seawall-$name.socket" >"$scratch/unit"
  bad_way_in socket "$name" "$scratch/unit" >/dev/null || fail "bad_way_in takes $name with ${change#*:}"
done
for change in StandardOutput=journal:StandardOutput=socket StandardError=journal:StandardError=inherit \
  RuntimeMaxSec=440:RuntimeMaxSec=infinity; do
  sed "s/^${change%%:*}\$/${change#*:}/" "$root/helper/seawall-check@.service" >"$scratch/unit"
  bad_way_in service check "$scratch/unit" >/dev/null || fail "bad_way_in takes a service with ${change#*:}"
done
grep -qxF 'pub const SOCKET_DIR: &str = "/run/seawall-target";' "$way_in" ||
  fail "the helper looks for the sockets in another folder"

# A folder that the unit replaces looks empty to the check service or to sshd, and a fact is then wrong.
if grep -E '^(PrivateTmp|PrivateDevices|ProtectKernelModules|ProtectKernelLogs)=' \
  "$root/helper/seawall-check@.service" "$root/helper/seawall-read-ssh@.service"; then
  fail "a service has a directive that changes what it sees"
fi
# Another process with the account of a reader can open what that reader's unit hides.
for name in files read-ssh read-firewall; do
  got="$(grep -l "^User=seawall-$name\$" "$root"/helper/*.service "$root"/packaging/*.service)"
  [ "$got" = "$root/helper/seawall-$name@.service" ] || fail "seawall-$name is the account of: $got"
done
got="$(cd "$root" && grep -l "^User=seawall-fix-firewall\$" helper/*.service packaging/*.service | tr '\n' ' ')"
[ "$got" = "helper/seawall-fix-firewall@.service helper/seawall-undo-firewall@.service " ] ||
  fail "seawall-fix-firewall is the account of: $got"

# The front waits longer than systemd lets a service run, so an answer is never given up too early.
wait="$(sed -n 's/^.*const ANSWER_WAIT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' "$way_in")"
[ -n "$wait" ] || fail "the helper has no ANSWER_WAIT in seconds"
longest="$(sed -n 's/^RuntimeMaxSec=//p' "$root/helper/seawall-check@.service")"
[ "$wait" -gt "$longest" ] || fail "ANSWER_WAIT of $wait seconds is not above RuntimeMaxSec=$longest"
# The gateway gives up first, so it keeps the entries that arrived and gets no end without a last frame.
batch="$(sed -n 's/^.*const SCAN_BATCH_TIMEOUT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' "$root/crates/gateway/src/read.rs")"
[ "$longest" -gt "${batch:-$longest}" ] ||
  fail "RuntimeMaxSec=$longest is not above the $batch seconds of a batch with a scan"
# Else a guard can start a timer for a plan that the fix gave up.
wait="$(sed -n 's/^.*const GUARD_WAIT: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' "$way_in")"
for name in guard-ssh guard-firewall; do
  longest="$(sed -n 's/^RuntimeMaxSec=//p' "$root/helper/seawall-$name@.service")"
  [ "${wait:-0}" -gt "${longest:-0}" ] ||
    fail "GUARD_WAIT of $wait seconds is not above RuntimeMaxSec=$longest of $name"
done

# The range and the install steps make the accounts of the services, install the units of the way in,
# enable the sockets and give root the login folders. The key line starts the front and not sudo.
for f in range/provision.sh helper/install.md; do
  # shellcheck disable=SC2016 # The text of the files.
  for text in "for unit in seawall-check seawall-files seawall-check-root seawall-read-ssh seawall-fix-ssh seawall-fix-account seawall-fix-firewall seawall-guard-ssh seawall-guard-firewall; do" \
    "for account in seawall-check seawall-files seawall-read-ssh seawall-fix-firewall; do" \
    'useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"' \
    "systemctl enable --now $sockets" /etc/seawall-target/login \
    "useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin seawall-read-firewall" \
    "systemctl enable --now seawall-read-firewall.socket" \
    'command=\"set -f; exec /usr/local/sbin/seawall-helper ask \$SSH_ORIGINAL_COMMAND\"'; do
    grep -qF -- "$text" "$root/$f" || fail "$f lacks '$text'"
  done
  for name in undo-ssh undo-firewall; do
    grep -qE "^install .*seawall-$name@\.service\"? .*/etc/systemd/system/\$" "$root/$f" ||
      fail "$f does not install seawall-$name@.service"
  done
  if grep -qF 'exec sudo' "$root/$f"; then fail "$f has a key line with sudo"; fi
done
# folders_of <file>: the lines that make the folders and the lock files of the firewall fix and of the
# SSH fix.
folders_of() {
  sed -n '/^# The folders and lock files of the firewall fix/,/^install .*seawall-target\/ssh$/p' "$1"
}
[ "$(folders_of "$root/helper/install.md" | wc -l)" -eq 24 ] ||
  fail "helper/install.md does not make the folders of the two fixes"
diff <(folders_of "$root/helper/install.md") <(folders_of "$root/range/provision.sh") ||
  fail "helper/install.md and range/provision.sh make different folders for the two fixes"
for name in $names guard-ssh undo-ssh guard-firewall undo-firewall; do
  for file in "seawall-$name.socket" "seawall-$name@.service"; do
    case "$file" in seawall-undo-*.socket) continue ;; esac
    grep -qF "$file" "$root/range/up.sh" || fail "range/up.sh does not give the machine $file"
  done
done

# The test range and the install steps install and enable the same files.
for f in range/provision.sh helper/install.md; do
  for text in "$unit_path" "$drop_in_path" "$ruleset_drop_in_path" "systemctl daemon-reload" \
    "systemctl enable seawall-firewall.service"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
  # The operator writes the file with the path, so no upgrade replaces it.
  if grep -qF seawall-path.conf < <(grep -A 1 -E '^[[:space:]]*install ' "$root/$f"); then
    fail "$f installs $path_drop_in"
  fi
done

# The uninstall commands of the command line and of docs/install.md are the same.
sed -n '/^pub(crate) const TARGET_COMMANDS/,/^];/p' "$root/crates/cli/src/commands/uninstall.rs" |
  sed -n 's/^    "\(.*\)",$/\1/p' >"$scratch/commands"
[ -s "$scratch/commands" ] || fail "uninstall.rs has no TARGET_COMMANDS"
awk '/^for name in .* systemctl disable --now/ { on = 1 } /^```/ { on = 0 } on' \
  "$root/docs/install.md" >"$scratch/page"
diff "$scratch/commands" "$scratch/page" ||
  fail "docs/install.md and uninstall.rs have different commands for a target"

# bad_uninstall <file>: prints the reason and succeeds when the commands do not come in the order that
# keeps the undo of a fix that runs when they start.
bad_uninstall() {
  local file="$1" last=0 at text
  while IFS= read -r text; do
    at="$(grep -nF -- "$text" "$file" | head -n 1 | cut -d: -f1)"
    if [ -z "$at" ]; then
      echo "no command has '$text'"
      return 0
    fi
    if [ "$at" -le "$last" ]; then
      echo "'$text' comes too early"
      return 0
    fi
    last="$at"
  done <<EOF
for name in $names; do systemctl disable --now seawall-\$name.socket; done
while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-fix-*@*.service' | grep -q .; do sleep 1; done
/usr/local/sbin/seawall-helper inspect pending
# Undo each listed plan that must not stay: /usr/local/sbin/seawall-helper reverse <plan id>
systemctl stop 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'
while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-reverse-*.service' 'seawall-undo-ssh@*.service' 'seawall-undo-firewall@*.service' | grep -q .; do sleep 1; done
for name in guard-ssh guard-firewall; do systemctl disable --now seawall-\$name.socket; done
systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service' 'seawall-guard-ssh@*.service' 'seawall-guard-firewall@*.service'
userdel seawall-read
userdel seawall-write
userdel seawall-check
userdel seawall-files
userdel seawall-read-ssh
userdel seawall-read-firewall
userdel seawall-fix-firewall
rm -f /usr/local/sbin/seawall-helper
systemctl daemon-reload
rm -rf /var/lib/seawall-target
rm -rf /var/lib/seawall-pending
EOF
  if [ "$last" != "$(wc -l <"$file" | tr -d ' ')" ]; then
    echo "a command comes after the state folders"
    return 0
  fi
  return 1
}

why="$(bad_uninstall "$scratch/commands")" && fail "the commands for a target: $why"
# With the timers first, a fix that runs loses its undo.
{ grep -F "systemctl stop 'seawall-reverse-*.timer'" "$scratch/commands"
  grep -vF "systemctl stop 'seawall-reverse-*.timer'" "$scratch/commands"; } >"$scratch/altered"
bad_uninstall "$scratch/altered" >/dev/null || fail "bad_uninstall takes the timers first"
# With the guards first, an undo that runs cannot stop its timer.
guard="for name in guard-ssh guard-firewall; do systemctl disable --now seawall-\$name.socket; done"
{ echo "$guard"; grep -vxF "$guard" "$scratch/commands"; } >"$scratch/altered"
bad_uninstall "$scratch/altered" >/dev/null || fail "bad_uninstall takes the sockets of the guards first"
# Without the wait, the state of a fix that runs goes away under it.
grep -v 'seawall-fix-\*@\*.service' "$scratch/commands" >"$scratch/altered"
bad_uninstall "$scratch/altered" >/dev/null || fail "bad_uninstall takes no wait for the fixes"
{ grep -F "rm -rf /var/lib/seawall-target" "$scratch/commands"
  grep -vF "rm -rf /var/lib/seawall-target" "$scratch/commands"; } >"$scratch/altered"
bad_uninstall "$scratch/altered" >/dev/null || fail "bad_uninstall takes the state folders first"

# They remove every file that the install steps put on the target.
for name in $names guard-ssh undo-ssh guard-firewall undo-firewall; do
  for text in "/etc/systemd/system/seawall-$name.socket" "/etc/systemd/system/seawall-$name@.service"; do
    case "$text" in */seawall-undo-*.socket) continue ;; esac
    grep -qF "$text" < <(grep -F "rm -f " "$scratch/commands") || fail "the uninstall commands leave $text"
  done
done
for text in "systemctl disable seawall-firewall.service" "$unit_path" "$drop_in_path" \
  "$ruleset_drop_in_path" "$path_drop_in" "rm -rf $tables_dir /etc/seawall-target/root" "$tables_lock" \
  /etc/seawall-target/login /etc/sudoers.d/seawall /var/lib/seawall-read /var/lib/seawall-write; do
  grep -qF "$text" "$scratch/commands" || fail "the uninstall commands lack '$text'"
done

echo "test_helper_units: PASS"
