#!/usr/bin/env bash
# Checks the firewall boot unit and the two nftables.service drop-ins in helper/. They start around
# the network and the mounts, and no local run starts them with systemd, so this test holds the
# directives that the loader depends on. It runs the shell lines of both drop-ins with stubs in place
# of the helper, nft and systemctl. It refuses an order that can make a cycle at boot, in the
# files and in altered copies in a temporary folder. It also checks that the test range, the install
# steps and the uninstall commands name the same paths. It reads only repository files.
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
grep -qF "\"$(basename "$unit_path")\"" "$root/crates/helper/src/write.rs" ||
  fail "the helper does not name $(basename "$unit_path")"
grep -qF "\"$tables_dir\"" "$root/crates/helper/src/inspect/firewall.rs" ||
  fail "the helper does not name $tables_dir"

# The sudo rule does not name the modes.
if grep -qE 'load-(tables|ruleset)' "$root/helper/sudoers.d/seawall"; then
  fail "the permission rule names a load mode"
fi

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

# The uninstall commands of the command line and of docs/install.md remove them.
for f in crates/cli/src/commands/uninstall.rs docs/install.md; do
  for text in "systemctl disable seawall-firewall.service" "$unit_path" "$drop_in_path" \
    "$ruleset_drop_in_path" "$path_drop_in" "systemctl daemon-reload" "rm -rf $tables_dir" "$tables_lock"; do
    grep -qF "$text" "$root/$f" || fail "$f lacks '$text'"
  done
done

echo "test_helper_units: PASS"
