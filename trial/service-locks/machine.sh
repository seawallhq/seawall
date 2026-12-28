#!/bin/bash
# One step of the trial of the service locks, on a machine of the range. run.py starts it as root:
#   machine.sh run <step> [<argument>...]
# The step writes its answer to the file out, everything else to the file log, and its exit code to the file code. The
# answer has fixed words, counts, seconds, package versions, lines of the journal that name a problem of a service, and
# the entries of the inventory. The log stays on the machine. When a step fails, run.py also prints its last errors.
#
# The probes are ordinary requests to the machine itself. The inventory asks for states only. The file that the step
# inventory_after adds is an empty pipe that nothing uses. The step terminal opens /dev/ptmx once for each kind of process
# of a locked service and closes it at once.
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
here=/root/seawall-trial
web=/var/www/html
trial=zz-seawall-trial.conf
# shellcheck source=/dev/null
. /etc/os-release
case "$ID$VERSION_ID" in
  debian13) php=8.4 modules=20240924 pg=17 ;;
  debian12) php=8.2 modules=20220829 pg=15 ;;
  ubuntu24.04) php=8.3 modules=20230831 pg=16 ;;
  ubuntu22.04) php=8.1 modules=20210902 pg=14 ;;
  *) echo "unknown release"; exit 1 ;;
esac
release=$ID$VERSION_ID
type=$(uname -m)-linux-gnu
units="nginx haproxy php$php-fpm postgresql@$pg-main"
# On Ubuntu, MariaDB does not start with its lock. The first run showed that on real machines too.
[ "$ID" != debian ] || units="$units mariadb"

show() { systemctl show -p "$2" --value "$1"; }
yes_no() { if "$@"; then echo yes; else echo no; fi; }
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
# The file of a unit in locks/, and the package that owns its program.
kind() { case "$1" in php*) echo php-fpm ;; postgresql*) echo postgresql ;; *) echo "$1" ;; esac; }
package() {
  case "$1" in
    php*) echo "$1" ;;
    postgresql*) echo "postgresql-$pg" ;;
    mariadb) echo mariadb-server ;;
    nginx) dpkg-query -S /usr/sbin/nginx | sed 's/:.*//' ;;
    *) echo "$1" ;;
  esac
}

# get <URL path> [<port>] [<curl argument>...]
get() {
  local path=$1 port=${2:-80}
  shift
  [ "$#" -eq 0 ] || shift
  curl -s --max-time 20 "$@" "http://127.0.0.1:$port$path"
}

# work <unit>: "right" when the service does its ordinary work, or else "WRONG".
work() {
  local right=no sql
  case "$1" in
    nginx) get /page.txt | cmp -s - $web/page.txt && get /large.bin | cmp -s - $web/large.bin && right=yes ;;
    haproxy) get /page.txt 81 | cmp -s - $web/page.txt && right=yes ;;
    php*) [ "$(get /page.php)" = php-right ] && right=yes ;;
    mariadb)
      sql='create database if not exists trial; create or replace table trial.t (a int); insert into trial.t values (42);
        select a from trial.t where "aaab12c" regexp "^(a+)b[0-9]*c$"'
      [ "$(timeout 20 mariadb -N -e "$sql" 2>&1 | head -n 1)" = 42 ] && right=yes
      ;;
    postgresql*)
      [ "$(cd / && timeout 20 runuser -u postgres -- psql -At -c 'set jit_above_cost = 0' \
        -c 'create table if not exists t (a int)' -c 'insert into t values (42)' \
        -c 'select max(a) from t' 2>&1 | tail -n 1)" = 42 ] && right=yes
      ;;
  esac
  if [ "$right" = yes ]; then echo right; else echo WRONG; fi
}

# in_force <unit>: whether the main process has the call filter and cannot gain rights, and the unit has the drop-in.
in_force() {
  local pid
  pid=$(show "$1" MainPID)
  [ "$pid" != 0 ] && show "$1" DropInPaths | grep -q zz-seawall &&
    grep -q '^Seccomp:[[:space:]]*2$' "/proc/$pid/status" && grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"
}

# complaints <unit> <epoch seconds>: the different lines of the unit's journal that name a problem, at most six.
complaints() {
  journalctl -q --sync
  journalctl -q -u "$1" --since "@$2" -o cat --no-pager |
    grep -iE 'denied|not permitted|read-only|emerg|failed|cannot|error|ignoring|not supported' |
    sed 's/[0-9]\{3,\}/N/g' | sort | uniq -c | sort -rn | head -n 6 | sed "s/^ */journal $1: times=/"
}

# settle <unit>: a service that says "started" can need a moment until it answers.
settle() {
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(work "$1")" = WRONG ] || return 0
    [ "$i" = 10 ] || sleep 0.5
  done
}

restart() {
  systemctl reset-failed "$1"
  timeout 120 systemctl restart "$1"
  local code=$?
  settle "$1"
  return $code
}

put_lock() { # <unit>
  mkdir -p "/run/systemd/system/$1.service.d"
  cp "$here/made/$1.conf" "/run/systemd/system/$1.service.d/$trial"
}
drop_lock() { # <unit>
  rm -f "/run/systemd/system/$1.service.d/$trial" "/etc/systemd/system/$1.service.d/zz-seawall-lock.conf"
}

# look <unit> <word>: the inventory. The word tells the lines of two looks apart.
look() {
  local begin code
  begin=$(now)
  python3 -I $here/inventory.py "$1" $here/allowed.json $here/calls.json "$release" >"$here/look-$1-$2.txt"
  code=$?
  case "$code" in
    0) code=clean ;;
    1) code=named ;;
    2) code=no-process ;;
    3) code=not-complete ;;
    *) code=broken ;;
  esac
  echo "inventory $1 $2: $code entries=$(grep -c '^  !' "$here/look-$1-$2.txt") seconds=$(since "$begin")"
  # Every entry, with its role. No limit of lines.
  grep '^  [!?]' "$here/look-$1-$2.txt" | sort | sed "s/^ */  $1 $2 /"
}

# Ten stops, each with a slow download open. The unit of nginx gives a stop 5 seconds twice, in its own setting and
# in its stop command, so the result can differ from one stop to the next.
slow_stops() { # <word>
  local n
  for n in 1 2 3 4 5 6 7 8 9 10; do slow_stop "$1-$n"; done
}
slow_stop() { # <word>
  local begin client code
  curl -s --limit-rate 2000 --max-time 120 -o /dev/null http://127.0.0.1/large.bin &
  client=$!
  sleep 2
  begin=$(now)
  timeout 120 systemctl stop nginx
  code=$?
  echo "nginx $1 stop-with-open-request: exit=$code result=$(show nginx Result) seconds=$(since "$begin")"
  kill "$client" 2>/dev/null
  wait "$client" 2>/dev/null
  timeout 120 systemctl start nginx
  code=$?
  settle nginx
  echo "nginx $1 start-again: exit=$code work=$(work nginx)"
}

step_facts() {
  local apparmor=no
  [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] && apparmor=yes
  echo "release=$release kernel=$(uname -r) type=$(uname -m) systemd=$(systemctl --version | awk 'NR == 1 { print $2 }')"
  echo "apparmor=$apparmor parser=$(yes_no test -x /usr/sbin/apparmor_parser) profiles=$(wc -l 2>/dev/null </sys/kernel/security/apparmor/profiles || echo 0)"
  echo "memory-mib=$(free -m | awk '/^Mem:/ { print $2 }') disk-free-mib=$(df -m --output=avail / | tail -n 1 | tr -d ' ') packages=$(dpkg-query -f '.\n' -W | wc -l)"
}

step_install() {
  local begin code list
  begin=$(now)
  # The range's own source list and settings: they give the package versions of its dated snapshot.
  if [ -r /var/lib/seawall-range/apt/apt.conf ]; then
    export APT_CONFIG=/var/lib/seawall-range/apt/apt.conf
  fi
  list="nginx haproxy php$php-fpm postgresql-$pg"
  [ "$ID" != debian ] || list="$list mariadb-server"
  list="$list logrotate curl"
  # shellcheck disable=SC2086
  apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install $list >&2
  code=$?
  echo "install: exit=$code seconds=$(since "$begin")"
  [ "$code" = 0 ] || return 1
  # shellcheck disable=SC2016,SC2086
  dpkg-query -W -f '${Package}=${Version}\n' ${list% logrotate curl} | sed 's/^/version /'

  mkdir -p $web
  head -c 300000 /dev/urandom | base64 >$web/page.txt
  head -c 64000000 /dev/urandom >$web/large.bin
  echo closed >$web/seawall-closed.txt
  cat >$web/page.php <<'EOF'
<?php echo preg_match("/^(a+)b[0-9]*c$/", "aaab12c") && !error_get_last() ? "php-right" : "php-warning";
EOF
  chmod 755 /var/www $web
  chmod 644 $web/page.txt $web/large.bin $web/seawall-closed.txt $web/page.php
  cat >/etc/nginx/sites-available/default <<EOF
server {
  listen 80 default_server;
  root $web;
  location ~ \.php\$ {
    include snippets/fastcgi-php.conf;
    fastcgi_pass unix:/run/php/php$php-fpm.sock;
  }
}
EOF
  cat >>/etc/haproxy/haproxy.cfg <<'EOF'

frontend trial
  bind 127.0.0.1:81
  acl text path_reg ^/page.*txt$
  http-request set-header X-Text 1 if text
  default_backend trial
backend trial
  server web 127.0.0.1:80
EOF
}

step_lock() {
  local u k
  mkdir -p $here/made
  for u in $units; do
    k=$(kind "$u")
    {
      cat $here/locks/common.conf
      case "$k" in nginx | mariadb) echo MemoryDenyWriteExecute=yes ;; esac
      cat "$here/locks/$k.conf"
    } | sed -e "s/@TYPE@/$type/g" -e "s/@PHP@/$php/g" -e "s/@MODULES@/$modules/g" -e "s/@NUMBER@/${php//./}/g" \
      >"$here/made/$u.conf"
    put_lock "$u"
  done
  rm -f $here/calls.json
  python3 -I $here/expand-calls.py "$release" $here/calls.json $here/made/*.conf || return 1
  python3 -I -c '
import json, sys
for name, calls in sorted(json.load(open(sys.argv[1]))[sys.argv[2]].items()):
    print("calls", name, len(calls))' $here/calls.json "$release"
  systemctl daemon-reload
}

# The life of one service, first without its lock (free) and later with it (locked), with the same steps in the same
# order. The last line has every result.
step_life() { # <unit> <free|locked>
  local u=$1 mode=$2 begin start work1 reload=none work2=none rotate=none work3=none reinstall work4 stop again pid
  begin=$(date +%s)
  restart "$u"
  start=$?
  work1=$(work "$u")
  pid=$(show "$u" MainPID)
  echo "$mode $u: start=$start work=$work1 in-force=$(yes_no in_force "$u") state=$(systemctl is-active "$u") profile=$(tr -d '\0' 2>/dev/null <"/proc/$pid/attr/current" || echo none)"
  if [ "$start" != 0 ]; then
    complaints "$u" "$begin"
    echo "life $u $mode: start=$start work=$work1 in-force=no"
    [ "$mode" = locked ] || return 0
    drop_lock "$u"
    systemctl daemon-reload
    restart "$u"
    echo "without the lock $u: start=$? work=$(work "$u")"
    # The commands of the unit, which say what a lock would need.
    systemctl cat "$u" | sed -e ':a' -e '/\\$/{N;s/\\\n *//;ba' -e '}' | grep -E '^Exec(StartPre|StartPost|Start|Reload|Stop)=' | sort | uniq -c | sed "s/^ */unit $u times=/"
    return 0
  fi
  if [ "$(show "$u" CanReload)" = yes ]; then
    timeout 60 systemctl reload "$u"
    reload=$?
    sleep 1
    work2=$(work "$u")
  fi
  local name
  name=$(kind "$u")
  case "$name" in php-fpm) name=$u ;; postgresql) name=postgresql-common ;; esac
  # mariadb-server and nginx name their file after the service.
  [ -r "/etc/logrotate.d/$name" ] || name=$(package "$u")
  if [ -r "/etc/logrotate.d/$name" ]; then
    { grep '^su ' /etc/logrotate.conf; echo "include /etc/logrotate.d/$name"; } >$here/logrotate.conf
    if [ "$u" = nginx ]; then
      rotate_nginx "$mode"
    fi
    rotate "$u" "$mode"
    rotate=$?
    sleep 1
    work3=$(work "$u")
  fi
  # shellcheck disable=SC2046
  APT_CONFIG=$(ls /var/lib/seawall-range/apt/apt.conf 2>/dev/null || echo /dev/null) timeout 400 apt-get -y -q \
    -o DPkg::Lock::Timeout=300 -o Acquire::Check-Valid-Until=false install --reinstall "$(package "$u")" >&2
  reinstall=$?
  settle "$u"
  work4=$(work "$u")
  echo "after the reinstall $u $mode: in-force=$(yes_no in_force "$u")"
  if [ "$u" = nginx ]; then
    timeout 60 systemctl reload nginx
    echo "nginx $mode reload-after-reinstall: exit=$? work=$(work nginx)"
    slow_stops "$mode"
  fi
  sleep 1
  timeout 120 systemctl stop "$u"
  stop=$(show "$u" Result)
  timeout 120 systemctl start "$u"
  again=$?
  settle "$u"
  complaints "$u" "$begin"
  echo "life $u $mode: start=$start work=$work1 reload=$reload,$work2 rotate=$rotate,$work3 reinstall=$reinstall,$work4 stop=$stop again=$again,$(work "$u") in-force=$(yes_no in_force "$u")"
}

# rotate <unit> <free|locked>: one rotation, its exit code, and its error lines when it has some.
rotate() {
  local code
  logrotate -f $here/logrotate.conf >&2 2>$here/rotate.txt
  code=$?
  cat $here/rotate.txt >&2
  grep '^error' $here/rotate.txt | sort | uniq -c | head -n 6 | sed "s/^ */rotation $1 $2: times=/"
  return $code
}

# Two rotations. After each, a request must reach the new log.
rotate_nginx() { # <free|locked>
  local n code
  for n in 1 2; do
    rotate nginx "$1"
    code=$?
    sleep 1
    get "/page.txt?turn-$1-$n" >/dev/null
    sleep 0.5
    echo "nginx $1 rotation-$n: exit=$code new-log-used=$(yes_no grep -q "turn-$1-$n" /var/log/nginx/access.log)"
  done
  echo "nginx $1 older-logs=$(find /var/log/nginx -name 'access.log.*' | wc -l)"
}

step_inventory() {
  local u
  for u in $units; do
    if in_force "$u"; then
      work "$u" >/dev/null
      look "$u" all
    else
      echo "inventory $u all: not taken, the service has no lock"
    fi
  done
}

# Whether a locked service can open the device /dev/ptmx.
step_terminal() {
  local u code=0
  for u in $units; do
    if in_force "$u"; then python3 -I $here/open-terminal.py "$u" || code=1; fi
  done
  return $code
}

# The same without the two products that no lock can hide in the containers, then a control: an empty pipe must be named.
step_inventory_after() {
  local u stopped=""
  for u in exim4.service iscsid.socket iscsid.service; do
    if systemctl is-active -q "$u"; then
      systemctl stop "$u" && stopped="$stopped $u"
    fi
  done
  echo "stopped:${stopped:- none}"
  if [ -n "$stopped" ]; then
    for u in $units; do
      if in_force "$u"; then look "$u" after-stop; fi
    done
  fi
  mkfifo -m 666 /run/seawall-trial-pipe
  look nginx control >/dev/null
  echo "control: pipe-named=$(yes_no grep -q 'pipe /run/seawall-trial-pipe' $here/look-nginx-control.txt)"
  rm -f /run/seawall-trial-pipe
}

# AppArmor: a small profile of the trial for nginx, which allows everything but one harmless page.
step_apparmor() {
  local word pid begin
  if ! command -v apparmor_parser >/dev/null || [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != Y ]; then
    echo "apparmor: not on this machine"
    return 0
  fi
  if grep -qE '^[^ ]*nginx[^ ]* ' /sys/kernel/security/apparmor/profiles; then
    echo "apparmor: nginx has a profile already, the trial adds none"
    return 0
  fi
  cat >$here/apparmor-nginx <<EOF
profile seawall-trial-nginx /usr/sbin/nginx {
  file,
  network,
  capability,
  signal,
  unix,
  deny $web/seawall-closed.txt r,
}
EOF
  apparmor_parser -r $here/apparmor-nginx >&2 || { echo "apparmor: the profile does not load"; return 1; }
  for word in profile-alone profile-and-lock; do
    if [ "$word" = profile-alone ]; then drop_lock nginx; else put_lock nginx; fi
    systemctl daemon-reload
    begin=$(date +%s)
    restart nginx
    echo "apparmor $word: start=$? work=$(work nginx) in-force=$(yes_no in_force nginx)"
    pid=$(show nginx MainPID)
    echo "apparmor $word: profile=$(tr -d '\0' 2>/dev/null <"/proc/$pid/attr/current" || echo none) closed-page=$(get /seawall-closed.txt 80 -o /dev/null -w '%{http_code}')"
    timeout 60 systemctl reload nginx
    echo "apparmor $word: reload=$? work=$(work nginx)"
    timeout 120 systemctl stop nginx
    echo "apparmor $word: stop=$(show nginx Result)"
    timeout 120 systemctl start nginx
    settle nginx
    # A denial of the closed page is quiet, because the rule says deny.
    journalctl -q --sync
    journalctl -q --since "@$begin" -o cat --no-pager | grep 'apparmor="DENIED"' | grep seawall-trial-nginx |
      grep -oE '(operation|info|name|requested_mask)="[^"]*"' | sort | uniq -c | head -n 12 |
      sed "s/^ */apparmor $word denied: times=/"
    complaints nginx "$begin"
  done
  apparmor_parser -R $here/apparmor-nginx >&2
  restart nginx
  echo "apparmor taken out: start=$? work=$(work nginx) in-force=$(yes_no in_force nginx)"
}

# writable_sys <name> <file with settings>: which mounts below /sys a small service with these settings can write to.
writable_sys() {
  local unit=/run/systemd/system/seawall-trial-sys.service pid
  { echo '[Service]'; echo Type=exec; echo 'ExecStart=/usr/bin/sleep 600'; grep -v '^\[Service\]' "$2"; } >$unit
  systemctl daemon-reload
  if systemctl start seawall-trial-sys; then
    pid=$(show seawall-trial-sys MainPID)
    awk -v n="$1" '
      $5 ~ "^/sys(/|$)" {
        split($6, own, ","); state = own[1]
        for (i = 7; i <= NF; i++) if ($i == "-") { split($(i + 3), all, ","); if (all[1] == "ro") state = "ro" }
        last[$5] = state
      }
      END {
        for (m in last) { mounts++; if (last[m] == "rw") list = list " " m }
        print "sys " n ": mounts=" mounts + 0 " writable=" (list == "" ? " none" : list)
      }' "/proc/$pid/mountinfo"
  else
    echo "sys $1: the service does not start"
  fi
  systemctl stop seawall-trial-sys
  systemctl reset-failed seawall-trial-sys
  rm -f $unit
}

# answer <name> <setting>...: whether a small service with these settings gets the page from the machine itself.
answer() {
  local name=$1 unit=/run/systemd/system/seawall-trial-net.service begin
  shift
  { echo '[Service]'; echo Type=oneshot; printf '%s\n' "$@"
    echo "ExecStart=/usr/bin/curl -s --max-time 5 -o /dev/null http://127.0.0.1/page.txt"; } >$unit
  systemctl daemon-reload
  begin=$(date +%s)
  if systemctl start seawall-trial-net; then echo "network $name: answer=yes"; else echo "network $name: answer=no"; fi
  complaints seawall-trial-net "$begin" | grep -iE 'support|ignor|bpf|firewall'
  systemctl reset-failed seawall-trial-net
  rm -f $unit
}

step_kernel() {
  local own
  echo ProtectKernelTunables=yes >$here/s1
  printf 'ProtectSystem=strict\nProtectKernelTunables=yes\n' >$here/s2
  grep -vx 'InaccessiblePaths=/sys' $here/locks/common.conf >$here/s3
  : >$here/s0
  writable_sys no-setting $here/s0
  writable_sys tunables $here/s1
  writable_sys strict-and-tunables $here/s2
  writable_sys common-lock-without-the-hiding-line $here/s3
  writable_sys common-lock $here/locks/common.conf

  answer no-setting
  answer deny-any IPAddressDeny=any
  answer deny-any-allow-localhost IPAddressDeny=any IPAddressAllow=localhost
  # The same filter on the locked nginx: the own network address of the machine is not localhost.
  own=$(ip -4 -o address show scope global | awk '{ sub("/.*", "", $4); print $4; exit }')
  [ -n "$own" ] || { echo "network nginx: the machine has no address"; return 0; }
  echo "network nginx-before: localhost=$(work nginx) own-address=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://$own/page.txt")"
  printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=localhost\n' >/run/systemd/system/nginx.service.d/zzz-seawall-network.conf
  systemctl daemon-reload
  restart nginx
  echo "network nginx-filtered: start=$? localhost=$(work nginx) own-address=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://$own/page.txt") (000 is no answer)"
  rm -f /run/systemd/system/nginx.service.d/zzz-seawall-network.conf
  systemctl daemon-reload
  restart nginx
}

# Puts the locks of these units in /etc, where they stay after a restart of the machine. Every other lock goes.
step_put_etc() { # <unit>...
  local u
  for u in $units; do drop_lock "$u"; done
  for u in "$@"; do
    mkdir -p "/etc/systemd/system/$u.service.d"
    cp "$here/made/$u.conf" "/etc/systemd/system/$u.service.d/zz-seawall-lock.conf"
  done
  sync
  systemctl daemon-reload
  for u in nginx haproxy; do
    restart "$u"
    echo "$u put-in-etc: start=$? work=$(work "$u") in-force=$(yes_no in_force "$u") after=$(show "$u" After | tr ' ' '\n' | grep -xE '(haproxy|dovecot|autofs)\.service' | sort | tr '\n' ',')"
  done
}

# After a boot: <name of the boot> <unit>..., the units whose lock must be in force. nginx is always one of them.
step_boot() {
  local name=$1 start pid u line where at late=0 total=0 there force good
  shift
  for u in nginx haproxy; do settle "$u"; done
  for u in "$@"; do
    there=gone good=no
    systemctl show "$u" -p DropInPaths --value | grep -q zz-seawall && there=present
    force=$(yes_no in_force "$u")
    if [ "$there" = present ] && [ "$force" = yes ]; then good=yes; fi
    echo "boot $name $u: file=$there in-force=$force as-expected=$good state=$(systemctl is-active "$u") restarts=$(show "$u" NRestarts) work=$(work "$u")"
    if [ "$force" = yes ]; then look "$u" "$name"; fi
  done
  echo "system $name: state=$(systemctl is-system-running) failed-units=$(systemctl list-units --failed --no-legend | wc -l) ordering-cycles=$(journalctl -q -b -o cat --no-pager | grep -ci 'ordering cycle')"
  systemctl list-units --failed --no-legend --plain | awk '{ print "failed unit " $1 }' | head -n 10
  # The order of start, in microseconds since the start of the kernel, and what haproxy has made in /run.
  echo "order $name: haproxy-start=$(show haproxy ExecMainStartTimestampMonotonic) haproxy-ready=$(show haproxy ActiveEnterTimestampMonotonic) haproxy-in-force=$(yes_no in_force haproxy) nginx-start=$(show nginx ExecMainStartTimestampMonotonic) socket=$(yes_no test -S /run/haproxy-master.sock) folder=$(yes_no test -d /run/haproxy)"

  # The mounts of systemd that became active after the main process of nginx started.
  start=$(show nginx ExecMainStartTimestampMonotonic)
  pid=$(show nginx MainPID)
  while read -r u _; do
    [ -n "$u" ] || continue
    total=$((total + 1))
    at=$(show "$u" ActiveEnterTimestampMonotonic)
    [ "${at:-0}" -gt "${start:-0}" ] || continue
    late=$((late + 1))
    where=$(show "$u" Where)
    line=no
    awk -v w="$where" '$5 == w { found = 1 } END { exit !found }' "/proc/$pid/mountinfo" && line=yes
    echo "mount $name: late=$u seconds-after-nginx=$(((at - start) / 1000000)) seen-by-nginx=$line"
  done < <(systemctl list-units --type=mount --state=mounted --no-legend --plain)
  echo "mounts $name: all=$total late=$late waiting-automounts=$(systemctl list-units --type=automount --state=waiting --no-legend | wc -l)"
}

step=$1
shift
case "$step" in
  run)
    cd $here || exit 1
    bash $here/machine.sh "$@" >out 2>log
    echo $? >code.new
    mv code.new code
    ;;
  facts | install | lock | life | inventory | terminal | inventory_after | apparmor | kernel | put_etc | boot) "step_$step" "$@" ;;
  *) echo "unknown step"; exit 1 ;;
esac
