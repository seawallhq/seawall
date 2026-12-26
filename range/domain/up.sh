#!/usr/bin/env bash
# range/domain/up.sh: starts the domain range, the containers of compose.yaml, and waits until each
# answers. README.md describes the range.
#
# Usage: up.sh <run folder> <stage>...
#
# The stages are lookup and discovery. discovery also starts the containers of lookup. The run folder is
# outside the repository. up.sh makes these in it:
#   run/    the keys, the certificates, the filled zones, the folder switch/ for the switch files of
#           stub-ct, the capture and compose.env, which holds what docker compose needs for this range:
#           the project, compose.yaml, the profiles, the pins, the run folder and the user. down.sh
#           removes run/. When run/ exists, another range can be live there, so up.sh stops and changes
#           nothing.
#   run.lock  the lock, an empty file next to run/, only while up.sh makes run/. When another start holds
#           it, up.sh stops and changes nothing. A start that gets KILL in that moment leaves it. Remove it
#           then, when no other start is running.
#   logs/   emptied here. down.sh writes one log for each container into it.
#
# SEAWALL_DOMAIN_OWNER, when it is set, goes into compose.env. scripts/check-integration.sh sets it, to
# know the range that it started from another one. It has 1 to 64 letters, digits and "-".
#
# up.sh waits at most 120 seconds until each container answers, also when a docker call hangs.
# SEAWALL_WAIT_LIMIT, in seconds, replaces the 120.
#
# Before it builds the images, up.sh runs cargo run --locked -p xtask -- helper-build in the repository, which
# writes helper/SHA256SUMS. The image builder compiles the gateway, and the gateway embeds that file.
#
# It needs cargo, docker with Compose v2, and openssl: OpenSSL 3 or later, or the LibreSSL of macOS.
#
# Exit 0 when the range is up. On any failure, and on HUP, INT or TERM, it runs down.sh when it made run/.
# The last line is then "up.sh: FAIL <step>", with exit 1. The steps are setup, keys, build, start, wait and
# interrupted.
#
# Bash, for the process groups of set -m: each docker call runs in a group of its own, so a signal ends it
# at once.
set -uo pipefail
caller_umask=$(umask)
umask 077
exec 3>&1 4>&2

here=$(cd "$(dirname "$0")" && pwd -P) || exit 1
wait_limit=${SEAWALL_WAIT_LIMIT:-120}

made=0
signalled=0
call=none
watcher=none
# The seconds that a call of run has. Empty is no limit.
limit=
# $! of the last background process. It is always set from here on.
: &
last=$!

# finish <step>: the end of each failure.
finish() {
  trap '' HUP INT TERM
  # A signal can come while the output of a call goes to a file.
  exec >&3 2>&4 3>&- 4>&-
  # A call can have started just before the signal, with its id not noted yet.
  [ "$call" = starting ] && [ "$!" != "$last" ] && call=$!
  case "$call" in
    none | starting) ;;
    *) kill -KILL -- "-$call" 2>/dev/null ;;
  esac
  # The same for its watcher, which starts after the call.
  [ "$watcher" = starting ] && [ "$!" != "$call" ] && watcher=$!
  case "$watcher" in
    none | starting) ;;
    *) kill -KILL -- "-$watcher" 2>/dev/null ;;
  esac
  if [ "$made" = 1 ]; then
    "$here/down.sh" "$dir" || echo "up.sh: down.sh failed, $dir/run stays: run $here/down.sh $dir" >&2
  fi
  echo "up.sh: FAIL $1"
  exit 1
}

# A reader that goes away, such as the pipe of a log, must not end the cleanup.
trap '' PIPE
trap 'finish interrupted' HUP INT TERM

# run <command>...: runs a command in a process group of its own and waits for it. With a limit, a watcher
# in another group sends KILL to the group of the command after that time. macOS has no timeout(1).
run() {
  local rc=0
  last=$!
  call=starting
  set -m
  "$@" </dev/null 3>&- 4>&- &
  call=$!
  if [ -n "$limit" ]; then
    watcher=starting
    (
      sleep "$limit"
      kill -KILL -- "-$call"
    ) </dev/null >/dev/null 2>&1 3>&- 4>&- &
    watcher=$!
  fi
  set +m
  wait "$call" 2>/dev/null || rc=$?
  call=none
  if [ "$watcher" != none ]; then
    # The watcher ends with the command, so no late KILL can reach another process.
    kill -KILL -- "-$watcher" 2>/dev/null
    wait "$watcher" 2>/dev/null
    watcher=none
  fi
  return "$rc"
}

setup_failed() {
  echo "up.sh: $*" >&2
  finish setup
}

[ "$#" -ge 2 ] || setup_failed "usage: up.sh <run folder> <stage>..."
dir=$1
shift
profiles=lookup
for stage in "$@"; do
  case "$stage" in
    lookup) ;;
    discovery) profiles=lookup,discovery ;;
    *) setup_failed "unknown stage: $stage" ;;
  esac
done
owner=${SEAWALL_DOMAIN_OWNER:-}
case "$owner" in
  *[!A-Za-z0-9-]*) setup_failed "SEAWALL_DOMAIN_OWNER holds another character than letters, digits and -" ;;
esac
[ "${#owner}" -le 64 ] || setup_failed "SEAWALL_DOMAIN_OWNER is longer than 64 characters"
case "$wait_limit" in
  0* | *[!0-9]*) setup_failed "SEAWALL_WAIT_LIMIT is not a number of seconds above 0: $wait_limit" ;;
esac
for tool in cargo docker openssl; do
  command -v "$tool" >/dev/null 2>&1 || setup_failed "$tool is not installed"
done
run docker compose version || setup_failed "docker compose does not work"

mkdir -p "$dir" || setup_failed "cannot make $dir"
dir=$(cd "$dir" && pwd -P) || setup_failed "cannot open the run folder"
# compose.env holds the paths between single quotes, one on each line.
case "$here$dir" in
  *"'"* | *$'\n'*) setup_failed "a path with a quote or a line feed does not fit in compose.env" ;;
esac
# Compose splits COMPOSE_FILE at a colon.
case "$here" in
  *:*) setup_failed "the path of the repository has a colon, which Compose cannot read: $here" ;;
esac
run=$dir/run
lock=$dir/run.lock

# The lock is a file that the shell makes itself: with noclobber, Bash opens it with O_EXCL, so only one of
# two starts gets it. The exit code of mkdir is no lock: the mkdir of uutils coreutils 0.10.0 can exit 0 in
# two calls at the same time. Only the holder of the lock looks at run/ and makes it, and removes the lock at
# once. From then on, run/ itself stops every other start.
# A signal between a step and its variable would leave run.lock or run/ behind, so it waits for a moment.
# mkdir ignores the signals, because a signal to the whole process group could end it after it made run/. A
# signal can end the first rm too, so the second one ignores them.
trap 'signalled=1' HUP INT TERM
locked=0
unlocked=0
set -C
if { true >"$lock"; }; then
  locked=1
fi
set +C
if [ "$locked" = 1 ]; then
  if [ ! -e "$run" ] && [ ! -L "$run" ] && (trap '' HUP INT TERM && exec mkdir "$run"); then
    made=1
  fi
  if rm -f "$lock" || { trap '' HUP INT TERM && rm -f "$lock"; }; then
    unlocked=1
  fi
fi
trap 'finish interrupted' HUP INT TERM
[ "$signalled" = 0 ] || finish interrupted
[ "$locked" = 1 ] || setup_failed "$lock exists or cannot be made: another start may hold it, remove it only when no other start is running"
[ "$unlocked" = 1 ] || setup_failed "$lock cannot be removed: remove it before the next start"
[ "$made" = 1 ] || setup_failed "$run exists or cannot be made: another range may run there, run $here/down.sh $dir first"

# Written before the first call that starts something, so down.sh can always read it.
project=seawall-domain-$(printf '%s' "$dir" | cksum | cut -d ' ' -f 1)
{
  grep -E '^[A-Z_]+=' "$here/pins.env" &&
    echo "COMPOSE_PROJECT_NAME=$project" &&
    echo "COMPOSE_FILE='$here/compose.yaml'" &&
    echo "COMPOSE_PROFILES=$profiles" &&
    echo "SEAWALL_DOMAIN_RUN='$run'" &&
    echo "SEAWALL_DOMAIN_UID=$(id -u)" &&
    echo "SEAWALL_DOMAIN_GID=$(id -g)" &&
    if [ -n "$owner" ]; then echo "SEAWALL_DOMAIN_OWNER=$owner"; fi
} >"$run/compose.env.new" || setup_failed "cannot write $run/compose.env.new"
mv "$run/compose.env.new" "$run/compose.env" || setup_failed "cannot write $run/compose.env"

# The environment wins over the file for docker compose, so no name of the file may be in it.
while IFS='=' read -r name _; do
  unset "$name"
done <"$run/compose.env"
unset COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR
compose() {
  run docker compose --env-file "$run/compose.env" "$@"
}

{ rm -rf "$dir/logs" && mkdir "$dir/logs"; } || setup_failed "cannot empty $dir/logs"

# ---------------------------------------------------------------------------------------
# The keys, and the files that the containers read. The umask keeps run/ and the keys for the caller. A
# folder that a container mounts gets 0755 and its files 0644, except a key.

work=$run/keys

# certificate <name> <common name> <extension lines>: the configuration file of one certificate.
certificate() {
  printf '[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=%s\n[v3]\n%s\n' "$2" "$3" >"$work/$1.cnf"
}

# dkim <name> <bits>: an RSA key, and its public half as quoted strings of a TXT record, each at most 255
# bytes long.
dkim() {
  openssl genrsa -out "$work/$1.key" "$2" 2>/dev/null &&
    openssl rsa -in "$work/$1.key" -pubout -outform DER -out "$work/$1.pub" 2>/dev/null &&
    openssl base64 -A -in "$work/$1.pub" | fold -w 200 | sed 's/.*/"&"/' | tr '\n' ' ' >"$work/$1.txt" &&
    [ -s "$work/$1.txt" ]
}

make_files() {
  local f name proof markers=()
  mkdir "$work" &&
    certificate ca "Seawall domain range CA" "basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash" &&
    certificate stub-ct stub-ct "basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
subjectAltName=DNS:stub-ct,DNS:stub-ct.range-infra,IP:10.89.0.5,IP:2001:db8:89::5" &&
    openssl ecparam -name prime256v1 -genkey -noout -out "$work/ca.key" &&
    openssl req -x509 -new -key "$work/ca.key" -sha256 -days 7 -config "$work/ca.cnf" -out "$work/ca.crt" &&
    openssl ecparam -name prime256v1 -genkey -noout -out "$work/stub-ct.key" &&
    openssl req -new -key "$work/stub-ct.key" -config "$work/stub-ct.cnf" -out "$work/stub-ct.csr" &&
    openssl x509 -req -in "$work/stub-ct.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -set_serial 2 \
      -sha256 -days 7 -extfile "$work/stub-ct.cnf" -extensions v3 -out "$work/stub-ct.crt" 2>/dev/null &&
    dkim dkim-range 1024 && dkim dkim-clean 2048 || return 1
  for name in RANGE CLEAN BARE MULTI LOOKUPS; do
    proof=$(openssl rand -hex 32) || return 1
    markers+=(-e "s|@PROOF_$name@|$proof|")
  done

  install -d -m 0755 "$run/capture" "$run/config" "$run/config/providers" "$run/fixtures" \
    "$run/fixtures/crtsh" "$run/fixtures/certspotter" "$run/fixtures/rdap" "$run/switch" \
    "$run/tls" "$run/zones" &&
    install -m 0644 "$here/config/scope.toml" "$here/config/root-hints.txt" "$work/ca.crt" "$run/config/" &&
    install -m 0644 "$here"/config/providers/*.txt "$run/config/providers/" &&
    install -m 0644 "$here"/fixtures/crtsh/*.json "$run/fixtures/crtsh/" &&
    install -m 0644 "$here"/fixtures/certspotter/*.json "$run/fixtures/certspotter/" &&
    install -m 0644 "$here"/fixtures/rdap/*.json "$run/fixtures/rdap/" &&
    install -m 0644 "$work/stub-ct.crt" "$run/tls/" &&
    install -m 0600 "$work/stub-ct.key" "$run/tls/" || return 1
  for f in "$here"/zones/*.zone; do
    name=${f##*/}
    sed -e "s|@DKIM_RANGE@|$(cat "$work/dkim-range.txt")|" -e "s|@DKIM_CLEAN@|$(cat "$work/dkim-clean.txt")|" \
      "${markers[@]}" "$f" >"$run/zones/$name" &&
      chmod 0644 "$run/zones/$name" || return 1
  done
}
make_files || finish keys

# ---------------------------------------------------------------------------------------
# The containers.

# build_helper: the helper and its sums, for the context of the image builder. The files are of the
# repository and not of the run, so they get the umask of the caller.
build_helper() {
  cd "$here/../.." && umask "$caller_umask" && exec cargo run --locked -p xtask -- helper-build
}

run build_helper || finish build
compose build || finish build
compose up -d --no-build || finish start

# answers <service>: whether the program of the container does its work.
answers() {
  case "$1" in
    root | ns-a | ns-b) compose exec -T "$1" nsd-control -c "/etc/nsd/$1.conf" status ;;
    sink) compose exec -T sink sh -c 'grep -qx tcpdump /proc/[0-9]*/comm' ;;
    # tcpdump writes the header of the file when it starts to listen.
    capture-tool) [ -s "$run/capture/tool.pcap" ] ;;
    # From the tool, over both address families, with the range CA in the trust store of the system.
    # Without --fail-early, the exit code is that of the last URL only.
    stub-ct)
      compose exec -T tool curl -fsS --fail-early --max-time 5 -o /dev/null \
        'https://10.89.0.5:8441/?q=%25.range.test&output=json' \
        -o /dev/null 'https://[2001:db8:89::5]:8442/v1/issuances?domain=range.test' \
        -o /dev/null 'https://10.89.0.5:8443/ip/10.89.0.24'
      ;;
    # From inside the container, because nothing in tool may send it a packet.
    web-planted)
      compose exec -T web-planted curl -fsS --fail-early --max-time 5 -o /dev/null http://10.89.0.20/ \
        -o /dev/null 'http://[2001:db8:89::20]/'
      ;;
    tool)
      compose exec -T -u range-operator tool seawall --json status ;;
  esac
}

# before_deadline: gives the next call the time that is left, or ends when none is left.
before_deadline() {
  limit=$((deadline - SECONDS))
  if [ "$limit" -le 0 ]; then
    echo "up.sh: $service does not answer: $(tail -n 3 "$run/answer") - see $dir/logs/" >&2
    finish wait
  fi
}

deadline=$((SECONDS + wait_limit))
: >"$run/answer"
services=(root ns-a ns-b sink capture-tool tool stub-ct)
case "$profiles" in *discovery*) services+=(web-planted) ;; esac
for service in "${services[@]}"; do
  before_deadline
  until answers "$service" >"$run/answer" 2>&1; do
    before_deadline
    # A container is never started again, so one that ended cannot answer any more.
    compose ps -a --status exited --services >"$run/exited" 2>/dev/null
    if grep -q . "$run/exited"; then
      echo "up.sh: ended by itself: $(grep . "$run/exited" | tr '\n' ' ')- see $dir/logs/" >&2
      finish wait
    fi
    sleep 1
    before_deadline
  done
done
echo "up.sh: the domain range is up, its run folder is $dir"
