#!/bin/sh
# Kills the service of a call that runs. It holds the lock of the helper, so that the call of the plan
# id $1 waits. A plan that no folder names goes to the service of the account fixes. It prints the time limit of the service, the exit code of the front and what the front
# said. The agent runs it as root, and its end frees the lock.
set -eu
plan=$1
umask 077
install -d -o root -g root -m 0700 /var/lib/seawall-target
exec 9>>/var/lib/seawall-target/.lock
flock -w 20 9
said=$(mktemp)
trap 'rm -f "$said"' EXIT
runuser -u seawall-write -- /usr/local/sbin/seawall-helper ask reverse "$plan" >"$said" 2>&1 9>&- &
front=$!
line="call fix-account uid=$(id -u seawall-write) reverse $plan"
i=0
until journalctl -q -o cat -u 'seawall-fix-account@*' 2>/dev/null | grep -xF "$line" >/dev/null; do
  i=$((i + 1))
  [ "$i" -le 40 ] || { echo "no line '$line' in the journal"; cat "$said"; exit 1; }
  sleep 0.5
done
unit=$(systemctl list-units --plain --no-legend --state=active 'seawall-fix-account@*.service' | cut -d' ' -f1)
systemctl show -p RuntimeMaxUSec "$unit"
systemctl kill -s KILL "$unit"
code=0
wait "$front" || code=$?
echo "exit $code"
cat "$said"
