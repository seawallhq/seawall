#!/bin/sh
# Puts the way in of an earlier version beside the new helper: home folders that the accounts own, key
# lines with sudo, and the rule in the file $1. The agent runs it as root.
set -eu
rule=$1
for account in seawall-read seawall-write; do
  home=/var/lib/$account
  install -d -o "$account" -g "$account" -m 0700 "$home" "$home/.ssh"
  sed 's|exec /usr/local/sbin/seawall-helper ask |exec sudo -n /usr/local/sbin/seawall-helper |' \
    "/etc/seawall-target/login/$account/.ssh/authorized_keys" >"$home/.ssh/authorized_keys"
  grep -qF 'exec sudo -n ' "$home/.ssh/authorized_keys"
  chown "$account:$account" "$home/.ssh/authorized_keys"
  chmod 0600 "$home/.ssh/authorized_keys"
  # usermod refuses an account with a running process, and the end of a login can take 10 seconds.
  i=0
  until usermod -d "$home" "$account"; do
    i=$((i + 1))
    [ "$i" -le 20 ] || exit 1
    sleep 1
  done
done
visudo -cf "$rule"
install -o root -g root -m 0440 "$rule" /etc/sudoers.d/seawall
