#!/bin/sh
# As the account $1, tries to change its key file and its login folder. It prints each change that
# worked, then the owner, group and mode of the folders and of the file. The agent runs it as root.
set -u
account=$1
login=/etc/seawall-target/login/$account
file=$login/.ssh/authorized_keys
before=$(sha256sum "$file")
try() {
  if runuser -u "$account" -- "$@" 2>/dev/null; then echo "$account can run: $*"; fi
}
try cp /dev/null "$file"
try mv "$login/.ssh" "$login/moved"
try rm -f "$file"
try touch "$login/new"
try touch "$login/.ssh/new"
try chmod 0777 "$login"
[ "$(sha256sum "$file")" = "$before" ] || echo "the key file of $account changed"
stat -c '%n %U %G %a' "$login" "$login/.ssh" "$file"
