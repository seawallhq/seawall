#!/bin/sh
# The look at the sockets of helper/install.md, "7. Check the install". The agent runs it as root.
set -u
sockets="seawall-check.socket seawall-files.socket seawall-check-root.socket seawall-read-ssh.socket seawall-read-firewall.socket seawall-fix-ssh.socket seawall-fix-account.socket seawall-fix-firewall.socket seawall-guard-ssh.socket seawall-guard-firewall.socket"
# shellcheck disable=SC2086 # One word for each socket.
systemctl is-enabled $sockets
# shellcheck disable=SC2086
systemctl is-active $sockets
stat -c '%n %U %G %a' /run/seawall-target/*.sock
