#!/bin/sh
# Prints the state of state.py in the folder $1 with one changed mode bit of /etc/hosts, and puts the mode
# back, also when the state fails. The agent runs it as root.
set -eu
mode="$(stat -c %a /etc/hosts)"
chmod u+x /etc/hosts
status=0
python3 -I "$1/state.py" || status=$?
chmod "$mode" /etc/hosts
exit "$status"
