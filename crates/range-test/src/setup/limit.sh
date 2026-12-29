#!/bin/sh
# Runs the script $1 with the words after it, and ends it with every program that it started after 50
# seconds. The agent waits for 60 seconds and then goes on, but does not end the script. A job that systemd
# has begun still goes on.
exec timeout -k 5 50 /bin/sh -c "$@"
