#!/bin/sh
# Connects to each inner socket as each account and prints "<service> <account> <yes or no>". The agent
# runs it as root.
set -u
for service in files check-root read-ssh read-firewall; do
  for account in seawall-read seawall-write seawall-files nobody seawall-check; do
    said=no
    # shellcheck disable=SC2016 # The text is Perl.
    if runuser -u "$account" -- perl -MIO::Socket::UNIX -e \
      'exit !IO::Socket::UNIX->new(Peer => $ARGV[0])' "/run/seawall-target/$service.sock"; then
      said=yes
    fi
    echo "$service $account $said"
  done
done
