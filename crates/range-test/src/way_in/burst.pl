# Opens and closes 300 connections to the socket of the checks, then prints the seconds that they
# took. The agent runs it as seawall-read. The package perl-base has these modules, and every Debian
# and Ubuntu machine has the package.
use strict;
use warnings;
use IO::Socket::UNIX;
use POSIX ();

# The ticks of a clock that nobody sets, so a change of the time does not matter.
my ($start) = POSIX::times();
for (1 .. 300) {
    my $connection = IO::Socket::UNIX->new(Peer => "/run/seawall-target/check.sock", Timeout => 10)
      or die "cannot connect: $!\n";
    close($connection);
}
my ($end) = POSIX::times();
printf "%.2f\n", ($end - $start) / POSIX::sysconf(POSIX::_SC_CLK_TCK());
