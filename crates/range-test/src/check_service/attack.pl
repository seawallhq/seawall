# Has the attack program run in each service and prints its lines after the name of the service. A check
# service and the three readers wait at the same time, so that it can try to look into them. The script
# runs as root. The first line is the kernel setting that decides who can read the memory of a process. A
# kernel without it gives the same access as 0.
use strict;
use warnings;
use IO::Socket::INET;
use IO::Socket::UNIX;

sub service {
    my ($name, $line) = @_;
    my $socket = IO::Socket::UNIX->new(Peer => "/run/seawall-target/$name.sock")
      or die "cannot connect to $name: $!\n";
    print $socket "$line\n";
    $socket->flush;
    return $socket;
}

my $scope = 0;
if (open(my $setting, "<", "/proc/sys/kernel/yama/ptrace_scope")) {
    chomp($scope = <$setting>);
}
$| = 1;
print "ptrace_scope $scope\n";
my $listener = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 5) or die "no port: $!\n";
my @waiting = map { service($_, "hold") } qw(check files read-ssh read-firewall);
my @pids = map { my $pid = <$_> // die "a service does not wait\n"; chomp $pid; $pid } @waiting;
for my $name (qw(check files read-ssh read-firewall check-root)) {
    my $socket = service($name, "try @pids " . $listener->sockport);
    print "$name $_" while <$socket>;
}
