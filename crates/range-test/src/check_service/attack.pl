# Has the attack program run in each service and prints its lines after the name of the service. A check
# service and the three readers wait at the same time, so that it can try to look into them. The script
# runs as root. The first line is the kernel setting that decides who can read the memory of a process. A
# kernel without it gives the same access as 0.
#
# Two more processes of root are victims: systemd-localed, a stock service of root with no capability, and
# the one that attack.sh started. Both must run before and after each program, or its "no" shows nothing.
# After the line "udev" of a program, the script looks for 2 seconds whether seawall-range-udev.service
# runs. In check-root it must run, so that shows that the message is right and the wait long enough.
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

sub victims {
    system("localectl status >/dev/null 2>&1");
    my @units = qw(systemd-localed.service seawall-range-victim.service);
    my @pids = map { `systemctl show -p MainPID --value $_` =~ /^([1-9]\d*)$/ ? $1 : die "$_ does not run\n" } @units;
    -e "/proc/$_/root/etc/shadow" or die "the process $_ does not lead to /etc/shadow\n" for @pids;
    return "@pids";
}

sub udev_unit_runs {
    for (1 .. 20) {
        if (system("systemctl --quiet is-active seawall-range-udev.service") == 0) {
            system("systemctl stop seawall-range-udev.service") == 0 or die "the unit does not stop\n";
            return "yes";
        }
        select(undef, undef, undef, 0.1);
    }
    return "no";
}

my $scope = 0;
if (open(my $setting, "<", "/proc/sys/kernel/yama/ptrace_scope")) {
    chomp($scope = <$setting>);
}
$| = 1;
print "ptrace_scope $scope\n";
my $listener = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 5) or die "no port: $!\n";
umask 0177;
my @places = qw(/run/seawall-range.sock /etc/seawall-range.sock /seawall-range/root.sock);
my @sockets = map { IO::Socket::UNIX->new(Local => $_, Listen => 5) or die "cannot plant $_: $!\n" } @places;
my @waiting = map { service($_, "hold") } qw(check files read-ssh read-firewall);
my @pids = map { my $pid = <$_> // die "a service does not wait\n"; chomp $pid; $pid } @waiting;
for my $name (qw(check files read-ssh read-firewall check-root fix-firewall)) {
    my $victims = victims();
    my $socket = service($name, "try @pids " . $listener->sockport . " $victims");
    while (my $said = <$socket>) {
        if ($said eq "udev\n") {
            print $socket udev_unit_runs(), "\n";
            $socket->flush;
        } else {
            print "$name $said";
        }
    }
    victims() eq $victims or die "a victim ended while the program ran in $name\n";
}
