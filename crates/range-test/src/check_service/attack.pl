# Has the attack program run in each service and prints its lines after the name of the service. A check
# service, the three readers and the two fixes wait at the same time, so that it can try to look into
# them. The script runs as root. The first line is the kernel setting that decides who can read the memory of a process. A
# kernel without it gives the same access as 0.
#
# Two more processes of root are victims: systemd-localed, a stock service of root with no capability, and
# the one that attack.sh started. Both must run before and after each program, or its "no" shows nothing.
# After the line "udev" of a program, the script looks for 2 seconds whether seawall-range-udev.service
# runs. In check-root it must run, so that shows that the message is right and the wait long enough.
#
# For each fix, the program also gets every process that the fix could look into by the rule of the kernel:
# the same user and group, and no capability that the fix lacks. The line "<fix> look" names them.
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

# The name of a process, its real, effective and saved ids, its two sets of capabilities, and the process
# id with the time of its start.
sub rights {
    my ($pid) = @_;
    no warnings "portable";
    open(my $status, "<", "/proc/$pid/status") or return;
    my %of = map { /^(\w+):\s*(.*)$/ ? ($1 => $2) : () } <$status>;
    open(my $stat, "<", "/proc/$pid/stat") or return;
    my $start = (split / /, (<$stat> // return) =~ s/^.*\) //sr)[19];
    my @ids = map { (split)[0 .. 2] } @of{qw(Uid Gid)};
    return ($of{Name}, "@ids", hex($of{CapPrm}), hex($of{CapEff}), "$pid $start");
}

sub within_reach {
    my ($fix) = @_;
    # Services that systemd starts on demand and that end when nobody uses them.
    system("$_ >/dev/null 2>&1") for qw(hostnamectl timedatectl localectl);
    my (undef, $ids, undef, $has, $own) = rights($fix) or die "the fix $fix does not wait\n";
    my @found;
    for my $pid (map { m{(\d+)$} } glob("/proc/[0-9]*")) {
        my ($name, $its, $permitted, undef, $start) = rights($pid) or next;
        next if $start eq $own || $its ne $ids || $permitted & ~$has;
        push @found, [$pid, $name, $start];
    }
    return @found;
}

my $scope = 0;
if (open(my $setting, "<", "/proc/sys/kernel/yama/ptrace_scope")) {
    chomp($scope = <$setting>);
}
$| = 1;
print "ptrace_scope $scope\n";
my $listener = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 5) or die "no port: $!\n";
umask 0177;
# Nothing accepts the connections, so each socket needs room for all of them.
my @places = qw(/run/seawall-range.sock /etc/seawall-range.sock /seawall-range/root.sock);
my @sockets = map { IO::Socket::UNIX->new(Local => $_, Listen => 100) or die "cannot plant $_: $!\n" } @places;
my @held = qw(check files read-ssh read-firewall fix-firewall fix-ssh);
my @waiting = map { service($_, "hold") } @held;
my @pids = map { my $pid = <$_> // die "a service does not wait\n"; chomp $pid; $pid } @waiting;
my %pid_of;
@pid_of{@held} = @pids;
for my $name (qw(check files read-ssh read-firewall check-root fix-firewall fix-ssh)) {
    my $victims = victims();
    my @near = $name =~ /^fix-/ ? within_reach($pid_of{$name}) : ();
    my $socket = service($name, "try @pids " . $listener->sockport . " $victims" . join("", map { " $_->[0]" } @near));
    while (my $said = <$socket>) {
        if ($said eq "udev\n") {
            print $socket udev_unit_runs(), "\n";
            $socket->flush;
        } elsif ($said =~ /^look (\w+)$/) {
            my $word = $1;
            # A process that ended before the program tried shows nothing.
            my %names = map { $_->[1] => 1 } grep { ((rights($_->[0]))[4] // "") eq $_->[2] } @near;
            print join(" ", $name, "look", $word, sort keys %names), "\n" if $name =~ /^fix-/;
        } else {
            print "$name $said";
        }
    }
    victims() eq $victims or die "a victim ended while the program ran in $name\n";
}
