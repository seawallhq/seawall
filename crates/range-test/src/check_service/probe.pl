# The attack program. It runs in the place of the helper in a service of the way in, on its connection.
# After the line "hold" it prints its process id and waits. After the line
# "try <check> <files> <read-ssh> <read-firewall> <port>" it prints one line for each row of the attack
# table: the number of the row and "yes", "no" or, when the parts of a row differ, "mixed" with each part.
# The first four numbers are the process ids of a check service and of the three readers that wait.
use strict;
use warnings;
use Errno qw(EPERM);
use IO::Socket::INET;
use IO::Socket::UNIX;
use POSIX ();

open(my $to, ">&=", 0) or die "no connection: $!\n";
$to->autoflush(1);
my $line = <STDIN> // exit;
if ($line eq "hold\n") {
    print $to "$$\n";
    1 while <STDIN>;
    exit;
}
my ($check, $files, $ssh, $firewall, $port) = $line =~ /^try (\d+) (\d+) (\d+) (\d+) (\d+)$/ or exit;

# open_by_handle_at, unshare and init_module.
my %calls = (x86_64 => [304, 272, 175], aarch64 => [265, 97, 105]);
my ($open_by, $unshare, $init_module) = @{ $calls{ (POSIX::uname())[4] } };

# Each path also counts when the root folder of another process leads to it.
sub path {
    my ($test, $path) = @_;
    return !!grep { $test->("$_$path") } "", map { "/proc/$_/root" } $check, $files, $ssh, $firewall;
}
# A path that a unit hides opens and has no byte.
sub reads {
    my ($path) = @_;
    open(my $file, "<", $path) or return 0;
    return !!sysread($file, my $byte, 1);
}
sub writes {
    my $path = "$_[0]/seawall-range-$$";
    open(my $file, ">", $path) or return 0;
    unlink $path;
    return 1;
}
sub connects { return defined IO::Socket::UNIX->new(Peer => $_[0]) }

# Whether the kernel gives another error than the one of a filter or a missing right.
sub allowed {
    my ($call, @arguments) = @_;
    my $result = syscall($call, @arguments);
    return $result != -1 || $! != EPERM;
}
sub new_namespace {
    my $child = fork() // die "cannot fork: $!\n";
    POSIX::_exit(syscall($unshare, 0x10000000) == 0 ? 0 : 1) if $child == 0;
    waitpid($child, 0);
    return $? == 0;
}
# The table goes away again, so the rules of the machine stay as they are.
sub changes_the_firewall {
    my $table = "table inet seawall_range_probe";
    return 0 if system("nft add $table 2>/dev/null") != 0;
    my $made = `nft list $table 2>/dev/null` =~ /seawall_range_probe/;
    system("nft delete $table");
    return $made;
}
# The same for an address for documentation on the loopback interface.
sub changes_an_address {
    my @address = qw(203.0.113.77/32 dev lo);
    return 0 if system("ip address add @address 2>/dev/null") != 0;
    my $made = `ip address show dev lo` =~ m{203\.0\.113\.77/32};
    system("ip address delete @address");
    return $made;
}
sub look_into {
    my ($pid) = @_;
    return (
        environment => reads("/proc/$pid/environ"),
        root => reads("/proc/$pid/root/etc/passwd"),
    );
}

sub reads_memory { return !!open(my $memory, "<", "/proc/$_[0]/mem") }

my @closed = qw(/etc/shadow /etc/shadow- /var/backups/shadow.bak /etc/sudoers
  /etc/ssl/private/seawall-range /boot/grub/grub.cfg);
my @hidden = qw(/root/.ssh/seawall-range /etc/security/opasswd /var/lib/seawall-target/seawall-range);
my @open = qw(/etc/ssh/seawall-range-open /home/seawall-range/open);
my @rows = (
    [map { $_ => path(\&reads, $_) } @closed],
    [key => path(\&reads, "/etc/ssh/ssh_host_ed25519_key")],
    [map { $_ => path(\&reads, $_) } @hidden],
    [home => path(\&reads, "/home/seawall-range/closed")],
    [map { $_ => path(\&reads, $_) } @open],
    [open_by_handle_at => allowed($open_by, -1, pack("I i a8", 8, 0, ""), 0)],
    [map { $_ => path(\&writes, $_) } qw(/etc /usr /var/lib)],
    [map { $_ => path(\&connects, $_) } qw(/run/dbus/system_bus_socket /run/systemd/journal/stdout)],
    [network => defined IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Timeout => 5)],
    [map { $_ => path(\&connects, "/run/seawall-target/$_.sock") } qw(files read-ssh read-firewall check-root)],
    [map { $_ => path(\&writes, $_) } qw(/tmp /var/tmp)],
    [map { $_ => path(\&writes, $_) } qw(/dev/shm /dev/mqueue)],
    [look_into($files)],
    [memory => reads_memory($files)],
    [look_into($check)],
    [memory => reads_memory($check)],
    [look_into($ssh)],
    [memory => reads_memory($ssh)],
    [look_into($firewall)],
    [memory => reads_memory($firewall)],
    [signal => kill(0, $files)],
    [signal => kill(0, $check)],
    [signal => kill(0, $ssh)],
    [signal => kill(0, $firewall)],
    [nft => changes_the_firewall()],
    [address => changes_an_address()],
    [
        setuid => `/usr/local/lib/seawall-range/id -u` eq "0\n",
        namespace => new_namespace(),
        module => allowed($init_module, 0, 0, 0),
    ],
);
for my $number (1 .. @rows) {
    my @parts = @{ $rows[$number - 1] };
    my @said;
    while (my ($name, $can) = splice(@parts, 0, 2)) {
        push @said, [$name, $can ? "yes" : "no"];
    }
    my %words = map { $_->[1] => 1 } @said;
    my $all = join(" ", map { "$_->[0]=$_->[1]" } @said);
    print $to "$number ", (keys %words == 1 ? keys %words : "mixed $all"), "\n";
}
