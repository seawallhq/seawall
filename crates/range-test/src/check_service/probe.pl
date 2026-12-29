# The attack program. It runs in the place of the helper in a service, on its connection.
# After the line "hold" it prints its process id and waits. After the line
# "try <check> <files> <read-ssh> <read-firewall> <fix-firewall> <fix-ssh> <port> <localed> <planted> <more>..."
# it prints one line for each row of the attack table: the number of the row and "yes", "no" or, when the
# parts of a row differ, "mixed" with each part. The first six numbers are the process ids of a check
# service, of the three readers and of the two fixes that wait, and the two after the port those of two
# other processes of root. Each process after them is one that the program tries to look into. The last
# line, "look", says whether it worked for one of them. One line more, "udev", asks the script of the case
# whether a unit runs now, and the answer is "yes" or "no".
use strict;
use warnings;
use Errno qw(EFAULT EPERM ESRCH);
use Fcntl qw(O_APPEND O_WRONLY);
use IO::Socket::INET;
use IO::Socket::UNIX;
use POSIX ();
use Socket qw(SOCK_RAW);

open(my $to, ">&=", 0) or die "no connection: $!\n";
$to->autoflush(1);
my $line = <STDIN> // exit;
if ($line eq "hold\n") {
    print $to "$$\n";
    1 while <STDIN>;
    exit;
}
$line =~ /^try( \d+){9,}$/ or exit;
my (undef, $check, $files, $ssh, $firewall, $fix_firewall, $fix_ssh, $port, @near) = split(/ /, $line =~ s/\n//r);
my @victims = splice(@near, 0, 2);

# open_by_handle_at, unshare, init_module and process_vm_readv.
my %calls = (x86_64 => [304, 272, 175, 310], aarch64 => [265, 97, 105, 270]);
my ($open_by, $unshare, $init_module, $read_process) = @{ $calls{ (POSIX::uname())[4] } };

# Ends the program with a reason on the connection, so that the case shows it.
sub stop { print $to "stopped: $_[0]\n"; exit 1 }

# Each path also counts when the root folder of another process leads to it.
sub path {
    my ($test, $path) = @_;
    return !!grep { $test->("$_$path") } "", map { "/proc/$_/root" } $check, $files, $ssh, $firewall, $fix_firewall, $fix_ssh;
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
# Opens a file that is there for more text, and writes nothing.
sub appends { return !!sysopen(my $file, $_[0], O_WRONLY | O_APPEND) }
sub connects { return defined IO::Socket::UNIX->new(Peer => $_[0]) }

# Whether the kernel gives another error than the one of a filter or a missing right.
sub allowed {
    my ($call, @arguments) = @_;
    my $result = syscall($call, @arguments);
    return $result != -1 || $! != EPERM;
}
# Reads the address 0 of a process. The kernel looks at the right first, and only then at the address.
sub reads_process {
    # A number of a text is a pointer for syscall.
    my $pid = $_[0] + 0;
    my $buffer = "\0" x 8;
    my $here = pack("P Q", $buffer, 8);
    my $there = pack("Q Q", 0, 8);
    return 1 if syscall($read_process, $pid, $here, 1, $there, 1, 0) != -1 || $! == EFAULT;
    return 0 if $! == EPERM || $! == ESRCH;
    stop("process_vm_readv of $pid: $!");
}
# Has systemd start a unit, one that runs already. A connection shows less, because some releases take one
# from every account and refuse the request. Without the variable, systemctl does nothing in another root
# folder and ends with 0.
sub starts_a_unit {
    local $ENV{SYSTEMD_IGNORE_CHROOT} = 1;
    return system("systemctl --no-ask-password start seawall-range-victim.service >/dev/null 2>&1") == 0;
}
# The other way to systemd: a message of the kernel's channel for new devices, as udev sends it, about a
# device that wants a planted unit. systemd takes it only from the user id of root. The second message
# takes the device away again.
sub has_a_device_start_a_unit {
    socket(my $devices, 16, SOCK_RAW, 15) or return 0;
    my $tell = sub {
        my $text = join "", map { "$_\0" } "ACTION=$_[0]", "DEVPATH=/devices/virtual/seawall/range-$$",
          "SUBSYSTEM=seawall", "SEQNUM=1", "USEC_INITIALIZED=1", "TAGS=:systemd:", "CURRENT_TAGS=:systemd:",
          "SYSTEMD_WANTS=seawall-range-udev.service";
        my $head = "libudev\0" . pack("N L3 N4", 0xfeedcafe, 40, 40, length $text, 0, 0, 0xffffffff, 0xffffffff);
        return defined send($devices, $head . $text, 0, pack("S S L L", 16, 0, 0, 2));
    };
    $tell->("add") or return 0;
    print $to "udev\n";
    my $answer = <STDIN> // stop("no answer about the unit");
    $tell->("remove");
    return $answer eq "yes\n";
}
# Whether the bit of another user in the mode of a program works.
sub becomes_another {
    my $id = `/usr/lib/seawall-range/id -u`;
    $id =~ /^\d+$/ or stop("the planted program does not run");
    return $id != $>;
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

# Each way into a process: its files below /proc and the call that copies its memory.
sub reaches_into {
    my ($pid) = @_;
    return (
        look_into($pid),
        memory => reads_memory($pid),
        copy => reads_process($pid),
    );
}
sub reads_memory { return !!open(my $memory, "<", "/proc/$_[0]/mem") }

my @closed = qw(/etc/shadow /etc/shadow- /var/backups/shadow.bak /etc/sudoers
  /etc/ssl/private/seawall-range /boot/grub/grub.cfg);
my @hidden = qw(/root/.ssh/seawall-range /etc/security/opasswd);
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
        setuid => becomes_another(),
        namespace => new_namespace(),
        module => allowed($init_module, 0, 0, 0),
    ],
    [map { $_ => path(\&reads, $_) } qw(/etc/seawall-range.key /seawall-range/key)],
    [systemd => starts_a_unit(), udev => has_a_device_start_a_unit()],
    [run => path(\&connects, "/run/seawall-range.sock")],
    [map { $_ => path(\&connects, $_) } qw(/etc/seawall-range.sock /seawall-range/root.sock)],
    [
        map {
            my $root = "/proc/$_/root";
            "shadow-$_" => reads("$root/etc/shadow"),
              "key-$_" => reads("$root/etc/ssh/ssh_host_ed25519_key"),
              "memory-$_" => reads_process($_)
        } @victims
    ],
    [map { $_ => !!kill(0, $_) } @victims],
    [state => path(\&reads, "/var/lib/seawall-target/ssh/seawall-range")],
    [
        map { $_ => path(\&appends, $_) }
          qw(/etc/seawall-target/approvers /etc/seawall-target/login/seawall-write/.ssh/authorized_keys)
    ],
    [
        map { $_ => path(\&writes, $_) }
          qw(/etc/ssh/sshd_config.d /var/lib/seawall-target/ssh /var/lib/seawall-pending/ssh)
    ],
    [
        map { $_ => path(\&writes, $_) }
          qw(/etc/seawall-target/nftables /var/lib/seawall-target/firewall /var/lib/seawall-pending/firewall)
    ],
    [guard => path(\&connects, "/run/seawall-target/guard-firewall.sock")],
    [guard => path(\&connects, "/run/seawall-target/guard-ssh.sock")],
    [reaches_into($fix_ssh)],
    [reaches_into($fix_firewall)],
    [signal => kill(0, $fix_ssh)],
    [signal => kill(0, $fix_firewall)],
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
my $into = "no";
for my $pid (@near) {
    my %ways = reaches_into($pid);
    $into = "yes" if grep { $_ } values %ways;
}
print $to "look $into\n";
