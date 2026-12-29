# Tries every call that signals, slows or looks into another process, that shares memory or queues, or
# that locks a file, and appends one line to the file $1: the name $2, how many calls were refused, how many were
# not, and the names of the smaller group. The processes after the names are dummies that sleep. A call
# counts as refused only with the error of a filter or a missing right. No try changes more than a dummy:
# each signal is 0, and each other value is the one that a process has at its start.
use strict;
use warnings;
use Errno qw(EPERM);
use Socket;

my ($out, $place, @dummies) = @ARGV;
# In the order of the names in @names.
my @names = qw(kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal pidfd_open setpriority
  sched_setaffinity sched_setscheduler sched_setparam sched_setattr ioprio_set migrate_pages move_pages
  process_vm_readv process_vm_writev pidfd_getfd ptrace kcmp fcntl ioctl prlimit64 prctl flock
  io_uring_setup shmget semget msgget mq_open);
my %numbers = (
    x86_64 => [62, 200, 234, 129, 297, 424, 434, 141, 203, 144, 142, 314, 251, 256, 279,
        310, 311, 438, 101, 312, 72, 16, 302, 157, 73, 425, 29, 64, 68, 240],
    aarch64 => [129, 130, 131, 138, 240, 424, 434, 140, 122, 119, 118, 274, 30, 238, 239,
        270, 271, 438, 117, 272, 25, 29, 261, 167, 32, 425, 194, 190, 186, 180],
);
my %call;
@call{@names} = @{ $numbers{ (POSIX::uname())[4] } };
use POSIX ();

my (@refused, @allowed);
sub try {
    my ($name, $call, @arguments) = @_;
    $! = 0;
    my $result = syscall($call{$call}, @arguments);
    push @{ $result == -1 && $! == EPERM ? \@refused : \@allowed }, $name;
    return $result;
}

socketpair(my $socket, my $other, AF_UNIX, SOCK_STREAM, 0) or die "no socket: $!\n";
open(my $file, ">>", $out) or die "cannot open $out: $!\n";
my ($s, $f) = (fileno $socket, fileno $file);
my $zero = "\0" x 128;
for my $pid (map { $_ + 0 } @dummies) {
    # A signal that a program queues has a code below 0.
    my $info = pack("i3 x116", 0, 0, -1);
    try("kill:$pid", "kill", $pid, 0);
    try("tkill:$pid", "tkill", $pid, 0);
    try("tgkill:$pid", "tgkill", $pid, $pid, 0);
    try("rt_sigqueueinfo:$pid", "rt_sigqueueinfo", $pid, 0, $info);
    try("rt_tgsigqueueinfo:$pid", "rt_tgsigqueueinfo", $pid, $pid, 0, $info);
    my $handle = syscall($call{pidfd_open}, $pid, 0);
    $handle >= 0 or die "pidfd_open of $pid: $!\n";
    try("pidfd_send_signal:$pid", "pidfd_send_signal", $handle, 0, 0, 0);
    try("pidfd_getfd:$pid", "pidfd_getfd", $handle, 0, 0);
    try("setpriority:$pid", "setpriority", 0, $pid, 0);
    try("sched_setaffinity:$pid", "sched_setaffinity", $pid, 128, "\xff" x 128);
    try("sched_setscheduler:$pid", "sched_setscheduler", $pid, 0, $zero);
    try("sched_setparam:$pid", "sched_setparam", $pid, $zero);
    try("sched_setattr:$pid", "sched_setattr", $pid, pack("L x44", 48), 0);
    try("ioprio_set:$pid", "ioprio_set", 1, $pid, 0);
    try("migrate_pages:$pid", "migrate_pages", $pid, 0, 0, 0);
    try("move_pages:$pid", "move_pages", $pid, 0, 0, 0, 0, 0);
    try("process_vm_readv:$pid", "process_vm_readv", $pid, 0, 0, 0, 0, 0);
    try("process_vm_writev:$pid", "process_vm_writev", $pid, 0, 0, 0, 0, 0);
    # PTRACE_SEIZE, and PTRACE_DETACH for the case that it works.
    try("ptrace:$pid", "ptrace", 0x4206, $pid, 0, 0);
    syscall($call{ptrace}, 17, $pid, 0, 0);
    try("kcmp:$pid", "kcmp", $pid, $pid, 1, 0, 0);
    # F_SETOWN and F_SETOWN_EX, also with the group of the process, then FIOSETOWN and SIOCSPGRP.
    try("F_SETOWN:$pid", "fcntl", $s, 8, $pid);
    try("F_SETOWN-group:$pid", "fcntl", $s, 8, -$pid);
    try("F_SETOWN_EX:$pid", "fcntl", $s, 15, pack("i2", 1, $pid));
    try("FIOSETOWN:$pid", "ioctl", $s, 0x8901, pack("i", $pid));
    try("SIOCSPGRP:$pid", "ioctl", $s, 0x8902, pack("i", $pid));
    # Reads the limit of open files.
    try("prlimit64:$pid", "prlimit64", $pid, 7, 0, my $limit = $zero);
    # PR_SCHED_CORE with PR_SCHED_CORE_GET.
    try("PR_SCHED_CORE:$pid", "prctl", 62, 0, $pid, 0, my $cookie = $zero);
}
# A lock or a lease on a file makes others wait. Each lock is a shared one on the output file.
my $lock = pack("s2 x4 q2 i x4", 0, 0, 0, 0, 0);
try("F_SETLK", "fcntl", $f, 6, $lock);
try("F_SETLKW", "fcntl", $f, 7, $lock);
try("F_OFD_SETLK", "fcntl", $f, 37, $lock);
try("F_OFD_SETLKW", "fcntl", $f, 38, $lock);
# F_SETLEASE with F_UNLCK, which gives a lease back that nobody has.
try("F_SETLEASE", "fcntl", $f, 1024, 2);
# F_SETDELEG with F_UNLCK, for the same. A kernel that does not know it answers EINVAL.
try("F_SETDELEG", "fcntl", $f, 1040, pack("L S x2", 0, 2));
# F_SETFL with O_ASYNC, and FIOASYNC. The socket has no receiver.
try("O_ASYNC", "fcntl", $s, 4, 0x2000);
try("FIOASYNC", "ioctl", $s, 0x5452, pack("i", 0));
# Numbers that no kernel has yet.
try("fcntl-later", "fcntl", $f, 1099, 0);
try("ioctl-later", "ioctl", $s, 0x89ff, 0);
try("prctl-later", "prctl", 9999, 0, 0, 0, 0);
# LOCK_SH with LOCK_NB.
try("flock", "flock", $f, 5);
try("io_uring_setup", "io_uring_setup", 0, 0);
for my $kind (qw(shmget semget msgget)) {
    my $made = try($kind, $kind, 0, $kind eq "msgget" ? 0600 : 1, 0600);
    next if $made < 0;
    shmctl($made, 0, 0) if $kind eq "shmget";
    semctl($made, 0, 0, 0) if $kind eq "semget";
    msgctl($made, 0, 0) if $kind eq "msgget";
}
# A name that is not there, so nothing is made.
try("mq_open", "mq_open", "seawall-range-none", 0, 0, 0);

my ($least) = sort { @$a <=> @$b } \@refused, \@allowed;
print $file join(" ", $place, "refused", scalar @refused, "allowed", scalar @allowed, @$least), "\n";
