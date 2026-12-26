# Sends calls to the file reader as the account that runs it, and prints one line for each: the words,
# the exit code, and the first line of the answer. "hash" at the end of a line says that the answer
# has a character that only a password hash has. The arguments are the calls, each with its words.
use strict;
use warnings;
use IO::Socket::UNIX;

sub frame {
    my ($kind, $data) = @_;
    return pack("a N", $kind, length $data) . $data;
}

for my $call (@ARGV) {
    my $socket = IO::Socket::UNIX->new(Peer => "/run/seawall-target/files.sock")
      or die "cannot connect: $!\n";
    my $request = join("", map { frame("W", $_) } split(/ /, $call)) . frame("E", "");
    # A service that stops before the request can close the socket first.
    local $SIG{PIPE} = "IGNORE";
    syswrite($socket, $request);
    my $bytes = "";
    1 while sysread($socket, $bytes, 65536, length $bytes);
    my ($text, $code) = ("", "cut");
    while (length $bytes >= 5) {
        my ($kind, $length) = unpack("a N", substr($bytes, 0, 5, ""));
        my $data = substr($bytes, 0, $length, "");
        $text .= $data if $kind eq "O" || $kind eq "R";
        $code = ord $data if $kind eq "X";
    }
    my ($first) = split(/\n/, $text);
    print "$call: $code ", $first // "", ($text =~ /\$/ ? " hash" : ""), "\n";
}
