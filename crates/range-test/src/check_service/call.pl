# Sends calls to one inner service as the account that runs it, and prints one line for each: the words,
# the exit code, and the first line of the answer. "hash" at the end of a line says that the answer of
# the file reader has a character that only a password hash has. The first argument is the name of the
# service, and the others are the calls, each with its words. The first line of a program result has two
# lengths, which differ between machines, so each is printed as "n".
use strict;
use warnings;
use IO::Socket::UNIX;

sub frame {
    my ($kind, $data) = @_;
    return pack("a N", $kind, length $data) . $data;
}

my $service = shift @ARGV;
for my $call (@ARGV) {
    my $socket = IO::Socket::UNIX->new(Peer => "/run/seawall-target/$service.sock")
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
    my $hash = $service eq "files" && $text =~ /\$/ ? " hash" : "";
    my $first = (split(/\n/, $text))[0] // "";
    $first =~ s/^(\d+) \d+ \d+$/$1 n n/;
    print "$call: $code $first$hash\n";
}
