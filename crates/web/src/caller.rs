//! The user at the other end of a connection.
//!
//! On Linux, the kernel says who owns a connection of this machine, so the server can refuse every
//! other user before it reads a byte. The program asks for the one connection by the addresses and
//! ports of both its ends (`NETLINK_SOCK_DIAG`, sock_diag(7)). It does not read the list in
//! `/proc/net/tcp`: the kernel walks its whole table for each read of that. With such a read for each
//! connection, another user who opens and closes connections without a pause stops the page, unless
//! the closed ones are refused before it.
//!
//! Before Linux 6.9, one lock of the whole machine guards these questions, and every user can hold it
//! for many seconds with one call. The question then waits, and the page with it. Another thread
//! would wait for the same lock. This is a known limit: nobody gets in, and docs/page.md names it.
//!
//! macOS has no such answer for a program without root rights. There, only the code and the key
//! protect.

use std::io;
use std::net::TcpStream;

/// The question to the kernel and its answer, as bytes. The numbers of a message are in the byte
/// order of the machine, and the ports and addresses in that of the network.
#[cfg(any(target_os = "linux", test))]
mod message {
    use std::io;
    use std::net::SocketAddrV4;

    const NLMSG_ERROR: u16 = 2;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 1;
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 10;
    const IPPROTO_TCP: u8 = 6;
    const ESTABLISHED: u8 = 1;

    /// Both ends of a connection as the kernel writes them: two ports, then two addresses of 16
    /// bytes. A socket for IPv6 can also hold a connection of IPv4, with `::ffff:` in front.
    fn ends(local: SocketAddrV4, remote: SocketAddrV4, family: u8) -> Vec<u8> {
        let address = |a: SocketAddrV4| {
            let mut bytes = [0; 16];
            if family == AF_INET6 {
                bytes = a.ip().to_ipv6_mapped().octets();
            } else {
                bytes[..4].copy_from_slice(&a.ip().octets());
            }
            bytes
        };
        let mut ends = [local.port().to_be_bytes(), remote.port().to_be_bytes()].concat();
        ends.extend(address(local));
        ends.extend(address(remote));
        ends
    }

    /// Asks for the socket whose own end is `local` (`inet_diag_req_v2` after a `nlmsghdr`).
    pub(super) fn question(local: SocketAddrV4, remote: SocketAddrV4) -> Vec<u8> {
        let mut body = vec![AF_INET, IPPROTO_TCP, 0, 0];
        // Every state. The answer names the one that the socket has.
        body.extend(u32::MAX.to_ne_bytes());
        body.extend(ends(local, remote, AF_INET));
        // Any interface, and no cookie of an earlier answer.
        body.extend(0u32.to_ne_bytes());
        body.extend([0xff; 8]);

        let length = u32::try_from(16 + body.len()).expect("a fixed length");
        let mut question = length.to_ne_bytes().to_vec();
        question.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        question.extend(NLM_F_REQUEST.to_ne_bytes());
        question.extend([0; 8]);
        question.extend(body);
        question
    }

    /// Whether the answer says that the socket with the own end `local` is established and belongs
    /// to `uid`. An error when the kernel knows no such socket, or when the answer has another form.
    ///
    /// Only an established connection counts: the kernel gives the user 0 for one that its owner has
    /// closed.
    pub(super) fn owned(
        answer: &[u8],
        local: SocketAddrV4,
        remote: SocketAddrV4,
        uid: u32,
    ) -> io::Result<bool> {
        let form = || io::Error::other("an answer of the kernel in an unknown form");
        let number = |at: usize| {
            let bytes = answer.get(at..at + 4).ok_or_else(form)?;
            Ok::<_, io::Error>(u32::from_ne_bytes(bytes.try_into().expect("4 bytes")))
        };
        let kind = answer.get(4..6).ok_or_else(form)?;
        if kind == NLMSG_ERROR.to_ne_bytes() {
            let error = number(16)?.cast_signed().wrapping_neg();
            return Err(io::Error::from_raw_os_error(error));
        }
        // `inet_diag_msg` after the `nlmsghdr`: the family, the state, two bytes, the two ends, the
        // interface, the cookie, three numbers and the user.
        let owner = number(80)?;
        let (family, state) = (answer[16], answer[17]);
        if kind != SOCK_DIAG_BY_FAMILY.to_ne_bytes() || ![AF_INET, AF_INET6].contains(&family) {
            return Err(form());
        }
        // Without the connection, the kernel can answer with a socket that listens on the port.
        let asked = answer[20..56] == ends(local, remote, family);
        Ok(asked && state == ESTABLISHED && owner == uid)
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
    use std::os::fd::{AsFd, AsRawFd};

    use nix::libc;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto,
        socket,
    };

    use super::message;

    /// The addresses and ports of a connection of IPv4: the own end of `stream`, then the other.
    fn ends(stream: &TcpStream) -> io::Result<(SocketAddrV4, SocketAddrV4)> {
        match (stream.local_addr()?, stream.peer_addr()?) {
            (SocketAddr::V4(own), SocketAddr::V4(other)) => Ok((own, other)),
            _ => Err(io::Error::other("no connection of IPv4")),
        }
    }

    /// Asks the kernel. It answers during the send, so nothing here waits for an answer. Before Linux
    /// 6.9, the send itself can wait for another user (see the top of this file).
    fn ask(local: SocketAddrV4, remote: SocketAddrV4, uid: u32) -> io::Result<bool> {
        let kernel = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkSockDiag,
        )?;
        let flags = MsgFlags::MSG_DONTWAIT;
        let question = message::question(local, remote);
        sendto(
            kernel.as_raw_fd(),
            &question,
            &NetlinkAddr::new(0, 0),
            flags,
        )?;
        // The part that counts stands at the start, so a longer answer can be cut.
        let mut answer = [0; 512];
        let length = recv(kernel.as_raw_fd(), &mut answer, flags)?;
        message::owned(&answer[..length], local, remote, uid)
    }

    /// Asks for a connection that the program makes to itself.
    pub(crate) fn works(uid: u32) -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        // It has to stay open until the answer is there.
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (own, other) = ends(&client)?;
        if ask(own, other, uid)? {
            return Ok(());
        }
        Err(io::Error::other("the kernel names another user"))
    }

    /// Whether the client has not closed its end yet. An error is a no. It looks at the state of the
    /// connection, so bytes that the client sent before do not hide the close.
    fn is_open(stream: &TcpStream) -> bool {
        // `nix` has no name for this flag, so only the count of the answer can be read.
        let closed = PollFlags::from_bits_retain(libc::POLLRDHUP);
        poll(
            &mut [PollFd::new(stream.as_fd(), closed)],
            PollTimeout::ZERO,
        ) == Ok(0)
    }

    pub(crate) fn is_own(stream: &TcpStream, uid: u32) -> bool {
        // This look costs much less than the question, and a program that connects without a pause
        // leaves many closed connections. It can only refuse: an open connection still gets the
        // question, and the question refuses a closed one too.
        if !is_open(stream) {
            return false;
        }
        // The client's end is the other end of this one.
        ends(stream).is_ok_and(|(server, client)| matches!(ask(client, server, uid), Ok(true)))
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use std::io;
    use std::net::TcpStream;

    pub(crate) fn works(_: u32) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn is_own(_: &TcpStream, _: u32) -> bool {
        true
    }
}

/// Whether this system can say who is at the other end of a connection of the user `uid`. On a system
/// that never can, such as macOS, this is no error.
pub(crate) fn works(uid: u32) -> io::Result<()> {
    system::works(uid)
}

/// Whether the client of `stream` belongs to the user `uid`. Always yes on a system that cannot say
/// it. An error is a no.
pub(crate) fn is_own(stream: &TcpStream, uid: u32) -> bool {
    system::is_own(stream, uid)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::SocketAddrV4;

    use super::message::{owned, question};

    /// The start of an answer of Linux for a socket: its family, state, own port, other port and
    /// user. Both addresses are 127.0.0.1.
    fn answer(family: u8, state: u8, local: u16, remote: u16, uid: u32) -> Vec<u8> {
        let mut address = [0; 16];
        match family {
            2 => address[..4].copy_from_slice(&[127, 0, 0, 1]),
            _ => address[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]),
        }
        let mut bytes = 88u32.to_ne_bytes().to_vec();
        bytes.extend(20u16.to_ne_bytes());
        bytes.extend([0; 10]);
        bytes.extend([family, state, 0, 0]);
        bytes.extend(local.to_be_bytes());
        bytes.extend(remote.to_be_bytes());
        bytes.extend(address);
        bytes.extend(address);
        // The interface, the cookie, the timer and the two queues.
        bytes.extend([7; 24]);
        bytes.extend(uid.to_ne_bytes());
        bytes.extend(4711u32.to_ne_bytes());
        bytes
    }

    /// A closed connection counts as one of root, or the answer for another socket is taken.
    #[test]
    fn only_an_established_connection_of_the_user_counts() {
        let client: SocketAddrV4 = "127.0.0.1:42162".parse().unwrap();
        let server: SocketAddrV4 = "127.0.0.1:39425".parse().unwrap();
        let (c, s) = (client.port(), server.port());
        for (bytes, uid, expected) in [
            (answer(2, 1, c, s, 1001), 1001, true),
            (answer(10, 1, c, s, 1001), 1001, true),
            (answer(2, 1, c, s, 1002), 1001, false),
            (answer(10, 1, c, s, 1002), 1001, false),
            // Closed by its owner: in the states of an end, with the user 0.
            (answer(2, 5, c, s, 0), 1001, false),
            (answer(2, 5, c, s, 0), 0, false),
            (answer(2, 6, c, s, 0), 0, false),
            (answer(2, 4, c, s, 1001), 1001, false),
            // A socket of the user that listens on the port of the client.
            (answer(2, 10, c, 0, 1001), 1001, false),
            // The server's own end, and another connection.
            (answer(2, 1, s, c, 1001), 1001, false),
            (answer(2, 1, c, s + 1, 1001), 1001, false),
        ] {
            let own = owned(&bytes, client, server, uid).unwrap();
            assert_eq!(own, expected, "{bytes:?}");
        }

        let own = answer(2, 1, c, s, 1001);
        for cut in [0, 5, 16, 83] {
            assert!(owned(&own[..cut], client, server, 1001).is_err(), "{cut}");
        }
        // `NLMSG_ERROR` with ENOENT, the answer for a connection that is gone.
        let mut none = 36u32.to_ne_bytes().to_vec();
        none.extend(2u16.to_ne_bytes());
        none.extend([0; 10]);
        none.extend((-2i32).to_ne_bytes());
        none.extend(question(client, server));
        let error = owned(&none, client, server, 1001).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }
}
