//! The user at the other end of a connection.
//!
//! On Linux, `/proc/net/tcp` names the owner of each connection of this machine, so the server can
//! refuse every other user before it reads a byte. macOS has no such list for a program without root
//! rights. There, only the code and the key protect.

#[cfg(any(target_os = "linux", test))]
use std::net::SocketAddrV4;
use std::net::TcpStream;

/// Whether the client's end of its connection belongs to `uid`, by one text in the form of
/// `/proc/net/tcp` or `/proc/net/tcp6`. `None` when the text has no entry of it.
///
/// Only an established connection counts: the system lists a connection that its owner has closed
/// with the user 0.
#[cfg(any(target_os = "linux", test))]
fn owned(table: &str, client: SocketAddrV4, server: SocketAddrV4, uid: u32) -> Option<bool> {
    const ESTABLISHED: &str = "01";
    // The kernel prints an address as numbers of 32 bits, in the byte order of the machine.
    let v4 = |a: SocketAddrV4| {
        let number = u32::from_ne_bytes(a.ip().octets());
        format!("{number:08X}:{:04X}", a.port())
    };
    let mapped = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
    let v6 = |a: SocketAddrV4| format!("{:016X}{mapped:08X}{}", 0, v4(a));
    let ends = [(v4(client), v4(server)), (v6(client), v6(server))];
    let mut entries = table.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (local, remote) = (fields.next()?, fields.next()?);
        if !ends.iter().any(|(l, r)| l == local && r == remote) {
            return None;
        }
        let state = fields.next()?;
        let owner = fields.nth(3)?;
        // A line that is cut in the middle of the number has no field after it.
        fields.next()?;
        Some(state == ESTABLISHED && owner.parse() == Ok(uid))
    });
    let first = entries.next()?;
    Some(first && entries.all(|own| own))
}

#[cfg(target_os = "linux")]
mod system {
    use std::io::{self, ErrorKind};
    use std::net::{SocketAddr, SocketAddrV4, TcpStream};
    use std::thread;
    use std::time::Duration;

    /// The pause before the second look for an entry that was not there. Connections that come and
    /// go while the kernel writes the list can hide one.
    const SECOND_LOOK: Duration = Duration::from_millis(50);

    /// Reads both lists. A machine without IPv6 has no second one.
    fn tables() -> io::Result<[String; 2]> {
        let v6 = match std::fs::read_to_string("/proc/net/tcp6") {
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            other => other?,
        };
        Ok([std::fs::read_to_string("/proc/net/tcp")?, v6])
    }

    pub(crate) fn readable() -> io::Result<()> {
        tables().map(|_| ())
    }

    pub(crate) fn is_own(stream: &TcpStream, uid: u32) -> bool {
        let (Ok(SocketAddr::V4(client)), Ok(SocketAddr::V4(server))) =
            (stream.peer_addr(), stream.local_addr())
        else {
            return false;
        };
        if let Some(own) = look(client, server, uid) {
            return own;
        }
        // Only a client that is still there is worth the wait. Otherwise another user could make
        // the program sleep with connections that it closes again.
        if !still_there(stream) {
            return false;
        }
        thread::sleep(SECOND_LOOK);
        look(client, server, uid) == Some(true)
    }

    /// One look at both lists. A list that cannot be read is a no.
    fn look(client: SocketAddrV4, server: SocketAddrV4, uid: u32) -> Option<bool> {
        let Ok(tables) = tables() else {
            return Some(false);
        };
        tables
            .iter()
            .find_map(|table| super::owned(table, client, server, uid))
    }

    /// Whether the client has neither closed nor reset the connection. Bytes that came before a
    /// reset are still there to read, so the pending error has to be asked for.
    fn still_there(stream: &TcpStream) -> bool {
        if stream.set_nonblocking(true).is_err() {
            return false;
        }
        let open = match stream.peek(&mut [0]) {
            Ok(read) => read > 0,
            Err(e) => e.kind() == ErrorKind::WouldBlock,
        };
        open && matches!(stream.take_error(), Ok(None)) && stream.set_nonblocking(false).is_ok()
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use std::io;
    use std::net::TcpStream;

    pub(crate) fn readable() -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn is_own(_: &TcpStream, _: u32) -> bool {
        true
    }
}

/// Whether this system can say who is at the other end of a connection. On a system that never can,
/// such as macOS, this is no error.
pub(crate) fn readable() -> std::io::Result<()> {
    system::readable()
}

/// Whether the client of `stream` belongs to the user `uid`. Always yes on a system that cannot say
/// it.
pub(crate) fn is_own(stream: &TcpStream, uid: u32) -> bool {
    system::is_own(stream, uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                        retrnsmt   uid  timeout inode\n";

    /// One line of a list, as Linux prints it on a machine with the low byte first.
    fn line(local: &str, remote: &str, state: &str, uid: u32) -> String {
        format!(
            "   7: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 \
             4711 1 0000000000000000 20 4 30 10 -1\n"
        )
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn only_an_established_connection_of_the_user_counts() {
        let client = "127.0.0.1:42162".parse().unwrap();
        let server = "127.0.0.1:39425".parse().unwrap();
        let (c, s) = ("0100007F:A4B2", "0100007F:9A01");
        let c6 = "0000000000000000FFFF00000100007F:A4B2";
        let s6 = "0000000000000000FFFF00000100007F:9A01";
        let own = line(c, s, "01", 1001);
        // The server's own end of the same connection, which belongs to the user of the program.
        let server_end = line(s, c, "01", 1001);
        for (lines, expected) in [
            (own.clone(), Some(true)),
            (server_end.clone(), None),
            (format!("{server_end}{own}"), Some(true)),
            (
                format!("{server_end}{}", line(c, s, "01", 1002)),
                Some(false),
            ),
            (
                format!("{}{own}", line("0100007F:A4B3", s, "01", 1002)),
                Some(true),
            ),
            (line(c, s, "05", 0), Some(false)),
            (line(c, s, "06", 1001), Some(false)),
            (format!("{own}{}", line(c, s, "05", 0)), Some(false)),
            (line(c, "0100007F:9A02", "01", 1001), None),
            (line(c, "0200007F:9A01", "01", 1001), None),
            (line(c6, s6, "01", 1001), Some(true)),
            (line(c6, s6, "01", 1002), Some(false)),
            (String::new(), None),
            (own[..own.find("1001").unwrap() + 4].to_string(), None),
            (own[..20].to_string(), None),
        ] {
            let table = format!("{HEAD}{lines}");
            assert_eq!(owned(&table, client, server, 1001), expected, "{table}");
        }
        let closed = format!("{HEAD}{}", line(c, s, "05", 0));
        assert_eq!(owned(&closed, client, server, 0), Some(false), "root");
    }
}
