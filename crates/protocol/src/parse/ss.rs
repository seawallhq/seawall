//! `listening`, first half: the output of `ss -Hltn`, as `ss_awk` of the shell helper reads it.
//! [`super::nft`] gives the second half for a port that listens beyond the loopback.
//! [`sockets`] reads the output of `ss -Hlntup` for `listening_ports`, with the same address rules.

use super::{ParseError, all_digits, decimal, fields, lines};

/// Who can reach the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listening {
    /// No socket listens on the port.
    NotListening,
    /// Every socket on the port listens on a loopback address.
    LocalOnly,
    /// A socket listens beyond the loopback, for IPv4, IPv6 or both. At least one is true.
    NonLocal {
        /// An IPv4 address, `*`, `::` or an IPv4-mapped address.
        v4: bool,
        /// An IPv6 address, `*`, `::` or an IPv4-mapped address.
        v6: bool,
    },
}

const FORM: ParseError = ParseError("ss printed a local address of an unexpected form");

/// `^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`
fn dotted(a: &str) -> bool {
    let parts: Vec<&str> = a.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| all_digits(p))
}

/// The port of a local address and its address part, split at its last `:`, which must not be its
/// first character. The port must be all digits.
fn split_port(local: &str) -> Result<(&str, u64), ParseError> {
    match local.rfind(':') {
        Some(k) if k >= 1 && all_digits(&local[k + 1..]) => {
            Ok((&local[..k], decimal(&local[k + 1..])))
        }
        _ => Err(FORM),
    }
}

/// What a local address serves.
struct Reach {
    /// The address is a loopback address.
    local: bool,
    v4: bool,
    v6: bool,
}

/// The address families of the address, and whether it is a loopback address. An interface suffix
/// (`127.0.0.53%lo`, `[fe80::1]%eth0`, `[fe80::1%eth0]`) is cut. `*` serves both families. A dotted IPv4 address is local when it
/// starts with `127.`. A bracketed IPv6 address of `[0-9a-f:.]` with a `:` is local when it is
/// `::1` or `::ffff:127.x.y.z`, and `::` and an IPv4-mapped address serve both families. Any
/// other address is refused.
fn reach(address: &str) -> Result<Reach, ParseError> {
    let serves = |local, v4, v6| Ok(Reach { local, v4, v6 });
    let mut a = address.to_string();
    if let Some(p) = a.find('%') {
        a = if a.starts_with('[') && a[p..].contains(']') {
            format!("{}]", &a[..p])
        } else {
            a[..p].to_string()
        };
    }
    if a == "*" {
        return serves(false, true, true);
    }
    if !a.starts_with('[') {
        if !dotted(&a) {
            return Err(FORM);
        }
        return serves(a.starts_with("127."), true, false);
    }
    if a.len() < 2 || !a.ends_with(']') {
        return Err(FORM);
    }
    let inner = a[1..a.len() - 1].to_ascii_lowercase();
    if inner.is_empty()
        || !inner
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'))
        || !inner.contains(':')
    {
        return Err(FORM);
    }
    if inner == "::1" {
        return serves(true, false, true);
    }
    if let Some(v4) = inner.strip_prefix("::ffff:")
        && dotted(v4)
    {
        // An IPv4-mapped address serves both families, to be safe.
        return serves(v4.starts_with("127."), true, true);
    }
    serves(false, inner == "::", true)
}

/// Reads the output of `ss -Hltn` for `port`. A line with fewer than 5 fields is refused. Field 4,
/// the local address, is split at its last `:`, and the port part is compared as a number, so
/// `0022` is 22. [`reach`] gives the families of the address.
pub fn listening(ss_hltn: &str, port: u16) -> Result<Listening, ParseError> {
    let (mut found, mut n4, mut n6) = (false, false, false);
    for line in lines(ss_hltn) {
        let f = fields(line);
        if f.len() < 5 {
            return Err(FORM);
        }
        let (address, number) = split_port(f[3])?;
        if number != u64::from(port) {
            continue;
        }
        found = true;
        let reach = reach(address)?;
        n4 |= !reach.local && reach.v4;
        n6 |= !reach.local && reach.v6;
    }
    Ok(if n4 || n6 {
        Listening::NonLocal { v4: n4, v6: n6 }
    } else if found {
        Listening::LocalOnly
    } else {
        Listening::NotListening
    })
}

/// A listening socket of `ss -Hlntup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// The local port.
    pub port: u16,
    /// The address is a loopback address.
    pub local: bool,
    /// The socket can take IPv4 packets. An address that can serve both families counts for both.
    pub v4: bool,
    /// The socket can take IPv6 packets.
    pub v6: bool,
    /// The processes that hold the socket, sorted and with no repeat. Empty when `ss` names none
    /// or names them in a form that cannot be read for certain.
    pub pids: Vec<u32>,
}

const SOCKETS: ParseError = ParseError("ss printed a socket of an unexpected form");

/// Cuts a run of characters other than blanks, and the blanks after it.
fn word(s: &str) -> (&str, &str) {
    let end = s.find([' ', '\t']).unwrap_or(s.len());
    (&s[..end], s[end..].trim_start_matches([' ', '\t']))
}

/// The protocol and the rest of a line that starts a socket: `tcp LISTEN` or `udp UNCONN`, then
/// two numbers, with one or more blanks after each of the four words.
fn socket_start(line: &str) -> Option<(&'static str, &str)> {
    let mut rest = line;
    let mut start = [""; 4];
    for part in &mut start {
        let (head, tail) = word(rest);
        if head.len() == rest.len() {
            return None;
        }
        (*part, rest) = (head, tail);
    }
    let protocol = match (start[0], start[1]) {
        ("tcp", "LISTEN") => "tcp",
        ("udp", "UNCONN") => "udp",
        _ => return None,
    };
    (all_digits(start[2]) && all_digits(start[3])).then_some((protocol, rest))
}

/// The processes of `users:(("<name>",pid=<digits>,fd=<digits>),...)`. `ss` prints a process name
/// raw, and a process chooses its own name. So a name that is empty or holds a double quote, or
/// any other text, gives none, and a name cannot claim the pid of another process.
fn users(text: &str) -> Option<Vec<u32>> {
    let mut rest = text.strip_prefix("users:(")?.strip_suffix(')')?;
    let mut pids = Vec::new();
    loop {
        let (name, tail) = rest.strip_prefix("(\"")?.split_once('"')?;
        let (pid, tail) = tail.strip_prefix(",pid=")?.split_once(',')?;
        let (fd, tail) = tail.strip_prefix("fd=")?.split_once(')')?;
        if name.is_empty() || !all_digits(pid) || !all_digits(fd) {
            return None;
        }
        pids.push(pid.parse().ok()?);
        if tail.is_empty() {
            break;
        }
        rest = tail.strip_prefix(',')?;
    }
    pids.sort_unstable();
    pids.dedup();
    Some(pids)
}

/// Reads the output of `ss -Hlntup`. A process name can hold a line feed. A line that is not the
/// start of a socket ([`socket_start`]) is then the rest of the line before it, and that socket
/// has no pids. The start has 15 bytes or more, and the line feed before it makes 16. A name has
/// at most 15 bytes, so it cannot forge a socket. A first line of another form is refused, and so
/// is a socket whose address has another form than [`reach`] reads.
pub fn sockets(ss_hlntup: &str) -> Result<Vec<Socket>, ParseError> {
    let mut out: Vec<Socket> = Vec::new();
    if ss_hlntup.trim_end_matches('\n').is_empty() {
        return Ok(out);
    }
    for line in lines(ss_hlntup) {
        let Some((protocol, rest)) = socket_start(line) else {
            out.last_mut().ok_or(SOCKETS)?.pids.clear();
            continue;
        };
        let (local, rest) = word(rest);
        let (peer, rest) = word(rest);
        if peer.is_empty() {
            return Err(SOCKETS);
        }
        let (address, port) = split_port(local)?;
        let Reach { local, v4, v6 } = reach(address)?;
        out.push(Socket {
            protocol,
            port: u16::try_from(port)
                .ok()
                .filter(|p| *p != 0)
                .ok_or(SOCKETS)?,
            local,
            v4,
            v6,
            pids: users(rest.trim_end_matches([' ', '\t'])).unwrap_or_default(),
        });
    }
    Ok(out)
}
