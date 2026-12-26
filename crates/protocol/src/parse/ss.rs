//! `listening`, first half: the output of `ss -Hltn`, as `ss_awk` of the shell helper reads it.
//! [`super::nft`] gives the second half for a port that listens beyond the loopback.
//! [`sockets`] reads the output of `ss -Hlntu --cgroup` for `listening_ports`, with the same address
//! rules.

use super::{ParseError, all_digits, cgroup, decimal, fields, lines};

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

/// The unit that opened a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The first unit of the control group.
    Unit(String),
    /// `ss` gave no control group, or one that is in no unit with a valid name.
    Unknown,
    /// `ss` knows the number of the control group and found no name for it. The group is gone, or its
    /// folder changed while `ss` looked for the names. Then a new run of `ss` can find it.
    Unreachable,
}

/// A listening socket of `ss -Hlntu --cgroup`.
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
    /// The unit that opened the socket.
    pub owner: Owner,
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

/// The owner in the rest of a line after the peer address. `ss` prints the path of the control group
/// raw, and an account chooses the names of the groups inside its own. So everything after the first
/// `cgroup:` is one path, whatever it holds.
fn owner(rest: &str) -> Owner {
    match rest.strip_prefix("cgroup:") {
        Some(path) if path.starts_with("unreachable:") => Owner::Unreachable,
        Some(path) if path.starts_with('/') => {
            let unit = cgroup::unit(path.trim_end_matches([' ', '\t']));
            unit.map_or(Owner::Unknown, |unit| Owner::Unit(unit.to_string()))
        }
        _ => Owner::Unknown,
    }
}

/// Reads the output of `ss -Hlntu --cgroup`, or of `ss -Hlntu`, where every owner is unknown. The name
/// of a control group cannot hold a line feed, so each line is one socket. A line of another form
/// ([`socket_start`]) is refused, and so is a socket whose address has another form than [`reach`]
/// reads.
pub fn sockets(ss_hlntu: &str) -> Result<Vec<Socket>, ParseError> {
    let mut out: Vec<Socket> = Vec::new();
    if ss_hlntu.trim_end_matches('\n').is_empty() {
        return Ok(out);
    }
    for line in lines(ss_hlntu) {
        let (protocol, rest) = socket_start(line).ok_or(SOCKETS)?;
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
            owner: owner(rest),
        });
    }
    Ok(out)
}
