//! `listening`, first half: the output of `ss -Hltn`, as `ss_awk` of the shell helper reads it.
//! [`super::nft`] gives the second half for a port that listens beyond the loopback.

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

/// Reads the output of `ss -Hltn` for `port`. A line with fewer than 5 fields is refused. Field 4,
/// the local address, is split at its last `:`, which must not be its first character. The port
/// part must be all digits and is compared as a number, so `0022` is 22. An interface suffix
/// (`127.0.0.53%lo`, `[fe80::1]%eth0`, `[fe80::1%eth0]`) is cut. `*` serves both families. A
/// dotted IPv4 address is local when it starts with `127.`. A bracketed IPv6 address of
/// `[0-9a-f:.]` with a `:` is local when it is `::1` or `::ffff:127.x.y.z`, and `::` and an
/// IPv4-mapped address serve both families. Any other address is refused.
pub fn listening(ss_hltn: &str, port: u16) -> Result<Listening, ParseError> {
    let (mut found, mut n4, mut n6) = (false, false, false);
    for line in lines(ss_hltn) {
        let f = fields(line);
        if f.len() < 5 {
            return Err(FORM);
        }
        let la = f[3];
        let k = match la.rfind(':') {
            Some(k) if k >= 1 => k,
            _ => return Err(FORM),
        };
        let (mut a, pt) = (la[..k].to_string(), &la[k + 1..]);
        if !all_digits(pt) {
            return Err(FORM);
        }
        if decimal(pt) != u64::from(port) {
            continue;
        }
        found = true;
        if let Some(p) = a.find('%') {
            a = if a.starts_with('[') && a[p..].contains(']') {
                format!("{}]", &a[..p])
            } else {
                a[..p].to_string()
            };
        }
        if a == "*" {
            n4 = true;
            n6 = true;
            continue;
        }
        if !a.starts_with('[') {
            if !dotted(&a) {
                return Err(FORM);
            }
            if !a.starts_with("127.") {
                n4 = true;
            }
            continue;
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
            continue;
        }
        if let Some(v4) = inner.strip_prefix("::ffff:")
            && dotted(v4)
        {
            if v4.starts_with("127.") {
                continue;
            }
            // An IPv4-mapped address serves both families, to be safe.
            n4 = true;
            n6 = true;
            continue;
        }
        if inner == "::" {
            n4 = true;
            n6 = true;
            continue;
        }
        n6 = true;
    }
    Ok(if n4 || n6 {
        Listening::NonLocal { v4: n4, v6: n6 }
    } else if found {
        Listening::LocalOnly
    } else {
        Listening::NotListening
    })
}
