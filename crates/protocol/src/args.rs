//! The forms of the helper's argument words. Each function checks one word and returns whether
//! it has its form. "The helper" of docs/designs/seawall.md gives the rules.

use std::fmt;

use crate::{GUARD_DELAY_SECONDS, PLAN_ID_MAX_LEN};

/// Why the words of a fact or a step type were refused. The message names the position of the
/// word and never the word itself, so that it fits one short stderr line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgError {
    /// The number of words is not the one that the fact or the step type takes.
    Count {
        /// The number of words that it takes.
        expected: usize,
        /// The number of words given.
        got: usize,
    },
    /// The word at `index`, counted from 1, does not have its form.
    Form {
        /// The position of the word, from 1.
        index: usize,
    },
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count { expected, got } => {
                let word = if *expected == 1 {
                    "argument"
                } else {
                    "arguments"
                };
                write!(f, "takes {expected} {word}, got {got}")
            }
            Self::Form { index } => write!(f, "argument {index} does not have its form"),
        }
    }
}

impl std::error::Error for ArgError {}

/// An account name: `^[a-z_][a-z0-9_-]{0,31}$`.
pub fn valid_account_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// A check id: `^[a-z0-9][a-z0-9-]{0,63}$`.
pub fn valid_check_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A port: a decimal from 1 to 65535 with no leading zero.
pub fn valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && !s.starts_with('0')
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|p| p <= 65_535)
}

/// A list of ports of `firewall_default_drop`: `-` for no port, or 1 to 64 ports of
/// [`valid_port`] separated by commas, with no empty entry and no blank.
pub fn valid_port_list(list: &str) -> bool {
    list == "-" || (list.split(',').count() <= 64 && list.split(',').all(valid_port))
}

/// A log file of `logfile_restrict`: `^/var/log/[A-Za-z0-9._/-]{1,200}$` without `..`, with no
/// empty and no `.` component, and with a last component that is not `wtmp`, `btmp` or `lastlog`.
///
/// Only the rules on the target itself are left to the helper's step: the file type, the open
/// with no-follow at every folder, and the number of hard links.
pub fn valid_log_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/var/log/") else {
        return false;
    };
    rest.len() <= 200
        && rest
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
        && !rest.contains("..")
        && rest.split('/').all(|part| !part.is_empty() && part != ".")
        && !matches!(rest.rsplit('/').next(), Some("wtmp" | "btmp" | "lastlog"))
}

/// A package name: `^[a-z0-9][a-z0-9+.-]+$`.
pub fn valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'+' || c == b'.' || c == b'-'
        })
}

/// A keyword of the SSH server's configuration, as `sshd -T` prints it: `^[a-z][a-z0-9]{1,40}$`.
pub fn valid_sshd_keyword(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=41).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// The suffixes of a unit name that the fact `unit` takes.
const UNIT_SUFFIXES: [&str; 6] = ["service", "socket", "timer", "mount", "path", "target"];

/// A unit name: `^[A-Za-z0-9@._:-]{1,128}\.(service|socket|timer|mount|path|target)$`, with no
/// `@` right before the suffix. Such a name, as `getty@.service`, is a template with no instance,
/// and `systemctl show` refuses it. A name can start with `-`, as the root mount `-.mount` does,
/// so a command gives it after `--`.
pub fn valid_unit_name(s: &str) -> bool {
    s.rsplit_once('.').is_some_and(|(name, suffix)| {
        UNIT_SUFFIXES.contains(&suffix)
            && (1..=128).contains(&name.len())
            && !name.ends_with('@')
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'.' | b'_' | b':' | b'-'))
    })
}

/// A value of `os_release`, also a distribution key of `detect.below`: `<id> <version>`, two
/// parts of `^[a-z0-9._-]+$` separated by one space.
pub fn valid_distribution(s: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            })
    };
    s.split_once(' ')
        .is_some_and(|(id, version)| part(id) && part(version))
}

/// A plan id: `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`. It never starts with `-` or a digit, so a guard
/// delay never passes as a plan id.
pub fn valid_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= PLAN_ID_MAX_LEN
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// Whether the word is the name of a Seawall firewall table: `seawall-<plan id>`.
pub fn valid_seawall_table(name: &str) -> bool {
    name.strip_prefix("seawall-").is_some_and(valid_plan_id)
}

/// An id of a table that a fact takes, such as a path id: `^[a-z][a-z0-9_]{0,63}$`. Every id of
/// such a table has this form, now and later.
pub fn valid_table_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// The form of a ruleset that `audit_ruleset` and `audit_ruleset_persisted` take:
/// `^[a-z][a-z0-9-]{0,63}$`. Every entry of the table `audit_rulesets` has this form, now and later.
pub fn valid_audit_ruleset(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The form of a key of `config_value`: `^[A-Za-z/$][A-Za-z0-9_./$-]{0,63}$`. Every key of the table
/// `config_keys` has this form, now and later.
pub fn valid_config_key(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first()
            .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'/' | b'$'))
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_./$-".contains(c))
}

/// The form of a PAM service that `pam_stack` takes: `^[a-z][a-z0-9_-]{0,63}$`. Every service of
/// the table `pam_services` has this form, now and later.
pub fn valid_pam_service(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// The last parts of the kernel settings that hold a secret: the key of TCP Fast Open, and the secret
/// behind the stable IPv6 addresses of an interface.
const SECRET_SYSCTLS: [&str; 2] = ["tcp_fastopen_key", "stable_secret"];

/// The key of a kernel setting: `^[a-z0-9_]+(\.[a-z0-9_-]+){1,6}$`, with a last part that is not
/// `tcp_fastopen_key` or `stable_secret`, the two settings that hold a secret.
pub fn valid_sysctl_key(s: &str) -> bool {
    let mut parts = 0;
    let plain = s.split('.').enumerate().all(|(i, part)| {
        parts = i + 1;
        !part.is_empty()
            && part.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || (c == b'-' && i > 0)
            })
    });
    let last = s.rsplit('.').next().unwrap_or_default();
    plain && (2..=7).contains(&parts) && !SECRET_SYSCTLS.contains(&last)
}

/// The name of a kernel module: `^[a-z0-9_-]{1,56}$`. A name can start with `-`, so a command gives
/// it after `--`.
pub fn valid_module_name(s: &str) -> bool {
    (1..=56).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// The form of a key of `apt_setting`: `^[A-Za-z][A-Za-z0-9:_-]{0,63}$`. Every key of the table
/// `apt_keys` has this form, now and later.
pub fn valid_apt_key(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'-'))
}

/// A guard delay: a decimal number of seconds in [`GUARD_DELAY_SECONDS`], 30 to 3600, with no
/// leading zero.
pub fn valid_guard_delay(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4
        && !s.starts_with('0')
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u64>()
            .is_ok_and(|d| GUARD_DELAY_SECONDS.contains(&d))
}

/// A decimal from `min` to `max` with no leading zero.
fn decimal_in(s: &str, min: u32, max: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 3 || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| (min..=max).contains(n))
}

/// Splits an entry at its first `/` into the address and the prefix length, which must be
/// from 1 to `max`.
fn split_prefix(entry: &str, max: u32) -> Option<(&str, u32)> {
    match entry.split_once('/') {
        None => Some((entry, max)),
        Some((address, prefix)) => Some((address, decimal_in(prefix, 1, max)?)),
    }
}

/// An IPv4 entry: four decimal octets with no leading zero, an optional prefix length from 1
/// to 32, and no host bit set past the prefix.
pub fn valid_ipv4_entry(entry: &str) -> bool {
    let Some((address, prefix)) = split_prefix(entry, 32) else {
        return false;
    };
    let octets: Vec<&str> = address.split('.').collect();
    if octets.len() != 4 {
        return false;
    }
    let mut value: u32 = 0;
    for octet in octets {
        let Some(n) = decimal_in(octet, 0, 255) else {
            return false;
        };
        value = value << 8 | n;
    }
    value.checked_shl(prefix).unwrap_or(0) == 0
}

/// The groups of one side of an IPv6 address, separated by single colons: 1 to 4 lower-case
/// hexadecimal digits each with no leading zero. An empty side has no group.
fn hextets(side: &str) -> Option<Vec<u16>> {
    if side.is_empty() {
        return Some(Vec::new());
    }
    let mut groups = Vec::new();
    for group in side.split(':') {
        let b = group.as_bytes();
        let form = !b.is_empty()
            && b.len() <= 4
            && (group == "0" || b[0] != b'0')
            && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !form || groups.len() == 8 {
            return None;
        }
        groups.push(u16::from_str_radix(group, 16).ok()?);
    }
    Some(groups)
}

/// An IPv6 entry: lower-case groups with at most one `::`, eight groups without it and at most
/// seven with it, no IPv4 tail, an optional prefix length from 1 to 128, and no host bit set
/// past the prefix.
pub fn valid_ipv6_entry(entry: &str) -> bool {
    let Some((address, prefix)) = split_prefix(entry, 128) else {
        return false;
    };
    if address.is_empty()
        || !address
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b':'))
    {
        return false;
    }
    let groups = match address.split_once("::") {
        Some((left, right)) => {
            let (Some(left), Some(right)) = (hextets(left), hextets(right)) else {
                return false;
            };
            if left.len() + right.len() > 7 {
                return false;
            }
            let mut groups = left;
            groups.resize(8 - right.len(), 0);
            groups.extend(right);
            groups
        }
        None => match hextets(address) {
            Some(groups) if groups.len() == 8 => groups,
            _ => return false,
        },
    };
    let value = groups.iter().fold(0u128, |v, &g| v << 16 | u128::from(g));
    value.checked_shl(prefix).unwrap_or(0) == 0
}

/// A list of allowed addresses: 1 to 16 IPv4 or IPv6 entries separated by commas, with no
/// empty entry and no blank.
pub fn valid_addresses(list: &str) -> bool {
    let entries: Vec<&str> = list.split(',').collect();
    !list.is_empty()
        && entries.len() <= 16
        && entries.iter().all(|e| {
            if e.contains(':') {
                valid_ipv6_entry(e)
            } else {
                valid_ipv4_entry(e)
            }
        })
}
