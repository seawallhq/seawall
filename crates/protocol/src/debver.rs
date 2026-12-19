//! Debian version order, as `deb-version(7)` gives it.

use std::cmp::Ordering;

/// A Debian version: `[epoch:]upstream[-revision]`. The epoch is a decimal, the upstream
/// version starts with a digit and holds letters, digits and `.+~-`, and the revision holds
/// letters, digits and `.+~`.
pub fn valid_debian_version(s: &str) -> bool {
    let (epoch, upstream, revision) = split_debian_version(s);
    let epoch_ok = epoch.is_none_or(|e| {
        !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) && e.parse::<u32>().is_ok()
    });
    let upstream_ok = upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && upstream
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b'-'));
    let revision_ok = revision.is_none_or(|r| {
        !r.is_empty()
            && r.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~'))
    });
    epoch_ok && upstream_ok && revision_ok
}

/// Splits a Debian version into the epoch (before the first `:`), the upstream version and the
/// revision (after the last `-`).
pub fn split_debian_version(s: &str) -> (Option<&str>, &str, Option<&str>) {
    let (epoch, rest) = match s.split_once(':') {
        Some((e, r)) => (Some(e), r),
        None => (None, s),
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((u, r)) => (u, Some(r)),
        None => (rest, None),
    };
    (epoch, upstream, revision)
}

/// Compares two valid Debian versions as `deb-version(7)` says: the epoch as a number, then the
/// upstream version, then the revision.
pub fn compare_debian_versions(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_debian_version(a);
    let (eb, ub, rb) = split_debian_version(b);
    let epoch = |e: Option<&str>| e.and_then(|e| e.parse::<u32>().ok()).unwrap_or(0);
    epoch(ea)
        .cmp(&epoch(eb))
        .then_with(|| compare_part(ua, ub))
        .then_with(|| compare_part(ra.unwrap_or(""), rb.unwrap_or("")))
}

/// The weight of a character outside a digit run: `~` before the end of the part, the end
/// before letters, and letters before every other character.
pub fn weight(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

/// Compares an upstream version or a revision with the dpkg ordering: in turn, a run of
/// non-digits by [`weight`], then a run of digits as a number.
pub fn compare_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let digit = |s: &[u8], k: usize| s.get(k).is_some_and(u8::is_ascii_digit);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let (wa, wb) = (weight(a.get(i).copied()), weight(b.get(j).copied()));
            if wa != wb {
                return wa.cmp(&wb);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_difference = Ordering::Equal;
        while digit(a, i) && digit(b, j) {
            if first_difference == Ordering::Equal {
                first_difference = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return Ordering::Greater;
        }
        if digit(b, j) {
            return Ordering::Less;
        }
        if first_difference != Ordering::Equal {
            return first_difference;
        }
    }
    Ordering::Equal
}
