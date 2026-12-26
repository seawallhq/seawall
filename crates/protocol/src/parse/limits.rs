//! `limits`: the hard limit of an item for `*` from `limits.conf` and the files of `limits.d`, as
//! `pam_limits` reads them.
//!
//! The helper hands the texts in reading order: the main file, then the files of `limits.d` by
//! name. A later line replaces an earlier one. A line for a user, a group or a range does not
//! count, because the fact is about every user.

use super::ParseError;

/// The items that `pam_limits` knows and that have a number. A line with any other item has no
/// effect, so the fact is `unset` for it.
const ITEMS: [&str; 19] = [
    "core",
    "cpu",
    "data",
    "fsize",
    "locks",
    "maxlogins",
    "maxsyslogins",
    "memlock",
    "msgqueue",
    "nice",
    "nofile",
    "nonewprivs",
    "nproc",
    "priority",
    "rss",
    "rtprio",
    "sigpending",
    "stack",
    "as",
];

/// The items whose line counts with any type, because the limit has no soft and hard value.
const ANY_TYPE: [&str; 3] = ["maxlogins", "maxsyslogins", "nonewprivs"];

/// The items for which `-1` is a number and no word means "no limit".
const NO_INFINITE_WORD: [&str; 3] = ["nice", "nonewprivs", "priority"];

/// The items that count logins. `pam_limits` counts them only for a limit above 0, and refuses every
/// login for 0, so a negative number is no limit.
const LOGINS: [&str; 2] = ["maxlogins", "maxsyslogins"];

/// The hard limit of `item` for `*`: a whole number, `unlimited`, or `unset` when no line sets it.
pub fn hard_limit<T: AsRef<str>>(item: &str, texts: &[T]) -> Result<String, ParseError> {
    let mut limit = None;
    if ITEMS.contains(&item) {
        for text in texts {
            for line in text.as_ref().split('\n') {
                if let Some(value) = line_limit(item, line)? {
                    limit = Some(value);
                }
            }
        }
    }
    Ok(limit.unwrap_or_else(|| "unset".to_string()))
}

/// The hard limit that one line sets for `*`, or `None` for a line that sets none.
fn line_limit(item: &str, line: &str) -> Result<Option<String>, ParseError> {
    let line = line.split('#').next().unwrap_or_default().trim();
    let mut rest = line;
    let mut words = [""; 3];
    for word in &mut words {
        let end = rest.find([' ', '\t']).unwrap_or(rest.len());
        *word = &rest[..end];
        rest = rest[end..].trim_start_matches([' ', '\t']);
    }
    let [domain, limit_type, name] = words;
    if domain != "*" || rest.is_empty() || !name.eq_ignore_ascii_case(item) {
        return Ok(None);
    }
    let limit_type = limit_type.to_ascii_lowercase();
    if !matches!(limit_type.as_str(), "hard" | "-") && !ANY_TYPE.contains(&item) {
        return Ok(None);
    }
    number(item, &rest.to_ascii_lowercase())
}

/// The value of a line: the leading number, as the C library reads it. A value that starts with
/// no number is not valid, and `pam_limits` ignores its line.
fn number(item: &str, value: &str) -> Result<Option<String>, ParseError> {
    if !NO_INFINITE_WORD.contains(&item) && matches!(value, "-1" | "-" | "unlimited" | "infinity") {
        return Ok(Some("unlimited".to_string()));
    }
    let (negative, digits) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value.strip_prefix('+').unwrap_or(value)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return Ok(None);
    }
    // The largest number is the kernel's own "no limit", and the C library stops at it.
    let number = digits[..end].parse::<u64>().unwrap_or(u64::MAX);
    match (negative, number) {
        (_, 0) => Ok(Some("0".to_string())),
        (false, u64::MAX) => Ok(Some("unlimited".to_string())),
        (false, n) => Ok(Some(n.to_string())),
        (true, _) if LOGINS.contains(&item) => Ok(Some("unlimited".to_string())),
        (true, n) if NO_INFINITE_WORD.contains(&item) => Ok(Some(format!("-{n}"))),
        (true, _) => Err(ParseError("a limit is a negative number")),
    }
}
