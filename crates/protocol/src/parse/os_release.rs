//! `os_release`: `/etc/os-release`, as `os_release_awk` and `fact_os_release` of the shell
//! helper read it.

use super::{ParseError, lines};

/// The two keys of `/etc/os-release` that the fact prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsRelease {
    /// The value of `ID`, such as `debian`.
    pub id: String,
    /// The value of `VERSION_ID`, such as `13`.
    pub version_id: String,
}

impl OsRelease {
    /// The fact's value: `<id> <version_id>`.
    pub fn value(&self) -> String {
        format!("{} {}", self.id, self.version_id)
    }
}

/// Removes one pair of matching double or single quotes.
fn unquote(v: &str) -> &str {
    let b = v.as_bytes();
    let n = b.len();
    if n >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[n - 1] == b[0] {
        &v[1..n - 1]
    } else {
        v
    }
}

/// The form of each value: `^[a-z0-9._-]+$`.
fn valid_value(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// The `ID` of the text of `/etc/os-release` alone, for a system with no `VERSION_ID`, such as Debian
/// testing. It takes the lines that [`parse`] takes. `None` when there is no such line, more than one,
/// or a value of another form.
pub fn id(text: &str) -> Option<&str> {
    let mut ids = lines(text).filter_map(|line| line.strip_prefix("ID="));
    let id = unquote(ids.next()?);
    (ids.next().is_none() && valid_value(id)).then_some(id)
}

/// The `VERSION_CODENAME` of the text of `/etc/os-release`, such as `trixie`. `None` when there is no such
/// line, more than one, or a value of another form.
pub fn codename(text: &str) -> Option<&str> {
    let mut names = lines(text).filter_map(|line| line.strip_prefix("VERSION_CODENAME="));
    let name = unquote(names.next()?);
    (names.next().is_none() && valid_value(name)).then_some(name)
}

/// Reads the text of `/etc/os-release`. A line that is blank or starts with `#` after blanks and
/// tabs is skipped. A key counts only when it starts the line: `ID=` and `VERSION_ID=`, so
/// `ID_LIKE=`, `VERSION=` and a key after a blank are skipped. One pair of matching quotes is
/// removed. The errors come in the shell's order: no `ID` line, no `VERSION_ID` line, a key more
/// than once, a value of another form.
pub fn parse(text: &str) -> Result<OsRelease, ParseError> {
    let mut ids = 0;
    let mut versions = 0;
    let mut bad = false;
    let mut id = "";
    let mut version_id = "";
    for line in lines(text) {
        let rest = line.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        if let Some(v) = line.strip_prefix("ID=") {
            ids += 1;
            id = unquote(v);
            bad |= !valid_value(id);
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            versions += 1;
            version_id = unquote(v);
            bad |= !valid_value(version_id);
        }
    }
    if ids == 0 {
        return Err(ParseError("/etc/os-release: no ID line"));
    }
    if versions == 0 {
        return Err(ParseError("/etc/os-release: no VERSION_ID line"));
    }
    if ids > 1 || versions > 1 {
        return Err(ParseError(
            "/etc/os-release: ID or VERSION_ID appears more than once",
        ));
    }
    if bad {
        return Err(ParseError(
            "/etc/os-release: ID or VERSION_ID is not of the form ^[a-z0-9._-]+$",
        ));
    }
    Ok(OsRelease {
        id: id.to_string(),
        version_id: version_id.to_string(),
    })
}
