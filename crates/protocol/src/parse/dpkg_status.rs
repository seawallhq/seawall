//! `package_version`: the output of
//! `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>`, one line per architecture, as
//! `fact_package_version` of the shell helper reads it. The module is named after the
//! `db:Status-Status` field it reads. It does not parse `/var/lib/dpkg/status`.
//!
//! The `dpkg-query` exit 1, no package of that name, stays with the helper: it means
//! `not-installed`.

use super::{ParseError, fields, lines};

/// The fact's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageVersion {
    /// The version that every installed architecture has.
    Installed(String),
    /// No line in a state that counts as installed.
    NotInstalled,
}

impl PackageVersion {
    /// The fact's value: the version, or `not-installed`.
    pub fn value(&self) -> &str {
        match self {
            Self::Installed(v) => v,
            Self::NotInstalled => "not-installed",
        }
    }
}

const STATE: ParseError =
    ParseError("the package is in a state other than installed, not installed or config files");
const FORM: ParseError = ParseError("the installed versions differ or have an unexpected form");

/// Reads the output of `dpkg-query`. An empty line is skipped. The states that have the package's
/// files on disk count as installed: `installed`, `triggers-pending`, `triggers-awaited`,
/// `half-configured` and `unpacked`. Their lines must have 2 fields and one version for all of
/// them. `not-installed` and `config-files` lines are skipped. Any other state, such as
/// `half-installed`, is refused. A version with a character outside `[A-Za-z0-9.+~:-]` is refused.
pub fn package_version(dpkg_query: &str) -> Result<PackageVersion, ParseError> {
    let mut version: Option<&str> = None;
    for line in lines(dpkg_query) {
        let f = fields(line);
        match f.first().copied() {
            None => continue,
            Some(
                "installed" | "triggers-pending" | "triggers-awaited" | "half-configured"
                | "unpacked",
            ) => {
                if f.len() != 2 || version.is_some_and(|v| v != f[1]) {
                    return Err(FORM);
                }
                version = Some(f[1]);
            }
            Some("not-installed" | "config-files") => {}
            Some(_) => return Err(STATE),
        }
    }
    let Some(v) = version else {
        return Ok(PackageVersion::NotInstalled);
    };
    // The awk program prints the version, or one of the words state, error and not-installed, and
    // the shell reads the word. A version that is one of those words reads as the word, as there.
    match v {
        "state" => return Err(STATE),
        "error" => return Err(FORM),
        "not-installed" => return Ok(PackageVersion::NotInstalled),
        _ => {}
    }
    if !v
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b':' | b'-'))
    {
        return Err(FORM);
    }
    Ok(PackageVersion::Installed(v.to_string()))
}
