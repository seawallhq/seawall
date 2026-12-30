//! `scan`: the files of `/var/lib/dpkg/info` that say which package has a file, the diversions, and the
//! output of `dpkg --verify`.
//!
//! A path here is bytes, because a file can have any name but one with a line feed.

use super::ParseError;
use super::dpkg_status::valid_name;

const LIST: ParseError = ParseError("a file list of dpkg has an unexpected form");
const SUMS: ParseError = ParseError("a checksum list of dpkg has an unexpected form");
const DIVERSIONS: ParseError = ParseError("the diversions of dpkg have an unexpected form");
const VERIFY: ParseError = ParseError("dpkg --verify printed an unexpected form");

/// The package of the file `<package>.list` or `<package>:<architecture>.list`, as `dpkg` takes it:
/// with its architecture. `None` for a file with another name.
pub fn listed_package(file: &str) -> Option<&str> {
    file.strip_suffix(".list")
        .filter(|package| valid_listed_package(package))
}

/// Whether the word is a package as [`listed_package`] gives it.
pub(crate) fn valid_listed_package(word: &str) -> bool {
    match word.split_once(':') {
        Some((name, architecture)) => valid_name(name) && valid_name(architecture),
        None => valid_name(word),
    }
}

/// The paths of a `.list` file.
pub fn list_paths(text: &[u8]) -> Result<Vec<&[u8]>, ParseError> {
    lines(text)
        .map(|line| line.starts_with(b"/").then_some(line).ok_or(LIST))
        .collect()
}

/// The absolute paths of a `.md5sums` file, whose lines are `<32 hex digits>  <path without its first
/// slash>`.
pub fn summed_paths(text: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    lines(text)
        .map(|line| {
            let (sum, rest) = line.split_at_checked(32).ok_or(SUMS)?;
            let path = rest.strip_prefix(b"  ").ok_or(SUMS)?;
            if !sum.iter().all(u8::is_ascii_hexdigit) || path.is_empty() {
                return Err(SUMS);
            }
            let below = path.strip_prefix(b"./").or(path.strip_prefix(b"/"));
            let path = below.unwrap_or(path);
            Ok([b"/", path].concat())
        })
        .collect()
}

/// One diversion: dpkg puts the file that the packages other than `by` have at `from` to `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diversion<'a> {
    /// The path in the lists of the packages.
    pub from: &'a [u8],
    /// The new place.
    pub to: &'a [u8],
    /// The package that made it, and `None` for a local one.
    pub by: Option<&'a str>,
}

/// The diversions of `/var/lib/dpkg/diversions`: three lines each.
pub fn diversions(text: &[u8]) -> Result<Vec<Diversion<'_>>, ParseError> {
    let lines: Vec<&[u8]> = lines(text).collect();
    lines
        .chunks(3)
        .map(|three| {
            let &[from, to, by] = three else {
                return Err(DIVERSIONS);
            };
            let by = std::str::from_utf8(by).map_err(|_| DIVERSIONS)?;
            if !from.starts_with(b"/") || !to.starts_with(b"/") {
                return Err(DIVERSIONS);
            }
            let by = match by {
                ":" => None,
                name if valid_listed_package(name) => Some(name),
                _ => return Err(DIVERSIONS),
            };
            Ok(Diversion { from, to, by })
        })
        .collect()
}

/// What a line of `dpkg --verify` says about its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    /// The content is not the one of the package: a `5` in the third column.
    Content,
    /// Anything else, such as a file that is missing or that `dpkg` could not read.
    Other,
}

/// The output of `dpkg --verify <package>`: one line for each file that differs, and none for a file
/// without a checksum. A line is nine columns or `missing`, one column for a configuration file, and the
/// path. After the path of a missing file, dpkg can print the reason in brackets.
pub fn verified(output: &[u8]) -> Result<Vec<(Difference, &[u8])>, ParseError> {
    lines(output)
        .map(|line| {
            let (columns, rest) = line.split_at_checked(9).ok_or(VERIFY)?;
            let [b' ', b' ' | b'a'..=b'z', b' ', path @ ..] = rest else {
                return Err(VERIFY);
            };
            let missing = columns == b"missing  ";
            let known = |c: &u8| matches!(c, b'?' | b'.' | b'A'..=b'Z' | b'0'..=b'9');
            if !path.starts_with(b"/") || !(missing || columns.iter().all(known)) {
                return Err(VERIFY);
            }
            let content = !missing && columns[2] == b'5';
            let difference = if content {
                Difference::Content
            } else {
                Difference::Other
            };
            Ok((difference, path))
        })
        .collect()
}

/// The lines of a file, none for an empty one.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let lines = (!text.is_empty()).then(|| text.split(|&c| c == b'\n'));
    lines.into_iter().flatten()
}
