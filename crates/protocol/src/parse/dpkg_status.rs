//! The two facts on installed packages.
//!
//! [`package_version`] reads the output of
//! `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>`, one line per architecture, as
//! `fact_package_version` of the shell helper reads it. The `dpkg-query` exit 1, no package of that
//! name, stays with the helper: it means `not-installed`.
//!
//! [`package_versions`] reads dpkg's own files: `/var/lib/dpkg/status`, and the journal in
//! `/var/lib/dpkg/updates`, which alone holds the last states of a dpkg that was killed. In an
//! entry it checks the form of the lines, that no field of [`FIELDS`] is repeated, the characters
//! of the name, that the status has three words and a known third one, and that a version is there
//! when the state needs one, is not empty and has no blank inside. It does not check the other
//! rules of dpkg, such as the first two words of the status, the value of `Multi-Arch`, the epoch
//! and revision of a version, and the fields that a trigger state needs. So it can print an entry
//! that dpkg refuses.
//!
//! A version prints as the file has it, also with an epoch of zero, which `dpkg-query` leaves out.
//! The obsolete field `Revision`, which `dpkg-query` joins to the version, is not read.
//!
//! In three cases it refuses what `dpkg-query` accepts:
//!
//! *   a second entry of one name and architecture in the status file, in any state, where dpkg
//!     takes the later of some such entries
//! *   an entry with no `Status` field, which `dpkg-query` leaves out
//! *   a line of blanks inside a field, for which `dpkg-query` only warns

use std::collections::{BTreeMap, BTreeSet};

use super::{ParseError, fields, is_space, lines};
use crate::facts::{MAX_PACKAGES_OUTPUT, escape};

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

/// The states of a package that `package_versions` prints. dpkg has two more, `not-installed` and
/// `config-files`, for a package with no program on disk.
pub(crate) const STATES: [&str; 6] = [
    "installed",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
];

const LINE: ParseError = ParseError("a line of the package status has an unexpected form");
const REPEATED_FIELD: ParseError = ParseError("an entry of the package status repeats a field");
const NAME: ParseError =
    ParseError("an entry of the package status has no package name or one that dpkg refuses");
const STATUS: ParseError =
    ParseError("an entry of the package status has no status or an unknown one");
const VERSION: ParseError =
    ParseError("an entry of the package status has no version or one that dpkg refuses");
const REPEATED_PACKAGE: ParseError = ParseError("the package status repeats a package");
const NO_PACKAGE: ParseError = ParseError("the package status names no installed package");
/// The value is over the output limit: the reason that the helper gives for such a value.
const TOO_LONG: ParseError = ParseError("the value has an unexpected form");

/// The fields that the parser reads. An entry has each at most once, and any other is skipped.
const FIELDS: [&str; 6] = [
    "Package",
    "Status",
    "Architecture",
    "Multi-Arch",
    "Version",
    "Source",
];

/// What an entry says about a package on one architecture.
struct Package<'a> {
    /// Whether it has `Multi-Arch: same`, so that it can be installed for several architectures.
    same: bool,
    /// A state of [`STATES`], or `None` for `config-files`.
    state: Option<&'static str>,
    version: Option<&'a str>,
    /// The field `Source`, or an empty text.
    source: &'a str,
}

/// One entry of the status file or of the journal.
struct Entry<'a> {
    /// In lower case, as dpkg keeps it.
    name: String,
    /// As the fact prints it, `-` for none.
    architecture: String,
    /// Whether it has `Multi-Arch: same`.
    same: bool,
    /// `None` for `not-installed`.
    package: Option<Package<'a>>,
}

/// The packages by name and then by architecture. When a name has more than one architecture, each
/// has `Multi-Arch: same`.
type Packages<'a> = BTreeMap<String, BTreeMap<String, Package<'a>>>;

/// The fact's value: one line `<name> <architecture> <version> <source> <source version> <state>`
/// for each package in a state of [`STATES`], sorted by the bytes of the name and then of the
/// architecture.
///
/// `status` is the text of the status file, and `journal` the texts of the files of dpkg's journal
/// in their order. An entry of the journal takes the place of the entries of its package. When both
/// have `Multi-Arch: same`, it takes only the place of the one of its architecture.
///
/// The status file cannot repeat a name and architecture. It can repeat a name when every entry has
/// `Multi-Arch: same`. An entry in `not-installed` does not count for the second rule.
pub fn package_versions(status: &str, journal: &[String]) -> Result<String, ParseError> {
    let mut packages = Packages::new();
    let mut seen = BTreeSet::new();
    each_entry(status, |entry| {
        if !seen.insert((entry.name.clone(), entry.architecture.clone())) {
            return Err(REPEATED_PACKAGE);
        }
        let Some(package) = entry.package else {
            return Ok(());
        };
        let present = packages.entry(entry.name).or_default();
        let fits = present
            .values()
            .next()
            .is_none_or(|p| p.same && package.same);
        if !fits {
            return Err(REPEATED_PACKAGE);
        }
        present.insert(entry.architecture, package);
        Ok(())
    })?;
    for text in journal {
        each_entry(text, |entry| {
            let present = packages.entry(entry.name).or_default();
            if !(entry.same && present.values().next().is_some_and(|p| p.same)) {
                present.clear();
            }
            match entry.package {
                Some(package) => present.insert(entry.architecture, package),
                None => present.remove(&entry.architecture),
            };
            Ok(())
        })?;
    }
    let mut value = String::new();
    for (name, architectures) in &packages {
        for (architecture, package) in architectures {
            let Some(state) = package.state else {
                continue;
            };
            let (source, source_version) = source(name, package)?;
            let version = printed(package.version);
            if !value.is_empty() {
                value.push('\n');
            }
            value.push_str(&format!(
                "{name} {architecture} {version} {source} {source_version} {state}"
            ));
            if value.len() >= MAX_PACKAGES_OUTPUT {
                return Err(TOO_LONG);
            }
        }
    }
    if value.is_empty() {
        return Err(NO_PACKAGE);
    }
    Ok(value)
}

/// Whether the word is a package name as [`package_versions`] prints it: the characters that dpkg
/// takes, in lower case.
pub(crate) fn valid_name(word: &str) -> bool {
    let alphanumeric = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    word.bytes().next().is_some_and(alphanumeric)
        && word
            .bytes()
            .all(|c| alphanumeric(c) || matches!(c, b'-' | b'+' | b'.' | b'_'))
}

/// A version as one field, `-` for none.
fn printed(version: Option<&str>) -> String {
    version.map_or_else(|| "-".to_string(), |v| escape(v.as_bytes()))
}

/// The source package and its version, as the fields `source:Package` and `source:Version` of
/// `dpkg-query` give them. The name ends at the first space, and the version stands between the
/// first `(` and the next `)`. The package's own name and version stand in for a missing one. Unlike
/// there, a version keeps an epoch of zero, and the field `Revision` does not count.
fn source(name: &str, package: &Package<'_>) -> Result<(String, String), ParseError> {
    let text = package.source;
    let source = match text.split(' ').next() {
        None | Some("") => name.to_string(),
        Some(source) => escape(source.as_bytes()),
    };
    let Some((_, version)) = text.split_once('(') else {
        return Ok((source, printed(package.version)));
    };
    let version = version.split(')').next().unwrap_or_default();
    Ok((source, printed(Some(checked_version(version)?))))
}

/// A version without the blanks around it. dpkg refuses an empty one and one with a blank inside.
fn checked_version(text: &str) -> Result<&str, ParseError> {
    let version = text.trim_matches(is_space);
    if version.is_empty() || version.contains(is_space) {
        return Err(VERSION);
    }
    Ok(version)
}

/// Hands each entry of the text to `add`. An empty line ends an entry, and the blanks before the
/// next one are skipped. A field goes on over the lines that start with a blank. A line of blanks
/// among these is refused, although `dpkg-query` only warns. The text ends with a line feed: dpkg
/// refuses a file that is cut inside a line.
fn each_entry<'a>(
    text: &'a str,
    mut add: impl FnMut(Entry<'a>) -> Result<(), ParseError>,
) -> Result<(), ParseError> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(LINE);
    }
    let mut rest = text.trim_start_matches(is_space);
    while !rest.is_empty() {
        let mut values = [None; FIELDS.len()];
        while !rest.is_empty() && !rest.starts_with('\n') {
            let (field, after) = rest.split_at(field_end(rest)?);
            rest = after;
            let (name, value) = field.split_once(':').ok_or(LINE)?;
            let name = name.trim_end_matches(is_space);
            if name.is_empty() || name.contains(is_space) {
                return Err(LINE);
            }
            let known = FIELDS.iter().position(|f| f.eq_ignore_ascii_case(name));
            if let Some(i) = known
                && values[i].replace(value.trim_matches(is_space)).is_some()
            {
                return Err(REPEATED_FIELD);
            }
        }
        add(entry(values)?)?;
        rest = rest.trim_start_matches(is_space);
    }
    Ok(())
}

/// The length of the field at the start of the text, with its last line feed.
fn field_end(text: &str) -> Result<usize, ParseError> {
    let line_end = |from: usize| text[from..].find('\n').map_or(text.len(), |i| from + i + 1);
    let mut end = line_end(0);
    while text[end..].starts_with(|c| is_space(c) && c != '\n') {
        let next = line_end(end);
        if text[end..next].chars().all(is_space) {
            return Err(LINE);
        }
        end = next;
    }
    Ok(end)
}

/// The entry of these values of [`FIELDS`].
fn entry(values: [Option<&str>; FIELDS.len()]) -> Result<Entry<'_>, ParseError> {
    let [name, status, architecture, multi_arch, version, source] = values;
    let name = name.unwrap_or_default().to_ascii_lowercase();
    if !valid_name(&name) {
        return Err(NAME);
    }
    let words: Vec<&str> = status
        .unwrap_or_default()
        .split(is_space)
        .filter(|word| !word.is_empty())
        .collect();
    let [_, _, word] = words[..] else {
        return Err(STATUS);
    };
    let version = version.map(checked_version).transpose()?;
    let state = STATES.into_iter().find(|s| s.eq_ignore_ascii_case(word));
    let listed = match state {
        Some("half-installed") => true,
        Some(_) if version.is_none() => return Err(VERSION),
        Some(_) => true,
        None if word.eq_ignore_ascii_case("config-files") => true,
        None if word.eq_ignore_ascii_case("not-installed") => false,
        None => return Err(STATUS),
    };
    let same = multi_arch.is_some_and(|m| m.eq_ignore_ascii_case("same"));
    Ok(Entry {
        name,
        architecture: match architecture {
            None | Some("") => "-".to_string(),
            Some(architecture) => escape(architecture.as_bytes()),
        },
        same,
        package: listed.then(|| Package {
            same,
            state,
            version,
            source: source.unwrap_or_default(),
        }),
    })
}
