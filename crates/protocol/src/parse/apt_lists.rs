//! `package_origins`: whether a package list of the release has each installed package.
//!
//! dpkg keeps no origin of a package, so the lists that APT fetched say it. In `/var/lib/apt/lists`, each
//! archive has a file `<prefix>InRelease` or `<prefix>Release`, which names the archive, and its lists
//! `<prefix>..._Packages`. [`is_of_release`] says which archives belong to the release, [`lists`] which
//! files to read, and [`Origins`] reads them as a stream, because they can have hundreds of megabytes.
//!
//! Every doubt gives `other` or an error, never `distribution`: a line that is cut, an entry that repeats
//! a field, a list with no known archive.

use std::collections::HashMap;

use super::{ParseError, lines};
use crate::facts::escape;

/// The origin of a package whose version is in a list of the release.
pub const DISTRIBUTION: &str = "distribution";
const OTHER: &str = "other";
/// The words of the last field of `package_origins`.
pub(crate) const ORIGINS: [&str; 2] = [DISTRIBUTION, OTHER];

/// The endings that APT gives a compressed list. A name with another ending is no list, such as
/// `_Packages.diff_Index`, the index of the patches that APT keeps beside a whole list.
const COMPRESSED: [&str; 6] = [".gz", ".xz", ".lz4", ".bz2", ".zst", ".lzma"];

/// The most bytes of a line that count. The fields that the reader takes are far shorter.
const MAX_LINE: usize = 4096;

const NO_LIST: ParseError = ParseError("there is no package list of the release");
const ONLY_COMPRESSED: ParseError =
    ParseError("a package list of the release is there only compressed");

/// The field of a `Release` file that names the suite in an archive with this `Origin`, and the endings
/// after the codename of the suites that belong to the release. Backports, proposed updates and every
/// other archive are not here, because the security data says nothing about their packages.
fn suites(origin: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match origin {
        // `Suite` of Debian is a word that moves, such as `stable`.
        "Debian" => ("Codename", &["", "-updates", "-security"]),
        // `Codename` of Ubuntu is the same in every suite, also in backports.
        "Ubuntu" => ("Suite", &["", "-updates", "-security"]),
        "UbuntuESM" => ("Suite", &["-infra-security", "-infra-updates"]),
        "UbuntuESMApps" => ("Suite", &["-apps-security", "-apps-updates"]),
        "UbuntuFIPSUpdates" => ("Suite", &["-updates"]),
        "UbuntuRealtimeKernel" => ("Suite", &[""]),
        _ => return None,
    })
}

/// The value of a field of a `Release` file. `None` when it is missing or there more than once.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut values = lines(text).filter_map(|line| line.strip_prefix(name)?.strip_prefix(": "));
    let value = values.next()?;
    values.next().is_none().then(|| value.trim_end())
}

/// Whether the text of an `InRelease` or `Release` file is that of an archive of the release with this
/// codename.
pub fn is_of_release(text: &str, codename: &str) -> bool {
    let known = field(text, "Origin").and_then(suites);
    known.is_some_and(|(name, endings)| {
        field(text, name)
            .and_then(|suite| suite.strip_prefix(codename))
            .is_some_and(|ending| endings.contains(&ending))
    })
}

/// The prefix of the lists of the archive that a file `InRelease` or `Release` describes, with the `_` at
/// its end. `None` for another file.
pub fn release_prefix(name: &str) -> Option<&str> {
    let prefix = name
        .strip_suffix("InRelease")
        .or_else(|| name.strip_suffix("Release"))?;
    prefix.ends_with('_').then_some(prefix)
}

/// The names of the package lists of the release among the names of the folder. `archives` has the prefix
/// of each archive and whether it belongs to the release. A list belongs to the longest prefix that fits.
///
/// It is an error when there is no list, or when one is there only compressed: a package that only that
/// list has would look like one from another archive.
pub fn lists<'a>(
    names: &'a [String],
    archives: &[(&str, bool)],
) -> Result<Vec<&'a str>, ParseError> {
    let of_release = |name: &str| {
        let fits = || archives.iter().filter(|(p, _)| name.starts_with(p));
        let longest = fits().map(|(p, _)| p.len()).max();
        // Two files can describe one archive. Both must agree.
        longest.is_some_and(|n| fits().filter(|(p, _)| p.len() == n).all(|(_, of)| *of))
    };
    let mut found = Vec::new();
    for name in names {
        let plain = COMPRESSED.iter().find_map(|end| name.strip_suffix(end));
        let list = plain.unwrap_or(name);
        if !list.ends_with("_Packages") || !of_release(list) {
            continue;
        }
        if plain.is_none() {
            found.push(name.as_str());
        } else if !names.iter().any(|name| name == list) {
            return Err(ONLY_COMPRESSED);
        }
    }
    if found.is_empty() {
        return Err(NO_LIST);
    }
    Ok(found)
}

/// The fields of an entry that name a package.
const FIELDS: [&str; 3] = ["Package", "Architecture", "Version"];

/// The installed packages, and which of them a list of the release has. It takes the lists piece by
/// piece and keeps no more of them than one line and the three fields of one entry.
pub struct Origins<'a> {
    /// The name, the architecture and the version of each line of `package_versions`, and whether a list
    /// has them.
    packages: Vec<([&'a str; 3], bool)>,
    /// The places in `packages` of each name.
    by_name: HashMap<&'a str, Vec<usize>>,
    /// The start of a line that goes on in the next piece, at most [`MAX_LINE`] bytes.
    start: Vec<u8>,
    /// Whether a line has begun in an earlier piece.
    in_line: bool,
    /// The values of [`FIELDS`] in the present entry.
    entry: [Option<Vec<u8>>; 3],
    /// Whether the present entry repeats a field or has one that is too long.
    bad: bool,
}

impl<'a> Origins<'a> {
    /// The packages of a value of `package_versions`.
    pub fn new(package_versions: &'a str) -> Self {
        let mut packages = Vec::new();
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for line in package_versions.split('\n') {
            let mut fields = line.split(' ');
            let mut next = || fields.next().unwrap_or_default();
            let package = [next(), next(), next()];
            by_name.entry(package[0]).or_default().push(packages.len());
            packages.push((package, false));
        }
        Self {
            packages,
            by_name,
            start: Vec::new(),
            in_line: false,
            entry: [None, None, None],
            bad: false,
        }
    }

    /// Reads the next piece of a list.
    pub fn read(&mut self, mut piece: &[u8]) {
        while let Some(end) = piece.iter().position(|b| *b == b'\n') {
            let (line, rest) = piece.split_at(end);
            piece = &rest[1..];
            if self.in_line {
                self.keep(line);
                let start = std::mem::take(&mut self.start);
                self.line(&start);
                self.start = start;
                self.start.clear();
                self.in_line = false;
            } else {
                self.line(line);
            }
        }
        if !piece.is_empty() {
            self.keep(piece);
        }
    }

    /// Ends a list. A line without its line feed is cut, so its entry does not count.
    pub fn end_of_list(&mut self) {
        self.bad |= self.in_line;
        self.start.clear();
        self.in_line = false;
        self.end_of_entry();
    }

    /// The fact's value.
    pub fn value(&self) -> String {
        let line = |([name, architecture, version], found): &([&str; 3], bool)| {
            let origin = if *found { DISTRIBUTION } else { OTHER };
            format!("{name} {architecture} {version} {origin}")
        };
        let lines: Vec<String> = self.packages.iter().map(line).collect();
        lines.join("\n")
    }

    /// Adds to the start of a line, up to one byte over the limit, so that a longer one can be told.
    fn keep(&mut self, bytes: &[u8]) {
        self.in_line = true;
        let room = (MAX_LINE + 1).saturating_sub(self.start.len());
        self.start.extend(&bytes[..bytes.len().min(room)]);
    }

    fn line(&mut self, line: &[u8]) {
        // Most lines are of other fields, so the first byte decides about them.
        match line.first() {
            None => self.end_of_entry(),
            Some(b'P' | b'p' | b'A' | b'a' | b'V' | b'v') => {
                let Some(colon) = line.iter().position(|b| *b == b':') else {
                    return;
                };
                let known = |name: &&str| name.as_bytes().eq_ignore_ascii_case(&line[..colon]);
                let Some(i) = FIELDS.iter().position(known) else {
                    return;
                };
                self.bad |= self.entry[i].is_some() || line.len() > MAX_LINE;
                let value = &line[colon + 1..line.len().min(MAX_LINE)];
                self.entry[i] = Some(value.trim_ascii().to_vec());
            }
            Some(_) => {}
        }
    }

    fn end_of_entry(&mut self) {
        let entry = std::mem::take(&mut self.entry);
        if std::mem::take(&mut self.bad) {
            return;
        }
        let [Some(name), Some(architecture), Some(version)] = entry else {
            return;
        };
        let places = std::str::from_utf8(&name)
            .ok()
            .and_then(|name| self.by_name.get(name));
        for place in places.into_iter().flatten() {
            let ([_, own_architecture, own_version], found) = &mut self.packages[*place];
            // The value of `package_versions` has its fields escaped.
            *found |=
                *own_architecture == escape(&architecture) && *own_version == escape(&version);
        }
    }
}
