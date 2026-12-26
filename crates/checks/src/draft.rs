//! Draft checks: "The draft form and its rendering" of docs/designs/models_local_operation.md.
//!
//! A draft names, for each package and distribution, the version that fixes a weakness.
//! [`render`] writes the draft as the text of an area file `packages` with one `human-only` check, so
//! that a person can read it and [`Library::parse_area`](crate::Library::parse_area) loads it.
//! [`triples`] is the way back, and [`marks`] says which values of a draft an advisory text holds.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use protocol::args::valid_package_name;
use protocol::debver::{compare_debian_versions, valid_debian_version};
use protocol::facts::Fact;

use crate::compare::Comparison;
use crate::format::{MAX_READS, valid_id};
use crate::library::Check;

/// The distributions that a draft can name, as the fact `os_release` prints them, in name order.
pub const DISTRIBUTIONS: [&str; 5] = [
    "debian 12",
    "debian 13",
    "ubuntu 22.04",
    "ubuntu 24.04",
    "ubuntu 26.04",
];

/// The most packages of a draft, which reads each package once.
pub const MAX_PACKAGES: usize = MAX_READS;

const MAX_PACKAGE_LEN: usize = 64;
const MAX_VERSION_LEN: usize = 64;

/// A package, a distribution and the version that fixes the package there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Triple {
    /// The package: a source package before the [`Map`], a binary package after it.
    pub package: String,
    /// One of [`DISTRIBUTIONS`].
    pub distribution: String,
    /// The Debian version that has the fix.
    pub fixed_version: String,
}

/// The binary packages to check for each source package. Each must have the version of its source.
/// Some have their own: Debian builds `dmsetup` `2:1.02.205-2` from `lvm2` `2.03.31-2`. Compared
/// with a fixed version of the source, such a package can be `clean` on a vulnerable target.
pub type Map = BTreeMap<String, Vec<String>>;

/// Why triples were not rendered. The message quotes a value only when the value passed its check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftError {
    /// The id is not a check id.
    BadId(String),
    /// There is no triple: the advisory names no supported package.
    NoTriple(String),
    /// A package name does not match `^[a-z0-9][a-z0-9+.-]{1,63}$`.
    BadPackage(String),
    /// A distribution is not one of [`DISTRIBUTIONS`].
    BadDistribution(String),
    /// A fixed version is not a Debian version of at most 64 characters that sorts above `0`.
    BadVersion(String),
    /// The map gives a package no binary package, which would drop it from the check.
    EmptyMapEntry(String),
    /// One package has two fixed versions for one distribution.
    TwoVersions(String),
    /// A package has no fixed version for a distribution that another package has.
    UnevenTriples(String),
    /// The triples name more packages than a check has reads.
    TooManyPackages(String),
}

impl fmt::Display for DraftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadId(m)
            | Self::NoTriple(m)
            | Self::BadPackage(m)
            | Self::BadDistribution(m)
            | Self::BadVersion(m)
            | Self::EmptyMapEntry(m)
            | Self::TwoVersions(m)
            | Self::UnevenTriples(m)
            | Self::TooManyPackages(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DraftError {}

/// A package name of a draft: `^[a-z0-9][a-z0-9+.-]{1,63}$`.
pub(crate) fn valid_package(name: &str) -> bool {
    name.len() <= MAX_PACKAGE_LEN && valid_package_name(name)
}

/// A fixed version of a draft. No installed version is below `0` in practice, so a check of
/// such a version would never be a finding.
pub(crate) fn valid_fixed_version(version: &str) -> bool {
    version.len() <= MAX_VERSION_LEN
        && valid_debian_version(version)
        && compare_debian_versions(version, "0") == Ordering::Greater
}

/// The fixed version of each distribution of a package.
type Versions<'a> = BTreeMap<&'a str, &'a str>;

/// The text of an area file `packages` with the one check `id`, which finds each package of the
/// triples below its fixed version. A package with no entry in the map keeps its name. A binary
/// package gets the fixed version of its source, and `render` cannot see that it has a version of
/// its own (see [`Map`]). The bytes do not depend on the order of the triples.
pub fn render(id: &str, triples: &[Triple], map: &Map) -> Result<String, DraftError> {
    if !valid_id(id) {
        return Err(DraftError::BadId(
            "id: does not match ^[a-z0-9][a-z0-9-]{0,63}$".to_string(),
        ));
    }
    let packages = packages(triples, map)?;
    let Some(first) = packages.values().next() else {
        return Err(DraftError::NoTriple(
            "the advisory names no supported package".to_string(),
        ));
    };
    let distributions = quoted_list(first.keys().copied());
    let reads: String = packages
        .iter()
        .map(|(package, versions)| read_line(package, versions))
        .collect();
    let advice = advice(&packages);
    Ok(format!(
        r#"[[check]]
id = "{id}"
title = "Every installed package is at or above its security fix"
area = "packages"
class = "human-only"
exposure = "initial-access"
distributions = [{distributions}]
profiles = ["baseline", "strict"]
retest = "always"
read = [
{reads}]
advice = "{advice}"
"#
    ))
}

/// The checked binary packages of the triples. Each has a version for the same distributions,
/// because a check compares every package on every distribution that it lists.
fn packages<'a>(
    triples: &'a [Triple],
    map: &'a Map,
) -> Result<BTreeMap<&'a str, Versions<'a>>, DraftError> {
    let mut packages: BTreeMap<&str, Versions> = BTreeMap::new();
    for (i, triple) in triples.iter().enumerate() {
        let distribution = triple.distribution.as_str();
        if !DISTRIBUTIONS.contains(&distribution) {
            return Err(DraftError::BadDistribution(format!(
                "triple {i}: the distribution is not one of {}",
                DISTRIBUTIONS.join(", ")
            )));
        }
        let version = triple.fixed_version.as_str();
        if !valid_fixed_version(version) {
            return Err(DraftError::BadVersion(format!(
                "triple {i}: the fixed version is not a Debian version above 0 of at most \
                 {MAX_VERSION_LEN} characters"
            )));
        }
        let binaries = match map.get(&triple.package) {
            None => std::slice::from_ref(&triple.package),
            Some(binaries) if binaries.is_empty() => {
                return Err(DraftError::EmptyMapEntry(format!(
                    "triple {i}: the map names no binary package for the package"
                )));
            }
            Some(binaries) => binaries.as_slice(),
        };
        for package in binaries {
            if !valid_package(package) {
                return Err(DraftError::BadPackage(format!(
                    "triple {i}: the package does not match ^[a-z0-9][a-z0-9+.-]{{1,63}}$"
                )));
            }
            let known = *packages
                .entry(package)
                .or_default()
                .entry(distribution)
                .or_insert(version);
            if known != version {
                return Err(DraftError::TwoVersions(format!(
                    "{package} has two fixed versions for {distribution}: {known} and {version}"
                )));
            }
        }
    }
    if packages.len() > MAX_PACKAGES {
        return Err(DraftError::TooManyPackages(format!(
            "a check reads at most {MAX_PACKAGES} packages, not {}",
            packages.len()
        )));
    }
    let distributions: BTreeSet<&str> = packages.values().flat_map(|v| v.keys().copied()).collect();
    for (package, versions) in &packages {
        if let Some(missing) = distributions.iter().find(|d| !versions.contains_key(*d)) {
            return Err(DraftError::UnevenTriples(format!(
                "{package} has no fixed version for {missing}, which another package has"
            )));
        }
    }
    Ok(packages)
}

fn quoted_list<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let quoted: Vec<String> = values.map(|v| format!("\"{v}\"")).collect();
    quoted.join(", ")
}

/// The line of one read. The first distribution gives `finding_when`, and each other one has its
/// own entry, also when the version is the same, so that the approver sees every version.
fn read_line(package: &str, versions: &Versions) -> String {
    let mut versions = versions.iter();
    let first = versions.next().map_or("", |(_, version)| version);
    let others: Vec<String> = versions
        .map(|(distribution, version)| {
            format!("\"{distribution}\" = {{ version_below = \"{version}\" }}")
        })
        .collect();
    let by_distribution = if others.is_empty() {
        String::new()
    } else {
        format!(
            ", finding_when_by_distribution = {{ {} }}",
            others.join(", ")
        )
    };
    format!(
        "  {{ fact = \"{}\", argument = \"{package}\", finding_when = {{ version_below = \
         \"{first}\" }}{by_distribution} }},\n",
        Fact::PackageVersion.name()
    )
}

/// The advice names the versions when all packages share them. The longest such text, with a
/// version of 64 characters for each distribution, is within the 600 characters of the format.
fn advice(packages: &BTreeMap<&str, Versions>) -> String {
    let mut all = packages.values();
    let shared = all.next().filter(|first| all.all(|v| v == *first));
    let upgrade = match shared {
        None => "the fixed version that this check gives for the package and the distribution, \
                 or later"
            .to_string(),
        Some(versions) => {
            let last = versions.len() - 1;
            versions
                .iter()
                .enumerate()
                .map(|(i, (distribution, version))| {
                    let joint = match i {
                        0 => "",
                        _ if i == last => ", or to ",
                        _ => ", to ",
                    };
                    let name = distribution
                        .replace("debian", "Debian")
                        .replace("ubuntu", "Ubuntu");
                    format!("{joint}{version} or later on {name}")
                })
                .collect()
        }
    };
    format!(
        "The installed version is below the version that fixes known vulnerabilities. Upgrade it \
         to {upgrade}. Seawall does not upgrade packages."
    )
}

/// The triples of a check: one for each `package_version` read and each distribution of the check
/// whose comparison is `version_below`. Any other read gives none.
pub fn triples(check: &Check) -> Vec<Triple> {
    let mut triples = Vec::new();
    for read in &check.reads {
        if read.key.fact != Fact::PackageVersion {
            continue;
        }
        for distribution in &check.distributions {
            let comparison = read
                .by_distribution
                .get(distribution)
                .unwrap_or(&read.finding_when);
            if let Comparison::VersionBelow(version) = comparison {
                triples.push(Triple {
                    package: read.key.words.join(" "),
                    distribution: distribution.clone(),
                    fixed_version: version.clone(),
                });
            }
        }
    }
    triples
}

/// Whether an advisory text holds a value of a draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// The text holds the value as a whole token.
    InInput,
    /// It does not.
    NotInInput,
}

impl Presence {
    /// The word of the record: `in_input` or `not_in_input`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InInput => "in_input",
            Self::NotInInput => "not_in_input",
        }
    }
}

/// Where the values of one triple came from. The author of the advisory controls its text, so a
/// mark does not prove that a value is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// The package name.
    pub package: Presence,
    /// The fixed version.
    pub fixed_version: Presence,
}

/// One mark for each triple, in their order.
pub fn marks(advisory: &str, triples: &[Triple]) -> Vec<Mark> {
    triples
        .iter()
        .map(|triple| Mark {
            package: presence(advisory, &triple.package),
            fixed_version: presence(advisory, &triple.fixed_version),
        })
        .collect()
}

/// A character that continues a package name or a version, so that `1.2.3-1` is not a token of
/// `1.2.3-1+deb13u1`.
fn continues_token(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '+' | '~' | ':' | '-')
}

/// A quote, bracket or comma that can stand between the end of a clause and the next blank.
fn closes_clause(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | '`' | '\u{201d}' | '\u{2019}' | ')' | ']' | '}' | ','
    )
}

/// Whether the text after a value goes on with the same token. A `.`, `:` or `-` can also end a
/// sentence or a clause. It does so only when a blank or the end of the text follows, with only
/// closing punctuation between. So `1.2` is no token of `1.2.*`, and `linux-image` is none of
/// `linux-image-<abi>`.
fn goes_on(after: &str) -> bool {
    match after.strip_prefix(['.', ':', '-']) {
        Some(rest) => rest
            .trim_start_matches(closes_clause)
            .starts_with(|c: char| !c.is_whitespace()),
        None => after.starts_with(continues_token),
    }
}

fn presence(text: &str, value: &str) -> Presence {
    let Some(first) = value.chars().next() else {
        return Presence::NotInInput;
    };
    // Each search starts one character after the last hit, because hits can overlap.
    let mut from = 0;
    while let Some(at) = text[from..].find(value) {
        let start = from + at;
        let before = text[..start].chars().next_back();
        let after = &text[start + value.len()..];
        if !before.is_some_and(continues_token) && !goes_on(after) {
            return Presence::InInput;
        }
        from = start + first.len_utf8();
    }
    Presence::NotInInput
}
