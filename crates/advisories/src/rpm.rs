//! The form of a release file by binary RPM package, for RHEL, Rocky Linux and AlmaLinux.
//!
//! [`crate::form`] has the other form, by source package, and what both forms share.

use std::cmp::Ordering;

use protocol::rpmver::RpmVersion;
use serde::{Deserialize, Serialize};

use crate::form::{
    DataError, RPM_FORM_VERSION, check_entry_count, check_form_version, check_ids, release_of_file,
};
use crate::releases::{Feed, Release};

const MAX_CREDITS: usize = 8;
const MAX_CREDIT_BYTES: usize = 200;

/// The fixes of one release, by binary package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmFile {
    pub form_version: u32,
    /// The id of the release.
    pub release: String,
    /// Whether the data has every fix of the release. Data that is not complete can prove a
    /// finding, and never that no fix is missing.
    pub complete: bool,
    /// Whom the data comes from, one line for each source.
    pub credits: Vec<String>,
    pub entries: Vec<RpmEntry>,
}

/// One fixed version of one binary package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmEntry {
    pub package: String,
    /// `<epoch>:<version>-<release>`. The epoch always stands there, also when it is 0.
    pub version: String,
    /// The module stream that the package belongs to. A normal build has none.
    pub module: Option<Module>,
    /// The advisories that the version fixes.
    pub ids: Vec<String>,
}

/// A module and its stream, such as `nodejs` and `18`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub name: String,
    pub stream: String,
}

impl RpmFile {
    /// Checks every rule of the form and gives the release of the file.
    pub(crate) fn check(&self) -> Result<&'static Release, DataError> {
        check_form_version(self.form_version.into(), &[RPM_FORM_VERSION])?;
        let release = release_of_file(&self.release)?;
        if release.feed != Feed::Rpm {
            return Err(DataError::invalid(format_args!(
                "the file of {} is by RPM package, and its packages are not RPM packages",
                release.id
            )));
        }
        if !(1..=MAX_CREDITS).contains(&self.credits.len()) {
            return Err(DataError::invalid(format_args!(
                "the file of {} has {} credit lines, not 1 to {MAX_CREDITS}",
                release.id,
                self.credits.len()
            )));
        }
        if let Some(line) = self.credits.iter().find(|line| !valid_credit(line)) {
            return Err(DataError::invalid(format_args!(
                "bad credit line of {}: {line}",
                release.id
            )));
        }
        check_entry_count(release, self.entries.len())?;
        for entry in &self.entries {
            entry.check()?;
        }
        // Two spellings of one version, such as `0:1.05-1` and `0:1.5-1`, are one fix.
        let mut sorted: Vec<&RpmEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| a.order(b));
        match sorted.windows(2).find(|w| w[0].order(w[1]).is_eq()) {
            Some(twice) => Err(DataError::invalid(format_args!(
                "{} has the versions {} and {} in one stream, and they are equal",
                twice[0].package, twice[0].version, twice[1].version
            ))),
            None => Ok(release),
        }
    }
}

impl RpmEntry {
    fn check(&self) -> Result<(), DataError> {
        check_names(&self.package, self.module.as_ref())?;
        check_version(&self.package, &self.version, self.module.as_ref())?;
        check_ids(&self.package, &self.version, &self.ids)
    }

    /// By package, then module and stream, then the version from the highest.
    pub(crate) fn order(&self, other: &Self) -> Ordering {
        self.package
            .cmp(&other.package)
            .then_with(|| self.module.cmp(&other.module))
            .then_with(|| compare_versions(&other.version, &self.version))
    }
}

/// Checks the names of the data or of a question. With complete data, a name that no entry can have
/// would read as a package with no missing fix.
pub(crate) fn check_names(package: &str, module: Option<&Module>) -> Result<(), DataError> {
    if !valid_name(package) {
        return Err(DataError::invalid(format_args!(
            "bad package name {package}"
        )));
    }
    if let Some(Module { name, stream }) = module
        && !(valid_name(name) && valid_name(stream))
    {
        return Err(DataError::invalid(format_args!(
            "bad module of {package}: {name}:{stream}"
        )));
    }
    Ok(())
}

/// Checks a version of the data or of a server. It needs its epoch and its release: a lost epoch
/// that is read as 0 can hide a missing fix. The build of a module needs its stream, because the
/// order between a normal build and a module build means nothing.
pub(crate) fn check_version(
    package: &str,
    version: &str,
    module: Option<&Module>,
) -> Result<(), DataError> {
    let release = version
        .split_once(':')
        .and_then(|(_, rest)| rest.split_once('-'))
        .map(|(_, release)| release)
        .filter(|_| RpmVersion::parse(version).is_some());
    let Some(release) = release else {
        return Err(DataError::invalid(format_args!(
            "bad version of {package}, not <epoch>:<version>-<release>: {version}"
        )));
    };
    if module.is_none() && release.contains(".module") {
        return Err(DataError::invalid(format_args!(
            "{package} {version} is the build of a module, and no module is given"
        )));
    }
    Ok(())
}

/// Compares two versions in RPM order. Both have passed [`check_version`]. A text that is no
/// version sorts below every version, so the order stays total.
pub(crate) fn compare_versions(a: &str, b: &str) -> Ordering {
    match (RpmVersion::parse(a), RpmVersion::parse(b)) {
        (Some(a), Some(b)) => a.compare(&b),
        (a, b) => a.is_some().cmp(&b.is_some()),
    }
}

/// The name of a package, a module or a stream: `^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`.
fn valid_name(s: &str) -> bool {
    s.len() <= 100
        && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'_' | b'-'))
}

/// 1 to 200 printable ASCII characters that are not only blanks.
fn valid_credit(line: &str) -> bool {
    line.len() <= MAX_CREDIT_BYTES
        && line.bytes().all(|c| c == b' ' || c.is_ascii_graphic())
        && line.bytes().any(|c| c != b' ')
}
