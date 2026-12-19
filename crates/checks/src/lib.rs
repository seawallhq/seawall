//! The check files of Seawall: load and validate a check file, turn the value of a fact into a
//! state, and build the plan of a finding.
//!
//! A check file is TOML. [`parse`] checks the text, and [`load`] reads a file, checks it and also
//! checks that the file name is `<id>.toml`. The format is in "Check files" of
//! docs/designs/seawall.md. The closed lists of facts, step types, health types and accounts are
//! [`FACTS`], [`STEP_TYPES`], [`HEALTH_TYPES`] and [`ACCOUNTS`]. They live in crates/protocol,
//! the one copy of each in the tool, and this crate re-exports them with the types [`Fact`],
//! [`StepType`] and [`Health`]. The argument forms and Debian version order also come from
//! crates/protocol. tests/format_tests.rs checks the lists against "Closed lists" of
//! docs/designs/seawall.md, and against the Status column of the fact, health type and step type
//! tables of docs/designs/check_library.md.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use protocol::args::{valid_addresses, valid_distribution, valid_package_name, valid_plan_id};
use protocol::debver::{compare_debian_versions, valid_debian_version};
pub use protocol::facts::{FACTS, Fact};
pub use protocol::steps::{HEALTH_TYPES, HealthType as Health, STEP_TYPES, StepType};
pub use protocol::tables::ACCOUNTS;
use protocol::tables::NEVER_LOCKED;
use serde::Deserialize;

/// The most arguments of one check file, the most packages of `detect.below`, and the most
/// distributions of one package.
const MAX_ARGUMENTS: usize = 64;

/// Why a check file was refused. The message names the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// The file cannot be read.
    Read(String),
    /// The text is not TOML, a key is unknown, or a key is missing or has the wrong type.
    Toml(String),
    /// `id` does not match `^[a-z0-9][a-z0-9-]{0,63}$`.
    BadId(String),
    /// The file name is not `<id>.toml`.
    FileName(String),
    /// `detect.fact` is not in [`FACTS`].
    UnknownFact(String),
    /// `detect.arguments` or a package name of `detect.below` is missing, extra, repeated or
    /// breaks the helper's form.
    BadArgument(String),
    /// `detect.finding` is missing, extra, a value that the fact cannot print, or a value that
    /// `fix.step` does not repair.
    BadFinding(String),
    /// `detect.below` is missing, extra, not a table from package to a table from distribution
    /// to fixed version, has a distribution key that `os_release` cannot print, or holds a fixed
    /// version that is not a Debian version.
    BadFixedVersion(String),
    /// `fix.step` is not in [`STEP_TYPES`].
    UnknownStep(String),
    /// `fix.step` does not fit `detect.fact`.
    StepMismatch(String),
    /// A parameter of `fix` is missing, extra or breaks the helper's rules.
    BadParameter(String),
    /// A `reversible` file has no `fix`.
    MissingFix,
    /// A `reversible` file has no `health`, or an empty one.
    MissingHealth,
    /// A `human-only` file has `fix` or `health`.
    HumanOnly(String),
    /// A health type is not in [`HEALTH_TYPES`], is repeated, or does not fit `detect.fact`.
    BadHealth(String),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(m)
            | Self::Toml(m)
            | Self::BadId(m)
            | Self::FileName(m)
            | Self::UnknownFact(m)
            | Self::BadArgument(m)
            | Self::BadFinding(m)
            | Self::BadFixedVersion(m)
            | Self::UnknownStep(m)
            | Self::StepMismatch(m)
            | Self::BadParameter(m)
            | Self::HumanOnly(m)
            | Self::BadHealth(m) => f.write_str(m),
            Self::MissingFix => f.write_str("fix: a reversible check file needs a fix"),
            Self::MissingHealth => {
                f.write_str("health: a reversible check file needs one or more health types")
            }
        }
    }
}

impl std::error::Error for FormatError {}

/// The class of a check file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// The tool applies the fix after approval and reverses it when a health check fails.
    Reversible,
    /// The tool gives advice only.
    HumanOnly,
}

/// What counts as a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The value that counts as a finding, for every fact but `package_version`.
    Value(String),
    /// For `package_version`: for each package, its fixed version for each distribution, keyed
    /// by the value of `os_release` (`<id> <version>`). A package is a finding when its
    /// installed version is below the fixed version for the target's distribution.
    Below(BTreeMap<String, BTreeMap<String, String>>),
}

/// The `detect` table of a check file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detect {
    /// The fact to read.
    pub fact: Fact,
    /// The arguments of the fact, one read each. For `package_version`, the package names of
    /// `below`. Empty for a fact that takes no argument.
    pub arguments: Vec<String>,
    /// What counts as a finding.
    pub finding: Finding,
}

/// The `fix` table of a reversible check file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fix {
    /// The step type.
    pub step: StepType,
    /// The allowed addresses of `firewall_restrict_port`, in the helper's comma-separated form.
    pub allowed: Option<String>,
}

/// A checked check file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFile {
    /// The id, also the file name without `.toml`.
    pub id: String,
    /// The class.
    pub class: Class,
    /// What to read and what counts as a finding.
    pub detect: Detect,
    /// The fix, for a reversible file only.
    pub fix: Option<Fix>,
    /// The health types, for a reversible file only. Empty for a human-only file.
    pub health: Vec<Health>,
}

/// The state of one fact read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The value is not a finding.
    Clean,
    /// The value is a finding.
    Finding,
    /// The state cannot be known, for the reason given.
    CheckFailed(CheckFailed),
}

impl State {
    /// The name of the state in the record: `clean`, `finding` or `check_failed`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Finding => "finding",
            Self::CheckFailed(_) => "check_failed",
        }
    }
}

/// Why a state is `check_failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckFailed {
    /// The read of the fact failed.
    ReadFailed,
    /// The helper printed a value that the fact cannot print.
    UnexpectedValue,
    /// The argument of the read is not one that the file lists, or the fact takes none.
    ArgumentNotInFile,
    /// For `package_version`: the read of `os_release` on the target is missing, failed, or
    /// gave a value that `os_release` cannot print.
    NoDistribution,
    /// For `package_version`: the file has no fixed version of the package for the target's
    /// distribution.
    UnknownDistribution {
        /// The value of `os_release` on the target.
        distribution: String,
        /// The package of the read.
        package: String,
    },
}

impl CheckFailed {
    /// The name of the reason: `read_failed`, `unexpected_value`, `argument_not_in_file`,
    /// `no_distribution` or `unknown_distribution`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadFailed => "read_failed",
            Self::UnexpectedValue => "unexpected_value",
            Self::ArgumentNotInFile => "argument_not_in_file",
            Self::NoDistribution => "no_distribution",
            Self::UnknownDistribution { .. } => "unknown_distribution",
        }
    }
}

impl fmt::Display for CheckFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFailed => f.write_str("the read of the fact failed"),
            Self::UnexpectedValue => {
                f.write_str("the helper printed a value that the fact cannot print")
            }
            Self::ArgumentNotInFile => {
                f.write_str("the argument of the read is not one that the check file lists")
            }
            Self::NoDistribution => f.write_str(
                "the distribution of the target is not known: os_release was not read or has another form",
            ),
            Self::UnknownDistribution {
                distribution,
                package,
            } => write!(
                f,
                "the check file has no fixed version of {package} for the distribution {distribution}"
            ),
        }
    }
}

/// A fact read that failed: the helper exited with a non-zero code, or the call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadFailed;

/// A health check of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthCheck {
    /// A new SSH connection to the target.
    SshReconnect,
    /// A TCP connection to this port of the target.
    TcpConnect(u16),
}

/// The plan of a finding: the step and the health checks. The gateway adds the plan id and the
/// guard delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The id of the check file.
    pub check_id: String,
    /// The step type.
    pub step: StepType,
    /// The words after the step type in the `apply` command form, before the plan id: none, the
    /// account name, or the port and the allowed addresses.
    pub parameters: Vec<String>,
    /// The health checks, in the order of the file.
    pub health: Vec<HealthCheck>,
}

/// Whether the value can be the `detect.finding` of the fact: one value it can print, and for
/// `pending` `none` or one plan id.
fn valid_finding(fact: Fact, value: &str) -> bool {
    match fact {
        Fact::Pending => value == "none" || valid_plan_id(value),
        Fact::PackageVersion => false,
        _ => fact.can_print(value),
    }
}

/// The findings of its fact that the step repairs.
fn repairs(step: StepType) -> &'static [&'static str] {
    match step {
        StepType::SshDisablePasswordLogin => &["enabled"],
        StepType::AccountLock => &["unlocked"],
        StepType::FirewallRestrictPort => &[
            "non-local firewall=allowed",
            "non-local firewall=restricted",
        ],
    }
}

/// The one fact that the step fixes.
fn fact_of(step: StepType) -> Fact {
    match step {
        StepType::SshDisablePasswordLogin => Fact::SshPasswordLogin,
        StepType::AccountLock => Fact::AccountState,
        StepType::FirewallRestrictPort => Fact::Listening,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    id: String,
    class: Class,
    detect: RawDetect,
    fix: Option<RawFix>,
    health: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDetect {
    fact: String,
    arguments: Option<Vec<String>>,
    finding: Option<String>,
    below: Option<toml::Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFix {
    step: String,
    allowed: Option<String>,
}

/// Reads a check file, checks it with [`parse`], and checks that its name is `<id>.toml`.
pub fn load(path: &Path) -> Result<CheckFile, FormatError> {
    let text = fs::read_to_string(path)
        .map_err(|e| FormatError::Read(format!("{}: {e}", path.display())))?;
    let file = parse(&text)?;
    let expected = format!("{}.toml", file.id);
    if path.file_name().and_then(|n| n.to_str()) != Some(expected.as_str()) {
        return Err(FormatError::FileName(format!(
            "id: the file {} must be named {expected}",
            path.display()
        )));
    }
    Ok(file)
}

/// Parses the TOML text of a check file and checks it against the format.
pub fn parse(text: &str) -> Result<CheckFile, FormatError> {
    let raw: RawFile =
        toml::from_str(text).map_err(|e| FormatError::Toml(e.message().to_string()))?;
    if !valid_id(&raw.id) {
        return Err(FormatError::BadId(format!(
            "id: {:?} does not match ^[a-z0-9][a-z0-9-]{{0,63}}$",
            raw.id
        )));
    }
    let detect = check_detect(raw.detect)?;
    let (fix, health) = match raw.class {
        Class::HumanOnly => {
            if raw.fix.is_some() {
                return Err(FormatError::HumanOnly(
                    "fix: a human-only check file has no fix".to_string(),
                ));
            }
            if raw.health.is_some() {
                return Err(FormatError::HumanOnly(
                    "health: a human-only check file has no health".to_string(),
                ));
            }
            (None, Vec::new())
        }
        Class::Reversible => {
            let fix = raw.fix.ok_or(FormatError::MissingFix)?;
            let health = raw.health.ok_or(FormatError::MissingHealth)?;
            let fix = check_fix(fix, &detect)?;
            let health = check_health(&health, detect.fact)?;
            (Some(fix), health)
        }
    };
    Ok(CheckFile {
        id: raw.id,
        class: raw.class,
        detect,
        fix,
        health,
    })
}

fn check_detect(raw: RawDetect) -> Result<Detect, FormatError> {
    let fact = Fact::from_name(&raw.fact).ok_or_else(|| {
        FormatError::UnknownFact(format!("detect.fact: unknown fact {:?}", raw.fact))
    })?;
    if fact == Fact::PackageVersion {
        if raw.arguments.is_some() {
            return Err(FormatError::BadArgument(
                "detect.arguments: package_version takes its package names from detect.below"
                    .to_string(),
            ));
        }
        if raw.finding.is_some() {
            return Err(FormatError::BadFinding(
                "detect.finding: package_version has detect.below instead".to_string(),
            ));
        }
        let below = raw.below.ok_or_else(|| {
            FormatError::BadFixedVersion("detect.below: package_version needs it".to_string())
        })?;
        if below.is_empty() || below.len() > MAX_ARGUMENTS {
            return Err(FormatError::BadFixedVersion(format!(
                "detect.below: needs 1 to {MAX_ARGUMENTS} packages"
            )));
        }
        let mut fixed = BTreeMap::new();
        for (package, entries) in below {
            if !valid_package_name(&package) {
                return Err(FormatError::BadArgument(format!(
                    "detect.below: {package:?} is not a valid package name"
                )));
            }
            fixed.insert(package.clone(), check_distributions(&package, entries)?);
        }
        return Ok(Detect {
            fact,
            arguments: fixed.keys().cloned().collect(),
            finding: Finding::Below(fixed),
        });
    }
    if raw.below.is_some() {
        return Err(FormatError::BadFixedVersion(format!(
            "detect.below: only for package_version, not {}",
            fact.name()
        )));
    }
    let arguments = match (!fact.arguments().is_empty(), raw.arguments) {
        (false, None) => Vec::new(),
        (false, Some(_)) => {
            return Err(FormatError::BadArgument(format!(
                "detect.arguments: {} takes no argument",
                fact.name()
            )));
        }
        (true, None) => {
            return Err(FormatError::BadArgument(format!(
                "detect.arguments: {} needs 1 to {MAX_ARGUMENTS} arguments",
                fact.name()
            )));
        }
        (true, Some(arguments)) => {
            if arguments.is_empty() || arguments.len() > MAX_ARGUMENTS {
                return Err(FormatError::BadArgument(format!(
                    "detect.arguments: {} needs 1 to {MAX_ARGUMENTS} arguments",
                    fact.name()
                )));
            }
            for (i, argument) in arguments.iter().enumerate() {
                if fact.check_arguments(&[argument.as_str()]).is_err() {
                    return Err(FormatError::BadArgument(format!(
                        "detect.arguments: {argument:?} is not a valid argument of {}",
                        fact.name()
                    )));
                }
                if arguments[..i].contains(argument) {
                    return Err(FormatError::BadArgument(format!(
                        "detect.arguments: {argument:?} is repeated"
                    )));
                }
            }
            arguments
        }
    };
    let finding = raw.finding.ok_or_else(|| {
        FormatError::BadFinding(format!(
            "detect.finding: {} needs the value that counts as a finding",
            fact.name()
        ))
    })?;
    if !valid_finding(fact, &finding) {
        return Err(FormatError::BadFinding(format!(
            "detect.finding: {} cannot print {finding:?}",
            fact.name()
        )));
    }
    Ok(Detect {
        fact,
        arguments,
        finding: Finding::Value(finding),
    })
}

/// Checks the table of one package of `detect.below`: 1 to 64 entries from a distribution, a
/// value that `os_release` can print, to a fixed version, a Debian version.
fn check_distributions(
    package: &str,
    entries: toml::Value,
) -> Result<BTreeMap<String, String>, FormatError> {
    let toml::Value::Table(entries) = entries else {
        return Err(FormatError::BadFixedVersion(format!(
            "detect.below.{package}: needs a table from distribution to fixed version, such as \"debian 13\" = \"<version>\""
        )));
    };
    if entries.is_empty() || entries.len() > MAX_ARGUMENTS {
        return Err(FormatError::BadFixedVersion(format!(
            "detect.below.{package}: needs 1 to {MAX_ARGUMENTS} distributions"
        )));
    }
    let mut fixed = BTreeMap::new();
    for (distribution, version) in entries {
        if !valid_distribution(&distribution) {
            return Err(FormatError::BadFixedVersion(format!(
                "detect.below.{package}: {distribution:?} is not a distribution of the form \"<id> <version>\" that os_release prints"
            )));
        }
        let Some(version) = version.as_str().filter(|v| valid_debian_version(v)) else {
            let shown = version.as_str().map_or_else(
                || "a value that is not a string".to_string(),
                |v| format!("{v:?}"),
            );
            return Err(FormatError::BadFixedVersion(format!(
                "detect.below.{package}: {shown} for {distribution:?} is not a Debian version"
            )));
        };
        fixed.insert(distribution, version.to_string());
    }
    Ok(fixed)
}

fn check_fix(raw: RawFix, detect: &Detect) -> Result<Fix, FormatError> {
    let step = StepType::from_name(&raw.step).ok_or_else(|| {
        FormatError::UnknownStep(format!("fix.step: unknown step type {:?}", raw.step))
    })?;
    if fact_of(step) != detect.fact {
        return Err(FormatError::StepMismatch(format!(
            "fix.step: {} needs detect.fact = {:?}, not {:?}",
            step.name(),
            fact_of(step).name(),
            detect.fact.name()
        )));
    }
    if let Finding::Value(finding) = &detect.finding
        && !repairs(step).contains(&finding.as_str())
    {
        return Err(FormatError::BadFinding(format!(
            "detect.finding: {} does not repair {finding:?}",
            step.name()
        )));
    }
    match step {
        StepType::SshDisablePasswordLogin | StepType::AccountLock => {
            if raw.allowed.is_some() {
                return Err(FormatError::BadParameter(format!(
                    "fix.allowed: {} takes no allowed addresses",
                    step.name()
                )));
            }
        }
        StepType::FirewallRestrictPort => match &raw.allowed {
            None => {
                return Err(FormatError::BadParameter(
                    "fix.allowed: firewall_restrict_port needs the allowed addresses".to_string(),
                ));
            }
            Some(allowed) if !valid_addresses(allowed) => {
                return Err(FormatError::BadParameter(format!(
                    "fix.allowed: {allowed:?} is not a valid list of allowed addresses"
                )));
            }
            Some(_) => {}
        },
    }
    if step == StepType::AccountLock {
        for account in &detect.arguments {
            if NEVER_LOCKED.contains(&account.as_str()) {
                return Err(FormatError::BadParameter(format!(
                    "detect.arguments: account_lock may not lock {account}"
                )));
            }
            if !ACCOUNTS.contains(&account.as_str()) {
                return Err(FormatError::BadParameter(format!(
                    "detect.arguments: {account} is not in the helper's account list"
                )));
            }
        }
    }
    Ok(Fix {
        step,
        allowed: raw.allowed,
    })
}

fn check_health(raw: &[String], fact: Fact) -> Result<Vec<Health>, FormatError> {
    if raw.is_empty() {
        return Err(FormatError::MissingHealth);
    }
    let mut health = Vec::new();
    for name in raw {
        let h = Health::from_name(name).ok_or_else(|| {
            FormatError::BadHealth(format!("health: unknown health type {name:?}"))
        })?;
        if health.contains(&h) {
            return Err(FormatError::BadHealth(format!(
                "health: {name} is repeated"
            )));
        }
        if h == Health::TcpConnect && fact != Fact::Listening {
            return Err(FormatError::BadHealth(
                "health: tcp_connect takes the port of the finding, so it needs detect.fact = \"listening\""
                    .to_string(),
            ));
        }
        health.push(h);
    }
    Ok(health)
}

impl CheckFile {
    /// Whether the argument fits the file: one of its arguments for a fact that takes one, and
    /// none for a fact that takes none.
    fn fits(&self, argument: Option<&str>) -> bool {
        match argument {
            None => self.detect.fact.arguments().is_empty(),
            Some(a) => {
                !self.detect.fact.arguments().is_empty()
                    && self.detect.arguments.iter().any(|x| x == a)
            }
        }
    }

    /// The state of one fact read: the read of the file's fact with this argument, and its
    /// value or the failure of the read. `os_release` is the read of `os_release` on the same
    /// target, which only a `package_version` file uses: its fixed versions are per
    /// distribution. A target whose distribution is unread or has no entry is `check_failed`,
    /// never `clean`.
    pub fn state(
        &self,
        os_release: Option<Result<&str, ReadFailed>>,
        argument: Option<&str>,
        value: Result<&str, ReadFailed>,
    ) -> State {
        let Ok(value) = value else {
            return State::CheckFailed(CheckFailed::ReadFailed);
        };
        if !self.fits(argument) {
            return State::CheckFailed(CheckFailed::ArgumentNotInFile);
        }
        // The helper never guesses: a value that the fact cannot print means a failed read.
        if !self.detect.fact.can_print(value) {
            return State::CheckFailed(CheckFailed::UnexpectedValue);
        }
        let finding = match &self.detect.finding {
            // `pending` prints one plan id per line: a plan id finding matches any line.
            Finding::Value(finding) if self.detect.fact == Fact::Pending && finding != "none" => {
                value.split('\n').any(|line| line == finding)
            }
            Finding::Value(finding) => value == finding,
            Finding::Below(below) => {
                let Some((package, fixed)) = argument.and_then(|a| below.get_key_value(a)) else {
                    return State::CheckFailed(CheckFailed::ArgumentNotInFile);
                };
                let distribution = match os_release {
                    Some(Ok(d)) if valid_distribution(d) => d,
                    _ => return State::CheckFailed(CheckFailed::NoDistribution),
                };
                let Some(fixed) = fixed.get(distribution) else {
                    return State::CheckFailed(CheckFailed::UnknownDistribution {
                        distribution: distribution.to_string(),
                        package: package.clone(),
                    });
                };
                value != "not-installed" && compare_debian_versions(value, fixed) == Ordering::Less
            }
        };
        if finding {
            State::Finding
        } else {
            State::Clean
        }
    }

    /// The plan of a finding for this argument. `None` for a human-only file and for an
    /// argument that does not fit the file, so that no plan names an account or a port that
    /// the file does not list.
    pub fn plan(&self, argument: Option<&str>) -> Option<Plan> {
        let fix = self.fix.as_ref()?;
        if !self.fits(argument) {
            return None;
        }
        let parameters = match fix.step {
            StepType::SshDisablePasswordLogin => Vec::new(),
            StepType::AccountLock => vec![argument?.to_string()],
            StepType::FirewallRestrictPort => {
                vec![argument?.to_string(), fix.allowed.clone()?]
            }
        };
        let mut health = Vec::new();
        for h in &self.health {
            health.push(match h {
                Health::SshReconnect => HealthCheck::SshReconnect,
                Health::TcpConnect => HealthCheck::TcpConnect(argument?.parse().ok()?),
            });
        }
        Some(Plan {
            check_id: self.id.clone(),
            step: fix.step,
            parameters,
            health,
        })
    }
}

/// A check id: `^[a-z0-9][a-z0-9-]{0,63}$`.
fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        let long = format!("a{}", "-".repeat(64));
        for id in ["", "-a", "A", "a_b", "a.b", long.as_str()] {
            assert!(!valid_id(id), "{id:?}");
        }
        for id in ["a", "0", "management-port-public"] {
            assert!(valid_id(id), "{id:?}");
        }
    }
}
