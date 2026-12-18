//! The check files of Seawall: load and validate a check file, turn the value of a fact into a
//! state, and build the plan of a finding.
//!
//! A check file is TOML. [`parse`] checks the text, and [`load`] reads a file, checks it and also
//! checks that the file name is `<id>.toml`. The format is in "Check files" of
//! docs/designs/seawall.md. The closed lists of facts, step types, health types and accounts are
//! [`FACTS`], [`STEP_TYPES`], [`HEALTH_TYPES`] and [`ACCOUNTS`], the one copy of each in the tool.
//! tests/format_tests.rs checks that they match helper/seawall-helper and "Closed lists" of the
//! design.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::Deserialize;

/// The facts that the helper's `inspect` prints, in the order of "Closed lists".
pub const FACTS: [&str; 7] = [
    "ssh_password_login",
    "account_state",
    "listening",
    "package_version",
    "helper_checksum",
    "pending",
    "os_release",
];

/// The step types of the helper's `apply`, in the order of "Closed lists".
pub const STEP_TYPES: [&str; 3] = [
    "ssh_disable_password_login",
    "account_lock",
    "firewall_restrict_port",
];

/// The health types that the tool runs from its own machine, in the order of "Closed lists".
pub const HEALTH_TYPES: [&str; 2] = ["ssh_reconnect", "tcp_connect"];

/// The accounts that `account_lock` may lock: the helper's closed account list.
pub const ACCOUNTS: [&str; 7] = ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"];

/// The accounts that `account_lock` never locks, whatever a list says.
const NEVER_LOCKED: [&str; 3] = ["root", "seawall-read", "seawall-write"];

/// The most arguments of one check file, the most packages of `detect.below`, and the most
/// distributions of one package.
const MAX_ARGUMENTS: usize = 64;

/// The values that `listening` prints.
const LISTENING_VALUES: [&str; 5] = [
    "not-listening",
    "local-only",
    "non-local firewall=allowed",
    "non-local firewall=restricted",
    "non-local firewall=blocked",
];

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

/// A fact of the helper's `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    /// `ssh_password_login`
    SshPasswordLogin,
    /// `account_state <name>`
    AccountState,
    /// `listening <port>`
    Listening,
    /// `package_version <name>`
    PackageVersion,
    /// `helper_checksum`
    HelperChecksum,
    /// `pending`
    Pending,
    /// `os_release`
    OsRelease,
}

impl Fact {
    const ALL: [Self; 7] = [
        Self::SshPasswordLogin,
        Self::AccountState,
        Self::Listening,
        Self::PackageVersion,
        Self::HelperChecksum,
        Self::Pending,
        Self::OsRelease,
    ];

    /// The name of the fact, as in [`FACTS`].
    pub fn as_str(self) -> &'static str {
        FACTS[self as usize]
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == name)
    }

    /// Whether the fact takes an argument: an account name, a port or a package name.
    pub fn takes_argument(self) -> bool {
        matches!(
            self,
            Self::AccountState | Self::Listening | Self::PackageVersion
        )
    }

    /// The helper's form of the argument of the fact.
    fn valid_argument(self, argument: &str) -> bool {
        match self {
            Self::AccountState => valid_account_name(argument),
            Self::Listening => valid_port(argument),
            Self::PackageVersion => valid_package_name(argument),
            Self::SshPasswordLogin | Self::HelperChecksum | Self::Pending | Self::OsRelease => {
                false
            }
        }
    }

    /// Whether the helper can print the value for this fact. For `package_version` that is a
    /// Debian version or `not-installed`.
    fn can_print(self, value: &str) -> bool {
        match self {
            Self::SshPasswordLogin => matches!(value, "enabled" | "disabled"),
            Self::AccountState => matches!(value, "absent" | "locked" | "unlocked"),
            Self::Listening => LISTENING_VALUES.contains(&value),
            Self::PackageVersion => value == "not-installed" || valid_debian_version(value),
            Self::HelperChecksum => {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            }
            Self::Pending => {
                value == "none" || {
                    let lines: Vec<&str> = value.split('\n').collect();
                    lines.iter().all(|l| valid_plan_id(l)) && lines.windows(2).all(|w| w[0] < w[1])
                }
            }
            Self::OsRelease => valid_distribution(value),
        }
    }

    /// Whether the value can be the `detect.finding` of the fact: one value it can print, and
    /// for `pending` `none` or one plan id.
    fn valid_finding(self, value: &str) -> bool {
        match self {
            Self::Pending => value == "none" || valid_plan_id(value),
            Self::PackageVersion => false,
            _ => self.can_print(value),
        }
    }
}

/// A step type of the helper's `apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepType {
    /// `ssh_disable_password_login`
    SshDisablePasswordLogin,
    /// `account_lock <name>`
    AccountLock,
    /// `firewall_restrict_port <port> <allowed addresses>`
    FirewallRestrictPort,
}

impl StepType {
    const ALL: [Self; 3] = [
        Self::SshDisablePasswordLogin,
        Self::AccountLock,
        Self::FirewallRestrictPort,
    ];

    /// The name of the step type, as in [`STEP_TYPES`].
    pub fn as_str(self) -> &'static str {
        STEP_TYPES[self as usize]
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }

    /// Whether the step can cut the tool's access, so that it needs a guard delay.
    pub fn reachability_affecting(self) -> bool {
        matches!(
            self,
            Self::SshDisablePasswordLogin | Self::FirewallRestrictPort
        )
    }

    /// The findings of its fact that the step repairs.
    fn repairs(self) -> &'static [&'static str] {
        match self {
            Self::SshDisablePasswordLogin => &["enabled"],
            Self::AccountLock => &["unlocked"],
            Self::FirewallRestrictPort => &[
                "non-local firewall=allowed",
                "non-local firewall=restricted",
            ],
        }
    }

    /// The one fact that the step fixes.
    fn fact(self) -> Fact {
        match self {
            Self::SshDisablePasswordLogin => Fact::SshPasswordLogin,
            Self::AccountLock => Fact::AccountState,
            Self::FirewallRestrictPort => Fact::Listening,
        }
    }
}

/// A health type of a check file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// `ssh_reconnect`: a new SSH connection to the target.
    SshReconnect,
    /// `tcp_connect`: a TCP connection to the port of the finding.
    TcpConnect,
}

impl Health {
    const ALL: [Self; 2] = [Self::SshReconnect, Self::TcpConnect];

    /// The name of the health type, as in [`HEALTH_TYPES`].
    pub fn as_str(self) -> &'static str {
        HEALTH_TYPES[self as usize]
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.as_str() == name)
    }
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
            fact.as_str()
        )));
    }
    let arguments = match (fact.takes_argument(), raw.arguments) {
        (false, None) => Vec::new(),
        (false, Some(_)) => {
            return Err(FormatError::BadArgument(format!(
                "detect.arguments: {} takes no argument",
                fact.as_str()
            )));
        }
        (true, None) => {
            return Err(FormatError::BadArgument(format!(
                "detect.arguments: {} needs 1 to {MAX_ARGUMENTS} arguments",
                fact.as_str()
            )));
        }
        (true, Some(arguments)) => {
            if arguments.is_empty() || arguments.len() > MAX_ARGUMENTS {
                return Err(FormatError::BadArgument(format!(
                    "detect.arguments: {} needs 1 to {MAX_ARGUMENTS} arguments",
                    fact.as_str()
                )));
            }
            for (i, argument) in arguments.iter().enumerate() {
                if !fact.valid_argument(argument) {
                    return Err(FormatError::BadArgument(format!(
                        "detect.arguments: {argument:?} is not a valid argument of {}",
                        fact.as_str()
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
            fact.as_str()
        ))
    })?;
    if !fact.valid_finding(&finding) {
        return Err(FormatError::BadFinding(format!(
            "detect.finding: {} cannot print {finding:?}",
            fact.as_str()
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
    if step.fact() != detect.fact {
        return Err(FormatError::StepMismatch(format!(
            "fix.step: {} needs detect.fact = {:?}, not {:?}",
            step.as_str(),
            step.fact().as_str(),
            detect.fact.as_str()
        )));
    }
    if let Finding::Value(finding) = &detect.finding
        && !step.repairs().contains(&finding.as_str())
    {
        return Err(FormatError::BadFinding(format!(
            "detect.finding: {} does not repair {finding:?}",
            step.as_str()
        )));
    }
    match step {
        StepType::SshDisablePasswordLogin | StepType::AccountLock => {
            if raw.allowed.is_some() {
                return Err(FormatError::BadParameter(format!(
                    "fix.allowed: {} takes no allowed addresses",
                    step.as_str()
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
            None => !self.detect.fact.takes_argument(),
            Some(a) => {
                self.detect.fact.takes_argument() && self.detect.arguments.iter().any(|x| x == a)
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

/// An account name: `^[a-z_][a-z0-9_-]{0,31}$`.
fn valid_account_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// A port: a decimal from 1 to 65535 with no leading zero.
fn valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && !s.starts_with('0')
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|p| p <= 65_535)
}

/// A package name: `^[a-z0-9][a-z0-9+.-]+$`.
fn valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'+' || c == b'.' || c == b'-'
        })
}

/// A value of `os_release`, also a distribution key of `detect.below`: `<id> <version>`, two
/// parts of `^[a-z0-9._-]+$` separated by one space.
fn valid_distribution(s: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            })
    };
    s.split_once(' ')
        .is_some_and(|(id, version)| part(id) && part(version))
}

/// A plan id: `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`.
fn valid_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// A decimal from `min` to `max` with no leading zero.
fn decimal_in(s: &str, min: u32, max: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 3 || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| (min..=max).contains(n))
}

/// Splits an entry at its first `/` into the address and the prefix length, which must be
/// from 1 to `max`.
fn split_prefix(entry: &str, max: u32) -> Option<(&str, u32)> {
    match entry.split_once('/') {
        None => Some((entry, max)),
        Some((address, prefix)) => Some((address, decimal_in(prefix, 1, max)?)),
    }
}

/// An IPv4 entry: four decimal octets with no leading zero, an optional prefix length from 1
/// to 32, and no host bit set past the prefix.
fn valid_ipv4_entry(entry: &str) -> bool {
    let Some((address, prefix)) = split_prefix(entry, 32) else {
        return false;
    };
    let octets: Vec<&str> = address.split('.').collect();
    if octets.len() != 4 {
        return false;
    }
    let mut value: u32 = 0;
    for octet in octets {
        let Some(n) = decimal_in(octet, 0, 255) else {
            return false;
        };
        value = value << 8 | n;
    }
    value.checked_shl(prefix).unwrap_or(0) == 0
}

/// The groups of one side of an IPv6 address, separated by single colons: 1 to 4 lower-case
/// hexadecimal digits each with no leading zero. An empty side has no group.
fn hextets(side: &str) -> Option<Vec<u16>> {
    if side.is_empty() {
        return Some(Vec::new());
    }
    let mut groups = Vec::new();
    for group in side.split(':') {
        let b = group.as_bytes();
        let form = !b.is_empty()
            && b.len() <= 4
            && (group == "0" || b[0] != b'0')
            && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !form || groups.len() == 8 {
            return None;
        }
        groups.push(u16::from_str_radix(group, 16).ok()?);
    }
    Some(groups)
}

/// An IPv6 entry: lower-case groups with at most one `::`, eight groups without it and at most
/// seven with it, no IPv4 tail, an optional prefix length from 1 to 128, and no host bit set
/// past the prefix.
fn valid_ipv6_entry(entry: &str) -> bool {
    let Some((address, prefix)) = split_prefix(entry, 128) else {
        return false;
    };
    if address.is_empty()
        || !address
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b':'))
    {
        return false;
    }
    let groups = match address.split_once("::") {
        Some((left, right)) => {
            let (Some(left), Some(right)) = (hextets(left), hextets(right)) else {
                return false;
            };
            if left.len() + right.len() > 7 {
                return false;
            }
            let mut groups = left;
            groups.resize(8 - right.len(), 0);
            groups.extend(right);
            groups
        }
        None => match hextets(address) {
            Some(groups) if groups.len() == 8 => groups,
            _ => return false,
        },
    };
    let value = groups.iter().fold(0u128, |v, &g| v << 16 | u128::from(g));
    value.checked_shl(prefix).unwrap_or(0) == 0
}

/// A list of allowed addresses: 1 to 16 IPv4 or IPv6 entries separated by commas, with no
/// empty entry and no blank.
fn valid_addresses(list: &str) -> bool {
    let entries: Vec<&str> = list.split(',').collect();
    !list.is_empty()
        && entries.len() <= 16
        && entries.iter().all(|e| {
            if e.contains(':') {
                valid_ipv6_entry(e)
            } else {
                valid_ipv4_entry(e)
            }
        })
}

/// A Debian version: `[epoch:]upstream[-revision]`. The epoch is a decimal, the upstream
/// version starts with a digit and holds letters, digits and `.+~-`, and the revision holds
/// letters, digits and `.+~`.
fn valid_debian_version(s: &str) -> bool {
    let (epoch, upstream, revision) = split_debian_version(s);
    let epoch_ok = epoch.is_none_or(|e| !e.is_empty() && e.parse::<u32>().is_ok());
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
fn split_debian_version(s: &str) -> (Option<&str>, &str, Option<&str>) {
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
fn compare_debian_versions(a: &str, b: &str) -> Ordering {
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
fn weight(c: Option<u8>) -> i32 {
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
fn compare_part(a: &str, b: &str) -> Ordering {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_follow_the_lists() {
        assert_eq!(Fact::ALL.map(Fact::as_str), FACTS);
        assert_eq!(StepType::ALL.map(StepType::as_str), STEP_TYPES);
        assert_eq!(Health::ALL.map(Health::as_str), HEALTH_TYPES);
    }

    #[test]
    fn debian_versions_compare_as_dpkg_does() {
        let cmp = compare_debian_versions;
        assert_eq!(cmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(cmp("1:0.9", "2.0"), Ordering::Greater);
        assert_eq!(cmp("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(cmp("2.30", "2.4"), Ordering::Greater);
        assert_eq!(cmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(cmp("1.0a", "1.0+"), Ordering::Less);
        assert_eq!(cmp("1.0", "1.0a"), Ordering::Less);
        assert_eq!(cmp("2.36-9+deb12u7", "2.36-9+deb12u10"), Ordering::Less);
        assert_eq!(cmp("1.01", "1.1"), Ordering::Equal);
    }

    #[test]
    fn debian_version_forms() {
        for ok in [
            "1.0",
            "1:2.3-4",
            "2.36-9+deb12u7",
            "1.0~rc1",
            "0",
            "1.2-3-4",
            "10:1a.b+c~d",
        ] {
            assert!(valid_debian_version(ok), "{ok}");
        }
        for bad in [
            "", "a1.0", "1.0-", ":1.0", "x:1.0", "1.0 ", "1.0-a_b", "-1", "1:", "1.0/2",
        ] {
            assert!(!valid_debian_version(bad), "{bad}");
        }
    }

    #[test]
    fn refused_ports() {
        for port in ["0", "65536", "022", "1a", "-1", "", "99999", " 22", "22 "] {
            assert!(!valid_port(port), "{port:?}");
        }
        for port in ["1", "22", "65535"] {
            assert!(valid_port(port), "{port:?}");
        }
    }

    #[test]
    fn refused_address_lists() {
        let seventeen = (1..=17)
            .map(|i| format!("10.0.0.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let sixteen = (1..=16)
            .map(|i| format!("10.0.0.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        for list in [
            "10.0.0.256",
            "10.0.0",
            "010.0.0.1",
            "10.0.0.1/33",
            "10.0.0.0/0",
            "10.0.0.1/8",
            "10.0.0.0/08",
            "10.0.0.1/",
            "10.0.0.0.1",
            "::/0",
            "2001:DB8::1",
            "2001:db8:::1",
            "2001:db8::1::2",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8::",
            "::ffff:10.0.0.1",
            "2001:db8::/129",
            "2001:db8::1/64",
            "2001:0db8::1",
            "2001:db8::12345",
            ":1::",
            "10.0.0.1,",
            ",10.0.0.1",
            "10.0.0.1,,10.0.0.2",
            seventeen.as_str(),
            "any",
            "",
            "10.0.0.1/32/1",
            "10.0.0.1, 10.0.0.2",
            " 10.0.0.1",
        ] {
            assert!(!valid_addresses(list), "{list:?}");
        }
        for list in [
            "10.0.0.1",
            "10.0.0.0/8,fd00::/8",
            "0.0.0.0/1",
            "::1",
            "::/1",
            "2001:db8::/32",
            "1:2:3:4:5:6:7::",
            "1:2:3:4:5:6:7:8",
            "fe80::1:0/112",
            sixteen.as_str(),
        ] {
            assert!(valid_addresses(list), "{list:?}");
        }
    }

    #[test]
    fn refused_account_names() {
        for name in [
            "Admin",
            "1admin",
            "admin;",
            "abcdefghijabcdefghijabcdefghijabc",
            "",
        ] {
            assert!(!valid_account_name(name), "{name:?}");
        }
        for name in ["admin", "_x", "seawall-read", "a1_-"] {
            assert!(valid_account_name(name), "{name:?}");
        }
    }

    #[test]
    fn package_names_and_plan_ids() {
        for name in ["libc6", "g++", "a.b-c"] {
            assert!(valid_package_name(name), "{name:?}");
        }
        for name in ["a", "", "Libc6", "-x", "lib c", "x_y"] {
            assert!(!valid_package_name(name), "{name:?}");
        }
        let long = "a".repeat(65);
        for id in ["", "-p", long.as_str(), "a/b", "..", ".", ".p1", "p 1"] {
            assert!(!valid_plan_id(id), "{id:?}");
        }
        for id in ["p1", "A_1-b", "_", "none"] {
            assert!(valid_plan_id(id), "{id:?}");
        }
    }

    #[test]
    fn distribution_forms() {
        for ok in ["debian 13", "ubuntu 24.04", "opensuse-leap 15.6", "a_b 1"] {
            assert!(valid_distribution(ok), "{ok:?}");
        }
        for bad in [
            "",
            "debian",
            "debian13",
            " debian 13",
            "debian 13 ",
            "debian  13",
            "Debian 13",
            "debian 13 trixie",
            "debian\t13",
            "debian 1/3",
            "debian ",
            " 13",
        ] {
            assert!(!valid_distribution(bad), "{bad:?}");
        }
    }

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
