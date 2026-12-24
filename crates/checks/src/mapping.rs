//! The form of a benchmark mapping: "Mapping files" of docs/designs/check_library_profiles.md.
//!
//! A mapping file is `checks-library/mapping/<short>.toml`. It lists every rule of one version of one
//! benchmark by its identifier, with a status, the checks that cover it and a note in Seawall's own
//! words. Every level refuses an unknown key, and each key has a closed set of values or a strict
//! form, except the name of the benchmark and the note. So a file has no place for the text of a
//! benchmark.
//!
//! This module reads one file at a time. tests/mapping_tests.rs compares the mappings with the check
//! library.

use std::collections::BTreeSet;
use std::fmt;

use protocol::args::valid_distribution;
use serde::Deserialize;

use crate::format::{one_line, valid_id};

/// The mapping files that build.rs embeds: the file name and the text.
const MAPPINGS: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/mappings.rs"));

/// The most characters of `benchmark`.
const MAX_BENCHMARK: usize = 100;
/// The most characters of `source_url`.
const MAX_SOURCE_URL: usize = 300;
/// The most characters of `note`.
const MAX_NOTE: usize = 400;

/// The mapping files in checks-library/mapping/, embedded at build time, in the order of their names.
pub fn built_in() -> Result<Vec<Mapping>, MappingError> {
    MAPPINGS
        .iter()
        .map(|(file_name, text)| Mapping::parse(file_name, text))
        .collect()
}

/// The mapping of one benchmark version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The name of the benchmark.
    pub benchmark: String,
    /// `<kind>-<distribution>-<version>` in lower case, such as `stig-ubuntu-24.04-v1r6`. The file
    /// name is `<short>.toml`.
    pub short: String,
    /// `V<n>R<n>` for a STIG, `<n>.<n>.<n>` for CIS.
    pub version: String,
    /// The release that the benchmark is for, a value of `os_release`.
    pub distribution: String,
    /// The publisher.
    pub publisher: Publisher,
    /// The rules, in the order of the file.
    pub items: Vec<Item>,
}

/// The publisher of a benchmark, with what only its mapping files hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Publisher {
    /// A STIG of DISA.
    Stig {
        /// The address of the archive that the rules come from.
        source_url: String,
        /// The SHA-256 of that archive.
        source_sha256: String,
    },
    /// A CIS Benchmark.
    Cis,
}

/// One rule of a benchmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The STIG id, such as `UBTU-24-100010`, or the CIS recommendation number, such as `99.1`.
    pub id: String,
    /// The keys that only a rule of this publisher has.
    pub rule: Rule,
    /// What Seawall does about the rule.
    pub status: Status,
    /// The ids of the checks that cover the rule. Empty unless the status is
    /// [`Status::DetectedAndFixable`] or [`Status::Detected`].
    pub checks: Vec<String>,
    /// The note, in Seawall's own words.
    pub note: Option<String>,
}

/// The keys of a rule that differ between a STIG and CIS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// A rule of a STIG.
    Stig {
        /// The vulnerability id, `V-<digits>`.
        vuln_id: String,
        /// The rule id, `SV-<digits>r<digits>_rule`.
        rule_id: String,
        /// The severity.
        severity: Severity,
        /// The control correlation identifiers, each `CCI-<6 digits>`.
        cci: Vec<String>,
    },
    /// A recommendation of CIS.
    Cis {
        /// The level.
        level: Level,
        /// The assessment.
        assessment: Assessment,
    },
}

/// The severity of a STIG rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// `CAT I`, the highest.
    CatI,
    /// `CAT II`.
    CatII,
    /// `CAT III`.
    CatIII,
}

/// The level of a CIS recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `L1 server`.
    L1Server,
    /// `L2 server`.
    L2Server,
}

/// How CIS assesses a recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assessment {
    /// `automated`.
    Automated,
    /// `manual`.
    Manual,
}

/// What Seawall does about a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `detected-and-fixable`: the helper performs the fix of every listed check.
    DetectedAndFixable,
    /// `detected`: at least one listed check has no fix that the helper performs.
    Detected,
    /// `manual`: the rule needs the judgment of a person.
    Manual,
    /// `not-covered`: no check covers the rule.
    NotCovered,
    /// `not-applicable`: the rule is about something that a server does not have.
    NotApplicable,
    /// `unreviewed`: nobody has compared the rule with the library yet.
    Unreviewed,
}

/// Why a mapping file was refused. The message names the file, the item and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingError(String);

impl fmt::Display for MappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MappingError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMapping {
    benchmark: String,
    short: String,
    version: String,
    distribution: String,
    source_url: Option<String>,
    source_sha256: Option<String>,
    #[serde(default)]
    item: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    id: String,
    vuln_id: Option<String>,
    rule_id: Option<String>,
    severity: Option<String>,
    cci: Option<Vec<String>>,
    level: Option<String>,
    assessment: Option<String>,
    status: String,
    #[serde(default)]
    checks: Vec<String>,
    note: Option<String>,
}

/// Where a refusal is: the file, or the file and the id of an item.
struct At(String);

impl At {
    fn error(&self, key: &str, detail: impl fmt::Display) -> MappingError {
        MappingError(format!("{}: {key}: {detail}", self.0))
    }

    /// The value of a key that this publisher needs.
    fn required<T>(&self, key: &str, value: Option<T>) -> Result<T, MappingError> {
        value.ok_or_else(|| self.error(key, "missing"))
    }

    /// Refuses a key that belongs to the other publisher.
    fn refuse<T>(&self, key: &str, value: &Option<T>, owner: &str) -> Result<(), MappingError> {
        match value {
            None => Ok(()),
            Some(_) => Err(self.error(key, format_args!("only a {owner} mapping has this key"))),
        }
    }

    /// The text, when it has the form.
    fn form(
        &self,
        key: &str,
        value: String,
        valid: impl Fn(&str) -> bool,
        form: &str,
    ) -> Result<String, MappingError> {
        if valid(&value) {
            Ok(value)
        } else {
            Err(self.error(key, format_args!("{value:?} is not {form}")))
        }
    }

    /// A free text, when it is one line of 1 to `max` characters. The message does not repeat it.
    fn words(&self, key: &str, value: String, max: usize) -> Result<String, MappingError> {
        if one_line(&value, max) {
            Ok(value)
        } else {
            Err(self.error(
                key,
                format_args!("needs one line of 1 to {max} characters with no blank at either end"),
            ))
        }
    }

    /// The entry of a closed list that the text names.
    fn one_of<T: Copy>(
        &self,
        key: &str,
        value: &str,
        list: &[(&str, T)],
    ) -> Result<T, MappingError> {
        match list.iter().find(|(name, _)| *name == value) {
            Some((_, entry)) => Ok(*entry),
            None => {
                let names: Vec<&str> = list.iter().map(|(name, _)| *name).collect();
                Err(self.error(
                    key,
                    format_args!("{value:?} is not one of {}", names.join(", ")),
                ))
            }
        }
    }

    /// Refuses a list that holds a value twice.
    fn distinct(&self, key: &str, values: &[String]) -> Result<(), MappingError> {
        let mut seen = BTreeSet::new();
        match values.iter().find(|v| !seen.insert(*v)) {
            Some(value) => Err(self.error(key, format_args!("{value:?} is repeated"))),
            None => Ok(()),
        }
    }
}

/// One or more ASCII digits.
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// Exactly `count` ASCII digits.
fn digits_of(s: &str, count: usize) -> bool {
    s.len() == count && digits(s)
}

/// A whole number with no zero in front.
fn number(s: &str) -> bool {
    digits(s) && (s == "0" || !s.starts_with('0'))
}

/// `V<n>R<n>`.
fn stig_version(s: &str) -> bool {
    s.strip_prefix('V')
        .and_then(|s| s.split_once('R'))
        .is_some_and(|(version, release)| number(version) && number(release))
}

/// `<n>.<n>.<n>`.
fn cis_version(s: &str) -> bool {
    s.split('.').count() == 3 && s.split('.').all(number)
}

/// `<2 to 8 capital letters>-<2 digits>-<6 digits>`.
fn stig_id(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    matches!(parts[..], [product, release, rule]
        if (2..=8).contains(&product.len())
            && product.bytes().all(|c| c.is_ascii_uppercase())
            && digits_of(release, 2)
            && digits_of(rule, 6))
}

/// Two or more numbers with dots between them.
fn cis_id(s: &str) -> bool {
    s.contains('.') && s.split('.').all(number)
}

fn vuln_id(s: &str) -> bool {
    s.strip_prefix("V-").is_some_and(digits)
}

fn rule_id(s: &str) -> bool {
    s.strip_prefix("SV-")
        .and_then(|s| s.strip_suffix("_rule"))
        .and_then(|s| s.split_once('r'))
        .is_some_and(|(rule, revision)| digits(rule) && digits(revision))
}

fn cci(s: &str) -> bool {
    s.strip_prefix("CCI-").is_some_and(|s| digits_of(s, 6))
}

/// The form of `source_url`: an `https://` address.
pub fn valid_source_url(s: &str) -> bool {
    s.strip_prefix("https://").is_some_and(|s| !s.is_empty())
        && s.chars().count() <= MAX_SOURCE_URL
        && !s.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// The form of `source_sha256`: 64 lower-case hexadecimal digits.
pub fn valid_source_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Mapping {
    /// Reads one mapping file. `file_name` is its name with `.toml`, which `short` must match.
    pub fn parse(file_name: &str, text: &str) -> Result<Mapping, MappingError> {
        let at = At(file_name.to_string());
        let raw: RawMapping =
            toml::from_str(text).map_err(|e| MappingError(format!("{file_name}: {e}")))?;
        let benchmark = at.words("benchmark", raw.benchmark, MAX_BENCHMARK)?;
        let distribution = at.form(
            "distribution",
            raw.distribution,
            valid_distribution,
            "one release, such as ubuntu 24.04",
        )?;
        let (kind, publisher, version) = if raw.short.starts_with("stig-") {
            let source_url = at.form(
                "source_url",
                at.required("source_url", raw.source_url)?,
                valid_source_url,
                &format!("an https:// address of at most {MAX_SOURCE_URL} characters"),
            )?;
            let source_sha256 = at.form(
                "source_sha256",
                at.required("source_sha256", raw.source_sha256)?,
                valid_source_sha256,
                "64 lower-case hexadecimal digits",
            )?;
            let version = at.form("version", raw.version, stig_version, "V<n>R<n>")?;
            let publisher = Publisher::Stig {
                source_url,
                source_sha256,
            };
            ("stig", publisher, version)
        } else if raw.short.starts_with("cis-") {
            at.refuse("source_url", &raw.source_url, "STIG")?;
            at.refuse("source_sha256", &raw.source_sha256, "STIG")?;
            let version = at.form("version", raw.version, cis_version, "<n>.<n>.<n>")?;
            ("cis", Publisher::Cis, version)
        } else {
            return Err(at.error(
                "short",
                format_args!("{:?} does not start with stig- or cis-", raw.short),
            ));
        };
        let short = format!("{kind}-{distribution}-{version}")
            .replace(' ', "-")
            .to_ascii_lowercase();
        if raw.short != short {
            return Err(at.error(
                "short",
                format_args!(
                    "{:?} is not {short:?}, which distribution and version give",
                    raw.short
                ),
            ));
        }
        if file_name != format!("{short}.toml") {
            return Err(at.error("short", format_args!("the file name is not {short}.toml")));
        }
        if raw.item.is_empty() {
            return Err(at.error("item", "needs one or more items"));
        }
        let mut items = Vec::new();
        // The ids of a rule, each with its key.
        let mut seen = BTreeSet::new();
        for item in raw.item {
            let item = parse_item(file_name, &publisher, item)?;
            let mut ids = vec![("id", item.id.clone())];
            if let Rule::Stig {
                vuln_id, rule_id, ..
            } = &item.rule
            {
                ids.push(("vuln_id", vuln_id.clone()));
                ids.push(("rule_id", rule_id.clone()));
            }
            for (key, id) in ids {
                if !seen.insert((key, id.clone())) {
                    let at = At(format!("{file_name}: {}", item.id));
                    return Err(at.error(key, format_args!("{id:?} is repeated in the file")));
                }
            }
            items.push(item);
        }
        Ok(Mapping {
            benchmark,
            short,
            version,
            distribution,
            publisher,
            items,
        })
    }
}

fn parse_item(file_name: &str, publisher: &Publisher, raw: RawItem) -> Result<Item, MappingError> {
    let at = At(format!("{file_name}: {}", raw.id));
    let (id, rule) = match publisher {
        Publisher::Stig { .. } => {
            let id = at.form("id", raw.id, stig_id, "a STIG id, such as UBTU-24-100010")?;
            at.refuse("level", &raw.level, "CIS")?;
            at.refuse("assessment", &raw.assessment, "CIS")?;
            let vuln_id = at.form(
                "vuln_id",
                at.required("vuln_id", raw.vuln_id)?,
                vuln_id,
                "V-<digits>",
            )?;
            let rule_id = at.form(
                "rule_id",
                at.required("rule_id", raw.rule_id)?,
                rule_id,
                "SV-<digits>r<digits>_rule",
            )?;
            let severity = at.one_of(
                "severity",
                &at.required("severity", raw.severity)?,
                &[
                    ("CAT I", Severity::CatI),
                    ("CAT II", Severity::CatII),
                    ("CAT III", Severity::CatIII),
                ],
            )?;
            let mut ccis = Vec::new();
            for value in at.required("cci", raw.cci)? {
                ccis.push(at.form("cci", value, cci, "CCI-<6 digits>")?);
            }
            if ccis.is_empty() {
                return Err(at.error("cci", "needs one or more values"));
            }
            at.distinct("cci", &ccis)?;
            let rule = Rule::Stig {
                vuln_id,
                rule_id,
                severity,
                cci: ccis,
            };
            (id, rule)
        }
        Publisher::Cis => {
            let id = at.form("id", raw.id, cis_id, "a CIS number, such as 99.1")?;
            at.refuse("vuln_id", &raw.vuln_id, "STIG")?;
            at.refuse("rule_id", &raw.rule_id, "STIG")?;
            at.refuse("severity", &raw.severity, "STIG")?;
            at.refuse("cci", &raw.cci, "STIG")?;
            let level = at.one_of(
                "level",
                &at.required("level", raw.level)?,
                &[
                    ("L1 server", Level::L1Server),
                    ("L2 server", Level::L2Server),
                ],
            )?;
            let assessment = at.one_of(
                "assessment",
                &at.required("assessment", raw.assessment)?,
                &[
                    ("automated", Assessment::Automated),
                    ("manual", Assessment::Manual),
                ],
            )?;
            (id, Rule::Cis { level, assessment })
        }
    };
    let status = at.one_of(
        "status",
        &raw.status,
        &[
            ("detected-and-fixable", Status::DetectedAndFixable),
            ("detected", Status::Detected),
            ("manual", Status::Manual),
            ("not-covered", Status::NotCovered),
            ("not-applicable", Status::NotApplicable),
            ("unreviewed", Status::Unreviewed),
        ],
    )?;
    let covered = matches!(status, Status::DetectedAndFixable | Status::Detected);
    if covered == raw.checks.is_empty() {
        let detail = if covered {
            "needs one or more check ids"
        } else {
            "takes no checks"
        };
        return Err(at.error("checks", format_args!("{} {detail}", raw.status)));
    }
    let mut checks = Vec::new();
    for check in raw.checks {
        checks.push(at.form("checks", check, valid_id, "a check id")?);
    }
    at.distinct("checks", &checks)?;
    let note = match raw.note {
        Some(_) if status == Status::Unreviewed => {
            return Err(at.error("note", "unreviewed takes no note"));
        }
        None if !covered && status != Status::Unreviewed => {
            return Err(at.error("note", format_args!("{} needs a note", raw.status)));
        }
        None => None,
        Some(note) => Some(at.words("note", note, MAX_NOTE)?),
    };
    Ok(Item {
        id,
        rule,
        status,
        checks,
        note,
    })
}
