//! The outside check files: weaknesses of a domain that are seen from outside a server.
//!
//! "Outside checks" of docs/designs/domain_assessment.md gives the format. A file names one
//! [`Observation`] and the values of it that are a finding, and holds the texts of its guidance.
//! [`parse_outside`] reads one file and refuses every key, value and placeholder that the design
//! does not list. [`OutsideLibrary::built_in`] loads the files of checks-library/outside/, with the
//! host labels and the DKIM selectors. [`OutsideCheck::state_of`] gives the state of one result and
//! [`line_state`] that of a check line.
//!
//! The files of the active checks, `ports.toml` and the rule that refuses a port it does not list
//! are not built yet. No active observation is in [`OBSERVATIONS`], so no active file loads.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use crate::format::valid_id;

/// The check files of checks-library/outside/, by file name.
const FILES: &[(&str, &str)] = &[
    (
        "caa-missing.toml",
        include_str!("../../../checks-library/outside/caa-missing.toml"),
    ),
    (
        "cname-dangling.toml",
        include_str!("../../../checks-library/outside/cname-dangling.toml"),
    ),
    (
        "dkim-weak.toml",
        include_str!("../../../checks-library/outside/dkim-weak.toml"),
    ),
    (
        "dmarc-missing.toml",
        include_str!("../../../checks-library/outside/dmarc-missing.toml"),
    ),
    (
        "dmarc-weak.toml",
        include_str!("../../../checks-library/outside/dmarc-weak.toml"),
    ),
    (
        "mta-sts-missing.toml",
        include_str!("../../../checks-library/outside/mta-sts-missing.toml"),
    ),
    (
        "spf-lookup-limit.toml",
        include_str!("../../../checks-library/outside/spf-lookup-limit.toml"),
    ),
    (
        "spf-missing.toml",
        include_str!("../../../checks-library/outside/spf-missing.toml"),
    ),
    (
        "spf-permissive.toml",
        include_str!("../../../checks-library/outside/spf-permissive.toml"),
    ),
    (
        "spoofing-risk.toml",
        include_str!("../../../checks-library/outside/spoofing-risk.toml"),
    ),
];

/// The host labels that a passive run tries under a domain.
const LABELS: &str = include_str!("../../../checks-library/outside/labels.txt");

/// The DKIM selectors that a passive run reads.
const DKIM_SELECTORS: &str = include_str!("../../../checks-library/outside/dkim-selectors.txt");

/// The placeholders of the guidance texts. Any other brace refuses the file.
const PLACEHOLDERS: [&str; 8] = [
    "{domain}",
    "{host}",
    "{address}",
    "{port}",
    "{value}",
    "{evidence}",
    "{suggested}",
    "{reason}",
];

/// The most characters of a guidance text.
const MAX_TEXT: usize = 1000;

/// The most characters of a DNS label.
const MAX_LABEL: usize = 63;

/// Who makes an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The lookup service, from DNS answers.
    Passive,
    /// The probe.
    Active,
}

impl Phase {
    /// The value of the key `phase`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
        }
    }
}

/// What one result of a check is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// One result for the domain.
    Domain,
    /// One result for each host.
    Host,
}

impl Scope {
    /// The value of the key `scope`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
        }
    }
}

/// What the code behind a check looks at, with the closed list of the values it returns.
#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    /// The value of the key `observe`.
    pub name: &'static str,
    /// Who makes the observation.
    pub phase: Phase,
    /// What one result is about.
    pub scope: Scope,
    /// The values that a check judges: each is a finding or clean.
    pub values: &'static [&'static str],
    /// The values that say why there was nothing to judge.
    pub not_checked: &'static [&'static str],
}

const fn passive(
    name: &'static str,
    scope: Scope,
    values: &'static [&'static str],
    not_checked: &'static [&'static str],
) -> Observation {
    Observation {
        name,
        phase: Phase::Passive,
        scope,
        values,
        not_checked,
    }
}

/// The passive observations of the table "Observations" of the design, in its order.
pub static OBSERVATIONS: [Observation; 10] = [
    passive(
        "spf_record",
        Scope::Domain,
        &["one", "missing", "multiple"],
        &["file_proof_only"],
    ),
    passive(
        "spf_all",
        Scope::Domain,
        &["fail", "softfail", "neutral", "pass", "no_all"],
        &["no_spf", "file_proof_only"],
    ),
    passive(
        "spf_lookups",
        Scope::Domain,
        &["within_limit", "over_limit", "loop"],
        &["no_spf", "file_proof_only"],
    ),
    passive(
        "dmarc_record",
        Scope::Domain,
        &["one", "missing", "multiple"],
        &["file_proof_only"],
    ),
    passive(
        "dmarc_policy",
        Scope::Domain,
        &[
            "reject",
            "quarantine",
            "none",
            "reject_partial",
            "quarantine_partial",
        ],
        &["no_dmarc", "file_proof_only"],
    ),
    passive(
        "dkim_keys",
        Scope::Domain,
        &["strong", "weak_rsa"],
        &["no_selector", "file_proof_only"],
    ),
    passive(
        "mta_sts_record",
        Scope::Domain,
        &["present", "missing"],
        &["no_mx", "file_proof_only"],
    ),
    passive(
        "caa_record",
        Scope::Domain,
        &["present", "missing"],
        &["file_proof_only"],
    ),
    passive(
        "spoofing_level",
        Scope::Domain,
        &["low", "medium", "high"],
        &["file_proof_only"],
    ),
    passive(
        "cname_target",
        Scope::Host,
        &["resolves", "nxdomain"],
        &["no_cname"],
    ),
];

/// Why a file of checks-library/outside/ was refused. The message names the file, and the key or
/// the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutsideError {
    /// The text is not TOML, a key is unknown, or a key is missing or has the wrong type.
    Toml(String),
    /// `id` does not match `^[a-z0-9][a-z0-9-]{0,63}$`.
    BadId(String),
    /// The name of the file is not `<id>.toml`.
    FileName(String),
    /// `phase` is not `passive` or `active`.
    BadPhase(String),
    /// `scope` is not `domain` or `host`.
    BadScope(String),
    /// `observe` is not in [`OBSERVATIONS`].
    UnknownObservation(String),
    /// `phase` is not the phase of the observation.
    PhaseMismatch(String),
    /// `scope` is not the scope of the observation.
    ScopeMismatch(String),
    /// `finding` holds no value.
    EmptyFinding(String),
    /// `finding` repeats a value, or holds one that the observation does not judge.
    BadFinding(String),
    /// A passive file has `applies`, `ports` or `paths`.
    ActiveKey(String),
    /// A guidance text is empty or too long.
    BadText(String),
    /// A guidance text has a brace that is not part of a listed placeholder.
    BadPlaceholder(String),
    /// `related_inside` is not the id of an inside check.
    UnknownInside(String),
    /// Two files have the same id.
    RepeatedId(String),
    /// A line of a list of names is not one DNS label, or repeats an earlier line.
    BadName(String),
}

impl fmt::Display for OutsideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(m)
            | Self::BadId(m)
            | Self::FileName(m)
            | Self::BadPhase(m)
            | Self::BadScope(m)
            | Self::UnknownObservation(m)
            | Self::PhaseMismatch(m)
            | Self::ScopeMismatch(m)
            | Self::EmptyFinding(m)
            | Self::BadFinding(m)
            | Self::ActiveKey(m)
            | Self::BadText(m)
            | Self::BadPlaceholder(m)
            | Self::UnknownInside(m)
            | Self::RepeatedId(m)
            | Self::BadName(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for OutsideError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOutside {
    id: String,
    phase: String,
    scope: String,
    observe: String,
    finding: Vec<String>,
    related_inside: Option<String>,
    // The keys of an active file. Any value of them refuses a passive file.
    applies: Option<toml::Value>,
    ports: Option<toml::Value>,
    paths: Option<toml::Value>,
    guidance: RawGuidance,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuidance {
    title: String,
    change: String,
    breaks: String,
    verify: String,
    #[serde(default)]
    not_checked: String,
}

/// The texts of a guidance card, with their placeholders not filled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guidance {
    /// What is wrong.
    pub title: String,
    /// What a person changes.
    pub change: String,
    /// What the change can break.
    pub breaks: String,
    /// How the next run checks the change.
    pub verify: String,
    /// The text for a check that is `not_checked`. `None` when the file has none or an empty one.
    pub not_checked: Option<String>,
}

/// One outside check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideCheck {
    id: String,
    observation: &'static Observation,
    finding: Vec<String>,
    related_inside: Option<String>,
    guidance: Guidance,
}

impl OutsideCheck {
    /// The id, which is also the name of the file without `.toml`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Who makes the observation of the check.
    pub fn phase(&self) -> Phase {
        self.observation.phase
    }

    /// What one result of the check is about.
    pub fn scope(&self) -> Scope {
        self.observation.scope
    }

    /// Whether a passive run judges the check once for a domain.
    pub fn is_passive_of_domain(&self) -> bool {
        (self.phase(), self.scope()) == (Phase::Passive, Scope::Domain)
    }

    /// The observation that the check judges.
    pub fn observation(&self) -> &'static Observation {
        self.observation
    }

    /// The values that are a finding, in the order of the file.
    pub fn finding(&self) -> &[String] {
        &self.finding
    }

    /// The id of the inside check that reads the same weakness on the server.
    pub fn related_inside(&self) -> Option<&str> {
        self.related_inside.as_deref()
    }

    /// The texts of the guidance card.
    pub fn guidance(&self) -> &Guidance {
        &self.guidance
    }

    /// The state of a result with this value. A "Not checked" value is also the reason of the
    /// result. `None` for a value that the observation does not have. No value gives
    /// [`ResultState::CheckFailed`]: that is a result that was not read, which the caller knows.
    pub fn state_of(&self, value: &str) -> Option<ResultState> {
        if self.finding.iter().any(|v| v == value) {
            Some(ResultState::Finding)
        } else if self.observation.not_checked.contains(&value) {
            Some(ResultState::NotChecked)
        } else if self.observation.values.contains(&value) {
            Some(ResultState::Clean)
        } else {
            None
        }
    }
}

/// The state of one result, or of a check line. The order of the variants is the rule of
/// [`line_state`]: a later one hides an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResultState {
    /// The value is not a finding.
    Clean,
    /// There was nothing to judge.
    NotChecked,
    /// The value was not read.
    CheckFailed,
    /// The value is a finding.
    Finding,
}

impl ResultState {
    /// The name of the state in the record.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::NotChecked => "not_checked",
            Self::CheckFailed => "check_failed",
            Self::Finding => "finding",
        }
    }
}

/// The state of a check line from the states of its results: `finding` when any result is one,
/// else `check_failed`, else `not_checked`, else `clean`. So a line is `clean` only when every
/// result is. `None` for a line with no result, because nothing was read.
pub fn line_state(results: impl IntoIterator<Item = ResultState>) -> Option<ResultState> {
    results.into_iter().max()
}

/// Reads one outside check file. `inside_ids` holds the ids that `related_inside` can name: those
/// of [`Library::ids`](crate::Library::ids) for the built-in library.
pub fn parse_outside(
    file_name: &str,
    text: &str,
    inside_ids: &BTreeSet<&str>,
) -> Result<OutsideCheck, OutsideError> {
    let at = |key: &str, detail: String| format!("{file_name}: {key}: {detail}");
    let raw: RawOutside =
        toml::from_str(text).map_err(|e| OutsideError::Toml(format!("{file_name}: {e}")))?;

    if !valid_id(&raw.id) {
        return Err(OutsideError::BadId(at(
            "id",
            "does not match ^[a-z0-9][a-z0-9-]{0,63}$".into(),
        )));
    }
    if file_name.strip_suffix(".toml") != Some(raw.id.as_str()) {
        return Err(OutsideError::FileName(at(
            "id",
            format!("the file of {:?} is not {}.toml", raw.id, raw.id),
        )));
    }
    let phase = match raw.phase.as_str() {
        "passive" => Phase::Passive,
        "active" => Phase::Active,
        other => {
            return Err(OutsideError::BadPhase(at(
                "phase",
                format!("{other:?} is not passive or active"),
            )));
        }
    };
    let scope = match raw.scope.as_str() {
        "domain" => Scope::Domain,
        "host" => Scope::Host,
        other => {
            return Err(OutsideError::BadScope(at(
                "scope",
                format!("{other:?} is not domain or host"),
            )));
        }
    };

    let observation = OBSERVATIONS
        .iter()
        .find(|o| o.name == raw.observe)
        .ok_or_else(|| {
            OutsideError::UnknownObservation(at(
                "observe",
                format!("{:?} is not an observation", raw.observe),
            ))
        })?;
    if phase != observation.phase {
        return Err(OutsideError::PhaseMismatch(at(
            "phase",
            format!("{} is {}", observation.name, observation.phase.as_str()),
        )));
    }
    if scope != observation.scope {
        return Err(OutsideError::ScopeMismatch(at(
            "scope",
            format!(
                "{} has the scope {}",
                observation.name,
                observation.scope.as_str()
            ),
        )));
    }

    if raw.finding.is_empty() {
        return Err(OutsideError::EmptyFinding(at(
            "finding",
            "needs one or more values".into(),
        )));
    }
    for (i, value) in raw.finding.iter().enumerate() {
        let problem = if !observation.values.contains(&value.as_str()) {
            format!("is not a value that {} judges", observation.name)
        } else if raw.finding[..i].contains(value) {
            "is repeated".into()
        } else {
            continue;
        };
        return Err(OutsideError::BadFinding(at(
            "finding",
            format!("{value:?} {problem}"),
        )));
    }

    if phase == Phase::Passive {
        for (key, value) in [
            ("applies", &raw.applies),
            ("ports", &raw.ports),
            ("paths", &raw.paths),
        ] {
            if value.is_some() {
                return Err(OutsideError::ActiveKey(at(
                    key,
                    "a passive file does not have this key".into(),
                )));
            }
        }
    }

    let guidance = raw.guidance;
    let texts = [
        ("guidance.title", &guidance.title, 1),
        ("guidance.change", &guidance.change, 1),
        ("guidance.breaks", &guidance.breaks, 1),
        ("guidance.verify", &guidance.verify, 1),
        ("guidance.not_checked", &guidance.not_checked, 0),
    ];
    for (key, text, least) in texts {
        let length = text.chars().count();
        if !(least..=MAX_TEXT).contains(&length) {
            return Err(OutsideError::BadText(at(
                key,
                format!("needs {least} to {MAX_TEXT} characters, not {length}"),
            )));
        }
    }
    for (key, text, _) in texts {
        if let Some(position) = bad_brace(text) {
            return Err(OutsideError::BadPlaceholder(at(
                key,
                format!(
                    "the brace at character {position} is not part of one of {}",
                    PLACEHOLDERS.join(", ")
                ),
            )));
        }
    }

    let related_inside = raw.related_inside.filter(|id| !id.is_empty());
    if let Some(id) = &related_inside
        && !inside_ids.contains(id.as_str())
    {
        return Err(OutsideError::UnknownInside(at(
            "related_inside",
            format!("{id:?} is not an inside check"),
        )));
    }

    Ok(OutsideCheck {
        id: raw.id,
        observation,
        finding: raw.finding,
        related_inside,
        guidance: Guidance {
            title: guidance.title,
            change: guidance.change,
            breaks: guidance.breaks,
            verify: guidance.verify,
            not_checked: Some(guidance.not_checked).filter(|t| !t.is_empty()),
        },
    })
}

/// The place, counted from 1 in characters, of the first brace outside the listed placeholders.
fn bad_brace(text: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(found) = text[from..].find(['{', '}']) {
        let brace = from + found;
        match PLACEHOLDERS.iter().find(|p| text[brace..].starts_with(**p)) {
            Some(placeholder) => from = brace + placeholder.len(),
            None => return Some(text[..brace].chars().count() + 1),
        }
    }
    None
}

/// Reads a list of DNS labels in the grammar of the provider files: one entry per line, a line feed
/// after each line, no blank line and no comment. An entry is 1 to 63 characters from `a-z`, `0-9`
/// and `-`, with no `-` at either end, and appears once.
pub fn parse_names(file_name: &str, text: &str) -> Result<Vec<String>, OutsideError> {
    let refuse = |line: usize, problem: &str| {
        OutsideError::BadName(format!("{file_name}: line {line}: {problem}"))
    };
    let mut names: Vec<String> = Vec::new();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let number = index + 1;
        let name = line
            .strip_suffix('\n')
            .ok_or_else(|| refuse(number, "no line feed at the end"))?;
        if !valid_label(name) {
            return Err(refuse(number, "not a lower-case DNS label"));
        }
        if names.iter().any(|n| n == name) {
            return Err(refuse(number, "repeated"));
        }
        names.push(name.to_owned());
    }
    if names.is_empty() {
        return Err(refuse(1, "the file is empty"));
    }
    Ok(names)
}

fn valid_label(s: &str) -> bool {
    (1..=MAX_LABEL).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The outside checks, by id, with the two lists of names that a passive run looks up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideLibrary {
    checks: BTreeMap<String, OutsideCheck>,
    labels: Vec<String>,
    dkim_selectors: Vec<String>,
}

impl OutsideLibrary {
    /// The library of the files in checks-library/outside/, embedded at build time. `inside_ids` is
    /// as for [`parse_outside`].
    pub fn built_in(inside_ids: &BTreeSet<&str>) -> Result<OutsideLibrary, OutsideError> {
        Ok(OutsideLibrary {
            checks: parse_files(FILES, inside_ids)?,
            labels: parse_names("labels.txt", LABELS)?,
            dkim_selectors: parse_names("dkim-selectors.txt", DKIM_SELECTORS)?,
        })
    }

    /// The check of this id.
    pub fn check(&self, id: &str) -> Option<&OutsideCheck> {
        self.checks.get(id)
    }

    /// The checks, in id order.
    pub fn checks(&self) -> impl Iterator<Item = &OutsideCheck> {
        self.checks.values()
    }

    /// The host labels, in the order of the file.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// The DKIM selectors, in the order of the file.
    pub fn dkim_selectors(&self) -> &[String] {
        &self.dkim_selectors
    }

    /// The data that decides the results of a passive run, about a domain and about its hosts: each
    /// passive check file, the DKIM selectors and the host labels. Each entry is the logical name,
    /// which is the path under checks-library/, and the text.
    pub fn passive_data(&self) -> Vec<(String, &'static str)> {
        let files = FILES.iter().filter(|(file_name, _)| {
            let id = file_name.strip_suffix(".toml");
            id.and_then(|id| self.check(id))
                .is_some_and(|check| check.phase() == Phase::Passive)
        });
        files
            .chain([
                &("dkim-selectors.txt", DKIM_SELECTORS),
                &("labels.txt", LABELS),
            ])
            .map(|(file_name, text)| (format!("outside/{file_name}"), *text))
            .collect()
    }
}

fn parse_files(
    files: &[(&str, &str)],
    inside_ids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, OutsideCheck>, OutsideError> {
    let mut checks = BTreeMap::new();
    for (file_name, text) in files {
        let check = parse_outside(file_name, text, inside_ids)?;
        if checks.contains_key(&check.id) {
            return Err(OutsideError::RepeatedId(format!(
                "{file_name}: id: repeated in the library"
            )));
        }
        checks.insert(check.id.clone(), check);
    }
    Ok(checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_listed_twice_is_refused() {
        let files = [FILES[0], FILES[1], FILES[0]];
        let error = parse_files(&files, &BTreeSet::new()).expect_err("a repeated id");
        assert!(matches!(error, OutsideError::RepeatedId(_)), "{error:?}");
        assert!(error.to_string().starts_with("caa-missing.toml: id: "));
    }
}
