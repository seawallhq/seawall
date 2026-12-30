//! The area-file format of the check library: "Check format" of docs/designs/check_library.md.
//!
//! An area file is `checks-library/<area>.toml`: a `[defaults]` table and `[[check]]` entries.
//! A check inherits each key of `[defaults]` that it does not set. Every level refuses an
//! unknown key.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use protocol::args::{valid_addresses, valid_check_id, valid_distribution};
use protocol::facts::{Fact, ValueForm, scan_class_form};
use protocol::release::release_of;
use protocol::steps::StepType;
use protocol::tables::{ACCOUNTS, NEVER_LOCKED, PAM_ARGUMENTS, PamArgument};
use serde::Deserialize;

use crate::Class;
use crate::compare::Comparison;
use crate::evaluators::Evaluator;
use crate::library::{
    Check, Combine, Explanation, Fix, ModuleLine, PAM_FAILLOCK, Read, ReadKey, Refs, covers,
    pattern_id,
};

/// The 17 areas, one per line: the names of the area files.
const AREAS: &str = include_str!("areas.txt");

/// The built-in profiles.
pub(crate) const PROFILES: [&str; 2] = ["baseline", "strict"];

const EXPOSURES: [&str; 4] = [
    "initial-access",
    "privilege-escalation",
    "detection",
    "hardening",
];

/// The most reads of one check.
pub(crate) const MAX_READS: usize = 8;

/// The most reads of one check and of every check that it requires, directly or through another.
/// Each check counts its own reads, so a read that two of them share counts twice, as its value is
/// in the lines of both. It bounds the time and the answer of a `fix_plan` of any check.
pub const MAX_TOTAL_READS: usize = 12;

/// Why an area file was refused. The message names the area, the check id and the key. For a key of
/// the `[defaults]` table, `[defaults]` stands in the place of the check id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// The text is not TOML, a key is unknown, or a key is missing or has the wrong type.
    Toml(String),
    /// `id` does not match `^[a-z0-9][a-z0-9-]{0,63}$`.
    BadId(String),
    /// The `fact` of a read is not in [`FACTS`](crate::FACTS).
    UnknownFact(String),
    /// The `argument` of a read is missing, extra or breaks the helper's form.
    BadArgument(String),
    /// `fix.step` is not a step type that an area file can name: one that the helper performs
    /// ([`IMPLEMENTED_STEPS`](protocol::steps::IMPLEMENTED_STEPS)), or `sshd_set`, `config_set`,
    /// `account_lock_empty`, `account_nologin`, `firewall_default_drop`, `service_disable`,
    /// `service_enable`, `file_restrict`, `glob_restrict`, `sudo_default_set`, `sysctl_set` or
    /// `kmod_disable`, which the helper does not perform yet.
    UnknownStep(String),
    /// `fix.step` needs a read of a fact that the check does not read.
    StepMismatch(String),
    /// A parameter of `fix`, or the argument of a read that the step takes, is missing, extra or
    /// breaks the helper's rules.
    BadParameter(String),
    /// A `human-only` check has `fix`.
    HumanOnly(String),
    /// The name of an area file, or the `area` of a check, is not one of the 17 areas, or
    /// `area` is not the file's area.
    BadArea(String),
    /// An id is repeated across the library.
    RepeatedId(String),
    /// `title` is not 1 to 100 characters.
    BadTitle(String),
    /// `advice` is not 1 to 600 characters.
    BadAdvice(String),
    /// `class` is missing or not `reversible` or `human-only`.
    BadClass(String),
    /// `exposure` is missing or not one of the four exposures.
    BadExposure(String),
    /// `distributions` is missing, empty, repeats a value, or holds a value that is neither one
    /// that `os_release` can print nor a pattern `<id> *`. Or it holds a minor release, such as
    /// `rocky 9.9`, or a pattern beside a release of the same id, or a pattern in a check that reads
    /// another fact than `os_release`.
    BadDistributions(String),
    /// `profiles` is missing, empty, repeats a value, holds a value other than `baseline` and
    /// `strict`, or lacks `strict`.
    BadProfiles(String),
    /// `read` is missing in a check without `evaluator`, or holds no read or more than 8.
    BadReads(String),
    /// `evaluator` is not a known evaluator, or stands beside `read` or a `combine` of the check.
    BadEvaluator(String),
    /// `finding_when` or an entry of `finding_when_by_distribution` is not one comparison, or
    /// does not fit the value form of the fact, or names a distribution that the check does not
    /// list, a pattern, or a minor release such as `rocky 9.9`.
    BadComparison(String),
    /// `unset_is` is missing for a fact that can print an unset word, present for one that
    /// cannot, or not `finding` or `clean`. Or it is `finding` on an account that the fix of the check
    /// locks. The same holds for an entry of `unset_is_by_distribution`.
    BadUnsetIs(String),
    /// `module_line` is on a read that no PAM module can set by an argument that the helper prints,
    /// or it is not a service of `pam_stack`.
    BadModuleLine(String),
    /// `scan_class` is missing in a read of `scan`, stands in a read of another fact, or is not a class
    /// of `scan`.
    BadScanClass(String),
    /// `combine` is not `any`, `all` or `first-and-any`, or `first-and-any` has only one read.
    BadCombine(String),
    /// `retest` is not `findings` or `always`.
    BadRetest(String),
    /// `requires` names an id that is not in the library, the check itself, or a check that does
    /// not cover each distribution of this one, or the requirements form a cycle.
    BadRequires(String),
    /// A `reversible` check has no `fix`.
    NoFix(String),
    /// `refs` is not `none` or `cis-pending`, or `refs_reason` does not fit it: `none` needs one
    /// line of 1 to 200 characters with no blank at either end, and nothing else takes a reason.
    BadRefs(String),
    /// The explanation of a check has only a part of `problem`, `means` and `why`, or a text
    /// breaks its form: one line up to the limit of its key, with no blank at either end, and with
    /// `{item}` once in `problem_one` and no other brace.
    BadExplanation(String),
    /// A built-in check has no explanation and no line in the list of the missing ones, or that
    /// list has a line that does not belong there.
    NoExplanation(String),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(m)
            | Self::BadId(m)
            | Self::UnknownFact(m)
            | Self::BadArgument(m)
            | Self::UnknownStep(m)
            | Self::StepMismatch(m)
            | Self::BadParameter(m)
            | Self::HumanOnly(m)
            | Self::BadArea(m)
            | Self::RepeatedId(m)
            | Self::BadTitle(m)
            | Self::BadAdvice(m)
            | Self::BadClass(m)
            | Self::BadExposure(m)
            | Self::BadDistributions(m)
            | Self::BadProfiles(m)
            | Self::BadReads(m)
            | Self::BadEvaluator(m)
            | Self::BadComparison(m)
            | Self::BadUnsetIs(m)
            | Self::BadModuleLine(m)
            | Self::BadScanClass(m)
            | Self::BadCombine(m)
            | Self::BadRetest(m)
            | Self::BadRequires(m)
            | Self::NoFix(m)
            | Self::BadRefs(m)
            | Self::BadExplanation(m)
            | Self::NoExplanation(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for FormatError {}

/// A check id: [`valid_check_id`], the form that the finding of a plan block has too.
pub fn valid_id(s: &str) -> bool {
    valid_check_id(s)
}

/// Whether the text is one line of 1 to `max` characters: no control character, and no blank at
/// either end.
pub(crate) fn one_line(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.chars().count())
        && !text.contains(char::is_control)
        && text.trim() == text
}

fn is_area(name: &str) -> bool {
    AREAS.lines().any(|l| l == name)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArea {
    defaults: Option<RawDefaults>,
    #[serde(default)]
    check: Vec<RawCheck>,
}

/// The keys that a check can inherit.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    area: Option<String>,
    class: Option<String>,
    exposure: Option<String>,
    distributions: Option<Vec<String>>,
    profiles: Option<Vec<String>>,
    combine: Option<String>,
    retest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    id: String,
    title: String,
    problem: Option<String>,
    problem_one: Option<String>,
    means: Option<String>,
    why: Option<String>,
    area: Option<String>,
    class: Option<String>,
    exposure: Option<String>,
    distributions: Option<Vec<String>>,
    profiles: Option<Vec<String>>,
    read: Option<Vec<RawRead>>,
    evaluator: Option<String>,
    combine: Option<String>,
    retest: Option<String>,
    requires: Option<Vec<String>>,
    fix: Option<RawFix>,
    advice: String,
    refs: Option<String>,
    refs_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRead {
    fact: String,
    argument: Option<String>,
    finding_when: toml::Value,
    unset_is: Option<String>,
    module_line: Option<String>,
    scan_class: Option<String>,
    finding_when_by_distribution: Option<toml::Table>,
    unset_is_by_distribution: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFix {
    step: String,
    allowed: Option<String>,
    setting: Option<String>,
    unit: Option<String>,
    path: Option<String>,
    glob: Option<String>,
    module: Option<String>,
    ruleset: Option<String>,
}

/// Where a refusal is: the area, the check id and the key. In the `[defaults]` table, the id is
/// `[defaults]`.
struct At<'a> {
    area: &'a str,
    id: &'a str,
}

impl At<'_> {
    fn key(&self, key: &str, detail: impl fmt::Display) -> String {
        format!("{}: {}: {key}: {detail}", self.area, self.id)
    }
}

/// Parses one area file into its checks. The keys of `[defaults]` are checked first and on their own,
/// also in a file with no check. `requires` is checked over the whole library by [`check_requires`].
pub(crate) fn parse_area(name: &str, text: &str) -> Result<Vec<Check>, FormatError> {
    if !is_area(name) {
        return Err(FormatError::BadArea(format!(
            "{name}: not one of the 17 areas"
        )));
    }
    let raw: RawArea =
        toml::from_str(text).map_err(|e| FormatError::Toml(format!("{name}: {e}")))?;
    let defaults = raw.defaults.unwrap_or_default();
    check_defaults(name, &defaults)?;
    let mut checks: Vec<Check> = Vec::new();
    for check in raw.check {
        let check = parse_check(name, &defaults, check)?;
        if checks.iter().any(|c| c.id == check.id) {
            return Err(FormatError::RepeatedId(format!(
                "{name}: {}: id: repeated in the library",
                check.id
            )));
        }
        checks.push(check);
    }
    Ok(checks)
}

/// Checks each key that `[defaults]` has. The rules that need the reads of a check are left to
/// [`parse_check`].
fn check_defaults(area: &str, defaults: &RawDefaults) -> Result<(), FormatError> {
    let at = At {
        area,
        id: "[defaults]",
    };
    if let Some(value) = &defaults.area {
        check_area(&at, value)?;
    }
    if let Some(value) = &defaults.class {
        parse_class(&at, value)?;
    }
    if let Some(value) = &defaults.exposure {
        check_exposure(&at, value)?;
    }
    if let Some(values) = &defaults.distributions {
        check_distributions(&at, values)?;
    }
    if let Some(values) = &defaults.profiles {
        check_profiles(&at, values)?;
    }
    if let Some(value) = &defaults.combine {
        parse_combine(&at, value)?;
    }
    if let Some(value) = &defaults.retest {
        check_retest(&at, value)?;
    }
    Ok(())
}

/// Checks `area`: it is the area of the file.
fn check_area(at: &At<'_>, value: &str) -> Result<(), FormatError> {
    let refused = |detail: &str| {
        let detail = format_args!("{value:?} is not {detail}");
        Err(FormatError::BadArea(at.key("area", detail)))
    };
    if !is_area(value) {
        return refused("one of the 17 areas");
    }
    if value != at.area {
        return refused("the area of the file");
    }
    Ok(())
}

fn parse_class(at: &At<'_>, value: &str) -> Result<Class, FormatError> {
    match value {
        "reversible" => Ok(Class::Reversible),
        "human-only" => Ok(Class::HumanOnly),
        other => Err(FormatError::BadClass(at.key(
            "class",
            format_args!("{other:?} is not reversible or human-only"),
        ))),
    }
}

fn check_exposure(at: &At<'_>, value: &str) -> Result<(), FormatError> {
    if !EXPOSURES.contains(&value) {
        return Err(FormatError::BadExposure(at.key(
            "exposure",
            format_args!("{value:?} is not one of {}", EXPOSURES.join(", ")),
        )));
    }
    Ok(())
}

/// Checks a list of distinct values of a closed or checked set.
fn check_list(
    at: &At<'_>,
    key: &str,
    values: &[String],
    valid: impl Fn(&str) -> bool,
) -> Result<(), String> {
    if values.is_empty() {
        return Err(at.key(key, "needs one or more values"));
    }
    for (i, value) in values.iter().enumerate() {
        if !valid(value) {
            return Err(at.key(key, format_args!("{value:?} is not allowed")));
        }
        if values[..i].contains(value) {
            return Err(at.key(key, format_args!("{value:?} is repeated")));
        }
    }
    Ok(())
}

fn check_distributions(at: &At<'_>, values: &[String]) -> Result<(), FormatError> {
    check_list(at, "distributions", values, |d| {
        valid_distribution(d) || pattern_id(d).is_some()
    })
    .map_err(FormatError::BadDistributions)?;
    if let Some(detail) = values.iter().find_map(|d| minor_release(d)) {
        return Err(FormatError::BadDistributions(
            at.key("distributions", detail),
        ));
    }
    for pattern in values.iter().filter(|d| pattern_id(d).is_some()) {
        let beside = |d: &&String| *d != pattern && covers(std::slice::from_ref(pattern), d);
        if let Some(release) = values.iter().find(beside) {
            return Err(FormatError::BadDistributions(at.key(
                "distributions",
                format_args!("{pattern:?} already covers {release:?}"),
            )));
        }
    }
    Ok(())
}

/// Why the value is no release, when `release_of` gives another one for it. A target never has such
/// a release, so a check or a key for it would never be used.
fn minor_release(distribution: &str) -> Option<String> {
    let release = release_of(distribution);
    (release != distribution)
        .then(|| format!("{distribution:?} is not a release: write {release:?}"))
}

/// Refuses a key of a table by distribution that is not one release that the check lists.
fn check_distribution_key(distributions: &[String], key: &str) -> Result<(), String> {
    if let Some(detail) = minor_release(key) {
        return Err(detail);
    }
    if pattern_id(key).is_some() || !covers(distributions, key) {
        return Err("the check does not list this distribution".to_string());
    }
    Ok(())
}

fn check_profiles(at: &At<'_>, values: &[String]) -> Result<(), FormatError> {
    check_list(at, "profiles", values, |p| PROFILES.contains(&p))
        .map_err(FormatError::BadProfiles)?;
    if !values.iter().any(|p| p == "strict") {
        return Err(FormatError::BadProfiles(
            at.key("profiles", "every check is in strict"),
        ));
    }
    Ok(())
}

fn parse_combine(at: &At<'_>, value: &str) -> Result<Combine, FormatError> {
    match value {
        "any" => Ok(Combine::Any),
        "all" => Ok(Combine::All),
        "first-and-any" => Ok(Combine::FirstAndAny),
        other => Err(FormatError::BadCombine(at.key(
            "combine",
            format_args!("{other:?} is not any, all or first-and-any"),
        ))),
    }
}

fn check_retest(at: &At<'_>, value: &str) -> Result<(), FormatError> {
    if value != "findings" && value != "always" {
        return Err(FormatError::BadRetest(at.key(
            "retest",
            format_args!("{value:?} is not findings or always"),
        )));
    }
    Ok(())
}

fn parse_check(area: &str, defaults: &RawDefaults, raw: RawCheck) -> Result<Check, FormatError> {
    let at = At { area, id: &raw.id };
    if !valid_id(&raw.id) {
        return Err(FormatError::BadId(
            at.key("id", "does not match ^[a-z0-9][a-z0-9-]{0,63}$"),
        ));
    }
    let title_len = raw.title.chars().count();
    if !(1..=100).contains(&title_len) {
        return Err(FormatError::BadTitle(at.key(
            "title",
            format_args!("needs 1 to 100 characters, not {title_len}"),
        )));
    }
    let advice_len = raw.advice.chars().count();
    if !(1..=600).contains(&advice_len) {
        return Err(FormatError::BadAdvice(at.key(
            "advice",
            format_args!("needs 1 to 600 characters, not {advice_len}"),
        )));
    }
    let own_area = raw
        .area
        .or_else(|| defaults.area.clone())
        .ok_or_else(|| FormatError::BadArea(at.key("area", "missing")))?;
    check_area(&at, &own_area)?;
    let class = raw
        .class
        .or_else(|| defaults.class.clone())
        .ok_or_else(|| FormatError::BadClass(at.key("class", "missing")))?;
    let class = parse_class(&at, &class)?;
    let exposure = raw
        .exposure
        .or_else(|| defaults.exposure.clone())
        .ok_or_else(|| FormatError::BadExposure(at.key("exposure", "missing")))?;
    check_exposure(&at, &exposure)?;
    let distributions = raw
        .distributions
        .or_else(|| defaults.distributions.clone())
        .ok_or_else(|| FormatError::BadDistributions(at.key("distributions", "missing")))?;
    check_distributions(&at, &distributions)?;
    let profiles = raw
        .profiles
        .or_else(|| defaults.profiles.clone())
        .ok_or_else(|| FormatError::BadProfiles(at.key("profiles", "missing")))?;
    check_profiles(&at, &profiles)?;
    let combine = raw.combine.as_deref();
    let (reads, combine, evaluator) = match raw.evaluator {
        Some(name) => {
            let evaluator = parse_evaluator(&at, &name, raw.read.is_some(), combine.is_some())?;
            // The evaluator joins its reads itself, so a `combine` of `[defaults]` has no effect.
            (Vec::new(), Combine::Any, Some(evaluator))
        }
        None => {
            let reads = parse_reads(&at, &distributions, raw.read.unwrap_or_default())?;
            let combine = parse_combine(
                &at,
                combine.or(defaults.combine.as_deref()).unwrap_or("any"),
            )?;
            if combine == Combine::FirstAndAny && reads.len() < 2 {
                return Err(FormatError::BadCombine(
                    at.key("combine", "first-and-any needs two or more reads"),
                ));
            }
            (reads, combine, None)
        }
    };
    // A release that nobody tested can print another value for any other fact.
    let other_fact = match evaluator {
        Some(evaluator) => evaluator.needed_reads(),
        None => reads.iter().map(|read| read.key.clone()).collect(),
    }
    .into_iter()
    .find(|key| key.fact != Fact::OsRelease);
    if let Some(pattern) = distributions.iter().find(|d| pattern_id(d).is_some())
        && let Some(key) = other_fact
    {
        return Err(FormatError::BadDistributions(at.key(
            "distributions",
            format_args!(
                "{pattern:?} needs a check that reads only os_release, not {}",
                key.fact.name()
            ),
        )));
    }
    let retest = raw
        .retest
        .or_else(|| defaults.retest.clone())
        .unwrap_or_else(|| "findings".to_string());
    check_retest(&at, &retest)?;
    let fix = parse_fix(&at, class, raw.fix, &reads)?;
    let refs = parse_refs(&at, raw.refs.as_deref(), raw.refs_reason)?;
    let explanation = parse_explanation(&at, raw.problem, raw.problem_one, raw.means, raw.why)?;
    Ok(Check {
        id: raw.id.clone(),
        title: raw.title,
        area: own_area,
        class,
        exposure,
        distributions,
        profiles,
        reads,
        evaluator,
        combine,
        retest,
        requires: raw.requires.unwrap_or_default(),
        fix,
        advice: raw.advice,
        refs,
        explanation,
    })
}

/// The evaluator of a check, which takes the place of `read` and `combine`.
fn parse_evaluator(
    at: &At<'_>,
    name: &str,
    has_read: bool,
    has_combine: bool,
) -> Result<Evaluator, FormatError> {
    let refused = |detail: String| FormatError::BadEvaluator(at.key("evaluator", detail));
    let evaluator =
        Evaluator::from_name(name).ok_or_else(|| refused(format!("unknown evaluator {name:?}")))?;
    for (key, is_there) in [("read", has_read), ("combine", has_combine)] {
        if is_there {
            return Err(refused(format!("a check with an evaluator takes no {key}")));
        }
    }
    Ok(evaluator)
}

/// The reads of a check without an evaluator.
fn parse_reads(
    at: &At<'_>,
    distributions: &[String],
    raw: Vec<RawRead>,
) -> Result<Vec<Read>, FormatError> {
    if raw.is_empty() || raw.len() > MAX_READS {
        return Err(FormatError::BadReads(at.key(
            "read",
            format_args!("needs 1 to {MAX_READS} reads, not {}", raw.len()),
        )));
    }
    let reads = raw
        .into_iter()
        .enumerate()
        .map(|(i, read)| parse_read(at, &format!("read[{i}]"), distributions, read))
        .collect::<Result<Vec<Read>, _>>()?;
    // The record has one entry for the read, and that entry tells of one class.
    if reads
        .iter()
        .filter(|read| read.scan_class.is_some())
        .count()
        > 1
    {
        return Err(FormatError::BadReads(
            at.key("read", "a check reads scan at most once"),
        ));
    }
    Ok(reads)
}

/// The explanation of a check: `problem`, `means` and `why` together, or none of the four keys. Each
/// check has its own, so `[defaults]` refuses the keys.
fn parse_explanation(
    at: &At<'_>,
    problem: Option<String>,
    problem_one: Option<String>,
    means: Option<String>,
    why: Option<String>,
) -> Result<Option<Explanation>, FormatError> {
    /// The place of the item in `problem_one`.
    const ITEM: &str = "{item}";
    let refused = |key: &str, detail: String| FormatError::BadExplanation(at.key(key, detail));
    if problem.is_none() && problem_one.is_none() && means.is_none() && why.is_none() {
        return Ok(None);
    }
    let text = |key: &str, value: Option<String>, max: usize| {
        let value = value.ok_or_else(|| refused(key, "missing".to_string()))?;
        if !one_line(&value, max) {
            return Err(refused(
                key,
                format!("needs one line of 1 to {max} characters with no blank at either end"),
            ));
        }
        let items = value.matches(ITEM).count();
        if key == "problem_one" && items != 1 {
            return Err(refused(
                key,
                format!("needs {ITEM} once, not {items} times"),
            ));
        }
        let rest = match key {
            "problem_one" => value.replace(ITEM, ""),
            _ => value.clone(),
        };
        if rest.contains(['{', '}']) {
            return Err(refused(key, "has a brace that is not allowed".to_string()));
        }
        Ok(value)
    };
    Ok(Some(Explanation {
        problem: text("problem", problem, 60)?,
        problem_one: problem_one
            .map(|one| text("problem_one", Some(one), 60))
            .transpose()?,
        means: text("means", means, 300)?,
        why: text("why", why, 300)?,
    }))
}

/// The mark of a check that no benchmark mapping lists. Each check carries its own, so `[defaults]`
/// refuses both keys.
fn parse_refs(
    at: &At<'_>,
    refs: Option<&str>,
    reason: Option<String>,
) -> Result<Option<Refs>, FormatError> {
    /// The most characters of `refs_reason`.
    const MAX_REASON: usize = 200;
    let refused = |key: &str, detail: String| Err(FormatError::BadRefs(at.key(key, detail)));
    match (refs, reason) {
        (None, None) => Ok(None),
        (Some("none"), Some(reason)) if one_line(&reason, MAX_REASON) => {
            Ok(Some(Refs::NoBenchmark { reason }))
        }
        (Some("none"), Some(_)) => refused(
            "refs_reason",
            format!("needs one line of 1 to {MAX_REASON} characters with no blank at either end"),
        ),
        (Some("none"), None) => refused("refs_reason", "missing".to_string()),
        (Some("cis-pending"), None) => Ok(Some(Refs::CisPending)),
        (Some("cis-pending"), Some(_)) => {
            refused("refs_reason", "cis-pending takes no reason".to_string())
        }
        (None, Some(_)) => refused("refs_reason", "needs refs = \"none\"".to_string()),
        (Some(other), _) => refused("refs", format!("{other:?} is not none or cis-pending")),
    }
}

fn parse_read(
    at: &At<'_>,
    key: &str,
    distributions: &[String],
    raw: RawRead,
) -> Result<Read, FormatError> {
    let fact = Fact::from_name(&raw.fact).ok_or_else(|| {
        FormatError::UnknownFact(at.key(
            &format!("{key}.fact"),
            format_args!("unknown fact {:?}", raw.fact),
        ))
    })?;
    let argument_key = format!("{key}.argument");
    let words: Vec<String> = match raw.argument {
        None if fact.reads_alone() => Vec::new(),
        // The excluded paths belong to a target: `scan_exclude` of the scope file.
        Some(_) if fact.arguments().is_empty() || fact == Fact::Scan => {
            return Err(FormatError::BadArgument(at.key(
                &argument_key,
                format_args!("{} takes no argument in a check", fact.name()),
            )));
        }
        None => {
            return Err(FormatError::BadArgument(at.key(
                &argument_key,
                format_args!("{} needs an argument", fact.name()),
            )));
        }
        Some(argument) => {
            let words: Vec<&str> = argument.split(' ').collect();
            if fact.check_arguments(&words).is_err() {
                return Err(FormatError::BadArgument(at.key(
                    &argument_key,
                    format_args!("{argument:?} is not a valid argument of {}", fact.name()),
                )));
            }
            words.into_iter().map(str::to_string).collect()
        }
    };
    let (scan_class, form) = parse_scan_class(at, key, fact, raw.scan_class)?;
    let comparison = |name: &str, value: &toml::Value| {
        let comparison =
            Comparison::parse(value).map_err(|e| FormatError::BadComparison(at.key(name, e)))?;
        // A scan that is cut can prove a line, never that there is none.
        let fits_scan = matches!(comparison, Comparison::NotEmpty | Comparison::AnyLine(_));
        if !comparison.fits(&form) || (scan_class.is_some() && !fits_scan) {
            return Err(FormatError::BadComparison(at.key(
                name,
                format_args!(
                    "{} does not fit the values of {}",
                    comparison.name(),
                    fact.name()
                ),
            )));
        }
        Ok(comparison)
    };
    let finding_when = comparison(&format!("{key}.finding_when"), &raw.finding_when)?;
    let mut by_distribution = BTreeMap::new();
    for (distribution, value) in raw.finding_when_by_distribution.unwrap_or_default() {
        let name = format!("{key}.finding_when_by_distribution.{distribution}");
        check_distribution_key(distributions, &distribution)
            .map_err(|detail| FormatError::BadComparison(at.key(&name, detail)))?;
        let parsed = comparison(&name, &value)?;
        by_distribution.insert(distribution, parsed);
    }
    let unset_key = format!("{key}.unset_is");
    // The words that the fact prints when the thing it reads is not set.
    let unset_words = fact.value_form().unset_words();
    let can_print_unset = unset_words.iter().any(|w| fact.can_print(w));
    let unset_is_finding = match (can_print_unset, raw.unset_is.as_deref()) {
        (true, None) => {
            return Err(FormatError::BadUnsetIs(at.key(
                &unset_key,
                format_args!(
                    "{} can print an unset value, so it needs unset_is",
                    fact.name()
                ),
            )));
        }
        (false, Some(_)) => {
            return Err(FormatError::BadUnsetIs(at.key(
                &unset_key,
                format_args!("{} prints no unset value", fact.name()),
            )));
        }
        (false, None) => None,
        (true, Some(word)) => Some(parse_unset_is(at, &unset_key, word)?),
    };
    let mut unset_by_distribution = BTreeMap::new();
    for (distribution, word) in raw.unset_is_by_distribution.unwrap_or_default() {
        let name = format!("{key}.unset_is_by_distribution.{distribution}");
        if unset_is_finding.is_none() {
            return Err(FormatError::BadUnsetIs(
                at.key(&name, format_args!("{} prints no unset value", fact.name())),
            ));
        }
        check_distribution_key(distributions, &distribution)
            .map_err(|detail| FormatError::BadUnsetIs(at.key(&name, detail)))?;
        let finding = parse_unset_is(at, &name, &word)?;
        unset_by_distribution.insert(distribution, finding);
    }
    let read_key = ReadKey { fact, words };
    let module_line = raw
        .module_line
        .map(|service| {
            parse_module_line(&read_key, &service).map_err(|detail| {
                FormatError::BadModuleLine(at.key(&format!("{key}.module_line"), detail))
            })
        })
        .transpose()?;
    Ok(Read {
        key: read_key,
        finding_when,
        by_distribution,
        unset_is_finding,
        unset_by_distribution,
        module_line,
        scan_class,
    })
}

/// The class of a read of `scan`, which needs one, and the form of the values that the read compares.
fn parse_scan_class(
    at: &At<'_>,
    key: &str,
    fact: Fact,
    class: Option<String>,
) -> Result<(Option<String>, ValueForm), FormatError> {
    let refused = |detail: String| {
        let key = format!("{key}.scan_class");
        Err(FormatError::BadScanClass(at.key(&key, detail)))
    };
    let form = class.as_deref().and_then(scan_class_form);
    match (fact == Fact::Scan, class, form) {
        (true, Some(class), Some(form)) => Ok((Some(class), form)),
        (true, Some(class), None) => refused(format!("{class:?} is not a class of scan")),
        (true, None, _) => refused("scan needs a class".to_string()),
        (false, Some(_), _) => refused(format!("{} has no classes", fact.name())),
        (false, None, _) => Ok((None, *fact.value_form())),
    }
}

/// Whether an unset value is a finding: `finding` or `clean`, at `key`.
fn parse_unset_is(at: &At<'_>, key: &str, word: &str) -> Result<bool, FormatError> {
    match word {
        "finding" => Ok(true),
        "clean" => Ok(false),
        other => Err(FormatError::BadUnsetIs(
            at.key(key, format_args!("{other:?} is not finding or clean")),
        )),
    }
}

/// The rules of `service` that can set the key of this read of `config_value`: those of
/// `pam_faillock.so` for `faillock` and of `pam_pwquality.so` for `pwquality`. The key must be one of
/// [`PAM_ARGUMENTS`], because the helper does not print any other argument.
fn parse_module_line(key: &ReadKey, service: &str) -> Result<ModuleLine, String> {
    let (module, argument) = match (key.fact, key.words.as_slice()) {
        (Fact::ConfigValue, [file, name]) if file == "faillock" => (PAM_FAILLOCK, name),
        (Fact::ConfigValue, [file, name]) if file == "pwquality" => ("pam_pwquality.so", name),
        _ => return Err("only a setting of faillock or pwquality takes it".to_string()),
    };
    let printed = |form| PAM_ARGUMENTS.contains(&(argument.as_str(), form));
    let has_number = printed(PamArgument::Number);
    if !has_number && !printed(PamArgument::Flag) {
        return Err(format!("the helper does not print the argument {argument}"));
    }
    if Fact::PamStack.check_arguments(&[service]).is_err() {
        return Err(format!("{service:?} is not a service of pam_stack"));
    }
    Ok(ModuleLine {
        stack: ReadKey {
            fact: Fact::PamStack,
            words: vec![service.to_string()],
        },
        module: module.to_string(),
        argument: argument.clone(),
        has_number,
    })
}

/// The fact that a step type changes, which its check must read. `None` for a step type that an
/// area file cannot name, because no check reads its fact yet. The helper does not perform
/// `sshd_set`, `config_set`, `account_lock_empty`, `account_nologin`, `firewall_default_drop`,
/// `service_disable`, `service_enable`, `file_restrict`, `glob_restrict`, `sudo_default_set`,
/// `sysctl_set`, `kmod_disable` and `audit_rules_add` yet, so a finding of their checks gets the
/// advice and no plan: [`Check::no_plan`] gives `NotYetAvailable`. A setting of `limits` changes
/// the fact of its own that [`parse_fix`] names.
fn fact_of(step: StepType) -> Option<Fact> {
    match step {
        StepType::SshDisablePasswordLogin => Some(Fact::SshPasswordLogin),
        StepType::AccountLock => Some(Fact::AccountState),
        StepType::FirewallRestrictPort => Some(Fact::Listening),
        StepType::SshdSet => Some(Fact::SshdOption),
        StepType::ConfigSet => Some(Fact::ConfigValue),
        StepType::AccountLockEmpty | StepType::AccountNologin => Some(Fact::Accounts),
        StepType::FirewallDefaultDrop => Some(Fact::FirewallInput),
        StepType::ServiceDisable | StepType::ServiceEnable => Some(Fact::Unit),
        StepType::FileRestrict => Some(Fact::FileMeta),
        StepType::GlobRestrict => Some(Fact::GlobMeta),
        StepType::SudoDefaultSet => Some(Fact::SudoDefaults),
        StepType::SysctlSet => Some(Fact::Sysctl),
        StepType::KmodDisable => Some(Fact::Kmod),
        StepType::AuditRulesAdd => Some(Fact::AuditRuleset),
        _ => None,
    }
}

fn parse_fix(
    at: &At<'_>,
    class: Class,
    raw: Option<RawFix>,
    reads: &[Read],
) -> Result<Option<Fix>, FormatError> {
    let raw = match (class, raw) {
        (Class::HumanOnly, None) => return Ok(None),
        (Class::HumanOnly, Some(_)) => {
            return Err(FormatError::HumanOnly(
                at.key("fix", "a human-only check has no fix"),
            ));
        }
        (Class::Reversible, None) => {
            return Err(FormatError::NoFix(
                at.key("fix", "a reversible check needs a fix"),
            ));
        }
        (Class::Reversible, Some(raw)) => raw,
    };
    let (step, fact) = StepType::from_name(&raw.step)
        .and_then(|step| Some((step, fact_of(step)?)))
        .ok_or_else(|| {
            FormatError::UnknownStep(
                at.key("fix.step", format_args!("unknown step type {:?}", raw.step)),
            )
        })?;
    // No key of `config_value` is in the file `limits`, which has a fact of its own.
    let fact = match &raw.setting {
        Some(s) if step == StepType::ConfigSet && s.starts_with(LIMITS) => Fact::Limits,
        _ => fact,
    };
    let arguments: Vec<&ReadKey> = reads
        .iter()
        .map(|r| &r.key)
        .filter(|k| k.fact == fact)
        .collect();
    if arguments.is_empty() {
        return Err(FormatError::StepMismatch(at.key(
            "fix.step",
            format_args!("{} needs a read of {}", step.name(), fact.name()),
        )));
    }
    match (step, &raw.allowed) {
        (StepType::FirewallRestrictPort, None) => {
            return Err(FormatError::BadParameter(at.key(
                "fix.allowed",
                "firewall_restrict_port needs the allowed addresses",
            )));
        }
        (StepType::FirewallRestrictPort, Some(allowed)) if !valid_addresses(allowed) => {
            return Err(FormatError::BadParameter(at.key(
                "fix.allowed",
                format_args!("{allowed:?} is not a valid list of allowed addresses"),
            )));
        }
        (
            StepType::SshDisablePasswordLogin
            | StepType::AccountLock
            | StepType::SshdSet
            | StepType::ConfigSet
            | StepType::AccountLockEmpty
            | StepType::AccountNologin
            | StepType::FirewallDefaultDrop
            | StepType::ServiceDisable
            | StepType::ServiceEnable
            | StepType::FileRestrict
            | StepType::GlobRestrict
            | StepType::SudoDefaultSet
            | StepType::SysctlSet
            | StepType::KmodDisable
            | StepType::AuditRulesAdd,
            Some(_),
        ) => {
            return Err(FormatError::BadParameter(at.key(
                "fix.allowed",
                format_args!("{} takes no allowed addresses", step.name()),
            )));
        }
        _ => {}
    }
    check_setting(at, step, raw.setting.as_deref(), &arguments)?;
    check_unit(at, step, raw.unit.as_deref(), &arguments)?;
    check_entry_keys(at, step, &raw, &arguments)?;
    check_absent_account(at, step, reads)?;
    for key in arguments {
        let argument = key.words.join(" ");
        let refused = match step {
            StepType::AccountLock if NEVER_LOCKED.contains(&argument.as_str()) => {
                Some(format!("account_lock may not lock {argument}"))
            }
            StepType::AccountLock if !ACCOUNTS.contains(&argument.as_str()) => {
                Some(format!("{argument} is not in the helper's account list"))
            }
            StepType::FirewallRestrictPort
                if step
                    .check_words(&[argument.as_str(), raw.allowed.as_deref().unwrap_or("")])
                    .is_err() =>
            {
                Some(format!("{argument:?} is not a port"))
            }
            _ => None,
        };
        if let Some(detail) = refused {
            return Err(FormatError::BadParameter(
                at.key(&format!("read.argument of {}", fact.name()), detail),
            ));
        }
    }
    Ok(Some(Fix {
        step,
        allowed: raw.allowed,
        setting: raw.setting,
        unit: raw.unit,
    }))
}

/// Refuses an absent account as a finding of a check that locks accounts: its plan would lock an
/// account that is not there. `account_state` has no other unset word that it prints.
fn check_absent_account(at: &At<'_>, step: StepType, reads: &[Read]) -> Result<(), FormatError> {
    if step != StepType::AccountLock {
        return Ok(());
    }
    for (i, read) in reads.iter().enumerate() {
        if read.key.fact != Fact::AccountState {
            continue;
        }
        let of_release = read.unset_by_distribution.iter().find(|(_, f)| **f);
        let key = match (read.unset_is_finding, of_release) {
            (Some(true), _) => format!("read[{i}].unset_is"),
            (_, Some((release, _))) => format!("read[{i}].unset_is_by_distribution.{release}"),
            _ => continue,
        };
        return Err(FormatError::BadUnsetIs(
            at.key(&key, "account_lock cannot lock an absent account"),
        ));
    }
    Ok(())
}

/// The file of a setting of `config_set` that the fact `limits` reads.
const LIMITS: &str = "limits ";

/// Checks `fix.setting`: `sshd_set`, `config_set`, `sudo_default_set` and `sysctl_set` need it, and
/// no other step type takes it. It is an entry of the step's table. For all but `sudo_default_set`,
/// the part before the first `-` is the argument of one of the `reads`: the keyword of `sshd_option`,
/// the key of `sysctl`, the file id and the key of `config_value`, or for the file `limits` the
/// item of the fact `limits`. The fact `sudo_defaults` takes no argument, so any read of it serves
/// `sudo_default_set`.
fn check_setting(
    at: &At<'_>,
    step: StepType,
    setting: Option<&str>,
    reads: &[&ReadKey],
) -> Result<(), FormatError> {
    let refused = |detail: String| Err(FormatError::BadParameter(at.key("fix.setting", detail)));
    let takes_it = matches!(
        step,
        StepType::SshdSet | StepType::ConfigSet | StepType::SudoDefaultSet | StepType::SysctlSet
    );
    let setting = match (takes_it, setting) {
        (true, Some(setting)) => setting,
        (true, None) => return refused(format!("{} needs a setting", step.name())),
        (false, Some(_)) => return refused(format!("{} takes no setting", step.name())),
        (false, None) => return Ok(()),
    };
    let words: Vec<&str> = setting.split(' ').collect();
    if step.check_words(&words).is_err() {
        return refused(format!("{setting:?} is not a setting of {}", step.name()));
    }
    if step == StepType::SudoDefaultSet {
        return Ok(());
    }
    let key = setting.split('-').next().unwrap_or_default();
    // The entry of a legacy key of rsyslog leaves out the `$` of the key.
    let argument = match key.strip_prefix("rsyslog ") {
        Some(name) => format!("rsyslog ${name}"),
        None => key.strip_prefix(LIMITS).unwrap_or(key).to_string(),
    };
    if !reads.iter().any(|k| k.words.join(" ") == argument) {
        return refused(format!("the check does not read {argument}"));
    }
    Ok(())
}

/// Checks `fix.unit`: `service_disable` and `service_enable` need it, and no other step type takes
/// it. It is an entry of the step's table, `units_disable` or `units_enable`. An entry of
/// `units_disable` names a service and not a unit, so nothing here ties it to the units that the
/// check reads. An entry of `units_enable` stands for one unit, and one of the `reads` must read it.
fn check_unit(
    at: &At<'_>,
    step: StepType,
    unit: Option<&str>,
    reads: &[&ReadKey],
) -> Result<(), FormatError> {
    let refused = |detail: String| Err(FormatError::BadParameter(at.key("fix.unit", detail)));
    let (table, unit) = match (step, unit) {
        (StepType::ServiceDisable, Some(unit)) => ("units_disable", unit),
        (StepType::ServiceEnable, Some(unit)) => ("units_enable", unit),
        (StepType::ServiceDisable | StepType::ServiceEnable, None) => {
            return refused(format!("{} needs a unit entry", step.name()));
        }
        (_, Some(_)) => return refused(format!("{} takes no unit entry", step.name())),
        (_, None) => return Ok(()),
    };
    if step.check_words(&[unit]).is_err() {
        return refused(format!("{unit:?} is not an entry of {table}"));
    }
    if step == StepType::ServiceEnable {
        let stands_for = step.unit_value(&[unit]).map(|value| value.unit);
        if !stands_for.is_some_and(|name| reads.iter().any(|k| k.words == [name])) {
            return refused(format!("the check does not read the unit of {unit:?}"));
        }
    }
    Ok(())
}

/// Checks `fix.path` of `file_restrict`, `fix.glob` of `glob_restrict`, `fix.module` of
/// `kmod_disable` and `fix.ruleset` of `audit_rules_add`. The step needs its key, and no other step
/// type takes it. It is an entry of the step's table and the whole argument of one of the `reads`,
/// because a module name can hold a `-`.
fn check_entry_keys(
    at: &At<'_>,
    step: StepType,
    raw: &RawFix,
    reads: &[&ReadKey],
) -> Result<(), FormatError> {
    for (key, owner, entry) in [
        ("path", StepType::FileRestrict, &raw.path),
        ("glob", StepType::GlobRestrict, &raw.glob),
        ("module", StepType::KmodDisable, &raw.module),
        ("ruleset", StepType::AuditRulesAdd, &raw.ruleset),
    ] {
        let refused = |detail: String| {
            Err(FormatError::BadParameter(
                at.key(&format!("fix.{key}"), detail),
            ))
        };
        let name = step.name();
        let entry = match (step == owner, entry) {
            (true, Some(entry)) => entry.as_str(),
            (true, None) => return refused(format!("{name} needs a {key}")),
            (false, Some(_)) => return refused(format!("{name} takes no {key}")),
            (false, None) => continue,
        };
        if step.check_words(&[entry]).is_err() {
            return refused(format!("{entry:?} is not a {key} of {name}"));
        }
        if !reads.iter().any(|k| k.words == [entry]) {
            return refused(format!("the check does not read {entry}"));
        }
    }
    Ok(())
}

/// Checks `requires` over the whole library: every id exists, is not the check itself and lists
/// each distribution of the check that requires it, the requirements form no cycle, and no check
/// has more than `MAX_TOTAL_READS` reads together with all its requirements.
pub(crate) fn check_requires(checks: &BTreeMap<String, Check>) -> Result<(), FormatError> {
    for check in checks.values() {
        for id in &check.requires {
            let at = At {
                area: &check.area,
                id: &check.id,
            };
            if *id == check.id {
                return Err(FormatError::BadRequires(
                    at.key("requires", "a check cannot require itself"),
                ));
            }
            if check.requires.iter().filter(|r| *r == id).count() > 1 {
                return Err(FormatError::BadRequires(
                    at.key("requires", format_args!("{id:?} is repeated")),
                ));
            }
            let Some(required) = checks.get(id) else {
                return Err(FormatError::BadRequires(
                    at.key("requires", format_args!("{id:?} is not in the library")),
                ));
            };
            // On such a distribution the required check has no line, so the check could never run.
            let missing = check
                .distributions
                .iter()
                .find(|d| !covers(&required.distributions, d));
            if let Some(distribution) = missing {
                return Err(FormatError::BadRequires(at.key(
                    "requires",
                    format_args!("{id:?} does not list {distribution:?}, which this check lists"),
                )));
            }
        }
    }
    // Depth-first search: a check met again while it is on the path closes a cycle.
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        OnPath,
        Done,
    }
    fn visit<'a>(
        id: &'a str,
        checks: &'a BTreeMap<String, Check>,
        marks: &mut BTreeMap<&'a str, Mark>,
    ) -> Result<(), FormatError> {
        match marks.get(id) {
            Some(Mark::Done) => return Ok(()),
            Some(Mark::OnPath) => {
                let check = &checks[id];
                return Err(FormatError::BadRequires(
                    At {
                        area: &check.area,
                        id,
                    }
                    .key("requires", "the requirements form a cycle"),
                ));
            }
            None => {}
        }
        marks.insert(id, Mark::OnPath);
        for next in &checks[id].requires {
            visit(next, checks, marks)?;
        }
        marks.insert(id, Mark::Done);
        Ok(())
    }
    let mut marks = BTreeMap::new();
    for id in checks.keys() {
        visit(id, checks, &mut marks)?;
    }
    for check in checks.values() {
        let mut all = BTreeSet::from([check.id.as_str()]);
        let mut open = vec![check];
        let mut reads = 0;
        while let Some(next) = open.pop() {
            reads += next.needed_reads().len();
            for id in &next.requires {
                if all.insert(id) {
                    open.push(&checks[id]);
                }
            }
        }
        if reads > MAX_TOTAL_READS {
            let at = At {
                area: &check.area,
                id: &check.id,
            };
            return Err(FormatError::BadRequires(at.key(
                "requires",
                format_args!(
                    "the check and its requirements have {reads} reads, and {MAX_TOTAL_READS} is the most"
                ),
            )));
        }
    }
    Ok(())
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

    #[test]
    fn areas() {
        assert_eq!(AREAS.lines().count(), 17);
        assert!(is_area("ssh") && is_area("packages"));
        assert!(!is_area("") && !is_area("network"));
    }
}
