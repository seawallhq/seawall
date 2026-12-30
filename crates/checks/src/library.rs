//! The check library: the checks of the area files, what each reads, its state on a target, the
//! plan of a finding, and whether a stored line counts as accepted.
//!
//! "Check format", "Profiles" and "Exit codes" of docs/designs/check_library.md describe it. The
//! gateway loads [`Library::built_in`] once at start and runs its checks on each target.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use advisories::index::AdvisoryIndex;
use protocol::args::{valid_distribution, valid_port};
use protocol::facts::{Fact, ItemKey, SETUID_STATE_FIELD, ScanClass, ValueForm, scan_class_form};
use protocol::steps::{HealthType, IMPLEMENTED_STEPS, StepType};
use protocol::tables::{ACCOUNTS, NEVER_LOCKED};

use crate::Class;
use crate::compare::{Comparison, PAM_MODULE_FIELD, Unexpected, base_name, whole_number};
use crate::evaluators::{Evaluator, Outcome};
use crate::format::{self, FormatError};
use crate::left_out::LeftOut;
use crate::profile::CustomProfile;

/// The area files that build.rs embeds: the name of the area and the text of its file.
const AREAS: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/areas.rs"));

/// The ids of the built-in checks that have no explanation yet, one per line, in order.
const EXPLANATION_MISSING: &str = include_str!("../../../checks-library/explanation-missing.txt");

/// The id of a pattern `<id> *` of `distributions`, which stands for every release of the id.
/// `None` for an exact release: no value of `os_release` holds a `*`.
pub(crate) fn pattern_id(distribution: &str) -> Option<&str> {
    let id = distribution.strip_suffix(" *")?;
    valid_distribution(&format!("{id} 0")).then_some(id)
}

/// Whether the list holds the distribution, or a pattern that stands for it.
pub(crate) fn covers(list: &[String], distribution: &str) -> bool {
    let id = distribution.split_once(' ').map(|(id, _)| id);
    list.iter()
        .any(|d| d == distribution || (id.is_some() && pattern_id(d) == id))
}

/// The reason of a read whose fact is newer than the helper on the target, and of a check that such
/// reads leave open.
const HELPER_TOO_OLD: &str = "helper_too_old";

/// The reason of a scan that shows no finding and that did not see, or does not show, every file.
const SCAN_INCOMPLETE: &str = "scan_incomplete";

/// The reason of a scan without a finding in which the owner or the group of a file got no answer.
const OWNER_LOOKUP_FAILED: &str = "owner_lookup_failed";

/// The reasons that make a check `not_checked`: nothing failed, but the target gave no whole answer.
const NOT_CHECKED_REASONS: [&str; 2] = [HELPER_TOO_OLD, SCAN_INCOMPLETE];

/// The module of the settings of `faillock`.
pub(crate) const PAM_FAILLOCK: &str = "pam_faillock.so";

/// The checks of the library, by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    checks: BTreeMap<String, Check>,
}

impl Library {
    /// The library of the area files in checks-library/, embedded at build time. Each check has an
    /// explanation or a line in checks-library/explanation-missing.txt.
    pub fn built_in() -> Result<Library, FormatError> {
        let library = Self::from_areas(AREAS)?;
        check_explanations(&library.checks, EXPLANATION_MISSING)?;
        Ok(library)
    }

    /// A library of one area file: `name` is the area, `text` the TOML of its file.
    pub fn parse_area(name: &str, text: &str) -> Result<Library, FormatError> {
        Self::from_areas(&[(name, text)])
    }

    fn from_areas(areas: &[(&str, &str)]) -> Result<Library, FormatError> {
        let mut checks = BTreeMap::new();
        for (name, text) in areas {
            for check in format::parse_area(name, text)? {
                if checks.contains_key(&check.id) {
                    return Err(FormatError::RepeatedId(format!(
                        "{name}: {}: id: repeated in the library",
                        check.id
                    )));
                }
                checks.insert(check.id.clone(), check);
            }
        }
        format::check_requires(&checks)?;
        Ok(Library { checks })
    }

    /// The checks of a built-in profile, `baseline` or `strict`, in id order. `None` for any
    /// other name.
    pub fn profile(&self, name: &str) -> Option<Vec<&Check>> {
        if !format::PROFILES.contains(&name) {
            return None;
        }
        Some(
            self.checks
                .values()
                .filter(|c| c.profiles.iter().any(|p| p == name))
                .collect(),
        )
    }

    /// The checks of a custom profile, in id order: those of its base and of `add`, without those
    /// of `remove`. A check that one of them requires is not added: [`Check::requires`] names it.
    pub fn resolve(&self, profile: &CustomProfile) -> Vec<&Check> {
        let base = profile.base.as_str();
        self.checks
            .values()
            .filter(|c| profile.add.contains(&c.id) || c.profiles.iter().any(|p| p == base))
            .filter(|c| !profile.remove.contains(&c.id))
            .collect()
    }

    /// The check of this id.
    pub fn check(&self, id: &str) -> Option<&Check> {
        self.checks.get(id)
    }

    /// The number of checks of the whole library, in any profile, that do not run on this release, as
    /// `protocol::release::release_of` gives it.
    pub fn without_rule(&self, release: &str) -> usize {
        self.checks.values().filter(|c| !c.runs_on(release)).count()
    }

    /// The ids of the checks, in order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.checks.keys().map(String::as_str)
    }
}

/// Checks that the list names exactly the checks without an explanation: one id per line, in order.
fn check_explanations(checks: &BTreeMap<String, Check>, list: &str) -> Result<(), FormatError> {
    let refused = |line: &str, detail: &str| {
        Err(FormatError::NoExplanation(format!(
            "explanation-missing.txt: {line:?}: {detail}"
        )))
    };
    if !list.is_empty() && !list.ends_with('\n') {
        return refused(
            list.lines().last().unwrap_or(""),
            "the last line has no line end",
        );
    }
    let mut listed = BTreeSet::new();
    let mut last = "";
    // Split at the line feed, because `str::lines` also takes away a carriage return.
    for id in list.split_terminator('\n') {
        match checks.get(id) {
            None => return refused(id, "not the id of a check"),
            Some(check) if check.explanation.is_some() => {
                return refused(id, "the check has an explanation, so remove the line");
            }
            Some(_) if id <= last => return refused(id, "twice or out of order"),
            Some(_) => {}
        }
        listed.insert(id);
        last = id;
    }
    let missing = checks
        .values()
        .find(|c| c.explanation.is_none() && !listed.contains(c.id.as_str()));
    match missing {
        Some(check) => Err(FormatError::NoExplanation(format!(
            "{}: {}: problem: a new check needs problem, means and why",
            check.area, check.id
        ))),
        None => Ok(()),
    }
}

/// A read: a fact and its argument words. Ordered by the fact's name, then by the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadKey {
    /// The fact.
    pub fact: Fact,
    /// The argument words, empty for a fact that takes none.
    pub words: Vec<String>,
}

impl ReadKey {
    /// The key of an item of this read: the words joined by one space, or the fact's name for a
    /// fact without an argument.
    fn item_key(&self) -> String {
        if self.words.is_empty() {
            self.fact.name().to_string()
        } else {
            self.words.join(" ")
        }
    }
}

impl Ord for ReadKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.fact.name(), &self.words).cmp(&(other.fact.name(), &other.words))
    }
}

impl PartialOrd for ReadKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One read of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Read {
    pub(crate) key: ReadKey,
    pub(crate) finding_when: Comparison,
    pub(crate) by_distribution: BTreeMap<String, Comparison>,
    /// For a fact that can print an unset word: whether that word is a finding.
    pub(crate) unset_is_finding: Option<bool>,
    /// The releases on which an unset word means something else than `unset_is_finding` says.
    pub(crate) unset_by_distribution: BTreeMap<String, bool>,
    /// For a setting of a PAM module: the rules of the module, whose arguments beat the file.
    pub(crate) module_line: Option<ModuleLine>,
    /// For a read of `scan`: the class whose lines the comparison reads.
    pub(crate) scan_class: Option<String>,
}

impl Read {
    /// The form of the values that the comparison reads: that of the class for a read of `scan`.
    fn form(&self) -> ValueForm {
        let class = self.scan_class.as_deref().and_then(scan_class_form);
        class.unwrap_or(*self.key.fact.value_form())
    }
}

/// The rules of a PAM module that can set the key of a read of `config_value`: the key
/// `module_line`. The module reads its file first and then its arguments, so an argument beats the
/// file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleLine {
    /// The read of the stack: `pam_stack` with the service.
    pub(crate) stack: ReadKey,
    /// The file name of the module, such as `pam_faillock.so`.
    pub(crate) module: String,
    /// The argument that sets the key.
    pub(crate) argument: String,
    /// Whether the argument is `<name>=<number>`. A flag is a word of its own.
    pub(crate) has_number: bool,
}

impl ModuleLine {
    /// The word of these arguments that sets the key, and its value in the form of
    /// `config_value`. The module keeps the last of a repeated argument that it takes. The value is
    /// `Unexpected` when the module reads another number than the word has. `None` when no word sets
    /// the key, so that the file counts.
    fn set_by<'a>(&self, arguments: &'a str) -> Option<(&'a str, Result<String, Unexpected>)> {
        arguments.split(',').rev().find_map(|word| {
            if !self.has_number {
                return (word == self.argument).then(|| (word, Ok("present".to_string())));
            }
            let (name, number) = word.split_once('=')?;
            if name != self.argument {
                return None;
            }
            let value = if self.module == PAM_FAILLOCK {
                faillock_number(name, number).transpose()?
            } else {
                Ok(number.to_string())
            };
            Some((word, value))
        })
    }
}

/// The number that `pam_faillock.so` takes from its argument `<name>=<number>`, as the parser of
/// `faillock.conf` gives it. `None` for a time over the maximum, which the module ignores. A negative
/// number and one that is too large for the type of the module turn into another number there.
fn faillock_number(name: &str, number: &str) -> Result<Option<String>, Unexpected> {
    /// The longest time that `pam_faillock` takes: 7 days.
    const MAX_TIME_INTERVAL: i128 = 604_800;
    let is_count = name == "deny";
    let largest = if is_count {
        i128::from(u16::MAX)
    } else {
        i128::from(u32::MAX)
    };
    let number = whole_number(number)?;
    if !(0..=largest).contains(&number) {
        return Err(Unexpected::Value);
    }
    Ok((is_count || number <= MAX_TIME_INTERVAL).then(|| number.to_string()))
}

/// The fix of a reversible check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fix {
    pub(crate) step: StepType,
    /// The allowed addresses of `firewall_restrict_port`.
    pub(crate) allowed: Option<String>,
    /// The setting of `sshd_set`, `config_set` or `sudo_default_set`, an entry of the table of the
    /// step type.
    pub(crate) setting: Option<String>,
    /// The service of `service_disable` or `service_enable`, an entry of the table of the step type,
    /// `units_disable` or `units_enable`.
    pub(crate) unit: Option<String>,
}

/// How the reads of a check make its finding: the key `combine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Combine {
    /// `any`: at least one read is a finding.
    Any,
    /// `all`: every read is a finding.
    All,
    /// `first-and-any`: the first read and at least one other read are findings.
    FirstAndAny,
}

/// Why no benchmark mapping lists a check: the keys `refs` and `refs_reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refs {
    /// `none`: no benchmark has the check.
    NoBenchmark {
        /// The reason, in Seawall's own words.
        reason: String,
    },
    /// `cis-pending`: a CIS benchmark has the check, no mapping item lists it and the library holds
    /// no CIS mapping for a release that the check runs on.
    CisPending,
}

/// What a finding of a check says to a person without security knowledge: the keys `problem`,
/// `problem_one`, `means` and `why`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// The problem in a few words.
    pub problem: String,
    /// The problem of a single item, with `{item}` in the place of its name.
    pub problem_one: Option<String>,
    /// What is true on the server.
    pub means: String,
    /// What somebody can do because of it.
    pub why: String,
}

/// A check of an area file, with the keys it inherits from `[defaults]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) area: String,
    pub(crate) class: Class,
    pub(crate) exposure: String,
    pub(crate) distributions: Vec<String>,
    pub(crate) profiles: Vec<String>,
    /// Empty for a check with an evaluator.
    pub(crate) reads: Vec<Read>,
    /// The logic in code of a check without reads of its own.
    pub(crate) evaluator: Option<Evaluator>,
    pub(crate) combine: Combine,
    pub(crate) retest: String,
    pub(crate) requires: Vec<String>,
    pub(crate) fix: Option<Fix>,
    pub(crate) advice: String,
    pub(crate) refs: Option<Refs>,
    pub(crate) explanation: Option<Explanation>,
}

/// What the gateway knows of a target when it evaluates a check.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// The release of the target, as `protocol::release::release_of` gives it, or `None` when it is
    /// not known.
    pub distribution: Option<&'a str>,
    /// The outcome of each read on the target.
    pub reads: &'a BTreeMap<ReadKey, ReadOutcome>,
    /// The state of each check that another check requires, by id.
    pub requirements: &'a BTreeMap<String, RequirementState>,
    /// The day of the evaluation in UTC, `YYYY-MM-DD`, which `support_ended` compares.
    pub today: &'a str,
    /// The security data for the target's release. `None` when there is none.
    pub advisories: Option<AdvisoryView<'a>>,
}

/// The security data that an evaluation compares the installed packages with.
#[derive(Debug, Clone, Copy)]
pub struct AdvisoryView<'a> {
    /// The fixes of the target's release. An index of another release counts as no data.
    pub index: &'a AdvisoryIndex,
    /// The time of the evaluation in Unix seconds.
    pub now: u64,
    /// The most days that the data can be old.
    pub max_age_days: u32,
}

/// The outcome of one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// The helper printed the whole value.
    Complete(String),
    /// The helper printed part of the value, for the reason given. Its complete lines can prove
    /// a finding of a line comparison ([`Comparison::proves_on_partial`]), never `clean`.
    Partial {
        /// The part that the helper printed.
        value: String,
        /// Why the value is partial.
        reason: String,
    },
    /// The read failed.
    Failed {
        /// The reason of the `check_failed` state.
        reason: String,
        /// What failed.
        detail: String,
    },
}

/// The state of a required check on the target. Only `clean` lets the checks that require it
/// run: a finding under an exception counts as accepted for the exit code, but it is not
/// `clean`, so it is `NotClean` here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementState {
    /// The required check is `clean` on the target.
    Clean,
    /// The required check is in another state.
    NotClean {
        /// Its state.
        state: State,
        /// Its reason.
        reason: Option<String>,
    },
}

/// The state of a check on a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Every read is complete, and the reads that are findings are not those that `combine` needs.
    Clean,
    /// The reads are a finding.
    Finding,
    /// The state cannot be known, for the reason of the evaluation.
    CheckFailed,
    /// A required check is not `clean`, the helper is from before a fact that the check reads, or a
    /// scan without a finding is not whole.
    NotChecked,
    /// The check does not run on the target's distribution. It writes no line.
    Skipped,
}

impl State {
    /// The name of the state in the record: `clean`, `finding`, `check_failed`,
    /// `not_checked` or `skipped`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Finding => "finding",
            Self::CheckFailed => "check_failed",
            Self::NotChecked => "not_checked",
            Self::Skipped => "skipped",
        }
    }
}

/// The state of a check on a target, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// The state.
    pub state: State,
    /// The reason of `check_failed` and `not_checked`, such as `read_failed`,
    /// `requirement_not_met`, `helper_too_old` or `scan_incomplete`.
    pub reason: Option<String>,
    /// For `requirement_not_met`: the id of the required check.
    pub requirement: Option<String>,
    /// The reads of the check, in read order. Empty for `skipped` and `no_distribution`.
    pub reads: Vec<ReadKey>,
    /// The items of a finding, with no item twice. Two items can share a key when their fields
    /// differ, such as two units that listen on one port of two addresses. An accepted key covers
    /// each of them. An evaluator keeps at most 500.
    pub items: Vec<FindingItem>,
    /// The number of all items of the finding, also of those that `items` lacks.
    pub item_count: usize,
    /// The installed packages that an evaluator has no answer for, at most 500, in the order of the
    /// package list. A check with one of them is never `clean`. Empty for a check with reads.
    pub unanswered: Vec<Unanswered>,
    /// The number of all packages without an answer.
    pub unanswered_count: usize,
    /// For a finding: whether a value that counted was missing, cut, or not one that the check can use,
    /// a package has no answer, or `items` lacks one of the items that `item_count` counts. The finding can then lack an item that the target has, and its `reason` does not say so. False
    /// for any other state.
    pub read_failed: bool,
}

/// An installed package that an evaluator has no answer for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unanswered {
    /// The package, as `<name>:<architecture>`.
    pub key: String,
    /// The reason in the words of the record, such as `no_advisory_data`.
    pub reason: String,
}

/// One item of a finding: the account, path, port, package or unit, and its fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FindingItem {
    /// The account, path, port, package or unit.
    pub key: String,
    /// The fields that make it a finding.
    pub fields: Vec<String>,
}

/// What the plan of a finding can need from the target at plan time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanInputs {
    /// The value of `listening_ports`. No step type of today reads it.
    pub listening_ports: Option<String>,
}

/// The plan of one finding item. The gateway adds the plan id and the guard delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSpec {
    /// The step type.
    pub step: StepType,
    /// The words after the step type in the `apply` command form, before the plan id.
    pub words: Vec<String>,
    /// The health checks of the step.
    pub health: Vec<HealthSpec>,
    /// The ports that the step closes.
    pub expected_closed_ports: Vec<u16>,
    /// The units that the step stops.
    pub expected_stopped_units: Vec<String>,
}

/// Why a finding has no plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPlan {
    /// The check is human-only.
    HumanOnly,
    /// The helper does not perform the step type yet.
    NotYetAvailable,
    /// The item gives words that the step type refuses.
    ArgumentRefused,
}

/// A health check of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthSpec {
    /// A new SSH connection to the target.
    SshReconnect,
    /// A TCP connection to this port of the target.
    TcpConnect {
        /// The port.
        port: u16,
    },
    /// The ports that listened and answered before the step still do.
    PortsUnchanged {
        /// The ports that the step closes, which are left out.
        expected_closed: Vec<u16>,
    },
    /// The services that ran before the step still run.
    UnitsUnchanged {
        /// The units that the step stops, which are left out.
        expected_stopped: Vec<String>,
    },
    /// One fact has the value that the step expects.
    FactValue {
        /// The fact and its argument.
        read: ReadKey,
        /// The accepted values, each in the form of `protocol::steps::accepts`. `None` means the
        /// value from before the step, or `active` with the unit file state from before it.
        expected: Option<Vec<String>>,
    },
}

impl HealthSpec {
    /// The health checks of a step with these words, in the order of
    /// [`StepType::health_checks`]. `closed` and `stopped` are the ports and the units that the
    /// step closes and stops. `None` when the first word of a step with `tcp_connect` is no port.
    pub fn of_step(
        step: StepType,
        words: &[&str],
        closed: &[u16],
        stopped: &[String],
    ) -> Option<Vec<HealthSpec>> {
        step.health_checks(words)
            .into_iter()
            .map(|(health, argument)| {
                Some(match health {
                    HealthType::SshReconnect => Self::SshReconnect,
                    HealthType::TcpConnect => Self::TcpConnect {
                        port: argument.filter(|p| valid_port(p))?.parse().ok()?,
                    },
                    HealthType::PortsUnchanged => Self::PortsUnchanged {
                        expected_closed: closed.to_vec(),
                    },
                    HealthType::UnitsUnchanged => Self::UnitsUnchanged {
                        expected_stopped: stopped.to_vec(),
                    },
                    HealthType::FactValue => {
                        let value = step.unit_value(words)?;
                        Self::FactValue {
                            read: ReadKey {
                                fact: Fact::Unit,
                                words: vec![value.unit.to_string()],
                            },
                            expected: value
                                .accepted
                                .map(|values| values.iter().map(ToString::to_string).collect()),
                        }
                    }
                })
            })
            .collect()
    }
}

/// The result of one read of a check.
enum ReadResult {
    Finding {
        items: Vec<FindingItem>,
        /// Whether a part of the value was cut or could not be used, so that an item can be missing.
        failed: bool,
    },
    Clean,
    Failed(String),
}

impl Check {
    /// The id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The area.
    pub fn area(&self) -> &str {
        &self.area
    }

    /// The class.
    pub fn class(&self) -> Class {
        self.class
    }

    /// The exposure: `initial-access`, `privilege-escalation`, `detection` or `hardening`.
    pub fn exposure(&self) -> &str {
        &self.exposure
    }

    /// The distributions that the check lists: values of `os_release`, or patterns `<id> *` that
    /// stand for every release of an id. [`Check::runs_on`] reads both.
    pub fn distributions(&self) -> &[String] {
        &self.distributions
    }

    /// Whether the check runs on a target of this release, as `protocol::release::release_of` gives
    /// it.
    pub fn runs_on(&self, distribution: &str) -> bool {
        covers(&self.distributions, distribution)
    }

    /// Whether the check lists exact releases only. A check with a pattern reads nothing but
    /// `os_release`, so its line does not show that anything else of the target was checked.
    pub fn names_exact_releases(&self) -> bool {
        self.distributions.iter().all(|d| pattern_id(d).is_none())
    }

    /// The built-in profiles of the check: `strict`, and `baseline` when it is in it.
    pub fn profiles(&self) -> &[String] {
        &self.profiles
    }

    /// The ids of the checks that this check requires.
    pub fn requires(&self) -> &[String] {
        &self.requires
    }

    /// `findings` or `always`.
    pub fn retest(&self) -> &str {
        &self.retest
    }

    /// The advice.
    pub fn advice(&self) -> &str {
        &self.advice
    }

    /// Why no benchmark mapping lists the check. `None` for a check without the key `refs`.
    pub fn refs(&self) -> Option<&Refs> {
        self.refs.as_ref()
    }

    /// The explanation. `None` for a check whose file has none.
    pub fn explanation(&self) -> Option<&Explanation> {
        self.explanation.as_ref()
    }

    /// The reads of the check, in read order, with no read twice. The stack of `module_line` comes
    /// after its read.
    pub fn needed_reads(&self) -> Vec<ReadKey> {
        if let Some(evaluator) = self.evaluator {
            return evaluator.needed_reads();
        }
        let mut keys: Vec<ReadKey> = Vec::new();
        for read in &self.reads {
            let stack = read.module_line.as_ref().map(|line| &line.stack);
            for key in std::iter::once(&read.key).chain(stack) {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
        keys
    }

    /// The class of the read of `scan` of the check, when it has one. A check has at most one such read.
    pub fn scan_class(&self) -> Option<&str> {
        self.reads
            .iter()
            .find_map(|read| read.scan_class.as_deref())
    }

    /// The setting of the fix, for a check whose step type is `sshd_set`, `config_set` or
    /// `sudo_default_set`.
    pub fn setting(&self) -> Option<&str> {
        self.fix.as_ref()?.setting.as_deref()
    }

    /// The `units_disable` or `units_enable` entry of the fix, for a check whose step type is
    /// `service_disable` or `service_enable`.
    pub fn unit(&self) -> Option<&str> {
        self.fix.as_ref()?.unit.as_deref()
    }

    /// Whether the check has a fix whose step type the helper performs. A finding of any other
    /// check never becomes a plan: [`Check::plan`] gives [`NoPlan::HumanOnly`] or
    /// [`NoPlan::NotYetAvailable`].
    pub fn step_is_performed(&self) -> bool {
        self.no_plan().is_none()
    }

    /// Whether a finding of the check can have the item that `key` names, on any distribution.
    /// `Some` is the key of the item: the line of `has_line`, the key that the fact's
    /// [`ItemKey`] gives a line for `any_line`, such as a name that field 1 can print, the shared
    /// value of `duplicate_field`, or the argument words of the read. `None` is the item of a read that takes no
    /// argument, whose key is the fact's name. An evaluator has a key form of its own.
    pub fn can_have_item(&self, key: Option<&str>) -> bool {
        if let Some(evaluator) = self.evaluator {
            return key.is_some_and(|key| evaluator.can_have_item(key));
        }
        self.reads.iter().any(|read| {
            let of_the_read = match key {
                None => read.key.words.is_empty(),
                Some(k) => !read.key.words.is_empty() && read.key.item_key() == k,
            };
            let form = &read.form();
            let mut comparisons =
                std::iter::once(&read.finding_when).chain(read.by_distribution.values());
            let unset_is_finding = read.unset_is_finding == Some(true)
                || read.unset_by_distribution.values().any(|finding| *finding);
            (of_the_read && unset_is_finding)
                || comparisons.any(|comparison| match comparison {
                    Comparison::HasLine(line) => key == Some(line.as_str()),
                    Comparison::DuplicateField(number) => {
                        key.is_some_and(|k| form.check_field(*number, k))
                    }
                    Comparison::AnyLine(_) => match form.item_key() {
                        // The key is field 1 also for a read with an argument, such as glob_meta.
                        ItemKey::FirstField => {
                            key.is_some_and(|k| form.check_field(1, k))
                                || (form.fields().is_empty() && of_the_read)
                        }
                        ItemKey::FirstTwoFields(separator) => key
                            .and_then(|k| k.split_once(separator))
                            .is_some_and(|(a, b)| form.check_field(1, a) && form.check_field(2, b)),
                        ItemKey::LastField => is_last_field(form, key),
                        ItemKey::Line => key.is_some_and(|k| is_line_key(form, k)),
                        ItemKey::Read | ItemKey::AllLines => of_the_read,
                    },
                    Comparison::NotEmpty if form.item_key() == ItemKey::LastField => {
                        is_last_field(form, key)
                    }
                    _ => of_the_read,
                })
        })
    }

    /// The state of the check on a target. A distribution that is not known is `check_failed`
    /// with `no_distribution`, and one that the check does not run on is `skipped`. A required
    /// check that is not `clean` makes it `not_checked` with `requirement_not_met`. Then each
    /// read gives a finding, `clean` or a failure, and `combine` joins them. `clean` needs every
    /// read complete. When the check is not a finding and every read that failed did so because the
    /// helper is from before its fact or the id in its argument, or because a scan is not whole, the
    /// check is `not_checked` with `helper_too_old` or `scan_incomplete`. Any other failed read is
    /// `check_failed` with that read's reason. An evaluator
    /// takes the place of the reads and of `combine`. Without a finding and a failed read, a package
    /// that it has no answer for is `check_failed` with the reason of the first one.
    pub fn evaluate(&self, context: &Context<'_>) -> Evaluation {
        let ended = |state, reason: &str, reads| Evaluation {
            state,
            reason: Some(reason.to_string()),
            requirement: None,
            reads,
            items: Vec::new(),
            item_count: 0,
            unanswered: Vec::new(),
            unanswered_count: 0,
            read_failed: false,
        };
        let Some(distribution) = context.distribution else {
            return ended(State::CheckFailed, "no_distribution", Vec::new());
        };
        if !self.runs_on(distribution) {
            return Evaluation {
                reason: None,
                ..ended(State::Skipped, "", Vec::new())
            };
        }
        let reads = self.needed_reads();
        for id in &self.requires {
            if context.requirements.get(id) != Some(&RequirementState::Clean) {
                return Evaluation {
                    requirement: Some(id.clone()),
                    ..ended(State::NotChecked, "requirement_not_met", reads)
                };
            }
        }
        let Outcome {
            items,
            item_count,
            failed,
            cut,
            unanswered,
            unanswered_count,
        } = match self.evaluator {
            Some(evaluator) => evaluator.evaluate(distribution, context),
            None => self.outcome_of_reads(distribution, context),
        };
        let first_failed = failed
            .iter()
            .find(|reason| !NOT_CHECKED_REASONS.contains(&reason.as_str()));
        let (state, reason) = if !items.is_empty() {
            (State::Finding, None)
        } else if let Some(reason) = first_failed {
            (State::CheckFailed, Some(reason.clone()))
        } else if let Some(reason) = failed.first() {
            (State::NotChecked, Some(reason.clone()))
        } else if let Some(package) = unanswered.first() {
            (State::CheckFailed, Some(package.reason.clone()))
        } else {
            (State::Clean, None)
        };
        let lacks_an_item =
            cut || !failed.is_empty() || unanswered_count > 0 || item_count > items.len();
        Evaluation {
            state,
            reason,
            requirement: None,
            reads,
            items,
            item_count,
            unanswered,
            unanswered_count,
            read_failed: state == State::Finding && lacks_an_item,
        }
    }

    /// What the reads of the check give, joined by `combine`.
    fn outcome_of_reads(&self, distribution: &str, context: &Context<'_>) -> Outcome {
        let results: Vec<ReadResult> = self
            .reads
            .iter()
            .map(|read| read_result(read, distribution, context.reads, context.today))
            .collect();
        let is_finding = |r: &ReadResult| matches!(r, ReadResult::Finding { .. });
        let finding = match self.combine {
            Combine::Any => results.iter().any(is_finding),
            Combine::All => results.iter().all(is_finding),
            Combine::FirstAndAny => results
                .split_first()
                .is_some_and(|(first, rest)| is_finding(first) && rest.iter().any(is_finding)),
        };
        let mut outcome = Outcome::default();
        // A long value of a target can give tens of thousands of items.
        let mut seen: HashSet<FindingItem> = HashSet::new();
        for result in results {
            match result {
                ReadResult::Failed(reason) => outcome.failed.push(reason),
                ReadResult::Finding { items, failed } if finding => {
                    outcome.cut |= failed;
                    for item in items {
                        if seen.insert(item.clone()) {
                            outcome.items.push(item);
                        }
                    }
                }
                ReadResult::Finding { .. } | ReadResult::Clean => {}
            }
        }
        outcome.item_count = outcome.items.len();
        outcome
    }

    /// Why no finding of the check gets a plan: the check is human-only, or the helper does not
    /// perform the step type of its fix yet. `None` for a check whose findings get plans.
    pub fn no_plan(&self) -> Option<NoPlan> {
        match &self.fix {
            None => Some(NoPlan::HumanOnly),
            Some(fix) if !IMPLEMENTED_STEPS.contains(&fix.step) => Some(NoPlan::NotYetAvailable),
            Some(_) => None,
        }
    }

    /// The plan of a finding item: the step of the fix, its words from the item, and the health
    /// checks of the step type.
    pub fn plan(&self, item: &FindingItem, _inputs: &PlanInputs) -> Result<PlanSpec, NoPlan> {
        if let Some(reason) = self.no_plan() {
            return Err(reason);
        }
        let fix = self.fix.as_ref().ok_or(NoPlan::HumanOnly)?;
        let step = fix.step;
        let words = match step {
            StepType::SshDisablePasswordLogin => Vec::new(),
            StepType::AccountLock => vec![item.key.clone()],
            StepType::FirewallRestrictPort => vec![
                item.key.clone(),
                fix.allowed.clone().ok_or(NoPlan::ArgumentRefused)?,
            ],
            _ => return Err(NoPlan::NotYetAvailable),
        };
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        step.check_words(&refs)
            .map_err(|_| NoPlan::ArgumentRefused)?;
        // A second guard: the loader refuses these accounts too.
        if step == StepType::AccountLock
            && (NEVER_LOCKED.contains(&item.key.as_str()) || !ACCOUNTS.contains(&item.key.as_str()))
        {
            return Err(NoPlan::ArgumentRefused);
        }
        let port = || item.key.parse::<u16>().map_err(|_| NoPlan::ArgumentRefused);
        let expected_closed_ports = match step {
            StepType::FirewallRestrictPort => vec![port()?],
            StepType::SshDisablePasswordLogin | StepType::AccountLock => Vec::new(),
            _ => return Err(NoPlan::NotYetAvailable),
        };
        let expected_stopped_units = Vec::new();
        let health =
            HealthSpec::of_step(step, &refs, &expected_closed_ports, &expected_stopped_units)
                .ok_or(NoPlan::ArgumentRefused)?;
        Ok(PlanSpec {
            step,
            words,
            health,
            expected_closed_ports,
            expected_stopped_units,
        })
    }
}

/// Whether `key` can be the last field of a line of this form.
fn is_last_field(form: &ValueForm, key: Option<&str>) -> bool {
    key.is_some_and(|key| form.check_field(form.fields().len(), key))
}

/// Whether `key` is one line of this form, the key of an `any_line` item of [`ItemKey::Line`].
fn is_line_key(form: &ValueForm, key: &str) -> bool {
    key != "none" && !key.contains('\n') && form.check(key)
}

/// The items of a finding on this value of the read, empty for a clean value. The value form of the
/// fact says what keys an `any_line` item ([`ItemKey`]), and the file of the fact says why.
fn finding_items(
    read: &Read,
    comparison: &Comparison,
    value: &str,
    today: &str,
) -> Result<Vec<FindingItem>, Unexpected> {
    let key = read.key.item_key();
    let mut items = comparison.evaluate(&key, value, today)?;
    if !matches!(comparison, Comparison::AnyLine(_)) {
        return Ok(items);
    }
    match read.form().item_key() {
        ItemKey::FirstField => {}
        ItemKey::Read => {
            for item in &mut items {
                item.key.clone_from(&key);
            }
        }
        ItemKey::FirstTwoFields(separator) => {
            for item in &mut items {
                let [first, second, ..] = item.fields.as_slice() else {
                    return Err(Unexpected::Value);
                };
                item.key = format!("{first}{separator}{second}");
            }
        }
        ItemKey::LastField => {
            for item in &mut items {
                item.key = item.fields.pop().ok_or(Unexpected::Value)?;
            }
        }
        ItemKey::Line => {
            for item in &mut items {
                item.key = item.fields.join(" ");
            }
            let mut seen = BTreeSet::new();
            items.retain(|item| seen.insert(item.key.clone()));
        }
        ItemKey::AllLines if items.is_empty() => {}
        ItemKey::AllLines => {
            let fields = items.iter().map(|item| item.fields.join(" ")).collect();
            return Ok(vec![FindingItem { key, fields }]);
        }
    }
    Ok(items)
}

/// The result of one read on the day `today`: its outcome against the comparison of the target's
/// distribution, and for a read with `module_line` the rules of the module too.
fn read_result(
    read: &Read,
    distribution: &str,
    outcomes: &BTreeMap<ReadKey, ReadOutcome>,
    today: &str,
) -> ReadResult {
    let comparison = read
        .by_distribution
        .get(distribution)
        .unwrap_or(&read.finding_when);
    let unset = read
        .unset_by_distribution
        .get(distribution)
        .copied()
        .or(read.unset_is_finding);
    let own = own_result(read, comparison, unset, outcomes.get(&read.key), today);
    match &read.module_line {
        None => own,
        Some(line) => {
            let stack = outcomes.get(&line.stack);
            module_result(read, (comparison, unset), line, own, stack, today)
        }
    }
}

/// The result of a setting that the rules of its module can set too. Each rule of the module has the
/// value of its argument, or without one `own`, the result of the file. The check is a finding when
/// one rule is, because each rule works with its own value. A stack with no rule of the module
/// leaves the result of the file.
fn module_result(
    read: &Read,
    (comparison, unset): (&Comparison, Option<bool>),
    line: &ModuleLine,
    own: ReadResult,
    stack: Option<&ReadOutcome>,
    today: &str,
) -> ReadResult {
    let (rules, cut) = match stack {
        None => return ReadResult::Failed("read_failed".to_string()),
        Some(ReadOutcome::Failed { reason, .. }) => return ReadResult::Failed(reason.clone()),
        Some(ReadOutcome::Complete(value)) => (value.as_str(), None),
        // The last line may be cut, so only the lines before it count.
        Some(ReadOutcome::Partial { value, reason }) => match value.rsplit_once('\n') {
            Some((lines, _)) => (lines, Some(reason)),
            None => return ReadResult::Failed(reason.clone()),
        },
    };
    if !line.stack.fact.can_print(rules) {
        return ReadResult::Failed("unexpected_value".to_string());
    }
    let mut from_file = false;
    let mut any_rule = false;
    let mut items: Vec<FindingItem> = Vec::new();
    let mut failed = cut.cloned();
    let mut own_failed = false;
    for rule in rules.split('\n') {
        let fields: Vec<&str> = rule.split(' ').collect();
        let (Some(module), Some(arguments)) = (
            fields.get(PAM_MODULE_FIELD - 1),
            fields.get(PAM_MODULE_FIELD),
        ) else {
            // `absent` or `none`: no rule.
            continue;
        };
        if base_name(module) != line.module {
            continue;
        }
        any_rule = true;
        let Some((word, value)) = line.set_by(arguments) else {
            from_file = true;
            continue;
        };
        let result = match value {
            Ok(value) => value_result(read, comparison, unset, &value, today),
            Err(unexpected) => ReadResult::Failed(unexpected.reason().to_string()),
        };
        match result {
            ReadResult::Finding { items: found, .. } => {
                items.extend(found.into_iter().map(|i| FindingItem {
                    key: i.key,
                    fields: vec![word.to_string()],
                }))
            }
            ReadResult::Clean => {}
            ReadResult::Failed(reason) => failed = failed.or(Some(reason)),
        }
    }
    if from_file || (!any_rule && cut.is_none()) {
        match own {
            ReadResult::Finding {
                items: found,
                failed,
            } => {
                items.extend(found);
                own_failed = failed;
            }
            ReadResult::Clean => {}
            ReadResult::Failed(reason) => failed = failed.or(Some(reason)),
        }
    }
    match failed {
        _ if !items.is_empty() => ReadResult::Finding {
            items,
            failed: own_failed || failed.is_some(),
        },
        Some(reason) => ReadResult::Failed(reason),
        None => ReadResult::Clean,
    }
}

/// The result of a complete value. `unset` says whether an unset word is a finding on this release.
fn value_result(
    read: &Read,
    comparison: &Comparison,
    unset: Option<bool>,
    value: &str,
    today: &str,
) -> ReadResult {
    // The helper never guesses: a value that the fact cannot print is a failed read.
    if !read.key.fact.can_print(value) {
        return ReadResult::Failed("unexpected_value".to_string());
    }
    if let Some(finding) = unset
        && read.key.fact.value_form().unset_words().contains(&value)
    {
        return if finding {
            ReadResult::Finding {
                items: vec![FindingItem {
                    key: read.key.item_key(),
                    fields: vec![value.to_string()],
                }],
                failed: false,
            }
        } else {
            ReadResult::Clean
        };
    }
    match finding_items(read, comparison, value, today) {
        Ok(items) if items.is_empty() => ReadResult::Clean,
        Ok(items) => ReadResult::Finding {
            items,
            failed: false,
        },
        Err(unexpected) => ReadResult::Failed(unexpected.reason().to_string()),
    }
}

/// The result of a complete read of `scan` for one class. A printed line that meets the comparison is
/// a finding, also in a scan that is cut. Without one, only a scan that shows every line of the class,
/// with an answer for each file, is clean.
fn scan_result(
    read: &Read,
    class: &str,
    comparison: &Comparison,
    value: &str,
    today: &str,
) -> ReadResult {
    let Some(scan) = ScanClass::read(value, class) else {
        return ReadResult::Failed(Unexpected::Value.reason().to_string());
    };
    // Each line of the class is an item of `not_empty`.
    let every_line = Comparison::AnyLine(BTreeMap::new());
    let comparison = match comparison {
        Comparison::NotEmpty => &every_line,
        other => other,
    };
    let mut items = Vec::new();
    if !scan.lines.is_empty() {
        match finding_items(read, comparison, &scan.lines.join("\n"), today) {
            Ok(found) => items = found,
            Err(unexpected) => return ReadResult::Failed(unexpected.reason().to_string()),
        }
    }
    let no_answer = scan.unresolved.is_some_and(|count| count > 0);
    // A file that nobody compared with its package can be a changed one.
    let reads_state = matches!(comparison, Comparison::AnyLine(table)
        if table.contains_key(&SETUID_STATE_FIELD));
    let not_compared = reads_state && scan.not_compared.is_some_and(|count| count > 0);
    let is_open = !scan.is_whole() || not_compared;
    if !items.is_empty() {
        ReadResult::Finding {
            items,
            failed: no_answer || is_open,
        }
    } else if no_answer {
        ReadResult::Failed(OWNER_LOOKUP_FAILED.to_string())
    } else if is_open {
        ReadResult::Failed(SCAN_INCOMPLETE.to_string())
    } else {
        ReadResult::Clean
    }
}

/// The result of the outcome of a read alone, without `module_line`.
fn own_result(
    read: &Read,
    comparison: &Comparison,
    unset: Option<bool>,
    outcome: Option<&ReadOutcome>,
    today: &str,
) -> ReadResult {
    match outcome {
        None => ReadResult::Failed("read_failed".to_string()),
        Some(ReadOutcome::Failed { reason, .. }) => ReadResult::Failed(reason.clone()),
        Some(ReadOutcome::Complete(value)) if let Some(class) = &read.scan_class => {
            scan_result(read, class, comparison, value, today)
        }
        Some(ReadOutcome::Complete(value)) => value_result(read, comparison, unset, value, today),
        Some(ReadOutcome::Partial { value, reason }) => {
            // A partial value proves only a finding on a line that arrived whole: the last line
            // may be cut, and a comparison that is not a line comparison may find on the cut.
            let complete_lines = value.rsplit_once('\n').map(|(lines, _)| lines);
            match complete_lines {
                // Lines that the fact cannot print are a failed read, as for a complete value.
                Some(lines) if !read.key.fact.can_print(lines) => {
                    ReadResult::Failed("unexpected_value".to_string())
                }
                Some(lines) if comparison.proves_on_partial() => {
                    match finding_items(read, comparison, lines, today) {
                        Ok(items) if !items.is_empty() => ReadResult::Finding {
                            items,
                            failed: true,
                        },
                        _ => ReadResult::Failed(reason.clone()),
                    }
                }
                _ => ReadResult::Failed(reason.clone()),
            }
        }
    }
}

/// The view of a stored `check` line that [`counts_as_accepted`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckLine {
    /// The id of the check.
    pub check: String,
    /// The state.
    pub state: State,
    /// The reason of `check_failed` and `not_checked`.
    pub reason: Option<String>,
    /// The keys of the items of a finding.
    pub items: Vec<String>,
    /// For `requirement_not_met`: the id of the required check.
    pub requirement: Option<String>,
    /// Whether the check is outside the profile of its run and ran only because a check of the
    /// profile requires it.
    pub outside_profile: bool,
    /// For `clean`: what the scan of the check left out. Empty for any other state.
    pub left_out: LeftOut,
}

/// What an exception covers of one check's finding: every item, or the items listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cover {
    /// Every item, also items that come later.
    pub all: bool,
    /// The keys of the items covered.
    pub items: BTreeSet<String>,
}

/// The covers of the exceptions active at answer time, by check id. The default covers
/// nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Covers(BTreeMap<String, Cover>);

impl Covers {
    /// Sets the cover of a check, and returns the cover it replaces.
    pub fn insert(&mut self, check: impl Into<String>, cover: Cover) -> Option<Cover> {
        self.0.insert(check.into(), cover)
    }

    /// The cover of a check.
    pub fn get(&self, check: &str) -> Option<&Cover> {
        self.0.get(check)
    }
}

/// Whether a stored line counts as accepted, the rule of "Exit codes": `clean`; `finding`
/// under a cover of every item, or of a check outside the profile; `not_checked` with `requirement_not_met` when the line of the
/// required check in `target_state` counts as accepted. Every other line does not. The chain
/// of requirements is followed at most `target_state.len()` steps, so a cycle of stored lines
/// ends `false`.
pub fn counts_as_accepted(
    line: &CheckLine,
    target_state: &BTreeMap<String, CheckLine>,
    covers: &Covers,
) -> bool {
    let mut line = line;
    for _ in 0..=target_state.len() {
        match line.state {
            State::Clean => return true,
            State::Finding => {
                return line.outside_profile
                    || covers.get(&line.check).is_some_and(|cover| {
                        cover.all
                            || (!line.items.is_empty()
                                && line.items.iter().all(|i| cover.items.contains(i)))
                    });
            }
            State::NotChecked if line.reason.as_deref() == Some("requirement_not_met") => {
                let next = line
                    .requirement
                    .as_ref()
                    .and_then(|id| target_state.get(id));
                match next {
                    Some(next) => line = next,
                    None => return false,
                }
            }
            State::CheckFailed | State::NotChecked | State::Skipped => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of the step types that the helper does not perform, the loader takes only `sshd_set`,
    /// `config_set`, `account_lock_empty`, `account_nologin`, `firewall_default_drop`,
    /// `service_disable`, `service_enable`, `file_restrict`, `glob_restrict` and `sudo_default_set`, so
    /// the check is built by hand here.
    #[test]
    fn a_step_that_is_not_performed_gives_no_plan() {
        let library = Library::built_in().unwrap();
        let mut check = library.check("ssh-password-login").unwrap().clone();
        let item = FindingItem {
            key: "ssh_password_login".to_string(),
            fields: vec!["enabled".to_string()],
        };
        let inputs = PlanInputs::default();
        assert!(check.plan(&item, &inputs).is_ok());
        assert!(check.step_is_performed());
        for step in StepType::ALL {
            if IMPLEMENTED_STEPS.contains(&step) {
                continue;
            }
            check.fix = Some(Fix {
                step,
                allowed: None,
                setting: None,
                unit: None,
            });
            assert!(!check.step_is_performed(), "{step:?}");
            assert_eq!(check.no_plan(), Some(NoPlan::NotYetAvailable), "{step:?}");
            assert_eq!(
                check.plan(&item, &inputs),
                Err(NoPlan::NotYetAvailable),
                "{step:?}"
            );
        }
    }

    #[test]
    fn the_health_checks_of_a_step() {
        let stopped = ["cups.service".to_string()];
        let of = |step, words: &[&str]| HealthSpec::of_step(step, words, &[631], &stopped);
        let ports = HealthSpec::PortsUnchanged {
            expected_closed: vec![631],
        };
        let units = HealthSpec::UnitsUnchanged {
            expected_stopped: stopped.to_vec(),
        };
        let value = |unit: &str, expected: Option<&[&str]>| HealthSpec::FactValue {
            read: ReadKey {
                fact: Fact::Unit,
                words: vec![unit.to_string()],
            },
            expected: expected.map(|v| v.iter().map(ToString::to_string).collect()),
        };
        let ssh = HealthSpec::SshReconnect;
        assert_eq!(
            of(StepType::ServiceDisable, &["cups"]),
            Some(vec![ssh.clone(), ports.clone(), units.clone()])
        );
        assert_eq!(
            of(StepType::FirewallDefaultDrop, &["22", "-"]),
            Some(vec![ssh.clone(), ports])
        );
        assert_eq!(
            of(StepType::ConfigSet, &["journald", "Storage-persistent"]),
            Some(vec![
                ssh.clone(),
                units.clone(),
                value("systemd-journald.service", None)
            ])
        );
        assert_eq!(
            of(StepType::ConfigSet, &["login_defs", "UMASK-027"]),
            Some(vec![ssh.clone(), units])
        );
        assert_eq!(
            of(StepType::ServiceEnable, &["rsyslog"]),
            Some(vec![
                ssh.clone(),
                value(
                    "rsyslog.service",
                    Some(&["enabled active", "static active"])
                )
            ])
        );
        assert_eq!(
            of(StepType::AuditRulesAdd, &["identity"]),
            Some(vec![ssh.clone(), value("auditd.service", None)])
        );
        assert_eq!(
            of(StepType::FirewallRestrictPort, &["8080", "10.0.0.0/8"]),
            Some(vec![ssh, HealthSpec::TcpConnect { port: 8080 }])
        );
        for port in ["0", "x", "+1", "65536"] {
            assert_eq!(of(StepType::FirewallRestrictPort, &[port, "::1"]), None);
        }
    }

    /// `fact_value` after `service_enable` accepts exactly the values for which the check that the
    /// step fixes is clean. Another unit that the check reads is not on the server, and every other
    /// read has a value that is clean.
    #[test]
    fn the_accepted_values_are_the_clean_values_of_the_check() {
        let library = Library::built_in().unwrap();
        let mut entries = Vec::new();
        for check in library.checks.values() {
            let Some(Fix {
                step: StepType::ServiceEnable,
                unit: Some(unit),
                ..
            }) = &check.fix
            else {
                continue;
            };
            entries.push(unit.as_str());
            let value = StepType::ServiceEnable.unit_value(&[unit]).unwrap();
            let accepted = value.accepted.unwrap();
            let distribution = check.distributions[0].as_str();
            let requirements = check
                .requires
                .iter()
                .map(|id| (id.clone(), RequirementState::Clean))
                .collect();
            for file_state in ["enabled", "static", "disabled", "masked"] {
                for active_state in ["active", "inactive"] {
                    let shown = format!("{file_state} {active_state}");
                    let reads = check
                        .needed_reads()
                        .into_iter()
                        .map(|key| {
                            let words: Vec<&str> = key.words.iter().map(String::as_str).collect();
                            let shown = match (key.fact, words.as_slice()) {
                                (Fact::Unit, [own]) if *own == value.unit => shown.as_str(),
                                (Fact::Unit, _) => "not-found",
                                (Fact::AuditStatus, _) => "1 1 8192",
                                (Fact::ConfigValue, ["auditd", _]) => "unset",
                                (Fact::FileMeta, ["aide_db"]) => "file 0600 root root",
                                _ => panic!("{unit}: no clean value for {key:?}"),
                            };
                            (key, ReadOutcome::Complete(shown.to_string()))
                        })
                        .collect();
                    let state = check
                        .evaluate(&Context {
                            distribution: Some(distribution),
                            reads: &reads,
                            requirements: &requirements,
                            today: "2026-01-01",
                            advisories: None,
                        })
                        .state;
                    let takes = accepted.iter().any(|a| protocol::steps::accepts(a, &shown));
                    assert_eq!(takes, state == State::Clean, "{unit} {shown}: {state:?}");
                }
            }
        }
        entries.sort_unstable();
        assert_eq!(
            entries,
            [
                "aide-timer",
                "auditd",
                "cron",
                "logrotate-timer",
                "rsyslog",
                "systemd-timesyncd"
            ]
        );
    }

    #[test]
    fn the_list_and_the_explanations_agree() {
        let check = |id: &str, explanation: &str| {
            format!(
                r#"[[check]]
id = "{id}"
title = "A title"
area = "ssh"
{explanation}
class = "human-only"
exposure = "hardening"
distributions = ["debian 13"]
profiles = ["strict"]
read = [{{ fact = "ssh_password_login", finding_when = {{ equals = "enabled" }} }}]
advice = "Change it."
"#
            )
        };
        let explained = "problem = \"P\"\nmeans = \"M\"\nwhy = \"W\"";
        let text = [check("a", ""), check("b", explained), check("c", "")].concat();
        let library = Library::parse_area("ssh", &text).unwrap();
        assert_eq!(check_explanations(&library.checks, "a\nc\n"), Ok(()));
        for (list, detail) in [
            ("", "ssh: a: problem: a new check needs"),
            ("a\n", "ssh: c: problem: a new check needs"),
            ("a\nb\nc\n", "\"b\": the check has an explanation"),
            ("a\nc\nd\n", "\"d\": not the id of a check"),
            ("a\na\nc\n", "\"a\": twice or out of order"),
            ("c\na\n", "\"a\": twice or out of order"),
            ("a\n\nc\n", "\"\": not the id of a check"),
            ("a\r\nc\n", "\"a\\r\": not the id of a check"),
            ("a\nc", "\"c\": the last line has no line end"),
        ] {
            let error = check_explanations(&library.checks, list).unwrap_err();
            assert!(matches!(error, FormatError::NoExplanation(_)), "{list:?}");
            assert!(error.to_string().contains(detail), "{list:?}: {error}");
        }
    }

    /// The loader refuses `any_line` on every fact that takes an argument, except `unit`,
    /// `file_meta` and `pam_stack`, whose lines have no name, and `glob_meta`, whose lines have
    /// one. So the read is built by hand here.
    #[test]
    fn an_any_line_read_with_an_argument_can_have_the_item_of_its_words() {
        let library = Library::built_in().unwrap();
        let mut check = library.check("ssh-password-login").unwrap().clone();
        check.reads = vec![Read {
            key: ReadKey {
                fact: Fact::AccountState,
                words: vec!["guest".to_string()],
            },
            finding_when: Comparison::AnyLine(BTreeMap::from([(
                1,
                vec![Comparison::Equals("unlocked".to_string())],
            )])),
            by_distribution: BTreeMap::new(),
            unset_is_finding: None,
            unset_by_distribution: BTreeMap::new(),
            module_line: None,
            scan_class: None,
        }];
        assert!(check.can_have_item(Some("guest")));
        assert!(!check.can_have_item(Some("unlocked")));
        assert!(!check.can_have_item(Some("admin")));
        assert!(!check.can_have_item(None));
    }
}
